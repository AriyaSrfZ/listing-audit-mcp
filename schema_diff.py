#!/usr/bin/env python3
"""mcp-schema-diff: breaking-change detector for JSON Schema / MCP tool inputSchema updates.

Compares the OLD published schema against the NEW candidate schema from the
caller's point of view (input validation): anything that makes a previously
valid call invalid is BREAKING, anything that may change behaviour without
rejecting calls is RISKY, everything else is SAFE. Stdlib only, no network.
"""
import argparse, json, sys

BREAKING, RISKY, SAFE = "breaking", "risky", "safe"

def _types(s):
    t = s.get("type")
    if isinstance(t, list):
        return set(t)
    return {t} if t else set()

def _add(out, path, kind, severity, detail, fix):
    out.append({"path": path or "$", "kind": kind, "severity": severity,
                "detail": detail, "fix": fix})

def _bound(old, new, path, out, key, tighter):
    """tighter=+1 means a higher value restricts input; -1 means lower restricts."""
    ov, nv = old.get(key), new.get(key)
    if ov == nv:
        return
    if ov is None and nv is not None:
        _add(out, path, key + "_added", BREAKING,
             f"{key} constraint added ({nv}); previously unbounded input may now be rejected",
             f"Remove {key} or ship as a major version")
    elif nv is None and ov is not None:
        _add(out, path, key + "_removed", SAFE,
             f"{key} constraint removed (was {ov}); more input accepted", "No action needed")
    elif (nv - ov) * tighter > 0:
        _add(out, path, key + "_tightened", BREAKING,
             f"{key} tightened {ov} -> {nv}; previously valid input may now be rejected",
             f"Restore {key}={ov} or ship as a major version")
    else:
        _add(out, path, key + "_loosened", SAFE,
             f"{key} loosened {ov} -> {nv}; more input accepted", "No action needed")

def diff(old, new, path, out):
    if not isinstance(old, dict) or not isinstance(new, dict):
        if old != new:
            _add(out, path, "schema_replaced", RISKY,
                 "Schema node replaced with a non-object form; manual review required",
                 "Review manually before publishing")
        return
    # --- type ---
    ot, nt = _types(old), _types(new)
    if ot and nt and ot != nt:
        if nt > ot:
            _add(out, path, "type_widened", SAFE,
                 f"type widened {sorted(ot)} -> {sorted(nt)}", "No action needed")
        else:
            _add(out, path, "type_narrowed_or_changed", BREAKING,
                 f"type changed {sorted(ot)} -> {sorted(nt)}; calls with the old type will be rejected",
                 "Keep accepting the old type(s) or ship as a major version")
    elif ot and not nt:
        _add(out, path, "type_constraint_removed", SAFE, "type constraint removed", "No action needed")
    elif nt and not ot:
        _add(out, path, "type_constraint_added", BREAKING,
             f"type constraint added {sorted(nt)}; previously any type was accepted",
             "Remove the type constraint or ship as a major version")
    # --- enum / const ---
    if "enum" in old and "enum" in new:
        removed = [v for v in old["enum"] if v not in new["enum"]]
        added = [v for v in new["enum"] if v not in old["enum"]]
        if removed:
            _add(out, path, "enum_values_removed", BREAKING,
                 f"enum values removed: {removed}; callers sending them will be rejected",
                 "Restore the removed values or ship as a major version")
        if added:
            _add(out, path, "enum_values_added", SAFE, f"enum values added: {added}", "No action needed")
    elif "enum" in old:
        _add(out, path, "enum_removed", SAFE, "enum constraint removed; more input accepted", "No action needed")
    elif "enum" in new:
        _add(out, path, "enum_added", BREAKING,
             f"enum constraint added {new['enum']}; previously any value was accepted",
             "Remove the enum or ship as a major version")
    if old.get("const", _MISSING) != new.get("const", _MISSING):
        if "const" in old and "const" in new:
            _add(out, path, "const_changed", BREAKING,
                 f"const changed {old['const']!r} -> {new['const']!r}", "Ship as a major version")
        elif "const" in new:
            _add(out, path, "const_added", BREAKING, "const constraint added", "Ship as a major version")
        else:
            _add(out, path, "const_removed", SAFE, "const constraint removed", "No action needed")
    # --- numeric / length / size bounds ---
    _bound(old, new, path, out, "minimum", +1)
    _bound(old, new, path, out, "exclusiveMinimum", +1)
    _bound(old, new, path, out, "maximum", -1)
    _bound(old, new, path, out, "exclusiveMaximum", -1)
    _bound(old, new, path, out, "minLength", +1)
    _bound(old, new, path, out, "maxLength", -1)
    _bound(old, new, path, out, "minItems", +1)
    _bound(old, new, path, out, "maxItems", -1)
    _bound(old, new, path, out, "minProperties", +1)
    _bound(old, new, path, out, "maxProperties", -1)
    # --- pattern / format / default ---
    if old.get("pattern") != new.get("pattern"):
        if "pattern" not in old:
            _add(out, path, "pattern_added", BREAKING,
                 f"pattern added {new['pattern']!r}; previously any string was accepted",
                 "Remove the pattern or ship as a major version")
        elif "pattern" not in new:
            _add(out, path, "pattern_removed", SAFE, "pattern removed", "No action needed")
        else:
            _add(out, path, "pattern_changed", RISKY,
                 f"pattern changed {old['pattern']!r} -> {new['pattern']!r}; subset relation unproven",
                 "Prove the new pattern accepts every old-valid string, or ship as major")
    if old.get("format") != new.get("format"):
        _add(out, path, "format_changed", RISKY,
             f"format changed {old.get('format')!r} -> {new.get('format')!r}; validators may reject old-valid values",
             "Confirm validators treat both formats alike, or ship as major")
    if old.get("default", _MISSING) != new.get("default", _MISSING):
        _add(out, path, "default_changed", RISKY,
             f"default changed {old.get('default')!r} -> {new.get('default')!r}; omitted-field behaviour changes silently",
             "Announce the behaviour change in the changelog")
    # --- composites: honest manual-review flag ---
    for key in ("anyOf", "oneOf", "allOf", "not"):
        if old.get(key) != new.get(key):
            _add(out, path, key + "_changed", RISKY,
                 f"{key} changed; subset relation not machine-checked by this tool",
                 "Review manually before publishing")
    # --- additionalProperties ---
    oap, nap = old.get("additionalProperties", True), new.get("additionalProperties", True)
    if oap is not False and nap is False:
        _add(out, path, "additional_properties_closed", BREAKING,
             "additionalProperties closed (false); callers sending extra fields will be rejected",
             "Keep additionalProperties open or ship as a major version")
    elif oap is False and nap is not False:
        _add(out, path, "additional_properties_opened", SAFE,
             "additionalProperties opened; more input accepted", "No action needed")
    elif isinstance(oap, dict) and isinstance(nap, dict):
        diff(oap, nap, path + ".additionalProperties", out)
    # --- properties / required ---
    oprops, nprops = old.get("properties", {}), new.get("properties", {})
    oreq, nreq = set(old.get("required", [])), set(new.get("required", []))
    for name in sorted(set(oprops) - set(nprops)):
        if nap is False:
            _add(out, path + "." + name, "property_removed_closed", BREAKING,
                 f"property '{name}' removed and additionalProperties is false; callers still sending it will be rejected",
                 f"Keep accepting '{name}' (deprecated) or ship as a major version")
        else:
            _add(out, path + "." + name, "property_removed", RISKY,
                 f"property '{name}' removed; callers still sending it are silently ignored",
                 f"Deprecate '{name}' in the changelog before removing")
    for name in sorted(set(nprops) - set(oprops)):
        if name in nreq:
            _add(out, path + "." + name, "required_property_added", BREAKING,
                 f"new required property '{name}'; existing callers do not send it",
                 f"Make '{name}' optional with a default, or ship as a major version")
        else:
            _add(out, path + "." + name, "optional_property_added", SAFE,
                 f"new optional property '{name}'", "No action needed")
    for name in sorted(set(oprops) & set(nprops)):
        if name not in oreq and name in nreq:
            _add(out, path + "." + name, "property_became_required", BREAKING,
                 f"property '{name}' became required; callers omitting it will be rejected",
                 f"Keep '{name}' optional or ship as a major version")
        elif name in oreq and name not in nreq:
            _add(out, path + "." + name, "property_became_optional", SAFE,
                 f"property '{name}' became optional", "No action needed")
        diff(oprops[name], nprops[name], path + "." + name, out)
    # --- array items ---
    if isinstance(old.get("items"), dict) and isinstance(new.get("items"), dict):
        diff(old["items"], new["items"], path + "[]", out)
    elif "items" not in old and isinstance(new.get("items"), dict):
        _add(out, path + "[]", "items_constraint_added", RISKY,
             "items schema added; previously any array elements were accepted",
             "Confirm old callers' elements validate, or ship as major")
    elif isinstance(old.get("items"), dict) and "items" not in new:
        _add(out, path + "[]", "items_constraint_removed", SAFE,
             "items schema removed; more input accepted", "No action needed")
    # --- docs only ---
    if old.get("description") != new.get("description") and old.get("description") is not None:
        _add(out, path, "description_changed", SAFE, "description text changed", "No action needed")

class _Missing:
    pass
_MISSING = _Missing()

def diff_schemas(old, new):
    changes = []
    diff(old, new, "$", changes)
    breaking = [c for c in changes if c["severity"] == BREAKING]
    risky = [c for c in changes if c["severity"] == RISKY]
    safe = [c for c in changes if c["severity"] == SAFE]
    if breaking:
        verdict, semver = "BREAKING", "major"
    elif risky:
        verdict, semver = "RISKY", "minor (with manual review)"
    elif any(c["kind"] in ("optional_property_added", "type_widened", "enum_values_added") for c in safe):
        verdict, semver = "COMPATIBLE", "minor"
    else:
        verdict, semver = "COMPATIBLE", "patch"
    score = max(0, 100 - 25 * len(breaking) - 8 * len(risky))
    return {"verdict": verdict, "compatibility_score": score,
            "recommended_semver_bump": semver,
            "counts": {"breaking": len(breaking), "risky": len(risky), "safe": len(safe)},
            "changes": changes}

def main(argv=None):
    p = argparse.ArgumentParser(description="Breaking-change diff for JSON Schema / MCP inputSchema")
    p.add_argument("old", help="old (published) schema JSON file")
    p.add_argument("new", help="new (candidate) schema JSON file")
    p.add_argument("--no-fail", action="store_true", help="exit 0 even when BREAKING")
    a = p.parse_args(argv)
    with open(a.old) as f:
        old = json.load(f)
    with open(a.new) as f:
        new = json.load(f)
    result = diff_schemas(old, new)
    print(json.dumps(result, indent=2))
    return 0 if (a.no_fail or result["verdict"] != "BREAKING") else 1

if __name__ == "__main__":
    sys.exit(main())
