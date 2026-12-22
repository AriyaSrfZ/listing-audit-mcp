"""Listing audit for x402 / MCP paid services. Stdlib only, no network, no keys.

Scores a listing dict (as returned by a bazaar discovery API or an MCP
server card) for agent-buyability: can an agent find it, price it, and
construct a valid call without a human?
"""
import re

USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")


def audit_listing(listing: dict) -> dict:
    checks = []

    def add(name, ok, detail):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    resource = listing.get("resource") or listing.get("url") or ""
    add("public_https_resource", resource.startswith("https://"), resource or "missing")

    desc = (listing.get("description") or "").strip()
    add("description_present", len(desc) >= 40, f"{len(desc)} chars")
    add("description_no_instruction_text",
        not re.search(r"\b(ignore|you must|system prompt|send .* to)\b", desc, re.I),
        "bazaars drop instruction-like metadata")

    accepts = listing.get("accepts") or []
    add("accepts_present", len(accepts) > 0, f"{len(accepts)} accept entries")
    prices = []
    for a in accepts:
        try:
            prices.append(int(a.get("amount") or a["maxAmountRequired"]) / 1e6)
        except Exception:
            pass
        add("payto_valid_address", bool(ADDR.match(str(a.get("payTo", "")))),
            str(a.get("payTo", "missing"))[:14] + "...")
        add("network_named", bool(a.get("network")), str(a.get("network", "missing")))
    sane = bool(prices) and all(0 < p <= 100 for p in prices)
    add("price_sane_usdc", sane, f"prices={prices}")

    ext = (listing.get("extensions") or {}).get("bazaar") or {}
    info = ext.get("info") or {}
    add("bazaar_info_present", bool(info), "extensions.bazaar.info")
    inp = info.get("input") or {}
    add("input_schema_or_example", bool(inp.get("schema") or inp.get("example") or inp.get("queryParams") is not None),
        "agent must construct a valid call")
    add("output_example_present", bool((info.get("output") or {}).get("example")),
        "output.example")

    passed = sum(1 for c in checks if c["ok"])
    score = round(100 * passed / len(checks)) if checks else 0
    hard = [c for c in checks if c["check"] in ("payto_valid_address", "public_https_resource", "price_sane_usdc")]
    listable = score >= 80 and bool(hard) and all(c["ok"] for c in hard)
    return {"score": score, "passed": passed, "total": len(checks),
            "checks": checks,
            "verdict": "LISTABLE" if listable else "FIX_FIRST"}


def audit_batch(listings, limit=50):
    """Audit up to `limit` listings in one call; worst-first ranking.

    Batch is the paid tier: a seller with a catalog gets every verdict,
    the failed-check names per listing, and summary counts in one call
    instead of paying per listing.
    """
    if not isinstance(listings, list):
        raise TypeError("listings must be a list")
    truncated = len(listings) > limit
    results = []
    for i, listing in enumerate(listings[:limit]):
        if not isinstance(listing, dict):
            listing = {}
        r = audit_listing(listing)
        results.append({
            "index": i,
            "resource": listing.get("resource") or listing.get("url") or "",
            "score": r["score"],
            "verdict": r["verdict"],
            "failed": [c["check"] for c in r["checks"] if not c["ok"]],
        })
    results.sort(key=lambda x: (x["score"], x["index"]))
    scores = [r["score"] for r in results]
    return {
        "count": len(results),
        "truncated": truncated,
        "limit": limit,
        "summary": {
            "listable": sum(1 for r in results if r["verdict"] == "LISTABLE"),
            "fix_first": sum(1 for r in results if r["verdict"] != "LISTABLE"),
            "mean_score": round(sum(scores) / len(scores), 1) if scores else 0,
            "min_score": min(scores) if scores else 0,
            "max_score": max(scores) if scores else 0,
        },
        "results_worst_first": results,
    }
