"""MCP stdio server: listing-audit + schema_diff + csv tools (one hosted server).

Stdlib only, no network, no keys. Five tools, each priced separately
via x402 on Base (see mcpize.yaml).
"""
import json
import sys

from audit import audit_listing, audit_batch
from schema_diff import diff_schemas
from clean import clean_csv, profile_csv
from dockerfile_audit import check as dockerfile_check, audit as dockerfile_audit

MAX_SCHEMA_CHARS = 200000

TOOLS = [
    {
        "name": "audit_listing",
        "description": "Score an x402 or MCP paid-service listing for agent-buyability "
                       "(discovery metadata, price sanity, call construction). "
                       "Input: {listing: object}. Output: score 0-100, checks, verdict.",
        "inputSchema": {"type": "object",
                        "properties": {"listing": {"type": "object"}},
                        "required": ["listing"]},
    },
    {
        "name": "audit_batch",
        "description": "Audit up to 50 x402 or MCP listings in one call. "
                       "Input: {listings: array}. Output: summary counts, "
                       "mean/min/max score, worst-first results with failed checks.",
        "inputSchema": {"type": "object",
                        "properties": {"listings": {"type": "array",
                                                    "items": {"type": "object"},
                                                    "maxItems": 50}},
                        "required": ["listings"]},
    },
    {
        "name": "schema_diff",
        "description": "Breaking-change check for a JSON Schema / MCP tool "
                       "inputSchema update. Send the OLD published schema and "
                       "the NEW candidate schema; get verdict "
                       "(BREAKING/RISKY/COMPATIBLE), compatibility score, "
                       "recommended semver bump, and every change with path, "
                       "severity and exact fix. "
                       "Input: {old_schema: object, new_schema: object}.",
        "inputSchema": {"type": "object",
                        "properties": {"old_schema": {"type": "object"},
                                       "new_schema": {"type": "object"}},
                        "required": ["old_schema", "new_schema"]},
    },
    {
        "name": "csv_profile",
        "description": "Profile CSV text before import or analysis: delimiter, "
                       "row counts, duplicates, ragged rows, per-column type, "
                       "nulls and unique counts. Input: {csv_text: string}.",
        "inputSchema": {"type": "object",
                        "properties": {"csv_text": {"type": "string"}},
                        "required": ["csv_text"]},
    },
    {
        "name": "csv_clean",
        "description": "Clean CSV text in one call: trim cells, normalize "
                       "headers to snake_case, blank null tokens, drop empty "
                       "and duplicate rows, pad/truncate ragged rows. Returns "
                       "cleaned_csv plus the profile report. "
                       "Input: {csv_text: string, dedupe?: boolean}.",
        "inputSchema": {"type": "object",
                        "properties": {"csv_text": {"type": "string"},
                                       "dedupe": {"type": "boolean"}},
                        "required": ["csv_text"]},
    },
    {
        "name": "dockerfile_check",
        "description": "Quick verdict on a Dockerfile: score 0-100, "
                       "SHIP/FIX_FIRST/DO_NOT_SHIP, top 3 findings. "
                       "Input: {dockerfile_text: string}. Cap 500KB.",
        "inputSchema": {"type": "object",
                        "properties": {"dockerfile_text": {"type": "string"}},
                        "required": ["dockerfile_text"]},
    },
    {
        "name": "dockerfile_audit",
        "description": "Full Dockerfile audit: unpinned base, root user, "
                       "curl|sh, baked secrets (redacted), apt/pip/npm "
                       "hygiene, cache order, shell-form CMD, EXPOSE "
                       "validity. Line numbers + fixes. "
                       "Input: {dockerfile_text: string}. Cap 500KB/2000 lines.",
        "inputSchema": {"type": "object",
                        "properties": {"dockerfile_text": {"type": "string"}},
                        "required": ["dockerfile_text"]},
    },
]


def _err(req, message):
    return {"jsonrpc": "2.0", "id": req.get("id"),
            "error": {"code": -32602, "message": message}}


def handle(req):
    method = req.get("method", "")
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05",
                  "capabilities": {"tools": {}},
                  "serverInfo": {"name": "listing-audit", "version": "0.4.0"}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = req.get("params") or {}
        args = params.get("arguments") or {}
        name = params.get("name")
        try:
            if name == "audit_listing":
                payload = audit_listing(args.get("listing") or {})
            elif name == "audit_batch":
                payload = audit_batch(args.get("listings"))
            elif name == "schema_diff":
                old, new = args.get("old_schema"), args.get("new_schema")
                if not isinstance(old, dict) or not isinstance(new, dict):
                    return _err(req, "old_schema and new_schema must be JSON objects")
                if len(json.dumps(old)) + len(json.dumps(new)) > MAX_SCHEMA_CHARS:
                    return _err(req, "schemas too large (200000 char cap)")
                payload = diff_schemas(old, new)
            elif name == "csv_profile":
                payload = profile_csv(args.get("csv_text"))
            elif name == "csv_clean":
                payload = clean_csv(args.get("csv_text"),
                                    dedupe=bool(args.get("dedupe", True)))
            elif name == "dockerfile_check":
                payload = dockerfile_check(args.get("dockerfile_text"))
            elif name == "dockerfile_audit":
                payload = dockerfile_audit(args.get("dockerfile_text"))
            else:
                return _err(req, "unknown tool %s" % name)
        except (ValueError, TypeError) as exc:
            return _err(req, str(exc))
        result = {"content": [{"type": "text", "text": json.dumps(payload)}]}
    elif method.startswith("notifications/"):
        return None
    else:
        return {"jsonrpc": "2.0", "id": req.get("id"),
                "error": {"code": -32601, "message": "unknown method %s" % method}}
    return {"jsonrpc": "2.0", "id": req.get("id"), "result": result}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        response = handle(json.loads(line))
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
