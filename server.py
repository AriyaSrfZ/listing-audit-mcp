"""MCP stdio server: listing-audit bundle6 (one hosted server, 17 tools).

Stdlib only, no network, no keys, no signing or payment execution. Seventeen tools, each priced separately
via x402 on Base (see mcpize.yaml). Compose/nginx/Terraform parsers are
heuristic; nginx include directives are not resolved and Terraform
variables/plan values are not resolved. Kubernetes manifests parse via
PyYAML when importable, else a built-in YAML-subset fallback (the hosted
runtime installs no dependencies).
"""
import json
import sys

from audit import audit_listing, audit_batch
from schema_diff import diff_schemas
from clean import clean_csv, profile_csv
from dockerfile_audit import check as dockerfile_check, audit as dockerfile_audit
from compose_audit import check as compose_check, audit as compose_audit
from nginx_audit import check as nginx_check, audit as nginx_audit
from k8s_audit import check as k8s_check, audit as k8s_audit
from tf_audit import check as tf_check, audit as tf_audit
from spend_guard import check as spend_check_fn, audit as spend_audit_fn

MAX_SCHEMA_CHARS = 200000
MAX_LINE_CHARS = 2000000

_SPEND_INTENT = {"type": "object", "properties": {
    "amount_usdc": {"type": ["number", "string"]},
    "recipient": {"type": "string"},
    "network": {"type": "string"},
    "tool": {"type": "string"},
    "asset": {"type": "string"}},
    "required": ["amount_usdc", "recipient", "network"]}
_SPEND_POLICY = {"type": "object", "properties": {
    "max_per_call_usdc": {"type": ["number", "string"]},
    "max_daily_usdc": {"type": ["number", "string"]},
    "spent_today_usdc": {"type": ["number", "string"]},
    "max_calls_per_day": {"type": "integer"},
    "calls_today": {"type": "integer"},
    "max_calls_per_hour": {"type": "integer"},
    "allowed_networks": {"type": "array", "items": {"type": "string"}},
    "allowed_recipients": {"type": "array", "items": {"type": "string"}},
    "denied_recipients": {"type": "array", "items": {"type": "string"}},
    "allowed_tools": {"type": "array", "items": {"type": "string"}},
    "require_allowlist": {"type": "boolean"}}}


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
    {
        "name": "compose_check",
        "description": "Quick verdict on a docker-compose file: score 0-100, "
                       "SHIP/FIX_FIRST/DO_NOT_SHIP, top 3 findings. "
                       "Input: {compose_text: string}. Cap 500KB.",
        "inputSchema": {"type": "object",
                        "properties": {"compose_text": {"type": "string"}},
                        "required": ["compose_text"]},
    },
    {
        "name": "compose_audit",
        "description": "Full docker-compose security audit: privileged, host "
                       "namespaces, docker.sock, sensitive mounts, hardcoded "
                       "secrets (redacted), public DB ports, unpinned images, "
                       "root user, restart/healthcheck. Line numbers + fixes. "
                       "Heuristic parser. Input: {compose_text: string}. "
                       "Cap 500KB/2000 lines.",
        "inputSchema": {"type": "object",
                        "properties": {"compose_text": {"type": "string"}},
                        "required": ["compose_text"]},
    },
    {
        "name": "nginx_check",
        "description": "Quick verdict on an nginx config: score 0-100, "
                       "SHIP/FIX_FIRST/DO_NOT_SHIP, top 3 findings. "
                       "Input: {nginx_text: string}. Cap 500KB.",
        "inputSchema": {"type": "object",
                        "properties": {"nginx_text": {"type": "string"}},
                        "required": ["nginx_text"]},
    },
    {
        "name": "nginx_audit",
        "description": "Full nginx config security audit: TLS protocols/ciphers, "
                       "HSTS + security headers, alias traversal, variable "
                       "root/proxy_pass SSRF, PHP try_files, open redirect, "
                       "exposed admin/status, DAV writes, hardcoded secrets "
                       "(redacted), autoindex, dotfiles, add_header inheritance. "
                       "Line numbers + fixes. Heuristic parser, include "
                       "directives not resolved. Input: {nginx_text: string}. "
                       "Cap 500KB/3000 lines.",
        "inputSchema": {"type": "object",
                        "properties": {"nginx_text": {"type": "string"}},
                        "required": ["nginx_text"]},
    },
    {
        "name": "k8s_check",
        "description": "Quick verdict on Kubernetes YAML manifests: score 0-100, "
                       "SHIP/FIX_FIRST/DO_NOT_SHIP, top 3 findings. "
                       "Input: {manifest_text: string}. Cap 500KB/100 docs.",
        "inputSchema": {"type": "object",
                        "properties": {"manifest_text": {"type": "string"}},
                        "required": ["manifest_text"]},
    },
    {
        "name": "k8s_audit",
        "description": "Full static Kubernetes manifest audit: privileged/root/"
                       "hostNetwork/hostPath, mutable image tags, missing "
                       "limits/requests/probes, literal secrets (redacted), "
                       "RBAC wildcards/cluster-admin/secrets-read/pod-exec, "
                       "selector mismatches, exposed Services, Ingress "
                       "TLS/backends, single replica, NetworkPolicy absence. "
                       "Rendered YAML only (Helm/Kustomize first). "
                       "Input: {manifest_text: string}. Cap 500KB/100 docs.",
        "inputSchema": {"type": "object",
                        "properties": {"manifest_text": {"type": "string"}},
                        "required": ["manifest_text"]},
    },
    {
        "name": "tf_check",
        "description": "Quick verdict on Terraform/HCL text: score 0-100, "
                       "SHIP/FIX_FIRST/DO_NOT_SHIP, top 3 findings. "
                       "Input: {tf_text: string}. Cap 500KB.",
        "inputSchema": {"type": "object",
                        "properties": {"tf_text": {"type": "string"}},
                        "required": ["tf_text"]},
    },
    {
        "name": "tf_audit",
        "description": "Full static Terraform/HCL security audit: public "
                       "security-group sensitive ports, public S3/DB, "
                       "unencrypted storage, IAM wildcards/public principal, "
                       "hardcoded secrets (redacted), unpinned modules, "
                       "IMDSv1, curl|sh, insecure TLS, local/unencrypted "
                       "backend, missing backups/deletion protection. "
                       "HCL text only; variables and plan values are not "
                       "resolved. Line numbers + fixes. "
                       "Input: {tf_text: string}. Cap 500KB.",
        "inputSchema": {"type": "object",
                        "properties": {"tf_text": {"type": "string"}},
                        "required": ["tf_text"]},
    },
    {
        "name": "spend_check",
        "description": "Fail-closed buyer-side policy check for a proposed "
                       "x402/USDC agent payment: ALLOW/REVIEW/DENY + score + "
                       "remaining daily budget. Enforces per-call/daily/call "
                       "caps and network/recipient/tool allowlists; never "
                       "ALLOWs without explicit caps. No signing, no payment. "
                       "Input: {intent: object, policy?: object}.",
        "inputSchema": {"type": "object",
                        "properties": {"intent": _SPEND_INTENT,
                                       "policy": _SPEND_POLICY},
                        "required": ["intent"]},
    },
    {
        "name": "spend_audit",
        "description": "Full spend-policy audit: everything spend_check does "
                       "plus history signals (duplicate payment, first-seen "
                       "recipient, hourly velocity, >10x median amount "
                       "anomaly) with findings and stated limitations. "
                       "No signing, no payment, no on-chain lookup. "
                       "Input: {intent: object, policy?: object, "
                       "history?: array}.",
        "inputSchema": {"type": "object",
                        "properties": {"intent": _SPEND_INTENT,
                                       "policy": _SPEND_POLICY,
                                       "history": {"type": "array",
                                                   "items": {"type": "object"}}},
                        "required": ["intent"]},
    },
]


def _err(req, message):
    return {"jsonrpc": "2.0", "id": req.get("id"),
            "error": {"code": -32602, "message": message}}


def handle(req):
    if not isinstance(req, dict):
        return {"jsonrpc": "2.0", "id": None,
                "error": {"code": -32600, "message": "request must be a JSON object"}}
    method = req.get("method", "")
    if not isinstance(method, str):
        return _err(req, "method must be a string")
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05",
                  "capabilities": {"tools": {}},
                  "serverInfo": {"name": "listing-audit", "version": "0.8.0"}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = req.get("params") or {}
        if not isinstance(params, dict):
            return _err(req, "params must be a JSON object")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            return _err(req, "arguments must be a JSON object")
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
            elif name == "compose_check":
                payload = compose_check(args.get("compose_text"))
            elif name == "compose_audit":
                payload = compose_audit(args.get("compose_text"))
            elif name == "nginx_check":
                payload = nginx_check(args.get("nginx_text"))
            elif name == "nginx_audit":
                payload = nginx_audit(args.get("nginx_text"))
            elif name == "k8s_check":
                payload = k8s_check(args.get("manifest_text"))
            elif name == "k8s_audit":
                payload = k8s_audit(args.get("manifest_text"))
            elif name == "tf_check":
                payload = tf_check(args.get("tf_text"))
            elif name == "tf_audit":
                payload = tf_audit(args.get("tf_text"))
            elif name == "spend_check":
                payload = spend_check_fn(args.get("intent"), args.get("policy"))
            elif name == "spend_audit":
                payload = spend_audit_fn(args.get("intent"), args.get("policy"),
                                         args.get("history"))
            else:
                return _err(req, "unknown tool %s" % name)
        except (ValueError, TypeError, AttributeError, KeyError, IndexError) as exc:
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
        if len(line) > MAX_LINE_CHARS:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {
                "code": -32600, "message": "request too large (2000000 char cap)"}}) + "\n")
            sys.stdout.flush()
            continue
        try:
            request = json.loads(line)
        except ValueError:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {
                "code": -32700, "message": "parse error"}}) + "\n")
            sys.stdout.flush()
            continue
        response = handle(request)
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
