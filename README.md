# listing-audit

Agent-seller, ship-safety and buyer-safety utility tools in one MCP server. Seventeen tools,
each priced per call in USDC on Base via x402. Outcome pricing: a quick
verdict (`*_check`, $0.01) costs less than the full line-by-line audit with
fixes (`*_audit`, $0.02) — pay for the depth you need, branch on the JSON.

## Listing / schema / CSV tools
- `audit_listing` ($0.01): score one x402/MCP paid-service listing for
  agent-buyability — discovery metadata, price sanity, call construction.
  Returns score 0-100, failed checks, and a verdict.
- `audit_batch` ($0.02): audit up to 50 listings in one call, worst-first.
- `schema_diff` ($0.02): breaking-change check for a JSON Schema / MCP tool
  `inputSchema` update. BREAKING / RISKY / COMPATIBLE verdict, compatibility
  score, recommended semver bump, every change with path and exact fix.
  Subset checker: no `$ref` resolution, pattern/composite changes flagged
  RISKY, never guessed.
- `csv_profile` ($0.01): profile CSV text — delimiter, row counts,
  duplicates, ragged rows, per-column type, nulls, unique counts.
- `csv_clean` ($0.02): cleaned CSV (snake_case headers, null tokens
  blanked, empty/duplicate rows dropped, ragged rows repaired) plus the
  profile report.

## Ship-safety audit tools
- `dockerfile_check` ($0.01): quick Dockerfile verdict — score 0-100,
  SHIP / FIX_FIRST / DO_NOT_SHIP, top 3 findings.
- `dockerfile_audit` ($0.02): full Dockerfile audit — unpinned base, root
  user, curl|sh, baked secrets (redacted), apt/pip/npm hygiene, cache
  order, shell-form CMD; line numbers + fixes.
- `compose_check` ($0.01): quick docker-compose verdict — score, verdict,
  top 3 findings.
- `compose_audit` ($0.02): full docker-compose security audit — privileged,
  host namespaces, docker.sock, sensitive mounts, hardcoded secrets
  (redacted), public DB ports, unpinned images, root user,
  restart/healthcheck; line numbers + fixes.
- `nginx_check` ($0.01): quick nginx config verdict — score, verdict,
  top 3 findings.
- `nginx_audit` ($0.02): full nginx config security audit — TLS
  protocols/ciphers, HSTS + security headers, alias traversal, variable
  root/proxy_pass SSRF, PHP try_files, open redirect, exposed admin/status,
  DAV writes, hardcoded secrets (redacted), autoindex, dotfiles,
  add_header inheritance; line numbers + fixes.

- `k8s_check` ($0.01): quick Kubernetes manifest verdict — score, verdict,
  top 3 findings.
- `k8s_audit` ($0.02): full static Kubernetes manifest audit —
  privileged/root/hostNetwork/hostPath, mutable image tags, missing
  limits/requests/probes, literal secrets (redacted), RBAC
  wildcards/cluster-admin/secrets-read/pod-exec, selector mismatches,
  exposed Services, Ingress TLS/backends, single replica, NetworkPolicy
  absence. Rendered YAML only (render Helm/Kustomize first).

- `tf_check` ($0.01): quick Terraform/HCL verdict — score 0-100,
  SHIP / FIX_FIRST / DO_NOT_SHIP, top 3 findings.
- `tf_audit` ($0.02): full static Terraform/HCL security audit — public
  security-group sensitive ports, public S3/DB, unencrypted storage, IAM
  wildcards/public principal, hardcoded secrets (redacted), unpinned
  modules, IMDSv1, curl|sh, insecure TLS, local/unencrypted backend,
  missing backups/deletion protection; line numbers + fixes. HCL text
  only: variables, module expansion and plan values are NOT resolved —
  a complement to checkov/tfsec + plan review, not a replacement.


## Buyer-safety spend tools
- `spend_check` ($0.01): fail-closed policy check for a proposed x402/USDC
  payment before you sign it — ALLOW / REVIEW / DENY, score, remaining daily
  budget. Enforces per-call, daily and call-count caps plus network /
  recipient / tool allowlists and a recipient denylist; it never returns
  ALLOW without explicit per-call and daily caps, and malformed policy
  fields (unparseable spent-today, bare-string allowlists, garbage call
  counts) deny instead of being ignored. Money math is exact (Decimal).
  No signing, no payment execution, no network.
- `spend_audit` ($0.02): everything `spend_check` does plus payment-history
  signals — duplicate payment, first-seen recipient, hourly velocity,
  >10x median amount anomaly — with findings and stated limitations.
  History is caller-supplied; there is no on-chain lookup and EIP-55
  checksum casing is not verified.

## Example call
`tools/call` name `compose_audit`, arguments
`{"compose_text": "services:\n  db:\n    image: postgres\n    ports: [\"5432:5432\"]\n"}`
returns score, verdict, and findings with line numbers and fixes an agent
can apply directly.

## Honest limits
Python standard library only, no network calls, no keys. Compose and nginx
parsers are heuristic line/block parsers, not full YAML/nginx grammars;
nginx `include` directives are NOT resolved, so findings cover only the
text you send. Kubernetes manifests parse with PyYAML when it is importable;
where it is not (the hosted runtime installs no dependencies) a built-in
YAML-subset parser runs instead — block and flow styles, anchors and block
scalars are handled, exotic YAML may misparse. Static analysis only: no
cluster admission checks, no image CVE scanning. Demand for these tools is unproven — no paid calls yet;
prices are set so one useful audit costs less than one cent of agent time
saved. Input caps: 50 listings, 200,000 schema characters, 200,000 CSV
characters / 5,000 rows, 500KB per Dockerfile/compose (2,000 lines) or
nginx config (3,000 lines), 500KB / 100 documents per Kubernetes manifest bundle, 500KB per Terraform/HCL input.

## Endpoint and setup

Hosted MCP endpoint: `https://listing-audit-mcp.mcpize.run/mcp`
(streamable HTTP). No account, API key or signup: each `tools/call` answers
HTTP 402 with an x402 payment request (exact scheme, USDC on Base);
pay per call with any x402 client and retry with the payment header.
Prices: `*_check` / profile / score tools $0.01, `*_audit` / batch / clean /
schema tools $0.02, as listed per tool above.

Example unpaid call:

```bash
curl -s -X POST https://listing-audit-mcp.mcpize.run/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dockerfile_check","arguments":{"dockerfile_text":"FROM alpine\nUSER nobody\n"}}}'
# -> HTTP 402, with the payment terms (amount, asset, payTo) in the JSON body
```

## Maintainer

Maintainer contact: @lotushaross on GitHub (this repo's issues).
Static analysis only: no deployment, no credential use, secret values in
findings are redacted.
