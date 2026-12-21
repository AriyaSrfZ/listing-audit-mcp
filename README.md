# listing-audit

Agent-seller utility tools in one MCP server. Seven tools, each priced per
call in USDC on Base via x402:

- `audit_listing` ($0.01): score one x402/MCP paid-service listing for
  agent-buyability — discovery metadata, price sanity, call construction.
  Returns score 0-100, failed checks, and a verdict.
- `audit_batch` ($0.02): audit up to 50 listings in one call, worst-first.
- `schema_diff` ($0.02): breaking-change check for a JSON Schema / MCP tool
  `inputSchema` update. Send old and new schema; get a BREAKING / RISKY /
  COMPATIBLE verdict, compatibility score, recommended semver bump, and
  every change with path and exact fix. Subset checker: no `$ref`
  resolution, pattern/composite changes flagged RISKY, never guessed.
- `csv_profile` ($0.01): profile CSV text — delimiter, row counts,
  duplicates, ragged rows, per-column type, nulls, unique counts.
- `csv_clean` ($0.02): cleaned CSV (snake_case headers, null tokens
  blanked, empty/duplicate rows dropped, ragged rows repaired) plus the
  profile report.

- `dockerfile_check` ($0.01): quick Dockerfile verdict - score 0-100,
  SHIP / FIX_FIRST / DO_NOT_SHIP, top 3 findings.
- `dockerfile_audit` ($0.02): full Dockerfile audit - unpinned base, root
  user, curl|sh, baked secrets (redacted), apt/pip/npm hygiene, cache
  order, shell-form CMD; line numbers + fixes.

Python standard library only, no network calls. Input caps: 50 listings,
200,000 schema characters, 200,000 CSV characters / 5,000 rows, 500KB / 2,000 Dockerfile lines per call.
