# listing-audit

Agent-seller utility tools in one MCP server. Five tools, each priced per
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

Python standard library only, no network calls. Input caps: 50 listings,
200,000 schema characters, 200,000 CSV characters / 5,000 rows per call.
