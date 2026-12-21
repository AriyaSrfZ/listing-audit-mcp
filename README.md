# listing-audit-mcp

An MCP server that scores an x402 or MCP paid-service listing for
agent-buyability before you pay to list it.

One call checks the resource URL, description, price sanity, payTo
address, network, and whether the discovery metadata gives an agent
enough to construct a valid call. You get a score out of 100, the
failed checks by name, and a plain verdict: `LISTABLE` or `FIX_FIRST`.

Tools:
- `audit_listing` — audit one listing object
- `audit_batch` — audit up to 50 listings in one call

Python stdlib only. No keys in code. Published on MCPize with
pay-per-call pricing in USDC on Base (see `mcpize.yaml`).

Run locally: `python3 server.py` (MCP over stdio).
