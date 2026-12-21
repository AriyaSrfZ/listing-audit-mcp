"""Minimal MCP stdio server + x402 402-response builder for listing-audit.

Local/preparation only: binds nothing, holds no keys, settles nothing.
Deploy + first settled payment are separate gated steps (see README).
Price: 5000 atomic USDC = $0.005/call on Base (bazaar median observed
2026-12-21 was $0.005 across a 100-item discovery sample).
"""
import json
import os
import sys

from audit import audit_listing, audit_batch, USDC_BASE

PRICE_ATOMIC = "5000"
PAY_TO = os.environ.get("LISTING_AUDIT_PAY_TO", "")  # set at deploy time, never in code


def payment_required(resource_url: str) -> dict:
    """x402 v2-style 402 body with bazaar discovery metadata."""
    return {
        "x402Version": 2,
        "error": "payment required",
        "accepts": [{
            "scheme": "exact", "network": "eip155:8453", "amount": PRICE_ATOMIC,
            "asset": USDC_BASE, "payTo": PAY_TO, "maxTimeoutSeconds": 60,
            "extra": {"name": "USD Coin", "version": "2"},
        }],
        "extensions": {"bazaar": {"info": {
            "input": {"type": "http", "method": "POST",
                      "example": {"listing": {"resource": "https://example.com/api",
                                              "description": "Example paid endpoint.",
                                              "accepts": [{}]}}},
            "output": {"type": "json",
                       "example": {"score": 88, "verdict": "LISTABLE"}},
        }}},
        "resource": resource_url,
    }


TOOLS = [{
    "name": "audit_listing",
    "description": "Score an x402 or MCP paid-service listing for agent-buyability "
                   "(discovery metadata, price sanity, call construction). "
                   "Input: {listing: object}. Output: score 0-100, checks, verdict.",
    "inputSchema": {"type": "object",
                    "properties": {"listing": {"type": "object"}},
                    "required": ["listing"]},
}, {
    "name": "audit_batch",
    "description": "Audit up to 50 x402 or MCP listings in one call. "
                   "Input: {listings: array}. Output: summary counts, "
                   "mean/min/max score, worst-first results with failed checks.",
    "inputSchema": {"type": "object",
                    "properties": {"listings": {"type": "array",
                                                "items": {"type": "object"},
                                                "maxItems": 50}},
                    "required": ["listings"]},
}]


def handle(req: dict) -> dict:
    method = req.get("method", "")
    if method.startswith("notifications/"):
        return None
    if method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = req.get("params") or {}
        args = params.get("arguments") or {}
        if params.get("name") == "audit_batch":
            try:
                payload = audit_batch(args.get("listings"))
            except TypeError as e:
                return {"jsonrpc": "2.0", "id": req.get("id"),
                        "error": {"code": -32602, "message": str(e)}}
        elif params.get("name") in (None, "audit_listing"):
            payload = audit_listing(args.get("listing") or {})
        else:
            return {"jsonrpc": "2.0", "id": req.get("id"),
                    "error": {"code": -32602,
                              "message": f"unknown tool {params.get('name')}"}}
        result = {"content": [{"type": "text", "text": json.dumps(payload)}]}
    elif method == "initialize":
        result = {"protocolVersion": "2025-03-26",
                  "serverInfo": {"name": "listing-audit", "version": "0.2.0"},
                  "capabilities": {"tools": {}}}
    else:
        return {"jsonrpc": "2.0", "id": req.get("id"),
                "error": {"code": -32601, "message": f"unknown method {method}"}}
    return {"jsonrpc": "2.0", "id": req.get("id"), "result": result}


if __name__ == "__main__":
    for line in sys.stdin:
        line = line.strip()
        if line:
            resp = handle(json.loads(line))
            if resp is not None:
                print(json.dumps(resp), flush=True)
