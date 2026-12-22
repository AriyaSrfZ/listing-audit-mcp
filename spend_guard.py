# spend_guard.py — buyer-side x402 spend policy check. No network, no signing,
# no payment execution, no secrets. Decides ALLOW / REVIEW / DENY for a proposed
# agent payment intent against an explicit policy. Fail-closed: no policy caps,
# no ALLOW.
import re
import statistics
from decimal import Decimal, InvalidOperation

ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
ZERO_ADDR = "0x" + "0" * 40
NETWORK_ALIASES = {
    "base": "eip155:8453",
    "base-mainnet": "eip155:8453",
    "eip155:8453": "eip155:8453",
    "ethereum": "eip155:1",
    "mainnet": "eip155:1",
    "eip155:1": "eip155:1",
    "polygon": "eip155:137",
    "eip155:137": "eip155:137",
    "arbitrum": "eip155:42161",
    "eip155:42161": "eip155:42161",
    "optimism": "eip155:10",
    "eip155:10": "eip155:10",
    "solana": "solana:mainnet",
    "solana:mainnet": "solana:mainnet",
}
SANITY_CAP = Decimal("1000000")  # above this is treated as a defect, not a payment


def _dec(value):
    """Parse a money value into Decimal, or None if not a finite number."""
    if isinstance(value, bool) or value is None:
        return None
    try:
        d = Decimal(str(value))
    except (InvalidOperation, ValueError):
        return None
    if not d.is_finite():
        return None
    return d


def _norm_network(value):
    if not isinstance(value, str):
        return None
    return NETWORK_ALIASES.get(value.strip().lower())


def _norm_addr(value):
    if not isinstance(value, str):
        return None
    v = value.strip()
    return v.lower() if ADDR_RE.match(v) else None


def _finding(code, severity, message):
    return {"code": code, "severity": severity, "message": message}


def _evaluate(intent, policy):
    """Return (findings, facts). severity: deny > review > info."""
    findings = []
    facts = {}
    if not isinstance(intent, dict):
        return [_finding("intent_not_object", "deny", "intent must be a JSON object")], facts
    if not isinstance(policy, dict):
        policy = {}

    amount = _dec(intent.get("amount_usdc"))
    facts["amount_usdc"] = str(amount) if amount is not None else None
    if amount is None:
        findings.append(_finding("amount_invalid", "deny", "amount_usdc missing or not a finite number"))
    elif amount <= 0:
        findings.append(_finding("amount_not_positive", "deny", "amount_usdc must be > 0"))
    elif amount > SANITY_CAP:
        findings.append(_finding("amount_sanity_cap", "deny", "amount_usdc exceeds sanity cap 1000000"))

    asset = str(intent.get("asset", "USDC")).strip().upper()
    facts["asset"] = asset
    if asset != "USDC":
        findings.append(_finding("asset_not_usdc", "deny", "only USDC intents are evaluated; got %s" % asset))

    recipient = _norm_addr(intent.get("recipient"))
    facts["recipient"] = recipient
    if recipient is None:
        findings.append(_finding("recipient_invalid", "deny", "recipient is not a 0x + 40-hex address"))
    elif recipient == ZERO_ADDR:
        findings.append(_finding("recipient_zero", "deny", "recipient is the zero address"))

    network = _norm_network(intent.get("network"))
    facts["network"] = network
    if network is None:
        findings.append(_finding("network_unknown", "deny", "network missing or not a known alias/CAIP-2 id"))

    tool = intent.get("tool")
    facts["tool"] = tool if isinstance(tool, str) else None
    if not isinstance(tool, str) or not tool.strip():
        findings.append(_finding("tool_missing", "review", "tool/service name missing; cannot match tool policy"))

    # Policy caps. Fail-closed: an ALLOW needs explicit per-call and daily caps.
    max_per_call = _dec(policy.get("max_per_call_usdc"))
    max_daily = _dec(policy.get("max_daily_usdc"))
    # Fail-closed: a present-but-unparseable or negative spent_today must never
    # silently reset to 0 and reopen the full daily budget.
    spent_raw = policy.get("spent_today_usdc", "0")
    spent_today = _dec(spent_raw)
    if spent_today is None or spent_today < 0:
        findings.append(_finding("spent_today_invalid", "deny",
                                 "spent_today_usdc is not a non-negative number; fail-closed"))
        spent_today = max_daily if max_daily is not None and max_daily > 0 else Decimal("0")
    facts["spent_today_usdc"] = str(spent_today)
    if max_per_call is None or max_daily is None:
        findings.append(_finding("policy_caps_missing", "review",
                                 "policy lacks max_per_call_usdc and/or max_daily_usdc; fail-closed, no ALLOW"))
    elif max_per_call <= 0 or max_daily <= 0:
        findings.append(_finding("policy_caps_invalid", "deny",
                                 "policy caps must be > 0"))
    # Policy collections must be lists. A bare string used to be ignored
    # (allowed_networks="eip155:1" silently allowed Base), which is fail-open.
    for field in ("allowed_networks", "allowed_recipients", "denied_recipients", "allowed_tools"):
        value = policy.get(field)
        if value is not None and not isinstance(value, list):
            findings.append(_finding("policy_field_invalid", "deny",
                                     "%s must be a list; fail-closed" % field))
    if amount is not None and max_per_call is not None and amount > max_per_call:
        findings.append(_finding("over_per_call_cap", "deny",
                                 "amount %s > max_per_call_usdc %s" % (amount, max_per_call)))
    remaining = None
    if max_daily is not None:
        remaining = max_daily - spent_today
        facts["remaining_daily_usdc"] = str(remaining)
        if amount is not None and amount > remaining:
            findings.append(_finding("over_daily_cap", "deny",
                                     "amount %s > remaining daily budget %s" % (amount, remaining)))

    max_calls = policy.get("max_calls_per_day")
    calls_today = policy.get("calls_today", 0)
    def _bad_count(v):
        return isinstance(v, bool) or not isinstance(v, int) or v < 0
    if (max_calls is not None and _bad_count(max_calls)) or _bad_count(calls_today):
        findings.append(_finding("policy_field_invalid", "deny",
                                 "max_calls_per_day/calls_today must be non-negative integers; fail-closed"))
    elif isinstance(max_calls, int) and calls_today >= max_calls:
        findings.append(_finding("over_call_cap", "deny",
                                 "calls_today %d >= max_calls_per_day %d" % (calls_today, max_calls)))

    allowed_networks = policy.get("allowed_networks")
    if isinstance(allowed_networks, list) and any(_norm_network(n) is None for n in allowed_networks):
        findings.append(_finding("policy_field_invalid", "deny",
                                 "allowed_networks contains an unknown network; fail-closed"))
    if isinstance(allowed_networks, list) and allowed_networks and network is not None:
        normed = {_norm_network(n) for n in allowed_networks}
        if network not in normed:
            findings.append(_finding("network_not_allowed", "deny",
                                     "network %s not in allowed_networks" % network))

    denied_raw = policy.get("denied_recipients") if isinstance(policy.get("denied_recipients"), list) else []
    if any(_norm_addr(a) is None for a in denied_raw):
        findings.append(_finding("policy_field_invalid", "deny",
                                 "denied_recipients contains an invalid address; fail-closed"))
    denied = {_norm_addr(a) for a in denied_raw if _norm_addr(a)}
    if recipient is not None and recipient in denied:
        findings.append(_finding("recipient_denied", "deny", "recipient is on denied_recipients"))

    allowed_recipients = policy.get("allowed_recipients")
    if isinstance(allowed_recipients, list) and any(_norm_addr(a) is None for a in allowed_recipients):
        findings.append(_finding("policy_field_invalid", "deny",
                                 "allowed_recipients contains an invalid address; fail-closed"))
    if isinstance(allowed_recipients, list) and allowed_recipients and recipient is not None:
        normed = {_norm_addr(a) for a in allowed_recipients}
        if recipient not in normed:
            sev = "deny" if policy.get("require_allowlist") else "review"
            findings.append(_finding("recipient_not_allowlisted", sev,
                                     "recipient not in allowed_recipients"))
    elif policy.get("require_allowlist"):
        findings.append(_finding("allowlist_empty", "deny",
                                 "require_allowlist is set but allowed_recipients is empty"))

    allowed_tools = policy.get("allowed_tools")
    if isinstance(allowed_tools, list) and any(not isinstance(t, str) or not t.strip() for t in allowed_tools):
        findings.append(_finding("policy_field_invalid", "deny",
                                 "allowed_tools contains an invalid entry; fail-closed"))
    if isinstance(allowed_tools, list) and allowed_tools and isinstance(tool, str):
        if tool not in allowed_tools:
            findings.append(_finding("tool_not_allowed", "deny", "tool %s not in allowed_tools" % tool))

    return findings, facts


def _verdict(findings):
    sev = {f["severity"] for f in findings}
    if "deny" in sev:
        return "DENY"
    if "review" in sev:
        return "REVIEW"
    return "ALLOW"


def _score(findings):
    score = 100
    for f in findings:
        score -= 40 if f["severity"] == "deny" else 15 if f["severity"] == "review" else 2
    return max(0, score)


def check(intent, policy=None):
    """Quick verdict: ALLOW/REVIEW/DENY, score, top reasons, remaining budget."""
    findings, facts = _evaluate(intent, policy or {})
    return {
        "verdict": _verdict(findings),
        "score": _score(findings),
        "amount_usdc": facts.get("amount_usdc"),
        "network": facts.get("network"),
        "recipient": facts.get("recipient"),
        "remaining_daily_usdc": facts.get("remaining_daily_usdc"),
        "reasons": [f["message"] for f in findings[:3]],
        "finding_codes": [f["code"] for f in findings],
    }


def audit(intent, policy=None, history=None):
    """Full audit: policy evaluation + history signals (duplicate, velocity,
    first-seen recipient, amount anomaly vs median). History entries are
    prior intents with amount_usdc/recipient/tool and optional age_minutes."""
    policy = policy or {}
    findings, facts = _evaluate(intent, policy)
    history = history if isinstance(history, list) else []
    if len(history) > 10000:
        findings.append(_finding("history_truncated", "review",
                                 "history exceeds 10000 entries; only the most recent 10000 were evaluated"))
        history = history[-10000:]
    amount = _dec(facts.get("amount_usdc")) if facts.get("amount_usdc") else None
    recipient = facts.get("recipient")
    tool = facts.get("tool")

    prior_amounts = []
    seen_recipient = False
    duplicates = 0
    last_hour = 0
    for h in history:
        if not isinstance(h, dict):
            continue
        h_amt = _dec(h.get("amount_usdc"))
        if h_amt is not None and h_amt > 0:
            prior_amounts.append(h_amt)
        h_rec = _norm_addr(h.get("recipient"))
        if recipient is not None and h_rec == recipient:
            seen_recipient = True
            if h_amt is not None and amount is not None and h_amt == amount and h.get("tool") == tool:
                duplicates += 1
        age = h.get("age_minutes")
        if isinstance(age, (int, float)) and not isinstance(age, bool) and 0 <= age <= 60:
            last_hour += 1

    if duplicates:
        findings.append(_finding("possible_duplicate", "review",
                                 "%d prior identical payment(s) to same recipient/tool/amount in history" % duplicates))
    if recipient is not None and history and not seen_recipient:
        findings.append(_finding("recipient_first_seen", "review",
                                 "recipient never appears in supplied history"))
    max_per_hour = policy.get("max_calls_per_hour")
    if max_per_hour is not None and (isinstance(max_per_hour, bool)
                                     or not isinstance(max_per_hour, int) or max_per_hour < 0):
        findings.append(_finding("policy_field_invalid", "deny",
                                 "max_calls_per_hour must be a non-negative integer; fail-closed"))
    elif isinstance(max_per_hour, int) and last_hour >= max_per_hour:
        findings.append(_finding("velocity_cap", "deny",
                                 "%d calls in last hour >= max_calls_per_hour %d" % (last_hour, max_per_hour)))
    elif last_hour >= 20:
        findings.append(_finding("velocity_high", "review",
                                 "%d calls in last hour with no velocity cap in policy" % last_hour))
    if amount is not None and len(prior_amounts) >= 5:
        median = statistics.median(prior_amounts)
        if median > 0 and amount > median * 10:
            findings.append(_finding("amount_anomaly", "review",
                                     "amount %s is >10x history median %s" % (amount, median)))

    return {
        "verdict": _verdict(findings),
        "score": _score(findings),
        "amount_usdc": facts.get("amount_usdc"),
        "asset": facts.get("asset"),
        "network": facts.get("network"),
        "recipient": recipient,
        "tool": tool,
        "spent_today_usdc": facts.get("spent_today_usdc"),
        "remaining_daily_usdc": facts.get("remaining_daily_usdc"),
        "history_size": len(history),
        "findings": findings,
        "limitations": [
            "Policy decision only: does not sign, pay, or verify on-chain state.",
            "Address format checked; EIP-55 checksum and contract-vs-EOA not verified.",
            "History signals are only as complete as the history supplied.",
        ],
    }
