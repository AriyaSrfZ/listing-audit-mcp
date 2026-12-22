"""Deterministic nginx config security audit. Stdlib only, no network, secrets redacted.
Heuristic line/brace parser (not nginx itself): no include resolution, no variable
expansion, no rewrite/if evaluation. Stated honestly in every result."""
import re
MAX_BYTES = 500000
MAX_LINES = 3000
DEDUCT = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
PARSER = "heuristic-line-brace-parser-not-nginx-no-include-resolution"
SECRET_RE = re.compile(r"(?i)(authorization\s+[\"']?(?:bearer|basic)\s+|(?:api[_-]?key|secret|token|password|passwd)\s*[\"']?\s*[:=]\s*[\"']?)([A-Za-z0-9._\-+/=]{8,})")
PLACEHOLDER = re.compile(r"(?i)^(\$.*|changeme|example|placeholder|xxx+|your[-_].*|<.*>)$")
WEAK_CIPHER = re.compile(r"(?i)(?<![A-Za-z0-9!])(RC4|DES|3DES|MD5|NULL|EXPORT|aNULL|ADH|LOW)(?![A-Za-z0-9])")
SEC_HEADERS = ["x-content-type-options", "x-frame-options", "content-security-policy",
               "referrer-policy", "permissions-policy"]


def _strip_comment(line):
    out, quote = [], None
    for ch in line:
        if quote:
            out.append(ch)
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            out.append(ch)
        elif ch == "#":
            break
        else:
            out.append(ch)
    return "".join(out)


def _blocks(lines):
    """Return list of dicts {kind, header, start, end, body_lines[(ln,text)]} for
    server/location/http/upstream/events blocks, via brace counting."""
    blocks, stack = [], []
    for i, raw in enumerate(lines, 1):
        line = _strip_comment(raw)
        m = re.match(r"\s*(server|location|http|upstream|events|if)\b([^{;]*)\{", line)
        if m:
            for b in stack:
                b["lines"].append((i, line))
            stack.append({"kind": m.group(1), "header": m.group(2).strip(),
                          "start": i, "lines": [(i, line)]})
            # one-liner block that also closes on the same line
            if line.count("{") <= line.count("}"):
                b = stack.pop()
                b["end"] = i
                blocks.append(b)
            continue
        for b in stack:
            b["lines"].append((i, line))
        if "}" in line and stack:
            # close as many blocks as closing braces beyond opening on this line
            closes = line.count("}") - line.count("{")
            for _ in range(max(0, closes)):
                if stack:
                    b = stack.pop()
                    b["end"] = i
                    blocks.append(b)
    for b in stack:  # unclosed
        b["end"] = len(lines)
        b["unclosed"] = True
        blocks.append(b)
    return blocks


def _body(block):
    return "\n".join(t for _, t in block["lines"])


def _find(block, pat):
    for ln, raw in block["lines"]:
        m = re.search(pat, raw)
        if m:
            return ln, raw, m
    return None, None, None


def audit(text):
    if not isinstance(text, str) or not text.strip():
        return {"error": "empty_input", "score": 0, "verdict": "DO_NOT_SHIP",
                "findings": [{"code": "NG001", "severity": "critical", "line": 0,
                              "message": "Empty nginx config text.",
                              "fix": "Pass the full nginx.conf / site config text."}],
                "servers": 0, "parser": PARSER}
    if len(text.encode()) > MAX_BYTES:
        return {"error": "input_too_large", "max_bytes": MAX_BYTES, "score": 0,
                "verdict": "DO_NOT_SHIP", "findings": [], "servers": 0, "parser": PARSER}
    lines = text.splitlines()[:MAX_LINES]
    clean = [_strip_comment(l) for l in lines]
    full = "\n".join(clean)
    findings = []

    def add(code, sev, line, msg, fix):
        findings.append({"code": code, "severity": sev, "line": line,
                         "message": msg, "fix": fix})

    blocks = _blocks(lines)
    servers = [b for b in blocks if b["kind"] == "server"]
    locations = [b for b in blocks if b["kind"] == "location"]
    if not servers and not re.search(r"(?m)^\s*http\s*\{", full):
        add("NG001", "critical", 0, "No server {} or http {} block found; this does not look like an nginx config.",
            "Pass a full nginx.conf or a site server block.")
    for b in blocks:
        if b.get("unclosed"):
            add("NG002", "critical", b["start"],
                f"Unclosed {b['kind']} block opened here; nginx -t would fail.",
                "Balance the braces and run nginx -t before reload.")

    # Global directives
    if re.search(r"(?m)^\s*user\s+root\s*;", full):
        ln = next(i for i, l in enumerate(clean, 1) if re.match(r"\s*user\s+root\s*;", l))
        add("NG003", "critical", ln, "Worker processes run as root (user root;).",
            "Run workers as an unprivileged user, e.g. user www-data;")
    m = re.search(r"(?m)^\s*server_tokens\s+(on|off)\s*;", full)
    if m and m.group(1) == "on":
        add("NG004", "medium", full[:m.start()].count("\n") + 1,
            "server_tokens on leaks the exact nginx version in errors/headers.",
            "Set server_tokens off; in http {}.")
    elif not m:
        add("NG004", "low", 0, "server_tokens not set; default is on and leaks the nginx version.",
            "Set server_tokens off; in http {} (note: included files are not resolved by this parser).")
    if re.search(r"(?m)^\s*merge_slashes\s+off\s*;", full):
        ln = next(i for i, l in enumerate(clean, 1) if re.search(r"merge_slashes\s+off", l))
        add("NG005", "medium", ln, "merge_slashes off lets //path bypass location matching and ACLs.",
            "Remove merge_slashes off unless a backend truly requires it, and re-check every location ACL.")
    if re.search(r"(?m)^\s*underscores_in_headers\s+on\s*;", full):
        ln = next(i for i, l in enumerate(clean, 1) if re.search(r"underscores_in_headers\s+on", l))
        add("NG006", "low", ln, "underscores_in_headers on can collide with CGI-style env vars upstream.",
            "Leave underscores_in_headers off (default) unless a client requires it.")
    if re.search(r"(?m)^\s*error_log\s+\S+\s+debug\s*;", full):
        ln = next(i for i, l in enumerate(clean, 1) if re.search(r"error_log\s+\S+\s+debug", l))
        add("NG007", "medium", ln, "error_log debug in a served config: huge logs and possible sensitive detail.",
            "Use warn/error in production; enable debug only briefly while troubleshooting.")
    if re.search(r"(?m)^\s*access_log\s+off\s*;", full):
        ln = next(i for i, l in enumerate(clean, 1) if re.search(r"access_log\s+off", l))
        add("NG008", "low", ln, "access_log off removes the audit trail for this scope.",
            "Keep access logging on (sample/rotate if volume is the concern).")

    # Hardcoded secrets anywhere (value never echoed)
    for i, l in enumerate(clean, 1):
        sm = SECRET_RE.search(l)
        if sm and not PLACEHOLDER.match(sm.group(2)):
            add("NG009", "critical", i,
                "Hardcoded credential in config (value redacted, not echoed).",
                "Move it out of the config (env/secret file with 0600 perms) and rotate the exposed value.")

    # TLS globals
    for i, l in enumerate(clean, 1):
        pm = re.search(r"ssl_protocols\s+([^;]+);", l)
        if pm and re.search(r"(?<![\w.])(SSLv2|SSLv3|TLSv1\.1|TLSv1)(?![\d.])", pm.group(1)):
            add("NG010", "high", i,
                f"ssl_protocols enables obsolete protocol(s): {pm.group(1).strip()}.",
                "Use ssl_protocols TLSv1.2 TLSv1.3;")
        cm = re.search(r"ssl_ciphers\s+([^;]+);", l)
        if cm and WEAK_CIPHER.search(cm.group(1)):
            add("NG011", "high", i, "ssl_ciphers list contains weak cipher token(s) (RC4/DES/3DES/MD5/NULL/EXPORT/aNULL/ADH).",
                "Use a modern cipher list, e.g. Mozilla intermediate, and ssl_prefer_server_ciphers on;")
        if re.search(r"ssl_session_tickets\s+on\s*;", l):
            add("NG012", "low", i, "ssl_session_tickets on weakens forward secrecy if ticket keys leak/never rotate.",
                "Set ssl_session_tickets off; or rotate ticket keys frequently.")

    has_ssl_server = False
    seen_listen_name = {}
    for srv in servers:
        body = _body(srv)
        listens = [(ln, raw) for ln, raw in srv["lines"] if re.search(r"^\s*listen\s+", raw)]
        ssl_listen = any(re.search(r"listen\s+[^;]*\bssl\b", raw) for _, raw in listens)
        port443_no_ssl = [(ln, raw) for ln, raw in listens
                          if re.search(r"listen\s+(?:\[::\]:)?443\b", raw) and not re.search(r"\bssl\b", raw)]
        plain80 = any(re.search(r"listen\s+(?:\[::\]:)?80\b", raw) for _, raw in listens)
        name_m = re.search(r"server_name\s+([^;]+);", body)
        sname = name_m.group(1).strip() if name_m else None
        if ssl_listen:
            has_ssl_server = True
        for ln, raw in port443_no_ssl:
            add("NG013", "high", ln, "listen 443 without the ssl parameter serves plaintext on the TLS port.",
                "Use listen 443 ssl; (plus http2 if wanted) and configure certificates.")
        if ssl_listen and not re.search(r"ssl_certificate\s+\S+;", body) \
                and not re.search(r"ssl_certificate\s+\S+;", full.split("server")[0]):
            # certificate may live in http {} / include: only flag if nowhere in text
            if not re.search(r"ssl_certificate\s+\S+;", full):
                add("NG014", "critical", srv["start"],
                    "SSL server has no ssl_certificate anywhere in the supplied text.",
                    "Add ssl_certificate and ssl_certificate_key (or include the file that sets them).")
        if ssl_listen and not re.search(r"ssl_protocols\s+", full):
            add("NG015", "medium", srv["start"], "SSL server but ssl_protocols is not set anywhere in the supplied text.",
                "Set ssl_protocols TLSv1.2 TLSv1.3; in http {} or the server block.")
        if ssl_listen and not re.search(r"strict-transport-security", full, re.I):
            add("NG016", "medium", srv["start"], "HTTPS server sends no Strict-Transport-Security (HSTS) header.",
                "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;")
        if ssl_listen and not re.search(r"ssl_stapling\s+on\s*;", full):
            add("NG017", "low", srv["start"], "OCSP stapling (ssl_stapling on) not enabled for this HTTPS server.",
                "Enable ssl_stapling on; with ssl_stapling_verify on; and a resolver.")
        if plain80 and not ssl_listen:
            redirects = re.search(r"return\s+30[1278]\s+https://", body) or \
                re.search(r"rewrite\s+\S+\s+https://", body)
            serves = re.search(r"^\s*(root|proxy_pass|fastcgi_pass)\s+", body, re.M)
            if serves and not redirects:
                add("NG018", "medium", srv["start"],
                    "Plain-HTTP server serves content with no redirect to HTTPS.",
                    "Redirect port 80 to https:// (return 301 https://$host$request_uri;) or document why HTTP must stay.")
            if re.search(r"auth_basic\s+", body):
                ln, _, _ = _find(srv, r"auth_basic\s+")
                add("NG019", "high", ln, "auth_basic over plain HTTP sends credentials effectively in cleartext.",
                    "Serve basic-auth locations only over HTTPS.")
        if not sname:
            add("NG020", "low", srv["start"], "Server block has no server_name; it becomes a catch-all.",
                "Set an explicit server_name (and a separate default_server that returns 444).")
        elif sname.startswith("*.") or sname == "_":
            add("NG020", "low", srv["start"], f"Wildcard/catch-all server_name ({sname}) can absorb unintended hosts.",
                "Enumerate hostnames; keep a default_server returning 444 for unknown Host.")
        for ln, raw in listens:
            lm = re.search(r"listen\s+(\S+)", raw)
            if lm and sname:
                key = (lm.group(1), sname)
                if key in seen_listen_name:
                    add("NG021", "medium", ln,
                        f"Duplicate listen+server_name ({lm.group(1)} {sname}); nginx ignores the later block with a warning.",
                        "Remove or rename one of the conflicting server blocks.")
                seen_listen_name[key] = ln
        # security headers (only judge servers that serve/proxy content)
        if re.search(r"^\s*(root|proxy_pass|fastcgi_pass)\s+", body, re.M) or ssl_listen:
            missing = [h for h in SEC_HEADERS if h not in full.lower()]
            if missing:
                add("NG022", "low", srv["start"],
                    "Missing security header(s): " + ", ".join(missing) + ".",
                    "Add them with add_header ... always; at server level (mind location inheritance, NG027).")
        if re.search(r"(?:^|[;{])\s*root\s+/\s*;", body, re.M) or re.search(r"(?:^|[;{])\s*root\s+/etc\b", body, re.M):
            ln, _, _ = _find(srv, r"^\s*root\s+/")
            add("NG023", "critical", ln, "Document root is / or under /etc; the whole filesystem may be web-readable.",
                "Point root at a dedicated web directory only.")
        root_var = re.search(r"(?:^|[;{])\s*root\s+(\S*\$[A-Za-z_]+)", body, re.M)
        if root_var:
            ln, _, _ = _find(srv, r"^\s*root\s+\S*\$")
            add("NG024", "high", ln,
                f"Variable in root ({root_var.group(1)}): Host-header driven paths can traverse outside the web root.",
                "Map host to a fixed root with a map {} allowlist, never raw $host in root.")
        if re.search(r"(?:^|[;{])\s*autoindex\s+on\s*;", body, re.M):
            ln, _, _ = _find(srv, r"autoindex\s+on")
            add("NG025", "high", ln, "autoindex on publishes directory listings.",
                "Set autoindex off (default) unless listings are the product.")
        # dotfile protection when serving files
        if re.search(r"^\s*root\s+", body, re.M):
            if not re.search(r"location\s+~\s+\S*\\\.", body):
                add("NG026", "medium", srv["start"],
                    "File-serving server has no dotfile deny location; /.git, /.env style paths may be served.",
                    "Add: location ~ /\\. { deny all; } (allow /.well-known if needed).")
        # slowloris / body size hygiene
        if not re.search(r"client_max_body_size\s+", full):
            add("NG028", "low", srv["start"], "client_max_body_size not set (default 1m may break uploads, or be raised ad hoc later).",
                "Set an explicit client_max_body_size sized to the app.")
        else:
            bm = re.search(r"client_max_body_size\s+(\d+)([kmg]?)\s*;", full, re.I)
            if bm:
                mult = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[bm.group(2).lower()]
                if int(bm.group(1)) * mult > 500 * 1024**2:
                    add("NG028", "medium", srv["start"],
                        f"client_max_body_size {bm.group(1)}{bm.group(2)} is very large; upload DoS surface.",
                        "Cap body size per-location for upload endpoints instead of globally huge.")
        if not re.search(r"limit_req(_zone)?\s+", full):
            add("NG029", "info", srv["start"], "No limit_req rate limiting anywhere in the supplied text.",
                "Consider limit_req_zone + limit_req on login/API locations.")

    for loc in locations:
        body = _body(loc)
        header = loc["header"]
        path = header.split()[-1] if header.split() else ""
        # alias traversal: location without trailing slash + alias with trailing slash (or reverse)
        am = re.search(r"(?:^|[;{])\s*alias\s+(\S+);", body, re.M)
        if am and path.startswith("/"):
            if path.endswith("/") != am.group(1).endswith("/"):
                ln, _, _ = _find(loc, r"alias\s+")
                add("NG030", "high", ln,
                    f"alias trailing-slash mismatch (location {path} vs alias {am.group(1)}): classic path-traversal / file-disclosure pattern.",
                    "Make location and alias both end with / (or neither), then test ../ requests.")
        if am and re.search(r"^[~*]", header):
            ln, _, _ = _find(loc, r"alias\s+")
            add("NG031", "high", ln, "alias inside a regex location behaves unpredictably and can disclose files.",
                "Use root with a plain prefix location, or rewrite explicitly.")
        # php without try_files guard
        if re.search(r"fastcgi_pass\s+", body) and "php" in header:
            if not re.search(r"try_files\s+[^;]*=404", body):
                add("NG032", "high", loc["start"],
                    "PHP location proxies to fastcgi without try_files ... =404; path-info tricks can execute uploaded files as PHP.",
                    "Add try_files $uri =404; and set cgi.fix_pathinfo=0 in php.ini.")
        # SSRF via variable proxy_pass
        pm = re.search(r"proxy_pass\s+https?://\$([A-Za-z_]+)", body)
        if pm:
            ln, _, _ = _find(loc, r"proxy_pass\s+")
            add("NG033", "high", ln,
                f"proxy_pass target is a variable (${pm.group(1)}): request-controlled upstream = SSRF/open-proxy risk.",
                "Proxy to a fixed upstream {} name; if dynamic, allowlist via map {} + resolver.")
        if re.search(r"proxy_pass\s+", body):
            if not re.search(r"proxy_set_header\s+Host\s+", body) and \
                    not re.search(r"proxy_set_header\s+Host\s+", full):
                add("NG034", "low", loc["start"], "proxy_pass without proxy_set_header Host; upstream sees the internal name.",
                    "proxy_set_header Host $host; plus X-Real-IP / X-Forwarded-For / X-Forwarded-Proto.")
            if not re.search(r"proxy_http_version\s+1\.1\s*;", body) and \
                    not re.search(r"proxy_http_version\s+1\.1\s*;", full):
                add("NG035", "info", loc["start"], "proxy_http_version 1.1 not set; upstream keepalive/websockets may break.",
                    "Set proxy_http_version 1.1; and Connection header handling for websockets.")
        # open redirect from user input
        rm = re.search(r"return\s+30[1278]\s+\S*(\$arg_|\$http_referer|\$args)", body)
        if rm:
            ln, _, _ = _find(loc, r"return\s+30")
            add("NG036", "high", ln, "Redirect target built from request input ($arg_*/$http_referer): open-redirect phishing surface.",
                "Redirect to a fixed path or an allowlisted map {} value.")
        # admin-ish location without auth/ACL
        if re.search(r"(admin|wp-admin|phpmyadmin|_status|stub_status|actuator|metrics)", path):
            if not re.search(r"(auth_basic|allow\s+|deny\s+all|auth_request)", body):
                add("NG037", "high", loc["start"],
                    f"Sensitive location {path} has no auth_basic / allow-deny / auth_request.",
                    "Restrict by IP allowlist and/or auth; never expose admin/status publicly.")
        if re.search(r"stub_status", body) and not re.search(r"(allow\s+|deny\s+all)", body):
            add("NG037", "high", loc["start"], "stub_status exposed without an IP allowlist.",
                "allow 127.0.0.1; deny all; on the status location.")
        # DAV write methods without auth
        if re.search(r"dav_methods\s+[^;]*\b(PUT|DELETE|MKCOL)\b", body):
            if not re.search(r"(auth_basic|allow\s+|auth_request)", body):
                ln, _, _ = _find(loc, r"dav_methods")
                add("NG038", "critical", ln, "WebDAV write methods (PUT/DELETE) enabled without authentication.",
                    "Require auth_basic/auth_request and an IP allowlist, or disable DAV writes.")
        # add_header inheritance trap
        if re.search(r"add_header\s+", body) and re.search(r"add_header\s+", full):
            parent_headers = len(re.findall(r"add_header\s+", full)) - len(re.findall(r"add_header\s+", body))
            if parent_headers > 0:
                add("NG027", "medium", loc["start"],
                    "Location defines add_header, which drops ALL parent add_header values for this location (nginx inheritance rule).",
                    "Repeat the security headers inside this location, or move headers to a snippet included everywhere.")
        if re.search(r"(?:^|[;{])\s*if\s*\(", body, re.M):
            ln, _, _ = _find(loc, r"(?:^|[;{])\s*if\s*\(")
            add("NG039", "medium", ln, "if {} inside location: famously unpredictable with proxy_pass/try_files ('if is evil').",
                "Prefer try_files, map {}, or separate locations over if in location.")

    if has_ssl_server and re.search(r"(?m)^\s*gzip\s+on\s*;", full):
        add("NG040", "info", 0, "gzip on alongside HTTPS: BREACH-class compression oracle is possible when secrets reflect in responses.",
            "Keep gzip for static assets; avoid compressing responses that reflect secrets + user input.")

    # de-dupe identical code+line, sort by severity then line
    seen, uniq = set(), []
    for f in findings:
        k = (f["code"], f["line"], f["message"])
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    uniq.sort(key=lambda f: (order[f["severity"]], f["line"]))
    score = max(0, 100 - sum(DEDUCT[f["severity"]] for f in uniq))
    if any(f["code"] == "NG001" for f in uniq):
        score = 0  # unrecognized input must fail closed, not score as near-pass
    if any(f["severity"] == "critical" for f in uniq) or score < 50:
        verdict = "DO_NOT_SHIP"
    elif score >= 90:
        verdict = "SHIP"
    else:
        verdict = "FIX_FIRST"
    return {"score": score, "verdict": verdict, "findings": uniq,
            "servers": len(servers), "locations": len(locations),
            "parser": PARSER,
            "limits": "Heuristic only: includes not resolved, variables not expanded, "
                      "rewrite/if not evaluated. Run nginx -t for syntax truth."}


def check(text):
    r = audit(text)
    return {"score": r["score"], "verdict": r["verdict"],
            "top_findings": r["findings"][:3],
            "findings_total": len(r["findings"]),
            "servers": r.get("servers", 0), "parser": PARSER}
