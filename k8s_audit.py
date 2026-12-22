# k8s_audit.py - static Kubernetes manifest audit. No network, no cluster, secrets redacted.
# PyYAML used when importable; otherwise a stdlib YAML-subset fallback (below)
# runs, because the hosted runtime installs no dependencies.
import json, re
try:
    import yaml
except Exception:
    yaml = None


# --- Stdlib YAML-subset fallback (used only when PyYAML is absent, e.g. the
# hosted runtime whose build.install is "true": no dependencies are installed
# there, so this module must work with the standard library alone).
# Supports: multi-doc (---), block mappings/sequences, flow mappings/
# sequences, quoted/plain scalars, block scalars (| >), basic anchors/aliases.
# Exotic YAML (tags, complex keys, merge-key semantics beyond a shallow merge)
# may misparse; PyYAML is preferred whenever it is importable.
_ANCHORS = {}

def _scalar(tok):
    tok = tok.strip()
    if tok == "" or tok in ("null", "Null", "NULL", "~"):
        return None
    if tok in ("true", "True", "TRUE"):
        return True
    if tok in ("false", "False", "FALSE"):
        return False
    if len(tok) >= 2 and tok[0] == "'" and tok[-1] == "'":
        return tok[1:-1].replace("''", "'")
    if len(tok) >= 2 and tok[0] == '"' and tok[-1] == '"':
        try:
            return json.loads(tok)
        except Exception:
            return tok[1:-1]
    try:
        return int(tok)
    except ValueError:
        pass
    try:
        return float(tok)
    except ValueError:
        pass
    return tok

def _flow(s, i):
    while i < len(s) and s[i] in " \t":
        i += 1
    if i >= len(s):
        raise ValueError("unexpected end of flow value")
    c = s[i]
    if c == "{":
        out = {}; i += 1
        while True:
            while i < len(s) and s[i] in " \t,":
                i += 1
            if i >= len(s):
                raise ValueError("unclosed flow mapping")
            if s[i] == "}":
                return out, i + 1
            key, i = _flow_key(s, i)
            while i < len(s) and s[i] in " \t":
                i += 1
            if i < len(s) and s[i] == ":":
                i += 1
                val, i = _flow(s, i)
            else:
                val = None
            out[key] = val
    if c == "[":
        out = []; i += 1
        while True:
            while i < len(s) and s[i] in " \t,":
                i += 1
            if i >= len(s):
                raise ValueError("unclosed flow sequence")
            if s[i] == "]":
                return out, i + 1
            val, i = _flow(s, i)
            out.append(val)
    if c in "\"'":
        j = i + 1
        while j < len(s):
            if c == '"' and s[j] == "\\":
                j += 2; continue
            if s[j] == c:
                if c == "'" and j + 1 < len(s) and s[j + 1] == "'":
                    j += 2; continue
                break
            j += 1
        if j >= len(s):
            raise ValueError("unclosed quoted scalar")
        return _scalar(s[i:j + 1]), j + 1
    j = i
    while j < len(s) and s[j] not in ",}]":
        j += 1
    tok = s[i:j].strip()
    if tok.startswith("*"):
        return _ANCHORS.get(tok[1:], tok), j
    return _scalar(tok), j

def _flow_key(s, i):
    if s[i] in "\"'":
        return _flow(s, i)
    j = i
    while j < len(s) and s[j] not in ":,}":
        j += 1
    return s[i:j].strip(), j

def _balanced(s):
    depth = 0; q = None
    for ch in s:
        if q:
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
    return depth <= 0 and q is None

def _value(tok):
    tok = tok.strip()
    m = re.match(r"^&(\S+)\s+(.*)$", tok, re.S)
    anchor = None
    if m:
        anchor, tok = m.group(1), m.group(2).strip()
    if tok.startswith("*") and " " not in tok:
        val = _ANCHORS.get(tok[1:], tok)
    elif tok[:1] in ("{", "["):
        val, _ = _flow(tok, 0)
    else:
        val = _scalar(tok)
    if anchor:
        _ANCHORS[anchor] = val
    return val

def _split_key(content):
    # returns (key, rest) for "key: rest" / "key:" else None
    if content[:1] in ("{", "["):
        return None
    depth = 0; q = None
    for idx, ch in enumerate(content):
        if q:
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == ":" and depth == 0:
            if idx + 1 == len(content) or content[idx + 1] in " \t":
                key = content[:idx].strip()
                if key:
                    return _scalar(key) if key[:1] in "\"'" else key, content[idx + 1:].strip()
    return None

def _block(lines, i, indent):
    # lines: list of (indent, content); returns (obj, next_i)
    if i >= len(lines):
        return None, i
    ind, content = lines[i]
    if ind < indent:
        return None, i
    if content == "-" or content.startswith("- "):
        out = []
        while i < len(lines) and lines[i][0] == indent and (lines[i][1] == "-" or lines[i][1].startswith("- ")):
            rest = lines[i][1][1:].strip()
            item_indent = indent + 2
            if rest == "":
                i += 1
                if i < len(lines) and lines[i][0] > indent:
                    val, i = _block(lines, i, lines[i][0])
                else:
                    val = None
                out.append(val)
            elif _split_key(rest) is not None:
                # inline first key of a mapping; reframe as block at item_indent
                lines[i] = (item_indent, rest)
                val, i = _block(lines, i, item_indent)
                out.append(val)
            else:
                # scalar / flow item, possibly multi-line flow
                while not _balanced(rest) and i + 1 < len(lines):
                    i += 1; rest += " " + lines[i][1]
                out.append(_value(rest)); i += 1
        return out, i
    if _split_key(content) is not None:
        out = {}
        while i < len(lines) and lines[i][0] == indent and _split_key(lines[i][1]) is not None:
            key, rest = _split_key(lines[i][1])
            i += 1
            if rest in ("|", ">", "|-", ">-", "|+", ">+"):
                parts = []
                while i < len(lines) and lines[i][0] > indent:
                    parts.append(lines[i][1]); i += 1
                val = ("\n" if rest[0] == "|" else " ").join(parts)
            elif rest == "":
                if i < len(lines) and lines[i][0] > indent:
                    val, i = _block(lines, i, lines[i][0])
                elif i < len(lines) and lines[i][0] == indent and (lines[i][1] == "-" or lines[i][1].startswith("- ")):
                    val, i = _block(lines, i, indent)
                else:
                    val = None
            else:
                while not _balanced(rest) and i < len(lines) and lines[i][0] > indent:
                    rest += " " + lines[i][1]; i += 1
                if not _balanced(rest):
                    raise ValueError("unclosed flow value for key " + str(key))
                anchor = re.match(r"^&(\S+)$", rest)
                if anchor and i < len(lines) and lines[i][0] > indent:
                    val, i = _block(lines, i, lines[i][0])
                    _ANCHORS[anchor.group(1)] = val
                else:
                    val = _value(rest)
            if key == "<<" and isinstance(val, dict):
                for k2, v2 in val.items():
                    out.setdefault(k2, v2)
            else:
                out[key] = val
        return out, i
    # plain scalar block (single line)
    return _value(content), i + 1

def _fallback_load_all(text):
    _ANCHORS.clear()
    docs_raw = [[]]
    for raw in text.splitlines():
        if re.match(r"^---(\s|$)", raw) or re.match(r"^\.\.\.(\s|$)", raw):
            docs_raw.append([]); continue
        if raw.strip() == "" or raw.lstrip().startswith("#"):
            continue
        stripped = raw.lstrip(" ")
        indent = len(raw) - len(stripped)
        docs_raw[-1].append((indent, stripped.rstrip()))
    docs = []
    for lines in docs_raw:
        if not lines:
            continue
        obj, nxt = _block(lines, 0, lines[0][0])
        if nxt < len(lines):
            raise ValueError("unexpected indentation near: " + lines[nxt][1][:80])
        docs.append(obj)
    return docs

MAX_BYTES = 500_000
MAX_DOCS = 100
WEIGHTS = {"critical": 25, "high": 12, "medium": 6, "low": 2}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
WORKLOADS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod"}
SECRET_NAME = re.compile(r"(password|passwd|secret|token|api[_-]?key|private[_-]?key|credential)", re.I)
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "DAC_OVERRIDE"}

def _finding(findings, fid, sev, resource, message, fix):
    findings.append({"id": fid, "severity": sev, "resource": resource, "message": message, "fix": fix})

def _pod_spec(doc):
    kind = doc.get("kind")
    spec = doc.get("spec") or {}
    if kind == "Pod":
        return spec, (doc.get("metadata") or {}).get("labels") or {}
    if kind == "CronJob":
        tmpl = ((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}
    else:
        tmpl = spec.get("template") or {}
    return tmpl.get("spec") or {}, (tmpl.get("metadata") or {}).get("labels") or {}

def _audit_container(findings, ref, c, kind, pod_sc):
    name = c.get("name") or "unnamed"
    cref = ref + "/" + str(name)
    image = c.get("image") or ""
    if not image:
        _finding(findings, "image_missing", "high", cref, "Container has no image.", "Set a pinned image reference.")
    else:
        tail = image.rsplit("/", 1)[-1]
        if "@sha256:" in image:
            pass
        elif ":" not in tail:
            _finding(findings, "image_untagged", "medium", cref, "Image " + image + " has no tag (implicit :latest).", "Pin an explicit version tag or digest.")
        elif tail.rsplit(":", 1)[-1] in ("latest", "main", "master", "edge", "stable"):
            _finding(findings, "image_mutable_tag", "medium", cref, "Image " + image + " uses a mutable tag.", "Pin an immutable version tag or digest.")
        else:
            _finding(findings, "image_no_digest", "low", cref, "Image " + image + " is tag-pinned but not digest-pinned.", "Consider pinning by sha256 digest for reproducibility.")
    res = c.get("resources") or {}
    limits = res.get("limits") or {}
    requests = res.get("requests") or {}
    if not limits.get("cpu") or not limits.get("memory"):
        _finding(findings, "limits_missing", "medium", cref, "Container lacks cpu/memory limits.", "Set resources.limits cpu and memory.")
    if not requests.get("cpu") or not requests.get("memory"):
        _finding(findings, "requests_missing", "medium", cref, "Container lacks cpu/memory requests.", "Set resources.requests cpu and memory.")
    if kind not in ("Job", "CronJob"):
        if not c.get("livenessProbe"):
            _finding(findings, "liveness_missing", "low", cref, "No livenessProbe.", "Add a liveness probe.")
        if not c.get("readinessProbe"):
            _finding(findings, "readiness_missing", "medium", cref, "No readinessProbe; traffic may hit unready pods.", "Add a readiness probe.")
    sc = c.get("securityContext") or {}
    if sc.get("privileged") is True:
        _finding(findings, "privileged", "critical", cref, "Container runs privileged (full host device access).", "Remove privileged: true.")
    ape = sc.get("allowPrivilegeEscalation")
    if ape is True:
        _finding(findings, "privilege_escalation", "high", cref, "allowPrivilegeEscalation is true.", "Set allowPrivilegeEscalation: false.")
    elif ape is not False:
        _finding(findings, "privilege_escalation_unset", "medium", cref, "allowPrivilegeEscalation is not explicitly false.", "Set allowPrivilegeEscalation: false.")
    run_as = sc.get("runAsUser", pod_sc.get("runAsUser"))
    if run_as == 0:
        _finding(findings, "run_as_root", "critical", cref, "Container runs as root (runAsUser: 0).", "Run as a non-root UID.")
    elif sc.get("runAsNonRoot") is not True and pod_sc.get("runAsNonRoot") is not True:
        _finding(findings, "run_as_nonroot_unset", "medium", cref, "runAsNonRoot is not set true.", "Set runAsNonRoot: true (pod or container).")
    if sc.get("readOnlyRootFilesystem") is not True:
        _finding(findings, "writable_rootfs", "low", cref, "Root filesystem is writable.", "Set readOnlyRootFilesystem: true and mount writable dirs explicitly.")
    caps = sc.get("capabilities") or {}
    added = set(caps.get("add") or [])
    bad = added & DANGEROUS_CAPS
    if bad:
        _finding(findings, "dangerous_capabilities", "critical" if "ALL" in bad or "SYS_ADMIN" in bad else "high", cref, "Dangerous capabilities added: " + ", ".join(sorted(bad)) + ".", "Drop dangerous capabilities; add only what is proven necessary.")
    dropped = set(caps.get("drop") or [])
    if "ALL" not in dropped:
        _finding(findings, "capabilities_not_dropped", "low", cref, "capabilities.drop does not include ALL.", "Drop ALL capabilities, then add back the minimum.")
    if not (sc.get("seccompProfile") or pod_sc.get("seccompProfile")):
        _finding(findings, "seccomp_unset", "low", cref, "No seccompProfile (RuntimeDefault not set).", "Set seccompProfile type: RuntimeDefault.")
    for env in c.get("env") or []:
        if not isinstance(env, dict):
            continue
        ename = str(env.get("name") or "")
        if SECRET_NAME.search(ename) and env.get("value"):
            _finding(findings, "secret_env_literal", "critical", cref, "Env var " + ename + " holds a literal secret value in the manifest (value redacted).", "Move it to a Secret and reference it with valueFrom.secretKeyRef.")
    for p in c.get("ports") or []:
        if isinstance(p, dict) and p.get("hostPort"):
            _finding(findings, "host_port", "high", cref, "hostPort " + str(p.get("hostPort")) + " binds directly on the node.", "Use a Service instead of hostPort.")

def audit(manifest_text):
    if not isinstance(manifest_text, str) or not manifest_text.strip():
        return {"error": "empty_input", "score": 0, "verdict": "DO_NOT_SHIP", "findings": []}
    if len(manifest_text.encode("utf-8", "ignore")) > MAX_BYTES:
        return {"error": "input_too_large", "max_bytes": MAX_BYTES, "score": 0, "verdict": "DO_NOT_SHIP", "findings": []}
    findings = []
    try:
        raw_docs = yaml.safe_load_all(manifest_text) if yaml is not None else _fallback_load_all(manifest_text)
        docs = [d for d in raw_docs if isinstance(d, dict)]
    except Exception as e:
        _finding(findings, "yaml_parse_error", "critical", "manifest", "YAML does not parse: " + str(e).splitlines()[0][:200], "Fix YAML syntax; render Helm/Kustomize before auditing.")
        return _result(findings, {}, 0, force_zero=True)
    if not docs:
        _finding(findings, "no_resources", "critical", "manifest", "No Kubernetes resources found in input.", "Submit rendered YAML manifests with kind/apiVersion.")
        return _result(findings, {}, 0, force_zero=True)
    if len(docs) > MAX_DOCS:
        _finding(findings, "too_many_docs", "medium", "manifest", str(len(docs)) + " documents exceed cap " + str(MAX_DOCS) + "; extras ignored.", "Split the bundle.")
        docs = docs[:MAX_DOCS]
    kinds = {}
    pod_label_sets = []
    service_names = set()
    has_network_policy = False
    has_workload = False
    for doc in docs:
        kind = doc.get("kind") or "Unknown"
        kinds[kind] = kinds.get(kind, 0) + 1
        meta = doc.get("metadata") or {}
        name = meta.get("name") or "unnamed"
        ref = kind + "/" + str(name)
        ns = meta.get("namespace")
        if kind not in ("Namespace", "ClusterRole", "ClusterRoleBinding", "PersistentVolume", "StorageClass", "CustomResourceDefinition"):
            if not ns:
                _finding(findings, "namespace_missing", "low", ref, "No namespace set (lands in the apply-time default).", "Set an explicit namespace.")
            elif ns == "default":
                _finding(findings, "namespace_default", "medium", ref, "Resource is in the default namespace.", "Use a dedicated namespace.")
        if kind == "NetworkPolicy":
            has_network_policy = True
        if kind == "Service":
            service_names.add(str(name))
            spec = doc.get("spec") or {}
            stype = spec.get("type") or "ClusterIP"
            if stype in ("LoadBalancer", "NodePort"):
                _finding(findings, "service_exposed", "medium", ref, "Service type " + stype + " exposes the workload outside the cluster.", "Confirm exposure is intended; prefer ClusterIP behind an Ingress.")
            if not spec.get("selector"):
                _finding(findings, "service_no_selector", "low", ref, "Service has no selector.", "Add a selector matching pod labels (unless manual Endpoints are intended).")
        if kind == "Ingress":
            spec = doc.get("spec") or {}
            if not spec.get("tls"):
                _finding(findings, "ingress_no_tls", "medium", ref, "Ingress has no TLS section.", "Terminate TLS with a cert (e.g. cert-manager).")
            for rule in spec.get("rules") or []:
                if not isinstance(rule, dict):
                    continue
                host = rule.get("host")
                if not host:
                    _finding(findings, "ingress_no_host", "low", ref, "Ingress rule has no host (catch-all).", "Set an explicit host.")
                elif host.startswith("*."):
                    _finding(findings, "ingress_wildcard_host", "medium", ref, "Ingress uses wildcard host " + host + ".", "Confirm wildcard routing is intended.")
        if kind == "Secret":
            if doc.get("stringData"):
                _finding(findings, "secret_stringdata_literal", "high", ref, "Secret carries literal stringData values in the manifest (values redacted).", "Keep secret values out of git; use a secrets manager / sealed secrets.")
            elif doc.get("data"):
                _finding(findings, "secret_data_in_manifest", "medium", ref, "Secret carries data values in the manifest; base64 is not encryption (values redacted).", "Keep secret values out of git; use a secrets manager / sealed secrets.")
        if kind in ("Role", "ClusterRole"):
            for rule in doc.get("rules") or []:
                if not isinstance(rule, dict):
                    continue
                verbs = set(rule.get("verbs") or [])
                resources = set(rule.get("resources") or [])
                groups = set(rule.get("apiGroups") or [])
                if "*" in verbs or "*" in resources or "*" in groups:
                    _finding(findings, "rbac_wildcard", "critical", ref, "RBAC rule uses wildcard verbs/resources/apiGroups.", "Scope RBAC to exact verbs and resources.")
                if "secrets" in resources and verbs & {"get", "list", "watch", "*"}:
                    _finding(findings, "rbac_secrets_read", "high", ref, "RBAC grants reading Secrets.", "Remove secrets access unless proven necessary.")
                if "pods/exec" in resources or "pods/attach" in resources:
                    _finding(findings, "rbac_pod_exec", "high", ref, "RBAC grants pods/exec or pods/attach.", "Remove exec access from workload roles.")
                if verbs & {"escalate", "bind", "impersonate"}:
                    _finding(findings, "rbac_escalation_verbs", "critical", ref, "RBAC grants escalate/bind/impersonate verbs.", "Remove privilege-escalation verbs.")
        if kind in ("RoleBinding", "ClusterRoleBinding"):
            role_ref = doc.get("roleRef") or {}
            if role_ref.get("name") == "cluster-admin":
                _finding(findings, "cluster_admin_binding", "critical", ref, "Binding grants cluster-admin.", "Bind a scoped Role instead of cluster-admin.")
        if kind in WORKLOADS:
            has_workload = True
            spec = doc.get("spec") or {}
            if kind in ("Deployment", "StatefulSet", "ReplicaSet"):
                replicas = spec.get("replicas", 1)
                if replicas == 1:
                    _finding(findings, "single_replica", "medium", ref, "Only 1 replica; a node/pod failure is downtime.", "Run at least 2 replicas for production workloads.")
                elif replicas == 0:
                    _finding(findings, "zero_replicas", "low", ref, "Replicas is 0 (workload scaled off).", "Confirm this is intentional.")
                selector = ((spec.get("selector") or {}).get("matchLabels")) or {}
                _, tmpl_labels = _pod_spec(doc)
                if selector and any(tmpl_labels.get(k) != v for k, v in selector.items()):
                    _finding(findings, "selector_label_mismatch", "high", ref, "spec.selector.matchLabels does not match pod template labels; the workload will not adopt its pods.", "Make selector and template labels identical.")
            if kind == "Job":
                if spec.get("backoffLimit") is None:
                    _finding(findings, "job_no_backoff_limit", "low", ref, "Job has no backoffLimit.", "Set backoffLimit to bound retries.")
                if spec.get("ttlSecondsAfterFinished") is None:
                    _finding(findings, "job_no_ttl", "low", ref, "Job has no ttlSecondsAfterFinished; finished jobs pile up.", "Set ttlSecondsAfterFinished.")
            if kind == "CronJob":
                sched = str(spec.get("schedule") or "")
                if not re.match(r"^(@(hourly|daily|weekly|monthly|yearly|annually|reboot)|[\d\*/,\- ]+)$", sched):
                    _finding(findings, "cronjob_schedule_suspect", "medium", ref, "CronJob schedule looks invalid: " + sched[:60], "Use a valid 5-field cron expression.")
                if not spec.get("concurrencyPolicy"):
                    _finding(findings, "cronjob_no_concurrency_policy", "low", ref, "CronJob has no concurrencyPolicy (default Allow).", "Set concurrencyPolicy: Forbid unless overlap is safe.")
            pod_spec, pod_labels = _pod_spec(doc)
            if pod_labels:
                pod_label_sets.append(pod_labels)
            if pod_spec.get("hostNetwork"):
                _finding(findings, "host_network", "critical", ref, "hostNetwork: true shares the node network namespace.", "Remove hostNetwork.")
            if pod_spec.get("hostPID") or pod_spec.get("hostIPC"):
                _finding(findings, "host_pid_ipc", "high", ref, "hostPID/hostIPC shares node process/IPC namespaces.", "Remove hostPID/hostIPC.")
            sa = pod_spec.get("serviceAccountName")
            if sa == "default":
                _finding(findings, "default_service_account", "medium", ref, "Pod uses the default ServiceAccount.", "Use a dedicated least-privilege ServiceAccount.")
            if pod_spec.get("automountServiceAccountToken") is not False:
                _finding(findings, "sa_token_automount", "low", ref, "ServiceAccount token is automounted (not explicitly false).", "Set automountServiceAccountToken: false unless the app calls the k8s API.")
            for vol in pod_spec.get("volumes") or []:
                if isinstance(vol, dict) and vol.get("hostPath"):
                    _finding(findings, "hostpath_volume", "critical", ref, "hostPath volume mounts node filesystem into the pod.", "Replace hostPath with a PVC/ConfigMap/Secret volume.")
            pod_sc = pod_spec.get("securityContext") or {}
            containers = pod_spec.get("containers") or []
            if not containers:
                _finding(findings, "no_containers", "high", ref, "Workload pod spec has no containers.", "Add at least one container.")
            for c in containers:
                if isinstance(c, dict):
                    _audit_container(findings, ref, c, kind, pod_sc)
            for c in pod_spec.get("initContainers") or []:
                if isinstance(c, dict) and (c.get("securityContext") or {}).get("privileged") is True:
                    _finding(findings, "privileged_init", "critical", ref + "/" + str(c.get("name") or "init"), "Init container runs privileged.", "Remove privileged: true from init containers.")
    # cross-resource: service selectors vs pod labels in bundle
    for doc in docs:
        if doc.get("kind") == "Service":
            sel = (doc.get("spec") or {}).get("selector") or {}
            if sel and pod_label_sets and not any(all(pl.get(k) == v for k, v in sel.items()) for pl in pod_label_sets):
                _finding(findings, "service_selector_no_match", "high", "Service/" + str((doc.get("metadata") or {}).get("name") or "unnamed"), "Service selector matches no pod template labels in this bundle.", "Fix selector or pod labels; traffic will black-hole.")
        if doc.get("kind") == "Ingress" and service_names:
            spec = doc.get("spec") or {}
            backends = []
            db = ((spec.get("defaultBackend") or {}).get("service") or {}).get("name")
            if db:
                backends.append(db)
            for rule in spec.get("rules") or []:
                for path in (((rule or {}).get("http") or {}).get("paths")) or []:
                    bn = (((path or {}).get("backend") or {}).get("service") or {}).get("name")
                    if bn:
                        backends.append(bn)
            for bn in backends:
                if bn not in service_names:
                    _finding(findings, "ingress_backend_missing", "high", "Ingress/" + str((doc.get("metadata") or {}).get("name") or "unnamed"), "Ingress backend Service " + str(bn) + " is not in this bundle.", "Add the Service or fix the backend name.")
    if has_workload and not has_network_policy:
        _finding(findings, "no_network_policy", "low", "bundle", "No NetworkPolicy in bundle; pod traffic is unrestricted by default.", "Add a default-deny NetworkPolicy plus explicit allows.")
    return _result(findings, kinds, len(docs))

def _result(findings, kinds, doc_count, force_zero=False):
    findings = sorted(findings, key=lambda f: SEV_ORDER[f["severity"]])
    score = 0 if force_zero else max(0, 100 - sum(WEIGHTS[f["severity"]] for f in findings))
    verdict = "SHIP" if score >= 85 else ("FIX_FIRST" if score >= 60 else "DO_NOT_SHIP")
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in WEIGHTS}
    return {"score": score, "verdict": verdict, "documents": doc_count, "resources_by_kind": kinds,
            "finding_counts": counts, "findings": findings,
            "limitations": ["Static manifest analysis only; no cluster admission, no image CVE scan.",
                            "Helm/Kustomize templates must be rendered to YAML before auditing.",
                            "Cross-resource checks cover only the submitted bundle.",
                            "Secret values are never echoed; findings reference names only.",
                            "Without PyYAML a built-in YAML-subset parser runs (block+flow styles); exotic YAML may misparse."]}

def check(manifest_text):
    r = audit(manifest_text)
    if "error" in r:
        return r
    return {"score": r["score"], "verdict": r["verdict"], "documents": r["documents"],
            "finding_counts": r["finding_counts"], "top_findings": r["findings"][:3]}
