"""Deterministic docker-compose security audit. Stdlib only, no network, secrets redacted.
Heuristic line parser (not a full YAML parser): stated honestly in every result."""
import re
MAX_BYTES=500000; MAX_LINES=2000
SENSITIVE_PORTS={2375:"Docker daemon",2376:"Docker daemon TLS",5432:"Postgres",3306:"MySQL",6379:"Redis",27017:"MongoDB",9200:"Elasticsearch",11211:"Memcached",5984:"CouchDB"}
SECRET_RE=re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key)\s*[:=]\s*[\"\']?([^\s\"\'#,}]+)")
PLACEHOLDER=re.compile(r"(?i)^(\$\{.*\}|changeme|example|placeholder|xxx+|your[-_].*|\.\.\.|<.*>)$")
DEDUCT={"critical":25,"high":15,"medium":8,"low":3,"info":0}

def _services(lines):
    services={}; in_svc=False; cur=None
    for i,raw in enumerate(lines,1):
        if re.match(r"^services\s*:",raw): in_svc=True; continue
        if in_svc and re.match(r"^[A-Za-z_][\w-]*\s*:",raw): in_svc=False; cur=None
        if not in_svc: continue
        m=re.match(r"^  ([A-Za-z0-9_.-]+)\s*:\s*$",raw)
        if m:
            cur=m.group(1); services[cur]={"line":i,"lines":[]}; continue
        if cur: services[cur]["lines"].append((i,raw))
    return services

def audit(text):
    if not isinstance(text,str) or not text.strip():
        return {"error":"empty_input","score":0,"verdict":"DO_NOT_SHIP","findings":[{"code":"DC001","severity":"critical","line":0,"message":"Empty compose text.","fix":"Pass the full docker-compose YAML."}],"services":[],"parser":"heuristic-line-parser-not-full-yaml"}
    if len(text.encode())>MAX_BYTES:
        return {"error":"input_too_large","max_bytes":MAX_BYTES,"score":0,"verdict":"DO_NOT_SHIP","findings":[],"services":[]}
    lines=text.splitlines()[:MAX_LINES]
    findings=[]
    def add(code,sev,line,msg,fix,svc=None):
        f={"code":code,"severity":sev,"line":line,"message":msg,"fix":fix}
        if svc: f["service"]=svc
        findings.append(f)
    services=_services(lines)
    if not services:
        add("DC001","critical",0,"No services: block with named services found.","Add a top-level services: mapping.")
    host_ports={}
    for name,svc in services.items():
        body="\n".join(r for _,r in svc["lines"])
        def find(pat):
            for ln,raw in svc["lines"]:
                if re.search(pat,raw): return ln,raw
            return None,None
        ln,raw=find(r"^\s+image\s*:\s*(\S+)")
        if ln:
            img=re.search(r"image\s*:\s*[\"\']?([^\"\'\s]+)",raw).group(1)
            tail=img.rsplit("/",1)[-1]
            if "@sha256:" not in img and (":" not in tail or tail.rsplit(":",1)[-1] in ("latest","")):
                add("DC002","high",ln,f"Image {img} is untagged or :latest; deploys are not reproducible.","Pin an explicit version tag or digest.",name)
        elif not re.search(r"^\s+build\s*:",body,re.M):
            add("DC002","medium",svc["line"],"Service has neither image: nor build:.","Set a pinned image or a build context.",name)
        ln,_=find(r"privileged\s*:\s*true")
        if ln: add("DC003","critical",ln,"privileged: true gives the container host-level device access.","Remove privileged; grant only the specific cap_add/device needed.",name)
        ln,_=find(r"network_mode\s*:\s*[\"\']?host")
        if ln: add("DC004","high",ln,"network_mode: host removes network isolation.","Use a bridge network and publish only needed ports.",name)
        ln,_=find(r"(pid|ipc)\s*:\s*[\"\']?host")
        if ln: add("DC005","high",ln,"pid/ipc: host shares host namespaces.","Remove host namespace sharing.",name)
        for ln,raw in svc["lines"]:
            m=re.search(r"-\s*(ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE|DAC_OVERRIDE)\b",raw)
            if m and ("cap_add" in body):
                add("DC006","medium",ln,f"cap_add {m.group(1)} widens container privileges.","Drop the capability or scope it to the minimum.",name)
        for ln,raw in svc["lines"]:
            if "docker.sock" in raw:
                add("DC007","critical",ln,"Docker socket mounted: container can control the host daemon.","Remove the socket mount; use a scoped proxy if unavoidable.",name)
            vm=re.search(r"-\s*[\"\']?(/(?:etc|root|var/run|proc|sys)?)(?::|/)",raw)
            if vm and ("volumes" in body) and vm.group(1) in ("/","/etc","/root","/proc","/sys"):
                add("DC008","high",ln,f"Sensitive host path {vm.group(1)} mounted into the container.","Mount only the specific data directory, read-only where possible.",name)
        for ln,raw in svc["lines"]:
            m=SECRET_RE.search(raw)
            if m and not PLACEHOLDER.match(m.group(2)) and "${" not in m.group(2):
                add("DC009","high",ln,f"Hardcoded {m.group(1)} value in compose (redacted).","Move it to a secret/env file outside version control and rotate it.",name)
        # ports
        in_ports=False
        for ln,raw in svc["lines"]:
            if re.match(r"^\s+ports\s*:",raw): in_ports=True; continue
            if in_ports and re.match(r"^    [A-Za-z_][\w-]*\s*:",raw): in_ports=False
            if not in_ports: continue
            pm=re.search(r"-\s*[\"\']?(?:([0-9.]+):)?(\d+):(\d+)",raw)
            if not pm:
                lm=re.search(r"published\s*:\s*[\"\']?(\d+)",raw)
                tm=re.search(r"target\s*:\s*(\d+)",body)
                if lm and tm:
                    class _M:
                        def __init__(s,h,c): s.h,s.c=h,c
                        def group(s,i): return (None,None,s.h,s.c)[i]
                    pm=_M(lm.group(1),tm.group(1))
                else: continue
            bind,host,cont=pm.group(1),int(pm.group(2)),int(pm.group(3))
            if host>65535 or cont>65535:
                add("DC021","medium",ln,f"Port mapping {host}:{cont} is out of range.","Use ports 1-65535.",name); continue
            if host in host_ports:
                add("DC011","medium",ln,f"Host port {host} also published by {host_ports[host]}.","Give each service a unique host port.",name)
            else: host_ports[host]=name
            if bind not in ("127.0.0.1","::1"):
                if cont in SENSITIVE_PORTS:
                    add("DC010","high",ln,f"{SENSITIVE_PORTS[cont]} port {cont} published on all interfaces.","Bind 127.0.0.1 or keep it on the internal network only.",name)
                else:
                    add("DC010","medium",ln,f"Port {host}:{cont} published on all interfaces.","Bind 127.0.0.1 unless public access is intended.",name)
            if host<1024:
                add("DC019","low",ln,f"Privileged host port {host} published.","Prefer a high host port behind a reverse proxy.",name)
        ln,raw=find(r"^\s+user\s*:\s*[\"\']?(\S+)")
        if ln:
            user=re.search(r"user\s*:\s*[\"\']?([^\"\'\s:]+)",raw).group(1)
            if user in ("root","0"):
                add("DC012","medium",ln,"Service runs explicitly as root.","Set a non-root user.",name)
        else:
            add("DC012","low",svc["line"],"No user: set; container may run as the image default (often root).","Set user: to a non-root uid.",name)
        ln,_=find(r"(curl|wget)[^|]*\|\s*(sh|bash)")
        if ln: add("DC013","high",ln,"command pipes a remote script into a shell.","Bake the script into the image and verify its checksum.",name)
        if not re.search(r"^\s+restart\s*:",body,re.M):
            add("DC014","low",svc["line"],"No restart policy.","Add restart: unless-stopped for long-running services.",name)
        if "healthcheck" not in body:
            add("DC015","low",svc["line"],"No healthcheck; depends_on cannot wait for readiness.","Add a healthcheck with test/interval/retries.",name)
        ln,_=find(r"^\s+container_name\s*:")
        if ln: add("DC016","low",ln,"container_name hardcoded; blocks scaling/replicas.","Drop container_name and let Compose name containers.",name)
        if not re.search(r"read_only\s*:\s*true",body):
            add("DC020","info",svc["line"],"Filesystem is writable (no read_only: true).","Consider read_only: true plus tmpfs for scratch paths.",name)
    score=max(0,100-sum(DEDUCT[f["severity"]] for f in findings)) if services else 0
    verdict="SHIP" if score>=90 else ("FIX_FIRST" if score>=60 else "DO_NOT_SHIP")
    findings.sort(key=lambda f:(-DEDUCT[f["severity"]],f["line"]))
    return {"score":score,"verdict":verdict,"services":sorted(services),"findings":findings,
            "counts":{s:sum(1 for f in findings if f["severity"]==s) for s in DEDUCT},
            "parser":"heuristic-line-parser-not-full-yaml","caps":{"max_bytes":MAX_BYTES,"max_lines":MAX_LINES}}

def check(text):
    r=audit(text)
    if "error" in r: return r
    return {"score":r["score"],"verdict":r["verdict"],"services":r["services"],"top_findings":r["findings"][:3],"counts":r["counts"]}
