"""Deterministic Dockerfile audit: security + cache + hygiene findings with line numbers.
Stdlib only, no network. Secret values are never echoed back."""
import re
MAX_BYTES=500000; MAX_LINES=2000
SECRET_NAME=re.compile(r"(PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY)",re.I)
def _parse(text):
    lines=text.splitlines()[:MAX_LINES]; out=[]; buf=""; start=0
    for i,raw in enumerate(lines,1):
        s=raw.strip()
        if not buf and (not s or s.startswith("#")): continue
        if not buf: start=i
        if s.endswith("\\"): buf+=s[:-1]+" "; continue
        buf+=s; out.append((start,buf)); buf=""
    if buf: out.append((start,buf))
    parsed=[]
    for ln,line in out:
        m=re.match(r"([A-Za-z]+)\s+(.*)$",line)
        if m: parsed.append({"line":ln,"instr":m.group(1).upper(),"rest":m.group(2).strip()})
    return parsed
def audit(text):
    if not isinstance(text,str) or not text.strip(): return {"error":"dockerfile_text_required","score":0,"verdict":"DO_NOT_SHIP","findings":[]}
    if len(text.encode())>MAX_BYTES: return {"error":"too_large","max_bytes":MAX_BYTES}
    ins=_parse(text); f=[]
    def add(code,sev,line,msg,fix): f.append({"code":code,"severity":sev,"line":line,"message":msg,"fix":fix})
    stages=[]; stage_names=set()
    for x in ins:
        if x["instr"]=="FROM":
            parts=x["rest"].split(); img=parts[0] if parts else ""
            name=None
            if len(parts)>=3 and parts[1].upper()=="AS": name=parts[2].lower(); stage_names.add(name)
            stages.append({"line":x["line"],"image":img,"name":name,"items":[]})
        elif stages: stages[-1]["items"].append(x)
    if not stages:
        add("DF001","error",1,"No FROM instruction found","Start with a pinned base image, e.g. FROM python:3.12-slim")
    for st in stages:
        img=st["image"]
        if img.lower() in ("scratch",) or img.lower() in stage_names or "$" in img: pass
        elif "@sha256:" in img: pass
        elif ":" not in img.rsplit("/",1)[-1]: add("DF002","error",st["line"],f"Base image '{img}' has no tag (implicit latest)","Pin a version tag or digest")
        elif img.rsplit(":",1)[-1].lower()=="latest": add("DF002","error",st["line"],f"Base image '{img}' uses latest","Pin a version tag or digest")
    if stages:
        final=stages[-1]; users=[x for x in final["items"] if x["instr"]=="USER"]
        if not users: add("DF003","error",final["line"],"Final stage sets no USER; container runs as root","Add a non-root USER before CMD")
        elif users[-1]["rest"].split(":")[0] in ("root","0"): add("DF003","error",users[-1]["line"],"Final USER is root","Switch to a non-root user")
        if not any(x["instr"]=="WORKDIR" for x in final["items"]): add("DF012","warning",final["line"],"Final stage has no WORKDIR","Set WORKDIR explicitly")
        if not any(x["instr"]=="HEALTHCHECK" for x in final["items"]): add("DF011","info",final["line"],"No HEALTHCHECK in final stage","Add HEALTHCHECK for orchestrators")
    copy_all_line=None; install_line=None
    for x in ins:
        r=x["rest"]; low=r.lower()
        if x["instr"]=="RUN":
            if re.search(r"(curl|wget)[^|]*\|\s*(sudo\s+)?(sh|bash)",low): add("DF004","error",x["line"],"Remote script piped into a shell","Download, verify checksum, then run")
            if "apt-get install" in low and "--no-install-recommends" not in low: add("DF007","warning",x["line"],"apt-get install without --no-install-recommends","Add --no-install-recommends")
            if "apt-get install" in low and "rm -rf /var/lib/apt/lists" not in low: add("DF008","warning",x["line"],"apt lists not cleaned in same layer","Append rm -rf /var/lib/apt/lists/*")
            if re.search(r"pip3?\s+install",low) and "--no-cache-dir" not in low: add("DF013","warning",x["line"],"pip install caches wheels in layer","Add --no-cache-dir")
            if re.search(r"\bnpm\s+install\b",low): add("DF013","warning",x["line"],"npm install instead of npm ci","Use npm ci with a lockfile")
            if re.search(r"\bsudo\b",low): add("DF014","warning",x["line"],"sudo used in RUN","Run as the right user instead")
            if "chmod 777" in low or "chmod -r 777" in low: add("DF015","error",x["line"],"chmod 777 grants world-writable access","Use least-privilege permissions")
            if re.search(r"(pip3?\s+install|npm\s+(ci|install)|yarn\s+install|bundle\s+install|go\s+mod\s+download)",low) and install_line is None: install_line=x["line"]
        if x["instr"]=="ADD":
            src=r.split()[0] if r.split() else ""
            if not re.match(r"https?://",src) and not re.search(r"\.(tar|tgz|tar\.gz|tar\.xz|tar\.bz2)$",src):
                add("DF005","warning",x["line"],"ADD used for a local file","Use COPY for local files")
        if x["instr"] in ("ENV","ARG"):
            for tok in r.split():
                if "=" in tok:
                    k,v=tok.split("=",1)
                    if SECRET_NAME.search(k) and v and not v.startswith("$"):
                        add("DF006","error",x["line"],f"Secret-like {x['instr']} {k} has a baked-in value (value redacted)","Use build secrets / runtime env, never bake in")
        if x["instr"]=="COPY" and re.match(r"(\./?|\.)\s+(\./?|\.)\s*$",r) and copy_all_line is None: copy_all_line=x["line"]
        if x["instr"] in ("CMD","ENTRYPOINT") and not r.startswith("["):
            add("DF010","warning",x["line"],f"{x['instr']} in shell form; signals may not reach the app","Use exec (JSON array) form")
        if x["instr"]=="MAINTAINER": add("DF016","info",x["line"],"MAINTAINER is deprecated","Use LABEL org.opencontainers.image.authors")
        if x["instr"]=="EXPOSE":
            for p in r.split():
                num=p.split("/")[0]
                if not num.isdigit() or not (1<=int(num)<=65535): add("DF017","error",x["line"],f"Invalid EXPOSE port '{p}'","Expose a port in 1-65535")
    if copy_all_line and install_line and copy_all_line<install_line:
        add("DF009","warning",copy_all_line,"Whole context copied before dependency install; every source change busts the install cache","Copy manifests, install, then copy source")
    runs=sum(1 for x in ins if x["instr"]=="RUN")
    if runs>15: add("DF018","info",ins[-1]["line"] if ins else 1,f"{runs} RUN layers","Combine related RUN steps")
    ded={"error":15,"warning":6,"info":2}
    score=max(0,100-sum(ded[x["severity"]] for x in f)) if stages else 0
    verdict="SHIP" if score>=85 else ("FIX_FIRST" if score>=60 else "DO_NOT_SHIP")
    counts={s:sum(1 for x in f if x["severity"]==s) for s in ded}
    return {"score":score,"verdict":verdict,"stages":len(stages),"instructions":len(ins),
            "counts":counts,"findings":sorted(f,key=lambda x:(x["line"],x["code"]))}
def check(text):
    r=audit(text)
    if "error" in r: return r
    return {"score":r["score"],"verdict":r["verdict"],"counts":r["counts"],
            "top_findings":r["findings"][:3]}
