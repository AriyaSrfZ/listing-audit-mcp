# Static Terraform/HCL audit. Heuristic block parser, no cloud calls, secrets redacted.
import re
MAX=500_000
SEV={"critical":25,"high":15,"medium":8,"low":3,"info":1}
SENSITIVE_PORTS={22:"SSH",3389:"RDP",5432:"PostgreSQL",3306:"MySQL",6379:"Redis",27017:"MongoDB",9200:"Elasticsearch",11211:"Memcached",2375:"Docker",6443:"k8s API"}
def _blocks(text):
    # top-level blocks: kind "label" "label" { ... } with brace counting, string/comment aware-ish
    out=[]; i=0; n=len(text)
    pat=re.compile(r'(?m)^[ \t]*(resource|data|module|provider|variable|output|terraform|locals)\b([^{]*)\{')
    for m in pat.finditer(text):
        depth=1; j=m.end(); in_str=False; esc=False
        while j<n and depth:
            c=text[j]
            if in_str:
                if esc: esc=False
                elif c=="\\": esc=True
                elif c=='"': in_str=False
            else:
                if c=='"': in_str=True
                elif c=="{": depth+=1
                elif c=="}": depth-=1
            j+=1
        labels=re.findall(r'"([^"]*)"',m.group(2))
        out.append({"kind":m.group(1),"labels":labels,"body":text[m.end():j-1],
                    "line":text.count("\n",0,m.start())+1,"raw":text[m.start():j]})
    return out
def _attr(body,name):
    m=re.search(r'(?<![\w.-])'+re.escape(name)+r'[ \t]*=[ \t]*("[^"]*"|[^\s,}]+)',body)
    return m.group(1).strip() if m else None
def _has(body,pat): return re.search(pat,body,re.I|re.S) is not None
def audit(text):
    if not isinstance(text,str) or not text.strip():
        return {"error":"empty_input","score":0,"verdict":"DO_NOT_SHIP","findings":[]}
    if len(text)>MAX:
        return {"error":"input_too_large","max_bytes":MAX,"score":0,"verdict":"DO_NOT_SHIP","findings":[]}
    blocks=_blocks(text); findings=[]
    if not blocks:
        return {"error":"unrecognized_input","score":0,"verdict":"DO_NOT_SHIP","blocks_parsed":0,"resources":0,
                "findings":[{"severity":"critical","rule":"no_hcl_blocks","message":"No Terraform/HCL blocks (resource/data/module/provider/terraform) found; input not recognized.","fix":"Pass .tf file contents with top-level blocks.","line":0,"resource":None}]}
    def add(sev,rule,msg,fix,line=None,resource=None):
        findings.append({"severity":sev,"rule":rule,"message":msg,"fix":fix,"line":line,"resource":resource})
    types=[b["labels"][0] for b in blocks if b["kind"]=="resource" and b["labels"]]
    # global secret patterns (value never echoed)
    for m in re.finditer(r'AKIA[0-9A-Z]{16}',text):
        add("critical","hardcoded_aws_key","Hardcoded AWS access key ID in config (redacted).","Remove, rotate the key, use IAM roles / env / secret manager.",text.count("\n",0,m.start())+1)
    if _has(text,r'-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----'):
        add("critical","hardcoded_private_key","Private key material embedded in config (redacted).","Remove and rotate; load from a secret manager.")
    for b in blocks:
        body,line=b["body"],b["line"]
        label=".".join(b["labels"]) or b["kind"]
        res=label if b["kind"] in("resource","data","module") else None
        # literal secrets in any block
        for attr in ("password","secret_key","access_key","client_secret","private_key","api_key","token"):
            v=_attr(body,attr)
            if v and v.startswith('"') and len(v.strip('"'))>=4 and "${" not in v:
                add("critical","hardcoded_secret",f"Literal {attr} value in {label} (redacted).","Use a sensitive variable / secret manager; rotate the exposed value.",line,res)
        if _has(body,r'\b(curl|wget)\b[^"\n]*\|\s*(sudo\s+)?(ba)?sh\b'):
            add("high","curl_pipe_shell",f"curl|sh pattern in {label}.","Download, verify checksum/signature, then execute a pinned artifact.",line,res)
        if _has(body,r'\b(skip_tls_verify|insecure_skip_verify|insecure)\s*=\s*true'):
            add("high","tls_verify_disabled",f"TLS verification disabled in {label}.","Remove insecure flag; fix the CA chain instead.",line,res)
        if b["kind"]=="variable" and b["labels"] and re.search(r'pass|secret|token|key',b["labels"][0],re.I):
            if not _has(body,r'sensitive\s*=\s*true'):
                add("medium","variable_not_sensitive",f"Secret-like variable {b['labels'][0]} is not sensitive=true.","Add sensitive = true and never give it a literal default.",line)
            d=_attr(body,"default")
            if d and d.startswith('"') and len(d.strip('"'))>=4:
                add("critical","variable_secret_default",f"Secret-like variable {b['labels'][0]} has a literal default (redacted).","Remove default; inject at apply time / secret manager.",line)
        if b["kind"]=="output" and _has(body,r'password|secret|token|private_key') and not _has(body,r'sensitive\s*=\s*true'):
            add("medium","output_not_sensitive",f"Output {label} exposes a secret-like value without sensitive=true.","Add sensitive = true.",line)
        if b["kind"]=="module":
            src=(_attr(body,"source") or "").strip('"')
            if ("git::" in src or src.startswith("git@") or "github.com" in src):
                ref=re.search(r'[?&]ref=([^"&]+)',src)
                if not ref: add("medium","module_unpinned",f"Git module {label} has no ?ref= pin.","Pin ?ref= to a full commit SHA.",line,res)
                elif ref.group(1) in("main","master","HEAD"): add("medium","module_branch_ref",f"Git module {label} pinned to moving ref {ref.group(1)}.","Pin ?ref= to a full commit SHA or immutable tag.",line,res)
            elif src and not src.startswith(("./","../","/")) and _attr(body,"version") is None:
                add("medium","module_no_version",f"Registry module {label} has no version constraint.","Add an exact/pessimistic version constraint.",line,res)
        if b["kind"]=="terraform":
            if not _has(body,r'required_version'):
                add("low","no_required_version","terraform block has no required_version.","Pin required_version for reproducible applies.",line)
            if _has(body,r'backend\s+"local"'):
                add("medium","local_backend","Local state backend: state may hold secrets unencrypted on disk.","Use a remote encrypted, locked backend.",line)
            if _has(body,r'backend\s+"s3"') and not _has(body,r'encrypt\s*=\s*true'):
                add("medium","backend_not_encrypted","S3 backend without encrypt = true.","Set encrypt = true and a lock table / use_lockfile.",line)
        if b["kind"]!="resource" or not b["labels"]: continue
        t=b["labels"][0]
        if t in("aws_security_group","aws_security_group_rule","aws_vpc_security_group_ingress_rule","google_compute_firewall","azurerm_network_security_rule"):
            public=_has(body,r'0\.0\.0\.0/0|::/0|source_address_prefix\s*=\s*"\*"|source_ranges\s*=\s*\[[^\]]*"0\.0\.0\.0/0"')
            egress=_has(body,r'type\s*=\s*"egress"|direction\s*=\s*"Outbound"') or "egress" in body.split("ingress")[0][-200:] and False
            if public:
                ports=[int(x) for x in re.findall(r'(?:from_port|to_port|port)\s*=\s*"?(\d+)',body)]
                proto=(_attr(body,"protocol") or _attr(body,"ip_protocol") or "").strip('"')
                hit=[p for p in ports if p in SENSITIVE_PORTS]
                if proto in("-1","all") or (ports and min(ports)==0 and max(ports)>=65535):
                    add("critical","sg_all_ports_public",f"{label} opens ALL ports to the internet.","Scope ingress to specific ports and source CIDRs.",line,res)
                elif hit:
                    add("critical","sg_sensitive_port_public",f"{label} opens {SENSITIVE_PORTS[hit[0]]} ({hit[0]}) to 0.0.0.0/0.","Restrict source to a bastion/VPN CIDR.",line,res)
                elif egress:
                    add("low","sg_egress_public",f"{label} allows egress to 0.0.0.0/0.","Scope egress destinations where feasible.",line,res)
                elif ports and set(ports)<={80,443}:
                    add("info","sg_web_public",f"{label} exposes web port(s) {sorted(set(ports))} publicly (expected for public web).","Confirm this is intended; prefer a load balancer in front.",line,res)
                else:
                    add("high","sg_public_ingress",f"{label} allows public ingress on port(s) {ports or 'unspecified'}.","Restrict cidr_blocks to known sources.",line,res)
        if t=="aws_s3_bucket":
            acl=(_attr(body,"acl") or "").strip('"')
            if acl.startswith("public"):
                add("critical","s3_public_acl",f"{label} acl={acl}.","Remove public ACL; add aws_s3_bucket_public_access_block with all four flags true.",line,res)
            if "aws_s3_bucket_public_access_block" not in types:
                add("medium","s3_no_public_access_block",f"{label} has no aws_s3_bucket_public_access_block in this config.","Add public access block (block_public_acls/policy, ignore_public_acls, restrict_public_buckets = true).",line,res)
            if not _has(body,r'versioning\s*\{[^}]*enabled\s*=\s*true') and "aws_s3_bucket_versioning" not in types:
                add("low","s3_no_versioning",f"{label} versioning not enabled in config.","Enable versioning (+ MFA delete for critical buckets).",line,res)
            if not _has(body,r'server_side_encryption|sse_algorithm') and "aws_s3_bucket_server_side_encryption_configuration" not in types:
                add("low","s3_no_encryption_config",f"{label} has no explicit SSE configuration.","Set SSE-KMS explicitly.",line,res)
            if _has(body,r'force_destroy\s*=\s*true'):
                add("medium","s3_force_destroy",f"{label} force_destroy=true can delete all objects on destroy.","Remove force_destroy outside ephemeral envs.",line,res)
        if t in("aws_db_instance","aws_rds_cluster","aws_redshift_cluster"):
            if _has(body,r'publicly_accessible\s*=\s*true'):
                add("critical","db_public",f"{label} publicly_accessible=true.","Put DB in private subnets; publicly_accessible=false.",line,res)
            if _has(body,r'storage_encrypted\s*=\s*false') or (t=="aws_db_instance" and _attr(body,"storage_encrypted") is None):
                add("high","db_unencrypted",f"{label} storage encryption not enabled.","storage_encrypted=true with a KMS key (requires snapshot restore to change).",line,res)
            br=_attr(body,"backup_retention_period")
            if br is None or br=="0":
                add("low","db_no_backups",f"{label} backup_retention_period missing/0.","Set backup_retention_period >= 7.",line,res)
            if not _has(body,r'deletion_protection\s*=\s*true'):
                add("low","db_no_deletion_protection",f"{label} deletion_protection not enabled.","Enable deletion_protection in production.",line,res)
            if _has(body,r'skip_final_snapshot\s*=\s*true'):
                add("low","db_skip_final_snapshot",f"{label} skip_final_snapshot=true.","Take a final snapshot on destroy in production.",line,res)
        if t in("aws_instance","aws_launch_template"):
            if not _has(body,r'http_tokens\s*=\s*"required"'):
                add("medium","ec2_imdsv1",f"{label} does not require IMDSv2 (http_tokens=required).","metadata_options { http_tokens = \"required\" }.",line,res)
            if _has(body,r'associate_public_ip_address\s*=\s*true'):
                add("medium","ec2_public_ip",f"{label} gets a public IP.","Use private subnets + NAT/ALB unless public exposure is required.",line,res)
            if _has(body,r'encrypted\s*=\s*false'):
                add("high","ebs_unencrypted",f"{label} has an unencrypted EBS volume.","encrypted=true with KMS.",line,res)
        if t in("aws_ebs_volume","aws_efs_file_system") and not _has(body,r'encrypted\s*=\s*true'):
            add("high","storage_unencrypted",f"{label} encryption not enabled.","encrypted=true with KMS.",line,res)
        if t.startswith("aws_iam_policy") or t in("aws_iam_role_policy","aws_iam_user_policy","aws_s3_bucket_policy"):
            if _has(body,r'"Action"\s*:\s*"\*"|Action\s*=\s*"\*"|actions\s*=\s*\[\s*"\*"\s*\]|"\*:\*"'):
                add("critical","iam_wildcard_action",f"{label} grants Action * (admin).","Scope actions to the exact services/operations needed.",line,res)
            if _has(body,r'"Principal"\s*:\s*"\*"|Principal\s*=\s*"\*"|identifiers\s*=\s*\[\s*"\*"\s*\]'):
                add("critical","iam_public_principal",f"{label} allows Principal * (anyone).","Restrict principal to specific accounts/roles.",line,res)
            if _has(body,r'"Resource"\s*:\s*"\*"|resources\s*=\s*\[\s*"\*"\s*\]') and not _has(body,r'"Action"\s*:\s*"\*"'):
                add("medium","iam_wildcard_resource",f"{label} grants on Resource *.","Scope resources to specific ARNs.",line,res)
        if t=="azurerm_storage_account" and _has(body,r'allow_blob_public_access\s*=\s*true|allow_nested_items_to_be_public\s*=\s*true'):
            add("critical","azure_storage_public",f"{label} allows public blob access.","allow_nested_items_to_be_public=false.",line,res)
        if t=="google_storage_bucket" and _has(body,r'uniform_bucket_level_access\s*=\s*false'):
            add("medium","gcs_uniform_access_off",f"{label} uniform_bucket_level_access=false (legacy ACLs).","Enable uniform bucket-level access.",line,res)
        if t.startswith("aws_") and t not in("aws_iam_policy","aws_s3_bucket_policy") and not t.endswith(("_public_access_block","_versioning","_acl","_lifecycle_configuration","_server_side_encryption_configuration","_bucket_notification","_bucket_logging","_bucket_website_configuration","_bucket_cors_configuration","_bucket_replication_configuration","_bucket_object_lock_configuration","_bucket_request_payment_configuration","_bucket_accelerate_configuration")) and not _has(text,r'default_tags') and not _has(body,r'\btags\s*='):
            add("info","no_tags",f"{label} has no tags (and no provider default_tags).","Add tags / provider default_tags for cost+ownership.",line,res)
    if blocks and not any(b["kind"]=="terraform" for b in blocks):
        add("low","no_terraform_block","No terraform block: required_version/backend/providers unpinned.","Add terraform { required_version, required_providers, backend }.")
    score=max(0,100-sum(SEV[f["severity"]] for f in findings))
    verdict="SHIP" if score>=85 else ("FIX_FIRST" if score>=50 else "DO_NOT_SHIP")
    findings.sort(key=lambda f:-SEV[f["severity"]])
    return {"score":score,"verdict":verdict,"blocks_parsed":len(blocks),"resources":len(types),
            "counts":{s:sum(1 for f in findings if f["severity"]==s) for s in SEV},
            "findings":findings,
            "note":"Static heuristic audit of HCL text only; variables/modules/plan values not resolved. Not a substitute for checkov/tfsec + plan review."}
def check(text):
    r=audit(text)
    if "error" in r: return r
    return {"score":r["score"],"verdict":r["verdict"],"counts":r["counts"],"top_findings":r["findings"][:3]}
