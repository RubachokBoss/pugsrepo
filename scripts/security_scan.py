#!/usr/bin/env python3
"""Run pinned analyzers and keep primary reports, not a custom evidence gate."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import urllib.request

from capture_evidence import ROOT,Run,output,private_values,sha256
from product_scope import GO_PACKAGES, PATHS, product_files, product_history

LOCK=ROOT/"security/tools.lock.json"
CACHE=ROOT/".local/tools"


def json_stream(raw):
    values=[];decoder=json.JSONDecoder()
    while raw.strip():
        value,end=decoder.raw_decode(raw.lstrip());values.append(value);raw=raw.lstrip()[end:]
    return values


def relative_path(value):
    if not isinstance(value,str) or not value or "\\" in value or "\0" in value:return None
    path=Path(value)
    if not path.parts or path.is_absolute() or path.as_posix()!=value or any(part in (".","..") for part in path.parts):return None
    return path


def false_positive_proof(finding,raw,read_source,commit_exists=None):
    """Exempt only exact public references or independently verified source hashes."""
    start=finding.get("StartLine");end=finding.get("EndLine")
    fingerprint=finding.get("Fingerprint")
    if (not isinstance(start,int) or isinstance(start,bool) or start!=end or start<1 or
            not isinstance(fingerprint,str) or not fingerprint or any(c in fingerprint for c in "\r\n")):
        return None
    try:lines=raw.decode("utf-8").splitlines()
    except UnicodeError:return None
    if start>len(lines):return None
    line=lines[start-1];rule=finding.get("RuleID");details={}
    if rule=="sourcegraph-access-token":
        pattern=r'\s*"url": "https://(?:go\.googlesource\.com/(?:go|net|text|crypto|sys|sync|vuln)/\+/|github\.com/(?:jackc/(?:pgx|pgproto3)|golang/crypto)/commit/)[a-f0-9]{40}",?\s*'
        if re.fullmatch(pattern,line):
            reason="Exact public advisory fix-commit URL, no credentials/query/userinfo"
        else:
            filename=relative_path(finding.get("File"))
            match=re.fullmatch(r'\s*"Commit": "([a-f0-9]{40})",?\s*',line)
            if (filename is None or filename.parts[:2]!=("docs","evidence") or
                    not re.fullmatch(r'gitleaks-(tree|history)(-initial)?\.json',filename.name) or
                    match is None or commit_exists is None):return None
            try:document=json.loads(raw)
            except (ValueError,UnicodeError):return None
            commit=match.group(1)
            if not isinstance(document,list) or not any(
                    isinstance(item,dict) and item.get("Commit")==commit and
                    item.get("RuleID") in ("generic-api-key","sourcegraph-access-token") and
                    relative_path(item.get("File")) is not None and item.get("Secret")=="REDACTED"
                    for item in document):return None
            if not commit_exists(commit):return None
            reason="Redacted Gitleaks Commit metadata names an existing Git commit object"
    elif rule=="generic-api-key":
        filename=relative_path(finding.get("File"))
        if filename is None or filename.name not in ("run-info.json","manifest.json") or filename.parts[:2]!=("docs","evidence"):return None
        match=re.fullmatch(r'\s*"([^"\\]+)": "([a-f0-9]{64})",?\s*',line)
        if not match:return None
        name,checksum=match.groups()
        if relative_path(name) is None:return None
        try:document=json.loads(raw)
        except (ValueError,UnicodeError):return None
        hashes=document.get("source_sha256") if isinstance(document,dict) else None
        if not isinstance(hashes,dict) or hashes.get(name)!=checksum:return None
        source=read_source(name)
        if source is None or hashlib.sha256(source).hexdigest()!=checksum:return None
        reason="source_sha256 entry matches source file bytes in the scanned revision"
        details={"referenced_source":name,"referenced_sha256":checksum}
    else:return None
    return {"fingerprint":fingerprint,"source_sha256":hashlib.sha256(raw).hexdigest(),
            "line_sha256":hashlib.sha256(line.encode()).hexdigest(),"reason":reason,**details}


def reviewed_proof(finding,raw,decisions):
    start=finding.get("StartLine")
    if not isinstance(start,int) or isinstance(start,bool) or start<1 or start!=finding.get("EndLine"):return None
    try:lines=raw.decode("utf-8").splitlines()
    except UnicodeError:return None
    if start>len(lines):return None
    checksum=hashlib.sha256(raw).hexdigest()
    line_checksum=hashlib.sha256(lines[start-1].encode()).hexdigest()
    for decision in decisions:
        if (decision.get("fingerprint")==finding.get("Fingerprint") and
                decision.get("rule")==finding.get("RuleID") and decision.get("file")==finding.get("File") and
                decision.get("file_sha256")==checksum and decision.get("line_sha256")==line_checksum and
                isinstance(decision.get("reason"),str) and decision["reason"].strip()):
            return {"fingerprint":decision["fingerprint"],"source_sha256":checksum,
                    "line_sha256":line_checksum,"reason":decision["reason"],"reviewed":True}
    return None


def tool(name,lock):
    arch={"aarch64":"arm64","x86_64":"amd64"}.get(platform.machine().lower(),platform.machine().lower())
    target=platform.system().lower()+"/"+arch
    destination=CACHE/target.replace("/","-");destination.mkdir(parents=True,exist_ok=True)
    binary=destination/name
    if name=="govulncheck":
        spec=lock["go_tools"][name]
        data=json.loads(output("go","mod","download","-json",spec["module"]+"@"+spec["version"]))
        if data["Sum"]!=spec["sum"] or data["GoModSum"]!=spec["go_mod_sum"] or sha256(Path(data["Zip"]))!=spec["zip_sha256"]:
            raise ValueError("Go tool checksum mismatch")
        subprocess.run(["go","install",spec["package"]+"@"+spec["version"]],cwd=ROOT,
                       env=dict(os.environ,GOSUMDB="sum.golang.org",GOBIN=str(destination)),check=True,capture_output=True,timeout=300)
    else:
        spec=lock["artifacts"][name]["platforms"][target]
        archive=CACHE/(spec["sha256"]+".tar.gz")
        if not archive.exists():
            with urllib.request.urlopen(spec["url"],timeout=120) as response:raw=response.read()
            if hashlib.sha256(raw).hexdigest()!=spec["sha256"]:raise ValueError("Archive checksum mismatch")
            archive.write_bytes(raw)
        if sha256(archive)!=spec["sha256"]:raise ValueError("Cached archive checksum mismatch")
        with tarfile.open(archive,"r:gz") as stream:
            members=[member for member in stream.getmembers() if member.isfile() and Path(member.name).name==name]
            if len(members)!=1:raise ValueError("Expected exactly one executable")
            binary.write_bytes(stream.extractfile(members[0]).read());binary.chmod(0o700)
    return str(binary)


def analyze(name,code,raw):
    try:
        if name=="gosec":
            data=json.loads(raw);count=len(data["Issues"])
            if not data.get("Stats",{}).get("files") or data.get("Golang errors") or code not in (0,1) or (code==1 and not count):return "error",count
        elif name.startswith("gitleaks"):
            data=json.loads(raw)
            if not isinstance(data,list) or code not in (0,1):return "error",0
            count=len(data)
            if code==1 and not count:return "error",0
        elif name=="govulncheck-source":
            data=json_stream(raw);count=sum("finding" in item for item in data)
            if not any("config" in item for item in data) or code not in (0,3) or (code==3 and not count):return "error",count
        elif name=="trivy-image":
            data=json.loads(raw);results=data["Results"]
            if code not in (0,1) or data.get("ArtifactType")!="container_image" or not data.get("Metadata",{}).get("OS",{}).get("Family"):
                return "error",0
            if not any(item.get("Type")=="gobinary" and item.get("Packages") for item in results):return "error",0
            count=sum(len(item.get("Vulnerabilities",[])) for item in results)
            if code==1 and not count:return "error",0
        else:return "error",0
        return ("findings" if count else "passed"),count
    except (ValueError,TypeError,KeyError):return "error",0


class Scans:
    def __init__(self,mode):
        stage={"static":"security","image":"stand","dast":"dast"}[mode]
        self.run=Run(stage,include_runtime=mode!="static",resume=mode=="image")
        self.directory=self.run.directory
        self.lock=json.loads(LOCK.read_text())
        self.reviewed=json.loads((ROOT/"security/secret-scan-decisions.json").read_text())
        if not isinstance(self.reviewed,list):raise ValueError("Invalid reviewed decisions")
        self.secrets=private_values()
        self.run.manifest["tools_lock_sha256"]=sha256(LOCK)

    def sanitize(self,text):
        for value in self.secrets:
            if value:text=text.replace(value,"[REDACTED]")
        return text

    def execute(self,name,args,report=None,env=None,cwd=ROOT):
        report=report or self.directory/(name+".json")
        report.unlink(missing_ok=True)
        result=subprocess.run(args,cwd=cwd,env=env,capture_output=True,text=True,timeout=600)
        raw=report.read_text() if report.exists() else result.stdout
        report.write_text(self.sanitize(raw))
        status,count=analyze(name,result.returncode,raw)
        if name.startswith("gitleaks"):
            (self.directory/(name+".log")).write_text(self.sanitize(result.stderr))
            if re.search(r"(?:\bERR\b|level=error|fatal:)",result.stderr):status="error"
        self.run.manifest["steps"].append({"name":name,"command":[arg.replace(str(ROOT),".") for arg in args],
                                           "exit_code":result.returncode,"status":status,"findings":count,"report":report.name})
        if status=="error":(self.directory/(name+"-error.log")).write_text(self.sanitize(result.stderr))
        return status

    def static(self):
        arch={"aarch64":"arm64","x86_64":"amd64"}.get(platform.machine().lower(),platform.machine().lower())
        env=dict(os.environ,GOSUMDB="sum.golang.org",GOOS="linux",GOARCH=arch,CGO_ENABLED="0")
        self.run.manifest["analysis_build_env"]={key:env[key] for key in ("GOOS","GOARCH","CGO_ENABLED")}
        gosec=tool("gosec",self.lock)
        self.run.manifest["gosec_version"]=output(gosec,"-version")
        self.execute("gosec",[gosec,"-fmt=json","-out="+str(self.directory/"gosec.json"),*GO_PACKAGES],env=env)
        self.run.manifest["history"]=product_history(ROOT)
        git_root=ROOT
        gitleaks=tool("gitleaks",self.lock)
        self.run.manifest["gitleaks_version"]=output(gitleaks,"version")
        staging=ROOT/".local/security-tree/current"
        # A fresh temporary snapshot, no copied caches/secrets/generated reports.
        import tempfile
        with tempfile.TemporaryDirectory(prefix="source-",dir=staging.parent if staging.parent.exists() else ROOT/".local") as temporary:
            staging=Path(temporary)
            names=product_files(ROOT)
            self.run.manifest["tree_files"]=[name.as_posix() for name in names]
            for relative in names:
                source=ROOT/relative
                if source.is_symlink():raise ValueError("Source symlink not supported")
                if source.is_file():
                    destination=staging/relative;destination.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(source,destination)
            self.run.manifest["secret_scan_scope"]="root product allowlist; tree excludes generated reports; full available product history includes reports"
            for label,mode,target,extra,cwd in (("gitleaks-tree","dir",".",[],staging),
                                                ("gitleaks-history","git",str(git_root),["--log-opts="+shlex.join(["--all","--full-history","--",*PATHS])],ROOT)):
                report=self.directory/(label+".json")
                args=[gitleaks,mode,target,"--redact=100","--no-banner","--report-format=json","--exit-code=1","--report-path="+str(report)]+extra
                self.execute(label,args,report,cwd=cwd)
                self.public_reference_retest(label,args,report,cwd,staging,git_root)
        govuln=tool("govulncheck",self.lock)
        self.run.manifest["govulncheck_version"]=output(govuln,"-version")
        self.execute("govulncheck-source",[govuln,"-json",*GO_PACKAGES],env=env)

    def public_reference_retest(self,label,args,report,cwd,staging,git_root):
        if self.run.manifest["steps"][-1]["status"]!="findings":return
        proofs=[];cache={};commits={}

        def commit_exists(commit):
            if not re.fullmatch(r"[a-f0-9]{40}",commit):return False
            if commit not in commits:
                try:
                    commits[commit]=subprocess.check_output(
                        ["git","cat-file","-t",commit],cwd=git_root,timeout=60,
                        stderr=subprocess.DEVNULL).strip()==b"commit"
                except (OSError,subprocess.SubprocessError):commits[commit]=False
            return commits[commit]
        for finding in json.loads(report.read_text()):
            if finding.get("RuleID") not in ("sourcegraph-access-token","generic-api-key"):continue
            tree=label.endswith("tree");commit=finding.get("Commit","")
            if not tree and not re.fullmatch(r"[a-f0-9]{40}",commit):continue

            def read_source(name):
                path=relative_path(name)
                if path is None:return None
                source=((staging if tree else git_root).resolve()/path).resolve()
                if not source.is_relative_to((staging if tree else ROOT).resolve()):return None
                key=(commit,name)
                if key not in cache:
                    try:
                        cache[key]=source.read_bytes() if tree else subprocess.check_output(
                            ["git","show",commit+":"+name],cwd=git_root,timeout=60,stderr=subprocess.DEVNULL)
                    except (OSError,subprocess.SubprocessError):cache[key]=None
                return cache[key]

            raw=read_source(finding.get("File"))
            if raw is None:continue
            proof=(false_positive_proof(finding,raw,read_source,commit_exists) or
                   reviewed_proof(finding,raw,getattr(self,"reviewed",[])))
            if proof:proofs.append(proof)
        if not proofs:return
        report.rename(self.directory/(label+"-initial.json"))
        self.run.manifest["steps"][-1].update(superseded_by=label+"-retest",report=label+"-initial.json")
        (self.directory/(label+"-decisions.json")).write_text(json.dumps(proofs,indent=2)+"\n")
        ignore=ROOT/".local"/(label+".ignore");ignore.write_text("\n".join(item["fingerprint"] for item in proofs)+"\n")
        self.execute(label,args+["--gitleaks-ignore-path="+str(ignore)],report,cwd=cwd)

    def image(self):
        image=self.run.manifest["stand"]["app"]["image_id"]
        archive=ROOT/".local/runtime-scan.tar"
        subprocess.run(["docker","image","save","--output",str(archive),image],check=True,capture_output=True,timeout=120)
        self.run.manifest["image_archive_sha256"]=sha256(archive)
        trivy=tool("trivy",self.lock);cache=ROOT/".local/trivy-cache"
        report=self.directory/"trivy-image.json"
        self.execute("trivy-image",[trivy,"image","--input",str(archive),"--cache-dir",str(cache),"--timeout","10m","--scanners","vuln","--list-all-pkgs","--format","json","--exit-code","1","--output",str(report)],report)
        if self.run.manifest["steps"][-1]["status"]!="error":
            subprocess.run([trivy,"convert","--format","cyclonedx","--output",str(self.directory/"trivy-sbom.json"),str(report)],check=True,capture_output=True,timeout=120)
        self.run.manifest["trivy_version"]=output(trivy,"--cache-dir",str(cache),"--version")
        self.run.manifest["vulnerability_database"]=json.loads((cache/"db/metadata.json").read_text())

    def finish(self):
        states=[step["status"] for step in self.run.manifest["steps"] if not step.get("superseded_by")]
        status="error" if not states or "error" in states else ("findings" if "findings" in states else "passed")
        status=self.run.finish(status)
        for step in self.run.manifest["steps"]:
            if not step.get("superseded_by"):
                print(step["name"]+": "+step["status"]+"; findings="+str(step.get("findings",0))+"; report="+str(step.get("report","n/a")))
        print(status.upper()+": "+self.directory.relative_to(ROOT).as_posix())
        return {"passed":0,"findings":2,"error":1}[status]


def main():
    parser=argparse.ArgumentParser(description=__doc__);mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--static",action="store_true");mode.add_argument("--image",action="store_true");mode.add_argument("--dast",action="store_true")
    args=parser.parse_args();scan=None
    try:
        scan=Scans("static" if args.static else ("image" if args.image else "dast"))
        if args.static:scan.static()
        elif args.image:scan.image()
        else:
            from dast import run_dast
            run_dast(scan)
        return scan.finish()
    except (OSError,ValueError,KeyError,subprocess.SubprocessError,tarfile.TarError):
        if scan:
            scan.run.manifest["steps"].append({"name":"incomplete-run","status":"error","exit_code":-1})
            scan.finish()
        print("FAIL: analyzer run incomplete; not a clean result",file=sys.stderr)
        return 1


if __name__=="__main__":sys.exit(main())
