#!/usr/bin/env python3
"""Record run provenance. No release gate or generated findings registry."""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

from product_scope import PATHS

ROOT=Path(__file__).resolve().parents[1]
OUTPUT=ROOT/"docs/evidence/after"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def output(*args):
    env=dict(os.environ,GOSUMDB="sum.golang.org") if args[0]=="go" else None
    return subprocess.check_output(args,cwd=ROOT,env=env,text=True,timeout=60).strip()


def private_values():
    values=[]
    for path in (ROOT/".local/compose.env",ROOT/".local/test.env"):
        if path.is_file():
            for line in path.read_text().splitlines():
                if "=" in line:
                    key,value=line.split("=",1)
                    if "PASSWORD" in key or "DATABASE_URL" in key:values.append(value)
    path=ROOT/".local/credentials.json"
    if path.is_file():values.extend(row["password"] for row in json.loads(path.read_text()).values())
    return values


def container_identity(name):
    info=json.loads(output("docker","inspect",name))[0]
    image=json.loads(output("docker","image","inspect",info["Image"]))[0]
    return {"image_id":info["Image"],"repo_digests":image.get("RepoDigests",[]),
            "platform":image["Os"]+"/"+image["Architecture"],"user":info["Config"].get("User"),
             "ports":info["NetworkSettings"]["Ports"],"read_only":info["HostConfig"]["ReadonlyRootfs"]}


def compose_container(service):
    name=output("docker","compose","--env-file",str(ROOT/".local/compose.env"),"ps","-q",service)
    if not name or "\n" in name:raise ValueError("Expected one running Compose service")
    return name


class Run:
    def __init__(self,stage,include_runtime=False,resume=False):
        if stage not in ("verify","security","stand","dast"):raise ValueError("Unknown stage")
        self.directory=OUTPUT/stage;self.directory.mkdir(parents=True,exist_ok=True)
        path=self.directory/"run-info.json"
        previous=json.loads(path.read_text()) if path.exists() else None
        if resume and previous and previous.get("status")=="running":
            self.manifest=previous
        else:
            if previous:
                for name,checksum in previous.get("artifacts",{}).items():
                    item=self.directory/name
                    if Path(name).name!=name or item.is_symlink():raise ValueError("Unsafe report path")
                    if item.exists() and sha256(item)!=checksum:raise ValueError("Previous report was edited")
                for name in previous.get("artifacts",{}):(self.directory/name).unlink(missing_ok=True)
            files={}
            for folder in ("cmd","internal","scripts","api","security",".github"):
                for item in sorted((ROOT/folder).rglob("*")):
                    if "__pycache__" in item.parts:continue
                    if item.is_symlink():raise ValueError("Source symlink not supported")
                    if item.is_file():files[item.relative_to(ROOT).as_posix()]=sha256(item)
            for name in ("go.mod","go.sum","Dockerfile","compose.yaml",".dockerignore",".env.example",".gitignore"):
                files[name]=sha256(ROOT/name)
            go="host Go not used; runtime toolchain is recorded by image inventory"
            if stage in ("verify","security"):
                try:go=output("go","version")
                except (OSError,subprocess.SubprocessError):go="Go unavailable"
            git_root=Path(output("git","rev-parse","--show-toplevel"))
            if git_root.resolve()!=ROOT:raise ValueError("Product must be the Git root")
            dirty=output("git","status","--porcelain","--untracked-files=all","--",*PATHS)
            run_id=os.environ.get("GITHUB_RUN_ID")
            self.manifest={"stage":stage,"started_at":datetime.datetime.now(datetime.timezone.utc).isoformat(),
                           "commit":output("git","rev-parse","HEAD"),"scope":ROOT.relative_to(git_root).as_posix(),
                           "working_tree":"dirty/untracked local snapshot" if dirty else "clean",
                           "source_sha256":files,"go":go,"python":platform.python_version(),
                           "ci":{"run_id":run_id,"attempt":os.environ.get("GITHUB_RUN_ATTEMPT"),
                                 "url":os.environ.get("GITHUB_SERVER_URL","https://github.com")+"/"+os.environ.get("GITHUB_REPOSITORY","")+"/actions/runs/"+run_id} if run_id else None,
                           "status":"running","steps":[]}
        if include_runtime:
            self.manifest["stand"]={service:container_identity(compose_container(service)) for service in ("app","db")}
            self.manifest["compose"]={"project":os.environ.get("COMPOSE_PROJECT_NAME","pugs-support"),
                                      "app_port":os.environ.get("PUGS_APP_PORT","8080"),
                                      "test_port":os.environ.get("PUGS_TEST_PORT","5433")}
        self.save()

    def save(self):
        (self.directory/"run-info.json").write_text(json.dumps(self.manifest,indent=2)+"\n")

    def finish(self,status):
        artifacts={};secrets=private_values()
        for path in sorted(self.directory.iterdir()):
            if path.name=="run-info.json":continue
            if path.is_symlink() or not path.is_file():raise ValueError("Unsafe report path")
            raw=path.read_bytes()
            if any(value.encode() in raw for value in secrets if value):
                # This run's own unsafe output stays private, never in CI artifacts.
                private=ROOT/".local"/("unsafe-"+path.name+"-"+sha256(path))
                private.parent.mkdir(mode=0o700,exist_ok=True)
                path.chmod(0o600);path.replace(private)
                path.write_text("Unsafe original retained privately; publication refused.\n")
                status="error"
            artifacts[path.name]=sha256(path)
        self.manifest.update(status=status,artifacts=artifacts,finished_at=datetime.datetime.now(datetime.timezone.utc).isoformat())
        self.save();return status


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",choices=["verify","security","stand","dast"])
    parser.add_argument("--start",action="store_true")
    parser.add_argument("--status",choices=["success","failure","cancelled"])
    args=parser.parse_args()
    try:
        run=Run(args.stage,resume=not args.start)
        status=run.finish("passed" if args.status=="success" else "error") if args.status else "running"
        print(str(run.directory.relative_to(ROOT)))
        return 1 if args.status=="success" and status!="passed" else 0
    except (OSError,ValueError,KeyError,subprocess.SubprocessError):
        print("FAIL: could not record run provenance",file=sys.stderr);return 1


if __name__=="__main__":sys.exit(main())
