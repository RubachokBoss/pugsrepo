"""Disposable PostgreSQL database/app/ZAP network for authorized synthetic DAST only."""

import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tarfile
import time
import urllib.parse
import uuid

from capture_evidence import ROOT, compose_container
from prepare_stand import private_file, require_private


def copy_files(container, files):
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as stream:
        directories = set()
        for name, data in files.items():
            for directory in reversed(Path(name).parents):
                if str(directory) != "." and str(directory) not in directories:
                    info = tarfile.TarInfo(str(directory))
                    info.type, info.mode, info.uid, info.gid = tarfile.DIRTYPE, 0o700, 1000, 1000
                    stream.addfile(info)
                    directories.add(str(directory))
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.uid, info.gid = len(data), 0o600, 1000, 1000
            stream.addfile(info, io.BytesIO(data))
    subprocess.run(["docker", "cp", "-a", "-", container + ":/home/zap/"], input=archive.getvalue(),
                   check=True, capture_output=True, timeout=60)


def container_file(container, path):
    raw = subprocess.check_output(["docker", "cp", container + ":" + path, "-"], timeout=60)
    with tarfile.open(fileobj=io.BytesIO(raw)) as stream:
        files = [member for member in stream.getmembers() if member.isfile()]
        if len(files) != 1:
            raise ValueError("Expected one regular scanner result")
        return stream.extractfile(files[0]).read()


def sanitize_report(data):
    alerts = []
    for site in data.get("site", []):
        if site.get("@name") != "http://app:8080":
            raise ValueError("Out-of-scope scanner report")
        for alert in site.get("alerts", []):
            safe = {key: alert.get(key) for key in ("pluginid", "alertRef", "name", "riskcode", "confidence", "desc", "solution", "reference", "cweid", "wascid")}
            safe["instances"] = []
            for instance in alert.get("instances", []):
                url = urllib.parse.urlsplit(instance["uri"])
                if url.scheme != "http" or url.hostname != "app" or url.port != 8080:
                    raise ValueError("Out-of-scope alert URL")
                path = re.sub(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", "{id}", url.path)
                safe["instances"].append({"uri_template": "http://app:8080" + path,
                                           "method": instance.get("method"),
                                           "evidence": "Sensitive attack/evidence/body/headers omitted; private original SHA-256 recorded"})
            alerts.append(safe)
    return {"sanitized": True, "tool": "OWASP ZAP", "version": data.get("@version"), "alerts": alerts}


def prepare_plan(plan, actor, fixture):
    """Seed only concrete valid API requests, never importer-generated UUID/cursors."""
    ticket_id=fixture["id"]
    requests=next(job for job in plan["jobs"] if job["type"]=="requestor")["requests"]
    if actor=="public":
        requests.append({"url":"http://app:8080/api/v1/tickets","method":"GET","responseCode":401})
        for suffix in ("", "/messages", "/notes"):
            requests.append({"url":"http://app:8080/api/v1/tickets/"+ticket_id+suffix,
                             "method":"GET","responseCode":401})
        requests.append({"url":"http://app:8080/api/v1/tickets/"+ticket_id+"/messages","method":"POST",
                         "headers":["Content-Type: application/json"],
                         "data":json.dumps({"body":"Synthetic scanner baseline","public_revision":fixture["revision"]}),
                         "responseCode":401})
    else:
        path="http://app:8080/api/v1/tickets/"+ticket_id
        for suffix in ("", "/"+ticket_id, "/"+ticket_id+"/messages", "/"+ticket_id+"/notes"):
            expected=403 if suffix.endswith("/notes") and actor in ("A","B") else 200
            requests.append({"url":"http://app:8080/api/v1/tickets"+suffix,"method":"GET","responseCode":expected})
        for suffix in ("messages","notes"):
            requests.append({"url":path+"/"+suffix,"method":"POST",
                             "headers":["Content-Type: application/json"],
                             "data":json.dumps({"body":"Synthetic scanner baseline","public_revision":fixture["revision"]}),
                             "responseCode":403 if suffix=="notes" and actor in ("A","B") else 201})
    return plan


def coverage_sufficient(actor, counters):
    if counters.get("actor")!=actor:return False
    observed=counters.get("requests",{})
    if actor=="public":return observed.get("GET /api/v1/tickets 401",0)>0
    expected={"GET /api/v1/tickets 200", "GET /api/v1/tickets/{id} 200",
              "GET /api/v1/tickets/{id}/messages 200", "POST /api/v1/tickets/{id}/messages 201",
              "GET /api/v1/tickets/{id}/notes "+("403" if actor in ("A","B") else "200"),
              "POST /api/v1/tickets/{id}/notes "+("403" if actor in ("A","B") else "201")}
    return all(observed.get(key,0)>0 for key in expected)


def run_dast(scans):
    import yaml

    identifier = uuid.uuid4().hex
    network, app, scanner = "pugs-dast-" + identifier, "pugs-dast-app-" + identifier, "pugs-zap-" + identifier
    database, role = "pugs_dast_" + identifier + "_test", "pugs_runtime_" + identifier
    private = ROOT / ".local/dast" / identifier
    private.mkdir(parents=True, mode=0o700)
    env_file = ROOT / ".local/compose.env"
    require_private(env_file)
    values = dict(line.split("=", 1) for line in env_file.read_text().splitlines() if line)
    credentials = {actor: {"login": "dast_" + actor.lower() + "_" + identifier[:12],
                           "password": secrets.token_urlsafe(24),
                           "role": "user" if actor in ("A", "B") else "specialist"}
                   for actor in ("A", "B", "S1", "S2")}
    password = secrets.token_urlsafe(32)
    scans.secrets += [password] + [account["password"] for account in credentials.values()]
    private_file(private / "credentials.json", json.dumps(credentials))
    image = scans.run.manifest["stand"]["app"]["image_id"]
    zap = scans.lock["images"]["zap"]["reference"]
    base = ["docker", "compose", "--env-file", str(env_file)]
    db_container=compose_container("db")
    psql = base + ["exec", "-T", "db", "psql", "-U", values["POSTGRES_USER"],
                   "-d", values["POSTGRES_DB"], "-v", "ON_ERROR_STOP=1", "-Atc"]
    created_db = connected = created_network = False
    containers = []

    def command(name, args, stdin=None, env=None, timeout=120):
        result = subprocess.run(args, input=stdin, env=env, cwd=ROOT, capture_output=True, timeout=timeout)
        # Original tool diagnostics can contain requests/credentials: local 0600 only.
        private_file(private / (name + "-" + uuid.uuid4().hex[:6] + ".log"),
                     (result.stdout + result.stderr).decode("utf-8", errors="replace"))
        if result.returncode:
            raise ValueError("DAST stage failed: " + name)
        return result.stdout

    try:
        command("network", ["docker", "network", "create", "--internal", network])
        created_network = True
        command("db-connect", ["docker", "network", "connect", "--alias", "db", network, db_container])
        connected = True
        command("create-db", psql + ['CREATE DATABASE "' + database + '"'])
        created_db = True
        parsed = urllib.parse.urlsplit(values["PUGS_MIGRATION_DATABASE_URL"])
        admin_dsn = urllib.parse.urlunsplit(parsed._replace(path="/" + database))
        runtime_dsn = urllib.parse.urlunsplit(parsed._replace(path="/" + database, netloc=role + ":" + password + "@db:5432"))
        env = dict(os.environ, PUGS_DATABASE_URL=admin_dsn)
        ctl = ["docker", "run", "--rm", "-i", "--network", network, "-e", "PUGS_DATABASE_URL",
               "--entrypoint", "/usr/local/bin/supportctl", image]
        command("migrate", ctl + ["migrate"], env=env)
        command("runtime-role", ctl + ["runtime-role", "--name", role], stdin=password.encode(), env=env)
        for actor, account in credentials.items():
            command("account-" + actor, ctl + ["create-user", "--login", account["login"], "--role", account["role"]],
                    stdin=account["password"].encode(), env=env)
        env["PUGS_DATABASE_URL"] = runtime_dsn
        command("app", ["docker", "run", "-d", "--name", app, "--hostname", "app", "--network", network,
                        "--network-alias", "app", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                        "-e", "PUGS_DATABASE_URL", image], env=env)
        containers.append(app)
        command("scanner", ["docker", "run", "-d", "--name", scanner, "--hostname", "scanner", "--network", network,
                            "--entrypoint", "tail", zap, "-f", "/dev/null"])
        containers.append(scanner)
        for attempt in range(40):
            ready = subprocess.run(["docker", "exec", app, "supportctl", "health"], capture_output=True, timeout=5)
            if not ready.returncode:
                break
            time.sleep(0.25)
        else:
            raise ValueError("Disposable DAST app not ready")
        files = {"pugs-private.json": json.dumps({"actor": "public", "credentials": credentials}).encode()}
        for name in ("demo.py", "prepare_stand.py", "dast_probe.py"):
            files["pugs/scripts/" + name] = (ROOT / "scripts" / name).read_bytes()
        files["zap_auth.js"] = (ROOT / "security/zap_auth.js").read_bytes()
        copy_files(scanner, files)
        probe = command("controlled-probe", ["docker", "exec", scanner, "python3", "-B", "/home/zap/pugs/scripts/dast_probe.py"])
        coverage = json.loads(probe)
        if coverage.get("status") != "passed" or coverage.get("state_assertions") != "passed":
            raise ValueError("Controlled API/state coverage failed")
        (scans.directory / "dast-controlled-coverage.json").write_bytes(probe)
        fixtures = json.loads(container_file(scanner, "/home/zap/pugs-fixtures.json"))
        addons = json.loads(command("addon-versions", ["docker", "exec", scanner, "python3", "-c",
                                                        "import os,json; print(json.dumps(sorted(os.listdir('/zap/plugin'))))"]))
        scans.run.manifest["zap_addon_archives"] = addons
        inspected_network=json.loads(subprocess.check_output(["docker","network","inspect",network]))[0]
        inspected_app=json.loads(subprocess.check_output(["docker","inspect",app]))[0]
        if not inspected_network["Internal"] or inspected_app["HostConfig"]["PortBindings"] or inspected_app["Image"]!=image:
            raise ValueError("DAST isolation/image mismatch")
        scans.run.manifest["dast_scope"] = {"target": "http://app:8080", "network_internal": inspected_network["Internal"],
                                           "host_ports": inspected_app["HostConfig"]["PortBindings"], "synthetic_only": True, "disposable_database": True,
                                           "image_id": image, "zap_image": zap, "auth_actors": ["A", "B", "S1", "S2"],
                                           "active_budget_minutes_per_pass": 1,
                                            "limitations": ["Time-bounded active scan is not exhaustive.",
                                                            "Logout/transitions are controlled harness scenarios, excluded from active scanning.",
                                                            "Explicit requestor seeds replace automatic API imports; active input vectors are JSON bodies only, not headers, URL paths or query parameters.",
                                                            "Optional cursors are omitted from scanner seeds; pagination is covered by PostgreSQL/HTTP tests.",
                                                            "The sender refreshes only public_revision before valid JSON message/note writes; stale-version attacks are covered by controlled tests.",
                                                            "No external hosts, spider, HAR or session publication."]}
        for actor in ("public", "A", "B", "S1", "S2"):
            fixture = fixtures["A" if actor == "public" else actor]
            plan = yaml.safe_load((ROOT / "security/zap.yaml").read_text())
            plan=prepare_plan(plan,actor,fixture)
            copy_files(scanner, {"pugs-private.json": json.dumps({"actor": actor, "credentials": credentials}).encode(),
                                  "plan.yaml": yaml.safe_dump(plan).encode(),
                                 "zap-coverage.json": json.dumps({"actor": actor, "requests": {}}).encode()})
            # Remove only this disposable scanner's previous report, never a project/volume.
            command("clear-report", ["docker", "exec", scanner, "python3", "-c",
                                     "from pathlib import Path; Path('/home/zap/pugs-report.json').unlink(missing_ok=True)"])
            args = ["docker", "exec", scanner, "/zap/zap.sh", "-cmd", "-dir", "/home/zap/run-" + actor,
                    "-config", "autoupdate.checkOnStart=false", "-autorun", "/home/zap/plan.yaml"]
            start = time.time()
            result = subprocess.run(args, capture_output=True, timeout=300)
            private_file(private / ("zap-" + actor + ".log"), (result.stdout + result.stderr).decode("utf-8", errors="replace"))
            raw = container_file(scanner, "/home/zap/pugs-report.json")
            private_file(private / ("zap-" + actor + "-original.json"), raw.decode())
            sanitized = sanitize_report(json.loads(raw))
            sanitized["private_original_sha256"] = hashlib.sha256(raw).hexdigest()
            artifact = scans.directory / ("zap-" + actor + "-sanitized.json")
            artifact.write_text(scans.sanitize(json.dumps(sanitized, indent=2)) + "\n")
            counters = json.loads(container_file(scanner, "/home/zap/zap-coverage.json"))
            (scans.directory / ("zap-" + actor + "-coverage.json")).write_text(json.dumps(counters, indent=2) + "\n")
            complete=coverage_sufficient(actor,counters)
            meaningful=actor!="public" and complete
            active=counters.get("active_requests",{})
            active_authenticated=actor!="public" and any(
                "/api/v1/" in key and key.rsplit(" ",1)[-1] in ("200","201") for key in active)
            limited = any(key.endswith(" 429") for key in counters["requests"])
            status = "findings" if sanitized["alerts"] else "passed"
            if result.returncode not in (0, 1, 2) or not complete or not active or (actor!="public" and not active_authenticated) or limited:
                status = "error"
            scans.run.manifest["steps"].append({"name": "zap-" + actor, "command": args, "exit_code": result.returncode,
                                               "status": status, "duration_seconds": round(time.time() - start, 3),
                                               "findings": len(sanitized["alerts"]), "report": artifact.name,
                                                "sanitized": True, "meaningful_auth_coverage": meaningful,
                                                "required_baselines_passed":complete,"active_authenticated_coverage":active_authenticated,
                                               "rate_limited_coverage": limited})
    finally:
        for container in reversed(containers):
            subprocess.run(["docker", "rm", "-f", container], check=True, capture_output=True, timeout=30)
        if created_db:
            command("cleanup-db", psql + ['DROP DATABASE "' + database + '"'])
            command("cleanup-role", psql + ['DROP ROLE IF EXISTS "' + role + '"'])
        if connected:
            command("db-disconnect", ["docker", "network", "disconnect", network, db_container])
        if created_network:
            command("cleanup-network", ["docker", "network", "rm", network])
