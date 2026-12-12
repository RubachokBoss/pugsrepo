#!/usr/bin/env python3
"""Prepare private synthetic stand configuration; never print secrets or rotate silently."""

import argparse
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import uuid
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / ".local"


def private_file(path, content):
    # O_EXCL/O_NOFOLLOW prevents replacing existing credentials or following links.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as stream:
        stream.write(content)


def require_private(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
        raise ValueError("Secret file must be regular and mode 0600")


def prepare(provision=False, reuse_image=False):
    if LOCAL.is_symlink():
        raise ValueError("Local directory must not be a symlink")
    LOCAL.mkdir(mode=0o700, exist_ok=True)
    LOCAL.chmod(0o700)
    path = Path(os.environ.get("PUGS_ENV_FILE", str(LOCAL / "compose.env")))
    if not path.is_absolute():
        path = ROOT / path
    if path.parent.resolve() != LOCAL.resolve() or path.is_symlink():
        raise ValueError("Stand secrets must be directly inside .local")
    if not path.exists():
        password = secrets.token_urlsafe(32)
        database = "pugs_" + uuid.uuid4().hex + "_test"
        private_file(path,
                     f"POSTGRES_USER=pugs_setup\nPOSTGRES_PASSWORD={password}\n"
                     f"POSTGRES_DB={database}\n"
                     f"PUGS_TEST_DATABASE_URL=postgres://pugs_setup:{password}@db:5432/{database}?sslmode=disable\n")
    require_private(path)
    values = dict(line.split("=", 1) for line in path.read_text().splitlines() if line)
    if "PUGS_LOCAL_TEST_PASSWORD" not in values:
        value=secrets.token_urlsafe(32)
        temporary=LOCAL/("compose-"+uuid.uuid4().hex+".env")
        private_file(temporary,path.read_text()+"PUGS_LOCAL_TEST_PASSWORD="+value+"\n")
        os.replace(temporary,path)
        values["PUGS_LOCAL_TEST_PASSWORD"]=value
    runtime_keys = {"PUGS_RUNTIME_ROLE", "PUGS_RUNTIME_PASSWORD", "PUGS_DATABASE_URL", "PUGS_MIGRATION_DATABASE_URL"}
    present = runtime_keys & values.keys()
    if present and present != runtime_keys:
        raise ValueError("Incomplete runtime secrets; refusing silent repair/rotation")
    if not present:
        role = "pugs_runtime_" + uuid.uuid4().hex
        password = secrets.token_urlsafe(32)
        url = urllib.parse.urlsplit(values["PUGS_TEST_DATABASE_URL"])
        migration = urllib.parse.urlunsplit(url._replace(path="/pugs_support"))
        runtime = urllib.parse.urlunsplit(url._replace(path="/pugs_support", netloc=role + ":" + password + "@db:5432"))
        extra = {"PUGS_RUNTIME_ROLE": role, "PUGS_RUNTIME_PASSWORD": password,
                 "PUGS_DATABASE_URL": runtime, "PUGS_MIGRATION_DATABASE_URL": migration}
        temporary = LOCAL / ("compose-" + uuid.uuid4().hex + ".env")
        private_file(temporary, path.read_text() + "".join(key + "=" + value + "\n" for key, value in extra.items()))
        os.replace(temporary, path)
        values.update(extra)
    credentials_path = LOCAL / "credentials.json"
    if not credentials_path.exists():
        private_file(credentials_path, json.dumps({
            key: {"login": "pugs_" + key.lower(), "password": secrets.token_urlsafe(24),
                  "role": "user" if key in ("A", "B") else "specialist"}
            for key in ("A", "B", "S1", "S2")}, indent=2) + "\n")
    require_private(credentials_path)
    result = subprocess.run(["docker", "compose", "--env-file", str(path), "config", "--quiet"],
                            cwd=ROOT, capture_output=True, timeout=30)
    if result.returncode:
        # Compose may echo interpolation values; never forward its raw diagnostics.
        raise ValueError("Compose configuration invalid")
    if provision:
        env = dict(os.environ)
        compose = ["docker", "compose", "--env-file", str(path)]

        def controlled(command, password=None):
            result = subprocess.run(command, input=password, env=env, cwd=ROOT,
                                    capture_output=True, timeout=300)
            if result.returncode:
                raise ValueError("Synthetic provisioning failed; no automatic overwrite")
            return result.stdout

        controlled(compose + ["up", "-d", "--wait", "db"])
        psql = compose + ["exec", "-T", "db", "psql", "-U", values["POSTGRES_USER"],
                          "-d", values["POSTGRES_DB"], "-v", "ON_ERROR_STOP=1", "-Atc"]
        exists = controlled(psql + ["SELECT 1 FROM pg_database WHERE datname='pugs_support'"])
        if exists.strip() != b"1":
            controlled(psql + ['CREATE DATABASE "pugs_support"'])
        if reuse_image:
            controlled(["docker", "image", "inspect", os.environ.get("PUGS_APP_IMAGE", "pugs-support-app:local")])
        else:
            controlled(compose + ["build", "--quiet", "migrate"])
        base = compose + ["run", "--rm", "-T", "-e", "PUGS_DATABASE_URL", "migrate"]
        env["PUGS_DATABASE_URL"] = values["PUGS_MIGRATION_DATABASE_URL"]
        controlled(base + ["migrate"])
        env["PUGS_DATABASE_URL"] = values["PUGS_DATABASE_URL"]
        check = subprocess.run(base + ["check-runtime"], env=env, cwd=ROOT,
                               capture_output=True, timeout=60)
        if check.returncode:
            env["PUGS_DATABASE_URL"] = values["PUGS_MIGRATION_DATABASE_URL"]
            controlled(base + ["runtime-role", "--name", values["PUGS_RUNTIME_ROLE"]],
                       values["PUGS_RUNTIME_PASSWORD"].encode())
        env["PUGS_DATABASE_URL"] = values["PUGS_MIGRATION_DATABASE_URL"]
        operations = []
        credentials = json.loads(credentials_path.read_text())
        for key in ("A", "B", "S1", "S2"):
            account = credentials[key]
            operations.append((base + ["create-user", "--login", account["login"],
                                       "--role", account["role"]], account["password"].encode()))
        for command, password in operations:
            controlled(command, password)
        # A build may replace the local tag. Recreate the app if needed so the
        # running container and the inspectable/scannable tag identify one image.
        env["PUGS_DATABASE_URL"] = values["PUGS_DATABASE_URL"]
        controlled(compose + ["up", "-d", "--no-build", "--wait", "app"])
    print("PASS: private stand configuration ready; existing credentials preserved")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provision", action="store_true", help="Build/migrate runtime stand and provision synthetic accounts without rotation")
    parser.add_argument("--reuse-image", action="store_true", help="Use an explicitly loaded candidate image without rebuilding (CI artifact sharing)")
    parser.add_argument("--test",action="store_true",help="Start loopback-only PostgreSQL for host Go integration tests")
    args = parser.parse_args()
    try:
        if args.reuse_image and not args.provision:
            raise ValueError("--reuse-image requires --provision")
        prepare(args.provision, args.reuse_image)
        if args.test:
            path=Path(os.environ.get("PUGS_ENV_FILE",str(LOCAL/"compose.env")))
            if not path.is_absolute():path=ROOT/path
            values=dict(line.split("=",1) for line in path.read_text().splitlines() if line)
            test_path=LOCAL/"test.env"
            port=os.environ.get("PUGS_TEST_PORT","5433")
            if not port.isdigit() or not 1<=int(port)<=65535:raise ValueError("Invalid test port")
            content="PUGS_TEST_DATABASE_URL=postgres://pugs_test_setup:"+values["PUGS_LOCAL_TEST_PASSWORD"]+"@127.0.0.1:"+port+"/pugs_support_test?sslmode=disable\n"
            if test_path.exists():
                require_private(test_path)
                if test_path.read_text()!=content:raise ValueError("Existing test config differs; refusing overwrite")
            else:private_file(test_path,content)
            result=subprocess.run(["docker","compose","--env-file",str(path),"--profile","test","up","-d","--wait","test-db"],cwd=ROOT,capture_output=True,timeout=120)
            if result.returncode:raise ValueError("Test PostgreSQL not ready")
            print("Host integration DB ready; load .local/test.env without printing it")
        return 0
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        print("FAIL: cannot prepare private stand configuration", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
