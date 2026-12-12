#!/usr/bin/env python3
"""Three synthetic API scenarios. No mutation retries or secret-bearing output."""

import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

from prepare_stand import ROOT, require_private


class DemoError(ValueError):
    pass


def require(condition):
    if not condition:
        raise DemoError("scenario assertion failed")


def local_url(value):
    url = urllib.parse.urlsplit(value)
    try:
        valid = ipaddress.ip_address(url.hostname).is_loopback
    except (ValueError, TypeError):
        valid = False
    if (not valid or url.scheme != "http" or url.username or url.password or
            url.query or url.fragment or url.path not in ("", "/") or not url.port):
        raise DemoError("only explicit loopback HTTP target allowed")
    return value.rstrip("/")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    def __init__(self, base, internal=False):
        # Only the controlled DAST harness can opt into this one fixed Docker target.
        self.base = base if internal and base == "http://app:8080" else local_url(base)
        self.tokens = {}
        self.actors = {}
        self.coverage = []
        self.opener = urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({}))

    def request(self, actor, method, path, expected, data=None):
        headers = {}
        if actor in self.tokens:
            headers["Authorization"] = "Bearer " + self.tokens[actor]
        body = None
        if data is not None:
            body = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=body, headers=headers, method=method)
        try:
            response = self.opener.open(req, timeout=15)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            status = response.code
            raw = response.read(1024 * 1024)
            self.coverage.append({"actor": actor, "method": method,
                                  "path": re.sub(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", "{id}", path),
                                  "status": status})
            require(status == expected)
            require(response.headers.get("Cache-Control") == "no-store")
            if status == 204:
                require(not raw)
                return None
            result = json.loads(raw)
            if expected >= 400:
                require(set(result) == {"error"})
                require(set(result["error"]) == {"code", "message", "request_id"})
            return result

    def login(self, credentials):
        for actor in ("A", "B", "S1", "S2"):
            account = credentials[actor]
            response = self.request(actor, "POST", "/api/v1/sessions", 201,
                                    {"login": account["login"], "password": account["password"]})
            self.tokens[actor] = response["token"]
            self.actors[actor] = response["actor"]
            require(response["actor"]["role"] == ("user" if actor in ("A", "B") else "specialist"))

    def create(self):
        ticket = self.request("A", "POST", "/api/v1/tickets", 201,
                              {"title": "Synthetic demo", "body": "Synthetic first message"})
        require(ticket["state"] == "new" and ticket["assignee_id"] is None and
                ticket["public_revision"] == ticket["public_message_count"] == 1)
        return "/api/v1/tickets/" + ticket["id"]

    def transition(self, actor, path, action, revision, **extra):
        return self.request(actor, "POST", path + "/" + action, 200,
                            {"public_revision": revision, **extra})


def scenarios(client):
    # 1. Public support, resolution and reopening with assignment/context preserved.
    path = client.create()
    client.transition("S1", path, "claim", 1)
    client.request("S1", "POST", path + "/messages", 201,
                   {"body": "Synthetic public solution", "public_revision": 2})
    closed = client.transition("A", path, "close", 3)
    reopened = client.transition("A", path, "reopen", 4)
    require(closed["state"] == "closed" and reopened["state"] == "in_progress" and
            closed["assignee_id"] == reopened["assignee_id"] == client.actors["S1"]["id"])
    history = client.request("A", "GET", path + "/messages", 200)
    require(len(history["items"]) == 2)

    # 2. Internal notes, noninterference, unauthorized users and transfer revocation.
    path = client.create()
    client.request("B", "GET", path, 404)
    client.request("A", "GET", path + "/notes", 403)
    client.request("S1", "GET", path + "/notes", 403)
    client.transition("S1", path, "claim", 1)
    baseline = client.request("A", "GET", path, 200)
    client.request("S1", "POST", path + "/notes", 201,
                   {"body": "Synthetic internal hypothesis", "public_revision": 2})
    require(client.request("A", "GET", path, 200) == baseline)
    client.request("A", "POST", path + "/messages", 201,
                   {"body": "Synthetic author reply", "public_revision": 2})
    client.request("S2", "GET", path, 404)
    client.transition("S1", path, "transfer", 3, assignee_id=client.actors["S2"]["id"])
    client.request("S1", "GET", path + "/notes", 404)
    client.request("S1", "POST", path + "/notes", 404,
                   {"body": "Must not be written", "public_revision": 3})
    require(len(client.request("S2", "GET", path + "/notes", 200)["items"]) == 1)
    client.transition("S2", path, "close", 4)

    # 3. Close before claim, reopen into unassigned queue, claim by another specialist.
    path = client.create()
    closed = client.transition("A", path, "close", 1)
    require(closed["assignee_id"] is None)
    client.request("S1", "GET", path, 404)
    reopened = client.transition("A", path, "reopen", 2)
    require(reopened["state"] == "new" and reopened["assignee_id"] is None)
    client.transition("S2", path, "claim", 3)
    client.request("B", "GET", path + "/messages", 404)


def main():
    try:
        path = Path(os.environ.get("PUGS_CREDENTIALS_FILE", str(ROOT / ".local/credentials.json")))
        require_private(path)
        credentials = json.loads(path.read_text())
        client = Client(os.environ.get("PUGS_BASE_URL", "http://127.0.0.1:8080"))
        client.login(credentials)
        try:
            scenarios(client)
        finally:
            for actor in list(client.tokens):
                client.request(actor, "DELETE", "/api/v1/sessions/current", 204)
        client.request("A", "GET", "/api/v1/tickets", 401)
        print(json.dumps({"status": "passed", "scenarios": 3, "coverage": client.coverage}, indent=2))
        return 0
    except (OSError, ValueError, KeyError, DemoError):
        print("FAIL: synthetic API demo incomplete; no automatic mutation retry", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
