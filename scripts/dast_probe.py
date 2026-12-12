#!/usr/bin/env python3
"""Runs only inside the isolated own DAST network. Prints no tokens or bodies."""

import json
import os
from pathlib import Path
import sys

from demo import Client, scenarios
from prepare_stand import require_private, private_file


def main():
    try:
        path = Path("/home/zap/pugs-private.json")
        require_private(path)
        credentials = json.loads(path.read_text())["credentials"]
        client = Client("http://app:8080", internal=True)
        client.login(credentials)
        scenarios(client)
        fixtures = {}
        for author, specialist in (("A", "S1"), ("B", "S2")):
            card = client.request(author, "POST", "/api/v1/tickets", 201,
                                  {"title": "Synthetic DAST fixture", "body": "Synthetic public fixture"})
            path = "/api/v1/tickets/" + card["id"]
            client.transition(specialist, path, "claim", 1)
            fixtures[author] = fixtures[specialist] = {"id": card["id"], "revision": 2}
            client.request(author, "GET", "/api/v1/tickets", 200)
            client.request(specialist, "GET", path + "/notes", 200)
        private_file(Path("/home/zap/pugs-fixtures.json"), json.dumps(fixtures))
        for actor in client.tokens:
            client.request(actor, "DELETE", "/api/v1/sessions/current", 204)
        print(json.dumps({"status": "passed", "state_assertions": "passed", "coverage": client.coverage}))
        return 0
    except (OSError, ValueError, KeyError):
        print("FAIL: controlled DAST scenarios incomplete", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
