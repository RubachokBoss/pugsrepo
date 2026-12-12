"""Check HTTP liveness compatibility only, not subject API security properties."""

import json
import os
import sys
from email.message import Message
from http.client import HTTPException
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

from demo import local_url, NoRedirect


BASE_URL = os.environ.get("PUGS_BASE_URL", "http://127.0.0.1:8080")
TIMEOUT = 3


def main():
    # Local verification must not be sent through an environment-configured proxy.
    opener = build_opener(ProxyHandler({}), NoRedirect())

    def request(method, path, expected, data=None):
        try:
            response = opener.open(Request(base + path, method=method, data=data), timeout=TIMEOUT)
        except HTTPError as error:
            response = error  # Expected 404/405 are successful negative checks.
        with response:
            if response.status != expected:
                raise ValueError(f"{method} {path}: expected HTTP {expected}")
            body = response.read(1024)
            if expected == 200:
                content_type = Message()
                content_type["Content-Type"] = response.headers.get("Content-Type", "")
                if content_type.get_content_type() != "application/json":
                    raise ValueError("health Content-Type is not application/json")
                if method == "HEAD":
                    if body:
                        raise ValueError("HEAD returned a body")
                elif json.loads(body) != {"status": "ok"}:
                    raise ValueError("health JSON does not match the contract")
            return response.headers

    try:
        base = local_url(BASE_URL)
        get_headers = request("GET", "/healthz", 200)
        head_headers = request("HEAD", "/healthz", 200)
        for header in ("Content-Type", "Content-Length"):
            if get_headers.get(header) != head_headers.get(header):
                raise ValueError(f"GET/HEAD {header} differs")
        for _ in range(3):
            request("GET", "/healthz?role=admin", 200, b"ignored invalid JSON")
        for path in ("/", "/tickets", "/healthz/", "//healthz", "/other/../healthz"):
            request("GET", path, 404)
        for method in ("POST", "PUT", "DELETE"):
            request(method, "/healthz", 405)
    except (HTTPException, OSError, URLError, ValueError) as error:
        # Never echo server bodies, arbitrary headers or network error details.
        reason = "invalid HTTP/JSON contract" if isinstance(error, ValueError) else "local server unavailable or request timed out"
        print(f"FAIL: {reason}", file=sys.stderr)
        return 1
    print("PASS: local health contract (GET/HEAD, repeats, 404/405); not security SR evidence")
    return 0


if __name__ == "__main__":
    sys.exit(main())
