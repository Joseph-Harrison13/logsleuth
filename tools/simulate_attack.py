#!/usr/bin/env python3
"""Generate the attack traffic the rules are meant to catch.

Detection rules written without ever seeing the attack they describe are
guesswork. This drives real requests at a target so every rule can be shown
firing on traffic somebody actually produced — the example capture in
tests/fixtures/ was recorded by pointing this at a local instance.

Point it only at something you own.

    python tools/simulate_attack.py http://localhost:3001
    python tools/simulate_attack.py http://localhost:3001 --only bruteforce
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request

TIMEOUT = 5


def request(base: str, path: str, method: str = "GET",
            body: dict | None = None, ua: str = "Mozilla/5.0 (compatible)") -> int | str:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base.rstrip("/") + path, data=data, method=method)
    req.add_header("User-Agent", ua)
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:  # noqa: BLE001 — a dead target should not crash the run
        return f"ERR {e}"


# Each scenario is a function that fires its traffic and returns a label.

def bruteforce(base: str) -> int:
    for i in range(14):
        request(base, "/api/auth/login", "POST",
                {"email": "victim@example.com", "password": f"guess{i}"})
    return 14


def stuffing(base: str) -> int:
    for i in range(12):
        request(base, "/api/auth/login", "POST",
                {"email": f"user{i}@corp.example", "password": "Password1!"})
    return 12


def enumerate_paths(base: str) -> int:
    paths = ["/old", "/backup", "/api/v1", "/api/v2", "/test", "/dev", "/staging",
             "/beta", "/cgi-bin", "/console", "/manager", "/actuator", "/metrics",
             "/debug", "/tmp", "/private", "/internal", "/secret", "/data", "/export",
             "/legacy", "/portal", "/gateway", "/api/root", "/api/su", "/api/system",
             "/webmail"]
    for p in paths:
        request(base, p)
    return len(paths)


def sensitive_files(base: str) -> int:
    paths = ["/.env", "/.git/config", "/.aws/credentials", "/wp-login.php",
             "/phpmyadmin", "/backup.sql", "/config.json"]
    for p in paths:
        request(base, p)
    return len(paths)


def traversal(base: str) -> int:
    paths = ["/api/files/../../etc/passwd",
             "/api/files/..%2f..%2fetc%2fpasswd",
             "/download?f=../../../../etc/passwd"]
    for p in paths:
        request(base, p)
    return len(paths)


def scanners(base: str) -> int:
    request(base, "/", ua="sqlmap/1.7.2")
    request(base, "/api/health", ua="Nikto/2.5.0")
    return 2


def admin_probing(base: str) -> int:
    n = 0
    for i in range(6):
        request(base, f"/api/users/{i}")
        request(base, "/api/admin/reset", "POST")
        n += 2
    return n


SCENARIOS = {
    "bruteforce": bruteforce,
    "stuffing": stuffing,
    "enumerate": enumerate_paths,
    "sensitive": sensitive_files,
    "traversal": traversal,
    "scanners": scanners,
    "admin": admin_probing,
}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("target", help="base URL of a server you own, e.g. http://localhost:3001")
    p.add_argument("--only", choices=sorted(SCENARIOS), action="append",
                   help="run only this scenario (repeatable); default runs all")
    args = p.parse_args(argv)

    if not args.target.startswith(("http://localhost", "http://127.0.0.1", "http://[::1]")):
        print("Refusing to run against a non-local target. Point this only at "
              "something you own and run locally.", file=sys.stderr)
        return 2

    chosen = args.only or list(SCENARIOS)
    total = 0
    for name in chosen:
        sent = SCENARIOS[name](args.target)
        total += sent
        print(f"  {name:<11} {sent} requests")
    print(f"sent {total} requests to {args.target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
