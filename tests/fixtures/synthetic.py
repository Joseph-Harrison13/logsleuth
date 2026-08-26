"""Builders for synthetic pino log lines.

Hand-writing 40 near-identical JSON lines in a test buries the one field that
matters under noise. These builders make the intent of each fixture obvious:
`login_fail(ip, n=10)` reads as what it is.
"""

from __future__ import annotations

import json

BASE_MS = 1_700_000_000_000  # a fixed epoch so tests are deterministic


def line(*, ms, method, url, status, ip="1.2.3.4", ua="curl/8", clen=100):
    return json.dumps(
        {
            "level": 30,
            "time": ms,
            "req": {
                "method": method,
                "url": url,
                "remoteAddress": ip,
                "headers": {"user-agent": ua, "host": "app.test"},
            },
            "res": {"statusCode": status, "headers": {"content-length": str(clen)}},
        }
    )


def series(*, count, gap_ms, start=0, **kw):
    """`count` events, `gap_ms` apart, from BASE_MS + start."""
    return [line(ms=BASE_MS + start + i * gap_ms, **kw) for i in range(count)]


def login_fail(ip="1.2.3.4", count=10, gap_ms=1000, start=0):
    return series(count=count, gap_ms=gap_ms, start=start,
                  method="POST", url="/api/auth/login", status=401, ip=ip)


def login_success(ip="1.2.3.4", at_ms=0):
    return [line(ms=BASE_MS + at_ms, method="POST", url="/api/auth/login", status=200, ip=ip)]
