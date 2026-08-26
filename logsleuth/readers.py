"""Readers turn a log line into an :class:`Event`.

Two formats ship: pino's JSON (what a Node service using pino-http emits) and
the Combined Log Format that nginx and Apache write by default. Between them
they cover most of what a small stack produces.

A reader returns ``None`` for a line it cannot use rather than raising. Real log
files contain startup banners, stack traces, blank lines and half-written final
lines from a process that was killed mid-write; a tool that dies on those is a
tool nobody runs twice.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator
from datetime import datetime, timezone

from .events import Event, utc


class ParseError(ValueError):
    pass


# --- pino ------------------------------------------------------------------

def parse_pino(line: str) -> Event | None:
    """pino-http JSON: {"time": <ms>, "req": {...}, "res": {...}}."""
    line = line.strip()
    if not line or not line.startswith("{"):
        return None
    try:
        d = json.loads(line)
    except ValueError:
        return None
    if not isinstance(d, dict):
        return None

    req = d.get("req") or {}
    res = d.get("res") or {}
    # Application log lines (no req/res) are real events but carry no request
    # context, so there is nothing for an HTTP rule to match. Skip them.
    if not req:
        return None

    ms = d.get("time")
    ts = utc(ms / 1000.0) if isinstance(ms, (int, float)) else datetime.now(timezone.utc)
    headers = req.get("headers") or {}

    return Event(
        timestamp=ts,
        source_ip=_clean_ip(req.get("remoteAddress") or "-"),
        method=(req.get("method") or "-").upper(),
        path=_split_query(req.get("url") or "-"),
        status=int(res.get("statusCode") or 0),
        user_agent=headers.get("user-agent", "-"),
        bytes_sent=_int(res.get("headers", {}).get("content-length")),
        extra={
            "level": d.get("level"),
            "response_time": d.get("responseTime"),
            "query": req.get("url", ""),
            "host": headers.get("host", "-"),
            "referer": headers.get("referer", "-"),
        },
        raw=line,
    )


# --- Combined Log Format ---------------------------------------------------

_CLF = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<bytes>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)


def parse_clf(line: str) -> Event | None:
    """nginx/Apache Combined Log Format."""
    line = line.strip()
    if not line:
        return None
    m = _CLF.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None

    return Event(
        timestamp=ts.astimezone(timezone.utc),
        source_ip=_clean_ip(m["ip"]),
        method=m["method"],
        path=_split_query(m["path"]),
        status=int(m["status"]),
        user_agent=m["ua"] or "-",
        bytes_sent=_int(m["bytes"]),
        extra={
            "user": m["user"],
            "query": m["path"],
            "referer": m["referer"] or "-",
        },
        raw=line,
    )


READERS: dict[str, Callable[[str], Event | None]] = {
    "pino": parse_pino,
    "clf": parse_clf,
}


def detect_format(sample: list[str]) -> str:
    """Guess the format from the first lines that parse as anything.

    Whichever reader claims more of the sample wins. Ties go to pino, which is
    the stricter parser — a JSON line is never accidentally valid CLF.
    """
    scores = {name: 0 for name in READERS}
    for line in sample:
        for name, fn in READERS.items():
            try:
                if fn(line) is not None:
                    scores[name] += 1
            except Exception:
                pass
    best = max(scores, key=lambda n: (scores[n], n == "pino"))
    if scores[best] == 0:
        raise ParseError(
            "could not recognise this log format — supported: "
            + ", ".join(sorted(READERS))
        )
    return best


def read_events(lines: Iterator[str], fmt: str = "auto") -> tuple[list[Event], int]:
    """Parse a stream into events. Returns (events, skipped_line_count)."""
    lines = list(lines)
    if fmt == "auto":
        # A sample, not the whole file: format detection on a 2 GB log should
        # not cost a full extra pass.
        fmt = detect_format([ln for ln in lines[:200] if ln.strip()])
    if fmt not in READERS:
        raise ParseError(f"unknown format {fmt!r}; supported: {', '.join(sorted(READERS))}")

    parse = READERS[fmt]
    events, skipped = [], 0
    for line in lines:
        if not line.strip():
            continue
        try:
            ev = parse(line)
        except Exception:
            ev = None
        if ev is None:
            skipped += 1
        else:
            events.append(ev)

    # Rules reason over time windows, so ordering is a correctness requirement,
    # not a nicety. Logs from multiple workers interleave out of order.
    events.sort(key=lambda e: e.timestamp)
    return events, skipped


# --- helpers ---------------------------------------------------------------

def _clean_ip(ip: str) -> str:
    """Normalise so one client is one identity.

    ``::ffff:127.0.0.1`` and ``127.0.0.1`` are the same host, and grouping a
    brute force by IP silently under-counts if half the events use the mapped
    form.
    """
    ip = (ip or "-").strip()
    if ip.startswith("::ffff:"):
        return ip[7:]
    return ip


def _split_query(url: str) -> str:
    """Path without the query string — rules match paths, not parameters."""
    return url.split("?", 1)[0] or "/"


def _int(v) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0
