"""Turning findings into something a person will actually read.

An alert nobody reads is indistinguishable from an alert that never fired, so
the terminal output leads with what happened and to whom, and carries enough
raw evidence to confirm it without going back to the log.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Iterable

from .engine import SEVERITY_ORDER, Finding

_COLOURS = {
    "critical": "\033[1;97;41m",
    "high": "\033[1;31m",
    "medium": "\033[1;33m",
    "low": "\033[36m",
    "info": "\033[2m",
}
_RESET = "\033[0m"
_DIM = "\033[2m"
_BOLD = "\033[1m"


def use_colour(stream=None) -> bool:
    """Colour only for a real terminal.

    Piping into a file or grep should produce clean text, and NO_COLOR is a
    convention worth honouring.
    """
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return hasattr(stream, "isatty") and stream.isatty()


def _c(text: str, code: str, on: bool) -> str:
    return f"{code}{text}{_RESET}" if on else text


def format_text(findings: list[Finding], *, scanned: int, skipped: int,
                colour: bool | None = None) -> str:
    colour = use_colour() if colour is None else colour
    out: list[str] = []

    if not findings:
        out.append(_c("No findings.", _BOLD, colour))
        out.append(_c(f"  {scanned} events scanned, {skipped} lines skipped.", _DIM, colour))
        return "\n".join(out)

    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = "  ".join(
        _c(f"{counts[s]} {s}", _COLOURS[s], colour)
        for s in sorted(counts, key=lambda s: SEVERITY_ORDER.get(s, 9))
    )
    out.append(_c(f"{len(findings)} finding(s)", _BOLD, colour) + f"   {summary}")
    out.append(_c(f"{scanned} events scanned, {skipped} lines skipped.", _DIM, colour))
    out.append("")

    for f in findings:
        badge = _c(f" {f.severity.upper()} ", _COLOURS[f.severity], colour)
        name = _c(f.rule.name, _BOLD, colour)
        rid = _c(f"[{f.rule.id}]", _DIM, colour)
        out.append(f"{badge} {name}  {rid}")

        window = _humanise(f.duration)
        out.append(
            f"    {f.rule.group_by} {_c(f.group, _BOLD, colour)} — "
            f"{f.count} events (threshold {f.rule.threshold}) in {window}"
        )
        out.append(
            _c(f"    {f.first_seen:%Y-%m-%d %H:%M:%S} → {f.last_seen:%H:%M:%S} UTC", _DIM, colour)
        )
        if f.rule.mitre:
            out.append(_c(f"    MITRE ATT&CK: {f.rule.mitre}", _DIM, colour))
        if f.rule.description:
            for line in _wrap(f.rule.description, 76):
                out.append(f"    {line}")
        if f.trigger:
            out.append("    " + _c("↳ pattern completed by:", _BOLD, colour))
            out.append(_c(f"      {_truncate(f.trigger.raw, 150)}", _DIM, colour))
        if f.samples:
            out.append(_c("    evidence:", _DIM, colour))
            for s in f.samples:
                out.append(_c(f"      {_truncate(s.raw, 150)}", _DIM, colour))
        out.append("")

    return "\n".join(out).rstrip() + "\n"


def format_json(findings: list[Finding], *, scanned: int, skipped: int) -> str:
    return json.dumps(
        {
            "summary": {
                "events_scanned": scanned,
                "lines_skipped": skipped,
                "finding_count": len(findings),
                "by_severity": _by_severity(findings),
            },
            "findings": [f.to_dict() for f in findings],
        },
        indent=2,
    )


def _by_severity(findings: Iterable[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: SEVERITY_ORDER.get(kv[0], 9)))


def _humanise(seconds: float) -> str:
    if seconds < 1:
        return "under a second"
    if seconds < 90:
        return f"{seconds:.0f}s"
    if seconds < 5400:
        return f"{seconds / 60:.1f}m"
    return f"{seconds / 3600:.1f}h"


def _truncate(text: str, n: int) -> str:
    text = text.replace("\n", " ")
    return text if len(text) <= n else text[: n - 1] + "…"


def _wrap(text: str, width: int) -> list[str]:
    words, lines, cur = text.split(), [], ""
    for w in words:
        if cur and len(cur) + 1 + len(w) > width:
            lines.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}".strip()
    if cur:
        lines.append(cur)
    return lines
