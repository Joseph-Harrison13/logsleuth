"""Command line entry point."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .engine import SEVERITY_ORDER, run
from .readers import READERS, ParseError, read_events
from .report import format_json, format_text
from .rules import SEVERITIES, RuleError, load_rules

DEFAULT_RULES = Path(__file__).resolve().parent.parent / "rules"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="logsleuth",
        description="Detect attacks in web server logs using declarative rules.",
        epilog="Reads stdin when no file is given, so it composes with tail -f and zcat.",
    )
    p.add_argument("logfile", nargs="?", help="log file to scan (default: stdin)")
    p.add_argument("-r", "--rules", default=str(DEFAULT_RULES),
                   help="rule file or directory (default: bundled rules)")
    p.add_argument("-f", "--format", default="auto", choices=["auto", *sorted(READERS)],
                   help="log format (default: auto-detect)")
    p.add_argument("--json", action="store_true", help="emit JSON instead of text")
    p.add_argument("--min-severity", default="info", choices=list(SEVERITIES),
                   help="hide findings below this severity (default: info)")
    p.add_argument("--rule", action="append", metavar="ID",
                   help="only run this rule id (repeatable)")
    p.add_argument("--list-rules", action="store_true", help="list loaded rules and exit")
    p.add_argument("--fail-on", default="none",
                   choices=["none", *list(SEVERITIES)],
                   help="exit 1 if any finding is at or above this severity")
    p.add_argument("--no-color", action="store_true", help="disable coloured output")
    p.add_argument("--version", action="version", version=f"logsleuth {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        rules = load_rules(Path(args.rules))
    except RuleError as e:
        print(f"logsleuth: rule error: {e}", file=sys.stderr)
        return 2

    if args.rule:
        wanted = set(args.rule)
        missing = wanted - {r.id for r in rules}
        if missing:
            print(f"logsleuth: no such rule id: {', '.join(sorted(missing))}", file=sys.stderr)
            return 2
        rules = [r for r in rules if r.id in wanted]

    if args.list_rules:
        for r in sorted(rules, key=lambda r: (SEVERITY_ORDER.get(r.severity, 9), r.id)):
            print(f"{r.severity:<8} {r.id:<32} {r.name}")
        return 0

    try:
        if args.logfile:
            with open(args.logfile, errors="replace") as fh:
                events, skipped = read_events(fh, args.format)
        else:
            if sys.stdin.isatty():
                print("logsleuth: no input — give a file or pipe a log in.", file=sys.stderr)
                return 2
            events, skipped = read_events(sys.stdin, args.format)
    except FileNotFoundError:
        print(f"logsleuth: no such file: {args.logfile}", file=sys.stderr)
        return 2
    except ParseError as e:
        print(f"logsleuth: {e}", file=sys.stderr)
        return 2

    findings = run(rules, events)

    floor = SEVERITY_ORDER[args.min_severity]
    findings = [f for f in findings if SEVERITY_ORDER.get(f.severity, 9) <= floor]

    if args.json:
        print(format_json(findings, scanned=len(events), skipped=skipped))
    else:
        colour = False if args.no_color else None
        print(format_text(findings, scanned=len(events), skipped=skipped, colour=colour))

    # A non-zero exit on findings is what lets this run as a scheduled job or a
    # CI step and actually block on something.
    if args.fail_on != "none":
        gate = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(f.severity, 9) <= gate for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
