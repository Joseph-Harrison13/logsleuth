"""Rule loading, validation and matching.

A detection rule that silently matches nothing is worse than no rule at all —
it reads like coverage on a dashboard while catching none of the thing it names.
So rules are validated strictly at load time: unknown keys, unknown field names
and unparseable windows are all hard errors, not warnings.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .events import Event

# Fields a rule may filter or group on. Anything else is a typo, and we would
# rather say so at load time than match zero events forever.
KNOWN_FIELDS = frozenset(
    {
        "source_ip", "method", "path", "status", "user_agent", "bytes_sent",
        "timestamp", "level", "response_time", "query", "host", "referer", "user",
    }
)

SEVERITIES = ("info", "low", "medium", "high", "critical")

_RULE_KEYS = frozenset(
    {
        "id", "name", "severity", "description", "rationale", "mitre",
        "window", "group_by", "match", "threshold", "distinct", "then",
        "then_window",
    }
)

_DURATION = re.compile(r"^(\d+)([smhd])$")
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


class RuleError(ValueError):
    """A rule file is malformed. Always fatal — see module docstring."""


def parse_duration(text: str | int) -> int:
    """'5m' -> 300. Bare integers are seconds."""
    if isinstance(text, int):
        return text
    m = _DURATION.match(str(text).strip())
    if not m:
        raise RuleError(f"bad duration {text!r} — use forms like 30s, 5m, 2h, 1d")
    return int(m[1]) * _UNITS[m[2]]


@dataclass
class Rule:
    id: str
    name: str
    severity: str
    window: int
    group_by: str
    match: dict[str, Any]
    threshold: int
    description: str = ""
    rationale: str = ""
    mitre: str = ""
    distinct: str | None = None
    then: dict[str, Any] | None = None
    then_window: int = 0
    source: str = "<inline>"

    def matches(self, ev: Event) -> bool:
        return _match_all(ev, self.match)

    def matches_then(self, ev: Event) -> bool:
        return bool(self.then) and _match_all(ev, self.then)


# --- matching --------------------------------------------------------------

def _match_all(ev: Event, spec: dict[str, Any]) -> bool:
    return all(_match_field(ev.get(name), cond) for name, cond in spec.items())


def _match_field(value: Any, cond: Any) -> bool:
    """Match one field against one condition.

    Supported forms, chosen so the common case stays a single line of YAML:

        status: 401                 exact
        status: [401, 403]          any of
        path:  {regex: '^/api/'}    regex (case-insensitive)
        status: {gte: 400, lt: 500} numeric range
        method: {not: GET}          negation of any of the above
    """
    if isinstance(cond, dict):
        if "not" in cond:
            return not _match_field(value, cond["not"])
        if "regex" in cond:
            return value is not None and re.search(str(cond["regex"]), str(value), re.I) is not None
        ok = True
        if "gte" in cond:
            ok = ok and _num(value) is not None and _num(value) >= cond["gte"]
        if "gt" in cond:
            ok = ok and _num(value) is not None and _num(value) > cond["gt"]
        if "lte" in cond:
            ok = ok and _num(value) is not None and _num(value) <= cond["lte"]
        if "lt" in cond:
            ok = ok and _num(value) is not None and _num(value) < cond["lt"]
        if "in" in cond:
            ok = ok and _in(value, cond["in"])
        return ok
    if isinstance(cond, list):
        return _in(value, cond)
    return _eq(value, cond)


def _eq(value: Any, want: Any) -> bool:
    if isinstance(value, str) and isinstance(want, str):
        return value.lower() == want.lower()
    return value == want


def _in(value: Any, options: Any) -> bool:
    return any(_eq(value, o) for o in (options if isinstance(options, list) else [options]))


def _num(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


# --- loading ---------------------------------------------------------------

def build_rule(raw: dict[str, Any], source: str = "<inline>") -> Rule:
    if not isinstance(raw, dict):
        raise RuleError(f"{source}: a rule must be a mapping, got {type(raw).__name__}")

    unknown = set(raw) - _RULE_KEYS
    if unknown:
        raise RuleError(
            f"{source}: unknown key(s) {sorted(unknown)} — "
            f"allowed: {sorted(_RULE_KEYS)}"
        )

    for required in ("id", "name", "match", "threshold"):
        if required not in raw:
            raise RuleError(f"{source}: missing required key {required!r}")

    severity = str(raw.get("severity", "medium")).lower()
    if severity not in SEVERITIES:
        raise RuleError(f"{source}: severity must be one of {list(SEVERITIES)}, got {severity!r}")

    group_by = raw.get("group_by", "source_ip")
    _check_field(group_by, source, "group_by")

    match = raw["match"]
    if not isinstance(match, dict) or not match:
        raise RuleError(f"{source}: 'match' must be a non-empty mapping")
    for name in match:
        _check_field(name, source, "match")

    then = raw.get("then")
    if then is not None:
        if not isinstance(then, dict) or not then:
            raise RuleError(f"{source}: 'then' must be a non-empty mapping")
        for name in then:
            _check_field(name, source, "then")

    distinct = raw.get("distinct")
    if distinct is not None:
        _check_field(distinct, source, "distinct")

    threshold = raw["threshold"]
    if not isinstance(threshold, int) or threshold < 1:
        raise RuleError(f"{source}: 'threshold' must be a positive integer, got {threshold!r}")

    window = parse_duration(raw.get("window", "5m"))
    then_window = parse_duration(raw["then_window"]) if "then_window" in raw else window

    return Rule(
        id=str(raw["id"]),
        name=str(raw["name"]),
        severity=severity,
        window=window,
        group_by=group_by,
        match=match,
        threshold=threshold,
        description=str(raw.get("description", "")).strip(),
        rationale=str(raw.get("rationale", "")).strip(),
        mitre=str(raw.get("mitre", "")).strip(),
        distinct=distinct,
        then=then,
        then_window=then_window,
        source=source,
    )


def _check_field(name: Any, source: str, where: str) -> None:
    if name not in KNOWN_FIELDS:
        raise RuleError(
            f"{source}: {where} references unknown field {name!r}. "
            f"Known fields: {', '.join(sorted(KNOWN_FIELDS))}"
        )


def load_rules(path: Path) -> list[Rule]:
    """Load every rule from a YAML file or a directory of them."""
    path = Path(path)
    files = sorted(p for p in path.rglob("*.y*ml")) if path.is_dir() else [path]
    if not files:
        raise RuleError(f"no .yaml/.yml rule files found under {path}")

    rules: list[Rule] = []
    seen: dict[str, str] = {}
    for f in files:
        try:
            docs = list(yaml.safe_load_all(f.read_text()))
        except yaml.YAMLError as e:
            raise RuleError(f"{f}: invalid YAML — {e}") from e
        for doc in docs:
            if doc is None:
                continue
            items = doc.get("rules", [doc]) if isinstance(doc, dict) else doc
            for raw in items if isinstance(items, list) else [items]:
                rule = build_rule(raw, source=str(f))
                # Duplicate ids would make findings ambiguous and silently
                # shadow each other in any downstream dedup.
                if rule.id in seen:
                    raise RuleError(
                        f"{f}: duplicate rule id {rule.id!r} (already defined in {seen[rule.id]})"
                    )
                seen[rule.id] = str(f)
                rules.append(rule)
    return rules
