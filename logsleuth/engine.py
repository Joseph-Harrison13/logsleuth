"""The detection engine: a sliding window over grouped events.

Every rule asks a variation of one question — *did this identity do this thing
too many times, too quickly?* — so one windowing implementation serves all of
them.

The one addition worth its complexity is ``then``. A rule that fires on twenty
failed logins tells you somebody tried. A rule that fires on twenty failed
logins *followed by a success* tells you somebody got in, and those are not the
same alert.
"""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime

from .events import Event
from .rules import Rule

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    rule: Rule
    group: str
    count: int
    first_seen: datetime
    last_seen: datetime
    samples: list[Event] = field(default_factory=list)
    # For a `then` rule: the event that completed the pattern (e.g. the login
    # that finally succeeded).
    trigger: Event | None = None

    @property
    def severity(self) -> str:
        return self.rule.severity

    @property
    def duration(self) -> float:
        return (self.last_seen - self.first_seen).total_seconds()

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule.id,
            "rule": self.rule.name,
            "severity": self.severity,
            "mitre": self.rule.mitre or None,
            "group_by": self.rule.group_by,
            "group": self.group,
            "count": self.count,
            "threshold": self.rule.threshold,
            "window_seconds": self.rule.window,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "duration_seconds": round(self.duration, 3),
            "description": self.rule.description or None,
            "triggered_by": self.trigger.raw if self.trigger else None,
            "samples": [e.raw for e in self.samples],
        }


def run_rule(rule: Rule, events: Iterable[Event]) -> list[Finding]:
    """Evaluate one rule over time-ordered events."""
    by_group: dict[str, list[Event]] = defaultdict(list)
    for ev in events:
        if rule.matches(ev):
            key = ev.get(rule.group_by)
            by_group[str(key if key is not None else "-")].append(ev)

    # `then` needs the candidate follow-up events too, and they by definition do
    # not match the main filter (a success is not a failure).
    then_by_group: dict[str, list[Event]] = defaultdict(list)
    if rule.then:
        for ev in events:
            if rule.matches_then(ev):
                key = ev.get(rule.group_by)
                then_by_group[str(key if key is not None else "-")].append(ev)

    findings: list[Finding] = []
    for group, group_events in by_group.items():
        hit = _scan_window(rule, group_events)
        if hit is None:
            continue
        window_events, count = hit

        if rule.then:
            trigger = _first_after(
                then_by_group.get(group, []),
                after=window_events[-1].timestamp,
                within=rule.then_window,
            )
            # The pattern is incomplete: they tried and did not get in. Another
            # rule without `then` is the right place to alert on that, so this
            # one stays quiet rather than crying wolf.
            if trigger is None:
                continue
        else:
            trigger = None

        findings.append(
            Finding(
                rule=rule,
                group=group,
                count=count,
                first_seen=window_events[0].timestamp,
                last_seen=window_events[-1].timestamp,
                samples=_samples(window_events),
                trigger=trigger,
            )
        )
    return findings


def _scan_window(rule: Rule, events: list[Event]) -> tuple[list[Event], int] | None:
    """Slide a window over one group; return the first window that trips it.

    Reports the *first* qualifying window rather than the largest: the question
    an analyst asks is "when did this start", and stopping early keeps this
    linear.
    """
    window = deque()
    # For a distinct-count rule, how many times each value is currently in the
    # window — so a value leaving reduces the distinct count only when its last
    # occurrence expires.
    counts: dict[str, int] = defaultdict(int)

    for ev in events:
        window.append(ev)
        if rule.distinct:
            counts[str(ev.get(rule.distinct))] += 1

        cutoff = ev.timestamp.timestamp() - rule.window
        while window and window[0].timestamp.timestamp() < cutoff:
            old = window.popleft()
            if rule.distinct:
                v = str(old.get(rule.distinct))
                counts[v] -= 1
                if counts[v] <= 0:
                    del counts[v]

        measure = len(counts) if rule.distinct else len(window)
        if measure >= rule.threshold:
            return list(window), measure
    return None


def _first_after(candidates: list[Event], after: datetime, within: int) -> Event | None:
    limit = after.timestamp() + within
    for ev in candidates:
        t = ev.timestamp.timestamp()
        if after.timestamp() <= t <= limit:
            return ev
    return None


def _samples(events: list[Event], n: int = 3) -> list[Event]:
    """A few real lines as evidence — the first couple and the last.

    An alert an analyst cannot verify from the alert itself is an alert they
    have to go and grep for, which is most of the work the tool was supposed to
    save.
    """
    if len(events) <= n:
        return list(events)
    return events[: n - 1] + [events[-1]]


def run(rules: Iterable[Rule], events: Iterable[Event]) -> list[Finding]:
    events = list(events)
    findings: list[Finding] = []
    for rule in rules:
        findings.extend(run_rule(rule, events))
    findings.sort(
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), -f.count, f.first_seen)
    )
    return findings
