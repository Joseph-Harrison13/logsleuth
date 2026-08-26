from pathlib import Path

from logsleuth.engine import run, run_rule
from logsleuth.readers import read_events
from logsleuth.rules import build_rule, load_rules

from .fixtures import synthetic as syn

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def events_from(lines):
    events, _ = read_events(iter(lines), fmt="pino")
    return events


def test_threshold_must_be_reached():
    rule = build_rule({"id": "bf", "name": "bf", "window": "5m", "threshold": 10,
                       "match": {"status": 401}})
    assert run_rule(rule, events_from(syn.login_fail(count=9))) == []
    assert len(run_rule(rule, events_from(syn.login_fail(count=10)))) == 1


def test_window_expiry_prevents_a_false_positive():
    # Ten failures, but one every two minutes — never ten inside a 5-minute
    # window, so a naive total count would fire and a windowed one must not.
    rule = build_rule({"id": "bf", "name": "bf", "window": "5m", "threshold": 10,
                       "match": {"status": 401}})
    spread = syn.login_fail(count=10, gap_ms=120_000)
    assert run_rule(rule, events_from(spread)) == []


def test_grouping_is_per_identity():
    rule = build_rule({"id": "bf", "name": "bf", "window": "5m", "threshold": 10,
                       "match": {"status": 401}})
    # Two IPs with five each: neither reaches ten on its own.
    lines = syn.login_fail(ip="1.1.1.1", count=5) + syn.login_fail(ip="2.2.2.2", count=5)
    assert run_rule(rule, events_from(lines)) == []


def test_distinct_count_mode():
    # Enumeration: 8 distinct 404 paths from one IP.
    rule = build_rule({"id": "enum", "name": "enum", "window": "5m", "threshold": 8,
                       "group_by": "source_ip", "distinct": "path", "match": {"status": 404}})
    lines = [syn.line(ms=syn.BASE_MS + i * 1000, method="GET", url=f"/p{i}", status=404)
             for i in range(8)]
    findings = run_rule(rule, events_from(lines))
    assert len(findings) == 1
    assert findings[0].count == 8

    # The same missing path hit 20 times is one distinct path — not enumeration.
    repeat = syn.series(count=20, gap_ms=1000, method="GET", url="/missing", status=404)
    assert run_rule(rule, events_from(repeat)) == []


def test_then_fires_only_when_the_pattern_completes():
    rule = build_rule({
        "id": "bfs", "name": "brute then success", "severity": "critical",
        "window": "10m", "then_window": "5m", "threshold": 5, "group_by": "source_ip",
        "match": {"path": {"regex": "^/api/auth/login"}, "status": [401]},
        "then": {"path": {"regex": "^/api/auth/login"}, "status": 200},
    })
    fails = syn.login_fail(count=6, gap_ms=1000)

    # Failures alone: incomplete pattern, no finding.
    assert run_rule(rule, events_from(fails)) == []

    # Failures then a success within the follow-up window: fires.
    win = fails + syn.login_success(at_ms=6000 + 30_000)
    findings = run_rule(rule, events_from(win))
    assert len(findings) == 1
    assert findings[0].trigger is not None
    assert findings[0].severity == "critical"

    # A success long after the follow-up window does not complete it.
    late = fails + syn.login_success(at_ms=6000 + 10 * 60_000)
    assert run_rule(rule, events_from(late)) == []


def test_findings_sort_by_severity_then_volume():
    rules = load_rules(RULES_DIR)
    lines = (syn.login_fail(count=15) +
             syn.series(count=30, gap_ms=100, method="GET", url="/x", status=500))
    findings = run(rules, events_from(lines))
    sevs = [f.severity for f in findings]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    assert sevs == sorted(sevs, key=lambda s: order[s])


# --- the headline test: real attack traffic against a real app --------------

def test_detects_real_nexus_attack_capture():
    """These lines are pino output from the actual Nexus app while a script
    attacked a local instance. If the detections work on anything, they work on
    this.
    """
    events, skipped = read_events((FIXTURES / "nexus_attack.pino.log").read_text().splitlines())
    rules = load_rules(RULES_DIR)
    findings = run(rules, events)
    fired = {f.rule.id for f in findings}

    assert "auth-brute-force" in fired
    assert "recon-path-enumeration" in fired
    assert "recon-sensitive-files" in fired
    assert "recon-traversal-attempt" in fired
    assert "abuse-admin-route-probing" in fired
    assert skipped == 0


def test_real_clf_login_bruteforce_success():
    """The real Nexus access.log fixture contains a genuine failures-then-success
    sequence from the app's own test traffic."""
    events, _ = read_events((FIXTURES / "sample.clf.log").read_text().splitlines(), fmt="clf")
    rules = load_rules(RULES_DIR)
    findings = run(rules, events)
    assert any(f.rule.id == "auth-brute-force-success" for f in findings)
