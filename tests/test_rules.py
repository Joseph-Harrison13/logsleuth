from pathlib import Path

import pytest

from logsleuth.events import Event, utc
from logsleuth.rules import RuleError, build_rule, load_rules, parse_duration

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


def ev(**kw):
    kw.setdefault("timestamp", utc(0))
    return Event(**kw)


def test_parse_duration():
    assert parse_duration("30s") == 30
    assert parse_duration("5m") == 300
    assert parse_duration("2h") == 7200
    assert parse_duration("1d") == 86400
    assert parse_duration(45) == 45
    with pytest.raises(RuleError):
        parse_duration("5 minutes")


# --- validation: the point of the whole module ------------------------------

def test_unknown_field_is_rejected():
    with pytest.raises(RuleError, match="unknown field"):
        build_rule({"id": "x", "name": "x", "threshold": 1, "match": {"stattus": 401}})


def test_unknown_top_level_key_is_rejected():
    with pytest.raises(RuleError, match="unknown key"):
        build_rule({"id": "x", "name": "x", "threshold": 1, "match": {"status": 401}, "wat": 1})


def test_bad_severity_is_rejected():
    with pytest.raises(RuleError, match="severity"):
        build_rule({"id": "x", "name": "x", "severity": "spicy", "threshold": 1, "match": {"status": 401}})


def test_bad_threshold_is_rejected():
    with pytest.raises(RuleError, match="threshold"):
        build_rule({"id": "x", "name": "x", "threshold": 0, "match": {"status": 401}})
    with pytest.raises(RuleError, match="threshold"):
        build_rule({"id": "x", "name": "x", "threshold": "lots", "match": {"status": 401}})


def test_empty_match_is_rejected():
    with pytest.raises(RuleError, match="non-empty"):
        build_rule({"id": "x", "name": "x", "threshold": 1, "match": {}})


# --- matching semantics -----------------------------------------------------

def test_exact_and_list_match():
    r = build_rule({"id": "a", "name": "a", "threshold": 1, "match": {"status": [401, 403]}})
    assert r.matches(ev(status=401))
    assert r.matches(ev(status=403))
    assert not r.matches(ev(status=200))


def test_regex_match_is_case_insensitive():
    r = build_rule({"id": "a", "name": "a", "threshold": 1, "match": {"path": {"regex": "^/api/auth"}}})
    assert r.matches(ev(path="/API/AUTH/login"))
    assert not r.matches(ev(path="/public"))


def test_numeric_range_match():
    r = build_rule({"id": "a", "name": "a", "threshold": 1, "match": {"status": {"gte": 500}}})
    assert r.matches(ev(status=502))
    assert not r.matches(ev(status=404))


def test_negation_match():
    r = build_rule({"id": "a", "name": "a", "threshold": 1, "match": {"method": {"not": "GET"}}})
    assert r.matches(ev(method="POST"))
    assert not r.matches(ev(method="GET"))


# --- the shipped rules load and stay unique ---------------------------------

def test_all_shipped_rules_load():
    rules = load_rules(RULES_DIR)
    assert len(rules) >= 13
    ids = [r.id for r in rules]
    assert len(ids) == len(set(ids)), "rule ids must be unique across all files"


def test_duplicate_ids_are_rejected(tmp_path):
    (tmp_path / "a.yaml").write_text(
        "rules:\n"
        "  - {id: dup, name: A, threshold: 1, match: {status: 401}}\n"
        "  - {id: dup, name: B, threshold: 1, match: {status: 403}}\n"
    )
    with pytest.raises(RuleError, match="duplicate rule id"):
        load_rules(tmp_path)
