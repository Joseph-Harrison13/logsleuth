import json
from pathlib import Path

from logsleuth.cli import main

FIXTURES = Path(__file__).resolve().parent / "fixtures"
ATTACK = str(FIXTURES / "nexus_attack.pino.log")


def test_json_output_is_valid_and_has_findings(capsys):
    code = main([ATTACK, "--json", "--no-color"])
    out = capsys.readouterr().out
    data = json.loads(out)
    assert code == 0                       # no --fail-on, so success regardless
    assert data["summary"]["finding_count"] >= 5
    assert any(f["rule_id"] == "recon-sensitive-files" for f in data["findings"])


def test_fail_on_sets_exit_code(capsys):
    # There are HIGH findings in the capture, so --fail-on high must exit 1.
    assert main([ATTACK, "--fail-on", "high", "--json"]) == 1
    capsys.readouterr()
    # Nothing is critical in this capture, so --fail-on critical exits 0.
    assert main([ATTACK, "--fail-on", "critical", "--json"]) == 0


def test_min_severity_filters(capsys):
    main([ATTACK, "--json", "--min-severity", "high"])
    data = json.loads(capsys.readouterr().out)
    assert all(f["severity"] in ("critical", "high") for f in data["findings"])


def test_rule_filter_runs_only_one(capsys):
    main([ATTACK, "--json", "--rule", "recon-sensitive-files"])
    data = json.loads(capsys.readouterr().out)
    assert {f["rule_id"] for f in data["findings"]} == {"recon-sensitive-files"}


def test_unknown_rule_id_errors(capsys):
    assert main([ATTACK, "--rule", "no-such-rule"]) == 2
    assert "no such rule" in capsys.readouterr().err


def test_missing_file_errors(capsys):
    assert main(["/does/not/exist.log"]) == 2
    assert "no such file" in capsys.readouterr().err


def test_list_rules(capsys):
    assert main(["--list-rules"]) == 0
    out = capsys.readouterr().out
    assert "auth-brute-force-success" in out
