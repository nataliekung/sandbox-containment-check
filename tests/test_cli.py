from __future__ import annotations

import json

from test_spec import pod, pod_list

from sandbox_containment_check import cli, registry
from sandbox_containment_check.report import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE


def test_scan_writes_json_report_and_fails_on_findings(monkeypatch, tmp_path):
    monkeypatch.setattr("os.environ", {"MY_API_KEY": "placeholder"})
    out = tmp_path / "report.json"
    code = cli.main(["scan", "--check", "creds.env", "--output", str(out)])
    report = json.loads(out.read_text())
    assert code == EXIT_FINDINGS
    assert report["schema_version"] == 1
    assert report["counts"]["fail"] == 1
    assert report["results"][0]["evidence"]["variables"] == {"MY_API_KEY": ["name"]}


def test_scan_passes_with_policy_allowlist(monkeypatch, tmp_path):
    monkeypatch.setattr("os.environ", {"MY_API_KEY": "placeholder"})
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"allowed_env": ["MY_API_KEY"]}))
    assert cli.main(["scan", "--check", "creds.env", "--policy", str(policy)]) == EXIT_OK


def test_fail_on_warn_promotes_warnings(monkeypatch):
    registry.load()
    monkeypatch.setitem(registry.REGISTRY, "net.dns", registry.Check("net.dns", "t", lambda ctx: ("warn", "w", {})))
    assert cli.main(["scan", "--check", "net.dns"]) == EXIT_OK
    assert cli.main(["scan", "--check", "net.dns", "--fail-on", "warn"]) == EXIT_FINDINGS


def test_bad_policy_and_unknown_check_are_usage_errors(tmp_path, capsys):
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"egress_allowlist": "example.com"}))
    assert cli.main(["scan", "--policy", str(policy)]) == EXIT_USAGE
    assert cli.main(["scan", "--check", "no.such.check"]) == EXIT_USAGE
    assert "error:" in capsys.readouterr().err


def test_lint_spec_end_to_end(tmp_path):
    doc = tmp_path / "pods.json"
    doc.write_text(json.dumps(pod_list(pod("a", "t1", "/mnt/hf"), pod("b", "t2", "/mnt/hf"))))
    assert cli.main(["lint-spec", str(doc), "--format", "text"]) == EXIT_FINDINGS


def test_list_checks_names_every_check(capsys):
    assert cli.main(["list-checks"]) == EXIT_OK
    ids = [line.split()[0] for line in capsys.readouterr().out.splitlines()]
    assert ids == [*registry.load(), "spec.shared_volumes"]
    assert len(ids) == 13
