import pytest

from security_gate.errors import PolicyError
from security_gate.models import Finding, Status
from security_gate.parser import load_image_report, load_source_report
from security_gate.policy import (
    EXIT_ERROR, EXIT_FAIL, EXIT_PASS, EXIT_WARNING_AS_FAILURE,
    Policy, evaluate, exit_code_for, load_policy, policy_from_dict,
)


def vuln(sev, id_="CVE-1", fixed="1.1"):
    return Finding(kind="vulnerability", scan="image", id=id_, severity=sev, title="t", target="img",
                   package="p", installed_version="1.0", fixed_version=fixed)


def secret(path="a.env"):
    return Finding(kind="secret", scan="source", id="rule", severity="HIGH", title="t", target=path, start_line=1, end_line=1)


def test_default_policy_file_loads(tmp_path):
    from pathlib import Path
    p = load_policy(Path(__file__).parents[1] / "config" / "policy.yaml")
    assert p == Policy()


def test_pass_warning_fail_from_fixtures(fixtures):
    p = Policy()
    assert evaluate(load_image_report(fixtures / "trivy_image_clean.json").findings, p).status is Status.PASS
    assert evaluate(load_image_report(fixtures / "trivy_image_warning.json").findings, p).status is Status.WARNING
    d = evaluate(load_image_report(fixtures / "trivy_image_fail.json").findings, p)
    assert d.status is Status.FAIL
    assert d.counts()["vulnerabilities"]["fail"] == 3  # CRITICAL, HIGH, HIGH(GHSA)
    assert d.counts()["vulnerabilities"]["warning"] == 2  # MEDIUM + UNKNOWN(warn)
    assert any("FAIL" in r for r in d.reasons)


def test_thresholds_are_configurable():
    strict = policy_from_dict({"vulnerabilities": {"fail_threshold": "MEDIUM", "warn_threshold": "LOW"}})
    assert evaluate([vuln("MEDIUM")], strict).status is Status.FAIL
    assert evaluate([vuln("LOW")], strict).status is Status.WARNING
    lax = policy_from_dict({"vulnerabilities": {"fail_threshold": "CRITICAL", "warn_threshold": "NONE"}})
    assert evaluate([vuln("HIGH")], lax).status is Status.PASS
    assert evaluate([vuln("CRITICAL")], lax).status is Status.FAIL


def test_unknown_severity_actions():
    for action, status in (("fail", Status.FAIL), ("warn", Status.WARNING), ("ignore", Status.PASS)):
        p = policy_from_dict({"vulnerabilities": {"unknown_severity": action}})
        assert evaluate([vuln("UNKNOWN")], p).status is status


def test_ignore_unfixed_and_ignore_ids_are_suppressed_but_visible():
    p = policy_from_dict({"vulnerabilities": {"ignore_unfixed": True, "ignore_ids": [{"id": "cve-2", "justification": "synthetic test"}]}})
    d = evaluate([vuln("CRITICAL", fixed=""), vuln("CRITICAL", id_="CVE-2")], p)
    assert d.status is Status.PASS
    assert [e.outcome for e in d.evaluations] == ["SUPPRESSED", "SUPPRESSED"]
    assert d.counts()["vulnerabilities"]["suppressed"] == 2
    assert any("Pominięto 2" in r for r in d.reasons)


def test_secret_policy_actions_and_ignore_paths(fixtures):
    findings = load_source_report(fixtures / "trivy_secrets_found.json").findings
    assert evaluate(findings, Policy()).status is Status.FAIL
    assert evaluate(findings, policy_from_dict({"secrets": {"action": "warn"}})).status is Status.WARNING
    assert evaluate(findings, policy_from_dict({"secrets": {"action": "ignore"}})).status is Status.PASS
    p = policy_from_dict({"secrets": {"ignore_paths": [{"path": "tests/data/*", "justification": "synthetic test data"}]}})
    d = evaluate(findings, p)
    assert d.status is Status.FAIL  # config/settings.env nadal naruszenie
    assert [e.outcome for e in d.evaluations] == ["FAIL", "SUPPRESSED"]
    assert evaluate([secret("tests/data/x.txt")], p).status is Status.PASS


def test_secret_reasons_do_not_contain_values(fixtures):
    from conftest import SECRET_MARKER
    d = evaluate(load_source_report(fixtures / "trivy_secrets_found.json").findings, Policy())
    assert SECRET_MARKER not in " ".join(d.reasons) + " ".join(e.reason for e in d.evaluations)


def test_vulnerability_and_secret_findings_combine_after_parsing(fixtures):
    findings = load_image_report(fixtures / "trivy_image_warning.json").findings + secret_findings(fixtures)
    d = evaluate(findings, Policy())
    assert d.status is Status.FAIL
    assert d.counts()["vulnerabilities"]["total"] == 2 and d.counts()["secrets"]["total"] == 2


def secret_findings(fixtures):
    return load_source_report(fixtures / "trivy_secrets_found.json").findings


@pytest.mark.parametrize(
    "raw",
    [
        {"bogus": 1},
        {"version": 2},
        {"vulnerabilities": {"fail_threshold": "SEVERE"}},
        {"vulnerabilities": {"fail_threshold": "LOW", "warn_threshold": "HIGH"}},
        {"vulnerabilities": {"unknown_severity": "maybe"}},
        {"vulnerabilities": {"ignore_ids": "CVE-1"}},
        {"vulnerabilities": {"ignore_ids": ["CVE-1"]}},  # goły napis bez uzasadnienia
        {"vulnerabilities": {"ignore_unfixed": "yes"}},
        {"vulnerabilities": {"typo_key": 1}},
        {"secrets": {"action": "explode"}},
        {"secrets": []},
        {"ci": {"fail_on_warning": "no"}},
        [],
    ],
)
def test_invalid_policy_is_error(raw):
    with pytest.raises(PolicyError):
        policy_from_dict(raw)


def test_policy_file_errors(tmp_path):
    with pytest.raises(PolicyError):
        load_policy(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("a: [unclosed")
    with pytest.raises(PolicyError):
        load_policy(bad)
    empty = tmp_path / "empty.yaml"
    empty.write_text("")
    assert load_policy(empty) == Policy()


def test_exit_codes_are_deterministic():
    assert exit_code_for(Status.PASS) == EXIT_PASS == 0
    assert exit_code_for(Status.WARNING, Policy()) == 0
    assert exit_code_for(Status.WARNING, Policy(fail_on_warning=True)) == EXIT_WARNING_AS_FAILURE == 10
    assert exit_code_for(Status.FAIL, Policy()) == EXIT_FAIL == 1
    assert exit_code_for(Status.ERROR) == EXIT_ERROR == 3
