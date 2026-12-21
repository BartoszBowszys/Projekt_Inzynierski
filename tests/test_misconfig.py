"""Testy skanu błędów konfiguracji (misconfiguration): parser, polityka, raporty, CLI, runner Trivy."""

import json

import pytest

from security_gate import cli, trivy
from security_gate.errors import PolicyError, ReportParseError, ScanError
from security_gate.models import Finding, Status
from security_gate.parser import (
    load_config_report,
    load_image_report,
    load_source_report,
    parse_config_report,
    parse_image_report,
    parse_source_report,
)
from security_gate.policy import Policy, evaluate, load_policy, policy_from_dict
from security_gate.reports import build_report, render_html, write_reports

from conftest import FIXTURES, SECRET_MARKER

POLICY = str(FIXTURES.parents[1] / "config" / "policy.yaml")


def fx(name):
    return str(FIXTURES / name)


def misconf(sev, id_="DS-1", avd="AVD-DS-1"):
    return Finding(kind="misconfiguration", scan="config", id=id_, severity=sev, title="t", target="Dockerfile",
                   avd_id=avd, config_type="dockerfile", start_line=1, end_line=1)


def minimal_report(results):
    return {"SchemaVersion": 2, "ArtifactName": "d", "ArtifactType": "filesystem", "Results": results}


# --- parser ------------------------------------------------------------------------------


def test_fail_fixture_is_normalized_into_misconfiguration_kind(fixtures):
    scan = load_config_report(fixtures / "trivy_config_fail.json")
    assert scan.scan == "config" and scan.artifact_type == "filesystem" and scan.from_file is True
    # 7 wpisów w pliku, jeden ma Status PASS i nie jest znaleziskiem
    assert [f.id for f in scan.findings] == ["DS-9003", "DS-9004", "DS-9005", "DS-9006", "DS-9007", "KSV-9009"]
    assert {f.kind for f in scan.findings} == {"misconfiguration"} and {f.scan for f in scan.findings} == {"config"}
    first = scan.findings[0]
    assert (first.severity, first.target, first.avd_id, first.config_type) == ("HIGH", "Dockerfile", "AVD-DS-9003", "dockerfile")
    assert (first.start_line, first.end_line, first.status) == (1, 6, "FAIL")
    assert first.resolution.startswith("Add a USER")
    assert scan.findings[4].severity == "UNKNOWN"  # "SEVERE" nie jest znaną severity
    assert scan.findings[5].target == "deploy/pod.yaml" and scan.findings[5].config_type == "kubernetes"


def test_clean_fixture_and_missing_misconfigurations_yield_no_findings(fixtures):
    assert load_config_report(fixtures / "trivy_config_clean.json").findings == []
    assert parse_config_report(minimal_report(None)).findings == []
    assert parse_config_report(minimal_report([{"Target": "Dockerfile", "Misconfigurations": None}])).findings == []


def test_code_message_and_description_are_never_read(fixtures):
    scan = load_config_report(fixtures / "trivy_config_fail.json")
    assert SECRET_MARKER not in repr(scan)
    assert SECRET_MARKER not in json.dumps([f.to_dict() for f in scan.findings])


def test_to_dict_has_no_secret_value_field(fixtures):
    for f in load_config_report(fixtures / "trivy_config_fail.json").findings:
        d = f.to_dict()
        assert d["kind"] == "misconfiguration" and "value" not in d and "category" not in d
        assert {"avd_id", "config_type", "resolution", "start_line", "end_line"} <= set(d)


def test_missing_and_odd_fields_are_handled_deliberately():
    data = minimal_report([
        {"Misconfigurations": [
            {},  # zupełnie pusty wpis nie może zniknąć po cichu
            {"ID": "DS-1", "Severity": "high", "Status": "FAIL", "CauseMetadata": "oops"},
            {"ID": "DS-2", "Severity": "LOW", "CauseMetadata": {"StartLine": "3", "EndLine": -1}},
            {"ID": "DS-3", "Severity": "LOW", "Status": "pass"},  # reguła spełniona - bez znaleziska
            {"ID": "DS-4", "Severity": "LOW", "Status": "EXCEPTION"},  # nie-PASS traktujemy zachowawczo jako znalezisko
        ]},
    ])
    findings = parse_config_report(data).findings
    assert [f.id for f in findings] == ["(brak-id)", "DS-1", "DS-2", "DS-4"]
    empty, one, two, four = findings
    assert (empty.severity, empty.target, empty.title, empty.start_line) == ("UNKNOWN", "(nieznany plik)", "", None)
    assert (one.severity, one.start_line, one.end_line) == ("HIGH", None, None)  # CauseMetadata nie jest obiektem
    assert (two.start_line, two.end_line) == (None, None)  # nieliczbowe / ujemne linie odrzucone
    assert four.status == "EXCEPTION"


def test_config_parser_ignores_secrets_and_vulnerabilities():
    data = minimal_report([{
        "Target": "x",
        "Secrets": [{"RuleID": "r", "Severity": "CRITICAL"}],
        "Vulnerabilities": [{"VulnerabilityID": "CVE-1", "Severity": "CRITICAL"}],
    }])
    assert parse_config_report(data).findings == []


def test_other_parsers_ignore_misconfigurations():
    img = {"SchemaVersion": 2, "ArtifactName": "i", "ArtifactType": "container_image",
           "Results": [{"Target": "t", "Misconfigurations": [{"ID": "DS-1", "Severity": "HIGH"}]}]}
    assert parse_image_report(img).findings == []
    assert parse_source_report(minimal_report([{"Target": "t", "Misconfigurations": [{"ID": "DS-1", "Severity": "HIGH"}]}])).findings == []


def test_source_and_image_fixtures_do_not_produce_misconfigurations(fixtures):
    assert not [f for f in load_source_report(fixtures / "trivy_secrets_found.json").findings if f.kind == "misconfiguration"]
    assert not [f for f in load_image_report(fixtures / "trivy_image_fail.json").findings if f.kind == "misconfiguration"]


@pytest.mark.parametrize(
    "data",
    [
        [],
        "text",
        {"SchemaVersion": 1, "ArtifactName": "x", "ArtifactType": "filesystem"},
        {"SchemaVersion": 2, "ArtifactName": "x", "ArtifactType": "container_image"},  # raport obrazu podstawiony jako konfiguracja
        {"SchemaVersion": 2, "ArtifactType": "filesystem"},  # brak ArtifactName
        minimal_report({"a": 1}),
        minimal_report(["x"]),
        minimal_report([{"Target": "t", "Misconfigurations": "oops"}]),
        minimal_report([{"Target": "t", "Misconfigurations": {"ID": "DS-1"}}]),
        minimal_report([{"Target": "t", "Misconfigurations": ["DS-1"]}]),
    ],
)
def test_malformed_config_structure_is_error_not_empty_result(data):
    with pytest.raises(ReportParseError):
        parse_config_report(data)


def test_malformed_results_fixture_and_file_errors(fixtures, tmp_path):
    with pytest.raises(ReportParseError, match="Misconfigurations"):
        load_config_report(fixtures / "trivy_config_malformed_results.json")
    with pytest.raises(ReportParseError, match="JSON"):
        load_config_report(fixtures / "malformed.json")
    with pytest.raises(ReportParseError):
        load_config_report(tmp_path / "missing.json")
    with pytest.raises(ReportParseError, match="schematu"):
        load_config_report(fixtures / "trivy_wrong_schema.json")


# --- polityka ----------------------------------------------------------------------------


def test_pass_warning_fail_from_fixtures(fixtures):
    p = Policy()
    assert evaluate(load_config_report(fixtures / "trivy_config_clean.json").findings, p).status is Status.PASS
    assert evaluate(load_config_report(fixtures / "trivy_config_warning.json").findings, p).status is Status.WARNING
    d = evaluate(load_config_report(fixtures / "trivy_config_fail.json").findings, p)
    assert d.status is Status.FAIL
    c = d.counts()["misconfigurations"]
    assert (c["total"], c["fail"], c["warning"], c["suppressed"]) == (6, 3, 2, 0)  # FAIL: HIGH, CRITICAL, HIGH; WARNING: MEDIUM, UNKNOWN
    assert c["by_severity"]["CRITICAL"] == 1 and c["by_severity"]["UNKNOWN"] == 1
    assert d.counts()["vulnerabilities"]["total"] == 0 and d.counts()["secrets"]["total"] == 0
    assert any("błędy konfiguracji" in r and r.startswith("FAIL") for r in d.reasons)


def test_low_severity_is_ok_under_default_policy():
    d = evaluate([misconf("LOW")], Policy())
    assert d.status is Status.PASS and d.evaluations[0].outcome == "OK"


def test_misconfig_thresholds_are_configurable_and_independent_from_vulnerabilities():
    strict = policy_from_dict({"misconfigurations": {"fail_threshold": "MEDIUM", "warn_threshold": "LOW"}})
    assert evaluate([misconf("MEDIUM")], strict).status is Status.FAIL
    assert evaluate([misconf("LOW")], strict).status is Status.WARNING
    lax = policy_from_dict({"misconfigurations": {"fail_threshold": "CRITICAL", "warn_threshold": "NONE"}})
    assert evaluate([misconf("HIGH")], lax).status is Status.PASS
    assert evaluate([misconf("CRITICAL")], lax).status is Status.FAIL
    # progi podatności nie wpływają na błędy konfiguracji i odwrotnie
    vuln_only = policy_from_dict({"vulnerabilities": {"fail_threshold": "CRITICAL", "warn_threshold": "CRITICAL"}})
    assert evaluate([misconf("HIGH")], vuln_only).status is Status.FAIL
    assert strict.fail_threshold == "HIGH" and strict.misconfig_fail_threshold == "MEDIUM"


def test_misconfig_unknown_severity_actions():
    for action, status in (("fail", Status.FAIL), ("warn", Status.WARNING), ("ignore", Status.PASS)):
        p = policy_from_dict({"misconfigurations": {"unknown_severity": action}})
        assert evaluate([misconf("UNKNOWN")], p).status is status


def test_misconfig_ignore_ids_match_id_and_avd_id_and_stay_visible():
    p = policy_from_dict({"misconfigurations": {"ignore_ids": [{"id": "ds-1", "justification": "t"}, {"id": "AVD-KSV-7", "justification": "t"}]}})
    d = evaluate([misconf("CRITICAL"), misconf("CRITICAL", id_="KSV-7", avd="AVD-KSV-7"), misconf("CRITICAL", id_="DS-2", avd="")], p)
    assert [e.outcome for e in d.evaluations] == ["SUPPRESSED", "SUPPRESSED", "FAIL"]
    assert d.counts()["misconfigurations"]["suppressed"] == 2
    assert any("Pominięto 2" in r for r in d.reasons)


def test_misconfig_does_not_use_secret_or_vulnerability_rules():
    p = policy_from_dict({"secrets": {"action": "fail", "ignore_paths": [{"path": "Dockerfile", "justification": "t"}]}, "vulnerabilities": {"ignore_ids": [{"id": "DS-1", "justification": "t"}], "ignore_unfixed": True}})
    assert evaluate([misconf("HIGH")], p).status is Status.FAIL


def test_default_policy_file_has_documented_misconfig_section():
    p = load_policy(FIXTURES.parents[1] / "config" / "policy.yaml")
    assert p == Policy()
    assert p.to_dict()["misconfigurations"] == {
        "fail_threshold": "HIGH", "warn_threshold": "MEDIUM", "unknown_severity": "warn", "ignore_ids": [],
    }


def test_old_policy_without_misconfig_section_still_valid():
    p = policy_from_dict({"version": 1, "vulnerabilities": {"fail_threshold": "CRITICAL"}, "secrets": {"action": "warn"}})
    assert p.misconfig_fail_threshold == "HIGH" and p.misconfig_warn_threshold == "MEDIUM"


@pytest.mark.parametrize(
    "raw",
    [
        {"misconfigurations": []},
        {"misconfigurations": {"typo": 1}},
        {"misconfigurations": {"fail_threshold": "SEVERE"}},
        {"misconfigurations": {"fail_threshold": "LOW", "warn_threshold": "HIGH"}},
        {"misconfigurations": {"unknown_severity": "maybe"}},
        {"misconfigurations": {"ignore_ids": "DS-1"}},
        {"misconfigurations": {"ignore_ids": [1]}},
        {"misconfigurations": {"ignore_ids": ["DS-1"]}},
    ],
)
def test_invalid_misconfig_policy_is_error(raw):
    with pytest.raises(PolicyError):
        policy_from_dict(raw)


# --- raporty -----------------------------------------------------------------------------


def make_report(fixtures, config="trivy_config_fail.json", extra=()):
    scans = [load_config_report(fixtures / config), *extra]
    policy = Policy()
    return build_report(scans, policy, evaluate([f for s in scans for f in s.findings], policy))


def test_json_report_contains_misconfig_findings_counts_and_metadata(fixtures):
    r = make_report(fixtures)
    assert r["status"] == "FAIL" and r["exit_code"] == 1
    assert [s["scan"] for s in r["scans"]] == ["config"] and r["scans"][0]["finding_count"] == 6
    assert r["counts"]["misconfigurations"]["total"] == 6 and r["counts"]["misconfigurations"]["fail"] == 3
    assert r["policy"]["misconfigurations"]["fail_threshold"] == "HIGH"
    assert {f["kind"] for f in r["findings"]} == {"misconfiguration"}
    assert all("value" not in f and f["policy_outcome"] and f["policy_reason"] for f in r["findings"])
    assert any("misconfiguration" in n for n in r["notes"])


def test_findings_of_all_three_kinds_stay_distinct_in_one_report(fixtures):
    extra = [load_image_report(fixtures / "trivy_image_warning.json"), load_source_report(fixtures / "trivy_secrets_found.json")]
    r = make_report(fixtures, extra=extra)
    kinds = [f["kind"] for f in r["findings"]]
    assert kinds.count("misconfiguration") == 6 and kinds.count("secret") == 2 and kinds.count("vulnerability") == 2
    assert all(f["value"] == "[REDACTED]" for f in r["findings"] if f["kind"] == "secret")
    assert all("value" not in f for f in r["findings"] if f["kind"] != "secret")
    html = render_html(r)
    assert "Błędy konfiguracji (misconfiguration)" in html and "Podatności obrazu" in html and "Sekrety w katalogu źródłowym" in html


def test_reports_without_config_scan_are_unchanged_in_shape(fixtures):
    scans = [load_image_report(fixtures / "trivy_image_clean.json")]
    r = build_report(scans, Policy(), evaluate([], Policy()))
    assert r["counts"]["misconfigurations"]["total"] == 0
    html = render_html(r)
    assert "Błędy konfiguracji" not in html  # brak skanu konfiguracji = brak sekcji i wiersza w podsumowaniu
    assert len(r["notes"]) == 1


def test_html_escapes_misconfig_strings_and_has_no_code_or_secret(fixtures, tmp_path):
    r = make_report(fixtures)
    html = render_html(r)
    assert "<script>alert(1)</script>" not in html and "<script" not in html.lower()
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<b>non-root</b>" not in html and "&lt;b&gt;non-root&lt;/b&gt;" in html
    assert "[REDACTED]" not in html  # tylko sekrety mają kolumnę wartości
    json_path, html_path = write_reports(r, tmp_path)
    for text in (json_path.read_text(encoding="utf-8"), html_path.read_text(encoding="utf-8"), json.dumps(r)):
        assert SECRET_MARKER not in text


def test_html_escapes_misconfig_target_and_attribute_fields():
    f = Finding(kind="misconfiguration", scan="config", id='"><img src=x onerror=alert(1)>', severity="HIGH",
                title="<i>t</i>", target='<u>"file"</u>', config_type="<s>", resolution="<em>fix</em>", start_line=1, end_line=2)
    policy = Policy()
    html = render_html(build_report([], policy, evaluate([f], policy)))
    assert "<img src=x" not in html and "&lt;img src=x" in html
    for raw in ("<i>t</i>", "<u>", "<s>", "<em>"):
        assert raw not in html


def test_error_report_for_malformed_config_is_not_pass(tmp_path):
    r = build_report([], None, None, error="Nieprawidłowa struktura raportu Trivy: Misconfigurations musi być listą obiektów")
    assert r["status"] == "ERROR" and r["findings"] == [] and r["counts"] is None
    write_reports(r, tmp_path)


# --- CLI ---------------------------------------------------------------------------------


def run(tmp_path, *args, policy=POLICY):
    out = tmp_path / "out"
    code = cli.main(["scan", "--policy", policy, "--output-dir", str(out), *args])
    report = json.loads((out / "security-gate-report.json").read_text(encoding="utf-8"))
    return code, report, out


def test_cli_pass_warning_fail_for_misconfig_report(tmp_path):
    code, rep, _ = run(tmp_path, "--misconfig-report", fx("trivy_config_clean.json"))
    assert (code, rep["status"]) == (0, "PASS")
    code, rep, _ = run(tmp_path, "--misconfig-report", fx("trivy_config_warning.json"))
    assert (code, rep["status"]) == (0, "WARNING")
    code, rep, out = run(tmp_path, "--misconfig-report", fx("trivy_config_fail.json"))
    assert (code, rep["status"], rep["exit_code"]) == (1, "FAIL", 1)
    assert "Błędy konfiguracji" in (out / "security-gate-report.html").read_text(encoding="utf-8")


def test_cli_warning_as_failure_applies_to_misconfig(tmp_path):
    strict = tmp_path / "strict.yaml"
    strict.write_text("ci:\n  fail_on_warning: true\n")
    code, rep, _ = run(tmp_path, "--misconfig-report", fx("trivy_config_warning.json"), policy=str(strict))
    assert (code, rep["status"]) == (10, "WARNING")


def test_cli_policy_controls_misconfig_outcome(tmp_path):
    lax = tmp_path / "lax.yaml"
    lax.write_text("misconfigurations:\n  fail_threshold: NONE\n  warn_threshold: NONE\n  unknown_severity: ignore\n")
    code, rep, _ = run(tmp_path, "--misconfig-report", fx("trivy_config_fail.json"), policy=str(lax))
    assert (code, rep["status"]) == (0, "PASS")


def test_cli_combines_all_scans_after_parsing_and_no_leak_in_console(tmp_path, capsys):
    code, rep, out = run(
        tmp_path, "--image-report", fx("trivy_image_clean.json"), "--source-report", fx("trivy_secrets_clean.json"),
        "--misconfig-report", fx("trivy_config_fail.json"),
    )
    assert (code, rep["status"]) == (1, "FAIL")
    assert [s["scan"] for s in rep["scans"]] == ["image", "source", "config"]
    captured = capsys.readouterr()
    assert "misconfigurations: razem 6, FAIL 3, WARNING 2" in captured.out
    assert "[FAIL] HIGH DS-9003 Dockerfile:1" in captured.out
    assert "[WARNING] UNKNOWN DS-9007 Dockerfile\n" in captured.out  # brak linii: bez ":None"
    assert ":None" not in captured.out
    assert SECRET_MARKER not in captured.out + captured.err
    for f in out.iterdir():
        assert SECRET_MARKER not in f.read_text(encoding="utf-8")


def test_cli_console_omits_misconfig_row_without_config_scan(tmp_path, capsys):
    run(tmp_path, "--image-report", fx("trivy_image_clean.json"))
    assert "misconfigurations:" not in capsys.readouterr().out


def test_cli_malformed_misconfig_results_is_error_not_pass(tmp_path):
    code, rep, out = run(tmp_path, "--misconfig-report", fx("trivy_config_malformed_results.json"))
    assert (code, rep["status"]) == (3, "ERROR") and "Misconfigurations" in rep["error"]
    assert "ERROR" in (out / "security-gate-report.html").read_text(encoding="utf-8")


def test_cli_missing_malformed_and_wrong_type_misconfig_reports_are_errors(tmp_path):
    assert run(tmp_path, "--misconfig-report", str(tmp_path / "missing.json"))[0] == 3
    assert run(tmp_path, "--misconfig-report", fx("malformed.json"))[0] == 3
    assert run(tmp_path, "--misconfig-report", fx("trivy_image_clean.json"))[0] == 3  # raport obrazu nie jest raportem konfiguracji


def test_cli_misconfig_policy_error_is_error(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("misconfigurations:\n  fail_threshold: SEVERE\n")
    code, rep, _ = run(tmp_path, "--misconfig-report", fx("trivy_config_clean.json"), policy=str(bad))
    assert (code, rep["status"]) == (3, "ERROR")


def test_cli_scanner_failure_for_misconfig_is_error_distinct_from_fail(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise ScanError("Trivy zakończył się kodem 1")

    monkeypatch.setattr(cli, "scan_config", boom)
    code, rep, _ = run(tmp_path, "--misconfig", str(tmp_path))
    assert (code, rep["status"]) == (3, "ERROR") and "kodem 1" in rep["error"]


def test_cli_live_misconfig_path_with_fake_scanner(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "scan_config", lambda *a, **k: load_config_report(fx("trivy_config_fail.json")))
    code, rep, _ = run(tmp_path, "--misconfig", str(tmp_path))
    assert (code, rep["status"]) == (1, "FAIL")


def test_cli_misconfig_and_report_are_mutually_exclusive(tmp_path):
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", "--misconfig", str(tmp_path), "--misconfig-report", fx("trivy_config_clean.json")])
    assert exc.value.code == 2


def test_cli_misconfig_only_counts_as_a_target(tmp_path):
    # sam skan konfiguracji wystarcza jako cel; brak jakiegokolwiek celu to nadal błąd użycia
    assert run(tmp_path, "--misconfig-report", fx("trivy_config_clean.json"))[0] == 0
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", "--policy", POLICY, "--output-dir", str(tmp_path / "none")])
    assert exc.value.code == 2


# --- runner Trivy ------------------------------------------------------------------------


class FakeProc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


def fake_run_factory(report="trivy_config_fail.json", returncode=0, write=True, stderr=""):
    calls = []

    def fake_run(cmd, **kw):
        calls.append((cmd, kw))
        if cmd[1] == "version":
            return FakeProc(stdout=json.dumps({"Version": "0.77.0"}))
        if write and returncode == 0:
            out = cmd[cmd.index("--output") + 1]
            with open(out, "wb") as fh:
                fh.write((FIXTURES / report).read_bytes())
        return FakeProc(returncode=returncode, stderr=stderr)

    return fake_run, calls


def test_config_scan_uses_argument_array_and_misconfig_scanner_only(monkeypatch, tmp_path):
    fake, calls = fake_run_factory()
    monkeypatch.setattr(trivy.subprocess, "run", fake)
    scan = trivy.scan_config(tmp_path, "trivy", timeout=30)
    cmd, kw = calls[0]
    assert isinstance(cmd, list) and cmd[:2] == ["trivy", "fs"]
    assert cmd[cmd.index("--scanners") + 1] == "misconfig" and cmd[cmd.index("--format") + 1] == "json"
    assert "secret" not in cmd and "vuln" not in cmd and not kw.get("shell") and kw["timeout"] == 60
    assert scan.scan == "config" and scan.trivy_version == "0.77.0" and scan.from_file is False and len(scan.findings) == 6


def test_secret_and_config_scans_are_separate_trivy_invocations(monkeypatch, tmp_path):
    fake, calls = fake_run_factory()
    monkeypatch.setattr(trivy.subprocess, "run", fake)
    trivy.scan_config(tmp_path)
    scanners = [c[0][c[0].index("--scanners") + 1] for c in calls if c[0][1] == "fs"]
    assert scanners == ["misconfig"]


def test_config_scan_nonzero_exit_is_scan_error(monkeypatch, tmp_path):
    fake, _ = fake_run_factory(returncode=1, stderr="FATAL boom")
    monkeypatch.setattr(trivy.subprocess, "run", fake)
    with pytest.raises(ScanError, match="kodem 1"):
        trivy.scan_config(tmp_path)


def test_config_scan_missing_output_and_malformed_output_are_errors(monkeypatch, tmp_path):
    fake, _ = fake_run_factory(write=False)
    monkeypatch.setattr(trivy.subprocess, "run", fake)
    with pytest.raises(ReportParseError):
        trivy.scan_config(tmp_path)
    fake, _ = fake_run_factory(report="trivy_config_malformed_results.json")
    monkeypatch.setattr(trivy.subprocess, "run", fake)
    with pytest.raises(ReportParseError):
        trivy.scan_config(tmp_path)


def test_config_scan_directory_must_exist(tmp_path):
    with pytest.raises(ScanError):
        trivy.scan_config(tmp_path / "nope")
