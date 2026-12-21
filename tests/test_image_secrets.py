"""Skan sekretów w obrazie (trivy image --scanners secret): parser, deduplikacja, redakcja, polityka, CLI, runner.

Wszystkie dane są syntetyczne; SECRET_MARKER udaje wartość sekretu i nigdy nie może trafić do wyników.
"""

import json
import subprocess

import pytest

from security_gate import cli, trivy
from security_gate.errors import ReportParseError, ScanError
from security_gate.models import Status
from security_gate.parser import (
    load_image_report,
    load_image_secret_report,
    load_source_report,
    parse_image_report,
    parse_image_secret_report,
    parse_source_report,
    secret_dedup_key,
)
from security_gate.policy import Policy, evaluate, policy_from_dict
from security_gate.reports import build_report, render_html, write_reports

from conftest import FIXTURES, SECRET_MARKER

POLICY = str(FIXTURES.parents[1] / "config" / "policy.yaml")
FORBIDDEN_KEYS = {"Match", "Code", "Layer", "ImageConfig"}


def fx(name):
    return str(FIXTURES / name)


def image_secret_doc(*results, **extra):
    return {"SchemaVersion": 2, "ArtifactName": "demo-app:ci", "ArtifactType": "container_image", "Results": list(results), **extra}


def secret(rule="r1", severity="HIGH", start=1, end=1, **extra):
    return {"RuleID": rule, "Category": "Generic", "Severity": severity, "Title": "t", "StartLine": start, "EndLine": end, **extra}


class GuardedDict(dict):
    """Słownik, który wywala test, gdy parser dotknie pól z wartością sekretu (Match/Code/Layer/ImageConfig)."""

    def _check(self, key):
        if key in FORBIDDEN_KEYS:
            raise AssertionError(f"parser odczytał zabronione pole {key!r}")

    def get(self, key, default=None):
        self._check(key)
        return super().get(key, default)

    def __getitem__(self, key):
        self._check(key)
        return super().__getitem__(key)

    def __contains__(self, key):
        self._check(key)
        return super().__contains__(key)

    def __iter__(self):
        raise AssertionError("parser nie może iterować po słowniku z polami wrażliwymi")

    def items(self):
        raise AssertionError("parser nie może iterować po słowniku z polami wrażliwymi")

    def values(self):
        raise AssertionError("parser nie może iterować po słowniku z polami wrażliwymi")


def guard(obj):
    if isinstance(obj, dict):
        return GuardedDict({k: guard(v) for k, v in dict.items(obj)})
    if isinstance(obj, list):
        return [guard(v) for v in obj]
    return obj


# --- parser: normalizacja -------------------------------------------------------------------


def test_fixture_is_normalized_into_secret_kind_with_image_secret_scan(fixtures):
    scan = load_image_secret_report(fixtures / "trivy_image_secrets_found.json")
    assert scan.scan == "image_secret" and scan.artifact_type == "container_image" and scan.from_file is True
    assert scan.image_id == "sha256:" + "c" * 64 and scan.repo_tags == ["demo-app:ci"] and scan.os_family == "debian"
    assert {f.kind for f in scan.findings} == {"secret"} and {f.scan for f in scan.findings} == {"image_secret"}
    first = scan.findings[0]
    assert (first.id, first.target, first.start_line, first.end_line, first.category) == ("generic-api-token", "/app/.env", 2, 2, "Generic")
    assert first.to_dict()["value"] == "[REDACTED]" and first.to_dict()["scan"] == "image_secret"


def test_clean_and_missing_results_yield_no_findings(fixtures):
    assert load_image_secret_report(fixtures / "trivy_image_secrets_clean.json").findings == []
    for doc in (image_secret_doc(), {**image_secret_doc(), "Results": None}, image_secret_doc({"Target": "t", "Secrets": None})):
        assert parse_image_secret_report(doc).findings == []


def test_missing_and_unknown_fields_are_handled_deliberately():
    doc = image_secret_doc({"Target": "", "Secrets": [{"Severity": "bogus"}, {"RuleID": "x", "StartLine": -1, "EndLine": True}]})
    a, b = parse_image_secret_report(doc).findings
    assert (a.id, a.severity, a.target, a.start_line) == ("(brak-reguły)", "UNKNOWN", "(nieznany plik)", None)
    assert (b.id, b.start_line, b.end_line) == ("x", None, None)


# --- parser: osobne pola (podatności / sekrety / konfiguracja) ------------------------------


def test_image_secret_parser_ignores_vulnerabilities_and_misconfigurations(fixtures):
    scan = load_image_secret_report(fixtures / "trivy_image_secrets_found.json")
    assert all(f.kind == "secret" for f in scan.findings)  # fixture zawiera Vulnerabilities (CVE-2099-0001), ale nie jest czytane
    doc = image_secret_doc({"Target": "t", "Vulnerabilities": [{"VulnerabilityID": "CVE-2099-1", "Severity": "HIGH"}],
                            "Misconfigurations": [{"ID": "DS-1", "Severity": "HIGH"}]})
    assert parse_image_secret_report(doc).findings == []


def test_vulnerability_parser_ignores_image_secrets_in_the_same_report(fixtures):
    # fixture ma jeden wpis Vulnerabilities (CVE-2099-0001) obok Secrets: raport podatności czyta tylko pierwszy
    assert [(f.kind, f.id) for f in load_image_report(fixtures / "trivy_image_secrets_found.json").findings] == [("vulnerability", "CVE-2099-0001")]
    mixed = image_secret_doc({"Target": "t", "Secrets": [secret()],
                              "Vulnerabilities": [{"VulnerabilityID": "CVE-2099-1", "PkgName": "p", "Severity": "HIGH"}]})
    assert [(f.kind, f.id) for f in parse_image_report(mixed).findings] == [("vulnerability", "CVE-2099-1")]
    assert [(f.kind, f.scan) for f in parse_image_secret_report(mixed).findings] == [("secret", "image_secret")]


def test_source_secret_report_is_not_accepted_as_image_secret_report_and_vice_versa(fixtures):
    with pytest.raises(ReportParseError):
        parse_image_secret_report(json.loads((fixtures / "trivy_secrets_found.json").read_text(encoding="utf-8")))
    with pytest.raises(ReportParseError):
        parse_source_report(json.loads((fixtures / "trivy_image_secrets_found.json").read_text(encoding="utf-8")))


def test_source_and_image_secret_findings_stay_distinct_in_metadata(fixtures):
    src = load_source_report(fixtures / "trivy_secrets_found.json")
    img = load_image_secret_report(fixtures / "trivy_image_secrets_found.json")
    assert {f.scan for f in src.findings} == {"source"} and {f.scan for f in img.findings} == {"image_secret"}
    assert src.metadata_dict()["scan"] == "source" and img.metadata_dict()["scan"] == "image_secret"
    assert src.metadata_dict()["duplicates_removed"] == 0


# --- parser: redakcja -----------------------------------------------------------------------


def test_parser_never_reads_match_code_layer_or_image_config(fixtures):
    data = json.loads((fixtures / "trivy_image_secrets_found.json").read_text(encoding="utf-8"))
    assert SECRET_MARKER in json.dumps(data)  # fixture naprawdę niesie "wartość" w polach zabronionych
    scan = parse_image_secret_report(guard(data))
    assert len(scan.findings) == 4


def test_findings_and_metadata_contain_no_secret_value(fixtures):
    scan = load_image_secret_report(fixtures / "trivy_image_secrets_found.json")
    blob = repr(scan) + json.dumps([f.to_dict() for f in scan.findings]) + json.dumps(scan.metadata_dict())
    assert SECRET_MARKER not in blob
    assert all(set(f.to_dict()) >= {"value"} and f.to_dict()["value"] == "[REDACTED]" for f in scan.findings)


def test_image_config_secret_uses_shared_model_and_is_redacted(tmp_path):
    data = image_secret_doc({
        "Target": "image configuration",
        "Secrets": [secret("github-pat", "CRITICAL", 34, 34, Match=SECRET_MARKER, Code=SECRET_MARKER)],
    })
    scan = parse_image_secret_report(data)
    assert len(scan.findings) == 1
    assert (scan.findings[0].kind, scan.findings[0].scan, scan.findings[0].id) == ("secret", "image_secret", "github-pat")
    assert evaluate(scan.findings, Policy()).status is Status.FAIL
    report = build_report([scan], Policy(), evaluate(scan.findings, Policy()))
    write_reports(report, tmp_path)
    serialized = json.dumps(report) + (tmp_path / "security-gate-report.html").read_text(encoding="utf-8")
    assert SECRET_MARKER not in serialized and "[REDACTED]" in serialized


# --- deduplikacja ---------------------------------------------------------------------------


def test_duplicates_across_layers_are_merged_with_stable_key(fixtures):
    scan = load_image_secret_report(fixtures / "trivy_image_secrets_found.json")
    keys = [secret_dedup_key(f) for f in scan.findings]
    assert keys == [
        ("generic-api-token", "/app/.env", 2, 2),
        ("synthetic-rule", "/app/.env", 10, 12),
        ("generic-api-token", "/app/.env", 7, 7),
        ("generic-api-token", "/opt/service/settings.ini", 4, 4),
    ]
    assert len(set(keys)) == len(keys) and scan.duplicates_removed == 2


def test_duplicate_keeps_highest_severity_regardless_of_order(fixtures):
    scan = load_image_secret_report(fixtures / "trivy_image_secrets_found.json")
    by_key = {secret_dedup_key(f): f.severity for f in scan.findings}
    assert by_key[("generic-api-token", "/app/.env", 2, 2)] == "HIGH"  # HIGH, potem MEDIUM
    assert by_key[("generic-api-token", "/opt/service/settings.ini", 4, 4)] == "HIGH"  # LOW, potem HIGH


def test_dedup_key_ignores_layer_but_not_rule_path_or_lines():
    same_layer_different = [
        {"Target": "a", "Secrets": [secret("r", start=1, end=1, Layer={"DiffID": "sha256:1"}), secret("r", start=1, end=1, Layer={"DiffID": "sha256:2"})]},
        {"Target": "a", "Secrets": [secret("r2", start=1, end=1)]},  # inna reguła
        {"Target": "b", "Secrets": [secret("r", start=1, end=1)]},  # inny plik
        {"Target": "a", "Secrets": [secret("r", start=1, end=2)]},  # inne linie
        {"Target": "a", "Secrets": [secret("r", start=None, end=None)]},  # brak linii to osobny klucz
    ]
    scan = parse_image_secret_report(image_secret_doc(*same_layer_different))
    assert len(scan.findings) == 5 and scan.duplicates_removed == 1


def test_dedup_applies_only_to_image_secret_scan():
    doc = {"SchemaVersion": 2, "ArtifactName": "d", "ArtifactType": "filesystem",
           "Results": [{"Target": "a", "Secrets": [secret(), secret()]}]}
    assert len(parse_source_report(doc).findings) == 2


def test_duplicates_removed_is_reported_in_scan_metadata(fixtures):
    r = make_report(fixtures)
    meta = next(s for s in r["scans"] if s["scan"] == "image_secret")
    assert meta["duplicates_removed"] == 2 and meta["finding_count"] == 4


# --- złośliwy / zniekształcony wejściowy JSON ------------------------------------------------


@pytest.mark.parametrize(
    "data",
    [
        [],
        "text",
        {"SchemaVersion": 1, "ArtifactName": "x", "ArtifactType": "container_image"},
        {"ArtifactName": "x", "ArtifactType": "container_image"},
        {"SchemaVersion": 2, "ArtifactName": "x", "ArtifactType": "filesystem"},
        {"SchemaVersion": 2, "ArtifactType": "container_image"},
        {"SchemaVersion": 2, "ArtifactName": "x", "ArtifactType": "container_image", "Results": {"a": 1}},
        {"SchemaVersion": 2, "ArtifactName": "x", "ArtifactType": "container_image", "Results": ["x"]},
        {"SchemaVersion": 2, "ArtifactName": "x", "ArtifactType": "container_image", "Results": [{"Target": "t", "Secrets": "oops"}]},
        {"SchemaVersion": 2, "ArtifactName": "x", "ArtifactType": "container_image", "Results": [{"Target": "t", "Secrets": ["x"]}]},
    ],
)
def test_malformed_structure_is_error_not_empty_result(data):
    with pytest.raises(ReportParseError):
        parse_image_secret_report(data)


def test_malformed_fixture_and_file_errors(fixtures, tmp_path):
    with pytest.raises(ReportParseError):
        load_image_secret_report(fixtures / "trivy_image_secrets_malformed.json")
    with pytest.raises(ReportParseError):
        load_image_secret_report(fixtures / "malformed.json")
    with pytest.raises(ReportParseError):
        load_image_secret_report(tmp_path / "missing.json")
    empty = tmp_path / "empty.json"
    empty.write_text("  ")
    with pytest.raises(ReportParseError, match="pusty"):
        load_image_secret_report(empty)


def test_json_error_does_not_echo_document(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text('{"Secrets": [{"Match": "' + SECRET_MARKER + '"', encoding="utf-8")
    with pytest.raises(ReportParseError) as exc:
        load_image_secret_report(p)
    assert SECRET_MARKER not in str(exc.value)


# --- polityka -------------------------------------------------------------------------------


def image_findings(fixtures):
    return load_image_secret_report(fixtures / "trivy_image_secrets_found.json").findings


def test_same_secrets_policy_applies_to_image_secrets(fixtures):
    findings = image_findings(fixtures)
    d = evaluate(findings, Policy())
    assert d.status is Status.FAIL and all(e.outcome == "FAIL" for e in d.evaluations)
    d = evaluate(findings, Policy(secrets_action="warn"))
    assert d.status is Status.WARNING and all(e.outcome == "WARNING" for e in d.evaluations)
    d = evaluate(findings, Policy(secrets_action="ignore"))
    assert d.status is Status.PASS and all(e.outcome == "SUPPRESSED" for e in d.evaluations)


def test_secrets_ignore_paths_apply_to_image_paths(fixtures):
    d = evaluate(image_findings(fixtures), policy_from_dict({"secrets": {"ignore_paths": [{"path": "/app/*", "justification": "synthetic test"}]}}))
    outcomes = {e.finding.target: e.outcome for e in d.evaluations}
    assert outcomes == {"/app/.env": "SUPPRESSED", "/opt/service/settings.ini": "FAIL"} and d.status is Status.FAIL


def test_image_secret_reasons_mention_image_count_without_values(fixtures):
    d = evaluate(image_findings(fixtures) + load_source_report(fixtures / "trivy_secrets_found.json").findings, Policy())
    secret_reason = next(r for r in d.reasons if "wykryto sekrety" in r)
    assert "(6, w tym w obrazie: 4)" in secret_reason
    assert SECRET_MARKER not in " ".join(d.reasons)
    only_source = evaluate(load_source_report(fixtures / "trivy_secrets_found.json").findings, Policy())
    assert "w tym w obrazie" not in " ".join(only_source.reasons)  # komunikat sekretów katalogu bez zmian


def test_image_secret_does_not_use_vulnerability_thresholds(fixtures):
    d = evaluate(image_findings(fixtures), policy_from_dict({"vulnerabilities": {"fail_threshold": "NONE", "warn_threshold": "NONE"}}))
    assert d.status is Status.FAIL


# --- raporty --------------------------------------------------------------------------------


def make_report(fixtures, policy=None):
    policy = policy or Policy()
    scans = [load_image_report(fixtures / "trivy_image_fail.json"), load_source_report(fixtures / "trivy_secrets_found.json"),
             load_image_secret_report(fixtures / "trivy_image_secrets_found.json")]
    return build_report(scans, policy, evaluate([f for s in scans for f in s.findings], policy))


def test_report_keeps_scans_distinct_and_redacted(fixtures):
    r = make_report(fixtures)
    assert [s["scan"] for s in r["scans"]] == ["image", "source", "image_secret"]
    secrets = [f for f in r["findings"] if f["kind"] == "secret"]
    assert sorted({f["scan"] for f in secrets}) == ["image_secret", "source"] and len(secrets) == 6
    assert r["counts"]["secrets"]["total"] == 6 and r["counts"]["vulnerabilities"]["total"] == 5  # tylko z trivy_image_fail.json
    assert all(f["value"] == "[REDACTED]" and f["policy_outcome"] == "FAIL" for f in secrets)
    assert any("image_secret" in n for n in r["notes"])


def test_report_without_image_secret_scan_is_unchanged(fixtures):
    scans = [load_source_report(fixtures / "trivy_secrets_found.json")]
    r = build_report(scans, Policy(), evaluate(scans[0].findings, Policy()))
    assert len(r["notes"]) == 1 and "Sekrety w obrazie" not in render_html(r)


def test_secret_value_never_in_image_secret_json_html_or_files(fixtures, tmp_path):
    r = make_report(fixtures)
    json_path, html_path = write_reports(r, tmp_path)
    for text in (json_path.read_text(encoding="utf-8"), html_path.read_text(encoding="utf-8"), json.dumps(r), render_html(r)):
        assert SECRET_MARKER not in text
    html = html_path.read_text(encoding="utf-8")
    assert "Sekrety w obrazie kontenera" in html and "Sekrety w katalogu źródłowym" in html and "Plik w obrazie" in html
    assert "[REDACTED]" in html


def test_html_escapes_image_secret_strings(fixtures):
    html = render_html(make_report(fixtures))
    assert "<b>rule</b>" not in html and "&lt;b&gt;rule&lt;/b&gt;" in html
    scan = load_image_secret_report(fixtures / "trivy_image_secrets_found.json")
    scan.artifact_name = '"><img src=x onerror=alert(1)>'
    r = build_report([scan], Policy(), evaluate(scan.findings, Policy()))
    assert "<img src=x" not in render_html(r)


# --- CLI ------------------------------------------------------------------------------------


def run(tmp_path, *args, policy=POLICY):
    out = tmp_path / "out"
    code = cli.main(["scan", "--policy", policy, "--output-dir", str(out), *args])
    return code, json.loads((out / "security-gate-report.json").read_text(encoding="utf-8")), out


def test_cli_image_secrets_report_fail_by_default_and_no_console_leak(tmp_path, capsys):
    code, rep, out = run(tmp_path, "--image-secrets-report", fx("trivy_image_secrets_found.json"))
    assert (code, rep["status"]) == (1, "FAIL")
    assert [s["scan"] for s in rep["scans"]] == ["image_secret"] and rep["counts"]["secrets"]["total"] == 4
    captured = capsys.readouterr()
    assert SECRET_MARKER not in captured.out + captured.err
    assert "(obraz) /app/.env:2" in captured.out
    for f in out.iterdir():
        assert SECRET_MARKER not in f.read_text(encoding="utf-8")


def test_cli_clean_image_secret_report_is_pass(tmp_path):
    code, rep, _ = run(tmp_path, "--image-secrets-report", fx("trivy_image_secrets_clean.json"))
    assert (code, rep["status"], rep["counts"]["secrets"]["total"]) == (0, "PASS", 0)


def test_cli_secrets_action_warn_and_ignore_apply_to_image_secrets(tmp_path):
    warn = tmp_path / "warn.yaml"
    warn.write_text("secrets:\n  action: warn\n")
    assert run(tmp_path, "--image-secrets-report", fx("trivy_image_secrets_found.json"), policy=str(warn))[:1] == (0,)
    strict = tmp_path / "strict.yaml"
    strict.write_text("secrets:\n  action: warn\nci:\n  fail_on_warning: true\n")
    code, rep, _ = run(tmp_path, "--image-secrets-report", fx("trivy_image_secrets_found.json"), policy=str(strict))
    assert (code, rep["status"]) == (10, "WARNING")
    ign = tmp_path / "ign.yaml"
    ign.write_text("secrets:\n  action: ignore\n")
    code, rep, _ = run(tmp_path, "--image-secrets-report", fx("trivy_image_secrets_found.json"), policy=str(ign))
    assert (code, rep["status"]) == (0, "PASS") and rep["counts"]["secrets"]["suppressed"] == 4


def test_cli_combines_all_scans_after_parsing(tmp_path):
    code, rep, _ = run(tmp_path, "--image-report", fx("trivy_image_clean.json"), "--source-report", fx("trivy_secrets_clean.json"),
                       "--image-secrets-report", fx("trivy_image_secrets_found.json"), "--misconfig-report", fx("trivy_config_clean.json"))
    assert (code, rep["status"]) == (1, "FAIL")
    assert [s["scan"] for s in rep["scans"]] == ["image", "image_secret", "source", "config"]
    assert {f["scan"] for f in rep["findings"]} == {"image_secret"}


def test_cli_image_secrets_options_are_mutually_exclusive_and_count_as_target(tmp_path):
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", "--policy", POLICY, "--image-secrets", "a:b", "--image-secrets-report", fx("trivy_image_secrets_clean.json"),
                  "--output-dir", str(tmp_path / "none")])
    assert exc.value.code == 2
    # --image / --image-report to osobne opcje: nie wykluczają się z --image-secrets*
    code, rep, _ = run(tmp_path, "--image-report", fx("trivy_image_clean.json"), "--image-secrets-report", fx("trivy_image_secrets_clean.json"))
    assert (code, rep["status"]) == (0, "PASS")


@pytest.mark.parametrize("name", ["trivy_image_secrets_malformed.json", "malformed.json", "trivy_wrong_schema.json", "trivy_secrets_found.json"])
def test_cli_bad_image_secret_reports_are_error_not_pass(tmp_path, name):
    code, rep, out = run(tmp_path, "--image-secrets-report", fx(name))
    assert (code, rep["status"]) == (3, "ERROR") and rep["error"] and rep["findings"] == []
    assert SECRET_MARKER not in (out / "security-gate-report.json").read_text(encoding="utf-8")


def test_cli_missing_report_is_error(tmp_path):
    assert run(tmp_path, "--image-secrets-report", str(tmp_path / "missing.json"))[0] == 3


def test_cli_scanner_failure_is_error_distinct_from_fail(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise ScanError("Trivy zakończył się kodem 1")

    monkeypatch.setattr(cli, "scan_image_secrets", boom)
    code, rep, _ = run(tmp_path, "--image-secrets", "demo-app:ci")
    assert (code, rep["status"]) == (3, "ERROR") and "kodem 1" in rep["error"] and rep["findings"] == []


def test_cli_scanner_failure_does_not_hide_behind_other_clean_scans(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise ScanError("Trivy zakończył się kodem 2")

    monkeypatch.setattr(cli, "scan_image_secrets", boom)
    code, rep, _ = run(tmp_path, "--image-report", fx("trivy_image_clean.json"), "--image-secrets", "demo-app:ci")
    assert (code, rep["status"]) == (3, "ERROR")


def test_cli_live_path_with_fake_scanner_calls_runner_with_args(tmp_path, monkeypatch):
    seen = {}

    def fake(image, trivy_path, timeout):
        seen.update(image=image, trivy_path=trivy_path, timeout=timeout)
        return load_image_secret_report(fx("trivy_image_secrets_found.json"))

    monkeypatch.setattr(cli, "scan_image_secrets", fake)
    code, rep, _ = run(tmp_path, "--image-secrets", "demo-app:ci", "--trivy-path", "mytrivy", "--timeout", "42")
    assert (code, rep["status"]) == (1, "FAIL") and seen == {"image": "demo-app:ci", "trivy_path": "mytrivy", "timeout": 42}


# --- runner Trivy ---------------------------------------------------------------------------


class FakeProc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


def fake_run_factory(report="trivy_image_secrets_found.json", returncode=0, write=True, stderr=""):
    calls = []

    def fake_run(cmd, **kw):
        calls.append((cmd, kw))
        if cmd[1] == "version":
            return FakeProc(stdout=json.dumps({"Version": "0.77.0"}))
        if write and returncode == 0:
            with open(cmd[cmd.index("--output") + 1], "wb") as fh:
                fh.write((FIXTURES / report).read_bytes())
        return FakeProc(returncode=returncode, stderr=stderr)

    return fake_run, calls


def test_image_secret_scan_uses_argument_array_and_secret_scanner_only(monkeypatch):
    fake, calls = fake_run_factory()
    monkeypatch.setattr(trivy.subprocess, "run", fake)
    scan = trivy.scan_image_secrets("demo-app:ci", "trivy", timeout=30)
    cmd, kw = calls[0]
    assert isinstance(cmd, list) and cmd[:2] == ["trivy", "image"] and cmd[-1] == "demo-app:ci"
    assert cmd[cmd.index("--scanners") + 1] == "secret" and cmd[cmd.index("--format") + 1] == "json"
    assert cmd[cmd.index("--image-config-scanners") + 1] == "secret"
    assert "vuln" not in cmd and "misconfig" not in cmd and not kw.get("shell") and kw["timeout"] == 60
    assert scan.scan == "image_secret" and scan.trivy_version == "0.77.0" and scan.from_file is False
    assert len(scan.findings) == 4 and scan.duplicates_removed == 2


def test_vulnerability_and_secret_image_scans_are_separate_invocations(monkeypatch):
    fake, calls = fake_run_factory()
    monkeypatch.setattr(trivy.subprocess, "run", fake)
    trivy.scan_image_secrets("demo-app:ci")
    monkeypatch.setattr(trivy.subprocess, "run", fake_run_factory("trivy_image_clean.json")[0])
    fake2, calls2 = fake_run_factory("trivy_image_clean.json")
    monkeypatch.setattr(trivy.subprocess, "run", fake2)
    trivy.scan_image("demo-app:ci")
    scanners = [c[0][c[0].index("--scanners") + 1] for c in calls + calls2 if c[0][1] == "image"]
    assert scanners == ["secret", "vuln"]


@pytest.mark.parametrize("image", ["", "-o", "--output=x", "img name", "img;rm", "img$(x)", "a" * 600])
def test_image_secret_scan_rejects_invalid_image_refs_without_running_trivy(image, monkeypatch):
    monkeypatch.setattr(trivy.subprocess, "run", lambda *a, **k: pytest.fail("Trivy nie może być uruchomiony"))
    with pytest.raises(ScanError):
        trivy.scan_image_secrets(image)


def test_image_secret_scan_nonzero_exit_never_exposes_stderr(monkeypatch):
    fake, _ = fake_run_factory(returncode=1, stderr="fake-secret-value-should-not-leak")
    monkeypatch.setattr(trivy.subprocess, "run", fake)
    with pytest.raises(ScanError, match="kodem 1") as exc:
        trivy.scan_image_secrets("demo-app:ci")
    assert "fake-secret-value-should-not-leak" not in str(exc.value)


def test_image_secret_scan_missing_and_malformed_output_are_errors(monkeypatch):
    fake, _ = fake_run_factory(write=False)
    monkeypatch.setattr(trivy.subprocess, "run", fake)
    with pytest.raises(ReportParseError):
        trivy.scan_image_secrets("demo-app:ci")
    fake, _ = fake_run_factory("trivy_image_secrets_malformed.json")
    monkeypatch.setattr(trivy.subprocess, "run", fake)
    with pytest.raises(ReportParseError):
        trivy.scan_image_secrets("demo-app:ci")
    fake, _ = fake_run_factory("malformed.json")
    monkeypatch.setattr(trivy.subprocess, "run", fake)
    with pytest.raises(ReportParseError):
        trivy.scan_image_secrets("demo-app:ci")


def test_image_secret_scan_timeout_and_missing_binary_are_errors(monkeypatch):
    def timeout(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 1)

    monkeypatch.setattr(trivy.subprocess, "run", timeout)
    with pytest.raises(ScanError, match="limit czasu"):
        trivy.scan_image_secrets("demo-app:ci", timeout=1)

    def missing(cmd, **kw):
        raise FileNotFoundError

    monkeypatch.setattr(trivy.subprocess, "run", missing)
    with pytest.raises(ScanError, match="Nie znaleziono"):
        trivy.scan_image_secrets("demo-app:ci")
