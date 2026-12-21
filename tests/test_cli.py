import json
import sys

from security_gate import cli, trivy
from security_gate.errors import ScanError

from conftest import FIXTURES, SECRET_MARKER

POLICY = str(FIXTURES.parents[1] / "config" / "policy.yaml")


def run(tmp_path, *args, policy=POLICY):
    out = tmp_path / "out"
    code = cli.main(["scan", "--policy", policy, "--output-dir", str(out), *args])
    report = json.loads((out / "security-gate-report.json").read_text(encoding="utf-8"))
    return code, report, out


def fx(name):
    return str(FIXTURES / name)


def test_pass(tmp_path, capsys):
    code, rep, out = run(tmp_path, "--image-report", fx("trivy_image_clean.json"), "--source-report", fx("trivy_secrets_clean.json"))
    assert (code, rep["status"]) == (0, "PASS")
    assert (out / "security-gate-report.html").exists()


def test_warning_passes_by_default_and_fails_when_configured(tmp_path):
    code, rep, _ = run(tmp_path, "--image-report", fx("trivy_image_warning.json"))
    assert (code, rep["status"]) == (0, "WARNING")
    strict = tmp_path / "strict.yaml"
    strict.write_text("ci:\n  fail_on_warning: true\n")
    code, rep, _ = run(tmp_path, "--image-report", fx("trivy_image_warning.json"), policy=str(strict))
    assert (code, rep["status"], rep["exit_code"]) == (10, "WARNING", 10)


def test_fail_and_no_secret_leak_in_console(tmp_path, capsys):
    code, rep, out = run(tmp_path, "--image-report", fx("trivy_image_fail.json"), "--source-report", fx("trivy_secrets_found.json"))
    assert (code, rep["status"]) == (1, "FAIL")
    captured = capsys.readouterr()
    assert SECRET_MARKER not in captured.out + captured.err
    for f in out.iterdir():
        assert SECRET_MARKER not in f.read_text(encoding="utf-8")


def test_malformed_input_is_error_not_pass_and_report_written(tmp_path):
    code, rep, out = run(tmp_path, "--image-report", fx("malformed.json"))
    assert (code, rep["status"]) == (3, "ERROR") and rep["error"]
    assert "ERROR" in (out / "security-gate-report.html").read_text(encoding="utf-8")


def test_wrong_schema_and_missing_file_are_errors(tmp_path):
    assert run(tmp_path, "--image-report", fx("trivy_wrong_schema.json"))[0] == 3
    assert run(tmp_path, "--image-report", str(tmp_path / "missing.json"))[0] == 3


def test_invalid_or_missing_policy_is_error(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("vulnerabilities:\n  fail_threshold: SEVERE\n")
    code, rep, _ = run(tmp_path, "--image-report", fx("trivy_image_clean.json"), policy=str(bad))
    assert (code, rep["status"]) == (3, "ERROR")
    assert run(tmp_path, "--image-report", fx("trivy_image_clean.json"), policy=str(tmp_path / "none.yaml"))[0] == 3


def test_no_target_is_usage_error(tmp_path, capsys):
    import pytest
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", "--policy", POLICY, "--output-dir", str(tmp_path / "out")])
    assert exc.value.code == 2
    assert not (tmp_path / "out").exists()


def test_scanner_failure_is_error_distinct_from_fail(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise ScanError("Trivy zakończył się kodem 1")

    monkeypatch.setattr(cli, "scan_image", boom)
    code, rep, _ = run(tmp_path, "--image", "demo-app:ci")
    assert (code, rep["status"]) == (3, "ERROR") and "kodem 1" in rep["error"]


def test_partial_scan_error_keeps_completed_findings_and_marks_report(tmp_path, monkeypatch):
    from security_gate.parser import load_image_report

    monkeypatch.setattr(cli, "scan_image", lambda *a, **k: load_image_report(fx("trivy_image_fail.json")))

    def fail_source(*a, **k):
        raise ScanError("Trivy źródła zakończył się kodem 1")

    monkeypatch.setattr(cli, "scan_source", fail_source)
    code, rep, out = run(tmp_path, "--image", "demo-app:ci", "--source", str(tmp_path))
    assert code == 3 and rep["status"] == "ERROR"
    assert rep["scan_completeness"] == "partial"
    assert rep["counts"]["vulnerabilities"]["total"] > 0
    assert any(f["kind"] == "vulnerability" and f["policy_outcome"] == "FAIL" for f in rep["findings"])
    assert "częściowe" in " ".join(rep["reasons"])
    assert (out / "security-gate-report.html").exists()
    assert "ukończonych etapów" in (out / "security-gate-report.html").read_text(encoding="utf-8")


def test_report_contains_commit_sha_and_policy_digest(tmp_path, monkeypatch):
    import hashlib

    monkeypatch.setenv("GITHUB_SHA", "abc123deadbeef")
    code, rep, out = run(tmp_path, "--image-report", fx("trivy_image_clean.json"))
    assert code == 0
    assert rep["report_version"] == 3
    assert rep["provenance"]["commit_sha"] == "abc123deadbeef"
    expected = hashlib.sha256(open(POLICY, "rb").read()).hexdigest()
    assert rep["provenance"]["policy_sha256"] == expected
    html = (out / "security-gate-report.html").read_text(encoding="utf-8")
    assert "abc123deadbeef" in html and expected in html


def test_unexpected_exception_is_error_without_message_leak(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("secret=" + SECRET_MARKER)

    monkeypatch.setattr(cli, "evaluate", boom)
    code, rep, out = run(tmp_path, "--image-report", fx("trivy_image_clean.json"))
    assert (code, rep["status"]) == (3, "ERROR")
    assert SECRET_MARKER not in json.dumps(rep)


def test_unwritable_output_dir_is_error(tmp_path, capsys):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    code = cli.main(["scan", "--policy", POLICY, "--image-report", fx("trivy_image_clean.json"), "--output-dir", str(blocker / "sub")])
    assert code == 3


def test_live_scan_path_with_fake_trivy(tmp_path, monkeypatch):
    from security_gate.parser import load_image_report, load_source_report
    monkeypatch.setattr(cli, "scan_image", lambda *a, **k: load_image_report(fx("trivy_image_fail.json")))
    monkeypatch.setattr(cli, "scan_source", lambda *a, **k: load_source_report(fx("trivy_secrets_clean.json")))
    code, rep, _ = run(tmp_path, "--image", "demo-app:ci", "--source", str(tmp_path))
    assert (code, rep["status"]) == (1, "FAIL")


def test_module_entrypoint_runs(tmp_path):
    import subprocess
    out = tmp_path / "o"
    proc = subprocess.run(
        [sys.executable, "-m", "security_gate", "scan", "--policy", POLICY, "--image-report", fx("trivy_image_clean.json"),
         "--output-dir", str(out)],
        capture_output=True, text=True, env={**__import__("os").environ, "PYTHONPATH": str(FIXTURES.parents[1] / "src")},
    )
    assert proc.returncode == 0, proc.stderr
    assert "Status: PASS" in proc.stdout
