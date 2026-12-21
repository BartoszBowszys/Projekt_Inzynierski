import json

from security_gate.models import Status
from security_gate.parser import load_image_report, load_source_report
from security_gate.policy import Policy, evaluate
from security_gate.reports import HTML_NAME, JSON_NAME, build_report, render_html, write_reports

from conftest import SECRET_MARKER


def make_report(fixtures, image="trivy_image_fail.json", source="trivy_secrets_found.json"):
    scans = [load_image_report(fixtures / image), load_source_report(fixtures / source)]
    policy = Policy()
    decision = evaluate([f for s in scans for f in s.findings], policy)
    return build_report(scans, policy, decision)


def test_report_contents(fixtures):
    r = make_report(fixtures)
    assert r["status"] == "FAIL" and r["exit_code"] == 1 and r["error"] is None
    assert [s["scan"] for s in r["scans"]] == ["image", "source"]
    assert r["counts"]["vulnerabilities"]["by_severity"]["CRITICAL"] == 1
    assert r["counts"]["secrets"]["total"] == 2
    assert r["policy"]["vulnerabilities"]["fail_threshold"] == "HIGH"
    assert r["reasons"]
    secrets = [f for f in r["findings"] if f["kind"] == "secret"]
    assert all(f["value"] == "[REDACTED]" for f in secrets)
    assert secrets[0]["start_line"] == 3 and secrets[0]["target"] == "config/settings.env"


def test_secret_value_never_in_json_html_or_files(fixtures, tmp_path):
    r = make_report(fixtures)
    json_path, html_path = write_reports(r, tmp_path)
    assert json_path.name == JSON_NAME and html_path.name == HTML_NAME
    for text in (json_path.read_text(encoding="utf-8"), html_path.read_text(encoding="utf-8"), json.dumps(r), render_html(r)):
        assert SECRET_MARKER not in text
    assert json.loads(json_path.read_text(encoding="utf-8"))["status"] == "FAIL"
    assert "[REDACTED]" in html_path.read_text(encoding="utf-8")


def test_html_escapes_untrusted_scanner_strings(fixtures):
    html = render_html(make_report(fixtures))
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<b>rule</b>" not in html and "&lt;b&gt;rule&lt;/b&gt;" in html
    assert "<script" not in html.lower()


def test_html_escapes_attribute_and_metadata_fields(fixtures):
    scan = load_image_report(fixtures / "trivy_image_clean.json")
    scan.artifact_name = '"><img src=x onerror=alert(1)>'
    report = build_report([scan], Policy(), evaluate([], Policy()))
    html = render_html(report)
    assert "<img src=x" not in html and "&lt;img src=x" in html


def test_error_report_is_not_pass(tmp_path):
    r = build_report([], None, None, error="Trivy zakończył się kodem 1")
    assert r["status"] == "ERROR" and r["exit_code"] == 3 and r["findings"] == [] and r["counts"] is None
    html = render_html(r)
    assert "Błąd operacyjny" in html and "ERROR" in html and "PASS" not in html.split("</h1>")[1].split("</p>")[1]
    write_reports(r, tmp_path)


def test_no_decision_and_no_error_never_looks_like_pass():
    assert build_report([], None, None)["status"] == Status.ERROR.value


def test_pass_report_without_findings(fixtures):
    r = make_report(fixtures, "trivy_image_clean.json", "trivy_secrets_clean.json")
    assert r["status"] == "PASS" and r["exit_code"] == 0
    assert "Brak znalezisk." in render_html(r)
