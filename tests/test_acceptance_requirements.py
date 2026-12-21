"""Testy akceptacyjne wymagań Security Gate (end-to-end przez CLI, wyłącznie dane syntetyczne).

Uzupełniają istniejące testy jednostkowe, nie zmieniają polityki ani kodu produkcyjnego:

* WARNING jako osobny, końcowy status raportu (każdy rodzaj skanu osobno),
* FAIL dla sekretu, z dowodem, że wartość nie trafia do JSON, HTML, plików ani logów (stdout/stderr/logging),
* FAIL dla błędu konfiguracji HIGH oraz CRITICAL (osobne raporty z jednym znaleziskiem),
* escapowanie HTML dla ``<script>alert(1)</script>`` - dowód przez parser HTML, bez wykonywania JS,
* wyjątki (justification + expires) w całym przebiegu CLI, dla każdego z trzech zakresów polityki.

Fałszywy sekret jest generowany w czasie testu (nie ma go w repozytorium) i nie przypomina prawdziwego tokenu.
Daty wyjątków są skrajne (2000-01-01 / 2999-12-31), więc wynik nie zależy od zegara.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import uuid
from html.parser import HTMLParser

import pytest

from security_gate import cli

from conftest import FIXTURES

ROOT = FIXTURES.parents[1]
POLICY = str(ROOT / "config" / "policy.yaml")
PAYLOAD = "<script>alert(1)</script>"
ESCAPED_PAYLOAD = "&lt;script&gt;alert(1)&lt;/script&gt;"


# --- pomocnicze: syntetyczne raporty w formacie Trivy ---------------------------------------


def fake_secret() -> str:
    return "FAKE-NOT-A-REAL-SECRET-" + uuid.uuid4().hex


def _doc(artifact_name: str, artifact_type: str, results: list[dict]) -> dict:
    return {
        "SchemaVersion": 2,
        "CreatedAt": "2026-12-01T12:00:00.000000000Z",
        "ArtifactName": artifact_name,
        "ArtifactType": artifact_type,
        "Results": results,
    }


def secret_entry(rule: str, severity: str, value: str, title: str = "Synthetic secret rule") -> dict:
    line = f"token = {value}"
    return {
        "RuleID": rule, "Category": "Generic", "Severity": severity, "Title": title,
        "StartLine": 3, "EndLine": 3,
        "Code": {"Lines": [{"Number": 3, "Content": line, "IsCause": True, "Highlighted": line,
                            "FirstCause": True, "LastCause": True}]},
        "Match": line,
        "Layer": {"CreatedBy": f"RUN echo {value}"},
    }


def source_secret_doc(value: str, target: str = "config/settings.env", title: str = "Synthetic secret rule") -> dict:
    return _doc("synthetic-source", "filesystem",
                [{"Target": target, "Class": "secret", "Secrets": [secret_entry("synthetic-rule", "HIGH", value, title)]}])


def image_secret_doc(value: str) -> dict:
    doc = _doc("synthetic-image:ci", "container_image",
               [{"Target": "/app/.env", "Class": "secret", "Secrets": [secret_entry("synthetic-rule", "CRITICAL", value)]}])
    doc["Metadata"] = {"ImageID": "sha256:" + "c" * 64, "RepoTags": ["synthetic-image:ci"],
                       "ImageConfig": {"Env": [f"API_TOKEN={value}"]}}
    return doc


def misconfig_entry(rule: str, severity: str, title: str = "Synthetic misconfiguration rule") -> dict:
    return {
        "Type": "Dockerfile Security Check", "ID": rule, "AVDID": f"AVD-{rule}", "Title": title,
        "Description": "Synthetic description", "Message": "Synthetic message", "Resolution": "Synthetic resolution",
        "Severity": severity, "PrimaryURL": f"https://example.invalid/misconfig/{rule.lower()}", "Status": "FAIL",
        "CauseMetadata": {"Provider": "Dockerfile", "Service": "general", "StartLine": 2, "EndLine": 2},
    }


def config_doc(*entries: dict) -> dict:
    return _doc("synthetic-config", "filesystem", [
        {"Target": "Dockerfile", "Class": "config", "Type": "dockerfile", "Misconfigurations": list(entries)}])


def write_json(tmp_path, name: str, doc: dict) -> str:
    path = tmp_path / name
    path.write_text(json.dumps(doc), encoding="utf-8")
    return str(path)


def run_gate(tmp_path, *args, policy_text: str | None = None):
    policy = POLICY
    if policy_text is not None:
        pol = tmp_path / "policy.yaml"
        pol.write_text(policy_text, encoding="utf-8")
        policy = str(pol)
    out = tmp_path / "out"
    code = cli.main(["scan", "--policy", policy, "--output-dir", str(out), *args])
    report = json.loads((out / "security-gate-report.json").read_text(encoding="utf-8"))
    return code, report, out


def read_html(out) -> str:
    return (out / "security-gate-report.html").read_text(encoding="utf-8")


def outcomes(report) -> set[str]:
    return {f["policy_outcome"] for f in report["findings"]}


# --- 1. WARNING jako osobny scenariusz ------------------------------------------------------

WARN_SECRETS_POLICY = "secrets:\n  action: warn\n"


@pytest.mark.parametrize("kind", ["vulnerability", "misconfiguration", "secret"])
def test_warning_scenario_final_status_is_warning(tmp_path, kind):
    if kind == "vulnerability":
        args, policy_text = ("--image-report", str(FIXTURES / "trivy_image_warning.json")), None
    elif kind == "misconfiguration":
        args, policy_text = ("--misconfig-report", str(FIXTURES / "trivy_config_warning.json")), None
    else:
        args = ("--source-report", write_json(tmp_path, "src.json", source_secret_doc(fake_secret())))
        policy_text = WARN_SECRETS_POLICY  # sekret + action: warn (domyślnie sekret daje FAIL)
    code, report, out = run_gate(tmp_path, *args, policy_text=policy_text)

    assert report["status"] == "WARNING"
    assert code == 0 and report["exit_code"] == 0  # domyślnie WARNING nie blokuje workflow
    assert report["error"] is None
    assert "WARNING" in outcomes(report) and "FAIL" not in outcomes(report)
    assert 'class="badge WARNING">WARNING<' in read_html(out)


def test_warning_with_strict_ci_policy_keeps_status_warning_but_exit_10(tmp_path):
    args = ("--image-report", str(FIXTURES / "trivy_image_warning.json"))
    code, report, _ = run_gate(tmp_path, *args, policy_text="ci:\n  fail_on_warning: true\n")
    assert (report["status"], code, report["exit_code"]) == ("WARNING", 10, 10)


# --- 2. Sekret: FAIL i brak wartości w JSON/HTML/logach -------------------------------------


def _assert_absent_everywhere(value: str, out, capsys, caplog):
    captured = capsys.readouterr()
    haystacks = {"stdout": captured.out, "stderr": captured.err, "logging": caplog.text}
    for path in out.rglob("*"):
        if path.is_file():
            haystacks[path.name] = path.read_text(encoding="utf-8")
    assert {"security-gate-report.json", "security-gate-report.html"} <= haystacks.keys()
    for name, text in haystacks.items():
        assert value not in text, f"wartość sekretu wyciekła do: {name}"


def test_secret_finding_fails_and_value_is_absent_from_json_html_and_logs(tmp_path, capsys, caplog):
    value = fake_secret()
    caplog.set_level(logging.DEBUG)  # root logger: złap każdy log, także z bibliotek
    code, report, out = run_gate(
        tmp_path,
        "--source-report", write_json(tmp_path, "src.json", source_secret_doc(value)),
        "--image-secrets-report", write_json(tmp_path, "img.json", image_secret_doc(value)),
    )
    assert (code, report["status"], report["exit_code"]) == (1, "FAIL", 1)
    secrets = [f for f in report["findings"] if f["kind"] == "secret"]
    assert {f["scan"] for f in secrets} == {"source", "image_secret"}
    assert all(f["policy_outcome"] == "FAIL" and f["value"] == "[REDACTED]" for f in secrets)
    assert "[REDACTED]" in read_html(out)
    _assert_absent_everywhere(value, out, capsys, caplog)


def test_secret_fail_in_a_separate_process_has_no_value_in_real_stdout_or_stderr(tmp_path):
    value = fake_secret()
    out = tmp_path / "out"
    proc = subprocess.run(
        [sys.executable, "-m", "security_gate", "scan", "--policy", POLICY, "--output-dir", str(out),
         "--source-report", write_json(tmp_path, "src.json", source_secret_doc(value))],
        capture_output=True, text=True, encoding="utf-8",
        env={**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONIOENCODING": "utf-8"},
    )
    assert proc.returncode == 1, proc.stderr
    assert "Status: FAIL" in proc.stdout
    assert value not in proc.stdout and value not in proc.stderr
    assert json.loads((out / "security-gate-report.json").read_text(encoding="utf-8"))["status"] == "FAIL"
    for path in out.iterdir():
        assert value not in path.read_text(encoding="utf-8")


# --- 3. Błąd konfiguracji HIGH / CRITICAL => FAIL -------------------------------------------


@pytest.mark.parametrize(
    ("severity", "status", "code"),
    [("HIGH", "FAIL", 1), ("CRITICAL", "FAIL", 1), ("MEDIUM", "WARNING", 0)],  # MEDIUM = kontrola, że test rozróżnia progi
)
def test_misconfiguration_severity_decides_final_status(tmp_path, severity, status, code):
    report_path = write_json(tmp_path, "cfg.json", config_doc(misconfig_entry("DS-9100", severity)))
    got_code, report, out = run_gate(tmp_path, "--misconfig-report", report_path)
    assert (got_code, report["status"], report["exit_code"]) == (code, status, code)
    [finding] = report["findings"]
    assert (finding["kind"], finding["id"], finding["severity"], finding["policy_outcome"]) == (
        "misconfiguration", "DS-9100", severity, status)
    assert f'class="badge {status}">{status}<' in read_html(out)


def test_misconfiguration_fail_is_driven_by_misconfig_section_not_by_vulnerability_thresholds(tmp_path):
    report_path = write_json(tmp_path, "cfg.json", config_doc(misconfig_entry("DS-9101", "HIGH")))
    relaxed_vulns = "vulnerabilities:\n  fail_threshold: NONE\n  warn_threshold: NONE\n"
    code, report, _ = run_gate(tmp_path, "--misconfig-report", report_path, policy_text=relaxed_vulns)
    assert (code, report["status"]) == (1, "FAIL")


# --- 4. Escapowanie HTML ---------------------------------------------------------------------


class _Probe(HTMLParser):
    """Zbiera to, co przeglądarka potraktowałaby jako znaczniki, atrybuty i tekst (bez wykonywania czegokolwiek)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags: list[str] = []
        self.attrs: list[str] = []
        self.text: list[str] = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs.extend(name for name, _ in attrs)

    def handle_data(self, data):
        self.text.append(data)


def test_html_report_escapes_script_payload_in_every_untrusted_field(tmp_path):
    secret_doc = source_secret_doc(fake_secret(), target=f"src/{PAYLOAD}.env", title=f"rule {PAYLOAD}")
    secret_doc["ArtifactName"] = f"artifact {PAYLOAD}"
    config = config_doc(misconfig_entry("DS-9102", "HIGH", title=f"misconfig {PAYLOAD}"))
    image = json.loads((FIXTURES / "trivy_image_warning.json").read_text(encoding="utf-8"))
    image["Results"][0]["Vulnerabilities"][0]["Title"] = f"vuln {PAYLOAD}"
    exc_policy = (
        "misconfigurations:\n  ignore_ids:\n"
        f"    - id: DS-0000\n      justification: \"why {PAYLOAD}\"\n      expires: 2999-12-31\n"
    )
    code, report, out = run_gate(
        tmp_path,
        "--source-report", write_json(tmp_path, "src.json", secret_doc),
        "--misconfig-report", write_json(tmp_path, "cfg.json", config),
        "--image-report", write_json(tmp_path, "img.json", image),
        policy_text=exc_policy,
    )
    assert (code, report["status"]) == (1, "FAIL")
    html = read_html(out)

    # 1) surowy ładunek nie występuje w ogóle, a postać zescapowana tak
    assert PAYLOAD not in html
    assert html.count(ESCAPED_PAYLOAD) >= 5  # tytuł podatności, błędu konfiguracji, reguły sekretu, ścieżka/artefakt, uzasadnienie

    # 2) parser HTML nie widzi żadnego <script> ani atrybutu zdarzeniowego; ładunek jest tylko tekstem
    probe = _Probe()
    probe.feed(html)
    assert "script" not in probe.tags
    assert not [a for a in probe.attrs if a.startswith("on")]
    assert any(PAYLOAD in chunk for chunk in probe.text)  # po zdekodowaniu encji to zwykły tekst

    # 3) JSON przechowuje dane bez zmian (to nie HTML) - escapowanie dotyczy tylko warstwy prezentacji
    assert any(PAYLOAD in f["title"] for f in report["findings"])


def test_html_report_escapes_attribute_breakout_payload(tmp_path):
    breakout = '"><img src=x onerror=alert(1)>'
    config = config_doc(misconfig_entry("DS-9103", "LOW", title=breakout))
    config["ArtifactName"] = breakout
    _, _, out = run_gate(tmp_path, "--misconfig-report", write_json(tmp_path, "cfg.json", config))
    probe = _Probe()
    probe.feed(read_html(out))
    assert "img" not in probe.tags and "onerror" not in probe.attrs


# --- 5. Wyjątki: justification i expires (istniejąca funkcjonalność) ------------------------

MISCONFIG_FAIL_POLICY = "misconfigurations:\n  fail_threshold: HIGH\n  warn_threshold: NONE\n"


def _misconfig_exception_policy(expires: str | None, justification: str = "accepted by security review SEC-1") -> str:
    exp = f"      expires: {expires}\n" if expires else ""
    return (MISCONFIG_FAIL_POLICY
            + f"  ignore_ids:\n    - id: DS-9200\n      justification: {justification}\n{exp}")


def test_active_exception_suppresses_blocking_finding_and_reports_justification_and_expiry(tmp_path):
    cfg = write_json(tmp_path, "cfg.json", config_doc(misconfig_entry("DS-9200", "CRITICAL")))
    code, report, out = run_gate(tmp_path, "--misconfig-report", cfg,
                                 policy_text=_misconfig_exception_policy("2999-12-31"))
    assert (code, report["status"]) == (0, "PASS")
    [finding] = report["findings"]
    assert finding["policy_outcome"] == "SUPPRESSED"  # nadal widoczne w raporcie
    assert finding["policy_exception"]["state"] == "active"
    assert finding["policy_exception"]["justification"] == "accepted by security review SEC-1"
    assert finding["policy_exception"]["expires"] == "2999-12-31"
    [entry] = report["exceptions"]["entries"]
    assert (entry["state"], entry["matched_findings"]) == ("active", 1)
    html = read_html(out)
    assert "accepted by security review SEC-1" in html and "2999-12-31" in html and "AKTYWNY" in html


def test_expired_exception_no_longer_suppresses_and_is_flagged(tmp_path):
    cfg = write_json(tmp_path, "cfg.json", config_doc(misconfig_entry("DS-9200", "CRITICAL")))
    code, report, out = run_gate(tmp_path, "--misconfig-report", cfg,
                                 policy_text=_misconfig_exception_policy("2000-01-01"))
    assert (code, report["status"]) == (1, "FAIL")
    [finding] = report["findings"]
    assert finding["policy_outcome"] == "FAIL"
    assert finding["policy_exception"]["state"] == "expired"
    assert any("wygasłe wyjątki" in reason for reason in report["reasons"])
    assert "WYGASŁY" in read_html(out)


def test_expired_exception_alone_never_yields_pass(tmp_path):
    clean = write_json(tmp_path, "cfg.json", config_doc())
    code, report, _ = run_gate(tmp_path, "--misconfig-report", clean,
                               policy_text=_misconfig_exception_policy("2000-01-01"))
    assert (code, report["status"]) == (0, "WARNING")  # wygasły wyjątek w polityce => co najmniej WARNING


def test_exception_without_expiry_stays_active(tmp_path):
    cfg = write_json(tmp_path, "cfg.json", config_doc(misconfig_entry("DS-9200", "HIGH")))
    code, report, _ = run_gate(tmp_path, "--misconfig-report", cfg, policy_text=_misconfig_exception_policy(None))
    assert (code, report["status"]) == (0, "PASS")
    assert report["findings"][0]["policy_exception"]["expires"] is None


def test_exception_matches_only_the_listed_rule(tmp_path):
    cfg = write_json(tmp_path, "cfg.json", config_doc(misconfig_entry("DS-9200", "HIGH"), misconfig_entry("DS-9201", "HIGH")))
    code, report, _ = run_gate(tmp_path, "--misconfig-report", cfg, policy_text=_misconfig_exception_policy("2999-12-31"))
    assert (code, report["status"]) == (1, "FAIL")
    assert {f["id"]: f["policy_outcome"] for f in report["findings"]} == {"DS-9200": "SUPPRESSED", "DS-9201": "FAIL"}


def test_secret_path_exception_suppresses_without_leaking_value(tmp_path, capsys, caplog):
    value = fake_secret()
    caplog.set_level(logging.DEBUG)
    policy = ("secrets:\n  ignore_paths:\n"
              "    - path: config/*.env\n      justification: synthetic data only\n      expires: 2999-12-31\n")
    code, report, out = run_gate(tmp_path, "--source-report", write_json(tmp_path, "src.json", source_secret_doc(value)),
                                 policy_text=policy)
    assert (code, report["status"]) == (0, "PASS")
    assert report["findings"][0]["policy_outcome"] == "SUPPRESSED"
    _assert_absent_everywhere(value, out, capsys, caplog)


@pytest.mark.parametrize(
    "policy_text",
    [
        # brak justification w każdym z trzech zakresów polityki
        "vulnerabilities:\n  ignore_ids:\n    - id: CVE-2099-0001\n      expires: 2999-12-31\n",
        "misconfigurations:\n  ignore_ids:\n    - id: DS-9200\n      expires: 2999-12-31\n",
        "secrets:\n  ignore_paths:\n    - path: config/*.env\n      expires: 2999-12-31\n",
        # pusta/nieprawidłowa data wygaśnięcia
        "misconfigurations:\n  ignore_ids:\n    - id: DS-9200\n      justification: ok\n      expires: 31.12.2999\n",
    ],
)
def test_invalid_exception_is_operational_error_never_pass(tmp_path, policy_text):
    cfg = write_json(tmp_path, "cfg.json", config_doc(misconfig_entry("DS-9200", "HIGH")))
    code, report, out = run_gate(tmp_path, "--misconfig-report", cfg, policy_text=policy_text)
    assert (code, report["status"]) == (3, "ERROR")
    assert report["error"] and report["findings"] == []
    assert (out / "security-gate-report.html").exists()
