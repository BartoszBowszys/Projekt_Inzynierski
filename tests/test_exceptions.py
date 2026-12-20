"""Wyjątki polityki: wymagane uzasadnienie, opcjonalna data wygaśnięcia, dopasowanie ID i ścieżek.

Wszystkie dane są syntetyczne (fixtures), bez prawdziwych poświadczeń. Daty w testach przez API są jawne (``today=``);
w testach CLI używamy dat bardzo dawnych (2000-01-01) i bardzo odległych (2999-12-31), więc wynik nie zależy od zegara.
"""

import json
from datetime import date

import pytest

from security_gate import cli
from security_gate.errors import PolicyError
from security_gate.models import Finding, Status
from security_gate.parser import load_config_report, load_image_report, load_image_secret_report, load_source_report
from security_gate.policy import Policy, evaluate, load_policy, path_matches, policy_from_dict
from security_gate.reports import build_report, render_html, write_reports

from conftest import FIXTURES, SECRET_MARKER

TODAY = date(2026, 6, 15)
REASON = "synthetic test exception"


def fx(name):
    return str(FIXTURES / name)


def vuln_exc(id_="CVE-2099-0001", **kw):
    return {"id": id_, "justification": REASON, **kw}


def vuln_policy(*entries):
    return policy_from_dict({"vulnerabilities": {"ignore_ids": list(entries)}})


def vulns(fixtures):
    return load_image_report(fixtures / "trivy_image_fail.json").findings


def by_id(decision):
    return {e.finding.id: e for e in decision.evaluations}


# --- aktywne wyjątki -----------------------------------------------------------------------

def test_active_vulnerability_exception_suppresses_with_reason_and_stays_visible(fixtures):
    p = vuln_policy(vuln_exc(expires="2026-12-31"))
    d = evaluate(vulns(fixtures), p, today=TODAY)
    ev = by_id(d)["CVE-2099-0001"]
    assert ev.outcome == "SUPPRESSED"
    assert REASON in ev.reason and "2026-12-31" in ev.reason
    assert ev.exception == {
        "scope": "vulnerabilities.ignore_ids", "match": "CVE-2099-0001", "state": "active",
        "justification": REASON, "expires": "2026-12-31",
    }
    assert d.status is Status.FAIL  # pozostałe HIGH nadal naruszają politykę
    assert d.counts()["vulnerabilities"]["suppressed"] == 1


def test_exception_without_expiry_is_active_and_case_insensitive(fixtures):
    p = vuln_policy(vuln_exc("cve-2099-0001"))
    ev = by_id(evaluate(vulns(fixtures), p, today=TODAY))["CVE-2099-0001"]
    assert ev.outcome == "SUPPRESSED" and "bez daty wygaśnięcia" in ev.reason


def test_expiry_day_is_inclusive_and_next_day_is_expired(fixtures):
    p = vuln_policy(vuln_exc(expires="2026-06-15"))
    assert by_id(evaluate(vulns(fixtures), p, today=date(2026, 6, 15)))["CVE-2099-0001"].outcome == "SUPPRESSED"
    assert by_id(evaluate(vulns(fixtures), p, today=date(2026, 6, 16)))["CVE-2099-0001"].outcome == "FAIL"


def test_yaml_date_literal_and_quoted_string_are_both_accepted(tmp_path):
    f = tmp_path / "p.yaml"
    f.write_text(
        "vulnerabilities:\n  ignore_ids:\n"
        "    - {id: CVE-1, justification: unquoted, expires: 2026-12-31}\n"
        "    - {id: CVE-2, justification: quoted, expires: '2027-01-02'}\n",
        encoding="utf-8",
    )
    p = load_policy(f)
    assert [e.expires for e in p.ignore_ids] == [date(2026, 12, 31), date(2027, 1, 2)]


def test_misconfig_exception_matches_id_and_avd_id(fixtures):
    findings = load_config_report(fixtures / "trivy_config_fail.json").findings
    p = policy_from_dict({"misconfigurations": {"ignore_ids": [
        {"id": "ds-9003", "justification": "by rule id"},
        {"id": "AVD-DS-9004", "justification": "by avd id", "expires": "2999-12-31"},
    ]}})
    d = evaluate(findings, p, today=TODAY)
    out = by_id(d)
    assert out["DS-9003"].outcome == "SUPPRESSED" and "by rule id" in out["DS-9003"].reason
    assert out["DS-9004"].outcome == "SUPPRESSED" and out["DS-9004"].exception["match"] == "AVD-DS-9004"
    assert out["KSV-9009"].outcome == "FAIL"  # inne reguły bez wyjątku


def test_source_and_image_secret_path_exceptions(fixtures):
    src = load_source_report(fixtures / "trivy_secrets_found.json").findings
    img = load_image_secret_report(fixtures / "trivy_image_secrets_found.json").findings
    p = policy_from_dict({"secrets": {"ignore_paths": [
        {"path": "tests/data/*", "justification": "synthetic fixtures dir"},
        {"path": "/app/.env", "justification": "demo image env", "expires": "2999-01-01"},
    ]}})
    d = evaluate(src + img, p, today=TODAY)
    outcomes = {e.finding.target: e.outcome for e in d.evaluations}
    assert outcomes == {
        "config/settings.env": "FAIL", "tests/data/sample.txt": "SUPPRESSED",
        "/app/.env": "SUPPRESSED", "/opt/service/settings.ini": "FAIL",
    }
    assert all(e.exception and e.exception["state"] == "active" for e in d.evaluations if e.outcome == "SUPPRESSED")


# --- wygasłe wyjątki -----------------------------------------------------------------------

def test_expired_exception_does_not_suppress_and_is_reported(fixtures):
    p = vuln_policy(vuln_exc(expires="2026-01-01"))
    d = evaluate(vulns(fixtures), p, today=TODAY)
    ev = by_id(d)["CVE-2099-0001"]
    assert ev.outcome == "FAIL" and d.status is Status.FAIL
    assert ev.exception["state"] == "expired" and "wygasł 2026-01-01" in ev.reason
    assert any("wygasłe wyjątki" in r and "CVE-2099-0001" in r for r in d.reasons)
    assert d.counts()["vulnerabilities"]["suppressed"] == 0


def test_expired_exception_never_yields_pass_even_without_findings(fixtures):
    p = vuln_policy(vuln_exc("CVE-0000-0000", expires="2026-01-01"))  # nic nie pasuje
    d = evaluate(load_image_report(fixtures / "trivy_image_clean.json").findings, p, today=TODAY)
    assert d.status is Status.WARNING
    assert d.exceptions[0]["state"] == "expired" and d.exceptions[0]["matched_findings"] == 0
    # ta sama polityka z aktywnym wyjątkiem daje PASS
    p2 = vuln_policy(vuln_exc("CVE-0000-0000", expires="2999-01-01"))
    assert evaluate(load_image_report(fixtures / "trivy_image_clean.json").findings, p2, today=TODAY).status is Status.PASS


def test_expired_exception_on_low_finding_is_not_pass(fixtures):
    f = Finding(kind="vulnerability", scan="image", id="CVE-1", severity="LOW", title="t", target="img", fixed_version="1")
    p = vuln_policy(vuln_exc("CVE-1", expires="2026-01-01"))
    assert evaluate([f], p, today=TODAY).status is Status.WARNING


def test_active_exception_wins_over_expired_one_for_same_finding(fixtures):
    # ten sam klucz nie może się powtórzyć w jednej liście, ale ID i AVDID tej samej reguły mogą mieć różne daty
    findings = load_config_report(fixtures / "trivy_config_fail.json").findings
    p = policy_from_dict({"misconfigurations": {"ignore_ids": [
        {"id": "DS-9004", "justification": "old", "expires": "2026-01-01"},
        {"id": "AVD-DS-9004", "justification": "renewed", "expires": "2999-01-01"},
    ]}})
    ev = by_id(evaluate(findings, p, today=TODAY))["DS-9004"]
    assert ev.outcome == "SUPPRESSED" and "renewed" in ev.reason


def test_expired_secret_path_exception_does_not_suppress(fixtures):
    src = load_source_report(fixtures / "trivy_secrets_found.json").findings
    p = policy_from_dict({"secrets": {"ignore_paths": [{"path": "tests/data/*", "justification": REASON, "expires": "2020-01-01"}]}})
    d = evaluate(src, p, today=TODAY)
    assert [e.outcome for e in d.evaluations] == ["FAIL", "FAIL"] and d.status is Status.FAIL


# --- walidacja -----------------------------------------------------------------------------

@pytest.mark.parametrize(
    "entry",
    [
        {"id": "CVE-1"},  # brak justification
        {"id": "CVE-1", "justification": ""},
        {"id": "CVE-1", "justification": "   "},
        {"id": "CVE-1", "justification": None},
        {"id": "CVE-1", "justification": 5},
        {"id": "CVE-1", "justification": "line1\nline2"},
        {"id": "CVE-1", "justification": "x" * 501},
    ],
)
def test_missing_or_invalid_justification_is_error(entry):
    with pytest.raises(PolicyError):
        vuln_policy(entry)


@pytest.mark.parametrize(
    "expires",
    ["2026-13-01", "2026-02-30", "31-12-2026", "2026-1-1", "2026/12/31", "2026-12-31T00:00:00", "tomorrow", "", None, 20261231, True, [], {}],
)
def test_malformed_expiry_is_error(expires):
    with pytest.raises(PolicyError):
        vuln_policy(vuln_exc(expires=expires))


def test_datetime_expiry_is_rejected(tmp_path):
    f = tmp_path / "p.yaml"
    f.write_text("vulnerabilities:\n  ignore_ids:\n    - {id: CVE-1, justification: x, expires: 2026-12-31 10:00:00}\n", encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(f)


@pytest.mark.parametrize(
    "raw",
    [
        {"vulnerabilities": {"ignore_ids": ["CVE-1"]}},  # goły napis: brak uzasadnienia
        {"vulnerabilities": {"ignore_ids": [["CVE-1"]]}},
        {"vulnerabilities": {"ignore_ids": {"id": "CVE-1", "justification": "x"}}},  # mapa zamiast listy
        {"vulnerabilities": {"ignore_ids": [{"justification": "x"}]}},  # brak id
        {"vulnerabilities": {"ignore_ids": [{"id": "", "justification": "x"}]}},
        {"vulnerabilities": {"ignore_ids": [{"id": 5, "justification": "x"}]}},
        {"vulnerabilities": {"ignore_ids": [{"id": "CVE-1", "justification": "x", "reason": "typo"}]}},
        {"vulnerabilities": {"ignore_ids": [{"path": "a", "justification": "x"}]}},  # zły klucz dla ID
        {"vulnerabilities": {"ignore_ids": [{"id": "CVE-*", "justification": "x"}]}},  # wildcard w ID
        {"vulnerabilities": {"ignore_ids": [{"id": "CVE-1 CVE-2", "justification": "x"}]}},
        {"vulnerabilities": {"ignore_ids": [vuln_exc("CVE-1"), vuln_exc("cve-1")]}},  # duplikat
        {"misconfigurations": {"ignore_ids": ["DS-1"]}},
        {"misconfigurations": {"ignore_ids": [{"id": "DS-1"}]}},
        {"secrets": {"ignore_paths": ["tests/*"]}},
        {"secrets": {"ignore_paths": [{"path": "a/b"}]}},
        {"secrets": {"ignore_paths": [{"id": "a/b", "justification": "x"}]}},
        {"secrets": {"ignore_paths": [{"path": "a/b", "justification": "x", "expires": "nope"}]}},
        {"secrets": {"ignore_paths": [{"path": "*", "justification": "x"}]}},  # zbyt szeroki
        {"secrets": {"ignore_paths": [{"path": "**", "justification": "x"}]}},
        {"secrets": {"ignore_paths": [{"path": "/*", "justification": "x"}]}},
        {"secrets": {"ignore_paths": [{"path": "**/*", "justification": "x"}]}},
        {"secrets": {"ignore_paths": [{"path": "../etc/x", "justification": "x"}]}},
        {"secrets": {"ignore_paths": [{"path": "a/../b", "justification": "x"}]}},
        {"secrets": {"ignore_paths": [{"path": "a\nb", "justification": "x"}]}},
        {"secrets": {"ignore_paths": [{"path": "a", "justification": "x"}, {"path": "a", "justification": "y"}]}},
    ],
)
def test_invalid_exception_entries_are_policy_errors(raw):
    with pytest.raises(PolicyError):
        policy_from_dict(raw)


def test_empty_or_null_exception_lists_are_valid():
    assert policy_from_dict({"vulnerabilities": {"ignore_ids": []}, "secrets": {"ignore_paths": None}}) == Policy()


# --- dopasowanie ścieżek -------------------------------------------------------------------

@pytest.mark.parametrize(
    "pattern, path, expected",
    [
        ("tests/data/*", "tests/data/x.txt", True),
        ("tests/data/*", "tests/data/sub/x.txt", False),  # * nie przekracza katalogu
        ("tests/data/**", "tests/data/sub/x.txt", True),
        ("tests/**/x.txt", "tests/x.txt", True),
        ("tests/**/x.txt", "tests/a/b/x.txt", True),
        ("/app/.env", "/app/.env", True),
        ("/app/.env", "/app/sub/.env", False),
        ("/app/.env", "/xapp/.env", False),
        (".env", "config/.env", False),  # cała ścieżka, nie sufiks
        ("**/.env", "config/.env", True),
        ("*.env", "a/b.env", False),
        ("app/?.env", "app/a.env", True),
        ("app/?.env", "app/ab.env", False),
        ("Dockerfile", "dockerfile", False),  # rozróżnia wielkość liter
        ("a/b[1].txt", "a/b[1].txt", True),  # nawiasy są dosłowne
        ("a/b.txt", "a\\b.txt", True),  # separatory Windows w ścieżce znaleziska
        ("a/b.txt", "a/b.txt.bak", False),
    ],
)
def test_path_matching_is_anchored_and_not_overly_broad(pattern, path, expected):
    assert path_matches(pattern, path) is expected


# --- raporty -------------------------------------------------------------------------------

def make_report(fixtures, policy, today=TODAY):
    scans = [load_image_report(fixtures / "trivy_image_fail.json"), load_source_report(fixtures / "trivy_secrets_found.json")]
    return build_report(scans, policy, evaluate([f for s in scans for f in s.findings], policy, today=today))


def test_report_json_and_html_show_active_and_expired_exceptions_without_secret_values(fixtures, tmp_path):
    p = policy_from_dict({
        "vulnerabilities": {"ignore_ids": [
            {"id": "CVE-2099-0001", "justification": "accepted until patch window", "expires": "2999-12-31"},
            {"id": "CVE-2099-0002", "justification": "old acceptance <b>x</b>", "expires": "2026-01-01"},
        ]},
        "secrets": {"ignore_paths": [{"path": "tests/data/*", "justification": "synthetic data only"}]},
    })
    r = make_report(fixtures, p)
    entries = {(x["scope"], x.get("id") or x.get("path")): x for x in r["exceptions"]["entries"]}
    assert r["exceptions"]["evaluated_on"] == "2026-06-15"
    assert entries[("vulnerabilities.ignore_ids", "CVE-2099-0001")]["state"] == "active"
    assert entries[("vulnerabilities.ignore_ids", "CVE-2099-0001")]["matched_findings"] == 1
    assert entries[("vulnerabilities.ignore_ids", "CVE-2099-0002")]["state"] == "expired"
    assert entries[("secrets.ignore_paths", "tests/data/*")]["expires"] is None
    items = {f["id"]: f for f in r["findings"]}
    assert items["CVE-2099-0001"]["policy_outcome"] == "SUPPRESSED"
    assert items["CVE-2099-0001"]["policy_exception"]["justification"] == "accepted until patch window"
    assert items["CVE-2099-0002"]["policy_outcome"] == "FAIL" and items["CVE-2099-0002"]["policy_exception"]["state"] == "expired"
    assert "policy_exception" not in items["CVE-2099-0003"]
    assert r["policy"]["vulnerabilities"]["ignore_ids"][0] == {
        "id": "CVE-2099-0001", "justification": "accepted until patch window", "expires": "2999-12-31",
    }
    assert any("wygasłe wyjątki" in x for x in r["reasons"])

    json_path, html_path = write_reports(r, tmp_path)
    html = html_path.read_text(encoding="utf-8")
    assert "Wyjątki polityki" in html and "accepted until patch window" in html and "WYGASŁY" in html and "AKTYWNY" in html
    assert "<b>x</b>" not in html and "&lt;b&gt;x&lt;/b&gt;" in html  # uzasadnienie jest escapowane
    for text in (json_path.read_text(encoding="utf-8"), html, json.dumps(r), render_html(r)):
        assert SECRET_MARKER not in text


def test_report_without_exceptions_has_empty_table_and_no_extra_note(fixtures):
    r = make_report(fixtures, Policy())
    assert r["exceptions"]["entries"] == [] and len(r["notes"]) == 1
    assert "Wyjątki polityki" not in render_html(r)


def test_error_report_has_no_exceptions_block():
    r = build_report([], None, None, "boom")
    assert r["status"] == "ERROR" and r["exceptions"] is None


# --- zmiana zachowania samą edycją YAML (CLI) -----------------------------------------------

def run(tmp_path, policy_text, *args):
    pol = tmp_path / "policy.yaml"
    pol.write_text(policy_text, encoding="utf-8")
    out = tmp_path / "out"
    code = cli.main(["scan", "--policy", str(pol), "--output-dir", str(out), *args])
    return code, json.loads((out / "security-gate-report.json").read_text(encoding="utf-8")), out


ONLY_CRITICAL = "vulnerabilities:\n  fail_threshold: CRITICAL\n  warn_threshold: NONE\n  unknown_severity: ignore\n"
IMG = ("--image-report", fx("trivy_image_fail.json"))


def exception_yaml(expires=None, extra=""):
    exp = f"      expires: {expires}\n" if expires else ""
    return ONLY_CRITICAL + f"  ignore_ids:\n    - id: CVE-2099-0001\n      justification: accepted for demo\n{exp}{extra}"


def test_policy_yaml_edits_alone_change_the_outcome(tmp_path):
    code, rep, _ = run(tmp_path, ONLY_CRITICAL, *IMG)
    assert (code, rep["status"]) == (1, "FAIL")  # CRITICAL bez wyjątku
    code, rep, out = run(tmp_path, exception_yaml("2999-12-31"), *IMG)
    assert (code, rep["status"]) == (0, "PASS")
    assert next(f for f in rep["findings"] if f["id"] == "CVE-2099-0001")["policy_outcome"] == "SUPPRESSED"
    assert "accepted for demo" in (out / "security-gate-report.html").read_text(encoding="utf-8")
    code, rep, _ = run(tmp_path, exception_yaml("2000-01-01"), *IMG)  # ta sama polityka po wygaśnięciu
    assert (code, rep["status"]) == (1, "FAIL")
    assert next(f for f in rep["findings"] if f["id"] == "CVE-2099-0001")["policy_exception"]["state"] == "expired"


def test_cli_expired_exception_on_clean_scan_is_warning_not_pass(tmp_path):
    clean = ("--image-report", fx("trivy_image_clean.json"))
    code, rep, _ = run(tmp_path, exception_yaml("2000-01-01"), *clean)
    assert (code, rep["status"]) == (0, "WARNING")
    code, rep, _ = run(tmp_path, exception_yaml("2000-01-01") + "ci:\n  fail_on_warning: true\n", *clean)
    assert (code, rep["status"]) == (10, "WARNING")
    code, rep, _ = run(tmp_path, exception_yaml("2999-12-31"), *clean)
    assert (code, rep["status"]) == (0, "PASS")


@pytest.mark.parametrize(
    "policy_text",
    [
        ONLY_CRITICAL + "  ignore_ids:\n    - CVE-2099-0001\n",  # stary format: goły napis
        ONLY_CRITICAL + "  ignore_ids:\n    - id: CVE-2099-0001\n",  # brak uzasadnienia
        ONLY_CRITICAL + "  ignore_ids:\n    - id: CVE-2099-0001\n      justification: ''\n",
        ONLY_CRITICAL + "  ignore_ids:\n    - id: CVE-2099-0001\n      justification: ok\n      expires: 31.12.2026\n",
        ONLY_CRITICAL + "  ignore_ids:\n    - id: CVE-2099-0001\n      justification: ok\n      expiry: 2999-12-31\n",
        ONLY_CRITICAL + "  ignore_ids: CVE-2099-0001\n",
        "secrets:\n  ignore_paths:\n    - path: '*'\n      justification: everything\n",
    ],
)
def test_cli_invalid_exception_policy_is_operational_error(tmp_path, policy_text):
    code, rep, out = run(tmp_path, policy_text, *IMG)
    assert (code, rep["status"]) == (3, "ERROR")
    assert rep["findings"] == [] and rep["exceptions"] is None
    assert (out / "security-gate-report.html").exists()


def test_cli_secret_path_exception_applies_to_source_and_image_secrets(tmp_path):
    policy = (
        "secrets:\n  ignore_paths:\n"
        "    - {path: 'tests/data/*', justification: synthetic data, expires: 2999-12-31}\n"
        "    - {path: '/app/**', justification: demo image files}\n"
    )
    code, rep, _ = run(tmp_path, policy, "--source-report", fx("trivy_secrets_found.json"),
                       "--image-secrets-report", fx("trivy_image_secrets_found.json"))
    assert (code, rep["status"]) == (1, "FAIL")  # config/settings.env i /opt/service/settings.ini nadal naruszają
    outcomes = {(f["scan"], f["target"]): f["policy_outcome"] for f in rep["findings"]}
    assert outcomes[("source", "tests/data/sample.txt")] == "SUPPRESSED"
    assert outcomes[("image_secret", "/app/.env")] == "SUPPRESSED"
    assert outcomes[("source", "config/settings.env")] == "FAIL"
    assert outcomes[("image_secret", "/opt/service/settings.ini")] == "FAIL"
