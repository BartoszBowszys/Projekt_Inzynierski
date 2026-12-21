"""Raporty JSON i HTML. Oba powstają z tego samego słownika (build_report).

Bezpieczeństwo:
* model Finding nie przechowuje wartości sekretów, więc nie mogą one trafić do raportu;
  w JSON sekret ma stałe ``"value": "[REDACTED]"``;
* błędy konfiguracji (misconfiguration) to osobny rodzaj znaleziska: bez pola ``value``,
  bez fragmentów kodu i bez komunikatów instancji (patrz parser);
* HTML: każda wartość pochodząca ze skanera jest przepuszczana przez ``html.escape``,
  bez JavaScriptu i bez zewnętrznych zasobów.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from . import __version__
from .errors import GateError
from .models import SEVERITY_ORDER, ScanResult, Status
from .policy import Decision, Policy, exit_code_for

REPORT_VERSION = 3  # 3: policy.*.ignore_* to listy obiektów (uzasadnienie, expires); dodano "exceptions" i "policy_exception"
JSON_NAME = "security-gate-report.json"
HTML_NAME = "security-gate-report.html"


def build_report(
    scans: list[ScanResult],
    policy: Policy | None,
    decision: Decision | None,
    error: str | None = None,
    now: datetime | None = None,
    scan_complete: bool | None = None,
    commit_sha: str | None = None,
) -> dict:
    """Buduje słownik raportu. ``error`` ustawia status ERROR niezależnie od decyzji polityki."""
    now = now or datetime.now(timezone.utc)
    if error is not None:
        status = Status.ERROR
    elif decision is not None:
        status = decision.status
    else:  # defensywnie: brak decyzji i brak błędu nie może wyglądać jak PASS
        status, error = Status.ERROR, "Brak decyzji polityki"
    if scan_complete is None:
        scan_complete = decision is not None and error is None
    completeness = "complete" if scan_complete else ("partial" if scans else "none")
    findings = []
    if decision is not None:
        for ev in decision.evaluations:
            item = ev.finding.to_dict()
            item["policy_outcome"] = ev.outcome
            item["policy_reason"] = ev.reason
            if ev.exception is not None:  # tylko gdy pasował wyjątek (aktywny lub wygasły)
                item["policy_exception"] = ev.exception
            findings.append(item)
    elif error is not None and scans:
        # Preserve evidence from completed scanner calls even when policy evaluation failed.
        for scan in scans:
            for finding in scan.findings:
                item = finding.to_dict()
                item["policy_outcome"] = "UNASSESSED"
                item["policy_reason"] = "Polityka nie została w pełni oceniona z powodu ERROR."
                findings.append(item)
    notes = ["Wartości sekretów nie są zapisywane w raportach; podano tylko regułę, plik i numery linii."]
    if any(s.scan == "image_secret" for s in scans):
        notes.append(
            "Sekrety w obrazie (scan image_secret) to ten sam rodzaj znaleziska co sekrety katalogu i podlegają tej samej polityce secrets.*; "
            "powtórzone wpisy (ta sama reguła, plik i linie) są scalane, a pola Match, Code i Layer raportu Trivy nie są czytane."
        )
    if any(s.scan == "config" for s in scans):
        notes.append(
            "Błędy konfiguracji (misconfiguration) są osobnym rodzajem znalezisk niż sekrety i podatności; "
            "raport zawiera regułę, plik, numery linii i zalecenie reguły, bez fragmentów kodu."
        )
    ok = decision is not None
    if ok and decision.exceptions:
        notes.append(
            "Wyjątki polityki wymagają uzasadnienia (justification) i mogą mieć datę wygaśnięcia (expires, YYYY-MM-DD, UTC, włącznie); "
            "wygasły wyjątek nie pomija znalezisk, a jego obecność w polityce daje co najmniej WARNING. "
            "Uzasadnienia pochodzą z pliku polityki i trafiają do raportu bez zmian - nie wpisuj w nich sekretów."
        )
    return {
        "report_version": REPORT_VERSION,
        "tool": {"name": "security-gate", "version": __version__},
        "generated_at": now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": status.value,
        "exit_code": exit_code_for(status, policy),
        "error": error,
        "reasons": (decision.reasons if decision is not None else []) + (["Wyniki są częściowe; co najmniej jeden etap kontroli nie został ukończony."] if completeness == "partial" else []),
        "counts": decision.counts() if decision is not None else None,
        "policy": policy.to_dict() if policy else None,
        "provenance": {
            "commit_sha": commit_sha or os.environ.get("GITHUB_SHA") or None,
            "policy_sha256": policy.source_sha256 if policy else None,
        },
        "scan_completeness": completeness,
        "exceptions": (
            {"evaluated_on": decision.evaluated_on.isoformat() if decision.evaluated_on else None, "entries": decision.exceptions}
            if ok else None
        ),
        "scans": [s.metadata_dict() for s in scans],
        "findings": findings,
        "notes": notes,
    }


def write_json(report: dict, path: Path) -> None:
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


# --- HTML ------------------------------------------------------------------------------

_CSS = """
body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:2rem auto;max-width:1100px;padding:0 1rem;color:#1b1f23;background:#fff}
h1{margin-bottom:.25rem}h2{margin-top:2rem;border-bottom:1px solid #d0d7de;padding-bottom:.25rem}
.badge{display:inline-block;padding:.2rem .8rem;border-radius:.4rem;color:#fff;font-weight:700;font-size:1.2rem}
.PASS{background:#1a7f37}.WARNING{background:#9a6700}.FAIL{background:#cf222e}.ERROR{background:#6e40c9}
table{border-collapse:collapse;width:100%;margin:.5rem 0;font-size:.9rem}
th,td{border:1px solid #d0d7de;padding:.35rem .5rem;text-align:left;vertical-align:top;word-break:break-word}
th{background:#f6f8fa}.muted{color:#57606a}.sup{opacity:.6}
.sev-CRITICAL,.sev-HIGH{font-weight:700;color:#cf222e}.sev-MEDIUM{color:#9a6700}
"""


def _e(value: object) -> str:
    return escape("" if value is None else str(value), quote=True)


def _table(headers: list[str], rows: list[list[object]], row_classes: list[str] | None = None) -> str:
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    body = []
    for i, row in enumerate(rows):
        cls = f' class="{_e(row_classes[i])}"' if row_classes else ""
        body.append(f"<tr{cls}>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>")
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table>"


def _lines(start: int | None, end: int | None) -> str:
    if start is None:
        return "—"
    return str(start) if end is None or end == start else f"{start}–{end}"


def render_html(report: dict) -> str:
    status = report["status"]
    parts = [
        "<!doctype html><html lang=\"pl\"><head><meta charset=\"utf-8\">",
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
        "<title>Raport Security Gate</title>",
        f"<style>{_CSS}</style></head><body>",
        "<h1>Raport Security Gate</h1>",
        f"<p class=\"muted\">Wygenerowano: {_e(report['generated_at'])} · narzędzie {_e(report['tool']['name'])} {_e(report['tool']['version'])}</p>",
        f"<p>Decyzja: <span class=\"badge {_e(status)}\">{_e(status)}</span> · kod wyjścia: {_e(report['exit_code'])}</p>",
    ]
    if report["error"]:
        parts.append(f"<h2>Błąd operacyjny</h2><p>{_e(report['error'])}</p>"
                     "<p class=\"muted\">Status ERROR oznacza, że skanu nie udało się wiarygodnie wykonać lub odczytać; to nie jest PASS.</p>")
    provenance = report.get("provenance") or {}
    if provenance.get("commit_sha") or provenance.get("policy_sha256"):
        parts.append("<h2>Pochodzenie raportu</h2><ul>")
        if provenance.get("commit_sha"):
            parts.append(f"<li>Commit SHA: {_e(provenance['commit_sha'])}</li>")
        if provenance.get("policy_sha256"):
            parts.append(f"<li>Skrót policy.yaml (SHA-256): {_e(provenance['policy_sha256'])}</li>")
        parts.append("</ul>")
    if report.get("scan_completeness") == "partial":
        parts.append("<p class=\"muted\">Raport zawiera wyniki ukończonych etapów; nie obejmuje danych z etapu, który zakończył się błędem.</p>")

    if report["reasons"]:
        parts.append("<h2>Powody decyzji</h2><ul>" + "".join(f"<li>{_e(r)}</li>" for r in report["reasons"]) + "</ul>")

    if report["scans"]:
        rows = [
            [_e(s["scan"]), _e(s["artifact_name"]), _e(s["artifact_type"]), _e(s["trivy_version"] or "—"),
             _e(f"{s['os_family']} {s['os_name']}".strip() or "—"), _e(s["created_at"] or "—"),
             "plik" if s["report_loaded_from_file"] else "Trivy", _e(s["finding_count"])]
            for s in report["scans"]
        ]
        parts.append("<h2>Metadane skanów</h2>" + _table(
            ["Skan", "Artefakt", "Typ", "Wersja Trivy", "OS", "Data raportu Trivy", "Źródło", "Znaleziska"], rows))

    if report["counts"]:
        rows = []
        kinds = [("vulnerabilities", "Podatności"), ("secrets", "Sekrety")]
        if any(s["scan"] == "config" for s in report["scans"]):
            kinds.append(("misconfigurations", "Błędy konfiguracji"))
        for kind, label in kinds:
            c = report["counts"][kind]
            sev = ", ".join(f"{s}: {c['by_severity'][s]}" for s in reversed(SEVERITY_ORDER))
            rows.append([_e(label), _e(c["total"]), _e(sev), _e(c["fail"]), _e(c["warning"]), _e(c["suppressed"])])
        parts.append("<h2>Podsumowanie</h2>" + _table(
            ["Rodzaj", "Razem", "Wg severity", "FAIL", "WARNING", "Pominięte"], rows))

    if report["policy"]:
        parts.append("<h2>Użyta polityka</h2><pre>" + _e(json.dumps(report["policy"], indent=2, ensure_ascii=False)) + "</pre>")

    exc = report.get("exceptions")
    if exc and exc["entries"]:
        rows = [[_e(x["scope"]), _e(x.get("id") or x.get("path")), _e(x["justification"]), _e(x["expires"] or "bez daty"),
                 _e("AKTYWNY" if x["state"] == "active" else "WYGASŁY (nie jest stosowany)"), _e(x["matched_findings"])]
                for x in exc["entries"]]
        classes = ["sup" if x["state"] == "expired" else "" for x in exc["entries"]]
        parts.append(f"<h2>Wyjątki polityki (stan na {_e(exc['evaluated_on'])})</h2>" + _table(
            ["Zakres", "ID / ścieżka", "Uzasadnienie", "Wygasa", "Stan", "Dopasowane znaleziska"], rows, classes))

    vulns = [f for f in report["findings"] if f["kind"] == "vulnerability"]
    secrets = [f for f in report["findings"] if f["kind"] == "secret" and f["scan"] != "image_secret"]
    image_secrets = [f for f in report["findings"] if f["kind"] == "secret" and f["scan"] == "image_secret"]
    misconfigs = [f for f in report["findings"] if f["kind"] == "misconfiguration"]
    if vulns:
        rows = [[_e(f["id"]), f"<span class=\"sev-{_e(f['severity'])}\">{_e(f['severity'])}</span>", _e(f["package"]),
                 _e(f["installed_version"]), _e(f["fixed_version"] or "—"), _e(f["title"]), _e(f["target"]),
                 _e(f["policy_outcome"]), _e(f["policy_reason"])] for f in vulns]
        classes = ["sup" if f["policy_outcome"] == "SUPPRESSED" else "" for f in vulns]
        parts.append("<h2>Podatności obrazu</h2>" + _table(
            ["ID", "Severity", "Pakiet", "Wersja", "Poprawka", "Tytuł", "Cel", "Wynik", "Powód"], rows, classes))
    for group, heading, file_col in (
        (secrets, "Sekrety w katalogu źródłowym", "Plik"),
        (image_secrets, "Sekrety w obrazie kontenera", "Plik w obrazie"),
    ):
        if group:
            rows = [[_e(f["id"]), _e(f["severity"]), _e(f["category"]), _e(f["title"]), _e(f["target"]),
                     _e(f"{f['start_line']}–{f['end_line']}" if f["start_line"] is not None else "—"),
                     "[REDACTED]", _e(f["policy_outcome"]), _e(f["policy_reason"])] for f in group]
            classes = ["sup" if f["policy_outcome"] == "SUPPRESSED" else "" for f in group]
            parts.append(f"<h2>{_e(heading)}</h2>" + _table(
                ["Reguła", "Severity", "Kategoria", "Tytuł", file_col, "Linie", "Wartość", "Wynik", "Powód"], rows, classes))
    if misconfigs:
        rows = [[_e(f["id"]), f"<span class=\"sev-{_e(f['severity'])}\">{_e(f['severity'])}</span>", _e(f["config_type"] or "—"),
                 _e(f["title"]), _e(f["target"]),
                 _e(_lines(f["start_line"], f["end_line"])),
                 _e(f["resolution"] or "—"), _e(f["policy_outcome"]), _e(f["policy_reason"])] for f in misconfigs]
        classes = ["sup" if f["policy_outcome"] == "SUPPRESSED" else "" for f in misconfigs]
        parts.append("<h2>Błędy konfiguracji (misconfiguration)</h2>" + _table(
            ["Reguła", "Severity", "Typ", "Tytuł", "Plik", "Linie", "Zalecenie", "Wynik", "Powód"], rows, classes))
    if report["status"] != "ERROR" and not report["findings"]:
        parts.append("<h2>Znaleziska</h2><p>Brak znalezisk.</p>")

    parts.append("".join(f"<p class=\"muted\">{_e(n)}</p>" for n in report["notes"]))
    parts.append("</body></html>")
    return "".join(parts)


def write_reports(report: dict, out_dir: str | Path) -> tuple[Path, Path]:
    """Zapisuje oba raporty. Błąd zapisu to błąd operacyjny."""
    out = Path(out_dir)
    try:
        out.mkdir(parents=True, exist_ok=True)
        json_path, html_path = out / JSON_NAME, out / HTML_NAME
        write_json(report, json_path)
        html_path.write_text(render_html(report), encoding="utf-8")
    except OSError as exc:
        raise GateError(f"Nie udało się zapisać raportów w {out.name or str(out)}: {exc.strerror}") from None
    return json_path, html_path
