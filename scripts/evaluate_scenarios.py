"""Ocena deterministycznych scenariuszy bramki: scenariusz -> oczekiwany -> faktyczny wynik.

Skrypt uruchamia prawdziwy CLI bramki (`security_gate.cli.main`) na gotowych, syntetycznych
raportach Trivy z `tests/fixtures/` i `examples/scenarios/*/fixtures/`, bez Trivy i bez Dockera.
Dla każdego scenariusza porównuje WCZEŚNIEJ ZAPISANE oczekiwanie (status + kod wyjścia) z wynikiem
faktycznym oraz sprawdza kompletność wygenerowanych raportów, a na końcu wylicza metryki.

Czego skrypt NIE mierzy: skuteczności wykrywania przez Trivy (precision/recall). Wejścia są
syntetyczne, więc "oczekiwanie" oznacza zamierzony wynik polityki dla danego wejścia, a nie
prawdę o prawdziwym oprogramowaniu. Scenariuszy live (Trivy + Docker) skrypt nie uruchamia;
opisuje je docs/evaluation-metrics.md na podstawie osobnych dowodów.

Użycie (z katalogu głównego repozytorium):
    python scripts/evaluate_scenarios.py            # tabela Markdown + metryki
    python scripts/evaluate_scenarios.py --json out.json
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import re
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from security_gate import cli  # noqa: E402

FIX = ROOT / "tests" / "fixtures"
SCEN = ROOT / "examples" / "scenarios"
POLICY = ROOT / "config" / "policy.yaml"

REQUIRED_REPORT_KEYS = (
    "report_version",
    "status",
    "exit_code",
    "error",
    "reasons",
    "counts",
    "policy",
    "scans",
    "findings",
    "notes",
)


@dataclass(frozen=True)
class Scenario:
    sid: str
    description: str
    args: tuple[str, ...]
    expected_status: str
    expected_exit: int
    rationale: str
    policy: Path | None = None  # None = config/policy.yaml bez zmian
    fail_on_warning: bool = False  # kopia polityki z ci.fail_on_warning: true


def _f(name: str) -> str:
    return str(FIX / name)


SCENARIOS: tuple[Scenario, ...] = (
    Scenario("D01", "pełny PASS: 4 czyste raporty", ("--image-report", _f("trivy_image_clean.json"), "--source-report", _f("trivy_secrets_clean.json"), "--image-secrets-report", _f("trivy_image_secrets_clean.json"), "--misconfig-report", _f("trivy_config_clean.json")), "PASS", 0, "brak znalezisk we wszystkich czterech raportach"),
    Scenario("D02", "podatności: raport bez wyników (`Results` puste)", ("--image-report", _f("trivy_image_no_results.json")), "PASS", 0, "Trivy zapisuje czysty skan bez `Results`"),
    Scenario("D03", "podatności: tylko MEDIUM i LOW", ("--image-report", _f("trivy_image_warning.json")), "WARNING", 0, "najwyższa severity MEDIUM >= warn_threshold, < fail_threshold (HIGH)"),
    Scenario("D04", "podatności: CRITICAL/HIGH", ("--image-report", _f("trivy_image_fail.json")), "FAIL", 1, "występują CRITICAL i HIGH >= fail_threshold"),
    Scenario("D05", "sekrety katalogu: czysto", ("--source-report", _f("trivy_secrets_clean.json")), "PASS", 0, "brak sekretów"),
    Scenario("D06", "sekrety katalogu: wykryte", ("--source-report", _f("trivy_secrets_found.json")), "FAIL", 1, "secrets.action = fail dla każdego sekretu"),
    Scenario("D07", "sekrety obrazu: czysto", ("--image-secrets-report", _f("trivy_image_secrets_clean.json")), "PASS", 0, "brak sekretów"),
    Scenario("D08", "sekrety obrazu: wykryte (plik + konfiguracja)", ("--image-secrets-report", _f("trivy_image_secrets_found.json")), "FAIL", 1, "secrets.action = fail dla każdego sekretu"),
    Scenario("D09", "misconfiguration: czysto", ("--misconfig-report", _f("trivy_config_clean.json")), "PASS", 0, "brak błędów konfiguracji"),
    Scenario("D10", "misconfiguration: tylko MEDIUM i LOW", ("--misconfig-report", _f("trivy_config_warning.json")), "WARNING", 0, "najwyższa severity MEDIUM >= warn_threshold, < fail_threshold"),
    Scenario("D11", "misconfiguration: CRITICAL/HIGH", ("--misconfig-report", _f("trivy_config_fail.json")), "FAIL", 1, "występują CRITICAL i HIGH >= fail_threshold"),
    Scenario("D12", "scenariusz warning-app (fixture)", ("--image-report", str(SCEN / "warning-app/fixtures/trivy-image-report.json")), "WARNING", 0, "jedna podatność MEDIUM"),
    Scenario("D13", "scenariusz vulnerable-fail (fixture)", ("--image-report", str(SCEN / "vulnerable-fail/fixtures/trivy-image-report.json")), "FAIL", 1, "podatności HIGH i CRITICAL"),
    Scenario("D14", "scenariusz secret-fail (fixture)", ("--image-secrets-report", str(SCEN / "secret-fail/fixtures/trivy-image-secrets-report.json")), "FAIL", 1, "sekret w obrazie przy secrets.action = fail"),
    Scenario("D15", "WARNING przy ci.fail_on_warning: true", ("--image-report", _f("trivy_image_warning.json")), "WARNING", 10, "ostrzeżenie traktowane jako blokujące (kod 10)", fail_on_warning=True),
    Scenario("D16", "ERROR: niepoprawny JSON", ("--image-report", _f("malformed.json")), "ERROR", 3, "raportu nie da się sparsować"),
    Scenario("D17", "ERROR: zły SchemaVersion", ("--image-report", _f("trivy_wrong_schema.json")), "ERROR", 3, "obsługiwany jest wyłącznie SchemaVersion 2"),
    Scenario("D18", "ERROR: `Misconfigurations` o złej strukturze", ("--misconfig-report", _f("trivy_config_malformed_results.json")), "ERROR", 3, "zła struktura raportu"),
    Scenario("D19", "ERROR: zepsuty raport sekretów obrazu", ("--image-secrets-report", _f("trivy_image_secrets_malformed.json")), "ERROR", 3, "zła struktura raportu"),
    Scenario("D20", "ERROR: brak pliku polityki", ("--image-report", _f("trivy_image_clean.json")), "ERROR", 3, "nieistniejąca polityka nie może dać PASS", policy=ROOT / "config" / "does-not-exist.yaml"),
)


@dataclass
class Result:
    scenario: Scenario
    actual_status: str = ""
    actual_exit: int = -1
    decision_correct: bool = False
    false_block: bool = False
    missed_violation: bool = False
    report_complete: bool = False
    report_problems: list[str] = field(default_factory=list)


def _policy_for(scn: Scenario, tmp: Path) -> Path:
    if scn.policy is not None:
        return scn.policy
    if not scn.fail_on_warning:
        return POLICY
    text = POLICY.read_text(encoding="utf-8")
    patched, count = re.subn(r"(?m)^(\s*fail_on_warning:\s*)false\b", r"\1true", text)
    if count != 1:
        raise RuntimeError("nie znaleziono dokładnie jednego `fail_on_warning: false` w polityce")
    path = tmp / "policy-fail-on-warning.yaml"
    path.write_text(patched, encoding="utf-8")
    return path


def _check_report(out: Path, exit_code: int) -> list[str]:
    problems: list[str] = []
    json_path, html_path = out / "security-gate-report.json", out / "security-gate-report.html"
    if not json_path.is_file():
        return ["brak security-gate-report.json"]
    if not html_path.is_file() or html_path.stat().st_size == 0:
        problems.append("brak lub pusty security-gate-report.html")
    report = json.loads(json_path.read_text(encoding="utf-8"))
    problems += [f"brak pola `{k}`" for k in REQUIRED_REPORT_KEYS if k not in report]
    if report.get("exit_code") != exit_code:
        problems.append("exit_code w raporcie różni się od kodu procesu")
    if report.get("status") == "ERROR" and not report.get("error"):
        problems.append("status ERROR bez opisu błędu")
    if report.get("status") != "ERROR" and report.get("error"):
        problems.append("opis błędu przy statusie innym niż ERROR")
    # Uzasadnienie: przy PASS/WARNING/FAIL w `reasons`; przy ERROR przyczyną jest pole `error`.
    if report.get("status") != "ERROR" and not report.get("reasons"):
        problems.append("brak uzasadnienia decyzji (`reasons`)")
    return problems


def run_scenario(scn: Scenario, tmp: Path) -> Result:
    out = tmp / scn.sid
    policy = _policy_for(scn, tmp)
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["scan", *scn.args, "--policy", str(policy), "--output-dir", str(out)])
    problems = _check_report(out, code)
    status = ""
    report_path = out / "security-gate-report.json"
    if report_path.is_file():
        status = json.loads(report_path.read_text(encoding="utf-8")).get("status", "")
    return Result(
        scenario=scn,
        actual_status=status,
        actual_exit=code,
        decision_correct=(status == scn.expected_status and code == scn.expected_exit),
        false_block=(scn.expected_exit == 0 and code != 0),
        missed_violation=(scn.expected_exit != 0 and code == 0),
        report_complete=not problems,
        report_problems=problems,
    )


def metrics(results: list[Result]) -> dict[str, dict[str, int | float | None]]:
    def rate(num: int, den: int) -> float | None:
        return None if den == 0 else round(num / den, 4)

    n = len(results)
    non_blocking = [r for r in results if r.scenario.expected_exit == 0]
    blocking = [r for r in results if r.scenario.expected_exit != 0]
    expected_error = [r for r in results if r.scenario.expected_status == "ERROR"]
    return {
        "correct_decision": {"num": sum(r.decision_correct for r in results), "den": n, "rate": rate(sum(r.decision_correct for r in results), n)},
        "false_block": {"num": sum(r.false_block for r in non_blocking), "den": len(non_blocking), "rate": rate(sum(r.false_block for r in non_blocking), len(non_blocking))},
        "missed_violation": {"num": sum(r.missed_violation for r in blocking), "den": len(blocking), "rate": rate(sum(r.missed_violation for r in blocking), len(blocking))},
        "error_fail_open": {"num": sum(r.actual_exit == 0 for r in expected_error), "den": len(expected_error), "rate": rate(sum(r.actual_exit == 0 for r in expected_error), len(expected_error))},
        "report_completeness": {"num": sum(r.report_complete for r in results), "den": n, "rate": rate(sum(r.report_complete for r in results), n)},
    }


def render_markdown(results: list[Result], m: dict) -> str:
    lines = ["| ID | Scenariusz | Oczekiwany (status, kod) | Faktyczny (status, kod) | Zgodny | Raport kompletny |", "|---|---|---|---|---|---|"]
    for r in results:
        s = r.scenario
        lines.append(
            f"| {s.sid} | {s.description} | {s.expected_status}, {s.expected_exit} | {r.actual_status or '-'}, {r.actual_exit} "
            f"| {'tak' if r.decision_correct else '**NIE**'} | {'tak' if r.report_complete else '**NIE**: ' + '; '.join(r.report_problems)} |"
        )
    labels = {
        "correct_decision": "Odsetek poprawnych decyzji (status i kod zgodne z oczekiwaniem)",
        "false_block": "Fałszywe blokady (oczekiwany kod 0, faktyczny != 0)",
        "missed_violation": "Pominięte naruszenia (oczekiwany kod != 0, faktyczny 0)",
        "error_fail_open": "ERROR bez blokady (oczekiwany ERROR, faktyczny kod 0)",
        "report_completeness": "Kompletność raportu (JSON + HTML + wymagane pola)",
    }
    lines += ["", "| Metryka | Licznik | Mianownik | Wartość |", "|---|---:|---:|---:|"]
    for key, label in labels.items():
        v = m[key]
        value = "n/d" if v["rate"] is None else f"{v['rate'] * 100:.1f}%"
        lines.append(f"| {label} | {v['num']} | {v['den']} | {value} |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--json", metavar="PLIK", help="zapisz wyniki i metryki także jako JSON")
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="sg-eval-") as tmp_name:
        tmp = Path(tmp_name)
        results = [run_scenario(s, tmp) for s in SCENARIOS]
    m = metrics(results)
    print(render_markdown(results, m))
    if args.json:
        payload = {"scenarios": [{**asdict(r.scenario), "policy": str(r.scenario.policy) if r.scenario.policy else None, "actual_status": r.actual_status, "actual_exit": r.actual_exit, "decision_correct": r.decision_correct, "report_complete": r.report_complete, "report_problems": r.report_problems} for r in results], "metrics": m}
        Path(args.json).write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0 if all(r.decision_correct for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
