"""Protokół pomiaru czasu CI: przebieg referencyjny (baseline) vs pełna bramka (full).

Narzędzie NIE zawiera żadnych wyników pomiarów. Czasy powstają dopiero po uruchomieniu workflow
w GitHub Actions; skrypt tylko (1) zleca przebiegi, (2) pobiera ich czasy przez `gh` i
(3) liczy statystyki. Używa wyłącznie biblioteki standardowej i klienta `gh` (zalogowanego).

Podkomendy:
  trigger    zleca N par przebiegów (naprzemiennie baseline/full) i czeka na każdy z nich.
             Działa tylko z --yes (zlecanie przebiegów zużywa minuty Actions i wymaga zgody).
  collect    pobiera czasy zleconych przebiegów (lub wskazanych --run-id) do pliku CSV.
  summarize  liczy medianę, rozstęp, różnicę median i test permutacyjny z pliku CSV.

Przykład pełnego protokołu: docs/ci-timing-research.md.
"""

from __future__ import annotations

import argparse
import csv
import itertools
import json
import statistics
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Sequence

GATE_STEP = "Bramka bezpieczeństwa"
DEFAULT_STEPS = ("Budowa obrazu demonstracyjnego", GATE_STEP, "Testy jednostkowe", "Testy integracyjne z Trivy i Dockerem")
CSV_BASE_FIELDS = ("series", "run_id", "workflow", "job", "event", "head_sha", "conclusion", "valid", "invalid_reason", "job_s", "queue_s", "run_s")


# --------------------------------------------------------------------------- czysta logika


def parse_ts(value: str | None) -> datetime | None:
    if not value or value.startswith("0001-"):
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def seconds_between(start: str | None, end: str | None) -> float | None:
    a, b = parse_ts(start), parse_ts(end)
    if a is None or b is None:
        return None
    return (b - a).total_seconds()


def find_job(run: dict[str, Any], job_name: str) -> dict[str, Any] | None:
    for job in run.get("jobs", []):
        if job.get("name") == job_name:
            return job
    return None


def validate_job(job: dict[str, Any], expected_failing_steps: Iterable[str] = ()) -> tuple[bool, str]:
    """Przebieg jest ważny, gdy job się zakończył, nie został anulowany i nie ma nieoczekiwanych porażek.

    Pełna bramka na demo-app kończy się czerwono z założenia (polityka blokuje HIGH), dlatego
    krok bramki można wskazać jako oczekiwanie porażki. Każdy inny nieudany lub pominięty krok
    (poza krokami `Post ...`) unieważnia obserwację, bo czas nie opisywałby pełnej ścieżki.
    """
    allowed = set(expected_failing_steps)
    if job.get("conclusion") not in ("success", "failure"):
        return False, f"job conclusion={job.get('conclusion')!r}"
    for step in job.get("steps", []):
        name, conclusion = step.get("name", ""), step.get("conclusion")
        if name.startswith("Post "):
            continue
        if conclusion == "success":
            continue
        if conclusion == "failure" and name in allowed:
            continue
        return False, f"krok {name!r}: {conclusion}"
    return True, ""


def step_seconds(job: dict[str, Any], step_name: str) -> float | None:
    for step in job.get("steps", []):
        if step.get("name") == step_name:
            return seconds_between(step.get("startedAt"), step.get("completedAt"))
    return None


def row_from_run(run: dict[str, Any], series: str, job_name: str, steps: Sequence[str], expected_failing_steps: Iterable[str] = ()) -> dict[str, Any] | None:
    job = find_job(run, job_name)
    if job is None:
        return None
    valid, reason = validate_job(job, expected_failing_steps)
    row: dict[str, Any] = {
        "series": series,
        "run_id": run.get("databaseId"),
        "workflow": run.get("workflowName"),
        "job": job_name,
        "event": run.get("event"),
        "head_sha": run.get("headSha"),
        "conclusion": job.get("conclusion"),
        "valid": valid,
        "invalid_reason": reason,
        "job_s": seconds_between(job.get("startedAt"), job.get("completedAt")),
        "queue_s": seconds_between(run.get("createdAt"), job.get("startedAt")),
        "run_s": seconds_between(run.get("startedAt"), run.get("updatedAt")),
    }
    for name in steps:
        row[f"step:{name}"] = step_seconds(job, name)
    return row


def _quantile(sorted_values: Sequence[float], q: float) -> float:
    """Kwantyl z interpolacją liniową (metoda 'inclusive'; dla n=1 zwraca jedyną wartość)."""
    if len(sorted_values) == 1:
        return sorted_values[0]
    pos = (len(sorted_values) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(sorted_values) - 1)
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (pos - lo)


def describe(values: Sequence[float]) -> dict[str, float | int | None]:
    if not values:
        return {"n": 0, "median": None, "q1": None, "q3": None, "iqr": None, "min": None, "max": None, "mean": None, "stdev": None}
    s = sorted(values)
    q1, q3 = _quantile(s, 0.25), _quantile(s, 0.75)
    return {
        "n": len(s),
        "median": statistics.median(s),
        "q1": q1,
        "q3": q3,
        "iqr": q3 - q1,
        "min": s[0],
        "max": s[-1],
        "mean": statistics.fmean(s),
        "stdev": statistics.stdev(s) if len(s) > 1 else None,
    }


def permutation_p_value(baseline: Sequence[float], full: Sequence[float], max_exact: int = 400_000) -> dict[str, float | int | str]:
    """Jednostronny test permutacyjny: H1 = mediana(full) > mediana(baseline).

    Statystyka: różnica median. Przy C(n+m, n) <= max_exact permutacji liczony jest rozkład dokładny
    (np. 10+10 -> 184 756), w przeciwnym razie zwracana jest informacja, że test nie został policzony.
    """
    n, m = len(baseline), len(full)
    pooled = list(baseline) + list(full)
    observed = statistics.median(full) - statistics.median(baseline)
    from math import comb

    total = comb(n + m, n)
    if n == 0 or m == 0:
        return {"method": "brak danych", "observed_diff": float("nan"), "p_one_sided": float("nan"), "permutations": 0}
    if total > max_exact:
        return {"method": "pominięty (zbyt wiele permutacji)", "observed_diff": observed, "p_one_sided": float("nan"), "permutations": total}
    eps = 1e-9
    extreme = 0
    for idx in itertools.combinations(range(n + m), n):
        chosen = set(idx)
        a = [pooled[i] for i in idx]
        b = [pooled[i] for i in range(n + m) if i not in chosen]
        if statistics.median(b) - statistics.median(a) >= observed - eps:
            extreme += 1
    return {"method": "dokładny test permutacyjny (różnica median)", "observed_diff": observed, "p_one_sided": extreme / total, "permutations": total}


def compare_series(baseline: Sequence[float], full: Sequence[float]) -> dict[str, Any]:
    b, f = describe(baseline), describe(full)
    result: dict[str, Any] = {"baseline": b, "full": f}
    if b["n"] and f["n"]:
        result["median_diff_s"] = f["median"] - b["median"]  # type: ignore[operator]
        result["median_ratio"] = (f["median"] / b["median"]) if b["median"] else None  # type: ignore[operator]
        result["ranges_overlap"] = not (f["min"] > b["max"] or b["min"] > f["max"])  # type: ignore[operator]
        result["permutation"] = permutation_p_value(baseline, full)
    return result


# --------------------------------------------------------------------------- gh / I/O


def _gh(*args: str, check: bool = True) -> str:
    proc = subprocess.run(["gh", *args], capture_output=True, text=True, encoding="utf-8", check=False)
    if check and proc.returncode != 0:
        raise SystemExit(f"gh {' '.join(args[:3])} ... zakończone kodem {proc.returncode}: {proc.stderr.strip()[:300]}")
    return proc.stdout


RUN_FIELDS = "databaseId,workflowName,event,headSha,headBranch,status,conclusion,createdAt,startedAt,updatedAt,jobs"


def fetch_run(run_id: int | str) -> dict[str, Any]:
    return json.loads(_gh("run", "view", str(run_id), "--json", RUN_FIELDS))


def _recent_ids(workflow: str, ref: str) -> set[int]:
    out = _gh("run", "list", "--workflow", workflow, "--event", "workflow_dispatch", "--branch", ref, "--limit", "50", "--json", "databaseId")
    return {r["databaseId"] for r in json.loads(out)}


def dispatch_and_wait(workflow: str, ref: str, poll: float, timeout: float) -> int:
    known = _recent_ids(workflow, ref)
    _gh("workflow", "run", workflow, "--ref", ref)
    deadline = time.monotonic() + timeout
    run_id: int | None = None
    while run_id is None:
        if time.monotonic() > deadline:
            raise SystemExit(f"nie pojawił się nowy przebieg {workflow} w ciągu {timeout:.0f} s")
        time.sleep(poll)
        new = _recent_ids(workflow, ref) - known
        if new:
            run_id = max(new)
    while True:
        status = json.loads(_gh("run", "view", str(run_id), "--json", "status,conclusion"))
        if status["status"] == "completed":
            print(f"  {workflow}: run {run_id} zakończony ({status['conclusion']})")
            return run_id
        if time.monotonic() > deadline:
            raise SystemExit(f"przebieg {run_id} nie zakończył się w limicie czasu")
        time.sleep(poll)


def cmd_trigger(args: argparse.Namespace) -> int:
    plan: list[tuple[str, str]] = []
    for i in range(args.pairs):
        # Naprzemienna kolejność (BF, FB, BF, ...) rozkłada dryf pory dnia/obciążenia po obu seriach.
        order = [("baseline", args.baseline_workflow), ("full", args.full_workflow)]
        plan += order if i % 2 == 0 else order[::-1]
    print(f"Plan: {len(plan)} przebiegów na ref `{args.ref}` (sekwencyjnie, przerwa {args.pause:.0f} s):")
    print("  " + " ".join(series for series, _ in plan))
    if not args.yes:
        print("Tryb próbny: nic nie zlecono. Dodaj --yes, aby uruchomić przebiegi (zużywają minuty GitHub Actions).")
        return 0
    runs: dict[str, list[int]] = {"baseline": [], "full": []}
    for n, (series, workflow) in enumerate(plan, 1):
        print(f"[{n}/{len(plan)}] {series}")
        runs[series].append(dispatch_and_wait(workflow, args.ref, args.poll, args.timeout))
        Path(args.runs_file).write_text(json.dumps({"ref": args.ref, "runs": runs}, indent=2), encoding="utf-8")
        if n < len(plan):
            time.sleep(args.pause)
    print(f"Zapisano identyfikatory przebiegów: {args.runs_file}")
    return 0


def cmd_collect(args: argparse.Namespace) -> int:
    series_runs: dict[str, list[int]] = {"baseline": [], "full": []}
    if args.runs_file:
        data = json.loads(Path(args.runs_file).read_text(encoding="utf-8"))
        series_runs = {k: list(v) for k, v in data["runs"].items()}
    series_runs["baseline"] += args.baseline_run or []
    series_runs["full"] += args.full_run or []
    steps = tuple(args.step) if args.step else DEFAULT_STEPS
    jobs = {"baseline": args.baseline_job, "full": args.full_job}
    rows: list[dict[str, Any]] = []
    for series, ids in series_runs.items():
        for run_id in ids:
            run = fetch_run(run_id)
            row = row_from_run(run, series, jobs[series], steps, expected_failing_steps=[GATE_STEP] if series == "full" else [])
            if row is None:
                print(f"UWAGA: run {run_id} nie zawiera joba {jobs[series]!r}; pominięto", file=sys.stderr)
                continue
            rows.append(row)
    fields = list(CSV_BASE_FIELDS) + [f"step:{s}" for s in steps]
    out = open(args.output, "w", newline="", encoding="utf-8") if args.output != "-" else sys.stdout
    try:
        writer = csv.DictWriter(out, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    finally:
        if out is not sys.stdout:
            out.close()
    print(f"Zapisano {len(rows)} wierszy ({args.output})", file=sys.stderr)
    return 0


def _read_csv(path: str) -> list[dict[str, str]]:
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _values(rows: list[dict[str, str]], series: str, column: str, only_valid: bool) -> list[float]:
    out = []
    for r in rows:
        if r["series"] != series or (only_valid and r.get("valid") != "True") or not r.get(column):
            continue
        out.append(float(r[column]))
    return out


def _fmt(x: float | int | None) -> str:
    return "-" if x is None else (f"{x:.1f}" if isinstance(x, float) else str(x))


def cmd_summarize(args: argparse.Namespace) -> int:
    rows = _read_csv(args.csv)
    columns = [c for c in rows[0].keys() if c in ("job_s", "queue_s", "run_s") or c.startswith("step:")] if rows else []
    print(f"Plik: {args.csv}; tylko ważne obserwacje: {not args.include_invalid}")
    invalid = [r for r in rows if r.get("valid") != "True"]
    if invalid:
        print(f"Pominięte nieważne obserwacje: {len(invalid)} ({', '.join(sorted({r['invalid_reason'] for r in invalid}))})")
    print("| Metryka [s] | Seria | n | mediana | Q1 | Q3 | min | maks | średnia | odch. std. |")
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for col in columns:
        for series in ("baseline", "full"):
            d = describe(_values(rows, series, col, not args.include_invalid))
            print(f"| {col} | {series} | {d['n']} | {_fmt(d['median'])} | {_fmt(d['q1'])} | {_fmt(d['q3'])} | {_fmt(d['min'])} | {_fmt(d['max'])} | {_fmt(d['mean'])} | {_fmt(d['stdev'])} |")
    print()
    base = _values(rows, "baseline", "job_s", not args.include_invalid)
    full = _values(rows, "full", "job_s", not args.include_invalid)
    cmp = compare_series(base, full)
    if "median_diff_s" in cmp:
        perm = cmp["permutation"]
        print(f"Różnica median job_s (full - baseline): {cmp['median_diff_s']:.1f} s; iloraz median: {_fmt(cmp['median_ratio'])}; zakresy się {'nakładają' if cmp['ranges_overlap'] else 'NIE nakładają'}.")
        print(f"Test: {perm['method']}; permutacji: {perm['permutations']}; p (jednostronne, H1: full dłuższy) = {perm['p_one_sided']:.4g}")
    else:
        print("Brak obserwacji w obu seriach: nie można porównać.")
    if len(base) < 10 or len(full) < 10:
        print(f"UWAGA: n(baseline)={len(base)}, n(full)={len(full)} < 10: wynik ma charakter orientacyjny.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("trigger", help="zleć naprzemienne przebiegi baseline/full (wymaga --yes)")
    t.add_argument("--pairs", type=int, default=10, help="liczba par (domyślnie 10 => 10 baseline + 10 full)")
    t.add_argument("--ref", default="main", help="gałąź/ref, na którym uruchamiać (oba workflow muszą istnieć na domyślnej gałęzi)")
    t.add_argument("--baseline-workflow", default="ci-timing-baseline.yml")
    t.add_argument("--full-workflow", default="security-gate.yml")
    t.add_argument("--pause", type=float, default=30.0, help="przerwa między przebiegami w sekundach")
    t.add_argument("--poll", type=float, default=10.0)
    t.add_argument("--timeout", type=float, default=1800.0, help="limit oczekiwania na jeden przebieg [s]")
    t.add_argument("--runs-file", default="ci-timing-runs.json")
    t.add_argument("--yes", action="store_true", help="faktycznie zleć przebiegi (bez tego tylko plan)")
    t.set_defaults(func=cmd_trigger)

    c = sub.add_parser("collect", help="pobierz czasy przebiegów do CSV")
    c.add_argument("--runs-file", help="plik z identyfikatorami zapisany przez `trigger`")
    c.add_argument("--baseline-run", type=int, action="append", help="dodatkowy run baseline (można powtarzać)")
    c.add_argument("--full-run", type=int, action="append", help="dodatkowy run full (można powtarzać)")
    c.add_argument("--baseline-job", default="baseline")
    c.add_argument("--full-job", default="gate")
    c.add_argument("--step", action="append", help="nazwa kroku do zapisania (domyślnie: budowa, bramka, testy)")
    c.add_argument("--output", default="ci-timing.csv")
    c.set_defaults(func=cmd_collect)

    s = sub.add_parser("summarize", help="statystyki i porównanie serii z pliku CSV")
    s.add_argument("csv")
    s.add_argument("--include-invalid", action="store_true", help="uwzględnij także obserwacje oznaczone jako nieważne")
    s.set_defaults(func=cmd_summarize)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
