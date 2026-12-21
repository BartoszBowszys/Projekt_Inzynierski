"""Tests for scripts/ci_timing.py and scripts/evaluate_scenarios.py.

The timing script ships no measurements, so every number here is synthetic test input
(clearly not a CI observation). The evaluation script runs the real CLI on checked-in fixtures.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).parents[1] / "scripts"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses need the module registered
    spec.loader.exec_module(module)
    return module


timing = _load("ci_timing")
evaluate = _load("evaluate_scenarios")


def _job(steps, conclusion="success", start="2026-01-01T10:00:00Z", end="2026-01-01T10:01:00Z"):
    return {"name": "gate", "conclusion": conclusion, "startedAt": start, "completedAt": end, "steps": steps}


def _step(name, conclusion="success", start="2026-01-01T10:00:10Z", end="2026-01-01T10:00:25Z"):
    return {"name": name, "conclusion": conclusion, "startedAt": start, "completedAt": end}


def test_seconds_between_and_missing_timestamps():
    assert timing.seconds_between("2026-01-01T10:00:00Z", "2026-01-01T10:01:30Z") == 90
    assert timing.seconds_between("2026-01-01T10:00:00Z", None) is None
    assert timing.seconds_between("0001-01-01T00:00:00Z", "2026-01-01T10:00:00Z") is None


def test_describe_odd_even_and_single_value():
    d = timing.describe([4, 1, 3, 2])
    assert (d["n"], d["median"], d["min"], d["max"], d["q1"], d["q3"]) == (4, 2.5, 1, 4, 1.75, 3.25)
    one = timing.describe([7.0])
    assert one["median"] == 7.0 and one["stdev"] is None
    assert timing.describe([])["median"] is None


def test_permutation_exact_small_case():
    # {1,2} vs {3,4}: only the observed split reaches median difference 2 -> p = 1/6
    result = timing.permutation_p_value([1, 2], [3, 4])
    assert result["permutations"] == 6
    assert result["p_one_sided"] == pytest.approx(1 / 6)


def test_permutation_identical_series_is_not_significant():
    result = timing.permutation_p_value([5, 5, 5, 5], [5, 5, 5, 5])
    assert result["p_one_sided"] == 1.0


def test_compare_series_reports_overlap_and_difference():
    cmp = timing.compare_series([10, 11, 12], [11.5, 13, 14])
    assert cmp["median_diff_s"] == pytest.approx(1.0 + 1.0)  # 13 - 11
    assert cmp["ranges_overlap"] is True
    assert timing.compare_series([1, 2], [10, 11])["ranges_overlap"] is False


def test_validate_job_allows_only_declared_failing_step():
    steps = [_step("Budowa"), _step("Bramka bezpieczeństwa", "failure"), _step("Post Run x", "skipped")]
    assert timing.validate_job(_job(steps, "failure"), ["Bramka bezpieczeństwa"]) == (True, "")
    ok, reason = timing.validate_job(_job(steps, "failure"), [])
    assert not ok and "Bramka" in reason
    ok, reason = timing.validate_job(_job([_step("Budowa", "skipped")], "failure"), [])
    assert not ok
    ok, reason = timing.validate_job(_job([_step("Budowa")], "cancelled"), [])
    assert not ok and "cancelled" in reason


def test_row_from_run_computes_job_queue_and_step_times():
    run = {
        "databaseId": 1,
        "workflowName": "w",
        "event": "workflow_dispatch",
        "headSha": "abc",
        "createdAt": "2026-01-01T09:59:40Z",
        "startedAt": "2026-01-01T09:59:45Z",
        "updatedAt": "2026-01-01T10:01:05Z",
        "jobs": [_job([_step("Budowa")])],
    }
    row = timing.row_from_run(run, "baseline", "gate", ["Budowa"])
    assert (row["job_s"], row["queue_s"], row["run_s"], row["step:Budowa"], row["valid"]) == (60, 20, 80, 15, True)
    assert timing.row_from_run(run, "baseline", "other-job", []) is None


def test_trigger_without_yes_dispatches_nothing(monkeypatch, capsys):
    def boom(*a, **k):
        raise AssertionError("gh must not be called without --yes")

    monkeypatch.setattr(timing, "_gh", boom)
    assert timing.main(["trigger", "--pairs", "3"]) == 0
    plan = capsys.readouterr().out
    assert "baseline full full baseline baseline full" in plan


def test_summarize_reads_csv_and_ignores_invalid(tmp_path, capsys):
    path = tmp_path / "t.csv"
    header = "series,run_id,valid,invalid_reason,job_s,queue_s,run_s\n"
    rows = [f"baseline,{i},True,,{20 + i},1,{25 + i}\n" for i in range(3)] + [f"full,{i},True,,{50 + i},1,{55 + i}\n" for i in range(3)]
    rows.append("full,99,False,krok x,500,1,505\n")
    path.write_text(header + "".join(rows), encoding="utf-8")
    assert timing.main(["summarize", str(path)]) == 0
    out = capsys.readouterr().out
    assert "Pominięte nieważne obserwacje: 1" in out
    assert "Różnica median job_s (full - baseline): 30.0 s" in out
    assert "orientacyjny" in out  # n < 10


def test_evaluation_script_matches_expectations_and_has_complete_reports(tmp_path):
    out = tmp_path / "eval.json"
    assert evaluate.main(["--json", str(out)]) == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    m = payload["metrics"]
    assert len(payload["scenarios"]) == 20
    assert m["correct_decision"] == {"num": 20, "den": 20, "rate": 1.0}
    assert m["false_block"]["den"] == 8 and m["false_block"]["num"] == 0
    assert m["missed_violation"]["den"] == 12 and m["missed_violation"]["num"] == 0
    assert m["error_fail_open"]["den"] == 5 and m["error_fail_open"]["num"] == 0
    assert m["report_completeness"] == {"num": 20, "den": 20, "rate": 1.0}


def test_evaluation_metrics_detect_a_wrong_decision():
    scn = evaluate.Scenario("X", "x", (), "FAIL", 1, "r")
    wrong = evaluate.Result(scenario=scn, actual_status="PASS", actual_exit=0, decision_correct=False, false_block=False, missed_violation=True, report_complete=True)
    m = evaluate.metrics([wrong])
    assert m["correct_decision"]["rate"] == 0.0
    assert m["missed_violation"] == {"num": 1, "den": 1, "rate": 1.0}
    assert m["false_block"]["rate"] is None
