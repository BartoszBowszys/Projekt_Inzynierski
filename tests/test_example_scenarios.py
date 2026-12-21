"""Demo scenarios under examples/scenarios (PASS / WARNING / FAIL vuln / FAIL secret).

Non-live tests use checked-in *synthetic* Trivy reports: they prove the policy outcome,
not what a real Trivy would find in those images. Live tests (-m live) build real images.
"""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

from security_gate import cli

ROOT = Path(__file__).parents[1]
SCENARIOS = ROOT / "examples" / "scenarios"
POLICY = str(ROOT / "config" / "policy.yaml")
FAKE_TOKEN = "ghp_" + ("aB3dE5gH7j" * 4)[:36]


def _gate(tmp_path, *args):
    out = tmp_path / "out"
    code = cli.main(["scan", "--policy", POLICY, "--output-dir", str(out), *args])
    return code, json.loads((out / "security-gate-report.json").read_text(encoding="utf-8")), out


@pytest.mark.parametrize(
    ("scenario", "flag", "report_name", "code", "status"),
    [
        ("warning-app", "--image-report", "trivy-image-report.json", 0, "WARNING"),
        ("vulnerable-fail", "--image-report", "trivy-image-report.json", 1, "FAIL"),
        ("secret-fail", "--image-secrets-report", "trivy-image-secrets-report.json", 1, "FAIL"),
    ],
)
def test_fixture_scenarios_with_global_policy(tmp_path, scenario, flag, report_name, code, status):
    got_code, report, _ = _gate(tmp_path, flag, str(SCENARIOS / scenario / "fixtures" / report_name))
    assert (got_code, report["status"]) == (code, status)


def test_vulnerable_fail_reports_only_blocking_findings_as_fail(tmp_path):
    _, report, _ = _gate(tmp_path, "--image-report", str(SCENARIOS / "vulnerable-fail/fixtures/trivy-image-report.json"))
    failing = {f["id"] for f in report["findings"] if f["policy_outcome"] == "FAIL"}
    assert failing == {"CVE-2099-2001", "CVE-2099-2002"}


def test_scenarios_do_not_commit_credential_shaped_strings():
    pattern = re.compile(r"ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY")
    for path in SCENARIOS.rglob("*"):
        if path.is_file() and path.suffix != ".pyc":
            assert not pattern.search(path.read_text(encoding="utf-8")), path


def _load_make_context():
    spec = importlib.util.spec_from_file_location("make_context", SCENARIOS / "secret-fail" / "make_context.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_secret_fail_context_is_generated_at_runtime(tmp_path):
    context = _load_make_context().build_context(tmp_path / "ctx")
    assert FAKE_TOKEN in (context / "settings.env").read_text(encoding="utf-8")
    dockerfile = (context / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY settings.env" in dockerfile and "ENV GITHUB_TOKEN=" in dockerfile


def _docker_and_trivy() -> bool:
    if shutil.which("trivy") is None or shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "info"], capture_output=True, timeout=15, check=False).returncode == 0


def _build(context: Path) -> str:
    image = f"security-gate-scenario-test:{uuid.uuid4().hex[:12]}"
    result = subprocess.run(["docker", "build", "--quiet", "-t", image, str(context)], capture_output=True, timeout=180, check=False)
    assert result.returncode == 0, f"docker build exited with {result.returncode}"
    return image


@pytest.mark.live
@pytest.mark.parametrize("scenario", ["safe-pass", "warning-app", "vulnerable-fail"])
def test_live_scratch_scenario_images_pass_real_scan(tmp_path, scenario):
    """The FROM scratch demo images contain no packages: live Trivy reports PASS.

    warning-app / vulnerable-fail get WARNING / FAIL only from their synthetic fixtures.
    """
    if not _docker_and_trivy():
        pytest.skip("Trivy or Docker daemon unavailable")
    context = ROOT / "examples" / ("safe-pass" if scenario == "safe-pass" else f"scenarios/{scenario}")
    image = _build(context)
    try:
        code, report, _ = _gate(tmp_path, "--image", image, "--image-secrets", image)
        assert (code, report["status"]) == (0, "PASS")
    finally:
        subprocess.run(["docker", "image", "rm", "--force", image], capture_output=True, timeout=30, check=False)


@pytest.mark.live
def test_live_secret_fail_scenario_detects_runtime_token_without_leaking(tmp_path, capsys):
    if not _docker_and_trivy():
        pytest.skip("Trivy or Docker daemon unavailable")
    image = _build(_load_make_context().build_context(tmp_path / "ctx"))
    try:
        code, report, out = _gate(tmp_path, "--image-secrets", image)
        assert (code, report["status"]) == (1, "FAIL")
        captured = capsys.readouterr()
        serialized = "".join(p.read_text(encoding="utf-8") for p in out.iterdir())
        assert FAKE_TOKEN not in captured.out + captured.err + serialized
    finally:
        subprocess.run(["docker", "image", "rm", "--force", image], capture_output=True, timeout=30, check=False)


def test_vulnerable_deps_pin_is_isolated_from_project_dependencies():
    """The intentionally vulnerable pin lives only in the scenario; the project itself does not depend on it."""
    requirements = (SCENARIOS / "vulnerable-deps" / "requirements.txt").read_text(encoding="utf-8")
    pins = [line for line in requirements.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    assert pins == ["urllib3==1.24.1"]
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8").lower()
    assert "urllib3" not in pyproject
    assert not (ROOT / "requirements.txt").exists()


@pytest.mark.live
def test_live_vulnerable_deps_scenario_fails_on_pinned_python_dependency(tmp_path):
    """Live Trivy finds known CVEs in the pinned urllib3 (scenario image, FROM scratch + site-packages only).

    Asserts the decision and the attribution (every finding is the pinned package), not an exact CVE count,
    because the vulnerability DB changes over time.
    """
    if not _docker_and_trivy():
        pytest.skip("Trivy or Docker daemon unavailable")
    image = f"security-gate-scenario-test:{uuid.uuid4().hex[:12]}"
    context = SCENARIOS / "vulnerable-deps"
    built = subprocess.run(["docker", "build", "--quiet", "-t", image, str(context)], capture_output=True, timeout=300, check=False)
    if built.returncode != 0:
        pytest.skip("docker build of vulnerable-deps failed (needs network access to the base image registry and PyPI)")
    try:
        code, report, _ = _gate(tmp_path, "--image", image)
        assert (code, report["status"]) == (1, "FAIL")
        vulns = [f for f in report["findings"] if f["kind"] == "vulnerability"]
        assert vulns and {f["package"] for f in vulns} == {"urllib3"}
        assert {f["installed_version"] for f in vulns} == {"1.24.1"}
        assert any(f["severity"] in ("HIGH", "CRITICAL") and f["policy_outcome"] == "FAIL" for f in vulns)
    finally:
        subprocess.run(["docker", "image", "rm", "--force", image], capture_output=True, timeout=30, check=False)
