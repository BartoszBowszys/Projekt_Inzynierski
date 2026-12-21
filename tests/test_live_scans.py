"""End-to-end tests for Trivy + Docker; run in CI after installing Trivy.

All credentials are synthetic and generated at runtime. Subprocess output is captured
so test values cannot be copied to workflow logs.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

from security_gate import cli
from security_gate.models import Status
from security_gate.policy import Policy, evaluate
from security_gate.trivy import scan_config

ROOT = Path(__file__).parents[1]
POLICY = ROOT / "config" / "policy.yaml"
MISCONFIG_FIXTURES = ROOT / "tests" / "fixtures" / "misconfig"


def _trivy_available() -> bool:
    return shutil.which("trivy") is not None


def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    result = subprocess.run(["docker", "info"], capture_output=True, timeout=15, check=False)
    return result.returncode == 0


@pytest.mark.live
def test_real_trivy_misconfig_safe_and_insecure_dockerfiles():
    if not _trivy_available():
        pytest.skip("Trivy nie jest zainstalowany")

    safe = scan_config(MISCONFIG_FIXTURES / "safe")
    insecure = scan_config(MISCONFIG_FIXTURES / "insecure")
    safe_decision = evaluate(safe.findings, Policy())
    insecure_decision = evaluate(insecure.findings, Policy())

    assert safe_decision.status is Status.PASS
    assert any(f.id in {"DS-0002", "DS002"} and f.severity == "HIGH" for f in insecure.findings)
    assert insecure_decision.status is Status.FAIL


@pytest.mark.live
def test_real_docker_image_secret_scan_detects_file_and_env_without_leaking(tmp_path, capsys):
    if not _trivy_available():
        pytest.skip("Trivy nie jest zainstalowany")
    if not _docker_available():
        pytest.skip("Docker daemon nie jest dostępny")

    # Fake GitHub-style token, generated at runtime; it has no authorization anywhere.
    fake_secret = "ghp_" + ("aB3dE5gH7j" * 4)[:36]
    context = tmp_path / "context"
    context.mkdir()
    (context / ".env").write_text(f"GITHUB_TOKEN={fake_secret}\n", encoding="utf-8")
    dockerfile = (
        "FROM scratch\n"
        f"ENV GITHUB_TOKEN={fake_secret}\n"
        "COPY .env /app/settings.env\n"
    )
    (context / "Dockerfile").write_text(dockerfile, encoding="utf-8")
    image = f"security-gate-secret-test:{uuid.uuid4().hex[:12]}"
    reports = tmp_path / "reports"

    build = subprocess.run(
        ["docker", "build", "--quiet", "--tag", image, str(context)],
        capture_output=True,
        timeout=180,
        check=False,
    )
    assert build.returncode == 0, f"docker build zakończył się kodem {build.returncode}"

    try:
        exit_code = cli.main([
            "scan", "--image-secrets", image, "--policy", str(POLICY), "--output-dir", str(reports),
        ])
        report_path = reports / "security-gate-report.json"
        report = json.loads(report_path.read_text(encoding="utf-8"))
        targets = [f["target"] for f in report["findings"] if f["kind"] == "secret"]
        assert exit_code == 1 and report["status"] == "FAIL"
        assert len(targets) >= 2, "oczekiwano zgłoszeń dla pliku obrazu i konfiguracji ENV"
        assert any("settings.env" in target for target in targets)
        assert any("settings.env" not in target for target in targets)
        captured = capsys.readouterr()
        serialized = report_path.read_text(encoding="utf-8") + (reports / "security-gate-report.html").read_text(encoding="utf-8")
        leaked = fake_secret in captured.out + captured.err + serialized
        assert not leaked, "fikcyjny sekret znalazł się w konsoli lub raporcie"
        assert "[REDACTED]" in serialized
    finally:
        subprocess.run(["docker", "image", "rm", "--force", image], capture_output=True, timeout=30, check=False)
