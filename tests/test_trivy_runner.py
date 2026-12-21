import json
import subprocess
import sys
from pathlib import Path

import pytest

from security_gate import trivy
from security_gate.errors import ScanError


class FakeProc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


def fake_run_factory(fixtures, report="trivy_image_clean.json", returncode=0, write=True, stderr=""):
    calls = []

    def fake_run(cmd, **kw):
        calls.append((cmd, kw))
        if cmd[1] == "version":
            return FakeProc(stdout=json.dumps({"Version": "0.77.0"}))
        if write and returncode == 0:
            out = cmd[cmd.index("--output") + 1]
            with open(out, "wb") as fh:
                fh.write((fixtures / report).read_bytes())
        return FakeProc(returncode=returncode, stderr=stderr)

    return fake_run, calls


def test_image_scan_uses_argument_array_and_distinct_scanner(fixtures, monkeypatch):
    fake, calls = fake_run_factory(fixtures)
    monkeypatch.setattr(trivy.subprocess, "run", fake)
    scan = trivy.scan_image("demo-app:ci", "trivy", timeout=30)
    cmd, kw = calls[0]
    assert isinstance(cmd, list) and cmd[:2] == ["trivy", "image"]
    assert cmd[cmd.index("--scanners") + 1] == "vuln" and cmd[cmd.index("--format") + 1] == "json"
    assert cmd[-1] == "demo-app:ci" and not kw.get("shell") and kw["timeout"] == 60
    assert scan.trivy_version == "0.77.0" and scan.from_file is False


def test_source_scan_uses_fs_secret_scanner(fixtures, monkeypatch, tmp_path):
    fake, calls = fake_run_factory(fixtures, "trivy_secrets_found.json")
    monkeypatch.setattr(trivy.subprocess, "run", fake)
    scan = trivy.scan_source(tmp_path)
    cmd = calls[0][0]
    assert cmd[1] == "fs" and cmd[cmd.index("--scanners") + 1] == "secret"
    assert len(scan.findings) == 2


def test_source_scan_deletes_raw_report_with_secret_after_parsing(monkeypatch, tmp_path):
    marker = "synthetic-secret-raw-report-cleanup-7c91"
    raw_report = {
        "SchemaVersion": 2,
        "ArtifactName": str(tmp_path),
        "ArtifactType": "filesystem",
        "Results": [{
            "Target": "config.env",
            "Secrets": [{
                "RuleID": "test-secret",
                "Category": "test",
                "Severity": "HIGH",
                "Title": "Synthetic test secret",
                "StartLine": 1,
                "EndLine": 1,
                "Match": marker,
                "Code": {"Lines": [{"Content": marker, "Highlighted": marker}]},
            }],
        }],
    }
    raw_paths = []

    def fake_run(cmd, **kwargs):
        if cmd[1] == "version":
            return FakeProc(stdout=json.dumps({"Version": "0.77.0"}))
        output_path = Path(cmd[cmd.index("--output") + 1])
        output_path.write_text(json.dumps(raw_report), encoding="utf-8")
        raw_paths.append((output_path, output_path.parent))
        assert marker in output_path.read_text(encoding="utf-8")
        return FakeProc()

    monkeypatch.setattr(trivy.subprocess, "run", fake_run)
    scan = trivy.scan_source(tmp_path)

    assert len(scan.findings) == 1
    assert marker not in json.dumps([finding.to_dict() for finding in scan.findings])
    assert scan.findings[0].to_dict()["value"] == "[REDACTED]"
    assert len(raw_paths) == 1
    raw_path, temp_dir = raw_paths[0]
    assert not raw_path.exists()
    assert not temp_dir.exists()


def test_source_secret_scan_failure_does_not_expose_stderr(fixtures, monkeypatch, tmp_path):
    marker = "fake-source-secret-must-not-leak"
    fake, _ = fake_run_factory(fixtures, returncode=1, stderr=f"scanner echoed {marker}")
    monkeypatch.setattr(trivy.subprocess, "run", fake)
    with pytest.raises(ScanError) as exc:
        trivy.scan_source(tmp_path)
    assert marker not in str(exc.value)
    assert "stderr pominięta" in str(exc.value)


@pytest.mark.parametrize("image", ["", "-o", "--output=x", "img name", "img;rm", "img$(x)", "a" * 600])
def test_invalid_image_refs_rejected(image):
    with pytest.raises(ScanError):
        trivy.validate_image_ref(image)


@pytest.mark.parametrize("image", ["demo-app:ci", "ghcr.io/org/app:1.2", "alpine@sha256:" + "a" * 64])
def test_valid_image_refs(image):
    assert trivy.validate_image_ref(image) == image


def test_nonzero_exit_is_scan_error(fixtures, monkeypatch):
    marker = "synthetic-trivy-stderr-secret-4a2d"
    fake, _ = fake_run_factory(fixtures, returncode=1, stderr=f"FATAL boom {marker}")
    monkeypatch.setattr(trivy.subprocess, "run", fake)
    with pytest.raises(ScanError, match="kodem 1") as exc:
        trivy.scan_image("demo-app:ci")
    assert marker not in str(exc.value)


def test_missing_output_file_is_error(fixtures, monkeypatch):
    fake, _ = fake_run_factory(fixtures, write=False)
    monkeypatch.setattr(trivy.subprocess, "run", fake)
    with pytest.raises(Exception) as exc:
        trivy.scan_image("demo-app:ci")
    assert type(exc.value).__name__ == "ReportParseError"


def test_timeout_and_missing_binary(monkeypatch):
    def timeout(*a, **k):
        raise subprocess.TimeoutExpired("trivy", 1)

    monkeypatch.setattr(trivy.subprocess, "run", timeout)
    with pytest.raises(ScanError, match="limit czasu"):
        trivy.scan_image("demo-app:ci", timeout=1)

    def missing(*a, **k):
        raise FileNotFoundError()

    monkeypatch.setattr(trivy.subprocess, "run", missing)
    with pytest.raises(ScanError, match="Nie znaleziono"):
        trivy.scan_image("demo-app:ci")


def test_source_directory_must_exist(tmp_path):
    with pytest.raises(ScanError):
        trivy.scan_source(tmp_path / "nope")


def test_real_missing_binary_is_scan_error():
    with pytest.raises(ScanError):
        trivy.scan_image("demo-app:ci", trivy_path=str(sys.executable) + "-does-not-exist")
