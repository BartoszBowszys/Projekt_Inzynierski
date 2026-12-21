"""Uruchamianie Trivy (tylko tablice argumentów, bez powłoki, z limitem czasu).

Cztery osobne skany:
* ``trivy image --scanners vuln``       -> podatności obrazu,
* ``trivy image --scanners secret --image-config-scanners secret`` -> sekrety w plikach obrazu i zapisanej konfiguracji (np. ENV),
* ``trivy fs --scanners secret``        -> sekrety w katalogu źródłowym,
* ``trivy fs --scanners misconfig``     -> błędy konfiguracji (np. Dockerfile) w katalogu.
Trivy domyślnie kończy z kodem 0 mimo znalezisk (nie używamy --exit-code), więc
niezerowy kod oznacza błąd operacyjny.
"""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
from pathlib import Path

from .errors import ScanError
from .models import ScanResult
from .parser import load_config_report, load_image_report, load_image_secret_report, load_source_report

DEFAULT_TIMEOUT = 600  # sekundy
_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+\-]*$")
_STDERR_TAIL = 400

_COMMON = ["--format", "json", "--no-progress", "--skip-version-check", "--disable-telemetry"]


def validate_image_ref(image: str) -> str:
    """Odrzuca referencje mogące udawać opcje CLI lub zawierające dziwne znaki."""
    if not image or len(image) > 512 or not _IMAGE_RE.match(image):
        raise ScanError("Nieprawidłowa nazwa obrazu (dozwolone: litery, cyfry oraz . _ : / @ + -; bez wiodącego '-')")
    return image


def _sanitize(text: str) -> str:
    text = "".join(ch if ch.isprintable() or ch in "\n\t" else " " for ch in text)
    return text.strip()[-_STDERR_TAIL:]


def _run(cmd: list[str], timeout: int, what: str, include_stderr: bool = True) -> None:
    try:
        proc = subprocess.run(  # noqa: S603 - tablica argumentów, bez shell=True
            cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False
        )
    except FileNotFoundError:
        raise ScanError(f"Nie znaleziono pliku wykonywalnego Trivy ({cmd[0]!r}). Zainstaluj Trivy lub użyj --trivy-path.") from None
    except subprocess.TimeoutExpired:
        raise ScanError(f"Przekroczono limit czasu ({timeout}s) podczas: {what}") from None
    except OSError as exc:
        raise ScanError(f"Nie udało się uruchomić Trivy ({exc.strerror})") from None
    if proc.returncode != 0:
        # Secret scanner diagnostics are omitted: stderr must never expose a matched value.
        tail = _sanitize(proc.stderr or "") if include_stderr else ""
        raise ScanError(f"Trivy zakończył się kodem {proc.returncode} podczas: {what}. Koniec stderr: {tail or '(pusty)'}")


def get_trivy_version(trivy_path: str = "trivy", timeout: int = 60) -> str:
    """Best-effort: wersja Trivy do metadanych raportu. Pusty string, gdy nieznana."""
    try:
        proc = subprocess.run(  # noqa: S603
            [trivy_path, "version", "--format", "json"], capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=timeout, check=False,
        )
        if proc.returncode == 0:
            version = json.loads(proc.stdout).get("Version")
            return version if isinstance(version, str) else ""
    except (OSError, subprocess.TimeoutExpired, ValueError, AttributeError):
        pass
    return ""


def scan_image(image: str, trivy_path: str = "trivy", timeout: int = DEFAULT_TIMEOUT) -> ScanResult:
    image = validate_image_ref(image)
    with tempfile.TemporaryDirectory(prefix="security-gate-") as tmp:
        out = Path(tmp) / "image.json"
        cmd = [trivy_path, "image", *_COMMON, "--scanners", "vuln", "--timeout", f"{timeout}s", "--output", str(out), image]
        _run(cmd, timeout + 30, f"skan obrazu {image}")
        result = load_image_report(out)
    result.from_file = False
    result.trivy_version = get_trivy_version(trivy_path)
    return result


def scan_image_secrets(image: str, trivy_path: str = "trivy", timeout: int = DEFAULT_TIMEOUT) -> ScanResult:
    """Osobny skan sekretów w obrazie - nie miesza się ze skanem podatności ani sekretów katalogu."""
    image = validate_image_ref(image)
    with tempfile.TemporaryDirectory(prefix="security-gate-") as tmp:
        out = Path(tmp) / "image-secrets.json"
        cmd = [trivy_path, "image", *_COMMON, "--scanners", "secret", "--image-config-scanners", "secret", "--timeout", f"{timeout}s", "--output", str(out), image]
        _run(cmd, timeout + 30, f"skan sekretów w obrazie {image}", include_stderr=False)
        result = load_image_secret_report(out)
    result.from_file = False
    result.trivy_version = get_trivy_version(trivy_path)
    return result


def scan_source(directory: str | Path, trivy_path: str = "trivy", timeout: int = DEFAULT_TIMEOUT) -> ScanResult:
    path = Path(directory)
    if not path.is_dir():
        raise ScanError(f"Katalog źródłowy nie istnieje lub nie jest katalogiem: {path.name or str(path)}")
    with tempfile.TemporaryDirectory(prefix="security-gate-") as tmp:
        out = Path(tmp) / "source.json"
        cmd = [trivy_path, "fs", *_COMMON, "--scanners", "secret", "--timeout", f"{timeout}s", "--output", str(out), str(path.resolve())]
        _run(cmd, timeout + 30, "skan sekretów katalogu źródłowego", include_stderr=False)
        result = load_source_report(out)
    result.from_file = False
    result.trivy_version = get_trivy_version(trivy_path)
    return result


def scan_config(directory: str | Path, trivy_path: str = "trivy", timeout: int = DEFAULT_TIMEOUT) -> ScanResult:
    """Osobny skan błędów konfiguracji (misconfiguration) - nie miesza się ze skanem sekretów."""
    path = Path(directory)
    if not path.is_dir():
        raise ScanError(f"Katalog konfiguracji nie istnieje lub nie jest katalogiem: {path.name or str(path)}")
    with tempfile.TemporaryDirectory(prefix="security-gate-") as tmp:
        out = Path(tmp) / "config.json"
        cmd = [trivy_path, "fs", *_COMMON, "--scanners", "misconfig", "--timeout", f"{timeout}s", "--output", str(out), str(path.resolve())]
        _run(cmd, timeout + 30, "skan konfiguracji (misconfiguration) katalogu")
        result = load_config_report(out)
    result.from_file = False
    result.trivy_version = get_trivy_version(trivy_path)
    return result
