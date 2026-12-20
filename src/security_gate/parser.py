"""Parser raportów JSON Trivy (SchemaVersion 2) -> znormalizowany model.

Założenia (świadome):
* Obsługujemy wyłącznie ``SchemaVersion == 2`` (format emitowany przez aktualne
  wersje Trivy; CI używa v0.77.0). Inna wersja to błąd operacyjny, nie PASS.
* ``ArtifactType`` jest wymagane i sprawdzane, aby przypadkowo podmieniony plik
  (np. raport sekretów jako raport obrazu) nie dał fałszywego PASS.
* ``Results`` nieobecne lub ``null`` oznacza „brak wyników" (Trivy tak zapisuje
  czysty skan). ``Vulnerabilities``/``Secrets`` nieobecne lub ``null`` także.
* Raport obrazu czyta tylko ``Vulnerabilities``; raport katalogu tylko ``Secrets``.
  Źródła są rozdzielone do momentu połączenia po sparsowaniu.
* Nieznana lub brakująca ``Severity`` -> ``UNKNOWN``. Brakujące pola opisowe
  dostają puste wartości/placeholdery; znaleziska nigdy nie są po cichu pomijane.
* Z sekretów kopiujemy tylko RuleID, Category, Severity, Title, StartLine, EndLine
  i ścieżkę (Target). Pola ``Match`` i ``Code`` NIE są czytane.
* Raport sekretów obrazu (``trivy image --scanners secret``, ``ArtifactType: container_image``) to
  osobne wejście (scan ``image_secret``): czyta tylko ``Secrets`` z tego samego, ograniczonego zestawu
  pól co sekrety katalogu (RuleID, Category, Severity, Title, StartLine, EndLine, Target). ``Match``,
  ``Code`` i ``Layer`` NIE są czytane; ``Vulnerabilities`` i ``Misconfigurations`` w takim raporcie są
  ignorowane (a raport podatności obrazu ignoruje ``Secrets``). Wynik to ten sam ``kind: secret``,
  więc obowiązuje ta sama polityka ``secrets.*``; od sekretów katalogu odróżnia go pole ``scan``.
* Deduplikacja sekretów obrazu: Trivy może zgłosić ten sam sekret wielokrotnie (np. ten sam plik w kilku
  warstwach). Stabilny klucz: ``(RuleID, Target, StartLine, EndLine)`` - warstwa nie wchodzi do klucza.
  Przy powtórzeniu zostaje pierwsze znalezisko z najwyższą severity; liczba scalonych trafia do
  ``duplicates_removed`` w metadanych skanu. Deduplikacja dotyczy tylko skanu ``image_secret``.
* Raport konfiguracji (``trivy fs --scanners misconfig``) czyta tylko ``Misconfigurations``;
  ``Vulnerabilities`` i ``Secrets`` w takim raporcie są ignorowane, a parsery obrazu/sekretów
  ignorują ``Misconfigurations`` - rodzaje znalezisk nie mieszają się.
* Z błędu konfiguracji kopiujemy tylko ID, AVDID, Title, Severity, Resolution, PrimaryURL,
  Status, ``Type`` wyniku, ścieżkę (Target) oraz StartLine/EndLine z ``CauseMetadata``.
  ``Message``, ``Description`` i ``CauseMetadata.Code`` NIE są czytane (mogą cytować
  fragmenty konfiguracji, w tym wartości sekretów).
* ``Status: PASS`` (Trivy z ``--include-non-failures``) to reguła spełniona, a nie znalezisko -
  jest pomijana. Każdy inny lub brakujący ``Status`` jest traktowany zachowawczo jako znalezisko.
  ``CauseMetadata`` niebędące obiektem oznacza brak numerów linii (znalezisko zostaje).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from dataclasses import replace

from .errors import ReportParseError
from .models import SEVERITY_ORDER, Finding, ScanResult, severity_rank

SUPPORTED_SCHEMA_VERSION = 2
IMAGE_ARTIFACT_TYPES = {"container_image"}
SOURCE_ARTIFACT_TYPES = {"filesystem", "repository"}
_MAX_TEXT = 300


def _text(value: Any, limit: int = _MAX_TEXT) -> str:
    if not isinstance(value, str):
        return ""
    value = value.replace("\r", " ").replace("\n", " ").strip()
    return value[:limit]


def _severity(value: Any) -> str:
    sev = value.strip().upper() if isinstance(value, str) else ""
    return sev if sev in SEVERITY_ORDER else "UNKNOWN"


def _line(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _list_of_dicts(value: Any, where: str) -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(x, dict) for x in value):
        raise ReportParseError(f"Nieprawidłowa struktura raportu Trivy: {where} musi być listą obiektów")
    return value


def load_json_file(path: str | Path) -> Any:
    """Wczytuje JSON; brak pliku, pusty plik i zły JSON to ReportParseError."""
    p = Path(path)
    try:
        raw = p.read_bytes()
    except OSError as exc:
        raise ReportParseError(f"Nie można odczytać raportu Trivy: {p.name} ({exc.strerror})") from None
    if not raw.strip():
        raise ReportParseError(f"Raport Trivy jest pusty: {p.name}")
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        # Celowo bez treści dokumentu: może zawierać wrażliwe dane.
        detail = f"{exc.msg}, linia {exc.lineno}, kolumna {exc.colno}" if isinstance(exc, json.JSONDecodeError) else "błędne kodowanie"
        raise ReportParseError(f"Raport Trivy nie jest poprawnym JSON ({p.name}): {detail}") from None


def _header(data: Any, scan: str, allowed_types: set[str]) -> ScanResult:
    if not isinstance(data, dict):
        raise ReportParseError("Nieprawidłowa struktura raportu Trivy: oczekiwano obiektu JSON na najwyższym poziomie")
    version = data.get("SchemaVersion")
    if version != SUPPORTED_SCHEMA_VERSION:
        raise ReportParseError(
            f"Nieobsługiwana wersja schematu raportu Trivy: {version!r} (obsługiwana: {SUPPORTED_SCHEMA_VERSION})"
        )
    artifact_type = _text(data.get("ArtifactType"))
    if artifact_type not in allowed_types:
        raise ReportParseError(
            f"Raport {scan} ma nieoczekiwany ArtifactType {artifact_type!r}; oczekiwano: {sorted(allowed_types)}"
        )
    name = _text(data.get("ArtifactName"))
    if not name:
        raise ReportParseError("Raport Trivy nie zawiera ArtifactName")
    result = ScanResult(
        scan=scan,
        artifact_name=name,
        artifact_type=artifact_type,
        schema_version=version,
        created_at=_text(data.get("CreatedAt")),
    )
    meta = data.get("Metadata")
    if isinstance(meta, dict):
        os_info = meta.get("OS")
        if isinstance(os_info, dict):
            result.os_family = _text(os_info.get("Family"))
            result.os_name = _text(os_info.get("Name"))
        result.image_id = _text(meta.get("ImageID"))
        for key, attr in (("RepoTags", "repo_tags"), ("RepoDigests", "repo_digests")):
            values = meta.get(key)
            if isinstance(values, list):
                setattr(result, attr, [_text(v) for v in values if isinstance(v, str)])
    return result


def _results(data: dict) -> list[dict]:
    return _list_of_dicts(data.get("Results"), "Results")


def parse_image_report(data: Any, trivy_version: str = "") -> ScanResult:
    """Normalizuje raport ``trivy image`` (podatności)."""
    result = _header(data, "image", IMAGE_ARTIFACT_TYPES)
    result.trivy_version = trivy_version
    for res in _results(data):
        target = _text(res.get("Target")) or result.artifact_name
        for vuln in _list_of_dicts(res.get("Vulnerabilities"), "Vulnerabilities"):
            result.findings.append(
                Finding(
                    kind="vulnerability",
                    scan="image",
                    id=_text(vuln.get("VulnerabilityID")) or "(brak-id)",
                    severity=_severity(vuln.get("Severity")),
                    title=_text(vuln.get("Title")),
                    target=target,
                    package=_text(vuln.get("PkgName")) or "(nieznany pakiet)",
                    installed_version=_text(vuln.get("InstalledVersion")),
                    fixed_version=_text(vuln.get("FixedVersion")),
                    status=_text(vuln.get("Status")),
                    url=_text(vuln.get("PrimaryURL"), 500),
                )
            )
    return result


def _secret_finding(sec: dict, scan: str, target: str) -> Finding:
    """Jedyne miejsce, w którym czytamy wpis sekretu: tylko metadane, nigdy Match/Code/Layer."""
    return Finding(
        kind="secret",
        scan=scan,
        id=_text(sec.get("RuleID")) or "(brak-reguły)",
        severity=_severity(sec.get("Severity")),
        title=_text(sec.get("Title")),
        target=target or "(nieznany plik)",
        category=_text(sec.get("Category")),
        start_line=_line(sec.get("StartLine")),
        end_line=_line(sec.get("EndLine")),
    )


def parse_source_report(data: Any, trivy_version: str = "") -> ScanResult:
    """Normalizuje raport ``trivy fs`` (sekrety). Nie czyta ``Match`` ani ``Code``."""
    result = _header(data, "source", SOURCE_ARTIFACT_TYPES)
    result.trivy_version = trivy_version
    for res in _results(data):
        target = _text(res.get("Target"), 500)
        for sec in _list_of_dicts(res.get("Secrets"), "Secrets"):
            result.findings.append(_secret_finding(sec, "source", target))
    return result


def secret_dedup_key(f: Finding) -> tuple:
    """Stabilny klucz deduplikacji sekretu obrazu: (reguła, plik, linia początkowa, linia końcowa)."""
    return (f.id, f.target, f.start_line, f.end_line)


def parse_image_secret_report(data: Any, trivy_version: str = "") -> ScanResult:
    """Normalizuje raport ``trivy image --scanners secret`` (sekrety w obrazie).

    Czyta wyłącznie ``Secrets`` (bez ``Match``, ``Code``, ``Layer``); powtórzenia scala wg ``secret_dedup_key``.
    """
    result = _header(data, "image_secret", IMAGE_ARTIFACT_TYPES)
    result.trivy_version = trivy_version
    index: dict[tuple, int] = {}
    for res in _results(data):
        target = _text(res.get("Target"), 500)
        for sec in _list_of_dicts(res.get("Secrets"), "Secrets"):
            finding = _secret_finding(sec, "image_secret", target)
            key = secret_dedup_key(finding)
            if key not in index:
                index[key] = len(result.findings)
                result.findings.append(finding)
                continue
            result.duplicates_removed += 1
            pos = index[key]
            if severity_rank(finding.severity) > severity_rank(result.findings[pos].severity):
                result.findings[pos] = replace(result.findings[pos], severity=finding.severity)
    return result


def parse_config_report(data: Any, trivy_version: str = "") -> ScanResult:
    """Normalizuje raport skanu konfiguracji (błędy konfiguracji, np. Dockerfile).

    Nie czyta ``Message``, ``Description`` ani ``CauseMetadata.Code``.
    """
    result = _header(data, "config", SOURCE_ARTIFACT_TYPES)
    result.trivy_version = trivy_version
    for res in _results(data):
        target = _text(res.get("Target"), 500) or "(nieznany plik)"
        config_type = _text(res.get("Type"))
        for mis in _list_of_dicts(res.get("Misconfigurations"), "Misconfigurations"):
            status = _text(mis.get("Status"))
            if status.upper() == "PASS":
                continue  # reguła spełniona (--include-non-failures) - nie jest znaleziskiem
            cause = mis.get("CauseMetadata")
            cause = cause if isinstance(cause, dict) else {}
            result.findings.append(
                Finding(
                    kind="misconfiguration",
                    scan="config",
                    id=_text(mis.get("ID")) or "(brak-id)",
                    severity=_severity(mis.get("Severity")),
                    title=_text(mis.get("Title")),
                    target=target,
                    status=status,
                    url=_text(mis.get("PrimaryURL"), 500),
                    start_line=_line(cause.get("StartLine")),
                    end_line=_line(cause.get("EndLine")),
                    avd_id=_text(mis.get("AVDID")),
                    config_type=config_type or _text(mis.get("Type")),
                    resolution=_text(mis.get("Resolution")),
                )
            )
    return result


def load_image_report(path: str | Path) -> ScanResult:
    result = parse_image_report(load_json_file(path))
    result.from_file = True
    return result


def load_source_report(path: str | Path) -> ScanResult:
    result = parse_source_report(load_json_file(path))
    result.from_file = True
    return result


def load_image_secret_report(path: str | Path) -> ScanResult:
    result = parse_image_secret_report(load_json_file(path))
    result.from_file = True
    return result


def load_config_report(path: str | Path) -> ScanResult:
    result = parse_config_report(load_json_file(path))
    result.from_file = True
    return result
