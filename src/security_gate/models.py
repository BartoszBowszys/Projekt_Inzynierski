"""Stabilny wewnętrzny model wyników. Polityka i raporty działają tylko na nim."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

# Kolejność rosnąca; indeks służy do porównań progów.
SEVERITY_ORDER = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def severity_rank(severity: str) -> int:
    return SEVERITY_ORDER.index(severity)


class Status(str, Enum):
    PASS = "PASS"
    WARNING = "WARNING"
    FAIL = "FAIL"
    ERROR = "ERROR"  # błąd operacyjny, niezależny od wyniku polityki


@dataclass(frozen=True)
class Finding:
    """Znormalizowane znalezisko.

    Dla sekretów celowo NIE ma pól na dopasowany tekst ani fragment kodu:
    przechowujemy tylko regułę, plik i numery linii. To samo dotyczy błędów
    konfiguracji (misconfiguration): bez fragmentu kodu i bez komunikatu instancji.
    Sekrety z katalogu źródłowego (scan="source") i z obrazu (scan="image_secret")
    to ten sam rodzaj znaleziska (kind="secret"), rozróżniany tylko polem ``scan``.
    """

    kind: str  # "vulnerability" | "secret" | "misconfiguration"
    scan: str  # "image" | "source" | "config" | "image_secret"
    id: str  # CVE/GHSA/... albo identyfikator reguły sekretu / reguły konfiguracji (np. DS-0002)
    severity: str  # jedna z SEVERITY_ORDER
    title: str
    target: str  # Target z Trivy (np. nazwa obrazu lub ścieżka pliku)
    package: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    status: str = ""  # status poprawki z Trivy (np. "fixed", "affected")
    url: str = ""
    category: str = ""  # kategoria reguły sekretu
    start_line: int | None = None
    end_line: int | None = None
    avd_id: str = ""  # misconfiguration: identyfikator AVD reguły (np. AVD-DS-0002)
    config_type: str = ""  # misconfiguration: typ pliku wg Trivy (np. dockerfile)
    resolution: str = ""  # misconfiguration: zalecenie naprawy (statyczny tekst reguły)

    @property
    def has_fix(self) -> bool:
        return bool(self.fixed_version)

    def to_dict(self) -> dict:
        data = {
            "kind": self.kind,
            "scan": self.scan,
            "id": self.id,
            "severity": self.severity,
            "title": self.title,
            "target": self.target,
        }
        if self.kind == "vulnerability":
            data.update(
                package=self.package,
                installed_version=self.installed_version,
                fixed_version=self.fixed_version,
                status=self.status,
                url=self.url,
            )
        elif self.kind == "misconfiguration":
            # Brak pola "value": błędy konfiguracji nie niosą wartości sekretów.
            data.update(
                avd_id=self.avd_id,
                config_type=self.config_type,
                resolution=self.resolution,
                status=self.status,
                url=self.url,
                start_line=self.start_line,
                end_line=self.end_line,
            )
        else:
            data.update(
                category=self.category,
                start_line=self.start_line,
                end_line=self.end_line,
                value="[REDACTED]",
            )
        return data


@dataclass
class ScanResult:
    """Wynik jednego skanu (obraz, katalog źródłowy, skan konfiguracji albo sekrety w obrazie)."""

    scan: str  # "image" | "source" | "config" | "image_secret"
    artifact_name: str
    artifact_type: str = ""
    schema_version: int = 0
    created_at: str = ""
    trivy_version: str = ""
    os_family: str = ""
    os_name: str = ""
    image_id: str = ""
    repo_tags: list[str] = field(default_factory=list)
    repo_digests: list[str] = field(default_factory=list)
    from_file: bool = False  # True gdy raport wczytano z pliku zamiast uruchamiać Trivy
    duplicates_removed: int = 0  # ile powtórzonych znalezisk scalono (patrz parser: klucz deduplikacji sekretów obrazu)
    findings: list[Finding] = field(default_factory=list)

    def metadata_dict(self) -> dict:
        return {
            "scan": self.scan,
            "artifact_name": self.artifact_name,
            "artifact_type": self.artifact_type,
            "schema_version": self.schema_version,
            "created_at": self.created_at,
            "trivy_version": self.trivy_version,
            "os_family": self.os_family,
            "os_name": self.os_name,
            "image_id": self.image_id,
            "repo_tags": self.repo_tags,
            "repo_digests": self.repo_digests,
            "report_loaded_from_file": self.from_file,
            "finding_count": len(self.findings),
            "duplicates_removed": self.duplicates_removed,
        }
