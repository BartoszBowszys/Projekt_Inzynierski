"""Błędy operacyjne bramki. Każdy z nich oznacza status ERROR (nigdy PASS).

Komunikaty NIE mogą zawierać wartości sekretów ani surowej treści raportów.
"""


class GateError(Exception):
    """Bazowy błąd operacyjny."""


class ScanError(GateError):
    """Trivy nie uruchomił się, zakończył się błędem lub przekroczył limit czasu."""


class ReportParseError(GateError):
    """Brak wyjścia, nieprawidłowy JSON lub nieoczekiwana struktura raportu Trivy."""


class PolicyError(GateError):
    """Plik polityki jest nieczytelny lub nieprawidłowy."""
