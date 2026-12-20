"""Konfigurowalna polityka (YAML) i jej ewaluacja na znormalizowanych znaleziskach."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .errors import PolicyError
from .models import SEVERITY_ORDER, Finding, Status, severity_rank

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_USAGE = 2  # zarezerwowane dla argparse (błędne argumenty)
EXIT_ERROR = 3  # błąd operacyjny: skan/parsowanie/polityka/raport
EXIT_WARNING_AS_FAILURE = 10  # WARNING przy ci.fail_on_warning: true

_ACTIONS = {"fail", "warn", "ignore"}
_THRESHOLDS = [s for s in SEVERITY_ORDER if s != "UNKNOWN"]  # LOW..CRITICAL


@dataclass(frozen=True)
class Policy:
    fail_threshold: str | None = "HIGH"
    warn_threshold: str | None = "MEDIUM"
    unknown_severity: str = "warn"
    ignore_unfixed: bool = False
    ignore_ids: tuple[str, ...] = ()
    secrets_action: str = "fail"
    secrets_ignore_paths: tuple[str, ...] = ()
    fail_on_warning: bool = False
    # Błędy konfiguracji (misconfiguration) - osobna sekcja polityki, niezależna od podatności.
    misconfig_fail_threshold: str | None = "HIGH"
    misconfig_warn_threshold: str | None = "MEDIUM"
    misconfig_unknown_severity: str = "warn"
    misconfig_ignore_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "vulnerabilities": {
                "fail_threshold": self.fail_threshold,
                "warn_threshold": self.warn_threshold,
                "unknown_severity": self.unknown_severity,
                "ignore_unfixed": self.ignore_unfixed,
                "ignore_ids": list(self.ignore_ids),
            },
            "secrets": {"action": self.secrets_action, "ignore_paths": list(self.secrets_ignore_paths)},
            "misconfigurations": {
                "fail_threshold": self.misconfig_fail_threshold,
                "warn_threshold": self.misconfig_warn_threshold,
                "unknown_severity": self.misconfig_unknown_severity,
                "ignore_ids": list(self.misconfig_ignore_ids),
            },
            "ci": {"fail_on_warning": self.fail_on_warning},
        }


def _section(raw: dict, name: str, allowed: set[str]) -> dict:
    section = raw.get(name, {})
    if section is None:
        section = {}
    if not isinstance(section, dict):
        raise PolicyError(f"Polityka: sekcja '{name}' musi być mapą")
    unknown = set(section) - allowed
    if unknown:
        raise PolicyError(f"Polityka: nieznane klucze w '{name}': {sorted(map(str, unknown))}")
    return section


def _threshold(value: Any, key: str) -> str | None:
    if value is None or (isinstance(value, str) and value.strip().upper() == "NONE"):
        return None
    if isinstance(value, str) and value.strip().upper() in _THRESHOLDS:
        return value.strip().upper()
    raise PolicyError(f"Polityka: {key} musi być jedną z {_THRESHOLDS} albo NONE/null")


def _bool(value: Any, key: str) -> bool:
    if isinstance(value, bool):
        return value
    raise PolicyError(f"Polityka: {key} musi być wartością true/false")


def _str_list(value: Any, key: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise PolicyError(f"Polityka: {key} musi być listą niepustych napisów")
    return tuple(v.strip() for v in value)


def _action(value: Any, key: str) -> str:
    if isinstance(value, str) and value.strip().lower() in _ACTIONS:
        return value.strip().lower()
    raise PolicyError(f"Polityka: {key} musi być jedną z {sorted(_ACTIONS)}")


def _threshold_pair(section: dict, name: str, default_fail: str | None, default_warn: str | None) -> tuple[str | None, str | None]:
    fail_t = _threshold(section["fail_threshold"], f"{name}.fail_threshold") if "fail_threshold" in section else default_fail
    warn_t = _threshold(section["warn_threshold"], f"{name}.warn_threshold") if "warn_threshold" in section else default_warn
    if fail_t and warn_t and severity_rank(warn_t) > severity_rank(fail_t):
        raise PolicyError(f"Polityka: {name}.warn_threshold nie może być wyższy niż {name}.fail_threshold")
    return fail_t, warn_t


def policy_from_dict(raw: Any) -> Policy:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise PolicyError("Polityka: najwyższy poziom musi być mapą")
    unknown = set(raw) - {"version", "vulnerabilities", "secrets", "misconfigurations", "ci"}
    if unknown:
        raise PolicyError(f"Polityka: nieznane klucze najwyższego poziomu: {sorted(map(str, unknown))}")
    if raw.get("version", 1) != 1:
        raise PolicyError("Polityka: obsługiwana jest tylko version: 1")

    vuln = _section(raw, "vulnerabilities", {"fail_threshold", "warn_threshold", "unknown_severity", "ignore_unfixed", "ignore_ids"})
    sec = _section(raw, "secrets", {"action", "ignore_paths"})
    mis = _section(raw, "misconfigurations", {"fail_threshold", "warn_threshold", "unknown_severity", "ignore_ids"})
    ci = _section(raw, "ci", {"fail_on_warning"})
    defaults = Policy()

    fail_t, warn_t = _threshold_pair(vuln, "vulnerabilities", defaults.fail_threshold, defaults.warn_threshold)
    mis_fail_t, mis_warn_t = _threshold_pair(mis, "misconfigurations", defaults.misconfig_fail_threshold, defaults.misconfig_warn_threshold)

    return Policy(
        fail_threshold=fail_t,
        warn_threshold=warn_t,
        unknown_severity=_action(vuln.get("unknown_severity", defaults.unknown_severity), "vulnerabilities.unknown_severity"),
        ignore_unfixed=_bool(vuln.get("ignore_unfixed", False), "vulnerabilities.ignore_unfixed"),
        ignore_ids=tuple(i.upper() for i in _str_list(vuln.get("ignore_ids"), "vulnerabilities.ignore_ids")),
        secrets_action=_action(sec.get("action", defaults.secrets_action), "secrets.action"),
        secrets_ignore_paths=_str_list(sec.get("ignore_paths"), "secrets.ignore_paths"),
        fail_on_warning=_bool(ci.get("fail_on_warning", False), "ci.fail_on_warning"),
        misconfig_fail_threshold=mis_fail_t,
        misconfig_warn_threshold=mis_warn_t,
        misconfig_unknown_severity=_action(
            mis.get("unknown_severity", defaults.misconfig_unknown_severity), "misconfigurations.unknown_severity"
        ),
        misconfig_ignore_ids=tuple(i.upper() for i in _str_list(mis.get("ignore_ids"), "misconfigurations.ignore_ids")),
    )


def load_policy(path: str | Path) -> Policy:
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"Nie można odczytać pliku polityki {p.name}: {exc.strerror}") from None
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError:
        raise PolicyError(f"Plik polityki {p.name} nie jest poprawnym YAML") from None
    return policy_from_dict(raw)


# --- ewaluacja -------------------------------------------------------------------------

OUTCOME_FAIL = "FAIL"
OUTCOME_WARNING = "WARNING"
OUTCOME_OK = "OK"  # poniżej progów: widoczne w raporcie, nie wpływa na decyzję
OUTCOME_SUPPRESSED = "SUPPRESSED"


@dataclass(frozen=True)
class Evaluation:
    finding: Finding
    outcome: str
    reason: str


@dataclass
class Decision:
    status: Status
    reasons: list[str] = field(default_factory=list)
    evaluations: list[Evaluation] = field(default_factory=list)

    def counts(self) -> dict:
        def by(kind: str) -> dict:
            items = [e for e in self.evaluations if e.finding.kind == kind]
            sev = {s: 0 for s in reversed(SEVERITY_ORDER)}
            for e in items:
                sev[e.finding.severity] += 1
            return {
                "total": len(items),
                "by_severity": sev,
                "fail": sum(e.outcome == OUTCOME_FAIL for e in items),
                "warning": sum(e.outcome == OUTCOME_WARNING for e in items),
                "suppressed": sum(e.outcome == OUTCOME_SUPPRESSED for e in items),
            }

        return {
            "vulnerabilities": by("vulnerability"),
            "secrets": by("secret"),
            "misconfigurations": by("misconfiguration"),
        }


def _action_outcome(action: str) -> str:
    return {"fail": OUTCOME_FAIL, "warn": OUTCOME_WARNING, "ignore": OUTCOME_SUPPRESSED}[action]


def _evaluate_vuln(f: Finding, policy: Policy) -> Evaluation:
    if f.id.upper() in policy.ignore_ids:
        return Evaluation(f, OUTCOME_SUPPRESSED, "wyjątek: ID na liście ignore_ids")
    if policy.ignore_unfixed and not f.has_fix:
        return Evaluation(f, OUTCOME_SUPPRESSED, "brak dostępnej poprawki (ignore_unfixed)")
    if f.severity == "UNKNOWN":
        outcome = _action_outcome(policy.unknown_severity)
        return Evaluation(f, outcome, f"nieznana severity (unknown_severity: {policy.unknown_severity})")
    rank = severity_rank(f.severity)
    if policy.fail_threshold and rank >= severity_rank(policy.fail_threshold):
        return Evaluation(f, OUTCOME_FAIL, f"severity {f.severity} >= fail_threshold {policy.fail_threshold}")
    if policy.warn_threshold and rank >= severity_rank(policy.warn_threshold):
        return Evaluation(f, OUTCOME_WARNING, f"severity {f.severity} >= warn_threshold {policy.warn_threshold}")
    return Evaluation(f, OUTCOME_OK, "poniżej progów polityki")


def _evaluate_misconfig(f: Finding, policy: Policy) -> Evaluation:
    ids = {f.id.upper(), f.avd_id.upper()} - {""}
    if ids & set(policy.misconfig_ignore_ids):
        return Evaluation(f, OUTCOME_SUPPRESSED, "wyjątek: ID na liście misconfigurations.ignore_ids")
    if f.severity == "UNKNOWN":
        action = policy.misconfig_unknown_severity
        return Evaluation(f, _action_outcome(action), f"nieznana severity (misconfigurations.unknown_severity: {action})")
    rank = severity_rank(f.severity)
    if policy.misconfig_fail_threshold and rank >= severity_rank(policy.misconfig_fail_threshold):
        return Evaluation(f, OUTCOME_FAIL, f"severity {f.severity} >= misconfigurations.fail_threshold {policy.misconfig_fail_threshold}")
    if policy.misconfig_warn_threshold and rank >= severity_rank(policy.misconfig_warn_threshold):
        return Evaluation(f, OUTCOME_WARNING, f"severity {f.severity} >= misconfigurations.warn_threshold {policy.misconfig_warn_threshold}")
    return Evaluation(f, OUTCOME_OK, "poniżej progów polityki")


def _evaluate_secret(f: Finding, policy: Policy) -> Evaluation:
    path = f.target.replace("\\", "/")
    for pattern in policy.secrets_ignore_paths:
        if fnmatch.fnmatchcase(path, pattern):
            return Evaluation(f, OUTCOME_SUPPRESSED, f"ścieżka pasuje do secrets.ignore_paths ({pattern})")
    return Evaluation(f, _action_outcome(policy.secrets_action), f"secrets.action: {policy.secrets_action}")


def _in_image(evals: list[Evaluation], outcome: str) -> str:
    """Dopisek do powodu decyzji: ile z sekretów pochodzi ze skanu obrazu (pusty, gdy żaden)."""
    k = sum(1 for e in evals if e.finding.kind == "secret" and e.finding.scan == "image_secret" and e.outcome == outcome)
    return f", w tym w obrazie: {k}" if k else ""


def evaluate(findings: list[Finding], policy: Policy) -> Decision:
    """Zwraca decyzję PASS/WARNING/FAIL. ERROR nigdy nie powstaje tutaj (to błąd operacyjny)."""
    evaluators = {"vulnerability": _evaluate_vuln, "secret": _evaluate_secret, "misconfiguration": _evaluate_misconfig}
    evals = [evaluators[f.kind](f, policy) for f in findings]
    decision = Decision(Status.PASS, evaluations=evals)

    def n(kind: str, outcome: str) -> int:
        return sum(1 for e in evals if e.finding.kind == kind and e.outcome == outcome)

    reasons: list[str] = []
    if (c := n("vulnerability", OUTCOME_FAIL)):
        reasons.append(f"FAIL: {c} podatności naruszających próg fail (fail_threshold: {policy.fail_threshold})")
    if (c := n("secret", OUTCOME_FAIL)):
        reasons.append(f"FAIL: wykryto sekrety ({c}{_in_image(evals, OUTCOME_FAIL)}); polityka secrets.action: fail")
    if (c := n("misconfiguration", OUTCOME_FAIL)):
        reasons.append(
            f"FAIL: błędy konfiguracji naruszające próg fail (misconfigurations.fail_threshold: {policy.misconfig_fail_threshold}): {c}"
        )
    if (c := n("vulnerability", OUTCOME_WARNING)):
        reasons.append(f"WARNING: {c} podatności w zakresie ostrzeżeń")
    if (c := n("secret", OUTCOME_WARNING)):
        reasons.append(f"WARNING: wykryto sekrety ({c}{_in_image(evals, OUTCOME_WARNING)}); polityka secrets.action: warn")
    if (c := n("misconfiguration", OUTCOME_WARNING)):
        reasons.append(f"WARNING: błędy konfiguracji w zakresie ostrzeżeń: {c}")
    suppressed = sum(e.outcome == OUTCOME_SUPPRESSED for e in evals)

    if any(e.outcome == OUTCOME_FAIL for e in evals):
        decision.status = Status.FAIL
    elif any(e.outcome == OUTCOME_WARNING for e in evals):
        decision.status = Status.WARNING
    else:
        reasons.append("Brak znalezisk naruszających politykę")
    if suppressed:
        reasons.append(f"Pominięto {suppressed} znalezisk na podstawie polityki (widoczne w raporcie jako SUPPRESSED)")
    decision.reasons = reasons
    return decision


def exit_code_for(status: Status, policy: Policy | None = None) -> int:
    """Deterministyczne mapowanie statusu na kod wyjścia procesu."""
    if status is Status.PASS:
        return EXIT_PASS
    if status is Status.WARNING:
        return EXIT_WARNING_AS_FAILURE if policy and policy.fail_on_warning else EXIT_PASS
    if status is Status.FAIL:
        return EXIT_FAIL
    return EXIT_ERROR
