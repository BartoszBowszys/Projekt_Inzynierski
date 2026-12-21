"""Konfigurowalna polityka (YAML) i jej ewaluacja na znormalizowanych znaleziskach."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timezone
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

# Wyjątki: wymagane uzasadnienie, opcjonalna data wygaśnięcia (ISO YYYY-MM-DD, UTC, włącznie).
_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_MAX_JUSTIFICATION = 500
_MAX_PATH = 512
_WILDCARDS = "*?"


@dataclass(frozen=True)
class PolicyException:
    """Świadomy wyjątek: ID reguły/podatności albo wzorzec ścieżki + uzasadnienie + opcjonalna data wygaśnięcia."""

    value: str  # ID (wielkie litery) albo wzorzec ścieżki (separator "/")
    justification: str
    expires: date | None = None  # ostatni dzień obowiązywania (włącznie); None = bezterminowo

    def is_expired(self, today: date) -> bool:
        return self.expires is not None and today > self.expires

    def to_dict(self, key: str) -> dict:
        return {
            key: self.value,
            "justification": self.justification,
            "expires": self.expires.isoformat() if self.expires else None,
        }


@dataclass(frozen=True)
class Policy:
    fail_threshold: str | None = "HIGH"
    warn_threshold: str | None = "MEDIUM"
    unknown_severity: str = "warn"
    ignore_unfixed: bool = False
    ignore_ids: tuple[PolicyException, ...] = ()
    secrets_action: str = "fail"
    secrets_ignore_paths: tuple[PolicyException, ...] = ()
    fail_on_warning: bool = False
    # Błędy konfiguracji (misconfiguration) - osobna sekcja polityki, niezależna od podatności.
    misconfig_fail_threshold: str | None = "HIGH"
    misconfig_warn_threshold: str | None = "MEDIUM"
    misconfig_unknown_severity: str = "warn"
    misconfig_ignore_ids: tuple[PolicyException, ...] = ()
    source_sha256: str | None = field(default=None, compare=False)

    def to_dict(self) -> dict:
        return {
            "vulnerabilities": {
                "fail_threshold": self.fail_threshold,
                "warn_threshold": self.warn_threshold,
                "unknown_severity": self.unknown_severity,
                "ignore_unfixed": self.ignore_unfixed,
                "ignore_ids": [e.to_dict("id") for e in self.ignore_ids],
            },
            "secrets": {
                "action": self.secrets_action,
                "ignore_paths": [e.to_dict("path") for e in self.secrets_ignore_paths],
            },
            "misconfigurations": {
                "fail_threshold": self.misconfig_fail_threshold,
                "warn_threshold": self.misconfig_warn_threshold,
                "unknown_severity": self.misconfig_unknown_severity,
                "ignore_ids": [e.to_dict("id") for e in self.misconfig_ignore_ids],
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


def _no_control(text: str) -> bool:
    return text.isprintable()


def _glob_regex(pattern: str) -> re.Pattern[str]:
    """Glob ścieżek: ``*``/``?`` nie przekraczają ``/``; ``**`` obejmuje podkatalogi. Reszta jest dosłowna (bez klas ``[..]``)."""
    out: list[str] = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out))


def path_matches(pattern: str, path: str) -> bool:
    """Dopasowanie całej ścieżki (rozróżnia wielkość liter, separatory normalizowane do ``/``)."""
    return _glob_regex(pattern.replace("\\", "/")).fullmatch(path.replace("\\", "/")) is not None


def _expiry(value: Any, key: str) -> date:
    if isinstance(value, datetime):  # datetime jest podklasą date: odrzuć jawnie (tylko sama data)
        raise PolicyError(f"Polityka: {key}.expires musi być datą YYYY-MM-DD (bez godziny)")
    if isinstance(value, date):
        return value
    if isinstance(value, str) and _DATE_RE.fullmatch(value.strip()):
        try:
            return date.fromisoformat(value.strip())
        except ValueError:
            pass
    raise PolicyError(f"Polityka: {key}.expires musi być prawidłową datą YYYY-MM-DD")


def _exceptions(value: Any, key: str, field_name: str) -> tuple[PolicyException, ...]:
    """Lista wyjątków: każdy wpis to mapa {<field_name>, justification, expires?}. Gołe napisy są odrzucane."""
    if value is None:
        return ()
    if not isinstance(value, list):
        raise PolicyError(f"Polityka: {key} musi być listą wyjątków ({field_name}, justification, opcjonalnie expires)")
    allowed = {field_name, "justification", "expires"}
    result: list[PolicyException] = []
    seen: set[str] = set()
    for n, entry in enumerate(value, 1):
        where = f"{key}[{n}]"
        if not isinstance(entry, dict):
            raise PolicyError(
                f"Polityka: {where} musi być mapą z kluczami {field_name} i justification (gołe napisy nie są już obsługiwane)"
            )
        unknown = set(entry) - allowed
        if unknown:
            raise PolicyError(f"Polityka: nieznane klucze w {where}: {sorted(map(str, unknown))}")
        raw_value = entry.get(field_name)
        if not isinstance(raw_value, str) or not raw_value.strip():
            raise PolicyError(f"Polityka: {where}.{field_name} jest wymagane i musi być niepustym napisem")
        raw_reason = entry.get("justification")
        if not isinstance(raw_reason, str) or not raw_reason.strip():
            raise PolicyError(f"Polityka: {where}.justification jest wymagane i musi być niepustym napisem")
        reason = raw_reason.strip()
        if len(reason) > _MAX_JUSTIFICATION or not _no_control(reason):
            raise PolicyError(
                f"Polityka: {where}.justification musi być jednowierszowym tekstem do {_MAX_JUSTIFICATION} znaków"
            )
        item = raw_value.strip()
        if field_name == "id":
            if not _ID_RE.fullmatch(item):
                raise PolicyError(f"Polityka: {where}.id musi być pojedynczym identyfikatorem (litery, cyfry, . _ : -)")
            item = item.upper()
        else:
            item = item.replace("\\", "/")
            if len(item) > _MAX_PATH or not _no_control(item):
                raise PolicyError(f"Polityka: {where}.path jest zbyt długie lub zawiera znaki sterujące")
            if not any(c not in _WILDCARDS + "/" for c in item):
                raise PolicyError(f"Polityka: {where}.path nie może składać się wyłącznie z wildcardów (zbyt szeroki wyjątek)")
            if ".." in item.split("/"):
                raise PolicyError(f"Polityka: {where}.path nie może zawierać segmentu '..'")
        if item in seen:
            raise PolicyError(f"Polityka: {where}.{field_name} powtarza się w {key}")
        seen.add(item)
        expires = _expiry(entry["expires"], where) if "expires" in entry else None
        result.append(PolicyException(item, reason, expires))
    return tuple(result)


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
        ignore_ids=_exceptions(vuln.get("ignore_ids"), "vulnerabilities.ignore_ids", "id"),
        secrets_action=_action(sec.get("action", defaults.secrets_action), "secrets.action"),
        secrets_ignore_paths=_exceptions(sec.get("ignore_paths"), "secrets.ignore_paths", "path"),
        fail_on_warning=_bool(ci.get("fail_on_warning", False), "ci.fail_on_warning"),
        misconfig_fail_threshold=mis_fail_t,
        misconfig_warn_threshold=mis_warn_t,
        misconfig_unknown_severity=_action(
            mis.get("unknown_severity", defaults.misconfig_unknown_severity), "misconfigurations.unknown_severity"
        ),
        misconfig_ignore_ids=_exceptions(mis.get("ignore_ids"), "misconfigurations.ignore_ids", "id"),
    )


def load_policy(path: str | Path) -> Policy:
    p = Path(path)
    try:
        raw_bytes = p.read_bytes()
        text = raw_bytes.decode("utf-8")
    except OSError as exc:
        raise PolicyError(f"Nie można odczytać pliku polityki {p.name}: {exc.strerror}") from None
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError:
        raise PolicyError(f"Plik polityki {p.name} nie jest poprawnym YAML") from None
    parsed = policy_from_dict(raw)
    return replace(parsed, source_sha256=hashlib.sha256(raw_bytes).hexdigest())


# --- ewaluacja -------------------------------------------------------------------------

OUTCOME_FAIL = "FAIL"
OUTCOME_WARNING = "WARNING"
OUTCOME_OK = "OK"  # poniżej progów: widoczne w raporcie, nie wpływa na decyzję
OUTCOME_SUPPRESSED = "SUPPRESSED"


SCOPE_VULN = "vulnerabilities.ignore_ids"
SCOPE_SECRET = "secrets.ignore_paths"
SCOPE_MISCONFIG = "misconfigurations.ignore_ids"


@dataclass(frozen=True)
class Evaluation:
    finding: Finding
    outcome: str
    reason: str
    # Wyjątek, który pasował do znaleziska: {"scope", "match", "state": "active"|"expired", "justification", "expires"}.
    exception: dict | None = None


@dataclass
class Decision:
    status: Status
    reasons: list[str] = field(default_factory=list)
    evaluations: list[Evaluation] = field(default_factory=list)
    evaluated_on: date | None = None  # dzień (UTC), względem którego oceniono wygaśnięcie wyjątków
    exceptions: list[dict] = field(default_factory=list)  # wszystkie wyjątki z polityki wraz ze stanem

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


def _exception_info(scope: str, exc: PolicyException, state: str) -> dict:
    return {
        "scope": scope,
        "match": exc.value,
        "state": state,
        "justification": exc.justification,
        "expires": exc.expires.isoformat() if exc.expires else None,
    }


def _vuln_matcher(f: Finding):
    return lambda e: e.value == f.id.upper()


def _misconfig_matcher(f: Finding):
    ids = {f.id.upper(), f.avd_id.upper()} - {""}
    return lambda e: e.value in ids


def _secret_matcher(f: Finding):
    return lambda e: path_matches(e.value, f.target)


def _apply_exceptions(f: Finding, entries: tuple[PolicyException, ...], scope: str, matcher, today: date, base) -> Evaluation:
    """Aktywny wyjątek pomija znalezisko; wygasły jest ignorowany (znalezisko oceniane normalnie), ale odnotowany."""
    active = expired = None
    for e in entries:
        if not matcher(e):
            continue
        if e.is_expired(today):
            expired = expired or e
        else:
            active = active or e
    if active is not None:
        until = f", ważny do {active.expires.isoformat()}" if active.expires else ", bez daty wygaśnięcia"
        return Evaluation(
            f, OUTCOME_SUPPRESSED, f"wyjątek {scope} ({active.value}{until}): {active.justification}",
            _exception_info(scope, active, "active"),
        )
    ev = base()
    if expired is not None:
        note = f"wyjątek {scope} ({expired.value}) wygasł {expired.expires.isoformat()} i nie jest stosowany"
        return Evaluation(f, ev.outcome, f"{ev.reason}; {note}", _exception_info(scope, expired, "expired"))
    return ev


def _evaluate_vuln(f: Finding, policy: Policy, today: date) -> Evaluation:
    def base() -> Evaluation:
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

    return _apply_exceptions(f, policy.ignore_ids, SCOPE_VULN, _vuln_matcher(f), today, base)


def _evaluate_misconfig(f: Finding, policy: Policy, today: date) -> Evaluation:
    def base() -> Evaluation:
        if f.severity == "UNKNOWN":
            action = policy.misconfig_unknown_severity
            return Evaluation(f, _action_outcome(action), f"nieznana severity (misconfigurations.unknown_severity: {action})")
        rank = severity_rank(f.severity)
        if policy.misconfig_fail_threshold and rank >= severity_rank(policy.misconfig_fail_threshold):
            return Evaluation(f, OUTCOME_FAIL, f"severity {f.severity} >= misconfigurations.fail_threshold {policy.misconfig_fail_threshold}")
        if policy.misconfig_warn_threshold and rank >= severity_rank(policy.misconfig_warn_threshold):
            return Evaluation(f, OUTCOME_WARNING, f"severity {f.severity} >= misconfigurations.warn_threshold {policy.misconfig_warn_threshold}")
        return Evaluation(f, OUTCOME_OK, "poniżej progów polityki")

    return _apply_exceptions(f, policy.misconfig_ignore_ids, SCOPE_MISCONFIG, _misconfig_matcher(f), today, base)


def _evaluate_secret(f: Finding, policy: Policy, today: date) -> Evaluation:
    def base() -> Evaluation:
        return Evaluation(f, _action_outcome(policy.secrets_action), f"secrets.action: {policy.secrets_action}")

    return _apply_exceptions(f, policy.secrets_ignore_paths, SCOPE_SECRET, _secret_matcher(f), today, base)


def _in_image(evals: list[Evaluation], outcome: str) -> str:
    """Dopisek do powodu decyzji: ile z sekretów pochodzi ze skanu obrazu (pusty, gdy żaden)."""
    k = sum(1 for e in evals if e.finding.kind == "secret" and e.finding.scan == "image_secret" and e.outcome == outcome)
    return f", w tym w obrazie: {k}" if k else ""


def _exception_table(findings: list[Finding], policy: Policy, today: date) -> list[dict]:
    """Wszystkie wyjątki z polityki: stan (active/expired) i liczba pasujących znalezisk (bez wartości sekretów)."""
    groups = (
        (SCOPE_VULN, "id", policy.ignore_ids, "vulnerability", _vuln_matcher),
        (SCOPE_SECRET, "path", policy.secrets_ignore_paths, "secret", _secret_matcher),
        (SCOPE_MISCONFIG, "id", policy.misconfig_ignore_ids, "misconfiguration", _misconfig_matcher),
    )
    table: list[dict] = []
    for scope, key, entries, kind, matcher in groups:
        of_kind = [matcher(f) for f in findings if f.kind == kind]
        for e in entries:
            row = e.to_dict(key)
            row.update(
                scope=scope,
                state="expired" if e.is_expired(today) else "active",
                matched_findings=sum(1 for m in of_kind if m(e)),
            )
            table.append(row)
    return table


def evaluate(findings: list[Finding], policy: Policy, today: date | None = None) -> Decision:
    """Zwraca decyzję PASS/WARNING/FAIL. ERROR nigdy nie powstaje tutaj (to błąd operacyjny).

    ``today`` (data UTC) służy do oceny wygaśnięcia wyjątków; domyślnie bieżący dzień UTC. Wygasły wyjątek nie pomija
    znalezisk, a jego obecność w polityce podnosi PASS co najmniej do WARNING (nieaktualny wyjątek trzeba usunąć lub odnowić).
    """
    today = today or datetime.now(timezone.utc).date()
    evaluators = {"vulnerability": _evaluate_vuln, "secret": _evaluate_secret, "misconfiguration": _evaluate_misconfig}
    evals = [evaluators[f.kind](f, policy, today) for f in findings]
    table = _exception_table(findings, policy, today)
    decision = Decision(Status.PASS, evaluations=evals, evaluated_on=today, exceptions=table)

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
    expired = [x for x in table if x["state"] == "expired"]

    if any(e.outcome == OUTCOME_FAIL for e in evals):
        decision.status = Status.FAIL
    elif any(e.outcome == OUTCOME_WARNING for e in evals) or expired:
        decision.status = Status.WARNING
    else:
        reasons.append("Brak znalezisk naruszających politykę")
    if expired:
        listing = ", ".join(f"{x['scope']}: {x.get('id') or x.get('path')} (wygasł {x['expires']})" for x in expired)
        reasons.append(f"WARNING: wygasłe wyjątki polityki nie są stosowane ({len(expired)}): {listing}")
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
