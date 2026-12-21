"""Interfejs wiersza poleceń.

Kody wyjścia (deterministyczne):
  0   PASS (oraz WARNING, jeśli ci.fail_on_warning: false - domyślnie)
  1   FAIL (naruszenie polityki)
  2   błędne argumenty CLI (argparse), np. brak celu skanu
  3   ERROR - błąd operacyjny (Trivy, brak/niepoprawny JSON, polityka, zapis raportu)
  10  WARNING przy ci.fail_on_warning: true
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .errors import GateError
from .models import ScanResult, Status
from .parser import load_config_report, load_image_report, load_image_secret_report, load_source_report
from .policy import EXIT_ERROR, Decision, Policy, evaluate, exit_code_for, load_policy
from .reports import build_report, write_reports
from .trivy import DEFAULT_TIMEOUT, scan_config, scan_image, scan_image_secrets, scan_source

DEFAULT_POLICY = "config/policy.yaml"
_CONSOLE_LIMIT = 15


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="security-gate", description="Bramka bezpieczeństwa kontenera oparta o Trivy.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="uruchom skany, oceń politykę i zapisz raporty")
    img = s.add_mutually_exclusive_group()
    img.add_argument("--image", help="nazwa obrazu do skanu podatności (trivy image)")
    img.add_argument("--image-report", metavar="PLIK", help="gotowy raport JSON `trivy image` (bez uruchamiania Trivy)")
    isec = s.add_mutually_exclusive_group()
    isec.add_argument("--image-secrets", metavar="OBRAZ", help="nazwa obrazu do skanu sekretów w obrazie (trivy image --scanners secret)")
    isec.add_argument("--image-secrets-report", metavar="PLIK", help="gotowy raport JSON `trivy image --scanners secret` (bez uruchamiania Trivy)")
    src = s.add_mutually_exclusive_group()
    src.add_argument("--source", metavar="KATALOG", help="katalog do skanu sekretów (trivy fs)")
    src.add_argument("--source-report", metavar="PLIK", help="gotowy raport JSON `trivy fs` (bez uruchamiania Trivy)")
    cfg = s.add_mutually_exclusive_group()
    cfg.add_argument("--misconfig", metavar="KATALOG", help="katalog do skanu błędów konfiguracji, np. Dockerfile (trivy fs --scanners misconfig)")
    cfg.add_argument("--misconfig-report", metavar="PLIK", help="gotowy raport JSON skanu konfiguracji Trivy (bez uruchamiania Trivy)")
    s.add_argument("--policy", default=DEFAULT_POLICY, help=f"plik polityki YAML (domyślnie {DEFAULT_POLICY})")
    s.add_argument("--output-dir", default="reports", help="katalog na raporty JSON i HTML (domyślnie ./reports)")
    s.add_argument("--trivy-path", default="trivy", help="ścieżka do binarki Trivy")
    s.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="limit czasu pojedynczego skanu w sekundach")
    return p


def _print_summary(report: dict, json_path: Path | None, html_path: Path | None) -> None:
    print(f"Status: {report['status']} (kod wyjścia {report['exit_code']})")
    if report["error"]:
        print(f"Błąd operacyjny: {report['error']}")
    for reason in report["reasons"]:
        print(f"  - {reason}")
    if report["counts"]:
        kinds = ["vulnerabilities", "secrets"]
        if any(s["scan"] == "config" for s in report["scans"]):
            kinds.append("misconfigurations")
        for kind in kinds:
            c = report["counts"][kind]
            print(f"  {kind}: razem {c['total']}, FAIL {c['fail']}, WARNING {c['warning']}, pominięte {c['suppressed']}")
    shown = [f for f in report["findings"] if f["policy_outcome"] in ("FAIL", "WARNING")]
    for f in shown[:_CONSOLE_LIMIT]:
        if f["kind"] == "vulnerability":
            where = f"{f['package']} {f['installed_version']}"
        else:  # sekret / błąd konfiguracji: tylko plik i linia
            where = f["target"] if f["start_line"] is None else f"{f['target']}:{f['start_line']}"
            if f["scan"] == "image_secret":
                where = f"(obraz) {where}"
        print(f"  [{f['policy_outcome']}] {f['severity']} {f['id']} {where}")
    if len(shown) > _CONSOLE_LIMIT:
        print(f"  ... oraz {len(shown) - _CONSOLE_LIMIT} kolejnych (zob. raport)")
    if json_path and html_path:
        print(f"Raporty: {json_path} ; {html_path}")


def run_scan(args: argparse.Namespace) -> int:
    scans: list[ScanResult] = []
    policy: Policy | None = None
    decision: Decision | None = None
    error: str | None = None
    scan_complete = False
    try:
        policy = load_policy(args.policy)
        if args.image:
            scans.append(scan_image(args.image, args.trivy_path, args.timeout))
        elif args.image_report:
            scans.append(load_image_report(args.image_report))
        if args.image_secrets:
            scans.append(scan_image_secrets(args.image_secrets, args.trivy_path, args.timeout))
        elif args.image_secrets_report:
            scans.append(load_image_secret_report(args.image_secrets_report))
        if args.source:
            scans.append(scan_source(args.source, args.trivy_path, args.timeout))
        elif args.source_report:
            scans.append(load_source_report(args.source_report))
        if args.misconfig:
            scans.append(scan_config(args.misconfig, args.trivy_path, args.timeout))
        elif args.misconfig_report:
            scans.append(load_config_report(args.misconfig_report))
        # Połączenie dopiero po sparsowaniu niezależnych skanów.
        scan_complete = True
        decision = evaluate([f for s in scans for f in s.findings], policy)
    except GateError as exc:
        error = str(exc)
    except Exception as exc:  # noqa: BLE001 - nieoczekiwany błąd nie może dać PASS; bez treści wyjątku (może zawierać dane)
        error = f"Nieoczekiwany błąd wewnętrzny ({type(exc).__name__})"

    if error is not None and policy is not None and scans and decision is None:
        try:
            decision = evaluate([f for s in scans for f in s.findings], policy)
        except Exception:  # noqa: BLE001 - preserve the original operational error
            decision = None

    report = build_report(scans, policy, decision, error, scan_complete=scan_complete)
    json_path = html_path = None
    try:
        json_path, html_path = write_reports(report, args.output_dir)
    except GateError as exc:
        if error is None:
            report = build_report(scans, policy, decision, str(exc), scan_complete=scan_complete)
        print(f"Błąd operacyjny: {exc}", file=sys.stderr)
        _print_summary(report, None, None)
        return EXIT_ERROR
    _print_summary(report, json_path, html_path)
    return exit_code_for(Status(report["status"]), policy)


def _configure_stdio() -> None:
    """Polskie komunikaty: wymuś UTF-8 (z zastępowaniem), by nie wywrócić się na stronach kodowych Windows."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError, ValueError):
            pass


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        if not (
            args.image or args.image_report or args.image_secrets or args.image_secrets_report
            or args.source or args.source_report or args.misconfig or args.misconfig_report
        ):
            parser.error(
                "podaj co najmniej jeden cel: --image/--image-report, --image-secrets/--image-secrets-report, "
                "--source/--source-report i/lub --misconfig/--misconfig-report"
            )
        _configure_stdio()
        return run_scan(args)
    return EXIT_ERROR  # nieosiągalne: subparser jest wymagany


if __name__ == "__main__":
    sys.exit(main())
