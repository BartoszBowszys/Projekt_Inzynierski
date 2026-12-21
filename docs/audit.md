# Audyt Security Gate

Stan audytu: 2026-12-21. Zakres obejmuje implementację w `src/security_gate/`, konfigurację `config/policy.yaml`, testy w `tests/`, dokumentację i workflow GitHub Actions.

## Wyniki według obszarów

| Obszar | Stan | Weryfikacja |
|---|---|---|
| Podatności obrazu | Gotowe | Trivy JSON → normalizacja → niezależne progi polityki; testy PASS, WARNING i FAIL na syntetycznych raportach. |
| Sekrety źródła i obrazu | Gotowe | Osobne skany; pola z wartością sekretu nie są odczytywane, raport używa `[REDACTED]`; powtórzenia w skanie obrazu są scalane. Testy używają wyłącznie fikcyjnych danych. |
| Błędy konfiguracji | Gotowe | Trivy misconfiguration → własny parser i progi polityki; raport ma osobną kategorię. Testy PASS/WARNING/FAIL/ERROR; workflow skanuje przykładowy Dockerfile. |
| Polityka YAML | Gotowe | Walidacja typów, progów, kluczy i wyjątków; wyjątki wymagają uzasadnienia i mogą wygasać. Zmiana YAML zmienia decyzję bez zmiany kodu. |
| Raporty | Gotowe | JSON i HTML zawierają status, liczniki, wyniki polityki, metadane skanów, commit SHA oraz SHA-256 polityki. Dane w HTML są escapowane. |
| Obsługa błędów | Gotowe | FAIL i ERROR mają odrębne statusy i kody. ERROR nie zmienia się w PASS. Częściowy ERROR zachowuje wyniki ukończonych skanów i oznacza raport `scan_completeness: partial`. |
| GitHub Actions | Gotowe | Kolejność: instalacja → testy → Trivy → build → skany → upload. Upload ma `if: always()`. Osobny job sprawdza upload po kontrolowanym FAIL i ERROR. |

## Sprawdzone scenariusze

Testy lokalne: `python -m pytest -q` — **283 passed**. Pozostało jedno ostrzeżenie deprecacyjne z wtyczki `anyio`/pytest, niezwiązane z projektem.

Przypadki PASS, WARNING, FAIL, wykrytego sekretu, misconfiguration, błędnego YAML/JSON, awarii Trivy, zmiany polityki, raportu po FAIL oraz częściowego ERROR są pokryte testami opartymi o fikcyjne raporty i atrapy procesów.

Workflow run dla commita `3963c09`:
[GitHub Actions run 50703788292](https://github.com/BartoszBowszys/Projekt_Inzynierski/actions/runs/50703788292)

- Job `report-upload-after-fail` przeszedł. W runie powstały artefakty `security-gate-fail-test-report` i `security-gate-error-test-report`.
- Główny job `gate` zakończył się FAIL zgodnie z polityką: skan obrazu demo zgłosił podatności HIGH. W tym samym runie zapisano też `security-gate-reports`.
- Czerwony główny gate nie jest błędem testu uploadu ani błędem operacyjnym skanera. To wynik kontroli podatności. Workflow nie ukrywa go globalnym `continue-on-error`.

## Ograniczenia i decyzje do świadomego utrzymania

- Skan sekretów obrazu obejmuje pliki w warstwach obrazu; nie analizuje wartości konfiguracji obrazu, np. `ENV`.
- Parser Trivy obsługuje `SchemaVersion: 2`.
- Rzeczywista liczba podatności może zmieniać się wraz z bazą Trivy. Obraz demo może więc dawać FAIL mimo niezmienionego kodu. Nie należy traktować tego jako awarii samego Security Gate.
- Jeśli czerwony check blokuje scalanie PR, trzeba zdecydować o modelu CI dla podatnego obrazu demo. Nie należy omijać polityki przez globalne `continue-on-error` ani dodawać wyjątków bez uzasadnienia i terminu przeglądu.

## Moduły

- `trivy.py` uruchamia skany i raportuje błędy operacyjne.
- `parser.py` waliduje raporty Trivy i tworzy ujednolicone znaleziska.
- `policy.py` waliduje YAML, oblicza SHA-256 źródłowej polityki i ocenia znaleziska.
- `cli.py` koordynuje skany, zachowuje ukończone wyniki po częściowym błędzie i ustala kod wyjścia.
- `reports.py` buduje bezpieczne raporty JSON/HTML.
