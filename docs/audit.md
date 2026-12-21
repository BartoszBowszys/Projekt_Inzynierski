# Audyt Security Gate

Stan dokumentu: 2026-12-21. Audyt obejmuje `src/security_gate/`, `config/policy.yaml`, testy, dokumentację i GitHub Actions.

## Wyniki

| Obszar | Stan | Weryfikacja |
|---|---|---|
| Podatności | Wdrożone | Trivy skanuje obraz; parser normalizuje CVE, pakiet, wersje i severity; polityka stosuje niezależne progi. |
| Sekrety katalogu i warstw obrazu | Wdrożone | Trivy skanuje pliki; model i raporty nie przechowują wartości dopasowania; testy sprawdzają maskowanie i politykę. |
| Sekrety konfiguracji obrazu | Wdrożone w kodzie | Runner dodaje natywne `--image-config-scanners secret` Trivy 0.77.0 obok skanu plików. Test live buduje obraz z fikcyjnym sekretem w ENV i pliku; oczekuje FAIL i braku wartości w logach/raportach. |
| Misconfiguration | Wdrożone | Trivy analizuje Dockerfile; parser, polityka i raportowanie są wspólne. Fixtures zawierają Dockerfile bezpieczny i z `USER root`; test live sprawdza realne wyniki Trivy. |
| Polityki | Wdrożone | Osobne progi podatności i konfiguracji, reguła sekretów, walidacja YAML, wyjątki z uzasadnieniem i expiry. |
| Raporty | Wdrożone | JSON/HTML, digest i metadane skanów, commit SHA, SHA-256 polityki, liczniki, decyzje; HTML escapowany. Sekrety zamaskowane. |
| Błędy | Wdrożone | FAIL (polityka) i ERROR (kontrola) są rozdzielone; częściowy ERROR zachowuje wcześniejsze wyniki i status ERROR. |
| CI | Wdrożone | Workflow ma testy lokalne i live, skany, główny gate oraz upload raportów `if: always()`. Testowy job weryfikuje PASS/FAIL/ERROR i upload. |

## Weryfikacja

Lokalnie (2026-12-21): po uruchomieniu Docker Desktop `python -m pytest -q -rs` -> **287 passed, 0 skipped**. Wykonały się oba testy live: skan bezpiecznego i niebezpiecznego Dockerfile oraz skan sekretu w pliku i ENV obrazu. Jest jedno ostrzeżenie deprecacyjne z wtyczki `anyio`/pytest, niezwiązane z kodem projektu.

Live acceptance w CI uruchamia się po zainstalowaniu Trivy. Obejmuje:

- dwa rzeczywiste skany Dockerfile przez Trivy: bezpieczny ma przejść politykę, a `USER root` ma dać HIGH/FAIL;
- obraz zbudowany z `FROM scratch`, z syntetycznym tokenem w pliku i ENV; oba wystąpienia muszą zostać znalezione, spowodować FAIL i nie wystąpić jawnie w konsoli ani raportach;
- odrębne fixture PASS, FAIL, ERROR oraz upload raportu po każdym wyniku.

## Role komponentów

- **Trivy**: skanowanie podatności, sekretów w plikach/konfiguracji obrazu oraz misconfiguration.
- **Python**: walidacja i normalizacja JSON, polityki, wyjątki, statusy, redakcja i raporty.
- **GitHub Actions**: budowa, uruchomienie skanów i testów, blokada kroku gate i zachowanie artefaktów.

CVSS jest standardem punktowej oceny podatności. Aplikacja nie liczy CVSS. Odczytuje severity z Trivy i porównuje go z progami YAML.

## Ograniczenia

- Wykrywanie sekretów zależy od reguł Trivy i może mieć false positive/negative; testy fikcyjne potwierdzają przepływ i redakcję, nie kompletność bazy reguł.
- Parser obsługuje `SchemaVersion: 2` raportu Trivy.
- Trivy skanuje statyczny obraz i pliki konfiguracji. System nie monitoruje działających kontenerów ani hosta.
- Zawartość bazy podatności Trivy zmienia się; wynik live może się zmieniać bez zmian kodu.
- Nie skanujemy wartości runtime wstrzykniętych do kontenera po uruchomieniu. Trivy sprawdza konfigurację obrazu (np. zapisane ENV), nie sekrety podane dopiero przez runtime.

Scenariusz PASS w jobie `report-upload-after-fail` jest deterministyczny i korzysta z czterech syntetycznych raportów: podatności obrazu, sekretów katalogu, sekretów obrazu oraz misconfiguration. Potwierdza wspólne przetwarzanie i raportowanie wszystkich skanów. Nie zastępuje live skanu obrazu; wyniki Trivy na żywo zależą od jego wersji i baz.

Dokumentacja do rozdziału technicznego pracy znajduje się w [docs/technical-design.md](technical-design.md), a wyniki walidacji w [docs/final-validation-report.md](final-validation-report.md).
