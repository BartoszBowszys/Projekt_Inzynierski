# Audyt Security Gate

Stan audytu: 2026-12-21. Przegląd obejmuje kod skanerów i parserów, testy, raporty lokalne oraz konfigurację GitHub Actions. Nie zmieniano progów polityki ani architektury.

## Wyniki audytu

| Obszar | Stan | Dowód / ograniczenie |
|---|---|---|
| Podatności | Działa | Trivy 0.77.0 skanuje obraz, a Python normalizuje CVE, pakiety, wersje i severity oraz stosuje YAML. |
| Sekrety w źródłach | Działa | Trivy skanuje katalog. Parser nie odczytuje pól `Match` ani `Code`; model i raporty przechowują regułę, ścieżkę i linię, a wartość ma stałe `[REDACTED]`. |
| Sekrety w plikach warstw obrazu | Działa | Osobny skan `trivy image --scanners secret`; potwierdzone wcześniej testem integracyjnym na obrazie `FROM scratch` z fikcyjną wartością. |
| Sekrety w konfiguracji obrazu | Działa dla konfiguracji zapisanej w obrazie | Uruchamiane jest `--image-config-scanners secret`. Wartość ENV obrazu była wcześniej potwierdzona testem integracyjnym. Nie obejmuje zmiennych wstrzykniętych dopiero przy uruchomieniu kontenera. |
| Misconfiguration | Działa | Trivy analizuje pliki, m.in. Dockerfile. Wyniki trafiają do wspólnego modelu, YAML i raportów. |
| Polityki | Działają | Osobne progi podatności i misconfiguration, reguła sekretów, walidacja YAML oraz wyjątki z uzasadnieniem i wygaśnięciem. |
| Statusy | Działają | PASS/WARNING/FAIL dotyczą wyniku polityki; ERROR oznacza nieudaną lub niepełną kontrolę. Awaria Trivy i błędne raporty nie dają PASS. |
| Raporty | Działają | JSON i HTML, escapowanie HTML, metadane skanów, reguły i liczniki. Raporty są zapisywane po FAIL/ERROR, jeśli ich zapis jest możliwy. |
| GitHub Actions | Konfiguracja zachowuje raport po wyniku gate | Upload wskazuje `reports/` i ma `if: always()`. Surowe pliki JSON Trivy nie są ścieżką artefaktu. Pobrano artefakty najnowszego runu `main` `50820272019` i PR #4 `50817500959`; przeszukano 16 plików, bez markerów testowych. Późniejsze przebiegi `main` (np. `50831901329`, PR #6) wykonały bramkę z wynikiem FAIL polityki dla `demo-app` (oczekiwane), przy zielonych testach i jobie kontrolnym. |

## Audyt przepływu sekretów

### Dane usuwane lub maskowane

- Parser sekretów odczytuje identyfikator reguły, kategorię, severity, tytuł, lokalizację i linie. Nie odczytuje `Match`, `Code` ani warstwy obrazu.
- Wspólny model `Finding` nie ma pola na dopasowaną wartość. `to_dict()` ustawia `value` na `[REDACTED]`.
- Raporty JSON/HTML i podsumowanie konsoli używają wyłącznie znormalizowanych danych. Testy integracyjne sprawdzają, że fikcyjna wartość nie trafia do raportów ani konsoli.
- Komunikat błędu Trivy nie zawiera już `stderr`. Końcówka diagnostyki mogła zawierać kontekst ze skanowanych plików, dlatego została usunięta dla wszystkich rodzajów skanów. Test regresyjny sprawdza, że marker z `stderr` nie trafia do wyjątku.
- Surowy JSON Trivy jest zapisywany w `TemporaryDirectory`, parsowany w tym bloku i usuwany przy jego normalnym zakończeniu. Nowy test weryfikuje usunięcie pliku i katalogu po parsowaniu oraz brak wartości w modelu.
- Workflow publikuje `reports/`, nie katalog tymczasowy Trivy.

### Wynik sprawdzenia lokalnych plików

Przeszukano 19 plików z katalogów `reports-*` i `trivy-raw-check.json` pod kątem używanych markerów testowych. Nie znaleziono żadnego z tych markerów. W systemowym katalogu tymczasowym pozostał jeden pusty katalog o nazwie `security-gate-run-8`; nie zawiera plików. Nie został usunięty, bo nie ma potrzeby kasować zastanego katalogu użytkownika. ACL katalogu temp ogranicza dostęp do bieżącego konta, SYSTEM i administratorów.

Fikcyjne wartości są celowo obecne w testowych fixture’ach i testach źródłowych — są to dane demonstracyjne, nie poświadczenia. Nie są kopiowane do wygenerowanych raportów. Artefakty z runów `50820272019` (push do `main`) i `50817500959` (PR #4) pobrano do katalogu tymczasowego. Zawierały zestawy `security-gate-reports` oraz kontrolowane PASS/FAIL/ERROR. Przeszukano łącznie 16 plików; markerów nie znaleziono. Katalog pobrania usunięto po sprawdzeniu. Workflow nie wskazuje surowych JSON Trivy jako artefaktów.

### Ograniczenie dotyczące przerwania procesu

Katalog tymczasowy jest sprzątany przy prawidłowym zakończeniu i przy obsłużonych wyjątkach. Nagłe przerwanie procesu lub awaria systemu mogą pozostawić plik w katalogu tymczasowym systemu operacyjnego. Dlatego nie należy traktować surowych plików tymczasowych jako artefaktów, a katalog temp powinien być dostępny wyłącznie dla konta uruchamiającego skan. Nie ma gwarancji usunięcia przy odcięciu zasilania.

## Rzeczywisty skan PASS

2026-12-21 zbudowano lokalnie minimalny obraz `security-gate-safe-pass:local` z `FROM scratch`, jednym tekstowym plikiem i `USER 65532:65532`. Uruchomiono pełną komendę Security Gate obejmującą podatności, sekrety obrazu (warstwy i konfiguracja), sekrety źródła i misconfiguration.

- Trivy: `0.77.0`.
- Digest lokalnego obrazu: `sha256:45fbbca3764e2246185758f0c23e802b2b63e7fd3b82a69a59ae7ffa47f203a7`.
- Wynik: **PASS**, kod wyjścia `0`.
- Podatności: `0`; sekrety: `0`; misconfiguration: `1 × LOW` (`DS-0026`, brak `HEALTHCHECK`), nieblokujące według bieżącej polityki.
- SHA-256 polityki: `66082f91dfed6daf4b94325b9a68828c88917625c11a538d04f5de26fcdb3084`.
- Commit SHA w raporcie lokalnym: brak, ponieważ skan nie był uruchomiony z `GITHUB_SHA` ani inną konfiguracją CI.
- Raporty: `reports-safe-live-final/security-gate-report.json` i `.html`.

To rzeczywisty wynik pełnego skanu obrazu w chwili wykonania, nie gwarancja, że obraz pozostanie wolny od podatności. Fixture PASS nadal jest osobnym, deterministycznym testem parsera i silnika polityk.

## Testy

- `python -m pytest -q -rs`: **333 passed, 0 skipped**, jedno ostrzeżenie deprecacyjne z wtyczki `anyio`/pytest (320 w stanie scalonym w PR #6, w tym 22 testy akceptacyjne; +2 testy `vulnerable-deps`, +11 testów skryptów pomiarowych).
- `python -m pytest -m live -q -rs`: **7 passed, 326 deselected**, to samo ostrzeżenie.
- Dodano `tests/test_acceptance_requirements.py` (22 przypadki, tylko dane syntetyczne, bez zmian w kodzie produkcyjnym i polityce): osobne scenariusze WARNING (podatność, misconfiguration, sekret z `action: warn`, ścisłe `fail_on_warning`); FAIL dla sekretu ze źródeł i obrazu z fałszywą wartością generowaną w czasie testu i dowodem jej braku w JSON, HTML, plikach wyjściowych, stdout/stderr, logach (`caplog`) oraz w osobnym procesie; FAIL dla misconfiguration HIGH i CRITICAL (osobne raporty z jednym znaleziskiem, MEDIUM jako kontrola); escapowanie `<script>alert(1)</script>` w tytułach, ścieżkach, nazwie artefaktu i uzasadnieniu wyjątku, sprawdzane parserem HTML (brak elementu `script` i atrybutów `on*`; JavaScript nie jest wykonywany); wyjątki z `justification` i `expires` przez CLI (aktywny, wygasły, bez daty, dopasowanie tylko wskazanej reguły, wyjątek ścieżki sekretu, niepoprawne wpisy w trzech zakresach polityki dają ERROR). Skuteczność testów sprawdzono lokalnie tymczasowymi mutacjami w pamięci (wyłączone escapowanie, wyciek wartości, wyciek do logu, wymuszony kod wyjścia 0): testy się wtedy wywalały.
- Dodatkowy test potwierdza sprzątanie surowego JSON z fikcyjnym sekretem. Test błędu procesu potwierdza, że treść `stderr` nie jest dołączana do wyjątku.

## Cztery aplikacje scenariuszowe

| Aplikacja | Oczekiwany wynik | Weryfikacja |
|---|---|---|
| `examples/safe-pass` | PASS | Rzeczywisty Trivy + Docker; pełny skan zakończony PASS. |
| `warning-app` | WARNING | Deterministyczny raport Trivy z fikcyjnymi CVE; obraz `scratch` live sam daje PASS. |
| `vulnerable-fail` | FAIL | Deterministyczny raport Trivy z fikcyjnymi HIGH/CRITICAL CVE; obraz `scratch` live sam daje PASS. |
| `secret-fail` | FAIL | Fikcyjna wartość generowana tylko w katalogu tymczasowym; live Trivy wykrywa ją, a test sprawdza brak wycieku do raportów i konsoli. |

WARNING i FAIL podatności są demonstracją polityki i przepływu raportu na fixture’ach. Nie są dowodem wykrycia rzeczywistych CVE przez Trivy.

## Znane ograniczenia

- Wykrywanie sekretów i misconfiguration zależy od reguł Trivy i może mieć fałszywe alarmy lub przeoczenia.
- Parser przyjmuje `SchemaVersion: 2` raportu Trivy.
- Wyniki podatności zależą od aktualnej bazy Trivy i obrazu; pojedynczy PASS jest migawką.
- System nie monitoruje działających kontenerów, hosta ani sekretów wstrzykniętych do kontenera dopiero przy uruchomieniu.
- Zawartość artefaktów Actions sprawdzono dla przebiegów `50820272019` i `50817500959` (patrz wyżej) oraz pod kątem metryk (liczniki, status) dla `50831901329` i `50707421977`; pozostałych przebiegów nie przeszukiwano pod kątem markerów.

Opis architektury znajduje się w [docs/technical-design.md](technical-design.md), migawka końcowej walidacji (w tym skan live demo-app: 219 podatności, 56 HIGH, kod 1) w [docs/final-validation-report.md](final-validation-report.md), metryki scenariuszy w [docs/evaluation-metrics.md](evaluation-metrics.md), a protokół pomiaru czasu CI w [docs/ci-timing-research.md](ci-timing-research.md).
