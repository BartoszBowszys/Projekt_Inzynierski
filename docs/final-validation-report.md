# Security Gate — końcowy raport walidacji

Data walidacji: **2026-12-21**. Raport opisuje wyniki lokalne oraz przebiegi GitHub Actions dla kodu scalonego do `main` (PR #1–#7), w tym materiały badawcze opisane w sekcji „Materiały dodane po PR #6” (scalone w PR #7). Wyniki na żywo są migawką zależną od obrazu i bazy Trivy.

## Zakres i wersje

- Stan kodu: `main` po scaleniu PR #7 — commit `f282faa3943fee09d073a92843d902925696ede1` (głowa PR #7: `feef3c4`). Poprawki opisane poniżej w „Zmiany wprowadzone podczas audytu” są scalone (PR #4–#6), a materiały badawcze — w PR #7.
- Trivy: `0.77.0`.
- Docker Engine: `29.0.1`.
- Python: `3.13`.
- Polityka: `config/policy.yaml`. Skrót SHA-256 liczy się z bajtów pliku, więc zależy od końców linii: lokalna kopia z CRLF (Windows, `core.autocrlf=true`) daje `66082f91dfed6daf4b94325b9a68828c88917625c11a538d04f5de26fcdb3084`, a zawartość z LF (jak w repozytorium i na runnerze CI) — `47503a21e69bc719941f4267d6446e360befb52d150991deb3aeeb8933d5f94f`. Treść polityki jest ta sama; różnią się tylko znaki końca linii.

## Zmiany wprowadzone podczas audytu (scalone: commity `e5bfaed`, `89aa02d`, `f03d834`)

1. Usunięto diagnostykę `stderr` Trivy z komunikatów błędów dla wszystkich skanów. `stderr` może zawierać kontekst pochodzący z analizowanych plików.
2. Dodano test regresyjny potwierdzający usunięcie surowego JSON Trivy i katalogu tymczasowego po sparsowaniu oraz brak wartości fikcyjnej w modelu.
3. Rozszerzono test błędu procesu, aby potwierdzał brak markera z `stderr` w wyjątku.
4. Dodano `examples/safe-pass/` jako minimalny obraz do rzeczywistej demonstracji PASS.
5. Dodano `tests/test_acceptance_requirements.py` (22 przypadki, tylko dane syntetyczne, bez zmian w kodzie produkcyjnym i polityce): osobne scenariusze WARNING (podatność, misconfiguration, sekret z `action: warn`, ścisłe `fail_on_warning`); FAIL dla sekretu ze źródeł i obrazu z fałszywą wartością generowaną w czasie testu i dowodem jej braku w JSON, HTML, plikach wyjściowych, stdout/stderr, logach (`caplog`) oraz w osobnym procesie; FAIL dla misconfiguration HIGH i CRITICAL (osobne raporty z jednym znaleziskiem, MEDIUM jako kontrola); escapowanie `<script>alert(1)</script>` w tytułach, ścieżkach, nazwie artefaktu i uzasadnieniu wyjątku, sprawdzane parserem HTML (brak elementu `script` i atrybutów `on*`; JavaScript nie jest wykonywany); wyjątki z `justification` i `expires` przez CLI (aktywny, wygasły, bez daty, dopasowanie tylko wskazanej reguły, wyjątek ścieżki sekretu, niepoprawne wpisy w trzech zakresach polityki dają ERROR). Skuteczność testów sprawdzono lokalnie tymczasowymi mutacjami w pamięci (wyłączone escapowanie, wyciek wartości, wyciek do logu, wymuszony kod wyjścia 0): testy się wtedy wywalały.

## Wyniki testów

| Polecenie | Wynik |
|---|---|
| `python -m pytest -q -rs` | **333 passed, 0 skipped**, 1 ostrzeżenie deprecacyjne z wtyczki `anyio`/pytest. Rozbicie: 320 (stan scalony w PR #6, w tym 22 akceptacyjne) + 2 testy izolacji/`live` scenariusza `vulnerable-deps` + 11 testów skryptów pomiarowych (`tests/test_measurement_scripts.py`) |
| `python -m pytest -m live -q -rs` | **7 passed, 326 deselected**, 1 ostrzeżenie tej samej wtyczki (przed dodaniem `vulnerable-deps`: 6 passed, 314 deselected) |
| `python -m pytest tests/test_acceptance_requirements.py -q` | **22 passed**, 1 ostrzeżenie tej samej wtyczki |
| `python -m pytest tests/test_trivy_runner.py -q` | **19 passed**, 1 ostrzeżenie tej samej wtyczki |

Testy live wymagały działającego Docker daemon i Trivy (oba spełnione lokalnie); test `vulnerable-deps` dodatkowo wymaga sieci (pobranie obrazu bazowego i pakietu z PyPI) i przy nieudanej budowie jest pomijany z komunikatem. W CI (`gate`, krok „Testy integracyjne z Trivy i Dockerem”) testy live przechodziły w przebiegach opisanych niżej — dla stanu sprzed dodania `vulnerable-deps`.

## Rzeczywisty scenariusz PASS

Zbudowano `security-gate-safe-pass:local` z `examples/safe-pass/` i wykonano jedną komendą cztery rzeczywiste skany: podatności obrazu, sekrety obrazu (warstwy i konfiguracja), sekrety katalogu źródłowego i misconfiguration.

- Komenda: `python -m security_gate scan --image security-gate-safe-pass:local --image-secrets security-gate-safe-pass:local --source examples/safe-pass --misconfig examples/safe-pass --policy config/policy.yaml --output-dir reports-safe-live-final`
- Wynik: **PASS**, kod wyjścia `0`.
- Podatności: **0**.
- Sekrety: **0**.
- Misconfiguration: **1 × LOW**, `DS-0026` („No HEALTHCHECK defined”), nieblokujące przy obecnej polityce.
- Image ID / lokalny digest: `sha256:45fbbca3764e2246185758f0c23e802b2b63e7fd3b82a69a59ae7ffa47f203a7`.
- Raporty: `reports-safe-live-final/security-gate-report.json` i `reports-safe-live-final/security-gate-report.html`.
- `commit_sha` raportu ma wartość `null`, ponieważ skan lokalny nie był uruchomiony w kontekście GitHub Actions. Raport zawiera digest obrazu, wersje skanów, znaczniki czasu i SHA-256 polityki.

PASS oznacza brak znalezisk blokujących według użytej polityki w chwili skanu; nie jest gwarancją stałego braku podatności.

## Audyt wycieku sekretów

Sprawdzone zostały następujące ścieżki danych:

- **Surowy JSON Trivy:** zawiera pola `Match`/`Code` na wypadek wykrycia sekretu, więc nie jest bezpiecznym artefaktem. Runner zapisuje go w `TemporaryDirectory`, parsuje wewnątrz tego bloku i usuwa po zakończeniu. Test regresyjny utworzył raport z fikcyjną wartością, sprawdził jej obecność wyłącznie w surowym pliku w czasie parsowania, a następnie potwierdził usunięcie pliku i katalogu. Znormalizowany model nie zawiera wartości.
- **Raporty aplikacji JSON/HTML:** zawierają identyfikator reguły, kategorię, severity, ścieżkę i linię; wartość sekretu jest zastąpiona `[REDACTED]`. Testy parserów, raportów i skanów live sprawdzają, że marker nie występuje w serializacji.
- **stdout/stderr i wyjątki:** test integracyjny sprawdza konsolę po skanie obrazu z syntetycznym sekretem. Test runnera wprowadza marker do `stderr` awarii Trivy; komunikat wyjątku go nie zawiera. Obecnie diagnostyka `stderr` jest pomijana dla wszystkich skanów.
- **Pliki tymczasowe:** w sprawdzeniu katalogów `reports-*` i `trivy-raw-check.json` przeszukano łącznie 19 lokalnych plików pod kątem używanych markerów testowych; wyniki: 0 wystąpień. W katalogu temp zastano jeden pusty katalog `security-gate-run-8`, bez plików; pozostawiono go bez zmian. ACL katalogu temp ogranicza dostęp do bieżącego konta, SYSTEM i administratorów.
- **Artefakty GitHub Actions:** pobrano artefakty z runu `main` `50820272019` i runu PR #4 `50817500959`. Łącznie 16 plików, bez wystąpień markerów testowych. Obejmowały `security-gate-reports` oraz kontrolowane raporty PASS/FAIL/ERROR. Workflow uploaduje `reports/`, nie katalogi tymczasowe Trivy. Katalog tymczasowy po audycie usunięto.

Wartości w fixture’ach i testach są celowo fikcyjne. Nie ujawniamy ich w tym raporcie. Katalog tymczasowy jest sprzątany przy normalnym zakończeniu i obsłużonych wyjątkach; nagłe przerwanie procesu lub awaria systemu mogą pozostawić plik w temp. Dostęp do systemowego katalogu tymczasowego powinno mieć wyłącznie konto wykonujące skan.

## Scenariusze działania

| Scenariusz | Potwierdzony rezultat |
|---|---|
| PASS na fixture’ach | Potwierdzony jako deterministyczny test polityki i raportowania; nie zastępuje skanu live. |
| PASS rzeczywistego obrazu | Potwierdzony w tym raporcie dla `security-gate-safe-pass:local`. |
| WARNING z `warning-app` | Potwierdzony na fixture MEDIUM; skan live obrazu `scratch` daje PASS. |
| FAIL podatności z `vulnerable-fail` | Potwierdzony na fixture HIGH/CRITICAL; skan live obrazu `scratch` daje PASS. |
| FAIL sekretu z `secret-fail` | Potwierdzony live przez Trivy 0.77.0 na fikcyjnym tokenie generowanym w czasie testu. |
| FAIL podatności | Potwierdzony wcześniej dla obrazu demo i testowych raportów; polityka blokuje HIGH/CRITICAL zgodnie z progami. |
| FAIL sekretu w obrazie (plik + ENV) | Potwierdzony wcześniej testem integracyjnym z Trivy i Dockerem na fikcyjnej wartości; wartość nie trafia do raportu ani konsoli. |
| ERROR | Potwierdzony testami awarii Trivy, błędnego JSON/YAML i niekompletnej kontroli. ERROR nie daje PASS; wcześniejsze wyniki są zachowywane w raporcie częściowym, gdy da się go zapisać. |
| Upload po FAIL/ERROR | Job `report-upload-after-fail` w przebiegach `main` (np. `50831901329`) kończy się sukcesem: kontrolowane PASS, FAIL i ERROR z uploadem artefaktów (np. artifact ID `17452200198` dla PASS). Upload w jobie `gate` (`if: always()`) wykonał się mimo czerwonej bramki. |
| FAIL podatnej zależności Pythona (`vulnerable-deps`) | Potwierdzony live: Trivy 0.77.0 zgłasza 13 podatności przypiętego `urllib3==1.24.1` (7 HIGH, 6 MEDIUM), FAIL, kod 1 (szczegóły niżej). |
| Misconfiguration (PASS/WARNING/FAIL/ERROR) | Fixture (`trivy_config_*.json`) oraz live (Dockerfile bezpieczny PASS, `USER root` → `DS-0002` FAIL); `DS-0026` LOW w Dockerfile demo nieblokujące. Zestawienie: [evaluation-metrics.md](evaluation-metrics.md). |

## Stan repozytorium i CI (2026-12-21)

Wszystkie pull requesty #1–#7 są scalone do `main` (ostatni: #7, commit `f282faa`, 15:43:03 UTC). Przebiegi workflow `security-gate` dla scaleń (zdarzenie `push` na `main`):

| PR | Commit na `main` | Przebieg | Start (UTC) | Wynik przebiegu | Job `report-upload-after-fail` | Job `gate` |
|---|---|---|---|---|---|---|
| #3 | `176ac4c` | `50812560565` | 13:35:45 | failure | success | failure — krok „Bramka bezpieczeństwa” (FAIL polityki) |
| #4 | `297cc4a` | `50820272019` | 14:17:30 | failure | success | failure — jw. |
| #5 | `7a65ed2` | `50828070259` | 14:57:53 | failure | success | failure — jw. |
| #6 | `fe5d7e7` | `50831901329` | 15:16:44 | failure | success | failure — jw. |
| #7 | `f282faa` | `50837177267` | 15:43:08 | failure | success | failure — jw. |

(Dla wszystkich czterech przebiegów log kroku „Bramka bezpieczeństwa” zawiera `Status: FAIL (kod wyjścia 1)` i `vulnerabilities: razem 219, FAIL 56, WARNING 94`.) Czerwony wynik `main` jest **oczekiwanym działaniem polityki**, nie awarią CI — wyjaśnienie niżej. W przebiegu `50831901329` pozostałe kroki jobu `gate` (instalacja, testy jednostkowe, instalacja Trivy, testy live, budowa obrazu, upload raportów) zakończyły się sukcesem.

## Skan na żywo obrazu demo-app w CI

Źródło: job `gate`, krok „Bramka bezpieczeństwa”, przebieg [`50831901329`](https://github.com/BartoszBowszys/Projekt_Inzynierski/actions/runs/50831901329) (push na `main`, commit `fe5d7e7`, 2026-12-21, krok zakończony 15:17:31 UTC). Dane pochodzą z logu przebiegu i z pobranego artefaktu `security-gate-reports` (`security-gate-report.json`).

- Polecenie: `python -m security_gate scan --image demo-app:ci --image-secrets demo-app:ci --source examples/demo-app --misconfig examples/demo-app --policy config/policy.yaml --output-dir reports`.
- Cel: obraz `demo-app:ci` zbudowany z `examples/demo-app/Dockerfile` (`python:3.13-slim`, Debian 13.8, `image_id` `sha256:15a43d69f3dc3875efd5d3ee1cc90b4b3ba9bb979bfab960c871ab410beeb0c7`), Trivy `0.77.0`, raport Trivy z 15:17:30 UTC. `provenance.commit_sha` = `fe5d7e7fd18f9f278127dbd05d4775baa51e0c71`, `scan_completeness: complete`.
- Wynik: **FAIL, kod wyjścia 1**. Podatności: **219** (HIGH **56**, CRITICAL 0, MEDIUM 74, LOW 69, UNKNOWN 20). Przy progach `fail_threshold: HIGH`, `warn_threshold: MEDIUM`, `unknown_severity: warn`: 56 × FAIL (wszystkie HIGH), 94 × WARNING (74 MEDIUM + 20 UNKNOWN), 69 × OK (LOW). Sekrety (obraz i katalog): 0. Misconfiguration: 1 × `DS-0026` LOW (nieblokujące).
- Pochodzenie znalezisk: 211 z 219 dotyczy pakietów Debiana obrazu bazowego, 8 — pakietów Pythona dołączonych do obrazu bazowego (`msgpack`, `setuptools`, `urllib3`); `examples/demo-app` nie ma własnych zależności (tylko biblioteka standardowa). Spośród 56 HIGH tylko 5 ma wersję naprawioną (`FixedVersion`); polityka nie ustawia `ignore_unfixed`, więc wszystkie liczą się do progu.
- Stabilność: te same liczby (219 / 56 / 94) wystąpiły w przebiegach `50812560565`, `50820272019`, `50828070259` i `50831901329`. Wcześniejszy przebieg PR #2 (`50707421977`, 2026-12-21 01:25 UTC, artefakt identyczny z lokalnym `reports-workflow-check/`) dał 210 podatności (HIGH 56, UNKNOWN 11) przy innym `image_id` — czyli wynik zmienił się w ciągu doby wraz z bazą/obrazem bazowym, bez zmian w kodzie bramki.

**Dlaczego czerwony `main` nie oznacza zepsutego CI.** Bramka zadziałała zgodnie z polityką: istnieją podatności HIGH w obrazie bazowym, a `fail_threshold: HIGH` nakazuje blokadę (kod 1). To jest zamierzona demonstracja egzekwowania polityki (pozytywna kontrola, że bramka blokuje). Nie wynika z błędu workflow ani parsera: testy (`Testy jednostkowe`, `Testy integracyjne z Trivy i Dockerem`) i job kontrolny `report-upload-after-fail` przechodzą, a raporty są wgrywane. Żeby uzyskać zielony `main`, trzeba by zmienić **dane wejściowe lub politykę** (np. obraz bazowy, wyjątki z uzasadnieniem, progi) — celowo tego nie zrobiono, żeby nie osłabiać demonstracji. Deterministyczny, zielony odpowiednik pokazuje job `report-upload-after-fail` (Controlled PASS) oraz `reports-safe-live-final`.

## Materiały dodane po PR #6

Zmiany nie dotyczą kodu `src/` ani `config/policy.yaml`:

- `examples/scenarios/vulnerable-deps/` — izolowany scenariusz z jedną przypiętą, celowo podatną zależnością (`urllib3==1.24.1`; pakiet jedynie zainstalowany w obrazie testowym, niczego nie uruchamia). Obraz: etap budowania `python:3.13-slim` + `pip install --target`, obraz końcowy `FROM scratch`, więc wszystkie znaleziska pochodzą z tego pakietu. Obserwacja live z 2026-12-21 (Trivy 0.77.0, baza Trivy zaktualizowana 2026-12-21 13:07 UTC, `image_id` `sha256:bdaef42b6aa0fecc3ee0d84abc42366757db6aefe3835f1f1f408fd2c5faa5aa`): **FAIL, kod 1**, 13 podatności pakietu `urllib3` 1.24.1 (7 HIGH, 6 MEDIUM; m.in. `CVE-2019-11324`, `CVE-2023-43804`), raport `reports-vulnerable-deps-live/` (lokalny katalog wyników, nieśledzony przez git). Liczba CVE zależy od bazy i może się zmienić; test sprawdza decyzję i pochodzenie znalezisk, nie liczbę. Uwaga: narzędzia typu Dependabot / graf zależności GitHub mogą oznaczyć ten plik jako podatny — to oczekiwane.
- `.github/workflows/ci-timing-baseline.yml`, `scripts/ci_timing.py`, `docs/ci-timing-research.md` — protokół i wyniki pomiaru narzutu czasowego (seria 10 + 10 na `main`; wyniki w [ci-timing-research.md](ci-timing-research.md)).
- `scripts/evaluate_scenarios.py`, `docs/evaluation-metrics.md` — zestawienie scenariusz → oczekiwany → faktyczny i metryki (20 scenariuszy deterministycznych: 20/20 zgodnych; 9 live: 9/9 zgodnych; definicje i zastrzeżenia w dokumencie).
- Dokumentacja: mapowanie statusów na ALLOW/BLOCK, uzasadnienie wyboru Trivy, tłumaczenie `examples/scenarios/README.md` na polski.

Materiały te scalono do `main` w PR #7 (commit głowy `feef3c4`, commit scalający `f282faa`). Nowe testy (`vulnerable-deps`, `test_measurement_scripts.py`) przeszły lokalnie (333 passed) oraz w GitHub Actions: przebieg PR #7 [`50837015817`](https://github.com/BartoszBowszys/Projekt_Inzynierski/actions/runs/50837015817) i przebieg po scaleniu [`50837177267`](https://github.com/BartoszBowszys/Projekt_Inzynierski/actions/runs/50837177267) — krok „Testy jednostkowe”: 326 passed, 7 skipped (testy `live` pomijane w tym kroku), krok „Testy integracyjne z Trivy i Dockerem”: 7 passed, 326 deselected; łącznie 333. Jedynym nieudanym krokiem jobu `gate` była „Bramka bezpieczeństwa” (oczekiwany FAIL polityki, te same liczby 219 / 56 / 94), a job `report-upload-after-fail` zakończył się sukcesem.

## Ograniczenia i niewykonane czynności

- Pomiar narzutu czasowego (seria 10 + 10, commit `f282faa`) obejmuje jeden typ runnera i jedno okno czasowe; różnica median jobów (+30,5 s) to narzut całego pipeline'u jakości i bezpieczeństwa, a nie samej bramki (krok bramki: mediana 4 s). Szczegóły: [ci-timing-research.md](ci-timing-research.md).
- Surowe JSON mogą pozostać po nagłym przerwaniu procesu lub awarii systemu.
- Wykrywanie zależy od reguł Trivy i może mieć fałszywe alarmy oraz przeoczenia.
- Parser obsługuje `SchemaVersion: 2` raportów Trivy.
- System nie monitoruje działających kontenerów ani hosta i nie wykrywa sekretów podanych dopiero w runtime.
- Obraz demo może FAIL z powodu aktualizowanych baz podatności; to osobny scenariusz od minimalnego obrazu PASS.

## Uruchomienie demonstracji PASS

```bash
docker build -t security-gate-safe-pass:local examples/safe-pass
python -m security_gate scan \
  --image security-gate-safe-pass:local \
  --image-secrets security-gate-safe-pass:local \
  --source examples/safe-pass \
  --misconfig examples/safe-pass \
  --policy config/policy.yaml \
  --output-dir reports-safe-live-final
```

Podsumowanie audytu znajduje się także w [docs/audit.md](audit.md).
