# Security Gate — końcowy raport walidacji

Dokument zawiera **wyłącznie wyniki faktycznie uzyskane** podczas walidacji, z podaniem źródła każdego wyniku. Nie zawiera wyników planowanych ani oczekiwanych. To **migawka z dnia 2026-12-21**: wyniki skanowania na żywo zależą od bazy podatności Trivy, obrazu bazowego i wersji narzędzi i mogą się zmienić bez zmian w kodzie.

## 1. Dane walidacji

| Pozycja | Wartość | Źródło |
|---|---|---|
| Data walidacji | 2026-12-21 | data wykonania testów lokalnych i odczytu logów CI |
| Walidowany kod (lokalnie) | HEAD `2c07004da446ec5ecc63fbc2fa140ac2350ccc79`, plus niezatwierdzone lokalne zmiany w ochronie stderr skanu sekretów źródłowych i teście regresyjnym | `git rev-parse HEAD`, stan worktree |
| Kod na `main` po scaleniu PR #3 | merge commit `176ac4cf0057a011c1af0a7ce52e85a64e497ff6`; `git diff HEAD origin/main` jest pusty, czyli drzewo plików jest identyczne | `git fetch`, `git diff` |
| `GITHUB_SHA` zapisany w raporcie z PR #3 | `20edf978fd9fb85d78deb3a5d3dbf0fa955995ee` — dla zdarzenia `pull_request` jest to tymczasowy commit scalający PR z `main`, a nie głowa PR | pole `provenance.commit_sha` w pobranym artefakcie |
| Trivy w CI | **v0.77.0** (przypięty `TRIVY_VERSION`; raport zawiera `trivy_version: 0.77.0`) | workflow, artefakt `security-gate-reports` |
| Trivy lokalnie | 0.77.0 (`trivy --version`) | wykonanie lokalne |
| Python | CI: 3.12.16; lokalnie: 3.13 | log CI, środowisko lokalne |
| Docker lokalnie | klient Docker 29.0.1 jest zainstalowany; daemon niedostępny dla testu (patrz 2.1) | `docker --version`, komunikat testu |
| Polityka | `config/policy.yaml`: podatności i misconfiguration `fail_threshold: HIGH`, `warn_threshold: MEDIUM`, `unknown_severity: warn`, `ignore_unfixed: false`; sekrety `action: fail`; bez wyjątków; `ci.fail_on_warning: false`. SHA-256 pliku użytego w CI: `47503a21e69bc719941f4267d6446e360befb52d150991deb3aeeb8933d5f94f` | plik w repozytorium, artefakt `security-gate-reports` |

Przebiegi GitHub Actions wykorzystane w raporcie:

- PR #3 (zdarzenie `pull_request`): run `50811976366`, 2026-12-21 ok. 13:32–13:33 UTC;
- `main` po scaleniu PR #3 (zdarzenie `push`): run `50812560565`, 2026-12-21 ok. 13:35–13:36 UTC.

Szczegółowo przeanalizowany został run PR #3 (log pełny + pobrany artefakt). Z runu na `main` odczytano wyniki kroków i podsumowanie z logu (patrz 5).

## 2. Wyniki testów

### 2.1. Lokalnie (Windows, Python 3.13)

Polecenie: `python -m pytest -q -rs` (wykonane 2026-12-21, po uruchomieniu Docker Desktop).

> **287 passed, 0 skipped, 1 warning**

- Wykonały się oba testy `live`: `test_real_trivy_misconfig_safe_and_insecure_dockerfiles` oraz `test_real_docker_image_secret_scan_detects_file_and_env_without_leaking`, z Trivy 0.77.0 i działającym Docker daemon.
- Pierwsze uruchomienie, przed uruchomieniem Docker Desktop, miało 285 passed / 1 skipped. Pominięty wtedy test był skanem zbudowanego obrazu zawierającego fikcyjny sekret w pliku i `ENV`. Po uruchomieniu Dockera ponowne pełne uruchomienie zakończyło się bez pominięć.
- **Ostrzeżenie:** deprecacja `CallSpec2` z wtyczki `anyio` dla pytest; nie dotyczy kodu projektu.
- Dodany lokalnie test regresyjny sprawdza, że stderr awarii skanu sekretów źródłowych nie trafia do wyjątku. Ten dodatkowy test nie był częścią wcześniejszego runu CI PR #3.

### 2.2. GitHub Actions

| Krok (job `gate`, run PR #3) | Wynik |
|---|---|
| `python -m pytest` (przed instalacją Trivy) | **284 passed, 2 skipped** — 2 testy `live` są pomijane, bo Trivy nie jest jeszcze zainstalowany |
| `python -m pytest -m live -q` (po instalacji Trivy v0.77.0) | **2 passed, 284 deselected** (7,75 s) — oba testy `live` wykonane, w tym test sekretów w pliku i `ENV` obrazu z fikcyjnym tokenem |

Ten sam wynik (284 passed / 2 skipped oraz 2 passed `live`) odnotowano w runie na `main` po scaleniu.

Test live nr 2 przeszedł w CI: obraz `FROM scratch` z fikcyjnym tokenem w pliku i `ENV` dał FAIL z co najmniej dwoma znaleziskami (plik i konfiguracja obrazu), a wartość tokenu nie wystąpiła w konsoli ani w raportach JSON/HTML (asercje testu). Run CI PR #3 poprzedzał dodany później lokalny test stderr; obecnie lokalna suite zawiera **287 przypadków**.

## 3. Scenariusze

Rozróżnienie: **fixture** = syntetyczne raporty Trivy (testują parser, politykę, raporty i kody wyjścia, nie testują zdolności wykrywania Trivy); **live** = rzeczywisty Trivy na rzeczywistym obrazie lub pliku.

| Scenariusz | Rodzaj | Wynik uzyskany | Dowód |
|---|---|---|---|
| **PASS** — cztery czyste fixture (podatności obrazu, sekrety katalogu, sekrety obrazu, misconfiguration) | **fixture (statyczny)** | **PASS, kod 0**; liczniki 0/0/0 | uruchomienie lokalne 2026-12-21; job `report-upload-after-fail` w run `50811976366`: krok sukces, upload artefaktu `security-gate-pass-test-report`, `"status": "PASS"` w JSON |
| **FAIL** — `trivy_image_fail.json` | fixture | **FAIL, kod 1** — 3 podatności FAIL (CRITICAL `CVE-2099-0001`, HIGH `CVE-2099-0002`, HIGH `GHSA-xxxx-xxxx-0001`) i 2 w zakresie WARNING (MEDIUM, UNKNOWN) | lokalnie; CI: krok `outcome=failure` zgodnie z oczekiwaniem, upload `security-gate-fail-test-report` |
| **ERROR** — `malformed.json` | fixture | **ERROR, kod 3**: „Raport Trivy nie jest poprawnym JSON (malformed.json): Expecting value, linia 2, kolumna 1”; raport zapisany | lokalnie; CI: `"status": "ERROR"` w JSON, upload `security-gate-error-test-report` |
| **WARNING** — `trivy_image_warning.json` | fixture | **WARNING, kod 0** (domyślnie `fail_on_warning: false`) | lokalnie |
| **Misconfiguration: bezpieczny / niebezpieczny Dockerfile** | **live** (Trivy 0.77.0) | bezpieczny → PASS; `USER root` → reguła HIGH i FAIL | test `test_real_trivy_misconfig_safe_and_insecure_dockerfiles`: lokalnie i w CI |
| **Sekret w pliku i w `ENV` obrazu** | **live** (Trivy 0.77.0 + Docker) | FAIL, ≥ 2 znaleziska, brak wartości w konsoli i raportach, `[REDACTED]` w raporcie | test nr 2: **w CI przeszedł; lokalnie pominięty** (brak daemon) |
| **Skan obrazu demonstracyjnego `demo-app:ci`** | **live** (zbudowany w CI) | **FAIL** — patrz 4 | run `50811976366` i `50812560565` |

Pozostałe scenariusze z listy akceptacyjnej (MEDIUM → WARNING, CRITICAL → FAIL, sekret w repozytorium, niepoprawny YAML, awaria Trivy, częściowy wynik skanowania) mają odpowiadające testy w `tests/` (np. `test_policy.py`, `test_cli.py`, `test_trivy_runner.py`) i wchodzą do wyniku 287. Nie uruchamiano ich osobno poza pełną suite.

### Status scenariusza PASS na żywo

**Stabilny PASS rzeczywistego skanu obrazu nie został uzyskany ani uruchomiony w tej walidacji.** Jedyny wynik PASS to deterministyczny test na fixture (autorskiego przetwarzania, polityki i raportowania) — nie jest to dowód, że rzeczywisty obraz jest wolny od podatności. Rzeczywisty skan obrazu demonstracyjnego daje FAIL (patrz 4).

## 4. Wynik rzeczywistego skanu obrazu demonstracyjnego (migawka)

Krok „Bramka bezpieczeństwa” w jobie `gate`, run PR #3 (`50811976366`), 2026-12-21 ok. 13:33 UTC. Polecenie: `security_gate scan --image demo-app:ci --image-secrets demo-app:ci --source examples/demo-app --misconfig examples/demo-app --policy config/policy.yaml --output-dir reports`.

**Status: FAIL (kod wyjścia 1)**, `scan_completeness: complete`.

| Rodzaj | Razem | FAIL | WARNING | SUPPRESSED | Rozkład severity |
|---|---:|---:|---:|---:|---|
| Podatności (`image`) | 219 | **56** | **94** | 0 | HIGH 56, MEDIUM 74, LOW 69, UNKNOWN 20, CRITICAL 0 |
| Sekrety (`source` + `image_secret`) | **0** | 0 | 0 | 0 | — |
| Misconfiguration (`config`) | 1 | 0 | 0 | 0 | LOW 1 (reguła `DS-0026`, wynik `OK` — poniżej progów) |

Uwagi interpretacyjne:

- **56 podatności HIGH** przekracza `fail_threshold: HIGH` — to zamierzony rezultat działania bramki, a nie awaria skanera.
- Liczba **94 WARNING** to podatności w zakresie ostrzeżeń: **74 MEDIUM + 20 UNKNOWN** (`unknown_severity: warn`). Nie są to wyłącznie MEDIUM.
- Skanowane artefakty: obraz `demo-app:ci`, `image_id` i `repo_digests`: `sha256:f0e3f3dc6b9ca9d0a78ce828ebe52e09f05556fcc0654539034c0a3c8275cf90` (digest manifestu lokalnego obrazu zbudowanego na runnerze, nie digest z rejestru); `os_name` w raporcie Trivy: 13.8. Skany `image_secret`, `source` i `config` zakończone, 0 duplikatów scalonych.
- Czas raportów Trivy: 2026-12-21T13:33:25Z–13:33:27Z.
- Run na `main` po scaleniu (`50812560565`) dał ten sam wynik: FAIL, 56 podatności FAIL, 94 WARNING.
- Obraz zależy od `python:3.13-slim`; wynik nie jest powtarzalny w czasie i **nie wolno z niego wnioskować o trwałym stanie obrazu**.

## 5. Status GitHub Actions

| Run | Job `gate` | Job `report-upload-after-fail` | Upload raportów |
|---|---|---|---|
| PR #3 (`50811976366`) | **failure** — wyłącznie krok „Bramka bezpieczeństwa” (FAIL, kod 1); pozostałe kroki, w tym testy i upload, zakończone sukcesem | **success** (PASS, FAIL i ERROR potwierdzone, trzy uploady) | `security-gate-reports` — sukces, Artifact ID 17441149303, 18357 bajtów (`if: always()`, wykonany mimo FAIL) |
| `main` po scaleniu (`50812560565`) | **failure** — wyłącznie krok „Bramka bezpieczeństwa” | **success** | `security-gate-reports` — sukces, Artifact ID 17442558525, 18367 bajtów |

Czerwony job `gate` jest oczekiwanym efektem rzeczywistej bramki dla obrazu z podatnościami HIGH, a nie awarią testów ani narzędzia. Wszystkie testy (`pytest` i `pytest -m live`) w tym jobie przeszły.

## 6. Raportowanie i sekrety

- **Raportowanie:** raport JSON (`report_version: 3`) i HTML zostały utworzone i wgrane jako artefakt po FAIL (potwierdzone: pobrany artefakt z runu PR #3 zawierał `security-gate-report.json` i `security-gate-report.html`; JSON zawierał `status: FAIL`, `exit_code: 1`, `provenance`, metadane czterech skanów). Raporty zostały też wgrane po kontrolowanym PASS, FAIL i ERROR (job `report-upload-after-fail`, trzy artefakty z niepustym `artifact-id`).
- **Sekret w `ENV` i pliku obrazu:** test live nr 2 przeszedł w GitHub Actions (patrz 2.2). Lokalnie test pominięty z powodu Docker daemon.
- **Zakres sprawdzenia wycieków:** automatyczne asercje obejmują konsolę oraz raporty JSON i HTML (test live nr 2, `test_reports.py`, `test_cli.py` ze znacznikiem `SYNTHETIC_SECRET_MARKER_7f3a91`). W tej walidacji **nie przeprowadzono** osobnego przeszukania logów GitHub Actions, surowego JSON Trivy ani plików tymczasowych pod kątem fikcyjnych wartości, a skan obrazu demonstracyjnego nie zawierał sekretów (0), więc nie jest dowodem redakcji.

## 7. Znane ograniczenia

- **Brak stabilnego PASS na żywo** — patrz 3; rzeczywisty skan `demo-app:ci` kończy się FAIL (56 HIGH).
- **Wynik jest migawką** — baza podatności Trivy, obraz `python:3.13-slim` i wersje narzędzi zmieniają się; powtórzenie skanu może dać inne liczby. Pojedynczy skan nie dowodzi trwałej wolności od podatności ani ich obecności.
- **Skan bezpieczeństwa na żywo:** po uruchomieniu lokalnego Docker Desktop oba testy live przeszły. Nowy test ochrony stderr skanu sekretów źródłowych ma lokalną weryfikację, ale nie został jeszcze uruchomiony w GitHub Actions.
- **W CI pierwszy `pytest` pomija 2 testy `live`** (Trivy instalowany później); są wykonywane osobnym krokiem `pytest -m live`.
- **Zależność od reguł Trivy** — możliwe fałszywe alarmy i przeoczenia; testy z fikcyjnym tokenem nie dowodzą kompletności reguł.
- **System analizuje obrazy i pliki wejściowe**; nie monitoruje działających kontenerów ani hosta, ani sekretów wstrzykniętych w czasie uruchomienia.
- **Parser obsługuje tylko `SchemaVersion: 2`.**
- **Fixture a live** — testy na fixture (m.in. PASS) sprawdzają logikę własnego kodu, nie skuteczność Trivy.
- Pobieranie bazy Trivy może przejściowo zawieść (limity), dając ERROR w CI.
