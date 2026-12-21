# Metryki oceny bramki (punkt 6.5): scenariusz → oczekiwany → faktyczny wynik

Dokument zestawia **wyłącznie scenariusze, które faktycznie uruchomiono**: deterministyczne (offline, na syntetycznych raportach Trivy) i na żywo (prawdziwy Trivy 0.77.0 + Docker). Liczby w sekcji A są odtwarzalne poleceniem `python scripts/evaluate_scenarios.py` (kontrolowane testem `tests/test_measurement_scripts.py`). Sekcja B opisuje przebiegi live na podstawie wskazanych dowodów.

## Co te metryki znaczą, a czego nie

- Mierzą **poprawność decyzji bramki** (parser + polityka + raport + kod wyjścia) względem **oczekiwania zapisanego z góry dla danego wejścia**.
- **Nie mierzą skuteczności wykrywania Trivy** (precision/recall, fałszywe alarmy skanera). Dla syntetycznych fixture „prawda terenowa” nie istnieje: wejściem jest raport, w którym znaleziska są z definicji „prawdziwe”. Oczekiwanie wynika z progów polityki (`config/policy.yaml`: FAIL ≥ HIGH, WARNING ≥ MEDIUM, sekret → FAIL, błąd danych → ERROR) i z nazwy/treści fixture (np. najwyższa severity MEDIUM → WARNING), a nie z etykiet produkcyjnych.
- 100% w tabelach oznacza „brak regresji i zgodność logiki z założonymi regułami na tych 20 + 9 scenariuszach”, nie „bramka nigdy się nie myli”. Zbiór jest mały i dobrany przez autora.

## Definicje i mianowniki

| Metryka | Definicja | Licznik | Mianownik |
|---|---|---|---|
| Odsetek poprawnych decyzji | status **i** kod wyjścia zgodne z oczekiwaniem | scenariusze zgodne | wszystkie scenariusze serii |
| Fałszywa blokada | oczekiwany kod `0` (PASS / WARNING), faktyczny kod ≠ 0 | takie scenariusze | scenariusze z oczekiwanym kodem `0` |
| Pominięte naruszenie | oczekiwany kod ≠ 0 (FAIL, ERROR, WARNING przy `fail_on_warning`), faktyczny kod `0` | takie scenariusze | scenariusze z oczekiwanym kodem ≠ 0 |
| ERROR bez blokady (fail-open) | oczekiwany ERROR, faktyczny kod `0` | takie scenariusze | scenariusze z oczekiwanym ERROR |
| Kompletność raportu | powstały JSON i niepusty HTML; są pola `report_version`, `status`, `exit_code`, `error`, `reasons`, `counts`, `policy`, `scans`, `findings`, `notes`; `exit_code` raportu = kod procesu; przy ERROR jest opis `error` (zamiast `reasons`) | scenariusze z kompletnym raportem | wszystkie scenariusze serii |

Seria A i seria B są liczone **osobno** (różne rodzaje dowodu). Nie sumuje się ich w jedną „skuteczność”.

## A. Scenariusze deterministyczne (offline, 20 scenariuszy)

Wejście: syntetyczne raporty Trivy z `tests/fixtures/` i `examples/scenarios/*/fixtures/`, polityka `config/policy.yaml` (D15: kopia z `ci.fail_on_warning: true`; D20: nieistniejący plik polityki). Wynik uruchomienia `python scripts/evaluate_scenarios.py` z 2026-12-21:

| ID | Scenariusz | Uzasadnienie oczekiwania | Oczekiwany (status, kod) | Faktyczny (status, kod) | Zgodny | Raport kompletny |
|---|---|---|---|---|---|---|
| D01 | pełny PASS: 4 czyste raporty (obraz, sekrety katalogu, sekrety obrazu, misconfiguration) | brak znalezisk | PASS, 0 | PASS, 0 | tak | tak |
| D02 | podatności: raport bez `Results` | czysty skan | PASS, 0 | PASS, 0 | tak | tak |
| D03 | podatności: MEDIUM i LOW | najwyższa MEDIUM → WARNING | WARNING, 0 | WARNING, 0 | tak | tak |
| D04 | podatności: CRITICAL/HIGH | ≥ HIGH → FAIL | FAIL, 1 | FAIL, 1 | tak | tak |
| D05 | sekrety katalogu: czysto | brak sekretów | PASS, 0 | PASS, 0 | tak | tak |
| D06 | sekrety katalogu: wykryte | `secrets.action: fail` | FAIL, 1 | FAIL, 1 | tak | tak |
| D07 | sekrety obrazu: czysto | brak sekretów | PASS, 0 | PASS, 0 | tak | tak |
| D08 | sekrety obrazu: wykryte (plik + konfiguracja) | `secrets.action: fail` | FAIL, 1 | FAIL, 1 | tak | tak |
| D09 | **misconfiguration: czysto** | brak błędów konfiguracji | PASS, 0 | PASS, 0 | tak | tak |
| D10 | **misconfiguration: MEDIUM i LOW** | najwyższa MEDIUM → WARNING | WARNING, 0 | WARNING, 0 | tak | tak |
| D11 | **misconfiguration: CRITICAL/HIGH** | ≥ HIGH → FAIL | FAIL, 1 | FAIL, 1 | tak | tak |
| D12 | scenariusz `warning-app` (fixture) | jedna podatność MEDIUM | WARNING, 0 | WARNING, 0 | tak | tak |
| D13 | scenariusz `vulnerable-fail` (fixture) | podatności HIGH i CRITICAL | FAIL, 1 | FAIL, 1 | tak | tak |
| D14 | scenariusz `secret-fail` (fixture) | sekret w obrazie | FAIL, 1 | FAIL, 1 | tak | tak |
| D15 | WARNING przy `ci.fail_on_warning: true` | ostrzeżenie blokujące | WARNING, 10 | WARNING, 10 | tak | tak |
| D16 | ERROR: niepoprawny JSON | nie da się sparsować | ERROR, 3 | ERROR, 3 | tak | tak |
| D17 | ERROR: `SchemaVersion` ≠ 2 | schemat nieobsługiwany | ERROR, 3 | ERROR, 3 | tak | tak |
| D18 | ERROR: zła struktura `Misconfigurations` | zła struktura | ERROR, 3 | ERROR, 3 | tak | tak |
| D19 | ERROR: zepsuty raport sekretów obrazu | zła struktura | ERROR, 3 | ERROR, 3 | tak | tak |
| D20 | ERROR: brak pliku polityki | brak polityki nie może dać PASS | ERROR, 3 | ERROR, 3 | tak | tak |

| Metryka (seria A) | Licznik | Mianownik | Wartość |
|---|---:|---:|---:|
| Odsetek poprawnych decyzji | 20 | 20 | 100,0% |
| Fałszywe blokady | 0 | 8 (oczekiwany kod 0: D01–D03, D05, D07, D09, D10, D12) | 0,0% |
| Pominięte naruszenia | 0 | 12 (oczekiwany kod ≠ 0) | 0,0% |
| ERROR bez blokady (fail-open) | 0 | 5 (D16–D20) | 0,0% |
| Kompletność raportu | 20 | 20 | 100,0% |

Szersze pokrycie (wyjątki, wygasanie, escapowanie HTML, brak wycieku sekretu, deduplikacja itd.) zapewnia pełny zestaw pytest (patrz [raport walidacji](final-validation-report.md)); skrypt oceny celowo obejmuje tylko po jednym scenariuszu na rodzaj wyniku.

## B. Scenariusze na żywo (prawdziwy Trivy 0.77.0 + Docker, 9 scenariuszy)

„Oczekiwany” dla obrazów `FROM scratch` to PASS (brak pakietów i sekretów); dla scenariuszy z zasianym sekretem, podatną zależnością lub niebezpiecznym Dockerfile — FAIL. B9 ma oczekiwanie **wtórne**: bramka ma zablokować, ponieważ Trivy zgłosił 56 podatności HIGH, a próg to HIGH (sprawdzenie zgodności polityki z wynikiem Trivy, nie niezależna etykieta).

| ID | Scenariusz | Oczekiwany | Faktyczny | Dowód |
|---|---|---|---|---|
| B1 | `safe-pass`: pełny skan 4 rodzajów (obraz `FROM scratch`) | PASS | PASS, kod 0 (0 podatności, 0 sekretów, 1 × `DS-0026` LOW nieblokujące) | `reports-safe-live-final/` (lokalny, 2026-12-21), `docs/final-validation-report.md` |
| B2 | `warning-app`: obraz `scratch` skanowany live | PASS | PASS | `test_live_scratch_scenario_images_pass_real_scan[warning-app]` |
| B3 | `vulnerable-fail`: obraz `scratch` skanowany live | PASS | PASS | `…[vulnerable-fail]` |
| B4 | `secret-fail`: zasiany fałszywy token (plik + `ENV`) | FAIL | FAIL, kod 1, wartość nie wyciekła do konsoli/raportów | `test_live_secret_fail_scenario_detects_runtime_token_without_leaking` |
| B5 | sekret w pliku i `ENV` obrazu `FROM scratch` | FAIL (≥ 2 znaleziska) | FAIL, ≥ 2 znaleziska, brak wycieku | `test_real_docker_image_secret_scan_detects_file_and_env_without_leaking` |
| B6 | **misconfiguration: bezpieczny Dockerfile** | PASS | PASS | `test_real_trivy_misconfig_safe_and_insecure_dockerfiles` |
| B7 | **misconfiguration: Dockerfile z `USER root`** | FAIL (`DS-0002`, HIGH) | FAIL | ten sam test |
| B8 | `vulnerable-deps`: przypięte `urllib3==1.24.1` w obrazie | FAIL | FAIL, kod 1: 13 podatności tego jednego pakietu (7 HIGH, 6 MEDIUM) | `test_live_vulnerable_deps_scenario_fails_on_pinned_python_dependency`, `reports-vulnerable-deps-live/` |
| B9 | obraz `demo-app` na `python:3.13-slim` (job `gate` w CI) | FAIL (wtórne, patrz wyżej) | FAIL, kod 1: 219 podatności, 56 HIGH | przebieg `50831901329` (szczegóły: [raport walidacji](final-validation-report.md#skan-na-żywo-obrazu-demo-app-w-ci)) |

Stan testów live z 2026-12-21: `python -m pytest -m live -q -rs` → **7 passed** (B2–B8; B1 i B9 to osobne uruchomienia bramki, nie testy pytest).

| Metryka (seria B) | Licznik | Mianownik | Wartość |
|---|---:|---:|---:|
| Odsetek poprawnych decyzji | 9 | 9 | 100,0% |
| Fałszywe blokady | 0 | 4 (oczekiwany PASS: B1, B2, B3, B6) | 0,0% |
| Pominięte naruszenia | 0 | 5 (oczekiwany FAIL: B4, B5, B7, B8, B9) | 0,0% |
| Kompletność raportu | 3 | 3 sprawdzone (B1, B8, B9: JSON z `scan_completeness: complete`, wymagane pola) | 100,0% |

Kompletność raportu w serii B liczono tylko dla przebiegów, których raport JSON faktycznie otwarto i sprawdzono (3 z 9); dla pozostałych testy sprawdzają status, kod i brak wycieku, nie pełną strukturę raportu. Nie ekstrapolować na 9/9.

## C. Macierz scenariuszy z misconfiguration (punkt 7)

Nie dodawano osobnej aplikacji. Błędy konfiguracji są pokryte istniejącymi fixture i testami:

| Wariant | Wejście | Wynik | Rodzaj dowodu |
|---|---|---|---|
| Czysty | `trivy_config_clean.json` (D09), `tests/fixtures/misconfig/safe/Dockerfile` (B6) | PASS | fixture + live |
| Ostrzeżenie | `trivy_config_warning.json` (D10), MEDIUM i LOW | WARNING, kod 0 (10 przy `fail_on_warning`) | fixture |
| Blokada | `trivy_config_fail.json` (D11); `tests/fixtures/misconfig/insecure/Dockerfile` z `USER root` (B7) | FAIL, kod 1 | fixture + live |
| Błąd danych | `trivy_config_malformed_results.json` (D18) | ERROR, kod 3 | fixture |
| Nieblokujące znalezisko w realnym Dockerfile | `examples/demo-app/Dockerfile` i `examples/safe-pass/Dockerfile`: `DS-0026` LOW (brak `HEALTHCHECK`) | PASS/WARNING nie jest zmieniane; wpis w raporcie, `policy_outcome: OK` | live (B1, B9) |

## Ograniczenia oceny

- Oczekiwania są zapisane przez autora dla scenariuszy syntetycznych; brak niezależnych etykiet i brak zbioru „prawdziwych” obrazów z ręcznie ustaloną listą podatności, więc nie podajemy precision/recall ani odsetka fałszywych alarmów **skanera**.
- „Fałszywa blokada” i „pominięte naruszenie” dotyczą wyłącznie decyzji bramki względem wejścia. Czy dane znalezisko jest prawdziwą podatnością w danym obrazie, ocenia Trivy.
- Wyniki live (B8, B9) zależą od bazy podatności i obrazów bazowych; zmieniają się w czasie (patrz zmiana 210 → 219 podatności między przebiegami w raporcie walidacji).
- Zbiór scenariuszy jest mały (29) i nie jest próbą losową; 100% to wynik regresyjny, nie estymata dla produkcji.
