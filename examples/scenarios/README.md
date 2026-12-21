# Scenariusze demonstracyjne Security Gate

Odizolowane scenariusze, po jednym na wynik bramki, oraz scenariusz podatnej zależności. Wszystkie dane są fikcyjne: identyfikatory CVE to `CVE-2099-*`, adresy URL używają `example.invalid`, a jedyna wartość przypominająca poświadczenie jest generowana w czasie działania. Wyjątek: scenariusz `vulnerable-deps` używa **prawdziwej, publicznie znanej** podatnej wersji pakietu `urllib3` (patrz niżej).
**Globalna polityka (`config/policy.yaml`) jest używana bez zmian** w każdym scenariuszu. Nie potrzeba było polityk per scenariusz ani zmiany workflow.

Wszystkie polecenia uruchamiaj z katalogu głównego repozytorium (po `pip install -e .`).

| Scenariusz | Oczekiwany wynik | Kod wyjścia | Skąd pochodzi wynik | Deterministyczny? |
|---|---|---|---|---|
| `safe-pass` (istniejący: [`examples/safe-pass`](../safe-pass), użyty ponownie, bez duplikowania) | PASS | 0 | skan na żywo Trivy obrazu `FROM scratch` | W praktyce tak: obraz nie ma pakietów ani sekretów. Trivy nadal potrzebuje swojej bazy/reguł. |
| `warning-app` | WARNING | 0 | **syntetyczny fixture** (jedna podatność MEDIUM) | Tak, w pełni offline |
| `vulnerable-fail` | FAIL | 1 | **syntetyczny fixture** (podatności HIGH + CRITICAL) | Tak, w pełni offline |
| `secret-fail` | FAIL | 1 | skan sekretów **na żywo** Trivy (dostępny także syntetyczny fixture) | Na żywo: zależy od reguł sekretów Trivy (zweryfikowano z Trivy 0.77.0). Fixture: tak. |
| `vulnerable-deps` | FAIL | 1 | skan **na żywo** obrazu z jedną przypiętą, podatną zależnością Pythona | Nie w pełni: wymaga sieci (obraz bazowy i PyPI), a liczba CVE zależy od bazy Trivy. Decyzja FAIL jest stabilna dla przypiętej wersji. |

## Misconfiguration w macierzy scenariuszy

Błędy konfiguracji (Dockerfile itp.) nie mają osobnej aplikacji w tym katalogu. Są pokryte istniejącymi fixture i testami (zbiorcze zestawienie: [docs/evaluation-metrics.md](../../docs/evaluation-metrics.md), sekcja C):

| Wariant | Wejście | Oczekiwany wynik | Rodzaj dowodu |
|---|---|---|---|
| czysto | `tests/fixtures/trivy_config_clean.json`; live: `tests/fixtures/misconfig/safe/Dockerfile` | PASS, kod 0 | fixture + live |
| ostrzeżenie | `tests/fixtures/trivy_config_warning.json` (MEDIUM, LOW) | WARNING, kod 0 | fixture |
| blokada | `tests/fixtures/trivy_config_fail.json`; live: `tests/fixtures/misconfig/insecure/Dockerfile` (`USER root`, `DS-0002`) | FAIL, kod 1 | fixture + live |
| błąd danych | `tests/fixtures/trivy_config_malformed_results.json` | ERROR, kod 3 | fixture |

```bash
python -m security_gate scan --misconfig-report tests/fixtures/trivy_config_warning.json --output-dir reports-misconfig-warning   # WARNING, kod 0
python -m security_gate scan --misconfig-report tests/fixtures/trivy_config_fail.json    --output-dir reports-misconfig-fail      # FAIL, kod 1
python -m security_gate scan --misconfig examples/safe-pass --output-dir reports-misconfig-live  # live; DS-0026 LOW (brak HEALTHCHECK) nieblokujące
```

## Demo z fixture vs skan na żywo

* **Fixture** = wersjonowany w repozytorium JSON w formacie Trivy, przekazywany przez `--image-report` / `--image-secrets-report`.
  Pokazuje, co robi *polityka bramki* z takimi znaleziskami. **Nie** twierdzi, że prawdziwy Trivy znajdzie te CVE w obrazie Dockera leżącym obok.
* **Na żywo** = obraz jest budowany i skanowany prawdziwym Trivy. Obrazy `warning-app` i `vulnerable-fail` to `FROM scratch` + jeden plik tekstowy, więc ich skan na żywo daje
  **PASS** (zweryfikowane). Istnieją po to, by każdy scenariusz miał budowalny kontekst; WARNING/FAIL pochodzi wyłącznie z fixture. Rzeczywiste znaleziska podatności zależą od bazy podatności i obrazu bazowego, więc żadnych tu nie deklarujemy.

## safe-pass (PASS) – na żywo

```bash
docker build -t security-gate-safe-pass:local examples/safe-pass
python -m security_gate scan --image security-gate-safe-pass:local \
  --image-secrets security-gate-safe-pass:local --output-dir reports-safe-pass   # kod 0
```

## warning-app (WARNING) – fixture

```bash
python -m security_gate scan \
  --image-report examples/scenarios/warning-app/fixtures/trivy-image-report.json \
  --output-dir reports-warning-app        # WARNING, kod 0 (10, gdy ci.fail_on_warning: true)
docker build -t sg-warning-app:local examples/scenarios/warning-app   # opcjonalnie; skan na żywo = PASS
```

## vulnerable-fail (FAIL przez podatności) – fixture

```bash
python -m security_gate scan \
  --image-report examples/scenarios/vulnerable-fail/fixtures/trivy-image-report.json \
  --output-dir reports-vulnerable-fail    # FAIL, kod 1 (CVE-2099-2001 HIGH, CVE-2099-2002 CRITICAL)
docker build -t sg-vulnerable-fail:local examples/scenarios/vulnerable-fail   # opcjonalnie; skan na żywo = PASS
```

## secret-fail (FAIL przez sekrety) – na żywo, z alternatywą fixture

Kontekst budowania jest generowany, ponieważ repozytorium nie może zawierać ciągu przypominającego poświadczenie.
`make_context.py` zapisuje `Dockerfile` (`ENV` + `COPY`) oraz `settings.env` z fałszywym tokenem w formacie GitHub, który nie daje dostępu do niczego.

```bash
python examples/scenarios/secret-fail/make_context.py ./secret-fail-ctx   # wypisuje katalog
docker build -t sg-secret-fail:local ./secret-fail-ctx
python -m security_gate scan --image-secrets sg-secret-fail:local --output-dir reports-secret-fail
# FAIL, kod 1; wartość tokenu jest zredagowana w konsoli i raportach (zweryfikowane)
```

Alternatywa offline (fixture, bez Dockera i Trivy):

```bash
python -m security_gate scan \
  --image-secrets-report examples/scenarios/secret-fail/fixtures/trivy-image-secrets-report.json \
  --output-dir reports-secret-fail-fixture
```

Nie commituj wygenerowanego katalogu kontekstu (`.env` jest ignorowany przez git, `settings.env` nie). Katalogi wynikowe `reports-*` również nie są ignorowane przez git; usuń je po zakończeniu.

## vulnerable-deps (FAIL przez podatną zależność aplikacji) – na żywo

Pokazuje, że bramka ocenia **zależności aplikacji** zainstalowane w obrazie (np. z `requirements.txt`). Obraz `demo-app` nie ma własnych zależności (tylko biblioteka standardowa), więc nie nadaje się do takiej demonstracji.

* `requirements.txt` przypina jedną, **celowo podatną** wersję: `urllib3==1.24.1`. To prawdziwa, publicznie znana wersja z wieloma opublikowanymi CVE (m.in. `CVE-2019-11324`, `CVE-2023-43804`). Pakiet jest tylko **zainstalowany** w obrazie testowym; nic go nie importuje ani nie uruchamia.
* `Dockerfile`: etap `build` (`python:3.13-slim`) instaluje pakiet przez `pip install --target`, a obraz końcowy `FROM scratch` zawiera wyłącznie jego pliki. Dzięki temu **wszystkie** znaleziska pochodzą z tej jednej zależności, a nie z obrazu bazowego.
* Izolacja: pakiet nie jest zależnością projektu (`pyproject.toml` go nie wymienia; sprawdza to test). Nie używaj tego pliku w kodzie produkcyjnym. Graf zależności / Dependabot w GitHubu może oznaczyć `requirements.txt` jako podatny; to oczekiwane.

```bash
docker build -t sg-vulnerable-deps:local examples/scenarios/vulnerable-deps
python -m security_gate scan --image sg-vulnerable-deps:local --output-dir reports-vulnerable-deps
# FAIL, kod 1
```

Obserwacja z 2026-12-21 (Trivy 0.77.0): 13 podatności `urllib3` 1.24.1 (7 HIGH, 6 MEDIUM) → FAIL, kod 1. To migawka: liczba CVE zależy od bieżącej bazy Trivy. Bramka skanuje podatności poleceniem `trivy image --scanners vuln`; nie analizuje plików `requirements.txt` w katalogu, tylko pakiety zainstalowane w obrazie.

## Testy

`tests/test_example_scenarios.py`: wyniki fixture, „brak ciągów przypominających poświadczenia w repozytorium”, generowanie kontekstu w czasie działania i izolacja przypiętej zależności nie wymagają Dockera ani Trivy.
Testy na żywo (oznaczone `live`: obrazy `scratch` → PASS, `secret-fail` → FAIL bez wycieku, `vulnerable-deps` → FAIL na `urllib3`) są zbierane także przez zwykły `pytest` (repozytorium nie wyklucza `live`) i pomijane, gdy brakuje Dockera lub Trivy (`vulnerable-deps` także przy nieudanej budowie, np. bez sieci); samo `pytest -m live` uruchamia tylko je.
