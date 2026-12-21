# Projekt inżynierski: bramka bezpieczeństwa dla kontenerów

Mała, lokalnie uruchamialna bramka bezpieczeństwa. **Trivy** wykrywa podatności w obrazie kontenera, sekrety w katalogu źródłowym
i w plikach obrazu oraz błędy konfiguracji (misconfiguration, np. w Dockerfile).
Ten projekt odpowiada za: uruchomienie Trivy (tryb JSON), normalizację wyników, ocenę według konfigurowalnej polityki YAML,
decyzję **PASS / WARNING / FAIL**, osobny status operacyjny **ERROR** oraz bezpieczne raporty JSON i HTML.
Projekt **nie** jest własnym skanerem – jakość wykrywania zależy wyłącznie od Trivy i jego baz danych.

## Wymagania

- Python **3.10+** wg `pyproject.toml`; faktycznie testowane tylko na **3.12** (CI) i **3.13** (lokalnie) — wersje 3.10 i 3.11 nie były uruchamiane
- Do skanów „na żywo": [Trivy](https://trivy.dev/) (CI używa **v0.77.0**) oraz Docker (do zbudowania obrazu demo)
- Do trybu offline (gotowe raporty Trivy, testy) Trivy i Docker **nie są potrzebne**

## Instalacja

```bash
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"  # zależności: PyYAML (+ pytest w extras "dev")
python -m pytest                   # testy nie wymagają Trivy ani Dockera
python -m pytest -m live -q       # testy integracyjne wymagające Trivy i Dockera (CI)
```

## Użycie

```bash
# Skan na żywo: podatności obrazu + sekrety w katalogu
docker build -t demo-app:local examples/demo-app
python -m security_gate scan --image demo-app:local --source examples/demo-app \
    --policy config/policy.yaml --output-dir reports

# Tylko jeden z celów
python -m security_gate scan --image demo-app:local
python -m security_gate scan --source .
python -m security_gate scan --image-secrets demo-app:local  # pliki warstw obrazu oraz zapisane ENV
python -m security_gate scan --misconfig examples/demo-app   # błędy konfiguracji (Dockerfile)

# Bez uruchamiania Trivy: ocena gotowych raportów JSON Trivy (np. z fixtures)
python -m security_gate scan \
    --image-report tests/fixtures/trivy_image_fail.json \
    --source-report tests/fixtures/trivy_secrets_found.json
python -m security_gate scan --misconfig-report tests/fixtures/trivy_config_fail.json
python -m security_gate scan --image-secrets-report tests/fixtures/trivy_image_secrets_found.json
```

(Po instalacji dostępna jest też komenda `security-gate`, jeśli katalog skryptów Pythona jest w `PATH`.)

Opcje: `--image` / `--image-report`, `--image-secrets` / `--image-secrets-report`, `--source` / `--source-report`, `--misconfig` / `--misconfig-report` (para wzajemnie wykluczająca się dla każdego celu; `--image-secrets*` jest niezależne od `--image*` i nie jest włączane przez `--image`; wymagany co najmniej jeden cel; skan konfiguracji jest opcjonalny i nie jest włączany przez `--source`),
`--policy` (domyślnie `config/policy.yaml`), `--output-dir` (domyślnie `reports/`), `--trivy-path`, `--timeout` (sekundy na skan, domyślnie 600).

Co robi Trivy (osobne, niezależne skany; wyniki łączone dopiero po sparsowaniu):

| Cel | Polecenie (uproszczone) |
|---|---|
| obraz | `trivy image --scanners vuln --format json --output <plik> <obraz>` |
| obraz (sekrety) | `trivy image --scanners secret --image-config-scanners secret --format json --output <plik> <obraz>` |
| katalog (sekrety) | `trivy fs --scanners secret --format json --output <plik> <katalog>` |
| katalog (konfiguracja) | `trivy fs --scanners misconfig --format json --output <plik> <katalog>` |

Polecenia są wywoływane jako tablice argumentów (bez powłoki), z limitem czasu. Nazwa obrazu jest walidowana (nie może zaczynać się od `-`).
Trivy nie dostaje `--exit-code`, więc niezerowy kod wyjścia Trivy oznacza błąd operacyjny.
Uwaga: Trivy wczytuje `trivy.yaml` z bieżącego katalogu, jeśli istnieje – uruchamiaj bramkę w katalogu bez takiej konfiguracji lub świadomie ją kontroluj.

## Polityka (`config/policy.yaml`)

Edytowalna bez zmian w kodzie. Błędny klucz lub wartość = błąd operacyjny (ERROR), nigdy cichy PASS.

| Klucz | Znaczenie |
|---|---|
| `vulnerabilities.fail_threshold` | severity ≥ próg → **FAIL** (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`/`NONE`), domyślnie `HIGH` |
| `vulnerabilities.warn_threshold` | severity ≥ próg (a poniżej fail) → **WARNING**, domyślnie `MEDIUM` |
| `vulnerabilities.unknown_severity` | `fail` / `warn` / `ignore` dla severity `UNKNOWN`, domyślnie `warn` |
| `vulnerabilities.ignore_unfixed` | pomija podatności bez `FixedVersion` |
| `vulnerabilities.ignore_ids` | wyjątki po ID (CVE/GHSA) – lista map z uzasadnieniem, patrz „Wyjątki polityki" |
| `secrets.action` | `fail` / `warn` / `ignore` dla każdego wykrytego sekretu (z katalogu i z obrazu), domyślnie `fail` |
| `secrets.ignore_paths` | wyjątki po ścieżce pliku dla sekretów (z katalogu i z obrazu) – lista map z uzasadnieniem. Trivy podaje ścieżki w obrazie z wiodącym `/` (np. `/app/.env`) |
| `misconfigurations.fail_threshold` | severity błędu konfiguracji ≥ próg → **FAIL**, domyślnie `HIGH` |
| `misconfigurations.warn_threshold` | severity ≥ próg (a poniżej fail) → **WARNING**, domyślnie `MEDIUM`; `NONE` wyłącza ostrzeżenia |
| `misconfigurations.unknown_severity` | `fail` / `warn` / `ignore` dla severity `UNKNOWN`, domyślnie `warn` |
| `misconfigurations.ignore_ids` | wyjątki po ID reguły (`ID` lub `AVDID` Trivy, np. `DS-0026`) – lista map z uzasadnieniem |
| `ci.fail_on_warning` | `false` (domyślnie): WARNING kończy się kodem 0; `true`: kod 10 |

Sekrety z obrazu (pliki w warstwach oraz konfiguracja obrazu, np. ENV) podlegają tym samym `secrets.action` i `secrets.ignore_paths` co sekrety katalogu.

Sekcja `misconfigurations` jest opcjonalna (brak = wartości domyślne powyżej), ma własne progi niezależne od `vulnerabilities`, a brak tej sekcji nie zmienia dotychczasowych ustawień (wyjątki: patrz „Wyjątki polityki" – dawny format list napisów nie jest już akceptowany).

### Wyjątki polityki

Każdy wyjątek to **mapa**, a nie goły napis. Dotyczy to `vulnerabilities.ignore_ids`, `misconfigurations.ignore_ids` i `secrets.ignore_paths`:

```yaml
vulnerabilities:
  ignore_ids:
    - id: CVE-2024-12345                 # wymagane (ID podatności; wielkość liter bez znaczenia)
      justification: "Brak poprawki u dostawcy; ticket SEC-123"   # wymagane
      expires: 2026-12-31                # opcjonalne: data ISO YYYY-MM-DD
misconfigurations:
  ignore_ids:
    - id: DS-0026                        # ID albo AVDID reguły (np. AVD-DS-0026)
      justification: "Healthcheck realizuje orkiestrator"
secrets:
  ignore_paths:
    - path: tests/data/*                 # wymagane (wzorzec ścieżki zamiast id)
      justification: "Syntetyczne dane testowe"
      expires: 2026-12-31
    - path: /app/fixtures/**
      justification: "Atrapy tokenów w obrazie demo"
```

Schemat wpisu: `id` (albo `path` w `secrets.ignore_paths`) + `justification` + opcjonalne `expires`; inne klucze są błędem.

- **`justification`**: wymagane, niepusty jednowierszowy tekst, maks. 500 znaków. Trafia do raportów (JSON/HTML) bez zmian, więc **nie wpisuj w nim sekretów**.
- **`expires`**: opcjonalna data w formacie `YYYY-MM-DD` (literał YAML `2026-12-31` albo napis `"2026-12-31"`; data z godziną, inny format, `null` lub pusta wartość = błąd). Data jest liczona w **UTC** i obowiązuje **włącznie** (wyjątek działa jeszcze w dniu `expires`). Brak `expires` = wyjątek bezterminowy.
- **Wygasły wyjątek** nie pomija znalezisk: pasujące znalezisko jest oceniane normalnie (może dać FAIL/WARNING), a w raporcie ma `policy_exception.state: "expired"`. Dodatkowo każdy wygasły wyjątek w polityce – także taki, któremu nic nie odpowiada – podnosi wynik PASS do co najmniej **WARNING** (kod wyjścia `0`, albo `10` przy `ci.fail_on_warning: true`), aby nieaktualnych wyjątków nie dało się przeoczyć. Dotyczy to całego pliku polityki, także gdy dany przebieg nie obejmuje danego rodzaju skanu.
- **Dopasowanie ID**: dokładne, bez wildcardów; `id` musi być pojedynczym identyfikatorem (litery, cyfry, `.` `_` `:` `-`). Dla błędów konfiguracji pasuje `ID` lub `AVDID`.
- **Dopasowanie ścieżek**: dopasowywana jest cała ścieżka (nie sufiks), wielkość liter ma znaczenie, `\` jest traktowany jak `/`. `*` i `?` nie przekraczają `/` (np. `tests/data/*` nie obejmuje `tests/data/sub/x`), `**` obejmuje podkatalogi, pozostałe znaki (także `[`) są dosłowne. Wzorzec złożony wyłącznie z wildcardów i `/` (np. `*`, `**`, `/*`) oraz segment `..` są błędem.
- Duplikaty (ten sam `id`/`path` w jednej liście) są błędem. Jeśli do znaleziska pasuje wiele wpisów (np. `ID` i `AVDID` tej samej reguły), liczy się pierwszy aktywny.
- Błędny typ YAML, brak `justification`, zła data lub nieznany klucz = **ERROR** (kod `3`), nigdy cichy PASS.

**Zgodność wsteczna:** format sprzed tej zmiany (`ignore_ids: ["CVE-1"]`, `ignore_paths: ["tests/*"]`) **nie jest akceptowany**, bo nie da się z niego uzyskać uzasadnienia – świadomie kończy się ERROR z opisem błędu zamiast po cichu tworzyć wyjątki bez uzasadnienia. Zmieniło się też dopasowanie ścieżek (wcześniej `fnmatch`, w którym `*` obejmowało `/`): dawny `/app/*` obejmował całe drzewo, teraz robi to `/app/**`. Puste listy (`[]`) i brak kluczy działają jak dotąd.

**Raporty:** JSON ma blok `exceptions` (`evaluated_on` oraz `entries[]`: `scope`, `id`/`path`, `justification`, `expires`, `state` = `active`/`expired`, `matched_findings`), a znalezisko dopasowane do wyjątku ma pole `policy_exception` (`scope`, `match`, `state`, `justification`, `expires`); `policy_reason` zawiera powód. `policy.*.ignore_*` w raporcie to teraz listy obiektów, dlatego `report_version` = `3`. HTML ma sekcję „Wyjątki polityki". Raporty nie zawierają wartości sekretów – zawierają tylko tekst z pliku polityki (escapowany w HTML).

Pominięte znaleziska nie znikają: w raporcie mają wynik `SUPPRESSED` z powodem, a liczba pominiętych trafia do uzasadnienia decyzji.

## CVSS i poziomy istotności

CVSS jest standardem punktowej oceny podatności. Trivy może dostarczać wynik CVSS i klasyfikację severity; Security Gate nie oblicza własnego CVSS. Aplikacja odczytuje poziomy `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` lub `UNKNOWN` z raportu Trivy i stosuje do nich progi z `policy.yaml`.

## Statusy i kody wyjścia

| Status | Znaczenie | Kod wyjścia |
|---|---|---|
| PASS | brak naruszeń polityki | `0` |
| WARNING | są ostrzeżenia (lub wygasły wyjątek polityki), brak FAIL | `0` (domyślnie, workflow przechodzi) lub `10` gdy `ci.fail_on_warning: true` |
| FAIL | naruszenie polityki (podatność lub błąd konfiguracji ≥ próg, sekret przy `secrets.action: fail`) | `1` |
| ERROR | błąd operacyjny: brak/awaria Trivy, timeout, brak lub niepoprawny JSON, nieobsługiwany schemat, zły plik polityki (w tym wyjątek bez uzasadnienia lub z błędną datą), błąd zapisu raportu | `3` |
| (błędne argumenty) | np. brak celu skanu | `2` (argparse) |

ERROR jest zawsze rozróżnialny od FAIL (inny status i kod, pole `error` w raporcie). Przy ERROR raporty też powstają (o ile da się je zapisać).

**Mapowanie na decyzję ALLOW/BLOCK.** **FAIL** to decyzja **BLOCK** (naruszenie polityki, kod `1`). **PASS** to ALLOW. **WARNING** jest statusem dodatkowym pomiędzy nimi: przepuszcza (kod `0`), ale zostawia widoczne ostrzeżenia, a przy `ci.fail_on_warning: true` blokuje (kod `10`). **ERROR** to nie wykryte naruszenie, lecz niemożność wiarygodnej oceny (fail-closed, kod `3`): krok CI jest czerwony jak przy FAIL, ale raport i liczniki traktują to jako błąd operacyjny. Szczegóły: [dokumentacja techniczna](docs/technical-design.md#mapowanie-statusów-na-decyzję-allowblock).

## Raporty

Metadane raportu obejmują `provenance.commit_sha` (wartość `GITHUB_SHA` w GitHub Actions) oraz `provenance.policy_sha256` (SHA-256 treści załadowanego pliku polityki). Pole `scan_completeness` ma wartość `complete`, `partial` albo `none`. Przy częściowym ERROR raport zachowuje wyniki ukończonych skanów, a nieocenione znaleziska oznacza `UNASSESSED`; cała kontrola nadal ma status ERROR.

Zapisywane w `--output-dir` (domyślnie `reports/`, katalog jest w `.gitignore`):

- `security-gate-report.json` – status, kod wyjścia, powody, liczniki (wg severity), użyta polityka, metadane skanów (artefakt, typ, wersja Trivy, OS, data raportu Trivy), lista znalezisk z wynikiem polityki i błąd operacyjny (jeśli był);
- `security-gate-report.html` – ten sam zestaw danych w czytelnej formie (bez JavaScriptu, bez zasobów zewnętrznych).

Bezpieczeństwo raportów:

- Błędy konfiguracji (`kind: misconfiguration`, skan `config`) to osobny rodzaj znalezisk, nie sekret i nie podatność: w JSON i HTML mają własną sekcję, licznik (`counts.misconfigurations`) i brak pola `value`. Raportowane są: reguła (`id`, `avd_id`), severity, tytuł, typ pliku, plik, numery linii, zalecenie reguły i wynik polityki. Pola Trivy `Message`, `Description` i `CauseMetadata.Code` **nie są czytane** (mogą cytować fragmenty konfiguracji). Sekcja i wiersz podsumowania pojawiają się tylko, gdy wykonano skan konfiguracji.
- Sekrety w obrazie (`scan: image_secret`) to ten sam rodzaj znaleziska (`kind: secret`) co sekrety katalogu (`scan: source`), ale rozróżnialny w `scans[].scan`, `findings[].scan`, w osobnej sekcji HTML („Sekrety w obrazie kontenera") i w uzasadnieniu decyzji („w tym w obrazie: N"). Liczniki `counts.secrets` obejmują oba skany. `scans[].duplicates_removed` podaje, ile powtórzeń scalono (patrz niżej).
- Model znaleziska nie ma pola na wartość sekretu; pola Trivy `Match`, `Code` i `Layer` **nie są nawet czytane**. Dla sekretu raportowane są tylko: reguła, kategoria, severity, tytuł reguły, plik i numery linii; wartość to stałe `[REDACTED]`.
- Wszystkie napisy ze skanera są w HTML escapowane (`html.escape`); testy sprawdzają to dla tytułów, nazw artefaktów i atrybutów, a `tests/test_acceptance_requirements.py` dodatkowo parserem HTML (bez wykonywania JavaScript).
- Komunikaty błędów nie zawierają treści raportów ani diagnostyki `stderr` Trivy; `stderr` jest pomijany dla wszystkich rodzajów skanów.

## Założenia dotyczące JSON Trivy

Obsługiwany jest `SchemaVersion: 2` (format `trivy image/fs --format json`; sprawdzone względem dokumentacji i kodu Trivy v0.77.0).
Parser wymaga `ArtifactName` i oczekiwanego `ArtifactType` (`container_image` dla obrazu; `filesystem`/`repository` dla katalogu), aby podmieniony plik nie dał fałszywego PASS.
Raport konfiguracji (`--misconfig`) wymaga `ArtifactType` `filesystem`/`repository` i czyta wyłącznie `Misconfigurations`; `Vulnerabilities`/`Secrets` w takim raporcie są ignorowane, a parsery obrazu i sekretów ignorują `Misconfigurations`. Wpis z `Status: PASS` (reguła spełniona) nie jest znaleziskiem; wpis bez `Status` lub z innym statusem jest liczony zachowawczo jako znalezisko. `Misconfigurations` niebędące listą obiektów → ERROR.
Raport sekretów obrazu (`--image-secrets*`) zawiera wyniki skanowania plików warstw (`--scanners secret`) i konfiguracji obrazu (`--image-config-scanners secret`, w tym ENV). Parser czyta wyłącznie metadane `Secrets`; nie odczytuje pól `Match`, `Code`, `Layer` ani treści konfiguracji.
Opcja skanowania konfiguracji obrazu jest dostarczana natywnie przez Trivy 0.77.0: [dokumentacja Trivy v0.77.0](https://github.com/aquasecurity/trivy/blob/v0.77.0/docs/guide/target/container_image.md).
Deduplikacja sekretów obrazu: powtórzony wpis scalany jest wg klucza `(RuleID, Target, StartLine, EndLine)` (warstwa `Layer` nie wchodzi do klucza i nie jest czytana); zostaje pierwsze wystąpienie z najwyższą severity. To zabezpieczenie defensywne: w lokalnej próbie z prawdziwym Trivy 0.77.0 ten sam plik w dwóch warstwach dał jeden wpis, więc powtórzenia są raczej wyjątkiem. Deduplikacja nie dotyczy sekretów katalogu.
Brak `Results` / `Vulnerabilities` / `Secrets` / `Misconfigurations` (lub `null`) = brak znalezisk, tak jak zapisuje to Trivy dla czystego skanu.
Nieznana lub brakująca `Severity` → `UNKNOWN`; brakujące pola opisowe dostają puste wartości lub placeholdery, a znaleziska nie są pomijane.
Zła struktura (np. `Results` nie jest listą) → ERROR.

## Demo

### 1. Offline (bez Trivy i Dockera) – deterministyczne

Fixtures w `tests/fixtures/` to syntetyczne raporty w formacie Trivy (fikcyjne ID `CVE-2099-*`, brak prawdziwych sekretów):

```bash
python -m security_gate scan --image-report tests/fixtures/trivy_image_clean.json   --source-report tests/fixtures/trivy_secrets_clean.json  # PASS, kod 0
python -m security_gate scan --image-report tests/fixtures/trivy_image_warning.json                                                           # WARNING, kod 0
python -m security_gate scan --image-report tests/fixtures/trivy_image_fail.json    --source-report tests/fixtures/trivy_secrets_found.json  # FAIL, kod 1
python -m security_gate scan --image-report tests/fixtures/malformed.json                                                                     # ERROR, kod 3
python -m security_gate scan --misconfig-report tests/fixtures/trivy_config_clean.json                                                        # PASS, kod 0
python -m security_gate scan --misconfig-report tests/fixtures/trivy_config_warning.json                                                      # WARNING, kod 0
python -m security_gate scan --misconfig-report tests/fixtures/trivy_config_fail.json                                                         # FAIL, kod 1
python -m security_gate scan --misconfig-report tests/fixtures/trivy_config_malformed_results.json                                            # ERROR, kod 3
python -m security_gate scan --image-secrets-report tests/fixtures/trivy_image_secrets_clean.json                                              # PASS, kod 0
python -m security_gate scan --image-secrets-report tests/fixtures/trivy_image_secrets_found.json                                              # FAIL, kod 1
python -m security_gate scan --image-secrets-report tests/fixtures/trivy_image_secrets_malformed.json                                          # ERROR, kod 3
```

### 2. Na żywo (Trivy + Docker)

```bash
docker build -t demo-app:local examples/demo-app
python -m security_gate scan --image demo-app:local --source examples/demo-app
```

Skan na żywo zależy od aktualnej bazy Trivy i obrazu `python:3.13-slim`, więc wynik może się zmieniać. Wykryte podatności mogą spowodować FAIL; to prawidłowe działanie bramki, a nie błąd demo.

Zaobserwowany wynik (job `gate` w CI, przebieg [`50831901329`](https://github.com/BartoszBowszys/Projekt_Inzynierski/actions/runs/50831901329), commit `fe5d7e7`, 2026-12-21): **FAIL, kod 1** — 219 podatności, w tym **56 HIGH** (powyżej progu `fail_threshold: HIGH`), 94 WARNING (74 MEDIUM + 20 UNKNOWN), 0 sekretów, 1 × `DS-0026` LOW. Szczegóły i źródło: [raport walidacji](docs/final-validation-report.md#skan-na-żywo-obrazu-demo-app-w-ci). Czerwony job `gate` na `main` jest więc **oczekiwanym egzekwowaniem polityki**, a nie awarią CI (testy i job kontrolny przechodzą, raporty są wgrywane).

### 3. Deterministyczne demo blokady (kontrolowany raport)

Aby zawsze pokazać FAIL bez zależności od bieżącego obrazu i bazy podatności, użyj syntetycznego raportu Trivy z kontrolowanymi podatnościami:

```bash
python -m security_gate scan \
    --image-report tests/fixtures/trivy_image_fail.json \
    --policy config/policy.yaml \
    --output-dir reports-demo-fail
```

To polecenie powinno zwrócić kod `1` i status **FAIL**. Raport będzie zawierał kontrolowane podatności HIGH/CRITICAL z fikcyjnymi identyfikatorami. Fixture nie dowodzi, że Trivy wykrywa te podatności w obrazie; demonstruje autorski parser, politykę, raportowanie i blokadę pipeline na podstawie wejściowego JSON.
Do zobaczenia FAIL z powodu sekretu użyj syntetycznego, fałszywego tokenu generowanego w czasie działania (repozytorium nie zawiera ciągów podobnych do poświadczeń):

```bash
python -m security_gate scan --source "$(python examples/make_demo_secret.py)"
```

Ten sam wzorzec fałszywego tokenu (`ghp_…`) jest wykrywany przez Trivy 0.77.0 w teście live scenariusza `secret-fail` (`tests/test_example_scenarios.py`, skan sekretów obrazu: plik i ENV → FAIL, bez ujawnienia wartości). Dla skanu katalogu (`--source`) z tym tokenem nie ma osobnego testu; wykrywanie zależy od reguł Trivy (patrz ograniczenia).

### 4. Cztery odizolowane aplikacje scenariuszowe

Zestaw `examples/scenarios/` zawiera `warning-app`, `vulnerable-fail` i `secret-fail`; istniejący `examples/safe-pass/` jest użyty jako scenariusz PASS. WARNING i podatności FAIL są deterministyczne na syntetycznych raportach. Sekret FAIL jest tworzony w czasie działania i zweryfikowany live z Trivy. Dodatkowy scenariusz `vulnerable-deps` instaluje w obrazie testowym jedną przypiętą, celowo podatną zależność (`urllib3==1.24.1`) i daje FAIL w skanie live (zależność nie należy do projektu). Misconfiguration jest pokryte fixture i testami live (macierz w README scenariuszy). Instrukcje i ograniczenia: [examples/scenarios/README.md](examples/scenarios/README.md).

## CI (GitHub Actions)

Workflow `.github/workflows/security-gate.yml` (push do `main`, pull request, ręcznie) ma dwa joby:

- **`gate`**: instalacja pakietu → `pytest` (testy jednostkowe; testy `live` pomijane) → instalacja Trivy (**v0.77.0**, zmienna `TRIVY_VERSION`) → `pytest -m live` (testy integracyjne z Trivy i Dockerem) → budowa `examples/demo-app` → `security-gate scan` (podatności i sekrety obrazu, sekrety i konfiguracja `examples/demo-app`) → wgranie raportów jako artefakt `security-gate-reports`.
- **`report-upload-after-fail`**: bramka na kontrolowanych raportach z oczekiwanym PASS, FAIL i ERROR; po każdym przypadku sprawdza wynik i upload artefaktu (`security-gate-pass-test-report`, `security-gate-fail-test-report`, `security-gate-error-test-report`). Ograniczone `continue-on-error` występuje wyłącznie w krokach kontrolowanego FAIL i ERROR, aby następnie sprawdzić wynik oczekiwany; główny krok bramki w jobie `gate` nie maskuje FAIL ani ERROR.

- Krok wgrywania ma `if: always()`, więc raporty zostają zachowane także przy FAIL, WARNING-jako-błąd i ERROR.
- Workflow **przechodzi** dla PASS i WARNING (domyślnie), a **nie przechodzi** dla FAIL (kod 1), ERROR (kod 3) i – po włączeniu `ci.fail_on_warning` – WARNING (kod 10).
- Akcje zewnętrzne są przypięte do SHA commitów (tag w komentarzu): `actions/checkout` v6.1.0, `actions/setup-python` v6.3.0,
  `aquasecurity/setup-trivy` v0.3.1, `actions/upload-artifact` v7.0.2. SHA zostały pobrane z tagów repozytoriów przez `git ls-remote`; przy aktualizacji zweryfikuj je ponownie.
- Uprawnienia ograniczone do `contents: read`.
- Osobny workflow `.github/workflows/ci-timing-baseline.yml` (tylko ręcznie) wykonuje samo `checkout` + `docker build`, jako przebieg referencyjny do badania narzutu czasowego bramki; protokół pomiaru i zastrzeżenia: [docs/ci-timing-research.md](docs/ci-timing-research.md). Seria 10 + 10 przebiegów (2026-12-21, commit `f282faa`): mediana czasu jobu baseline **13,5 s**, pełnego jobu `gate` **44,0 s** (różnica +30,5 s, zakresy rozłączne, test permutacyjny p ≈ 0,00057). Sam krok bramki trwa ~4 s; większość narzutu to testy `live`.

## Podsumowanie audytu

Wyniki audytu, pokryte scenariusze, aktualny wynik GitHub Actions i znane ograniczenia opisuje [docs/audit.md](docs/audit.md).

## Struktura repozytorium

```
src/security_gate/   cli.py  trivy.py (runner)  parser.py  models.py  policy.py  reports.py  errors.py
config/policy.yaml   przykładowa polityka
examples/demo-app/   aplikacja + Dockerfile;  examples/make_demo_secret.py – fałszywy token do demo
examples/safe-pass/  minimalny obraz do rzeczywistego scenariusza PASS
examples/scenarios/  warning-app, vulnerable-fail, secret-fail, vulnerable-deps (README po polsku)
scripts/             ci_timing.py (protokół pomiaru czasu CI), evaluate_scenarios.py (metryki scenariuszy)
docs/                technical-design.md, technical.md, final-validation-report.md, evaluation-metrics.md, ci-timing-research.md, audit.md
docs/ci-timing-data/ dane serii pomiarowej CI (runs.json, ci-timing.csv, summary.md, trigger.log)
tests/               testy pytest + tests/fixtures (syntetyczne raporty Trivy)
.github/workflows/   security-gate.yml (bramka + job kontrolny), ci-timing-baseline.yml (przebieg referencyjny do pomiaru czasu)
```

## Ograniczenia

- **Brak własnego wykrywania**: nie twierdzimy nic o skuteczności/dokładności Trivy; fałszywe alarmy i pominięcia są możliwe. Wynik zależy od aktualnych baz Trivy (skan na żywo nie jest powtarzalny w czasie).
- Skan obrazu podatności używa `--scanners vuln`; skan sekretów obrazu używa `--scanners secret --image-config-scanners secret` i obejmuje pliki w warstwach oraz konfigurację obrazu (w tym ENV). Skan katalogu używa `--scanners secret`, a skan konfiguracji `--scanners misconfig`.
- Skan konfiguracji ocenia pliki, które Trivy rozpozna w podanym katalogu (np. Dockerfile); zależy od zestawu reguł Trivy (może wymagać pobrania reguł z sieci), więc wynik może się zmieniać między wersjami. Lokalny skan prawdziwym Trivy 0.77.0 wykrył w Dockerfile demo regułę `DS-0026` (LOW, brak `HEALTHCHECK`); parser i polityka są dodatkowo sprawdzone syntetycznymi fixtures.
- Źródło obrazu wybiera Trivy (domyślnie kolejno Docker, containerd, Podman, rejestr zdalny); uwierzytelnianie do prywatnych rejestrów zależy od środowiska, bramka go nie obsługuje.
- Parser obsługuje wyłącznie `SchemaVersion: 2`; inna wersja da ERROR.
- Ścieżki sekretów obrazu są ścieżkami wewnątrz obrazu (wiodący `/`); raport nie wskazuje warstwy, w której leży plik (`Layer` nie jest czytane).
- Dla sekretów nie raportujemy fragmentu kodu (świadomie – to bezpieczniejsze, ale mniej wygodne).
- Podatności są skanowane wyłącznie w obrazie (`trivy image --scanners vuln`); pliki manifestów (`requirements.txt`, lockfile) w katalogu źródłowym nie są analizowane. Zależności aplikacji są oceniane po zainstalowaniu w obrazie (patrz scenariusz `vulnerable-deps`); `demo-app` nie ma własnych zależności.
- Brak bazy danych, dashboardu, historii wyników i trendów (poza zakresem MVP).
- Data `expires` wyjątków jest liczona względem zegara systemowego (UTC) w chwili uruchomienia; bramka nie weryfikuje treści uzasadnień ani nie przypomina o zbliżającym się terminie (tylko ostrzega po jego upływie).
- Wynik skanu na żywo może się zmienić po aktualizacji obrazu bazowego lub bazy podatności Trivy.
- Limity pobierania bazy Trivy z rejestru (rate limit) mogą powodować przejściowy ERROR w CI.

## Status weryfikacji (środowisko deweloperskie)

- Lokalnie 2026-12-21: `python -m pytest -q -rs` -> **333 passed, 0 skipped** (320 w stanie scalonym w PR #6, w tym 22 testy akceptacyjne z `tests/test_acceptance_requirements.py`, + 2 testy scenariusza `vulnerable-deps` + 11 testów skryptów pomiarowych). `python -m pytest -m live -q -rs` -> **7 passed, 326 deselected**. Pozostało jedno ostrzeżenie deprecacyjne z wtyczki `anyio`/pytest.
- Metryki poprawności decyzji (scenariusz → oczekiwany → faktyczny; 20 scenariuszy deterministycznych i 9 live, definicje i mianowniki) opisuje [docs/evaluation-metrics.md](docs/evaluation-metrics.md); to ocena decyzji bramki, nie skuteczności wykrywania Trivy.
- Deterministyczny pełny PASS można odtworzyć bez Docker/Trivy z czterech czystych fixture: `python -m security_gate scan --image-report tests/fixtures/trivy_image_clean.json --source-report tests/fixtures/trivy_secrets_clean.json --image-secrets-report tests/fixtures/trivy_image_secrets_clean.json --misconfig-report tests/fixtures/trivy_config_clean.json --policy config/policy.yaml --output-dir reports-pass`. Oczekiwany status: PASS, kod 0. To test autorskiego przetwarzania i polityki, nie dowód skanowania realnego obrazu.
- Rzeczywisty pełny skan obrazu `security-gate-safe-pass:local` zakończył się **PASS**, kod 0. Obraz `FROM scratch` został poddany skanom podatności, sekretów obrazu (warstwy i konfiguracja), sekretów katalogu źródłowego oraz misconfiguration. Wynik: 0 podatności, 0 sekretów, jedno nieblokujące `DS-0026` LOW (brak `HEALTHCHECK`). Digest: `sha256:45fbbca3764e2246185758f0c23e802b2b63e7fd3b82a69a59ae7ffa47f203a7`. Raporty: `reports-safe-live-final/security-gate-report.json` i `.html`.
- Audyt lokalnych i pobranych z GitHub Actions raportów nie znalazł użytych markerów testowych. Artefakty z runów `50820272019` (`main`) i `50817500959` (PR #4): 16 plików sprawdzonych, 0 trafień. Surowe JSON Trivy są obsługiwane w katalogach tymczasowych i usuwane po parsowaniu; workflow publikuje wyłącznie `reports/`. Diagnostyka `stderr` Trivy nie trafia do wyjątków ani logów.
- Rzeczywisty PASS jest migawką, nie gwarancją przyszłych wyników. Szczegóły zakresu sprawdzenia i ograniczeń zawiera [audyt](docs/audit.md).

Szczegóły architektury opisuje [dokumentacja techniczna](docs/technical-design.md) (w tym uzasadnienie wyboru Trivy), a migawkę walidacji — [raport końcowy](docs/final-validation-report.md).
