# Security Gate — projekt techniczny (materiał do rozdziału 2)

Dokument opisuje system **w stanie faktycznie zaimplementowanym** w repozytorium (kod w `src/security_gate/`, polityka w `config/policy.yaml`, workflow w `.github/workflows/security-gate.yml`, testy w `tests/`). Stan kodu: gałąź `main` po scaleniu PR #6 — commit `fe5d7e7` (głowa PR #6: `f03d834`; drzewo plików identyczne). Poza kodem opisano materiały badawcze dodane po tym commicie: workflow referencyjny `ci-timing-baseline.yml`, skrypty `scripts/ci_timing.py` i `scripts/evaluate_scenarios.py` oraz scenariusz `examples/scenarios/vulnerable-deps` (nie zmieniają kodu `src/` ani polityki). Nie opisuje funkcji planowanych. Wyniki weryfikacji (testy, przebiegi CI, skan live) znajdują się w osobnych dokumentach: [final-validation-report.md](final-validation-report.md), [evaluation-metrics.md](evaluation-metrics.md), [ci-timing-research.md](ci-timing-research.md).

Uwaga terminologiczna: Security Gate **analizuje obrazy kontenerów i pliki wejściowe** (statyczne artefakty). Nie monitoruje działających kontenerów ani hosta.

---

## 2.1. Założenia i wymagania systemu

### Cel rozwiązania

Security Gate to bramka bezpieczeństwa (*security gate*) dla aplikacji kontenerowych w procesie CI/CD. Dla wskazanego obrazu Docker i katalogu projektu:

1. uruchamia skanowanie narzędziem **Trivy** (wyniki w formacie JSON),
2. waliduje i normalizuje wyniki do własnego modelu znalezisk,
3. ocenia znaleziska według konfigurowalnej polityki YAML,
4. wydaje decyzję **PASS / WARNING / FAIL** (albo **ERROR**, gdy kontroli nie da się wiarygodnie wykonać),
5. zapisuje raporty JSON i HTML oraz zwraca kod wyjścia, który blokuje lub przepuszcza dalszy etap pipeline'u.

Projekt **nie jest własnym skanerem**. Wykrywanie podatności, sekretów i błędów konfiguracji należy do Trivy; część autorska to uruchamianie skanerów, parsowanie i normalizacja, silnik polityk, podejmowanie decyzji oraz raportowanie. CVSS nie jest obliczany przez aplikację — aplikacja odczytuje poziom istotności (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, `UNKNOWN`) dostarczony przez Trivy i porównuje go z progami z YAML.

### Zakres projektu

Cztery niezależne skany Trivy, każdy parsowany osobnym parserem i łączony dopiero po normalizacji:

| Skan (`scan`) | Polecenie Trivy (uproszczone) | Rodzaj znaleziska (`kind`) |
|---|---|---|
| `image` | `trivy image --scanners vuln` | `vulnerability` |
| `image_secret` | `trivy image --scanners secret --image-config-scanners secret` | `secret` (pliki w warstwach obrazu oraz zapisana konfiguracja obrazu, w tym `ENV`) |
| `source` | `trivy fs --scanners secret` | `secret` (pliki katalogu źródłowego) |
| `config` | `trivy fs --scanners misconfig` | `misconfiguration` (m.in. Dockerfile) |

Do zakresu należą także: polityka YAML z wyjątkami (uzasadnienie + opcjonalna data wygaśnięcia), raporty JSON/HTML, integracja z GitHub Actions oraz wgrywanie raportów jako artefaktów.

Poza zakresem (nie ma ich w kodzie): własny silnik wykrywania, baza danych, panel WWW, historia wyników i trendy, monitorowanie działających kontenerów, obsługa uwierzytelniania do prywatnych rejestrów.

### Wymagania funkcjonalne

| ID | Wymaganie | Realizacja w kodzie |
|---|---|---|
| FR-1 | Uruchomienie wybranych skanów Trivy (podatności obrazu, sekrety obrazu wraz z konfiguracją, sekrety katalogu, misconfiguration) bez powłoki, z limitem czasu. | `trivy.py` (`scan_image`, `scan_image_secrets`, `scan_source`, `scan_config`), `cli.py` |
| FR-2 | Możliwość oceny gotowych raportów Trivy JSON bez uruchamiania Trivy (tryb offline). | opcje `--*-report` w `cli.py`, funkcje `load_*_report` w `parser.py` |
| FR-3 | Walidacja i normalizacja raportów Trivy (`SchemaVersion: 2`, sprawdzenie `ArtifactType`) do wspólnego modelu `Finding`. | `parser.py`, `models.py` |
| FR-4 | Nieprzechowywanie wartości sekretów: parser nie czyta pól `Match`, `Code`, `Layer`; w raporcie wartość to `[REDACTED]`. | `parser.py` (`_secret_finding`), `models.py` (`Finding.to_dict`) |
| FR-5 | Ocena znalezisk według polityki YAML: niezależne progi dla podatności i błędów konfiguracji, osobna akcja dla sekretów. | `policy.py` (`_evaluate_vuln`, `_evaluate_misconfig`, `_evaluate_secret`) |
| FR-6 | Wyjątki polityki z obowiązkowym uzasadnieniem i opcjonalną datą `expires`; wygasły wyjątek nie jest stosowany i podnosi wynik co najmniej do WARNING. | `policy.py` (`PolicyException`, `_apply_exceptions`, `evaluate`) |
| FR-7 | Decyzja PASS / WARNING / FAIL oraz ERROR dla błędów operacyjnych (błąd Trivy, niepoprawny JSON/YAML, błąd zapisu raportu); ERROR nigdy nie jest PASS. | `cli.py` (`run_scan`), `reports.py` (`build_report`), `errors.py` |
| FR-8 | Deterministyczne kody wyjścia: 0 / 1 / 2 / 3 / 10. | `policy.py` (`exit_code_for`), `cli.py` |
| FR-9 | Raporty JSON i HTML (z escapowaniem danych wejściowych), w tym raport częściowy przy ERROR (ukończone skany zachowane jako `UNASSESSED`). | `reports.py` |
| FR-10 | Metadane pochodzenia raportu: commit SHA (`GITHUB_SHA`), SHA-256 pliku polityki, metadane skanów (wersja Trivy, digest obrazu, czas raportu Trivy). | `reports.py`, `models.py` (`ScanResult`) |
| FR-11 | Workflow GitHub Actions: testy, instalacja przypiętego Trivy, testy live, budowa obrazu demo, uruchomienie bramki, wgranie raportów po każdym wyniku (`if: always()`). | `.github/workflows/security-gate.yml` |
| FR-12 | Automatyczny test poprawności bramki w CI: kontrolowane PASS, FAIL i ERROR z potwierdzeniem uploadu raportu. | job `report-upload-after-fail` |

### Wymagania niefunkcjonalne

- **Rozdzielność odpowiedzialności** — uruchamianie skanera, parsowanie, polityka, raportowanie i CLI są w osobnych modułach; polityka i raporty działają wyłącznie na modelu `Finding`.
- **Bezpieczeństwo sekretów** — model znaleziska nie ma pola na wartość sekretu; komunikaty błędów nie cytują treści raportów; stderr Trivy jest pomijany dla każdego rodzaju skanu; wyjątki nieoczekiwane są raportowane bez treści wyjątku.
- **Bezpieczne zachowanie przy błędach** — błąd skanera, niepoprawny JSON/YAML, nieobsługiwana wersja schematu, błąd zapisu raportu dają ERROR, nigdy PASS.
- **Konfigurowalność bez zmian w kodzie** — progi, akcje i wyjątki znajdują się w `config/policy.yaml`; nieznany klucz lub zła wartość to ERROR.
- **Wywołanie zewnętrznego procesu** — tablica argumentów (bez `shell=True`), walidacja nazwy obrazu (brak wiodącego `-`), limit czasu (domyślnie 600 s), przypięta wersja Trivy w CI.
- **Odtwarzalność testów** — logika jest testowana na syntetycznych fixture (`tests/fixtures/`); testy oznaczone `live` wymagają Trivy, a test sekretów obrazu także Docker daemon.
- **Przenośność** — Python ≥ 3.10; jedyna zależność uruchomieniowa to PyYAML.

### Ograniczenia

Opisane w sekcji [2.7](#27-ograniczenia).

---

## 2.2. Architektura systemu

### Główne komponenty

- **Repozytorium kodu** — aplikacja demonstracyjna `examples/demo-app/` (`app.py`, `Dockerfile`), polityka `config/policy.yaml`, kod bramki.
- **GitHub Actions** — orkiestracja: testy, instalacja Trivy, budowa obrazu, uruchomienie bramki, upload raportów.
- **Trivy** (zewnętrzny) — wykrywanie podatności, sekretów i błędów konfiguracji; zapis wyników w JSON.
- **Moduł `security_gate`** (autorski) — runner, parser, model, silnik polityk, raporty, CLI.
- **Docker** — zbudowanie obrazu skanowanego przez Trivy.

### Diagram architektury

```mermaid
flowchart LR
    SRC["Repozytorium:<br/>kod, Dockerfile,<br/>config/policy.yaml"] --> GHA["GitHub Actions"]
    GHA -->|docker build| IMG["Obraz Docker"]
    GHA -->|python -m security_gate scan| CLI["cli.py<br/>koordynacja, kody wyjścia"]

    CLI --> RUN["trivy.py<br/>uruchomienie procesu Trivy"]
    IMG --> TRIVY
    SRC --> TRIVY
    RUN --> TRIVY[["Trivy v0.77.0<br/>image vuln / image secret+config<br/>fs secret / fs misconfig"]]
    TRIVY -->|JSON tymczasowy| PARSER["parser.py<br/>walidacja i normalizacja"]
    OFFLINE["Gotowe raporty Trivy JSON<br/>(--*-report, fixtures)"] --> PARSER

    PARSER --> MODEL["models.py<br/>Finding, ScanResult"]
    POLICY["config/policy.yaml"] --> ENGINE["policy.py<br/>walidacja YAML,<br/>wyjątki, ocena"]
    MODEL --> ENGINE
    ENGINE --> DECISION["Decision:<br/>PASS / WARNING / FAIL"]
    DECISION --> REPORT["reports.py<br/>JSON + HTML"]
    MODEL --> REPORT
    CLI -. "błąd operacyjny → ERROR" .-> REPORT
    DECISION --> CLI
    REPORT --> FILES["reports/<br/>security-gate-report.json/.html"]
    CLI -->|kod wyjścia 0/1/3/10| GHA
    FILES -->|upload-artifact, if: always| ART["Artefakt GitHub Actions"]
```

### Relacje i przepływ danych

1. `cli.py` wczytuje politykę (`load_policy`) — błąd polityki kończy kontrolę jako ERROR.
2. Dla każdego wskazanego celu uruchamiany jest osobny skan (`trivy.py`) albo wczytywany gotowy raport (`--*-report`). Trivy zapisuje JSON do katalogu tymczasowego, który jest usuwany po sparsowaniu.
3. `parser.py` waliduje strukturę (`SchemaVersion == 2`, oczekiwany `ArtifactType`) i tworzy obiekty `Finding` w obiekcie `ScanResult`. Parser czyta tylko wybrane pola metadanych.
4. Dopiero po sparsowaniu wszystkich skanów `cli.py` łączy znaleziska i przekazuje je do `policy.evaluate`.
5. `evaluate` przypisuje każdemu znalezisku wynik (`FAIL`, `WARNING`, `OK`, `SUPPRESSED`) i wyznacza status całej kontroli.
6. `reports.build_report` składa raport (status, kod wyjścia, powody, liczniki, polityka, wyjątki, metadane skanów, znaleziska); `write_reports` zapisuje JSON i HTML.
7. `cli.py` zwraca kod wyjścia; GitHub Actions blokuje krok przy kodzie niezerowym, a raporty są wgrywane niezależnie od wyniku.

Błąd operacyjny na dowolnym etapie (`GateError` lub nieoczekiwany wyjątek) przerywa kolejne skany, ale raport i tak jest budowany: z ukończonymi skanami (`scan_completeness: partial`, znaleziska `UNASSESSED`) i statusem ERROR.

### Odpowiedzialność modułów

| Moduł | Odpowiedzialność |
|---|---|
| `cli.py` | Parsowanie argumentów (`scan`; cele `--image`, `--image-secrets`, `--source`, `--misconfig` lub odpowiadające `--*-report`; `--policy`, `--output-dir`, `--trivy-path`, `--timeout`), koordynacja kroków, obsługa błędów, wydruk podsumowania, kod wyjścia. Nie zawiera reguł oceny. |
| `trivy.py` | Uruchamianie Trivy jako procesu (tablica argumentów, timeout, walidacja nazwy obrazu), tymczasowy plik wyjściowy, odczyt wersji Trivy, tłumaczenie awarii na `ScanError`. |
| `parser.py` | Wczytanie JSON, walidacja schematu i typu artefaktu, normalizacja podatności / sekretów / misconfiguration do `Finding`, deduplikacja sekretów obrazu, pomijanie pól mogących zawierać wartości sekretów. |
| `models.py` | `Finding` (wspólny model znaleziska), `ScanResult` (wynik jednego skanu + metadane), `Status`, kolejność poziomów istotności. |
| `policy.py` | Wczytanie i walidacja YAML (`Policy`), wyjątki (`PolicyException`), ewaluacja znalezisk, decyzja (`Decision`), mapowanie statusu na kod wyjścia. |
| `reports.py` | Budowa słownika raportu, zapis JSON i HTML (escapowanie, bez JavaScriptu i zasobów zewnętrznych), metadane pochodzenia, status kompletności skanu. |
| `errors.py` | Hierarchia błędów operacyjnych: `GateError` → `ScanError`, `ReportParseError`, `PolicyError`. |
| `__main__.py` | Uruchomienie `python -m security_gate`. |
| `config/policy.yaml` | Domyślna polityka (konfiguracja, nie kod). |
| `.github/workflows/security-gate.yml` | Automatyzacja CI/CD (opis w 2.5). |

---

## 2.3. Wykorzystane technologie

| Technologia | Rola w projekcie | Szczegóły zgodne z repozytorium |
|---|---|---|
| **Python** | Język implementacji bramki. | `requires-python >= 3.10`; lokalnie testowane na 3.13, CI używa 3.12. Pakiet `security-gate` 0.1.0 (setuptools, układ `src/`). |
| **Trivy** | Zewnętrzny skaner: podatności, sekrety, misconfiguration. | W CI przypięty `TRIVY_VERSION: v0.77.0` (akcja `aquasecurity/setup-trivy`). Opcja `--image-config-scanners secret` jest natywna dla Trivy 0.77.0. |
| **Docker** | Budowa obrazu demonstracyjnego i obrazu testowego z fikcyjnym sekretem; źródło obrazu dla Trivy. | `docker build -t demo-app:ci examples/demo-app`; obraz bazowy demo: `python:3.13-slim`. |
| **GitHub Actions** | Automatyzacja CI/CD. | Wyzwalacze: `push` na `main`, `pull_request`, `workflow_dispatch`; uprawnienia `contents: read`; akcje przypięte do SHA commitów. |
| **YAML** | Format polityki (`config/policy.yaml`). | Wczytywanie przez `yaml.safe_load` (PyYAML ≥ 6.0). |
| **JSON** | Format wyjścia Trivy (`--format json`, `SchemaVersion: 2`) i raportu bramki (`report_version: 3`). | `security-gate-report.json`. |
| **HTML** | Czytelny raport dla człowieka. | `security-gate-report.html`; dane escapowane `html.escape`. |
| **pytest** | Testy jednostkowe, CLI i integracyjne (`live`). | `pytest >= 7.4` (extras `dev`); znacznik `live` zdefiniowany w `pyproject.toml`. |
| **Mermaid** | Diagramy w dokumentacji. | Tylko w plikach `.md`. |

### Dlaczego Trivy (a nie osobne narzędzie do sekretów, np. Gitleaks)

Zaimplementowany jest **jeden** skaner: Trivy. Wybór uzasadniają wymagania projektu, a nie porównanie wydajności czy skuteczności narzędzi (takiego porównania **nie** wykonano i nie jest ono tu twierdzone):

1. **Jedno narzędzie, trzy rodzaje wykrywania.** Wymagania obejmują podatności obrazu, sekrety i błędy konfiguracji. Trivy realizuje wszystkie trzy przez te same polecenia (`--scanners vuln|secret|misconfig`); osobny skaner sekretów nie pokryłby pozostałych dwóch, więc wymagałby i tak drugiego narzędzia i drugiego formatu wyjścia.
2. **Jeden format wyjścia.** Każdy skan zapisuje JSON `SchemaVersion: 2`, parsowany tym samym frameworkiem (`parser.py`) do wspólnego modelu `Finding`. Utrzymywany jest jeden kontrakt danych i jedna wersja narzędzia przypięta w CI (`v0.77.0`).
3. **Źródła i obrazy.** Trivy skanuje zarówno katalog (`trivy fs`), jak i obraz kontenera (`trivy image`), w tym zapisaną w obrazie konfigurację (np. `ENV`) przez `--image-config-scanners secret`. Dzięki temu sekrety są sprawdzane w kodzie źródłowym **i** w gotowym obrazie tym samym mechanizmem.
4. **Prostota CI.** Jedna akcja instalacyjna (`aquasecurity/setup-trivy`, przypięta do SHA) i jeden proces zewnętrzny uruchamiany jako tablica argumentów.

Gitleaks jest narzędziem wyspecjalizowanym w wykrywaniu sekretów: według jego dokumentacji skanuje repozytoria git, katalogi/pliki i dane ze stdin ([README projektu Gitleaks](https://github.com/gitleaks/gitleaks)). Nie jest użyty w kodzie, workflow, testach ani zależnościach; w repozytorium nie ma żadnego wpisu o Gitleaks. Jeśli w bibliografii pracy znajduje się pozycja o Gitleaks (bibliografia nie jest częścią repozytorium), należy ją usunąć albo przenieść do sekcji „rozważane alternatywy” bez twierdzeń o porównaniu. Ograniczenie wyboru: jakość wykrywania sekretów zależy od reguł Trivy (patrz 2.7), a ewentualnie lepsza skuteczność wyspecjalizowanego skanera sekretów nie była badana.

---

## 2.4. Implementacja modułów

### Uruchamianie skanowania (`trivy.py`)

Każdy skan to osobne wywołanie procesu, np.:

```text
trivy image --format json --no-progress --skip-version-check --disable-telemetry \
      --scanners vuln --timeout <N>s --output <tmp>/image.json <obraz>
trivy image ... --scanners secret --image-config-scanners secret ... <obraz>
trivy fs    ... --scanners secret    ... <katalog>
trivy fs    ... --scanners misconfig ... <katalog>
```

- Wynik trafia do pliku w katalogu tymczasowym (`tempfile.TemporaryDirectory`), który po sparsowaniu jest usuwany.
- Nie jest używany `--exit-code`, więc kod wyjścia Trivy różny od 0 oznacza błąd operacyjny (`ScanError`), a nie „znaleziono podatności”.
- Brak pliku wykonywalnego, przekroczenie limitu czasu i `OSError` są tłumaczone na `ScanError` z komunikatem bez treści raportu.
- `stderr` Trivy jest pomijany we wszystkich skanach i nie trafia do wyjątków ani logów, ponieważ diagnostyka może zawierać kontekst pochodzący z analizowanych plików.
- Wersja Trivy jest odczytywana osobnym wywołaniem `trivy version --format json` (best-effort) i trafia do metadanych skanu.

### Parsery wyników (`parser.py`)

- Wymagane: `SchemaVersion == 2` oraz `ArtifactType` zgodny z typem skanu (`container_image` dla obrazu; `filesystem`/`repository` dla katalogu). Inny schemat lub typ to `ReportParseError` (ERROR).
- Brak `Results` / `Vulnerabilities` / `Secrets` / `Misconfigurations` (lub `null`) oznacza brak znalezisk — tak zapisuje Trivy czysty skan. Pole o złej strukturze (np. `Results` nie jest listą) to ERROR.
- Nieznana lub brakująca `Severity` jest mapowana na `UNKNOWN`; tekst jest przycinany i pozbawiany znaków nowej linii.
- Parser **podatności** odczytuje: ID (CVE/GHSA…), pakiet, wersję zainstalowaną i poprawioną, status, tytuł, URL, severity.
- Parser **sekretów** (katalog i obraz) odczytuje wyłącznie: `RuleID`, `Category`, `Severity`, `Title`, `StartLine`, `EndLine` i ścieżkę (`Target`). Pola `Match`, `Code` i `Layer` nie są czytane.
- Parser **misconfiguration** odczytuje: `ID`, `AVDID`, `Title`, `Severity`, `Resolution`, `PrimaryURL`, `Status`, `Type`, `Target` i linie z `CauseMetadata`. Pola `Message`, `Description` i `CauseMetadata.Code` nie są czytane. Wpis o `Status: PASS` nie jest znaleziskiem; brak statusu lub inny status liczone są zachowawczo jako znalezisko.
- Każdy parser czyta tylko „swoją” sekcję raportu, więc rodzaje znalezisk się nie mieszają.
- **Deduplikacja** sekretów obrazu (tylko skan `image_secret`): klucz `(RuleID, Target, StartLine, EndLine)`; zostaje pierwsze wystąpienie z najwyższą severity, a liczba scalonych trafia do `duplicates_removed`.

### Wspólny model znalezisk (`models.py`)

`Finding` (niemutowalny `dataclass`) zawiera m.in. `kind` (`vulnerability` | `secret` | `misconfiguration`), `scan` (`image` | `image_secret` | `source` | `config`), `id`, `severity`, `title`, `target`, a zależnie od rodzaju: `package`, `installed_version`, `fixed_version`, `status`, `url` (podatności); `category`, `start_line`, `end_line` (sekrety); `avd_id`, `config_type`, `resolution` (misconfiguration). Metoda `to_dict()` serializuje tylko pola właściwe dla danego rodzaju; dla sekretu dodaje stałe `value: "[REDACTED]"` — model nie ma pola, w którym mogłaby znaleźć się prawdziwa wartość.

`ScanResult` grupuje znaleziska jednego skanu i metadane: nazwę artefaktu, typ, wersję schematu, czas raportu Trivy, wersję Trivy, system operacyjny, `image_id`, `repo_digests`, informację czy raport wczytano z pliku, liczbę scalonych duplikatów.

### Silnik polityk (`policy.py`)

Polityka (`config/policy.yaml`, `version: 1`) składa się z sekcji:

| Sekcja | Klucze | Wartość domyślna w pliku |
|---|---|---|
| `vulnerabilities` | `fail_threshold`, `warn_threshold`, `unknown_severity`, `ignore_unfixed`, `ignore_ids` | `HIGH`, `MEDIUM`, `warn`, `false`, `[]` |
| `secrets` | `action` (`fail` / `warn` / `ignore`), `ignore_paths` | `fail`, `[]` |
| `misconfigurations` | `fail_threshold`, `warn_threshold`, `unknown_severity`, `ignore_ids` | `HIGH`, `MEDIUM`, `warn`, `[]` |
| `ci` | `fail_on_warning` | `false` |

Zasady działania:

- **Niezależność** — progi podatności i progi błędów konfiguracji są osobnymi sekcjami; sekrety nie używają progów severity, tylko własnej akcji `secrets.action`, taką samą dla sekretów katalogu i obrazu.
- **Progi** — severity ≥ `fail_threshold` → FAIL; ≥ `warn_threshold` (i poniżej fail) → WARNING; poniżej → `OK` (widoczne w raporcie, bez wpływu na decyzję). `NONE` wyłącza dany próg. `UNKNOWN` obsługuje `unknown_severity`.
- **Wyjątki** — lista map `id`/`path` + `justification` (wymagane, jednowierszowe, ≤ 500 znaków) + opcjonalne `expires` (`YYYY-MM-DD`, UTC, włącznie). Gołe napisy zamiast map są błędem. Dopasowanie ID jest dokładne (dla misconfiguration pasuje `ID` lub `AVDID`); ścieżki są dopasowywane w całości (`*`/`?` nie przekraczają `/`, `**` obejmuje podkatalogi).
- **Aktywny wyjątek** — znalezisko ma wynik `SUPPRESSED`, pozostaje w raporcie wraz z uzasadnieniem.
- **Wygasły wyjątek** — nie pomija znaleziska (jest oceniane normalnie, z adnotacją `policy_exception.state: expired`), a sama jego obecność w pliku polityki podnosi PASS do co najmniej WARNING.
- **Walidacja** — nieznane klucze, zły typ, brak uzasadnienia, zła data, duplikaty wyjątków lub niepoprawny YAML to `PolicyError` → ERROR.
- `policy.source_sha256` — skrót SHA-256 wczytanego pliku trafia do raportu.

### Podejmowanie decyzji

`evaluate()` wyznacza status całej kontroli:

| Status | Warunek | Kod wyjścia |
|---|---|---|
| **PASS** | brak wyników `FAIL` i `WARNING` oraz brak wygasłych wyjątków | `0` |
| **WARNING** | brak `FAIL`, ale co najmniej jedno `WARNING` lub wygasły wyjątek | `0`; `10` gdy `ci.fail_on_warning: true` |
| **FAIL** | co najmniej jedno znalezisko z wynikiem `FAIL` | `1` |
| **ERROR** | błąd operacyjny: Trivy (uruchomienie, kod wyjścia, timeout), brak lub niepoprawny JSON, nieobsługiwany schemat, niepoprawna polityka, błąd zapisu raportu, nieoczekiwany wyjątek | `3` |
| *(błędne argumenty CLI)* | np. brak celu skanu | `2` (argparse) |

ERROR jest ustalany w `cli.py`/`reports.py`, a nie w `evaluate` — odróżnia to awarię kontroli od naruszenia polityki. Jeżeli podano błąd, status raportu to zawsze ERROR, niezależnie od ewentualnej decyzji polityki.

#### Mapowanie statusów na decyzję ALLOW/BLOCK

W opisie pracy „decyzja BLOCK” odpowiada w kodzie statusowi **FAIL**. Statusy nie są tożsame jeden do jednego z dwiema decyzjami, bo bramka ma cztery statusy i dwa dodatkowe przypadki:

| Status w kodzie | Znaczenie dla pipeline'u | Czy blokuje | Uwagi |
|---|---|---|---|
| **PASS** | ALLOW | nie (kod `0`) | brak znalezisk naruszających politykę |
| **WARNING** | ALLOW z ostrzeżeniem | domyślnie nie (kod `0`); **tak** przy `ci.fail_on_warning: true` (kod `10`) | **status dodatkowy** względem prostego podziału ALLOW/BLOCK; służy do widoczności znalezisk poniżej progu FAIL (oraz wygasłych wyjątków) bez blokowania |
| **FAIL** | **BLOCK** | tak (kod `1`) | naruszenie polityki: podatność/misconfiguration ≥ `fail_threshold`, sekret przy `secrets.action: fail` |
| **ERROR** | zatrzymanie z powodu awarii kontroli (fail-closed) | tak (kod `3`) | to **nie** jest wykryte naruszenie, lecz niemożność wiarygodnej oceny (awaria Trivy, zły JSON/YAML, błąd zapisu raportu); nigdy nie jest PASS |

Konsekwencje: (a) w CI krok bramki jest czerwony dla FAIL i ERROR, więc oba zatrzymują dalsze kroki wymagające sukcesu; różni je kod wyjścia i pole `error` w raporcie; (b) liczby „zablokowanych” i „naruszeń polityki” oznaczają FAIL, a ERROR liczy się osobno jako błąd operacyjny; (c) WARNING nie jest ani zgodą bez zastrzeżeń, ani blokadą — jest świadomie osobnym stanem pośrednim.

### Generowanie raportów (`reports.py`)

- `security-gate-report.json` (`report_version: 3`): `status`, `exit_code`, `error`, `reasons`, `counts` (według rodzaju i severity; liczniki `fail`, `warning`, `suppressed`), `policy`, `provenance` (`commit_sha` z `GITHUB_SHA`, `policy_sha256`), `scan_completeness` (`complete` / `partial` / `none`), `exceptions`, `scans` (metadane), `findings` (z `policy_outcome`, `policy_reason`, opcjonalnie `policy_exception`), `notes`.
- `security-gate-report.html`: te same dane w tabelach (m.in. błąd operacyjny, pochodzenie, powody decyzji, metadane skanów, podsumowanie, użyta polityka, wyjątki, podatności, sekrety, misconfiguration); bez JavaScriptu i zasobów zewnętrznych; wszystkie napisy ze skanera są escapowane.
- Przy częściowym ERROR ukończone skany są zachowane w raporcie jako `UNASSESSED`, a status całości pozostaje ERROR.
- Brakujące dane (np. commit SHA poza GitHub Actions) są zapisywane jako `null`, nie są wymyślane.

---

## 2.5. Integracja CI/CD

Plik: `.github/workflows/security-gate.yml`. Wyzwalacze: `push` do `main`, `pull_request`, `workflow_dispatch`. Uprawnienia: `contents: read`. Akcje zewnętrzne są przypięte do SHA commitów.

### Job `gate` — rzeczywista bramka bezpieczeństwa

Kolejność kroków:

1. `actions/checkout` (bez zapisywania poświadczeń) i `actions/setup-python` (Python 3.12).
2. `pip install -e ".[dev]"`.
3. **Testy jednostkowe** — `python -m pytest`. Na tym etapie Trivy nie jest jeszcze zainstalowany, więc testy `live` są pomijane z komunikatem (liczba pominiętych zależy od wersji zestawu testów; bieżące wyniki: [final-validation-report.md](final-validation-report.md)).
4. Instalacja Trivy (`aquasecurity/setup-trivy`, `v0.77.0`, z cache).
5. **Testy integracyjne** — `python -m pytest -m live -q` (Trivy + Docker na runnerze).
6. Budowa obrazu demonstracyjnego: `docker build -t demo-app:ci examples/demo-app`.
7. **Bramka bezpieczeństwa** — `python -m security_gate scan --image demo-app:ci --image-secrets demo-app:ci --source examples/demo-app --misconfig examples/demo-app --policy config/policy.yaml --output-dir reports`.
8. **Wgranie raportów** — `actions/upload-artifact` z `if: always()`, artefakt `security-gate-reports`.

Krok bramki nie ma `continue-on-error`: kod wyjścia 1 (FAIL), 3 (ERROR) lub 10 (WARNING przy `fail_on_warning`) kończy krok błędem, a więc job jest czerwony. Krok uploadu mimo to się wykonuje. Kody 0 (PASS lub WARNING domyślnie) przepuszczają pipeline.

### Job `report-upload-after-fail` — automatyczny test poprawności bramki

Job działa na syntetycznych fixture (bez Trivy i Dockera) i sprawdza trzy scenariusze, każdy z uploadem raportu i asercją:

| Scenariusz | Wejście | Oczekiwane zachowanie | Asercje w workflow |
|---|---|---|---|
| Kontrolowany **PASS** | cztery czyste fixture (podatności obrazu, sekrety katalogu, sekrety obrazu, misconfiguration) | krok kończy się sukcesem | `outcome == success`, niepusty `artifact-id`, `"status": "PASS"` w raporcie JSON |
| Kontrolowany **FAIL** | `trivy_image_fail.json` | kod 1; krok z `continue-on-error: true` | `outcome == failure`, niepusty `artifact-id` |
| Kontrolowany **ERROR** | `malformed.json` | kod 3; krok z `continue-on-error: true` | `outcome == failure`, niepusty `artifact-id`, `"status": "ERROR"` w raporcie JSON |

`continue-on-error` występuje wyłącznie w dwóch krokach testowych, których niepowodzenie jest oczekiwane; potwierdza je kolejny krok (porównanie `outcome`). Dzięki temu poprawny FAIL w teście nie wygląda jak awaria zestawu testów, a rzeczywista bramka (`gate`) nie jest maskowana.

### Workflow referencyjny `ci-timing-baseline.yml`

Osobny workflow (tylko `workflow_dispatch`) wykonuje wyłącznie `checkout` i `docker build -t demo-app:ci examples/demo-app`, bez Pythona, testów, Trivy i bramki. Służy jako **baseline** do pomiaru narzutu czasowego pełnego jobu `gate` (pytanie badawcze 5). Nie jest częścią bramki bezpieczeństwa i niczego nie skanuje. Procedura, zmienne zakłócające i sposób porównania (mediana, rozrzut, test permutacyjny) są w [ci-timing-research.md](ci-timing-research.md) razem z wynikami serii 10 + 10 (mediana jobu: baseline 13,5 s, `gate` 44,0 s).

### Diagram przepływu CI/CD

```mermaid
flowchart TD
    T["push / pull_request / workflow_dispatch"] --> G1
    T --> R1

    subgraph GATE["Job gate: rzeczywista bramka"]
        G1["checkout + Python 3.12<br/>pip install -e .[dev]"] --> G2["pytest<br/>(testy live pomijane bez Trivy)"]
        G2 --> G3["setup-trivy v0.77.0"]
        G3 --> G4["pytest -m live<br/>(Trivy + Docker)"]
        G4 --> G5["docker build demo-app:ci"]
        G5 --> G6["security_gate scan<br/>image / image-secrets / source / misconfig"]
        G6 --> G7{"Kod wyjścia"}
        G7 -->|"0: PASS lub WARNING"| G8["krok zielony"]
        G7 -->|"1 FAIL / 3 ERROR / 10 WARNING"| G9["krok czerwony<br/>(bez continue-on-error)"]
        G8 --> G10["upload-artifact<br/>security-gate-reports<br/>(if: always)"]
        G9 --> G10
    end

    subgraph TEST["Job report-upload-after-fail: test bramki na fixture"]
        R1["checkout + pip install ."] --> R2["PASS: 4 czyste fixture<br/>→ oczekiwane sukces + upload"]
        R2 --> R3["FAIL: trivy_image_fail.json<br/>→ oczekiwane kod 1 + upload"]
        R3 --> R4["ERROR: malformed.json<br/>→ oczekiwane kod 3 + upload"]
        R4 --> R5["asercje: outcome kroku,<br/>artifact-id, status w JSON"]
    end
```

---

## 2.6. Testowanie

### Struktura testów

Testy znajdują się w `tests/` (pytest). Łącznie **333 przypadki testowe** (po rozwinięciu parametryzacji; stan z 2026-12-21: `python -m pytest -q -rs` → 333 passed, 0 skipped lokalnie z Trivy i Dockerem), w tym **7 oznaczonych `live`**; część testów korzysta z syntetycznych fixture w `tests/fixtures/` (fikcyjne ID `CVE-2099-*`, brak prawdziwych sekretów).

| Plik | Zakres |
|---|---|
| `test_parser.py` | normalizacja raportów podatności i sekretów, brakujące pola, zła struktura, niezgodny `ArtifactType`, brak ujawniania treści dokumentu w błędzie JSON |
| `test_policy.py` | progi, `unknown_severity`, `ignore_unfixed`, akcje dla sekretów, niepoprawna polityka, kody wyjścia |
| `test_exceptions.py` | wyjątki z uzasadnieniem i `expires`, dopasowanie ścieżek, wygasłe wyjątki, formaty niepoprawne |
| `test_misconfig.py` | parser, polityka i raporty dla błędów konfiguracji; niezależność progów od podatności |
| `test_image_secrets.py` | sekrety obrazu: parser, deduplikacja, redakcja, polityka, CLI, runner |
| `test_trivy_runner.py` | wywołanie Trivy jako tablicy argumentów, błędy procesu, timeout, brak binarki, walidacja nazwy obrazu |
| `test_cli.py` | scenariusze end-to-end przez `cli.main`: PASS, WARNING, FAIL, ERROR, częściowy ERROR, brak wycieku sekretu w konsoli i plikach |
| `test_reports.py` | zawartość raportu, escapowanie HTML, brak wartości sekretu w JSON/HTML, raport ERROR nie wygląda jak PASS |
| `test_live_scans.py` | 2 testy `live` z rzeczywistym Trivy (opis niżej) |
| `test_acceptance_requirements.py` | 22 testy akceptacyjne na danych syntetycznych: osobne scenariusze WARNING i FAIL (podatność, misconfiguration, sekret), brak wartości sekretu w JSON/HTML/plikach/stdout/logach/osobnym procesie, escapowanie HTML sprawdzane parserem HTML, wyjątki z `justification` i `expires` przez CLI, niepoprawne wpisy polityki → ERROR |
| `test_example_scenarios.py` | 12 testów scenariuszy `examples/scenarios`, w tym 5 `live` (fixture dla `warning-app`, `vulnerable-fail`, `secret-fail`; brak ciągów przypominających poświadczenia w repozytorium; generowanie kontekstu sekretu w czasie testu; izolacja przypiętej zależności `vulnerable-deps`; testy `live`: 3 obrazy `scratch` → PASS, `secret-fail` → FAIL, `vulnerable-deps` → FAIL) |
| `test_measurement_scripts.py` | 11 testów skryptów badawczych `scripts/ci_timing.py` (dane syntetyczne, bez pomiarów) i `scripts/evaluate_scenarios.py` (uruchamia CLI na fixture) |

### Testy jednostkowe i CLI

Sprawdzają parser, politykę, raporty i orkiestrację w CLI bez zewnętrznych narzędzi (Trivy jest podmieniany fixture lub atrapą w testach runnera). Sprawdzane są m.in. zachowania krytyczne: błąd skanera różny od FAIL, częściowy wynik skanowania z zachowaniem wcześniejszych znalezisk i statusem ERROR, niezapisywanie wartości znacznika `SYNTHETIC_SECRET_MARKER_7f3a91` w konsoli i raportach, niepoprawny plik polityki jako ERROR.

### Testy integracyjne (`-m live`)

Siedem testów `live` (`python -m pytest -m live -q -rs` → **7 passed**, 2026-12-21): dwa poniżej oraz pięć w `test_example_scenarios.py` (opis w `examples/scenarios/README.md`). Testy `live` są zbierane także przez zwykłe `pytest` i pomijane, gdy brakuje Trivy lub Dockera.

1. `test_real_trivy_misconfig_safe_and_insecure_dockerfiles` — rzeczywisty Trivy skanuje dwa Dockerfile z `tests/fixtures/misconfig/`: bezpieczny ma dać PASS, a niebezpieczny (`USER root`) regułę HIGH (`DS-0002`) i FAIL. Wymaga Trivy, nie wymaga Dockera.
2. `test_real_docker_image_secret_scan_detects_file_and_env_without_leaking` — buduje obraz `FROM scratch` z fikcyjnym tokenem (generowanym w czasie testu) w pliku i w `ENV`, uruchamia `scan --image-secrets`, oczekuje FAIL z co najmniej dwoma znaleziskami (plik i konfiguracja) oraz sprawdza, że wartość tokenu nie występuje w konsoli ani w raportach JSON/HTML, a w raporcie jest `[REDACTED]`. Wymaga Trivy **i** działającego Docker daemon (bez niego test jest pomijany z komunikatem „Docker daemon nie jest dostępny”).

### Scenariusze PASS, WARNING, FAIL i ERROR

| Scenariusz | Sposób weryfikacji w repozytorium |
|---|---|
| PASS (deterministyczny) | cztery czyste fixture przez CLI; powtarzany w jobie CI `report-upload-after-fail` |
| WARNING | fixture `trivy_image_warning.json`, `trivy_config_warning.json`; test kodu wyjścia 0 vs 10 przy `ci.fail_on_warning` |
| FAIL — podatność | `trivy_image_fail.json` (3 podatności ≥ HIGH) |
| FAIL — sekret w katalogu / w obrazie | `trivy_secrets_found.json`, `trivy_image_secrets_found.json`; sekret w obrazie i w `ENV` także w teście live nr 2 |
| FAIL / WARNING — misconfiguration | `trivy_config_fail.json`, `trivy_config_warning.json`; live: Dockerfile z `USER root` |
| ERROR — niepoprawny JSON / zły schemat / zła struktura | `malformed.json`, `trivy_wrong_schema.json`, `trivy_config_malformed_results.json`, `trivy_image_secrets_malformed.json` |
| ERROR — niepoprawna lub brakująca polityka | `test_invalid_or_missing_policy_is_error`, `test_invalid_policy_is_error` |
| ERROR — awaria Trivy (kod ≠ 0, timeout, brak binarki) | `test_trivy_runner.py`, `test_scanner_failure_is_error_distinct_from_fail` |
| ERROR — częściowy wynik | `test_partial_scan_error_keeps_completed_findings_and_marks_report` |
| FAIL — podatna zależność aplikacji (Python) | `examples/scenarios/vulnerable-deps` (`urllib3==1.24.1`), test `live`; Trivy zgłasza 13 podatności tego pakietu (7 HIGH) |
| Misconfiguration — PASS / WARNING / FAIL / ERROR | fixture `trivy_config_{clean,warning,fail,malformed_results}.json`; live: Dockerfile bezpieczny (PASS) i z `USER root` (`DS-0002`, FAIL); `DS-0026` LOW w realnych Dockerfile demo (nieblokujące) |

### Weryfikacja rzeczywistego skanowania

Rzeczywisty skan obrazu demonstracyjnego wykonuje job `gate` w GitHub Actions (krok 7). Jego wynik zależy od aktualnej bazy podatności Trivy i obrazu bazowego `python:3.13-slim`, dlatego **nie jest powtarzalny w czasie** i nie dowodzi trwałego stanu obrazu. Deterministyczny test logiki (fixture) i skan na żywo są traktowane odrębnie: fixture sprawdzają parser, politykę i raportowanie, nie sprawdzają zdolności wykrywania Trivy. Konkretne uzyskane wyniki, ze wskazaniem daty i uruchomienia (w tym skan demo-app: 219 podatności, 56 HIGH, kod 1), są w [final-validation-report.md](final-validation-report.md).

**Skan zależności aplikacji.** Obraz `demo-app` nie ma własnych zależności (tylko biblioteka standardowa), więc w jego skanie nie ma zależności aplikacji; w 8 z 219 znalezisk (cel „Python”) chodzi o pakiety Pythona dołączone do obrazu bazowego `python:3.13-slim`, a nie o zależności projektu. Bramka skanuje podatności wyłącznie poleceniem `trivy image --scanners vuln` (nie ma skanu `trivy fs --scanners vuln` ani analizy plików `requirements.txt`); zależności aplikacji są więc oceniane dopiero po zainstalowaniu w obrazie. Aby to zademonstrować bez dodawania ryzykownej zależności do projektu, osobny scenariusz `examples/scenarios/vulnerable-deps` instaluje jedną przypiętą, celowo podatną wersję `urllib3` w obrazie testowym (etap budowania + `FROM scratch`); `pyproject.toml` nie zależy od tego pakietu.

**Metryki i czas CI.** Zestawienie „scenariusz → oczekiwany → faktyczny” oraz definicje metryk poprawności decyzji: [evaluation-metrics.md](evaluation-metrics.md). Protokół pomiaru narzutu czasowego (baseline vs pełna bramka): [ci-timing-research.md](ci-timing-research.md); seria 10 + 10 wykonana 2026-12-21 (różnica median jobów +30,5 s).

---

## 2.7. Ograniczenia

- **Zależność od Trivy** — jakość wykrywania (podatności, sekrety, misconfiguration) zależy wyłącznie od Trivy, jego reguł i baz; system nie weryfikuje skuteczności skanera.
- **Fałszywe alarmy i przeoczenia** — wykrywanie sekretów opiera się na regułach Trivy; testy z fikcyjnym tokenem potwierdzają przepływ i redakcję, nie kompletność reguł.
- **Wersje komponentów i baz** — wynik skanu na żywo zmienia się wraz z bazą podatności, obrazem bazowym i wersją Trivy, także bez zmian w kodzie. Pojedynczy skan nie dowodzi trwałej wolności od podatności. Pobieranie bazy/reguł może się nie udać (np. limit pobrań) i dać przejściowy ERROR.
- **Brak monitorowania runtime** — analizowane są statyczne obrazy i pliki wejściowe; nie są skanowane działające kontenery, host ani wartości wstrzykiwane dopiero w czasie uruchomienia (Trivy sprawdza konfigurację obrazu, np. zapisane `ENV`).
- **Schemat JSON** — parser obsługuje wyłącznie `SchemaVersion: 2`; inna wersja daje ERROR.
- **Misconfiguration** — oceniane są pliki rozpoznane przez Trivy w podanym katalogu; wynik zależy od zestawu reguł.
- **Wyjątki** — data `expires` jest liczona względem zegara systemowego (UTC); bramka nie weryfikuje treści uzasadnień i nie ostrzega przed zbliżającym się terminem (ostrzega dopiero po jego upływie).
- **Raporty** — dla sekretów nie raportuje się fragmentu kodu ani warstwy obrazu (`Layer` nie jest czytane); brak historii wyników, bazy danych i panelu.
- **Obrazy z rejestrów prywatnych** — uwierzytelnianie zależy od środowiska; bramka go nie obsługuje. Źródło obrazu wybiera Trivy.
- **Obraz demonstracyjny** — nie jest dowodem stabilnego wyniku PASS na żywo; wynik rzeczywistego skanu opisuje raport walidacyjny. Na `main` job `gate` jest czerwony z założenia (FAIL polityki), co jest oczekiwanym działaniem bramki, a nie awarią CI.
- **Zakres skanu zależności** — brak skanu plików manifestów (`requirements.txt`, lockfile) w katalogu; podatności pakietów Pythona wykrywane są tylko w obrazie, po instalacji.
- **Wybór jednego skanera** — nie porównywano Trivy z innymi narzędziami (np. wyspecjalizowanym skanerem sekretów); żadne twierdzenie o przewadze wydajnościowej lub skuteczności nie jest tu zgłaszane.
