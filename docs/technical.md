# Dokumentacja techniczna Security Gate

## Cel i zakres

Security Gate jest bramką bezpieczeństwa dla statycznie analizowanych aplikacji kontenerowych. Trivy wykrywa podatności, sekrety i niebezpieczne konfiguracje. Kod Python odpowiada za uruchomienie skanów, walidację i normalizację JSON, ocenę polityki oraz raporty. GitHub Actions automatyzuje te czynności w CI/CD.

System nie monitoruje działających kontenerów ani hosta. Wynik skanowania podatności zależy od wersji obrazu i bazy Trivy. CVSS nie jest obliczany przez aplikację; progi odnoszą się do severity przekazanego przez Trivy.

## Architektura

```mermaid
flowchart LR
    SRC[Repozytorium i Dockerfile] --> CI[GitHub Actions]
    CI --> BUILD[Budowa obrazu Docker]
    CI --> TRIVY[Trivy: image vuln / image secret / fs secret / fs misconfig]
    BUILD --> TRIVY
    TRIVY --> JSON[Raporty Trivy JSON]
    JSON --> PARSER[parser.py: walidacja i normalizacja]
    PARSER --> MODEL[models.py: wspólny model Finding]
    POLICY[config/policy.yaml] --> ENGINE[policy.py: walidacja wyjątków i ocena]
    MODEL --> ENGINE
    ENGINE --> STATUS[PASS / WARNING / FAIL / ERROR]
    MODEL --> REPORT[reports.py: JSON i HTML]
    ENGINE --> REPORT
    STATUS --> CLI[cli.py: kod wyjścia]
    REPORT --> ARTIFACT[GitHub Actions artifact]
```

## Moduły

| Moduł | Odpowiedzialność |
|---|---|
| `cli.py` | Argumenty CLI, uruchamianie żądanych skanów, zebranie wyników, decyzja i kody wyjścia. |
| `trivy.py` | Uruchamianie przypiętego zewnętrznego skanera jako procesu z argumentami, timeoutem i obsługą błędów. |
| `parser.py` | Walidacja schematu raportu Trivy i normalizacja podatności, sekretów oraz misconfiguration. W parserze sekretów pomijane są pola zawierające dopasowaną wartość lub kod. |
| `models.py` | Wspólny model znaleziska wraz z kategorią skanu, severity, lokalizacją, wersją pakietu i wynikiem polityki. |
| `policy.py` | Walidacja YAML, progi, reguły sekretów, wyjątki z uzasadnieniem i datą wygaśnięcia, decyzja końcowa. |
| `reports.py` | Bezpieczny zapis raportu JSON i HTML, liczniki, metadane pochodzenia i status częściowego skanu. |
| `errors.py` | Rodzaje błędów operacyjnych używane do odróżnienia ERROR od naruszenia polityki. |

## Przepływ danych

CLI uruchamia osobno skany podatności obrazu (`trivy image --scanners vuln`), sekretów w katalogu (`trivy fs --scanners secret`), sekretów obrazu (`trivy image --scanners secret --image-config-scanners secret`) i konfiguracji (`trivy fs --scanners misconfig`). Każdy wynik JSON jest parsowany według właściwego typu. Parser tworzy wspólne obiekty znalezisk; silnik polityk oznacza je jako FAIL, WARNING, OK lub SUPPRESSED. Przy błędzie jednego skanu raport może zachować wyniki wcześniejszych skanów, ale cała decyzja ma status ERROR, a nie PASS.

Wartości sekretów nie trafiają do modelu. Raport pokazuje kategorię i lokalizację, a wartość jest stałym placeholderem `[REDACTED]`. HTML koduje tekst wejściowy i nie używa skryptów ani zewnętrznych zasobów.

## Polityka i decyzje

`config/policy.yaml` zawiera oddzielne progi podatności i błędów konfiguracji, akcję dla sekretów oraz opcjonalne wyjątki. Wyjątki wymagają uzasadnienia; mogą mieć datę `expires`. Po wygaśnięciu wyjątek przestaje tłumić dopasowane znalezisko. Niepoprawny typ, klucz lub data kończy kontrolę statusem ERROR.

| Status | Znaczenie | Kod CLI |
|---|---|---:|
| PASS | Kontrola poprawna, brak naruszeń blokujących. | 0 |
| WARNING | Problemy nieblokujące lub wygasły wyjątek. | 0, albo 10 przy `ci.fail_on_warning`. |
| FAIL | Co najmniej jedno znalezisko narusza politykę. | 1 |
| ERROR | Skanu lub danych nie można wiarygodnie ocenić. | 3 |

FAIL odpowiada decyzji BLOCK; WARNING jest dodatkowym statusem pośrednim (przepuszcza, chyba że `ci.fail_on_warning`); ERROR to błąd operacyjny, nie naruszenie (pełny opis: [technical-design.md](technical-design.md#mapowanie-statusów-na-decyzję-allowblock)). Wybór Trivy (zamiast osobnego skanera sekretów) uzasadnia sekcja „Dlaczego Trivy” w [technical-design.md](technical-design.md).

Błędne argumenty CLI kończą się kodem 2. Błąd skanera, JSON, YAML albo zapisu raportu nie może prowadzić do PASS.

## Raporty

JSON i HTML zawierają status, powody decyzji, liczniki według kategorii i severity, znaleziska, zastosowane reguły oraz dane skanów dostępne w raporcie Trivy. Metadane obejmują m.in. digest obrazu, wersję Trivy, commit SHA z `GITHUB_SHA` oraz SHA-256 użytej polityki. Brakujące dane nie są wymyślane. Przy częściowym ERROR zachowane są ukończone skany, zaś cała decyzja pozostaje ERROR.

## CI/CD

Workflow `.github/workflows/security-gate.yml` instaluje Python i zależności, uruchamia testy, instaluje przypięty Trivy v0.77.0, wykonuje testy live, buduje obraz demo, uruchamia gate, a raporty przesyła krokiem `if: always()`. Osobny job sprawdza deterministyczne PASS, kontrolowany FAIL i ERROR wraz z uploadem raportów. `continue-on-error` jest ograniczone do oczekiwanych negatywnych testów; główny gate nie maskuje swojego wyniku.

```mermaid
flowchart TD
    A[Checkout i instalacja] --> B[Testy pytest]
    B --> C[Instalacja Trivy]
    C --> D[Testy live]
    D --> E[Budowa demo image]
    E --> F[Trivy skany]
    F --> G[Parser i policy engine]
    G --> H{Status}
    H -->|PASS / WARNING| I[Pipeline może kontynuować]
    H -->|FAIL / ERROR| J[Gate zwraca niezerowy kod]
    I --> K[Upload raportów if always]
    J --> K
```

## Wymagania i uruchomienie

- Python 3.10 lub nowszy; zależność aplikacji: PyYAML.
- Trivy v0.77.0 dla skanów live; Docker i działający daemon dla budowania oraz testu sekretów w obrazie.
- `python -m pip install -e ".[dev]"` instaluje pakiet i pytest.
- `python -m pytest -q -rs` uruchamia całą lokalną suite. `python -m pytest -m live -q` uruchamia testy oznaczone jako live.
- Przykładowy pełny gate: zbuduj `demo-app:local`, następnie uruchom `python -m security_gate scan --image demo-app:local --image-secrets demo-app:local --source examples/demo-app --misconfig examples/demo-app --policy config/policy.yaml --output-dir reports`.

Deterministyczne wejścia offline znajdują się w `tests/fixtures/`. Pełny scenariusz PASS używa czystych fixture dla wszystkich czterech rodzajów skanów; wynik demonstracyjny na żywym obrazie należy pokazywać osobno, ponieważ baza podatności zmienia się w czasie. Kontrolowany FAIL jest testowany fixture, natomiast live test sekretów buduje obraz z fikcyjną wartością generowaną podczas testu.

### Wymagania funkcjonalne

1. Uruchomienie wybranych skanów Trivy: podatności obrazu, sekretów katalogu, sekretów obrazu (warstwy i konfiguracja) oraz misconfiguration.
2. Walidacja i normalizacja raportów Trivy SchemaVersion 2 do wspólnego modelu znalezisk.
3. Walidacja YAML oraz ocena niezależnych polityk dla podatności, sekretów i misconfiguration.
4. Obsługa uzasadnionych wyjątków, opcjonalnej daty wygaśnięcia i ponownej oceny po wygaśnięciu.
5. Zwrócenie PASS, WARNING, FAIL lub ERROR z właściwym kodem wyjścia.
6. Utworzenie raportów JSON i HTML, w tym raportu częściowego po niektórych błędach.
7. Zachowanie raportów jako artefaktów CI również po FAIL lub ERROR.

### Wymagania niefunkcjonalne

- Moduły oddzielają uruchamianie skanera, parsowanie, polityki, CLI i raportowanie.
- Sekret nie jest przechowywany w modelu znaleziska ani ujawniany w logach i raportach.
- Błąd skanowania, niepoprawny JSON lub niepoprawny YAML nie może dać PASS.
- Polityki można zmieniać bez modyfikowania kodu Pythona.
- Testy wykorzystują syntetyczne dane; scenariusze oznaczone `live` wymagają zewnętrznych narzędzi.
- Wyniki skanów live są zależne od zewnętrznych baz Trivy i nie są w pełni powtarzalne w czasie.

## Wymagania jakościowe i ograniczenia

- Nie ujawniać wartości sekretów w raporcie, logu ani wyjątku.
- Błędna konfiguracja albo awaria skanera musi dać ERROR, nigdy PASS.
- Raporty tworzyć także dla FAIL oraz, jeśli możliwe, ERROR.
- Wyniki live zależą od baz/reguł Trivy i mogą zmieniać się bez zmian kodu.
- Wykrywanie sekretów zależy od reguł Trivy; możliwe są fałszywe alarmy i przeoczenia.
- Skan konfiguracji obejmuje pliki rozpoznawane przez Trivy w podanym katalogu.
- System nie monitoruje runtime kontenera, sekretów wstrzykniętych dopiero przy uruchomieniu ani całego hosta.
