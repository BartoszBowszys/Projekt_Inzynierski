# Pomiar narzutu czasowego bramki w CI (pytanie badawcze 5, H1b / H0b)

**Stan: protokół i narzędzia są gotowe, pomiarów jeszcze nie wykonano.** W repozytorium nie ma żadnej serii 10 + 10 przebiegów baseline/full, więc ten dokument **nie podaje wyniku** dotyczącego H1b/H0b. Oczekiwania poniżej są hipotezami do sprawdzenia, nie obserwacjami.

> Dokładne brzmienie pytania 5 i hipotez H1b/H0b jest w tekście pracy (poza repozytorium). Poniżej przyjęto robocze sformułowanie; dopasuj je do tekstu pracy:
> - **H0b**: mediana czasu przebiegu z pełną bramką (testy + Trivy + bramka) nie różni się od mediany przebiegu referencyjnego (checkout + budowa obrazu) więcej niż wynika z naturalnego rozrzutu runnerów.
> - **H1b**: mediana czasu przebiegu z pełną bramką jest większa niż referencyjnego (narzut bramki jest mierzalny).
>
> Pytanie o to, czy narzut jest „akceptowalny”, wymaga progu ustalonego w pracy (np. w sekundach lub procentach); repozytorium takiego progu nie definiuje.

## Co dostarcza repozytorium

| Element | Rola |
|---|---|
| `.github/workflows/ci-timing-baseline.yml` | Przebieg **referencyjny (baseline)**: `actions/checkout` + `docker build -t demo-app:ci examples/demo-app`. Bez Pythona, testów, Trivy, skanów i bramki. Tylko `workflow_dispatch`. Krok budowy ma tę samą nazwę i polecenie co w `security-gate.yml`. |
| `.github/workflows/security-gate.yml` (job `gate`) | Przebieg **pełny (full)**: checkout, Python + `pip install`, `pytest`, instalacja Trivy, testy `live`, budowa obrazu, bramka (4 skany), upload raportów. Istniejący workflow, niezmieniony. |
| `scripts/ci_timing.py` | `trigger` (zlecenie naprzemiennych przebiegów, tylko z `--yes`), `collect` (czasy przez `gh` do CSV), `summarize` (statystyki + test permutacyjny). Zawiera testy jednostkowe na danych syntetycznych (`tests/test_measurement_scripts.py`); żadnych pomiarów. |

## Procedura (10 + 10 przebiegów)

Wymagania wstępne: oba workflow muszą istnieć na **domyślnej gałęzi** (`workflow_dispatch` przez API/`gh` wymaga zarejestrowanego workflow), `gh auth status` zalogowany. Plik `ci-timing-baseline.yml` trzeba więc najpierw scalić do `main` (decyzja właściciela; skrypt niczego nie pushuje).

```bash
# 1) Plan bez zlecania (nic nie zużywa minut Actions)
python scripts/ci_timing.py trigger --pairs 10 --ref main

# 2) Faktyczne zlecenie: 20 przebiegów, sekwencyjnie, naprzemiennie (B F, F B, B F, ...)
python scripts/ci_timing.py trigger --pairs 10 --ref main --yes --runs-file ci-timing-runs.json

# 3) Pobranie czasów (job baseline vs job gate) do CSV
python scripts/ci_timing.py collect --runs-file ci-timing-runs.json --output ci-timing.csv

# 4) Statystyki i porównanie
python scripts/ci_timing.py summarize ci-timing.csv
```

Ręczny odpowiednik bez skryptu: Actions → wybrany workflow → *Run workflow* (po 10 razy, na przemian), a czasy odczytać z `gh run view <id> --json jobs` lub z interfejsu (czas jobu, nie całego przebiegu). Kolejność przebiegów powinna być naprzemienna, nie „10 × baseline, potem 10 × full”.

Uwaga: przebieg `security-gate.yml` na `demo-app` **kończy się czerwono z założenia** (patrz [raport walidacji](final-validation-report.md): polityka blokuje podatności HIGH). `collect` uznaje taki przebieg za ważny wyłącznie wtedy, gdy jedynym nieudanym krokiem jest „Bramka bezpieczeństwa”; każdy inny nieudany, pominięty lub anulowany krok oznacza obserwację nieważną (wykluczaną z `summarize`).

## Co i jak mierzyć

- **Miara podstawowa**: czas jobu (`completedAt − startedAt` jobu `baseline` i `gate`), czyli bez kolejki oczekiwania na runner. Kolumna `queue_s` (od `createdAt` przebiegu do startu jobu) jest zapisywana osobno i **nie** wchodzi do porównania.
- **Miary pomocnicze**: czas kroków (budowa obrazu, testy jednostkowe, testy `live`, bramka). Pozwalają rozdzielić narzut samego skanowania od narzutu reszty pipeline'u (patrz „Zmienne zakłócające”).
- **Statystyki**: n, mediana, Q1/Q3 (rozstęp ćwiartkowy), min, maks, średnia, odchylenie standardowe. Główny wskaźnik to **różnica median** (full − baseline); mediana, bo czasy w chmurze mają ogony (pojedyncze wolne przebiegi).
- **Rozrzut**: raportować zawsze razem z medianą. Jeżeli zakresy [min, maks] obu serii nakładają się, różnica jest słabo rozróżnialna z samego rozrzutu.
- **Test**: `summarize` liczy jednostronny, dokładny test permutacyjny różnicy median (H1: full dłuższy). Przy 10 + 10 to C(20,10) = 184 756 permutacji. To test orientacyjny na małej próbie, nie dowód; należy podać p razem z n i zakresami.
- Czas mierzony ma rozdzielczość 1 s (znaczniki GitHub API), więc dla krótkich kroków (kilka sekund) błąd względny jest duży.

## Zmienne zakłócające i jak je ograniczyć

| Zakłócenie | Wpływ | Ograniczenie w protokole |
|---|---|---|
| **Zakres różnic między seriami**: full zawiera `pip install`, `pytest`, instalację Trivy, testy `live`, a nie tylko skany | Różnica `full − baseline` to narzut **całego** pipeline'u bezpieczeństwa i jakości, nie samego skanowania | Raportować dodatkowo czas kroku „Bramka bezpieczeństwa” (sam skan) oraz sumę kroków instalacji Trivy + bramka; nie utożsamiać różnicy jobów z kosztem samej bramki |
| Różne runnery / obrazy runnera | `ubuntu-latest` bywa aktualizowany; maszyny różnią się obciążeniem | Obie serie na tym samym `ref`, w tym samym oknie czasowym, naprzemiennie; zapisać wersję obrazu runnera z logu „Set up job” (`Image: ubuntu-…`, `Version`) dla każdego przebiegu |
| Pamięć podręczna Trivy (`setup-trivy` z `cache: true`) i baza podatności | Pierwszy przebieg po zmianie klucza cache jest „zimny”; baza Trivy jest pobierana z rejestru | Odrzucić lub osobno oznaczyć 1. przebieg full (rozgrzewka); odnotować, czy kroki pobierania DB były „ciepłe”; ten sam commit w obu seriach |
| Pamięć podręczna warstw Dockera | Runner GitHub jest świeży, więc `python:3.13-slim` jest pobierany za każdym razem w obu seriach | Wspólne dla serii; krok „Budowa obrazu demonstracyjnego” ma być porównywalny między seriami (kontrola poprawności: mediany obu serii powinny być bliskie) |
| Dryf pory dnia, obciążenie GitHub | Wolniejsze godziny dotykają obu serii nierówno, jeśli seria idzie blokami | Kolejność naprzemienna, przerwa między przebiegami (`--pause`) |
| Limity pobierania (rate limit) bazy Trivy | Przejściowy ERROR/wolny przebieg | Nieważne obserwacje wykluczać jawnie, podać ich liczbę |
| Zmiana definicji workflow w trakcie serii | Czasy nie są porównywalne | Cała seria na jednym commicie; nie scalać zmian workflow do `main` w trakcie pomiaru |
| Zmiana treści testów (np. dodanie testów `live`) | Zmienia czas kroków testowych | Jak wyżej; podać SHA commitu serii |
| Wynik gate (FAIL) vs sukces | Czerwony przebieg nie jest wolniejszy z tego powodu, ale kończy się innym zestawem kroków (upload po porażce) | Krok uploadu raportów wykonuje się zawsze (`if: always()`); w baseline nie ma uploadu — to też różnica serii, do odnotowania |

## Czego nie wolno wnioskować

- Z istniejących przebiegów (PR/push/dispatch na różnych commitach) nie wynika porównanie baseline/full: nie ma przebiegu baseline, a definicja `security-gate.yml` zmieniała się między przebiegami. Pilotażowy odczyt 19 historycznych przebiegów jobu `gate` przez `collect` (2026-12-21) dał czasy jobu od 27 s do 53 s (mediana 38 s), ale to **nieskontrolowana** mieszanina zdarzeń i wersji workflow. Służy wyłącznie jako rząd wielkości; nie jest odpowiedzią na H1b/H0b.
- Brak serii baseline oznacza, że nie można dziś podać narzutu w sekundach ani procentach.

## Co jeszcze trzeba wykonać

1. Scalić `ci-timing-baseline.yml` do `main` (po przeglądzie).
2. Uruchomić `trigger --yes` (≈ 20 przebiegów; każdy kilkadziesiąt sekund), potem `collect` i `summarize`.
3. Wkleić do pracy tabelę z `summarize` wraz z liczbą obserwacji ważnych, SHA commitu, wersją obrazu runnera i datą; opisać rozstrzygnięcie H1b/H0b według progu przyjętego w pracy.
