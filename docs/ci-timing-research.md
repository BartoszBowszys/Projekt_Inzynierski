# Pomiar narzutu czasowego bramki w CI (pytanie badawcze 5, H1b / H0b)

**Stan: seria 10 + 10 wykonana 2026-12-21 (15:45–16:11 UTC).** Wyniki: sekcja „Wyniki pomiaru”; surowe dane w [`ci-timing-data/`](ci-timing-data/).

Hipotezy w brzmieniu z założeń pracy:

> - **H1b**: Dodanie analizy bezpieczeństwa zwiększa czas wykonania procesu CI/CD w porównaniu z procesem bazowym bez tych etapów.
> - **H0b**: Dodanie analizy bezpieczeństwa nie zwiększa mierzonego czasu wykonania procesu CI/CD w przyjętych warunkach testowych.

Operacjonalizacja w tym protokole: „proces bazowy bez tych etapów” to workflow `ci-timing-baseline.yml` (checkout + budowa obrazu), a „proces z analizą bezpieczeństwa” to job `gate` workflow `security-gate.yml`. Porównywana jest mediana czasu jobu w obu seriach (szczegóły w „Co i jak mierzyć”). Pytanie o to, czy narzut jest „akceptowalny”, wymaga progu ustalonego w pracy (np. w sekundach lub procentach); repozytorium takiego progu nie definiuje.

## Co dostarcza repozytorium

| Element | Rola |
|---|---|
| `.github/workflows/ci-timing-baseline.yml` | Przebieg **referencyjny (baseline)**: `actions/checkout` + `docker build -t demo-app:ci examples/demo-app`. Bez Pythona, testów, Trivy, skanów i bramki. Tylko `workflow_dispatch`. Krok budowy ma tę samą nazwę i polecenie co w `security-gate.yml`. |
| `.github/workflows/security-gate.yml` (job `gate`) | Przebieg **pełny (full)**: checkout, Python + `pip install`, `pytest`, instalacja Trivy, testy `live`, budowa obrazu, bramka (4 skany), upload raportów. Istniejący workflow, niezmieniony. |
| `scripts/ci_timing.py` | `trigger` (zlecenie naprzemiennych przebiegów, tylko z `--yes`), `collect` (czasy przez `gh` do CSV), `summarize` (statystyki + test permutacyjny). Zawiera testy jednostkowe na danych syntetycznych (`tests/test_measurement_scripts.py`); żadnych pomiarów. |

## Procedura (10 + 10 przebiegów)

Wymagania wstępne: oba workflow muszą istnieć na **domyślnej gałęzi** (`workflow_dispatch` przez API/`gh` wymaga zarejestrowanego workflow), `gh auth status` zalogowany. Warunek jest spełniony: `ci-timing-baseline.yml` trafił do `main` w PR #7 (commit scalający `f282faa`). Skrypt niczego nie pushuje.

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

## Wyniki pomiaru (2026-12-21)

**Warunki serii**

- Ref `main`, commit `f282faa3943fee09d073a92843d902925696ede1` (wszystkie 20 przebiegów), zdarzenie `workflow_dispatch`.
- Polecenie: `python scripts/ci_timing.py trigger --pairs 10 --ref main --yes --runs-file docs/ci-timing-data/runs.json` (przerwa 30 s), następnie `collect` i `summarize`.
- Kolejność naprzemienna: B F F B B F F B B F F B B F F B B F F B. Okno czasowe: 15:45:02–16:10:34 UTC.
- Runner: `ubuntu-latest` → obraz `ubuntu-26.04`, wersja `20261214.36.1` w każdym z 20 przebiegów (odczyt z kroku „Set up job”).
- Ważne obserwacje: **10/10 baseline, 10/10 full**, 0 wykluczonych. Wszystkie przebiegi baseline: `success`. Wszystkie przebiegi full: `failure` wyłącznie w kroku „Bramka bezpieczeństwa” (oczekiwany FAIL polityki na `demo-app`); pozostałe kroki zakończone sukcesem.
- Identyfikatory przebiegów: [`ci-timing-data/runs.json`](ci-timing-data/runs.json). Dane surowe: [`ci-timing-data/ci-timing.csv`](ci-timing-data/ci-timing.csv). Wynik `summarize`: [`ci-timing-data/summary.md`](ci-timing-data/summary.md). Log zlecania: [`ci-timing-data/trigger.log`](ci-timing-data/trigger.log).

**Czas jobu (miara podstawowa) [s]**

| Seria | n | mediana | Q1 | Q3 | min | maks | średnia | odch. std. |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline (job `baseline`) | 10 | 13,5 | 11,2 | 15,0 | 9 | 17 | 13,2 | 2,4 |
| full (job `gate`) | 10 | 44,0 | 39,5 | 49,8 | 38 | 57 | 45,6 | 7,0 |

- Różnica median (full − baseline): **30,5 s**; iloraz median: **3,3×**. Zakresy [9, 17] i [38, 57] **nie nakładają się**: najwolniejszy przebieg baseline był o 21 s krótszy niż najszybszy przebieg full.
- Dokładny test permutacyjny różnicy median (184 756 permutacji, jednostronny, H1: full dłuższy): **p ≈ 0,00057**. To test orientacyjny na małej próbie.

**Miary pomocnicze [s, mediana (min–maks)]**

| Metryka | baseline | full |
|---|---|---|
| Kolejka (`queue_s`, poza porównaniem) | 9,0 (8–24) | 9,5 (7–16) |
| Cały przebieg (`run_s`, z kolejką) | 22,5 (19–40) | 56,0 (48–66) |
| Krok „Budowa obrazu demonstracyjnego” | 8,0 (4–12) | 1,0 (0–1) |
| Krok „Testy jednostkowe” | — | 1,5 (1–2) |
| Krok „Testy integracyjne z Trivy i Dockerem” | — | 25,5 (20–34) |
| Krok „Bramka bezpieczeństwa” (4 skany Trivy + decyzja + raporty) | — | 4,0 (3–5) |

**Interpretacja i zastrzeżenia**

- **H1b przyjęta, H0b odrzucona** w przyjętych warunkach testowych: proces CI/CD z etapami analizy bezpieczeństwa trwał dłużej niż proces bazowy w każdej z porównywanych obserwacji (mediana +30,5 s, p ≈ 0,00057). Czy narzut ~30 s (≈ 3,3× przy bardzo krótkim procesie bazowym) jest akceptowalny, zależy od progu przyjętego w pracy; repozytorium go nie definiuje. W wartościach bezwzględnych pełny przebieg mieści się w ~1 minucie.
- Różnica jobów to narzut **całego** pipeline'u jakości i bezpieczeństwa, a nie samej bramki. Największą składową są testy `live` (mediana 25,5 s: budowa obrazów testowych i rzeczywiste skany Trivy). Sam krok bramki na `demo-app` to mediana **4 s**; pozostała część to instalacja Pythona i zależności, Trivy (z cache) oraz upload raportów.
- Krok budowy obrazu nie jest porównywalny między seriami, mimo tego samego polecenia: w jobie `gate` warstwy `python:3.13-slim` są już w lokalnym cache Dockera po testach `live` (log: `#5 CACHED`), więc budowa trwa ~1 s, a w baseline obraz bazowy jest pobierany (~8 s). Koszt pobrania obrazu bazowego jest więc w serii full „przeniesiony” do testów `live`; porównanie na poziomie jobu nadal go obejmuje.
- Pierwszy przebieg full (rozgrzewka cache Trivy) trwał 39 s, czyli nie odstawał od serii; nie wykluczano go.
- Rozdzielczość pomiaru 1 s; mała próba (n = 10 na serię); jeden typ runnera w jednym oknie czasowym. Wynik nie obejmuje innych obrazów/aplikacji ani innych runnerów.

## Czego nie wolno wnioskować

- Pilotażowy odczyt 19 historycznych przebiegów jobu `gate` (przed serią, PR/push/dispatch na różnych commitach) dał czasy jobu od 27 s do 53 s (mediana 38 s). To **nieskontrolowana** mieszanina zdarzeń i wersji workflow; do weryfikacji H1b/H0b służy wyłącznie seria opisana w „Wyniki pomiaru”.
- Z różnicy jobów nie należy wnioskować o koszcie samego skanowania Trivy (patrz miary pomocnicze).
