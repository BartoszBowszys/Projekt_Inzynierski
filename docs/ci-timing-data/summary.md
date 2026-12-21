Plik: docs/ci-timing-data/ci-timing.csv; tylko ważne obserwacje: True
| Metryka [s] | Seria | n | mediana | Q1 | Q3 | min | maks | średnia | odch. std. |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| job_s | baseline | 10 | 13.5 | 11.2 | 15.0 | 9.0 | 17.0 | 13.2 | 2.4 |
| job_s | full | 10 | 44.0 | 39.5 | 49.8 | 38.0 | 57.0 | 45.6 | 7.0 |
| queue_s | baseline | 10 | 9.0 | 8.0 | 9.0 | 8.0 | 24.0 | 10.1 | 4.9 |
| queue_s | full | 10 | 9.5 | 9.0 | 10.0 | 7.0 | 16.0 | 10.3 | 2.9 |
| run_s | baseline | 10 | 22.5 | 21.0 | 24.0 | 19.0 | 40.0 | 23.9 | 6.0 |
| run_s | full | 10 | 56.0 | 49.5 | 63.0 | 48.0 | 66.0 | 56.4 | 7.1 |
| step:Budowa obrazu demonstracyjnego | baseline | 10 | 8.0 | 8.0 | 9.8 | 4.0 | 12.0 | 8.5 | 2.1 |
| step:Budowa obrazu demonstracyjnego | full | 10 | 1.0 | 0.0 | 1.0 | 0.0 | 1.0 | 0.6 | 0.5 |
| step:Bramka bezpieczeństwa | baseline | 0 | - | - | - | - | - | - | - |
| step:Bramka bezpieczeństwa | full | 10 | 4.0 | 4.0 | 4.0 | 3.0 | 5.0 | 3.9 | 0.6 |
| step:Testy jednostkowe | baseline | 0 | - | - | - | - | - | - | - |
| step:Testy jednostkowe | full | 10 | 1.5 | 1.0 | 2.0 | 1.0 | 2.0 | 1.5 | 0.5 |
| step:Testy integracyjne z Trivy i Dockerem | baseline | 0 | - | - | - | - | - | - | - |
| step:Testy integracyjne z Trivy i Dockerem | full | 10 | 25.5 | 21.5 | 26.8 | 20.0 | 34.0 | 25.6 | 4.8 |

Różnica median job_s (full - baseline): 30.5 s; iloraz median: 3.3; zakresy się NIE nakładają.
Test: dokładny test permutacyjny (różnica median); permutacji: 184756; p (jednostronne, H1: full dłuższy) = 0.0005683
