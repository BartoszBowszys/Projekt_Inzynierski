# Security Gate demo scenarios

Four isolated scenarios, one per gate outcome. All data is fake: CVE ids are `CVE-2099-*`,
URLs use `example.invalid`, and the one credential-shaped value is generated at run time.
The **global policy (`config/policy.yaml`) is used unchanged** for every scenario. No
per-scenario policy and no workflow change were needed.

Run all commands from the repository root (after `pip install -e .`).

| Scenario | Expected | Exit | Where it comes from | Deterministic? |
|---|---|---|---|---|
| `safe-pass` (existing: [`examples/safe-pass`](../safe-pass), reused, not duplicated) | PASS | 0 | live Trivy on a `FROM scratch` image | Yes in practice: the image has no packages and no secrets. Trivy still needs its DB/bundle. |
| `warning-app` | WARNING | 0 | **synthetic fixture** (one MEDIUM CVE) | Yes, fully offline |
| `vulnerable-fail` | FAIL | 1 | **synthetic fixture** (HIGH + CRITICAL CVE) | Yes, fully offline |
| `secret-fail` | FAIL | 1 | **live** Trivy secret scan (a synthetic fixture is also provided) | Live: depends on Trivy's secret rules (verified with Trivy 0.77.0). Fixture: yes. |

## Fixture demo vs live scan

* **Fixture** = the checked-in Trivy JSON is passed with `--image-report` / `--image-secrets-report`.
  It proves what the *gate policy* does with such findings. It does **not** claim that real
  Trivy finds those CVEs in the Docker image beside it.
* **Live** = the image is built and scanned with real Trivy. The `warning-app` and
  `vulnerable-fail` images are `FROM scratch` + one text file, so a live scan of them is
  **PASS** (verified). They exist so each scenario has a buildable context; the WARNING/FAIL
  comes only from the fixtures. Real vulnerability findings depend on the vulnerability DB and
  the base image, so none are claimed here.

## safe-pass (PASS) - live

```bash
docker build -t security-gate-safe-pass:local examples/safe-pass
python -m security_gate scan --image security-gate-safe-pass:local \
  --image-secrets security-gate-safe-pass:local --output-dir reports-safe-pass   # exit 0
```

## warning-app (WARNING) - fixture

```bash
python -m security_gate scan \
  --image-report examples/scenarios/warning-app/fixtures/trivy-image-report.json \
  --output-dir reports-warning-app        # WARNING, exit 0 (10 if ci.fail_on_warning: true)
docker build -t sg-warning-app:local examples/scenarios/warning-app   # optional; live scan = PASS
```

## vulnerable-fail (FAIL on vulnerabilities) - fixture

```bash
python -m security_gate scan \
  --image-report examples/scenarios/vulnerable-fail/fixtures/trivy-image-report.json \
  --output-dir reports-vulnerable-fail    # FAIL, exit 1 (CVE-2099-2001 HIGH, CVE-2099-2002 CRITICAL)
docker build -t sg-vulnerable-fail:local examples/scenarios/vulnerable-fail   # optional; live scan = PASS
```

## secret-fail (FAIL on secrets) - live, with fixture alternative

The context is generated, because the repo must not contain a credential-shaped string.
`make_context.py` writes a `Dockerfile` (`ENV` + `COPY`) and `settings.env` holding a fake
GitHub-format token that grants access to nothing.

```bash
python examples/scenarios/secret-fail/make_context.py ./secret-fail-ctx   # prints the directory
docker build -t sg-secret-fail:local ./secret-fail-ctx
python -m security_gate scan --image-secrets sg-secret-fail:local --output-dir reports-secret-fail
# FAIL, exit 1; the token value is redacted in console and reports (verified)
```

Offline alternative (fixture, no Docker/Trivy):

```bash
python -m security_gate scan \
  --image-secrets-report examples/scenarios/secret-fail/fixtures/trivy-image-secrets-report.json \
  --output-dir reports-secret-fail-fixture
```

Do not commit the generated context directory (`.env` is git-ignored, `settings.env` is not).
Output directories such as `reports-*` are not git-ignored either; delete them when done.

## Tests

`tests/test_example_scenarios.py`: fixture outcomes, "no credential-shaped strings committed",
and runtime context generation need no Docker/Trivy. Live checks (marked `live`: scratch images PASS,
secret-fail FAIL without leaking) are collected by plain `pytest` too (the repo does not deselect
`live`) and skip when Docker or Trivy is unavailable; `pytest -m live` runs only those.
