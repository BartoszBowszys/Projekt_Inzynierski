"""Tworzy katalog z SYNTETYCZNYM, fałszywym „sekretem" do demonstracji skanu sekretów.

Wartość jest składana w czasie działania i zapisywana tylko w podanym katalogu
(domyślnie tymczasowym), więc repozytorium nie zawiera żadnego ciągu przypominającego
poświadczenia. Token nie daje dostępu do niczego. Czy Trivy go wykryje, zależy od jego
reguł - nie jest to gwarantowane przez ten projekt.

Użycie:  python examples/make_demo_secret.py [KATALOG]
"""

import sys
import tempfile
from pathlib import Path


def main() -> int:
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(tempfile.mkdtemp(prefix="gate-demo-secret-"))
    target.mkdir(parents=True, exist_ok=True)
    fake_token = "ghp_" + ("aB3dE5gH7j" * 4)[:36]  # wzorzec zgodny z formatem tokenu GitHub, ale fałszywy
    (target / "settings.env").write_text(f"GITHUB_TOKEN={fake_token}\n", encoding="utf-8")
    print(target)
    return 0


if __name__ == "__main__":
    sys.exit(main())
