"""Creates a Docker build context containing a FAKE, test-only token (for the secret-fail scenario).

The token is assembled at run time and written only into the target directory (a new
temporary directory by default), so the repository never contains a credential-shaped
string. It has the GitHub-token *format* but grants access to nothing. Whether live Trivy
flags it depends on Trivy's secret rules; the repo's live test asserts it does with the
pinned Trivy version.

Usage:  python examples/scenarios/secret-fail/make_context.py [DIR]    (prints DIR)
"""

import sys
import tempfile
from pathlib import Path


def build_context(target: Path) -> Path:
    target.mkdir(parents=True, exist_ok=True)
    fake_token = "ghp_" + ("aB3dE5gH7j" * 4)[:36]
    (target / "settings.env").write_text(f"GITHUB_TOKEN={fake_token}\n", encoding="utf-8")
    # ENV puts the value in the image config, COPY puts it in a layer: both are scanned.
    (target / "Dockerfile").write_text(
        f"FROM scratch\nENV GITHUB_TOKEN={fake_token}\nCOPY settings.env /app/settings.env\nUSER 65532:65532\n",
        encoding="utf-8",
    )
    return target


def main() -> int:
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(tempfile.mkdtemp(prefix="gate-secret-fail-"))
    print(build_context(target))
    return 0


if __name__ == "__main__":
    sys.exit(main())
