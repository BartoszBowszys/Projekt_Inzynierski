from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
SECRET_MARKER = "SYNTHETIC_SECRET_MARKER_7f3a91"


@pytest.fixture
def fixtures() -> Path:
    return FIXTURES
