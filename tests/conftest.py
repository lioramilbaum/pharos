import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
REPO = Path(__file__).resolve().parents[1]
SPEC_PATH = (
    REPO / "toolchains" / "org.springframework" / "spring-context" / "5.3.39.yaml"
)
RELEASE_SPEC_PATH = (
    REPO
    / "releases"
    / "org.springframework"
    / "spring-context"
    / "5.3.39.1-pharos.yaml"
)
BASELINE_PATH = (
    REPO / "baselines" / "org.springframework" / "spring-context" / "5.3.39.json"
)


def fixture_path(name: str) -> Path:
    """Path of the fixture for a model name: "signed-build" -> signed_build.json."""
    return FIXTURES / f"{name.replace('-', '_')}.json"


@pytest.fixture
def load_json() -> Callable[[str], dict[str, Any]]:
    """Return a loader for parsed fixture JSON, so a test can alter one field."""

    def load(name: str) -> dict[str, Any]:
        data: dict[str, Any] = json.loads(
            fixture_path(name).read_text(encoding="utf-8")
        )
        return data

    return load
