import re
import tomllib
from pathlib import Path
from typing import Any

import yaml

from pharos.toolchain import (
    BUILD_TIMEOUT,
    DOCKER_TIMEOUT,
    GIT_TIMEOUT,
    PREPARE_TIMEOUT,
    PULL_TIMEOUT,
    SOURCE_TIMEOUT,
    TOOL_TIMEOUT,
)

ROOT = Path(__file__).resolve().parents[1]
SETUP_UV = re.compile(r'astral-sh/setup-uv@\S+ # \S+\n\s+with:\n\s+version: "([^"]+)"')


def test_mise_uv_version_matches_every_workflow() -> None:
    mise = tomllib.loads((ROOT / "mise.toml").read_text(encoding="utf-8"))
    pins: list[str] = []
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        found = SETUP_UV.findall(text)
        assert len(found) == text.count("astral-sh/setup-uv@"), path.name
        pins.extend(found)
    assert pins, "no setup-uv version found in .github/workflows"
    assert set(pins) == {mise["tools"]["uv"]}


WORKFLOWS = ROOT / ".github" / "workflows"
USES = re.compile(r"^\s*(?:- )?uses:\s*(\S+)", re.MULTILINE)


def _release_jobs() -> dict[str, Any]:
    text = (WORKFLOWS / "release-build.yml").read_text(encoding="utf-8")
    jobs: dict[str, Any] = yaml.safe_load(text)["jobs"]
    return jobs


def test_every_action_is_pinned_to_a_commit() -> None:
    for path in sorted(WORKFLOWS.glob("*.yml")):
        for action in USES.findall(path.read_text(encoding="utf-8")):
            if not action.startswith("./"):
                assert re.fullmatch(r"\S+@[0-9a-f]{40}", action), (path.name, action)


def test_only_the_attest_job_can_write() -> None:
    text = (WORKFLOWS / "release-build.yml").read_text(encoding="utf-8")
    assert yaml.safe_load(text)["permissions"] == {"contents": "read"}
    writers = {
        name
        for name, job in _release_jobs().items()
        if "write" in str(job.get("permissions", {}))
    }
    assert writers == {"attest"}


def test_attest_needs_the_comparison_and_runs_only_from_main() -> None:
    attest = _release_jobs()["attest"]

    assert attest["needs"] == "compare"
    assert attest["if"] == "github.ref == 'refs/heads/main'"
    assert _release_jobs()["compare"]["needs"] == "build"
    assert not any("run" in step for step in attest["steps"])


def test_build_job_timeout_leaves_twenty_minutes_over_the_phase_limits() -> None:
    # Four git steps, the fetches of the commit and of its branch, the pull, the tool,
    # prepare, build and two docker calls. A release build runs no tests.
    limits = (
        4 * GIT_TIMEOUT
        + 2 * SOURCE_TIMEOUT
        + PULL_TIMEOUT
        + TOOL_TIMEOUT
        + PREPARE_TIMEOUT
        + BUILD_TIMEOUT
        + 2 * DOCKER_TIMEOUT
    )
    assert limits == 4560
    assert _release_jobs()["build"]["timeout-minutes"] * 60 - limits >= 20 * 60
