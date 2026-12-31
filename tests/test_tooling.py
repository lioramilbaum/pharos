import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from typing import Any

import pytest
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


def test_attest_runs_no_code_from_the_repository() -> None:
    download, check, attest, upload = _release_jobs()["attest"]["steps"]

    actions = [step["uses"].split("@")[0] for step in (download, attest, upload)]
    assert actions == [
        "actions/download-artifact",
        "actions/attest",
        "actions/upload-artifact",
    ]
    assert "uses" not in check


def test_attest_checks_the_files_it_attests_against_the_compared_ones() -> None:
    jobs = _release_jobs()
    download, check, attest, _ = jobs["attest"]["steps"]
    compare, record = jobs["compare"]["steps"][-2:]

    artifact = download["with"]["name"]
    assert f"compare-builds builds/{artifact} " in compare["run"]
    assert record["working-directory"] == f"builds/{artifact}"
    assert jobs["compare"]["outputs"] == {
        "checksums": f"${{{{ steps.{record['id']}.outputs.checksums }}}}"
    }
    assert check["env"] == {"COMPARED": "${{ needs.compare.outputs.checksums }}"}
    assert check["working-directory"] == download["with"]["path"]
    assert attest["with"]["subject-path"] == f"{download['with']['path']}/*"
    # A step that may fail or be skipped would not stop the attestation.
    for step in (record, check, attest):
        assert not {"if", "continue-on-error"} & step.keys()


def _run_step(
    step: dict[str, Any], directory: Path, **env: str
) -> subprocess.CompletedProcess[str]:
    """Run a step's script as GitHub does for `shell: bash`."""
    assert step["shell"] == "bash"
    return subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
        cwd=directory,
        env={"PATH": os.environ["PATH"], **env},
        capture_output=True,
        text=True,
        check=False,
    )


def _files(directory: Path, files: dict[str, str]) -> Path:
    directory.mkdir()
    for name, content in files.items():
        (directory / name).write_text(content, encoding="utf-8")
    return directory


COMPARED_FILES = {"a.jar": "jar", "a.pom": "pom", "build-record.json": "record"}


def _check_before_attesting(
    tmp_path: Path, files: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    """Pass COMPARED_FILES from the compare job to the attest job, which has files."""
    jobs = _release_jobs()
    output = tmp_path / "output"
    recorded = _run_step(
        jobs["compare"]["steps"][-1],
        _files(tmp_path / "compared", COMPARED_FILES),
        GITHUB_OUTPUT=str(output),
    )
    assert recorded.returncode == 0, recorded.stderr
    first, *lines, last = output.read_text(encoding="utf-8").splitlines()
    assert (first, last) == ("checksums<<EOF", "EOF")
    assert len(lines) == len(COMPARED_FILES)
    return _run_step(
        jobs["attest"]["steps"][1],
        _files(tmp_path / "release", files),
        COMPARED="\n".join(lines),
    )


# The workflow runs on Linux. Older macOS versions have no sha256sum.
needs_sha256sum = pytest.mark.skipif(
    shutil.which("sha256sum") is None, reason="sha256sum is not installed"
)


@needs_sha256sum
def test_the_compared_files_can_be_attested(tmp_path: Path) -> None:
    result = _check_before_attesting(tmp_path, COMPARED_FILES)

    assert result.returncode == 0, result.stdout + result.stderr


@needs_sha256sum
@pytest.mark.parametrize(
    ("files", "name"),
    [
        (COMPARED_FILES | {"a.jar": "other"}, "a.jar"),
        (COMPARED_FILES | {"a.jar": "pom", "a.pom": "jar"}, "a.pom"),
        (COMPARED_FILES | {"b.jar": "new"}, "b.jar"),
        (COMPARED_FILES | {".hidden": "new"}, ".hidden"),
        ({"a.jar": "jar", "build-record.json": "record"}, "a.pom"),
    ],
)
def test_other_files_than_the_compared_ones_are_not_attested(
    tmp_path: Path, files: dict[str, str], name: str
) -> None:
    result = _check_before_attesting(tmp_path, files)

    assert result.returncode == 1
    assert name in result.stdout
    assert "::error::Not attested" in result.stdout


@needs_sha256sum
def test_nothing_is_attested_without_checksums(tmp_path: Path) -> None:
    check = _release_jobs()["attest"]["steps"][1]

    result = _run_step(check, _files(tmp_path / "release", COMPARED_FILES), COMPARED="")

    assert result.returncode == 1
    assert "::error::Not attested" in result.stdout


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
