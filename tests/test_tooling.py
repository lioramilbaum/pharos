import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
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
    load_release_spec,
)
from pharos.vex import CONTEXT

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


def test_signing_and_verifying_run_no_code_from_the_repository() -> None:
    jobs = _release_jobs()

    def actions(job: str) -> list[str]:
        steps = jobs[job]["steps"]
        return [step["uses"].split("@")[0] for step in steps if "uses" in step]

    assert actions("attest") == [
        "actions/download-artifact",
        *["actions/attest"] * 3,
        "actions/upload-artifact",
    ]
    assert actions("verify") == ["actions/download-artifact"] * 2


def test_attest_checks_the_files_it_attests_against_the_compared_ones() -> None:
    jobs = _release_jobs()
    download, check, *attests = jobs["attest"]["steps"][:5]
    compare, record = jobs["compare"]["steps"][-2:]

    artifact = download["with"]["name"]
    assert f"compare-builds builds/{artifact} " in compare["run"]
    assert record["working-directory"] == f"builds/{artifact}"
    assert jobs["compare"]["outputs"] == {
        "checksums": f"${{{{ steps.{record['id']}.outputs.checksums }}}}"
    }
    assert check["env"] == {"COMPARED": "${{ needs.compare.outputs.checksums }}"}
    assert check["working-directory"] == download["with"]["path"]
    for attest in attests:
        assert attest["with"]["subject-path"] == f"{download['with']['path']}/*"
    # A step that may fail or be skipped would not stop the attestation.
    for step in (record, check, *attests):
        assert not {"if", "continue-on-error"} & step.keys()


def test_the_sbom_and_the_vex_of_the_release_are_attested() -> None:
    jobs = _release_jobs()
    build = next(step for step in jobs["build"]["steps"] if "--spec" in str(step))
    spec = load_release_spec(ROOT / build["run"].split("--spec ")[1].split()[0])

    provenance, sbom, vex = (step["with"] for step in jobs["attest"]["steps"][2:5])
    files = {"subject-path": "release/*"}
    assert provenance == files
    assert sbom == files | {"sbom-path": f"release/{spec.sbom_name}"}
    assert vex == files | {
        "predicate-type": CONTEXT,
        "predicate-path": f"release/{spec.vex_name}",
    }
    env = jobs["verify"]["steps"][-1]["env"]
    assert (env["SBOM"], env["VEX"]) == (spec.sbom_name, spec.vex_name)


def test_verify_cannot_be_skipped_after_the_attestation() -> None:
    jobs = _release_jobs()
    verify = jobs["verify"]
    downloads, check = verify["steps"][:2], verify["steps"][-1]
    upload = jobs["attest"]["steps"][-1]

    assert verify["needs"] == ["compare", "attest"]
    assert not {"if", "continue-on-error", "permissions"} & verify.keys()
    assert not {"if", "continue-on-error"} & check.keys()
    assert [step["with"]["name"] for step in downloads] == [
        jobs["attest"]["steps"][0]["with"]["name"],
        upload["with"]["name"],
    ]
    bundle = f"../{downloads[1]['with']['path']}/{upload['with']['path']}"
    assert f"--bundle {bundle} " in check["run"]
    assert check["env"]["COMPARED"] == "${{ needs.compare.outputs.checksums }}"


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


# Stands in for `gh`, because a test cannot make a real signature. Each line of its
# bundle has the type and the predicate of one attestation, and the files it covers.
FAKE_GH = """#!{python}
import hashlib, json, pathlib, sys

file, options = sys.argv[3], sys.argv[4:]
with open("../calls.jsonl", "a") as calls:
    calls.write(json.dumps(sys.argv[1:]) + "\\n")
bundle = pathlib.Path(options[options.index("--bundle") + 1])
kind = options[options.index("--predicate-type") + 1]
digest = hashlib.sha256(pathlib.Path(file).read_bytes()).hexdigest()
for line in bundle.read_text().splitlines():
    attestation = json.loads(line)
    if attestation["type"] == kind and digest in attestation["digests"]:
        print(json.dumps(attestation["predicate"]))
        sys.exit()
sys.exit("no attestation")
"""
PROVENANCE = "https://slsa.dev/provenance/v1"
CYCLONEDX = "https://cyclonedx.org/bom"

# macOS has jq only since version 15.
needs_jq = pytest.mark.skipif(shutil.which("jq") is None, reason="jq is not installed")


def _verify(
    tmp_path: Path,
    *,
    unsigned: str = "",
    missing: str = "",
    signed: dict[str, Any] | None = None,
    changed: str = "",
) -> subprocess.CompletedProcess[str]:
    """Run the verify step on a release that is complete except for what is named."""
    step = _release_jobs()["verify"]["steps"][-1]
    sbom, vex = step["env"]["SBOM"], step["env"]["VEX"]
    files = {"a.jar": "jar", "a.pom": "pom", sbom: '{"b": 1, "a": 2}', vex: '{"c": []}'}
    release = _files(tmp_path / "release", files)
    digests = {
        name: hashlib.sha256(text.encode()).hexdigest() for name, text in files.items()
    }
    predicates = {
        PROVENANCE: {"run": 1},
        CYCLONEDX: json.loads(files[sbom]),
        CONTEXT: json.loads(files[vex]),
    } | (signed or {})
    bundle = [
        json.dumps(
            {
                "type": kind,
                "predicate": predicate,
                "digests": [digests[name] for name in files if name != unsigned],
            }
        )
        for kind, predicate in predicates.items()
        if kind != missing
    ]
    _files(tmp_path / "attestation", {"attestations.jsonl": "\n".join(bundle)})
    if changed:
        (release / changed).write_text("other", encoding="utf-8")
    gh = _files(tmp_path / "bin", {"gh": FAKE_GH.format(python=sys.executable)}) / "gh"
    gh.chmod(0o755)
    return _run_step(
        step,
        release,
        PATH=f"{gh.parent}{os.pathsep}{os.environ['PATH']}",
        COMPARED="\n".join(f"{digests[name]}  {name}" for name in sorted(files)),
        SBOM=sbom,
        VEX=vex,
        GITHUB_REPOSITORY="owner/repo",
        GITHUB_SHA="c" * 40,
    )


@needs_sha256sum
@needs_jq
def test_a_complete_release_is_verified(tmp_path: Path) -> None:
    result = _verify(tmp_path)

    assert result.returncode == 0, result.stdout + result.stderr
    calls = [
        json.loads(line)
        for line in (tmp_path / "calls.jsonl").read_text("utf-8").splitlines()
    ]
    # Each of the four files, with each of the three types.
    assert (
        len({(call[2], call[call.index("--predicate-type") + 1]) for call in calls})
        == 12
    )
    for call in calls:
        assert call[:2] == ["attestation", "verify"]
        options = " ".join(call[3:])
        assert "--repo owner/repo " in options
        assert (
            "--signer-workflow owner/repo/.github/workflows/release-build.yml "
        ) in options
        assert f"--source-ref refs/heads/main --source-digest {'c' * 40} " in options
        assert "--deny-self-hosted-runners " in options


@needs_sha256sum
@needs_jq
@pytest.mark.parametrize(
    "fault",
    [
        {"unsigned": "a.pom"},
        {"missing": PROVENANCE},
        {"missing": CYCLONEDX},
        {"missing": CONTEXT},
        {"signed": {CYCLONEDX: {"b": 1, "a": 3}}},
        {"signed": {CONTEXT: {"c": [1]}}},
        {"changed": "a.jar"},
    ],
)
def test_an_incomplete_or_wrong_release_is_not_verified(
    tmp_path: Path, fault: dict[str, Any]
) -> None:
    result = _verify(tmp_path, **fault)

    assert result.returncode == 1
    assert "::error::Not verified" in result.stdout


def _publish_jobs() -> dict[str, Any]:
    text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    jobs: dict[str, Any] = yaml.safe_load(text)["jobs"]
    return jobs


def test_a_release_run_publishes_only_when_asked_and_only_from_main() -> None:
    text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    # YAML 1.1 reads the key `on` as true.
    inputs = yaml.safe_load(text)[True]["workflow_dispatch"]["inputs"]
    jobs = _publish_jobs()

    assert inputs["publish"]["type"] == "boolean"
    assert inputs["publish"]["default"] is False
    assert jobs["site"]["if"] == "inputs.publish && github.ref == 'refs/heads/main'"
    # If the needed job fails or is skipped, a job without its own `if` is skipped too.
    assert jobs["site"]["needs"] == "release"
    assert jobs["deploy"]["needs"] == "site"
    assert jobs["check"]["needs"] == "deploy"
    assert not {"if"} & (jobs["deploy"].keys() | jobs["check"].keys())


def test_only_the_deploy_job_can_publish_and_it_runs_no_repository_code() -> None:
    text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    jobs = _publish_jobs()

    assert yaml.safe_load(text)["permissions"] == {"contents": "read"}
    publishers = {
        name for name, job in jobs.items() if "pages" in job.get("permissions", {})
    }
    assert publishers == {"deploy"}
    assert not {"permissions"} & (jobs["site"].keys() | jobs["check"].keys())
    actions = [step["uses"].split("@")[0] for step in jobs["deploy"]["steps"]]
    assert actions == ["actions/deploy-pages"]


def test_the_published_files_are_checked_against_the_reviewed_list() -> None:
    text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    checksums = ROOT / yaml.safe_load(text)["env"]["CHECKSUMS"]
    build = next(
        step for step in _release_jobs()["build"]["steps"] if "--spec" in str(step)
    )
    spec = build["run"].split("--spec ")[1].split()[0]
    jobs = _publish_jobs()
    site = next(step for step in jobs["site"]["steps"] if "pharos site" in str(step))
    download = jobs["check"]["steps"][1]

    assert checksums == (ROOT / spec).with_suffix(".sha256")
    assert checksums.is_file()
    assert '--checksums "$CHECKSUMS"' in site["run"]
    assert 'sha256sum --check --strict "../$CHECKSUMS"' in download["run"]
    version = load_release_spec(ROOT / spec).version
    assert download["env"]["VERSION_URL"].endswith(f"/spring-context/{version}")
    # A step that may fail would hide a wrong file.
    for step in (site, *jobs["check"]["steps"]):
        assert not {"if", "continue-on-error"} & step.keys()
