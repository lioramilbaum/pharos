from collections.abc import Callable
from typing import Any

import pytest
import yaml
from conftest import RELEASE_SPEC_PATH, SPEC_PATH, fixture_path
from pydantic import ValidationError

from pharos.models import (
    MODELS,
    AffectedList,
    BuildBaseline,
    BuildSpec,
    CandidatePatch,
    DependencyPins,
    ReleaseSpec,
    ReviewDecision,
    SignedBuild,
    UpstreamSubmission,
    UsageSnapshot,
    WorkItem,
    WorkQueue,
    pharos_version,
)

LoadJson = Callable[[str], dict[str, Any]]
Mutate = Callable[[dict[str, Any]], None]

COMMIT = "0123456789abcdef0123456789abcdef01234567"
ITEM_ID = "maven:com.fasterxml.jackson.core:jackson-databind@2.13:CVE-2022-42003"


@pytest.mark.parametrize("name", sorted(MODELS))
def test_fixture_validates_and_round_trips(name: str) -> None:
    model = MODELS[name]
    text = fixture_path(name).read_text(encoding="utf-8")
    instance = model.model_validate_json(text)
    assert model.model_validate_json(instance.model_dump_json()) == instance


def test_work_item_id_is_deterministic(load_json: LoadJson) -> None:
    item = WorkItem.model_validate(load_json("work-item"))
    assert item.id == ITEM_ID
    assert item.model_dump()["id"] == ITEM_ID


def test_work_item_accepts_matching_id(load_json: LoadJson) -> None:
    data = load_json("work-item")
    data["id"] = ITEM_ID
    assert WorkItem.model_validate(data).id == ITEM_ID


def test_work_item_rejects_mismatched_id(load_json: LoadJson) -> None:
    data = load_json("work-item")
    data["id"] = "bogus"
    with pytest.raises(ValidationError, match="does not match"):
        WorkItem.model_validate(data)


def test_bad_coordinates_rejected(load_json: LoadJson) -> None:
    data = load_json("work-item")
    data["package"] = "jackson-databind"
    with pytest.raises(ValidationError):
        WorkItem.model_validate(data)


def test_unknown_extra_field_rejected(load_json: LoadJson) -> None:
    data = load_json("work-item")
    data["surprise"] = True
    with pytest.raises(ValidationError):
        WorkItem.model_validate(data)


def test_base_version_must_be_on_version_line(load_json: LoadJson) -> None:
    data = load_json("work-item")
    data["base_version"] = "2.14.0"
    with pytest.raises(ValidationError):
        WorkItem.model_validate(data)


@pytest.mark.parametrize("version_line", ["", "2.13 x", "2.13\n"])
def test_version_line_rejects_empty_or_whitespace(
    load_json: LoadJson, version_line: str
) -> None:
    data = load_json("work-item")
    data["version_line"] = version_line
    with pytest.raises(ValidationError):
        WorkItem.model_validate(data)


def _set_line_and_base(data: dict[str, Any]) -> None:
    data["version_line"] = "2.1"
    data["base_version"] = "2.13.0"


def _shift_rank_to_three(data: dict[str, Any]) -> None:
    data["items"][0]["rank"] = 3


def _swap_ranks(data: dict[str, Any]) -> None:
    first = dict(data["items"][0], rank=2)
    second = dict(data["items"][0], rank=1)
    data["items"] = [first, second]


def _approved_with_malformed_commit(data: dict[str, Any]) -> None:
    data["approved_commit"] = "XYZ"


def _approved_without_reviewers(data: dict[str, Any]) -> None:
    data["reviewers"] = []


def _not_possible_with_url(data: dict[str, Any]) -> None:
    data["status"] = "not_possible"
    data["reason"] = "Upstream repository is archived."


def _opened_without_url(data: dict[str, Any]) -> None:
    data["pull_request_url"] = None


def _empty_regression_tests(data: dict[str, Any]) -> None:
    data["regression_tests"] = []


def _malformed_upstream_fix_commit(data: dict[str, Any]) -> None:
    data["upstream_fix_commits"] = ["abc123"]


@pytest.mark.parametrize(
    ("name", "mutate"),
    [
        ("work-item", _set_line_and_base),
        ("work-queue", _shift_rank_to_three),
        ("work-queue", _swap_ranks),
        ("review-decision", _approved_with_malformed_commit),
        ("review-decision", _approved_without_reviewers),
        ("upstream-submission", _not_possible_with_url),
        ("upstream-submission", _opened_without_url),
        ("candidate-patch", _empty_regression_tests),
        ("candidate-patch", _malformed_upstream_fix_commit),
        ("work-item", lambda d: d.update(schema_version=2)),
        ("work-queue", lambda d: d.update(schema_version=2)),
        ("candidate-patch", lambda d: d.update(schema_version=2)),
    ],
)
def test_invalid_variant_rejected(
    load_json: LoadJson, name: str, mutate: Mutate
) -> None:
    data = load_json(name)
    mutate(data)
    with pytest.raises(ValidationError):
        MODELS[name].model_validate(data)


def test_upstream_fix_commit_with_full_sha_accepted(load_json: LoadJson) -> None:
    data = load_json("candidate-patch")
    data["upstream_fix_commits"] = [COMMIT]
    assert CandidatePatch.model_validate(data).upstream_fix_commits == (COMMIT,)


def test_approved_review_without_approved_commit_rejected(load_json: LoadJson) -> None:
    data = load_json("review-decision")
    data["approved_commit"] = None
    with pytest.raises(ValidationError):
        ReviewDecision.model_validate(data)


def test_rejected_review_with_commit_rejected(load_json: LoadJson) -> None:
    data = load_json("review-decision")
    data["status"] = "rejected"
    with pytest.raises(ValidationError):
        ReviewDecision.model_validate(data)


def test_upstream_not_possible_without_reason_rejected(load_json: LoadJson) -> None:
    data = load_json("upstream-submission")
    data["status"] = "not_possible"
    data["pull_request_url"] = None
    with pytest.raises(ValidationError):
        UpstreamSubmission.model_validate(data)


def test_upstream_not_possible_with_reason_is_valid(load_json: LoadJson) -> None:
    data = load_json("upstream-submission")
    data["status"] = "not_possible"
    data["pull_request_url"] = None
    data["reason"] = "Upstream repository is archived."
    assert UpstreamSubmission.model_validate(data).status == "not_possible"


def test_signed_build_version_without_suffix_rejected(load_json: LoadJson) -> None:
    data = load_json("signed-build")
    data["version"] = "2.17.1"
    with pytest.raises(ValidationError):
        SignedBuild.model_validate(data)


def test_candidate_patch_failed_gate_rejected(load_json: LoadJson) -> None:
    data = load_json("candidate-patch")
    data["gates"]["builds"] = False
    with pytest.raises(ValidationError):
        CandidatePatch.model_validate(data)


def test_work_queue_duplicate_ranks_rejected(load_json: LoadJson) -> None:
    data = load_json("work-queue")
    data["items"].append(dict(data["items"][0], rank=1))
    with pytest.raises(ValidationError):
        WorkQueue.model_validate(data)


def test_pharos_version() -> None:
    assert pharos_version("2.17.1", 1) == "2.17.1.1-pharos"


@pytest.mark.parametrize("name", ["signed-build", "publication"])
def test_old_version_format_rejected(load_json: LoadJson, name: str) -> None:
    data = load_json(name)
    data["version"] = "2.13.4-pharos.1"
    with pytest.raises(ValidationError, match="version"):
        MODELS[name].model_validate(data)


@pytest.mark.parametrize("name", ["signed-build", "publication"])
def test_new_version_format_accepted(load_json: LoadJson, name: str) -> None:
    data = load_json(name)
    data["version"] = "2.13.4.1-pharos"
    MODELS[name].model_validate(data)


def test_pharos_version_rejects_zero() -> None:
    with pytest.raises(ValueError, match="at least 1"):
        pharos_version("2.17.1", 0)


def test_every_model_has_a_fixture() -> None:
    for name in MODELS:
        assert fixture_path(name).is_file()


@pytest.mark.parametrize(
    ("version_line", "base_version"),
    [("2.4", "2.4"), ("31.1", "31.1-jre"), ("2.13", "2.13.4.2")],
)
def test_base_version_on_bare_or_suffixed_line_accepted(
    load_json: LoadJson, version_line: str, base_version: str
) -> None:
    data = load_json("work-item")
    data["version_line"] = version_line
    data["base_version"] = base_version
    assert WorkItem.model_validate(data).base_version == base_version


@pytest.mark.parametrize("base_version", ["2.1", "2.130.0", "31.10", "2.13x"])
def test_base_version_not_on_line_still_rejected(
    load_json: LoadJson, base_version: str
) -> None:
    data = load_json("work-item")
    data["version_line"] = "2.13"
    data["base_version"] = base_version
    with pytest.raises(ValidationError):
        WorkItem.model_validate(data)


def test_unknown_severity_rejected_on_advisory(load_json: LoadJson) -> None:
    data = load_json("affected-list")
    data["advisories"][0]["severity"] = "unknown"
    with pytest.raises(ValidationError):
        AffectedList.model_validate(data)


def test_unknown_severity_rejected_on_candidate(load_json: LoadJson) -> None:
    data = load_json("work-queue")
    data["items"][0]["severity"] = "severe"
    with pytest.raises(ValidationError):
        WorkQueue.model_validate(data)


def test_missing_severity_is_none(load_json: LoadJson) -> None:
    data = load_json("work-queue")
    data["items"][0].pop("severity", None)
    queue = WorkQueue.model_validate(data)
    assert queue.items[0].severity is None


def test_usage_snapshot_negative_count_rejected(load_json: LoadJson) -> None:
    data = load_json("usage-snapshot")
    package = next(iter(data["packages"]))
    version = next(iter(data["packages"][package]))
    data["packages"][package][version] = -1
    with pytest.raises(ValidationError):
        UsageSnapshot.model_validate(data)


def test_usage_snapshot_other_source_rejected(load_json: LoadJson) -> None:
    data = load_json("usage-snapshot")
    data["source"] = "npm"
    with pytest.raises(ValidationError):
        UsageSnapshot.model_validate(data)


def test_usage_snapshot_bad_package_name_rejected(load_json: LoadJson) -> None:
    data = load_json("usage-snapshot")
    data["packages"]["jackson-databind"] = data["packages"].pop(
        "com.fasterxml.jackson.core:jackson-databind"
    )
    with pytest.raises(ValidationError):
        UsageSnapshot.model_validate(data)


def test_work_queue_without_usage_retrieved_at_still_valid(
    load_json: LoadJson,
) -> None:
    data = load_json("work-queue")
    data.pop("usage_retrieved_at", None)
    assert WorkQueue.model_validate(data).usage_retrieved_at is None


def _spec_data() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(SPEC_PATH.read_text(encoding="utf-8"))
    return data


def test_committed_spec_validates() -> None:
    assert BuildSpec.model_validate(_spec_data()).version == "5.3.39"


def test_spec_image_must_be_pinned_by_digest() -> None:
    data = _spec_data()
    data["image"] = "bellsoft/liberica-openjdk-debian:8u422-6"
    with pytest.raises(ValidationError):
        BuildSpec.model_validate(data)


def test_spec_artifact_path_must_stay_in_the_tree() -> None:
    data = _spec_data()
    data["artifact_path"] = "../outside.jar"
    with pytest.raises(ValidationError, match=r"must not contain"):
        BuildSpec.model_validate(data)


def test_spec_task_must_not_look_like_an_option() -> None:
    data = _spec_data()
    data["test_tasks"] = ["--offline", "test"]
    with pytest.raises(ValidationError):
        BuildSpec.model_validate(data)


def test_spec_pattern_must_compile() -> None:
    data = _spec_data()
    data["expected_differences"][0]["pattern"] = "Copyright (c"
    with pytest.raises(ValidationError, match="does not compile"):
        BuildSpec.model_validate(data)


def test_spec_modules_must_be_sorted_and_unique() -> None:
    data = _spec_data()
    data["test_modules"] = ["spring-core", "spring-aop"]
    with pytest.raises(ValidationError, match="sorted and unique"):
        BuildSpec.model_validate(data)


def test_spec_minimum_tests_must_be_positive() -> None:
    data = _spec_data()
    data["minimum_tests"] = 0
    with pytest.raises(ValidationError):
        BuildSpec.model_validate(data)


def test_spec_repository_must_be_https() -> None:
    data = _spec_data()
    data["source_repository"] = "http://github.com/spring-projects/spring-framework"
    with pytest.raises(ValidationError):
        BuildSpec.model_validate(data)


def test_build_baseline_matches_must_agree_with_differences(
    load_json: LoadJson,
) -> None:
    data = load_json("build-baseline")
    data["artifact"]["differences"][0]["expected"] = False
    data["artifact"]["differences"][0]["reason"] = None
    with pytest.raises(ValidationError, match="matches must be true"):
        BuildBaseline.model_validate(data)


def test_build_baseline_identical_must_agree_with_differences(
    load_json: LoadJson,
) -> None:
    data = load_json("build-baseline")
    data["artifact"]["identical"] = True
    with pytest.raises(ValidationError, match="identical must be true"):
        BuildBaseline.model_validate(data)


def test_test_baseline_needs_two_runs(load_json: LoadJson) -> None:
    data = load_json("build-baseline")
    data["tests"]["runs"] = 1
    with pytest.raises(ValidationError):
        BuildBaseline.model_validate(data)


def test_test_baseline_lists_must_not_overlap(load_json: LoadJson) -> None:
    data = load_json("build-baseline")
    name = data["tests"]["flaky"][0]
    data["tests"]["failing"] = [name]
    with pytest.raises(ValidationError, match="must not overlap"):
        BuildBaseline.model_validate(data)


def _release_data() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(RELEASE_SPEC_PATH.read_text(encoding="utf-8"))
    return data


def test_release_spec_computes_the_version() -> None:
    assert ReleaseSpec.model_validate(_release_data()).version == "5.3.39.1-pharos"


def _output_path(path: str) -> Mutate:
    def mutate(data: dict[str, Any]) -> None:
        data["outputs"][0]["path"] = path

    return mutate


def _output_name(name: str) -> Mutate:
    def mutate(data: dict[str, Any]) -> None:
        data["outputs"][1]["name"] = name

    return mutate


def _overlapping_entries(data: dict[str, Any]) -> None:
    data["version_only_entries"].append(data["changed_entries"][0]["path"])


def _no_main_jar(data: dict[str, Any]) -> None:
    del data["outputs"][0]


def _no_pom(data: dict[str, Any]) -> None:
    data["outputs"] = [o for o in data["outputs"] if not o["name"].endswith(".pom")]


@pytest.mark.parametrize(
    "mutate",
    [
        _output_path("../outside.jar"),
        _output_path("/etc/passwd"),
        _output_name("dir/spring-context-5.3.39.1-pharos.pom"),
        _output_name("other.pom"),
        _output_name("spring-context-5.3.39.1-pharos-tests.jar"),
        _output_name("spring-context-5.3.39.1-pharos.jar"),
        _overlapping_entries,
        _no_main_jar,
        _no_pom,
        _output_name("spring-context-5.3.39.1-pharos.cdx.json"),
        lambda d: d.update(release=0),
        lambda d: d["outputs"][0].update(published_sha256="0" * 64),
        lambda d: d["outputs"][1].pop("published_sha256"),
        lambda d: d["outputs"][1].update(published_sha256="45a17825"),
        lambda d: d["changed_sources"].append(d["changed_sources"][0]),
        lambda d: d["changed_entries"][0].pop("sha256"),
        lambda d: d["changed_entries"][0].update(sha256="f96ba02e"),
        lambda d: d.pop("source_branch"),
        lambda d: d.update(source_branch="main"),
        lambda d: d.update(source_branch="pharos/../main"),
        lambda d: d.update(source_branch="pharos/5.3.39:refs/heads/x"),
        lambda d: d.update(project=':x").evil("'),
        _output_name("spring-context-5.3.39.1-pharos.vex.json"),
        lambda d: d.pop("vex"),
        lambda d: d["vex"].update(fixed=[]),
        lambda d: d["vex"].update(reviewed_at="2026-12-31T14:00:00"),
        lambda d: d["vex"]["affected"][0].pop("action"),
        lambda d: d["vex"]["affected"][0].update(id="CVE-2024-38820"),
        lambda d: d["vex"]["affected"][0].update(aliases=["GHSA-4gc7-5j7h-4qph"]),
        lambda d: d["vex"]["fixed"][0].update(action="Upgrade."),
    ],
)
def test_invalid_release_spec_rejected(mutate: Mutate) -> None:
    data = _release_data()
    mutate(data)
    with pytest.raises(ValidationError):
        ReleaseSpec.model_validate(data)


@pytest.mark.parametrize(
    "dependencies",
    [
        {},
        {"org.a/x/1.0/abc/x-1.0.jar": "0" * 63},
        {"org.a/x/1.0/x-1.0.jar": "0" * 64},
        {"org.a/x/../abc/x-1.0.jar": "0" * 64},
        {"/org.a/x/1.0/abc/x-1.0.jar": "0" * 64},
    ],
)
def test_invalid_dependency_pins_rejected(dependencies: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        DependencyPins.model_validate({"dependencies": dependencies})
