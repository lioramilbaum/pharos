from collections.abc import Callable
from typing import Any

import pytest
from conftest import fixture_path
from pydantic import ValidationError

from pharos.models import (
    MODELS,
    CandidatePatch,
    ReviewDecision,
    SignedBuild,
    UpstreamSubmission,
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
    assert pharos_version("2.17.1", 1) == "2.17.1-pharos.1"


def test_pharos_version_rejects_zero() -> None:
    with pytest.raises(ValueError, match="at least 1"):
        pharos_version("2.17.1", 0)


def test_every_model_has_a_fixture() -> None:
    for name in MODELS:
        assert fixture_path(name).is_file()
