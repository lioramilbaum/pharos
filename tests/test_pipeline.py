import dataclasses
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from pharos.models import (
    CandidatePatch,
    Publication,
    ReviewDecision,
    SignedBuild,
    UpstreamSubmission,
    WorkItem,
)
from pharos.pipeline import PipelineError, Stages, run_pipeline
from pharos.stages import build_sign, fix, publish, review, selection, upstream

LoadJson = Callable[[str], dict[str, Any]]


class FakeStages:
    """Stage fakes returning fixture-built outputs and recording the call order."""

    def __init__(self, load_json: LoadJson) -> None:
        self.calls: list[str] = []
        self.item = WorkItem.model_validate(load_json("work-item"))
        self.patch = CandidatePatch.model_validate(load_json("candidate-patch"))
        self.review = ReviewDecision.model_validate(load_json("review-decision"))
        self.upstream = UpstreamSubmission.model_validate(
            load_json("upstream-submission")
        )
        self.build = SignedBuild.model_validate(load_json("signed-build"))
        self.publication = Publication.model_validate(load_json("publication"))

    def stages(self) -> Stages:
        return Stages(
            fix=self._fix,
            review=self._review,
            upstream=self._upstream,
            build_sign=self._build_sign,
            publish=self._publish,
        )

    def _fix(self, item: WorkItem, /) -> CandidatePatch:
        self.calls.append("fix")
        return self.patch

    def _review(self, item: WorkItem, patch: CandidatePatch, /) -> ReviewDecision:
        self.calls.append("review")
        return self.review

    def _upstream(
        self, item: WorkItem, patch: CandidatePatch, review: ReviewDecision, /
    ) -> UpstreamSubmission:
        self.calls.append("upstream")
        return self.upstream

    def _build_sign(self, item: WorkItem, review: ReviewDecision, /) -> SignedBuild:
        self.calls.append("build_sign")
        return self.build

    def _publish(self, item: WorkItem, build: SignedBuild, /) -> Publication:
        self.calls.append("publish")
        return self.publication


def test_happy_path_runs_all_stages_in_order(load_json: LoadJson) -> None:
    fakes = FakeStages(load_json)
    state = run_pipeline(fakes.item, fakes.stages())

    assert fakes.calls == ["fix", "review", "upstream", "build_sign", "publish"]
    assert state.work_item == fakes.item
    assert state.patch == fakes.patch
    assert state.review == fakes.review
    assert state.upstream == fakes.upstream
    assert state.build == fakes.build
    assert state.publication == fakes.publication
    assert state.halted_reason is None


@pytest.mark.parametrize("status", ["changes_requested", "rejected"])
def test_unapproved_patch_never_reaches_build_sign(
    load_json: LoadJson, status: str
) -> None:
    fakes = FakeStages(load_json)
    data = load_json("review-decision")
    data["status"] = status
    data["approved_commit"] = None
    fakes.review = ReviewDecision.model_validate(data)

    state = run_pipeline(fakes.item, fakes.stages())

    assert fakes.calls == ["fix", "review"]
    assert state.halted_reason == f"review {status}"
    assert state.upstream is None
    assert state.build is None
    assert state.publication is None


def test_upstream_not_possible_still_publishes(load_json: LoadJson) -> None:
    fakes = FakeStages(load_json)
    data = load_json("upstream-submission")
    data["status"] = "not_possible"
    data["pull_request_url"] = None
    data["reason"] = "Upstream repository is archived."
    fakes.upstream = UpstreamSubmission.model_validate(data)

    state = run_pipeline(fakes.item, fakes.stages())

    assert fakes.calls == ["fix", "review", "upstream", "build_sign", "publish"]
    assert state.upstream is not None
    assert state.upstream.status == "not_possible"
    assert state.publication is not None


def test_build_from_other_commit_than_approved_raises(load_json: LoadJson) -> None:
    fakes = FakeStages(load_json)
    data = load_json("signed-build")
    data["source_commit"] = "f" * 40
    fakes.build = SignedBuild.model_validate(data)

    with pytest.raises(PipelineError, match="differs from approved commit"):
        run_pipeline(fakes.item, fakes.stages())
    assert "publish" not in fakes.calls


def test_output_for_another_work_item_raises(load_json: LoadJson) -> None:
    fakes = FakeStages(load_json)
    data = load_json("candidate-patch")
    data["work_item_id"] = "maven:other:thing@1.0:CVE-0000-0000"
    fakes.patch = CandidatePatch.model_validate(data)

    with pytest.raises(PipelineError, match="expected work item"):
        run_pipeline(fakes.item, fakes.stages())
    assert fakes.calls == ["fix"]


def test_stub_stages_raise_not_implemented(load_json: LoadJson) -> None:
    item = WorkItem.model_validate(load_json("work-item"))
    patch = CandidatePatch.model_validate(load_json("candidate-patch"))
    decision = ReviewDecision.model_validate(load_json("review-decision"))
    build = SignedBuild.model_validate(load_json("signed-build"))

    calls: list[Callable[[], object]] = [
        lambda: selection.run(Path("tracked-projects.yaml")),
        lambda: fix.run(item),
        lambda: review.run(item, patch),
        lambda: upstream.run(item, patch, decision),
        lambda: build_sign.run(item, decision),
        lambda: publish.run(item, build),
        lambda: run_pipeline(item),
    ]
    for call in calls:
        with pytest.raises(NotImplementedError, match=r"Implemented in #\d+"):
            call()


def test_stub_message_names_issue(load_json: LoadJson) -> None:
    item = WorkItem.model_validate(load_json("work-item"))
    with pytest.raises(NotImplementedError, match="Implemented in #8"):
        fix.run(item)


def _raising_upstream(exc: BaseException) -> Callable[..., UpstreamSubmission]:
    def upstream(*args: object) -> UpstreamSubmission:
        raise exc

    return upstream


def test_upstream_exception_is_recorded_and_publication_continues(
    load_json: LoadJson,
) -> None:
    fakes = FakeStages(load_json)
    stages = dataclasses.replace(
        fakes.stages(),
        upstream=_raising_upstream(RuntimeError("forge unreachable")),
    )

    state = run_pipeline(fakes.item, stages)

    assert fakes.calls == ["fix", "review", "build_sign", "publish"]
    assert state.upstream is None
    assert state.upstream_error == "RuntimeError: forge unreachable"
    assert state.build == fakes.build
    assert state.publication == fakes.publication
    assert state.halted_reason is None


def test_keyboard_interrupt_in_upstream_propagates(load_json: LoadJson) -> None:
    fakes = FakeStages(load_json)
    stages = dataclasses.replace(
        fakes.stages(), upstream=_raising_upstream(KeyboardInterrupt())
    )

    with pytest.raises(KeyboardInterrupt):
        run_pipeline(fakes.item, stages)
    assert "build_sign" not in fakes.calls


def test_not_implemented_in_upstream_propagates(load_json: LoadJson) -> None:
    fakes = FakeStages(load_json)
    stages = dataclasses.replace(
        fakes.stages(),
        upstream=_raising_upstream(NotImplementedError("Implemented in #16")),
    )

    with pytest.raises(NotImplementedError, match="Implemented in #16"):
        run_pipeline(fakes.item, stages)
    assert "build_sign" not in fakes.calls
    assert "publish" not in fakes.calls
