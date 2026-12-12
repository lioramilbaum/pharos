"""Runner for the per-item pipeline: Fix, Review, Send upstream, Build, Publish.

This sequential runner is a placeholder. #22 replaces it with a LangGraph
StateGraph; the stage functions and PipelineState carry over unchanged.

Select (stage 1) runs once over the whole queue, so it is not part of this runner.
"""

from dataclasses import dataclass
from typing import Protocol

from pharos.models import (
    CandidatePatch,
    PipelineState,
    Publication,
    ReviewDecision,
    SignedBuild,
    UpstreamSubmission,
    WorkItem,
)
from pharos.stages import build_sign as build_sign_stage
from pharos.stages import fix as fix_stage
from pharos.stages import publish as publish_stage
from pharos.stages import review as review_stage
from pharos.stages import upstream as upstream_stage


class PipelineError(Exception):
    """A stage returned output that does not belong to this pipeline run."""


class FixStage(Protocol):
    def __call__(self, item: WorkItem, /) -> CandidatePatch: ...


class ReviewStage(Protocol):
    def __call__(self, item: WorkItem, patch: CandidatePatch, /) -> ReviewDecision: ...


class UpstreamStage(Protocol):
    def __call__(
        self, item: WorkItem, patch: CandidatePatch, review: ReviewDecision, /
    ) -> UpstreamSubmission: ...


class BuildSignStage(Protocol):
    def __call__(self, item: WorkItem, review: ReviewDecision, /) -> SignedBuild: ...


class PublishStage(Protocol):
    def __call__(self, item: WorkItem, build: SignedBuild, /) -> Publication: ...


@dataclass(frozen=True)
class Stages:
    """The per-item stage callables. Tests pass fakes; defaults are the real stages."""

    fix: FixStage = fix_stage.run
    review: ReviewStage = review_stage.run
    upstream: UpstreamStage = upstream_stage.run
    build_sign: BuildSignStage = build_sign_stage.run
    publish: PublishStage = publish_stage.run


DEFAULT_STAGES = Stages()


def _require_item(output_item_id: str, item: WorkItem, stage: str) -> None:
    if output_item_id != item.id:
        raise PipelineError(
            f"{stage} is for {output_item_id!r}, expected work item {item.id!r}"
        )


def run_pipeline(item: WorkItem, stages: Stages = DEFAULT_STAGES) -> PipelineState:
    """Run one work item through the per-item stages.

    Nothing is built, signed or published without an approved review. An
    upstream pull request that is not opened, is closed, or whose stage raises
    never blocks publication: a raised error is recorded in upstream_error. Only
    Exception subclasses are caught. NotImplementedError (an unwritten stage, a
    configuration gap rather than an upstream failure), KeyboardInterrupt and
    other BaseException subclasses still propagate.
    """
    state = PipelineState(work_item=item)

    patch = stages.fix(item)
    _require_item(patch.work_item_id, item, "Fix")
    state.patch = patch

    review = stages.review(item, patch)
    _require_item(review.work_item_id, item, "Review")
    state.review = review
    if review.status != "approved":
        state.halted_reason = f"review {review.status}"
        return state

    try:
        upstream = stages.upstream(item, patch, review)
    except NotImplementedError:
        raise
    except Exception as exc:
        state.upstream_error = f"{type(exc).__name__}: {exc}"
    else:
        _require_item(upstream.work_item_id, item, "Send upstream")
        state.upstream = upstream

    build = stages.build_sign(item, review)
    _require_item(build.work_item_id, item, "Build and sign")
    if build.source_commit != review.approved_commit:
        raise PipelineError(
            f"build source_commit {build.source_commit!r} differs from approved "
            f"commit {review.approved_commit!r}"
        )
    state.build = build

    publication = stages.publish(item, build)
    _require_item(publication.work_item_id, item, "Publish")
    state.publication = publication
    return state
