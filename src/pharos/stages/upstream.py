"""Stage 4: send the fix upstream as a pull request (#16)."""

from pharos.models import CandidatePatch, ReviewDecision, UpstreamSubmission, WorkItem


def run(
    item: WorkItem, patch: CandidatePatch, review: ReviewDecision
) -> UpstreamSubmission:
    """Open and record the upstream pull request, or record that it is not possible."""
    raise NotImplementedError("Implemented in #16")
