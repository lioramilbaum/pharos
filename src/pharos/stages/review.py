"""Stage 3: human review of a candidate patch (#11)."""

from pharos.models import CandidatePatch, ReviewDecision, WorkItem


def run(item: WorkItem, patch: CandidatePatch) -> ReviewDecision:
    """Return the reviewers' decision on the patch."""
    raise NotImplementedError("Implemented in #11")
