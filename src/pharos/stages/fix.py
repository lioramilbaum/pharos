"""Stage 2: propose a backported fix for one work item (#8, #9, #10)."""

from pharos.models import CandidatePatch, WorkItem


def run(item: WorkItem) -> CandidatePatch:
    """Return a candidate patch that passed all build and test gates."""
    raise NotImplementedError("Implemented in #8")
