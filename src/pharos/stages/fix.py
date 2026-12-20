"""Stage 2: propose a backported fix for one work item (#8, #9, #10).

The unpatched build and its test baseline (#8) are in pharos.toolchain and
pharos.baseline. The patch itself is written in #10.
"""

from pharos.models import CandidatePatch, WorkItem


def run(item: WorkItem) -> CandidatePatch:
    """Return a candidate patch that passed all build and test gates."""
    raise NotImplementedError("Implemented in #10")
