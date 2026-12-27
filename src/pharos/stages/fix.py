"""Stage 2: propose a backported fix for one work item (#8, #48).

The unpatched build and its test baseline (#8) are in pharos.toolchain and
pharos.baseline. The AI agent that writes the patch is #48, after the
MVP.
"""

from pharos.models import CandidatePatch, WorkItem


def run(item: WorkItem) -> CandidatePatch:
    """Return a candidate patch that passed all build and test gates."""
    raise NotImplementedError("Implemented in #48")
