"""Stage 1: select vulnerable versions worth fixing (#6, #7)."""

from pathlib import Path

from pharos.models import WorkQueue


def run(tracked_projects: Path) -> WorkQueue:
    """Return the ranked queue of work items for the tracked projects."""
    raise NotImplementedError("Implemented in #6")
