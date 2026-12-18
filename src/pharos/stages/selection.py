"""Stage 1: select vulnerable versions worth fixing (#6, #7).

Advisory ingestion is in pharos.advisories (#6), which writes an AffectedList.
Ranking the affected versions into a WorkQueue is #7.
"""

from pathlib import Path

from pharos.models import WorkQueue


def run(tracked_projects: Path) -> WorkQueue:
    """Return the ranked queue of work items for the tracked projects."""
    raise NotImplementedError(
        "Implemented in #7 (ranking; ingestion is in pharos.advisories)"
    )
