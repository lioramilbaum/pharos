"""Stage 1: select vulnerable versions worth fixing (#6, #7).

Advisory ingestion is in pharos.advisories (#6), which writes an AffectedList.
Ranking the affected version lines into a WorkQueue is in pharos.ranking (#7),
with its usage counts read from the committed snapshot (pharos.depsdev).
"""

from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

from pharos.advisories import (
    Fetch,
    Warn,
    collect,
    load_tracked,
    make_fetch,
    released_versions,
)
from pharos.depsdev import fetch_release_dates, load_usage
from pharos.models import AffectedList, UsageSnapshot, WorkQueue
from pharos.ranking import rank


def _discard(message: str) -> None:
    """Drop a warning. The default when the caller does not ask for warnings."""


def run(
    tracked_projects: Path,
    usage: Path = Path("usage-snapshot.json"),
    fetch: Fetch | None = None,
    warn: Warn = _discard,
) -> WorkQueue:
    """Ingest advisories and return the ranked queue of work items."""
    snapshot = load_usage(usage)
    affected = collect(load_tracked(tracked_projects), fetch=fetch, warn=warn)
    return build_queue(affected, snapshot, fetch=fetch, warn=warn)


def build_queue(
    affected: AffectedList,
    usage: UsageSnapshot,
    fetch: Fetch | None = None,
    warn: Warn = _discard,
) -> WorkQueue:
    """Fetch each package's versions and release dates, then rank the affected list.

    Maven Central gives the versions. deps.dev gives the release dates, and a
    version it has no date for is ranked as having an unknown date.
    """
    if fetch is None:
        fetch = make_fetch(None)
    releases: dict[str, Mapping[str, datetime | None]] = {}
    for scanned in affected.packages:
        dates = fetch_release_dates(scanned.package, fetch)
        releases[scanned.package] = {
            version: dates.get(version)
            for version in released_versions(scanned.package, fetch)
        }
    return rank(affected, releases, usage, datetime.now(UTC), warn)
