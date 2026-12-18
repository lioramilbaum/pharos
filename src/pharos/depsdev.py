"""Usage and release dates from deps.dev (#7).

fetch_release_dates() reads the v3 GetPackage method, which deps.dev keeps stable.
fetch_usage() reads the v3alpha dependents method. deps.dev has stopped computing
new counts for it and says it will stop serving them on 2027-05-20, so its output
is committed as usage-snapshot.json and ranking reads that file. Ranking never
calls fetch_usage.

Requests use the same fetch, retry and error rules as pharos.advisories.
"""

from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

from pydantic import ValidationError

from pharos.advisories import (
    Fetch,
    IngestError,
    NotFoundError,
    _as_list,
    _as_object,
    _describe,
    _parse_json,
    _version,
    released_versions,
)
from pharos.models import TrackedProjects, UsageSnapshot

DEPSDEV_PACKAGE_URL = "https://api.deps.dev/v3/systems/maven/packages/{package}"
DEPSDEV_DEPENDENTS_URL = (
    "https://api.deps.dev/v3alpha/systems/maven/packages/{package}"
    "/versions/{version}:dependents"
)
# A package needs counts for at least this share of its released versions.
MIN_COUNTED_FRACTION = 0.5


def fetch_release_dates(package: str, fetch: Fetch) -> dict[str, datetime]:
    """Return the publication time of each version deps.dev lists for package.

    A version without a publishedAt is left out, so the caller sees it as missing.
    """
    url = DEPSDEV_PACKAGE_URL.format(package=quote(package, safe=""))
    data = _as_object(
        _parse_json(fetch(url, None).body, "deps.dev"), "deps.dev package"
    )
    dates: dict[str, datetime] = {}
    for item in _as_list(data.get("versions", []), "deps.dev versions"):
        entry = _as_object(item, "deps.dev version")
        key = _as_object(entry.get("versionKey", {}), "deps.dev version key")
        version = _version(key.get("version"), "deps.dev")
        published = entry.get("publishedAt")
        if published is not None:
            dates[version] = _published(published)
    return dates


def fetch_usage(projects: TrackedProjects, fetch: Fetch) -> UsageSnapshot:
    """Ask deps.dev for the dependent count of every released version.

    A 404 for one version means deps.dev has no count for it, and that version is
    left out. A package with counts for fewer than MIN_COUNTED_FRACTION of its
    released versions fails the run, so that a partly retired method cannot
    silently produce a misleading snapshot.
    """
    packages: dict[str, dict[str, int]] = {}
    for project in projects.projects:
        package = project.coordinates
        versions = released_versions(package, fetch)
        counts: dict[str, int] = {}
        for version in versions:
            count = _dependent_count(package, version, fetch)
            if count is not None:
                counts[version] = count
        if not counts or len(counts) < MIN_COUNTED_FRACTION * len(versions):
            raise IngestError(
                f"deps.dev gave dependent counts for {len(counts)} of "
                f"{len(versions)} versions of {package}, "
                f"need at least {MIN_COUNTED_FRACTION:.0%}"
            )
        packages[package] = counts
    return UsageSnapshot(
        source="deps.dev",
        retrieved_at=datetime.now(UTC),
        packages=packages,
    )


def load_usage(path: Path) -> UsageSnapshot:
    """Read the committed usage snapshot. `pharos usage` regenerates it."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise IngestError(
            f"cannot read usage snapshot {path}, run pharos usage: {exc}"
        ) from exc
    try:
        return UsageSnapshot.model_validate_json(text)
    except ValidationError as exc:
        raise IngestError(
            f"{path} is not a valid usage snapshot, run pharos usage: {_describe(exc)}"
        ) from exc


def _dependent_count(package: str, version: str, fetch: Fetch) -> int | None:
    url = DEPSDEV_DEPENDENTS_URL.format(
        package=quote(package, safe=""), version=quote(version, safe="")
    )
    try:
        body = fetch(url, None).body
    except NotFoundError:
        return None
    data = _as_object(_parse_json(body, "deps.dev"), "deps.dev dependents")
    count = data.get("dependentCount")
    # bool is a subclass of int, so it is excluded by type.
    if type(count) is not int or count < 0:
        raise IngestError("deps.dev dependents has an unexpected shape")
    return count


def _published(value: object) -> datetime:
    if not isinstance(value, str):
        raise IngestError("deps.dev publication time has an unexpected shape")
    try:
        moment = datetime.fromisoformat(value)
    except ValueError as exc:
        raise IngestError("deps.dev publication time has an unexpected shape") from exc
    if moment.tzinfo is None:
        raise IngestError("deps.dev publication time has no time zone")
    return moment
