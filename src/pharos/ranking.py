"""Rank the affected version lines into a WorkQueue (#7). No I/O.

A version line is major.minor. Prereleases are ignored, and a version with no
line (Guava's r03 style) is skipped. For each line:

- base_version is the highest non-prerelease version on the line.
- A line is a candidate for a vulnerability if its base_version is affected. If
  the newest release already has the fix, there is nothing to do.
- upstream_maintained is true if any non-prerelease version on the line was
  published within MAINTAINED_WITHIN, or if a release date is missing.
- usage is the sum of the dependent counts of the line's affected versions. It is
  None if none of them has a count.

Unmaintained lines come first, then by usage (highest first, None last), then by
severity (critical first, unknown last), then by work item ID.
"""

from collections.abc import Callable, Mapping
from datetime import datetime, timedelta
from functools import cmp_to_key
from typing import NamedTuple

from pharos.maven import compare_versions, is_prerelease, version_line
from pharos.models import (
    SEVERITY_ORDER,
    AffectedList,
    Candidate,
    Severity,
    UsageSnapshot,
    WorkItem,
    WorkQueue,
)

MAINTAINED_WITHIN = timedelta(days=365)

Warn = Callable[[str], None]


class RankError(Exception):
    """Ranking cannot run because its inputs do not match. Nothing is written."""


class _Line(NamedTuple):
    """The non-prerelease versions of one version line, lowest first."""

    versions: tuple[str, ...]
    maintained: bool


class _Entry(NamedTuple):
    item: WorkItem
    usage: int | None
    maintained: bool
    severity: Severity | None


def rank(
    affected: AffectedList,
    releases: Mapping[str, Mapping[str, datetime | None]],
    usage: UsageSnapshot,
    now: datetime,
    warn: Warn,
) -> WorkQueue:
    """Return the ranked queue for an affected list.

    releases maps each affected package to its Maven Central versions, with the
    publication time of each, or None where the time is unknown. warn receives a
    message for each unknown time.
    """
    entries: list[_Entry] = []
    for scanned in affected.packages:
        package = scanned.package
        lines = _lines(releases[package], now, package, warn)
        for advisory in affected.advisories:
            for entry in advisory.affected:
                if entry.package != package:
                    continue
                if package not in usage.packages:
                    raise RankError(
                        f"{package} is affected but has no usage counts; "
                        "run pharos usage"
                    )
                counts = usage.packages[package]
                hit = set(entry.versions)
                for line, line_versions in lines.items():
                    base = line_versions.versions[-1]
                    if base not in hit:
                        continue
                    counted = [
                        counts[version]
                        for version in line_versions.versions
                        if version in hit and version in counts
                    ]
                    item = WorkItem(
                        ecosystem="maven",
                        package=package,
                        version_line=line,
                        base_version=base,
                        vulnerability=advisory.vulnerability,
                    )
                    entries.append(
                        _Entry(
                            item=item,
                            usage=sum(counted) if counted else None,
                            maintained=line_versions.maintained,
                            severity=advisory.severity,
                        )
                    )
    entries.sort(key=_sort_key)
    return WorkQueue(
        generated_at=now,
        sources=affected.sources,
        usage_retrieved_at=usage.retrieved_at,
        items=tuple(
            Candidate(
                work_item=entry.item,
                rank=position,
                usage=entry.usage,
                upstream_maintained=entry.maintained,
                severity=entry.severity,
            )
            for position, entry in enumerate(entries, 1)
        ),
    )


def _sort_key(entry: _Entry) -> tuple[bool, bool, int, int, str]:
    return (
        entry.maintained,
        entry.usage is None,
        -(entry.usage or 0),
        _severity_rank(entry.severity),
        entry.item.id,
    )


def _severity_rank(severity: Severity | None) -> int:
    """0 for critical up to 3 for low, and 4 for unknown."""
    if severity is None:
        return len(SEVERITY_ORDER)
    return len(SEVERITY_ORDER) - 1 - SEVERITY_ORDER.index(severity)


def _lines(
    releases: Mapping[str, datetime | None],
    now: datetime,
    package: str,
    warn: Warn,
) -> dict[str, _Line]:
    by_line: dict[str, list[str]] = {}
    for version in releases:
        line = version_line(version)
        if line is None or is_prerelease(version):
            continue
        by_line.setdefault(line, []).append(version)
    lines: dict[str, _Line] = {}
    for line, versions in by_line.items():
        versions.sort(key=cmp_to_key(compare_versions))
        maintained = False
        undated = 0
        for version in versions:
            published = releases[version]
            if published is None:
                undated += 1
            elif now - published <= MAINTAINED_WITHIN:
                maintained = True
        if undated:
            warn(
                f"no release date for {undated} version(s) of {package} line {line}; "
                f"treating the line as maintained"
            )
            maintained = True
        lines[line] = _Line(tuple(versions), maintained)
    return lines
