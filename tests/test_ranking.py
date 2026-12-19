from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from pharos.models import AffectedList, UsageSnapshot, WorkQueue
from pharos.ranking import MAINTAINED_WITHIN, RankError, rank

PKG = "org.example:lib"
NOW = datetime(2026, 12, 18, 12, tzinfo=UTC)
RECENT = NOW - timedelta(days=30)
OLD = NOW - timedelta(days=800)


def advisory(
    cve: str,
    versions: tuple[str, ...],
    *,
    severity: str | None = None,
    package: str = PKG,
) -> dict[str, Any]:
    return {
        "vulnerability": {"id": cve, "aliases": []},
        "sources": ["ghsa"],
        "severity": severity,
        "affected": [{"package": package, "versions": list(versions)}],
    }


def affected(
    *advisories: dict[str, Any], packages: tuple[str, ...] = (PKG,)
) -> AffectedList:
    return AffectedList.model_validate(
        {
            "generated_at": "2026-12-18T00:00:00Z",
            "sources": ["osv", "ghsa"],
            "packages": [
                {"package": package, "released_versions": 1} for package in packages
            ],
            "advisories": list(advisories),
        }
    )


def usage(packages: dict[str, dict[str, int]]) -> UsageSnapshot:
    return UsageSnapshot.model_validate(
        {
            "source": "deps.dev",
            "retrieved_at": "2026-12-18T03:00:00Z",
            "packages": packages,
        }
    )


def releases(
    versions: Mapping[str, datetime | None],
) -> dict[str, Mapping[str, datetime | None]]:
    return {PKG: versions}


def run_rank(
    affected_list: AffectedList,
    release_map: Mapping[str, Mapping[str, datetime | None]],
    counts: UsageSnapshot,
    warnings: list[str] | None = None,
) -> WorkQueue:
    sink = warnings if warnings is not None else []
    return rank(affected_list, release_map, counts, NOW, sink.append)


def ids(queue: WorkQueue) -> list[str]:
    return [candidate.work_item.id for candidate in queue.items]


def item_id(line: str, cve: str, package: str = PKG) -> str:
    return f"maven:{package}@{line}:{cve}"


# Versions for a package with a 1.0 line and a 2.0 line, both released long ago.
OLD_LINES = {
    "1.0.0": OLD,
    "1.0.1": OLD,
    "2.0.0": OLD,
    "2.0.1": OLD,
}


def test_higher_usage_ranks_first() -> None:
    # The usage order is the opposite of the ID order, so dropping usage fails.
    queue = run_rank(
        affected(
            advisory("CVE-2021-0001", ("1.0.0", "1.0.1")),
            advisory("CVE-2021-0002", ("2.0.0", "2.0.1")),
        ),
        releases(OLD_LINES),
        usage({PKG: {"1.0.0": 10, "1.0.1": 5, "2.0.0": 100, "2.0.1": 50}}),
    )

    assert ids(queue) == [
        item_id("2.0", "CVE-2021-0002"),
        item_id("1.0", "CVE-2021-0001"),
    ]
    assert [candidate.rank for candidate in queue.items] == [1, 2]
    assert [candidate.usage for candidate in queue.items] == [150, 15]


def test_maintained_line_is_last_even_with_the_most_usage() -> None:
    queue = run_rank(
        affected(
            advisory("CVE-2021-0001", ("1.0.0", "1.0.1")),
            advisory("CVE-2021-0002", ("2.0.0", "2.0.1")),
        ),
        releases(
            {
                "1.0.0": OLD,
                "1.0.1": RECENT,
                "2.0.0": OLD,
                "2.0.1": OLD,
            }
        ),
        usage({PKG: {"1.0.0": 900, "1.0.1": 900, "2.0.0": 1, "2.0.1": 1}}),
    )

    assert ids(queue) == [
        item_id("2.0", "CVE-2021-0002"),
        item_id("1.0", "CVE-2021-0001"),
    ]
    assert [candidate.upstream_maintained for candidate in queue.items] == [
        False,
        True,
    ]


def test_unmaintained_without_usage_ranks_before_maintained_with_usage() -> None:
    # The 1.0 line has no counts at all. Maintenance comes before usage, so it wins.
    queue = run_rank(
        affected(
            advisory("CVE-2021-0001", ("1.0.0", "1.0.1")),
            advisory("CVE-2021-0002", ("2.0.0", "2.0.1")),
        ),
        releases({"1.0.0": OLD, "1.0.1": OLD, "2.0.0": OLD, "2.0.1": RECENT}),
        usage({PKG: {"2.0.0": 900, "2.0.1": 900}}),
    )

    assert ids(queue) == [
        item_id("1.0", "CVE-2021-0001"),
        item_id("2.0", "CVE-2021-0002"),
    ]
    assert [candidate.usage for candidate in queue.items] == [None, 1800]
    assert [candidate.upstream_maintained for candidate in queue.items] == [
        False,
        True,
    ]


def test_severity_breaks_a_usage_tie_and_unknown_is_last() -> None:
    queue = run_rank(
        affected(
            advisory("CVE-2021-0001", ("2.0.0", "2.0.1"), severity=None),
            advisory("CVE-2021-0002", ("2.0.0", "2.0.1"), severity="high"),
            advisory("CVE-2021-0003", ("2.0.0", "2.0.1"), severity="critical"),
        ),
        releases(OLD_LINES),
        usage({PKG: {"2.0.0": 7, "2.0.1": 3}}),
    )

    assert ids(queue) == [
        item_id("2.0", "CVE-2021-0003"),
        item_id("2.0", "CVE-2021-0002"),
        item_id("2.0", "CVE-2021-0001"),
    ]
    assert [candidate.severity for candidate in queue.items] == [
        "critical",
        "high",
        None,
    ]


def test_work_item_id_breaks_an_otherwise_equal_tie() -> None:
    queue = run_rank(
        affected(
            advisory("CVE-2021-0002", ("2.0.0", "2.0.1"), severity="low"),
            advisory("CVE-2021-0001", ("2.0.0", "2.0.1"), severity="low"),
        ),
        releases(OLD_LINES),
        usage({PKG: {"2.0.0": 7, "2.0.1": 3}}),
    )

    assert ids(queue) == [
        item_id("2.0", "CVE-2021-0001"),
        item_id("2.0", "CVE-2021-0002"),
    ]


def test_line_whose_newest_release_has_the_fix_is_excluded() -> None:
    # 2.0.0 is affected, but 2.0.1 (the newest) is the fixed release.
    queue = run_rank(
        affected(advisory("CVE-2021-0001", ("2.0.0",))),
        releases(OLD_LINES),
        usage({PKG: {"2.0.0": 7}}),
    )

    assert ids(queue) == []


def test_line_whose_newest_release_is_affected_is_included() -> None:
    queue = run_rank(
        affected(advisory("CVE-2021-0001", ("2.0.0", "2.0.1"))),
        releases(OLD_LINES),
        usage({PKG: {"2.0.0": 7, "2.0.1": 3}}),
    )

    assert ids(queue) == [item_id("2.0", "CVE-2021-0001")]
    assert queue.items[0].work_item.base_version == "2.0.1"
    assert queue.items[0].upstream_maintained is False


def test_usage_sums_only_affected_non_prerelease_versions_of_the_line() -> None:
    # 1.0.1 is not affected (fixed in between), so its large count is not summed.
    queue = run_rank(
        affected(advisory("CVE-2021-0001", ("1.0.0", "1.0.2"))),
        releases({"1.0.0": OLD, "1.0.1": OLD, "1.0.2": OLD, "1.0.3-rc1": OLD}),
        usage({PKG: {"1.0.0": 10, "1.0.1": 1000, "1.0.2": 5, "1.0.3-rc1": 500}}),
    )

    assert queue.items[0].usage == 15


def test_missing_counts_give_no_usage_and_sort_last() -> None:
    queue = run_rank(
        affected(
            advisory("CVE-2021-0001", ("1.0.0", "1.0.1"), severity="critical"),
            advisory("CVE-2021-0002", ("2.0.0", "2.0.1"), severity="low"),
        ),
        releases(OLD_LINES),
        usage({PKG: {"2.0.0": 4}}),
    )

    assert ids(queue) == [
        item_id("2.0", "CVE-2021-0002"),
        item_id("1.0", "CVE-2021-0001"),
    ]
    assert [candidate.usage for candidate in queue.items] == [4, None]


def test_missing_release_date_warns_and_counts_as_maintained() -> None:
    warnings: list[str] = []
    queue = run_rank(
        affected(advisory("CVE-2021-0001", ("2.0.0", "2.0.1"))),
        releases({"2.0.0": OLD, "2.0.1": None}),
        usage({PKG: {"2.0.0": 7, "2.0.1": 3}}),
        warnings,
    )

    assert queue.items[0].upstream_maintained is True
    assert len(warnings) == 1
    assert "line 2.0" in warnings[0]


def test_missing_release_dates_warn_once_per_line() -> None:
    warnings: list[str] = []
    queue = run_rank(
        affected(advisory("CVE-2021-0001", ("2.0.0", "2.0.1"))),
        releases({"2.0.0": None, "2.0.1": None, "1.0.0": None}),
        usage({PKG: {"2.0.0": 7, "2.0.1": 3}}),
        warnings,
    )

    assert queue.items[0].upstream_maintained is True
    assert len(warnings) == 2
    assert "line 2.0" in warnings[0]
    assert "line 1.0" in warnings[1]


def test_release_date_exactly_365_days_old_is_maintained() -> None:
    at_boundary = NOW - MAINTAINED_WITHIN
    queue = run_rank(
        affected(advisory("CVE-2021-0001", ("2.0.0", "2.0.1"))),
        releases({"2.0.0": OLD, "2.0.1": at_boundary}),
        usage({PKG: {"2.0.0": 7, "2.0.1": 3}}),
    )

    assert queue.items[0].upstream_maintained is True


def test_release_date_one_second_past_365_days_is_not_maintained() -> None:
    past_boundary = NOW - MAINTAINED_WITHIN - timedelta(seconds=1)
    queue = run_rank(
        affected(advisory("CVE-2021-0001", ("2.0.0", "2.0.1"))),
        releases({"2.0.0": past_boundary, "2.0.1": past_boundary}),
        usage({PKG: {"2.0.0": 7, "2.0.1": 3}}),
    )

    assert queue.items[0].upstream_maintained is False


def test_recent_older_version_on_the_line_keeps_it_maintained() -> None:
    # Any non-prerelease on the line counts, not only the newest or affected one.
    queue = run_rank(
        affected(advisory("CVE-2021-0001", ("2.0.0", "2.0.1"))),
        releases({"2.0.0": RECENT, "2.0.1": OLD}),
        usage({PKG: {"2.0.0": 7, "2.0.1": 3}}),
    )

    assert queue.items[0].upstream_maintained is True


def test_prerelease_is_ignored_as_a_base_and_as_a_line() -> None:
    queue = run_rank(
        affected(
            advisory("CVE-2021-0001", ("2.0.0", "2.1.0-rc1")),
            advisory("CVE-2021-0002", ("2.1.0-rc1",)),
        ),
        releases({"2.0.0": OLD, "2.1.0-rc1": RECENT}),
        usage({PKG: {"2.0.0": 7, "2.1.0-rc1": 900}}),
    )

    assert ids(queue) == [item_id("2.0", "CVE-2021-0001")]
    assert queue.items[0].usage == 7


def test_guava_style_versions_without_a_line_are_skipped() -> None:
    queue = run_rank(
        affected(advisory("CVE-2021-0001", ("r03",))),
        releases({"r03": OLD, "r04": OLD}),
        usage({PKG: {"r03": 7}}),
    )

    assert ids(queue) == []


@pytest.mark.parametrize(
    ("line", "base"),
    [("2.4", "2.4"), ("31.1", "31.1-jre")],
)
def test_bare_and_suffixed_base_versions_are_ranked(line: str, base: str) -> None:
    package = "commons-io:commons-io" if line == "2.4" else "com.google.guava:guava"
    queue = run_rank(
        affected(
            advisory("CVE-2021-0001", (base,), package=package),
            packages=(package,),
        ),
        {package: {base: OLD}},
        usage({package: {base: 9}}),
    )

    assert ids(queue) == [item_id(line, "CVE-2021-0001", package)]
    assert queue.items[0].work_item.base_version == base


def test_affected_package_missing_from_snapshot_names_pharos_usage() -> None:
    with pytest.raises(RankError, match="pharos usage"):
        run_rank(
            affected(advisory("CVE-2021-0001", ("2.0.0", "2.0.1"))),
            releases(OLD_LINES),
            usage({"org.other:thing": {"1.0": 1}}),
        )


def test_queue_records_the_snapshot_time_and_the_sources() -> None:
    queue = run_rank(
        affected(advisory("CVE-2021-0001", ("2.0.0", "2.0.1"))),
        releases(OLD_LINES),
        usage({PKG: {"2.0.0": 7, "2.0.1": 3}}),
    )

    assert queue.usage_retrieved_at == datetime(2026, 12, 18, 3, tzinfo=UTC)
    assert queue.generated_at == NOW
    assert queue.sources == ("osv", "ghsa")
