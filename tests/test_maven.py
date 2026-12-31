import itertools

import pytest

from pharos.maven import (
    compare_versions,
    in_ghsa_range,
    in_osv_range,
    is_prerelease,
    parse_metadata,
    version_line,
)

# Ascending, from Maven's ComparableVersion order and the spot checks in the plan.
ORDERED = [
    "2.0-alpha1",
    "2.0-alpha2",
    "2.0-beta1",
    "2.0-beta9",
    "2.0-rc1",
    "2.0-rc2",
    "2.0-SNAPSHOT",
    "2.0",
    "2.0-sp1",
    "2.0.1",
    "2.3.1",
    "2.12.2",
    "2.12.6.1",
    # Pharos versions (#3). test_version_order.py checks them with Maven and Gradle.
    "5.3.39",
    "5.3.39.1-pharos",
    "5.3.39.2-pharos",
    "5.3.39.10-pharos",
    "5.3.40",
]


EXTRA_PAIRS = [
    ("2.9.0", "2.9.0.pr1"),
    ("33.7.1-jre", "33.7.2-android"),
    ("33.7.2-android", "33.7.2-jre"),
    ("1.foo", "1-1"),
    ("1-1", "1.1"),
    ("5.3.0.RELEASE", "5.3.1"),
    ("1-foo2", "1-foo10"),
    ("2.0-a1", "2.0-b1"),
    ("0-alpha", "0"),
]


@pytest.mark.parametrize(("low", "high"), [*itertools.pairwise(ORDERED), *EXTRA_PAIRS])
def test_ordering(low: str, high: str) -> None:
    assert compare_versions(low, high) == -1
    assert compare_versions(high, low) == 1


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("1.0", "1"),
        ("1", "1.0.0"),
        ("1", "1-ga"),
        ("1.0.0.RELEASE", "1"),
        ("2.0-a1", "2.0-alpha1"),
        ("1.0", "1.0"),
    ],
)
def test_equal_versions(a: str, b: str) -> None:
    assert compare_versions(a, b) == 0


def test_release_qualifier_sorts_as_plain_release() -> None:
    assert compare_versions("2.9.0", "2.9.0.pr1") < 0
    assert compare_versions("2.9.10", "2.9.10.1") < 0


def test_osv_introduced_zero_covers_everything_below_fix() -> None:
    events = [{"introduced": "0"}, {"fixed": "2.9.7"}]
    assert in_osv_range("2.0-rc1", events)
    assert in_osv_range("2.9.6", events)
    assert not in_osv_range("2.9.7", events)


def test_osv_fixed_is_exclusive() -> None:
    events = [{"introduced": "2.0"}, {"fixed": "2.3.4"}]
    assert in_osv_range("2.3.3", events)
    assert not in_osv_range("2.3.4", events)


def test_osv_last_affected_is_inclusive() -> None:
    events = [{"introduced": "2.0"}, {"last_affected": "2.3.4"}]
    assert in_osv_range("2.3.4", events)
    assert not in_osv_range("2.3.4.1", events)


def test_osv_introduced_is_inclusive() -> None:
    assert in_osv_range("2.0", [{"introduced": "2.0"}, {"fixed": "3.0"}])


def test_osv_range_with_several_intervals_in_any_order() -> None:
    events = [
        {"introduced": "2.0"},
        {"fixed": "2.5"},
        {"introduced": "1.0"},
        {"fixed": "1.5"},
    ]
    assert in_osv_range("1.2", events)
    assert not in_osv_range("1.7", events)
    assert in_osv_range("2.2", events)
    assert not in_osv_range("2.5", events)


def test_osv_pre_release_before_fix_is_affected() -> None:
    events = [{"introduced": "0"}, {"fixed": "2.0"}]
    assert in_osv_range("2.0-rc2", events)
    assert not in_osv_range("2.0-sp1", events)


@pytest.mark.parametrize(
    "event",
    [{"limit": "3.0"}, {"introduced": "1.0", "fixed": "2.0"}, {}],
)
def test_osv_unsupported_event_raises(event: dict[str, str]) -> None:
    with pytest.raises(ValueError, match="OSV event"):
        in_osv_range("1.0", [event])


def test_ghsa_range_is_conjunction_of_clauses() -> None:
    text = ">= 2.0.0, < 2.9.7"
    assert in_ghsa_range("2.0.0", text)
    assert in_ghsa_range("2.9.6", text)
    assert not in_ghsa_range("2.9.7", text)
    assert not in_ghsa_range("1.9.9", text)


def test_ghsa_single_clauses() -> None:
    assert in_ghsa_range("2.0.1", "= 2.0.1")
    assert not in_ghsa_range("2.0.2", "= 2.0.1")
    assert in_ghsa_range("1.0", "<= 1.0")
    assert not in_ghsa_range("1.0", "> 1.0")


@pytest.mark.parametrize("text", ["", "~> 1.0", "1.0", "< 2.0 ~ 3.0", "!= 1.0"])
def test_ghsa_unsupported_range_raises(text: str) -> None:
    with pytest.raises(ValueError, match="unsupported GHSA"):
        in_ghsa_range("1.0", text)


METADATA = """<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>org.example</groupId>
  <artifactId>demo</artifactId>
  <versioning>
    <latest>2.0</latest>
    <versions>
      <version>1.0</version>
      <version>2.0-rc1</version>
      <version>2.0</version>
    </versions>
  </versioning>
</metadata>
"""


def test_parse_metadata_returns_listed_versions() -> None:
    assert parse_metadata(METADATA) == ("1.0", "2.0-rc1", "2.0")


def test_parse_metadata_rejects_dtd() -> None:
    doctype = '<!DOCTYPE metadata [<!ENTITY x "y">]>\n' + METADATA
    with pytest.raises(ValueError, match="DTD"):
        parse_metadata(doctype)


def test_parse_metadata_rejects_entity_declaration() -> None:
    with pytest.raises(ValueError, match="entities"):
        parse_metadata(METADATA.replace("<metadata>", "<!ENTITY x 'y'><metadata>"))


def test_parse_metadata_rejects_empty_version_list() -> None:
    empty = METADATA.replace(
        METADATA[METADATA.index("<version>1.0") : METADATA.index("</versions>")], ""
    )
    with pytest.raises(ValueError, match="no usable versions"):
        parse_metadata(empty)


def test_parse_metadata_rejects_malformed_xml() -> None:
    with pytest.raises(ValueError, match="well-formed"):
        parse_metadata("<metadata><versioning>")


@pytest.mark.parametrize("events", [[], [{"fixed": "2.0"}]])
def test_osv_range_without_introduced_raises(events: list[dict[str, str]]) -> None:
    with pytest.raises(ValueError, match="introduced"):
        in_osv_range("1.0", events)


@pytest.mark.parametrize(
    "version",
    [
        "2.0-alpha1",
        "2.0-beta9",
        "2.0-m3",
        "2.0.0-M1",
        "2.0-rc1",
        "2.0-RC2",
        "2.0-cr1",
        "2.9.0.pr1",
        "3.0-SNAPSHOT",
        "2.0.0-milestone-2",
    ],
)
def test_prereleases_are_recognised(version: str) -> None:
    assert is_prerelease(version)


@pytest.mark.parametrize(
    "version",
    [
        "5.3.39",
        "2.4",
        "31.1-jre",
        "2.13.4.2",
        "1.2.17",
        "5.3.0.RELEASE",
        "r03",
        "20030203.000550",
    ],
)
def test_releases_are_not_prereleases(version: str) -> None:
    assert not is_prerelease(version)


@pytest.mark.parametrize(
    ("version", "line"),
    [
        ("5.3.39", "5.3"),
        ("2.4", "2.4"),
        ("31.1-jre", "31.1"),
        ("2.13.4.2", "2.13"),
        ("2.0-rc1", "2.0"),
        ("1.10.0", "1.10"),
        ("r03", None),
        ("1", None),
    ],
)
def test_version_line_is_major_minor(version: str, line: str | None) -> None:
    assert version_line(version) == line
