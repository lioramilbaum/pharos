"""Maven version ordering, affected-range checks and metadata parsing. No I/O.

Ordering follows Maven's ComparableVersion, the implementation that OSV and
GitHub advisory ranges are written against. The spec text pads a shorter version
with separator-based nulls; the implementation pads by token type (a number with
0, a qualifier with the empty string). This module follows the implementation.
"""

import functools
import re
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence

# Known qualifiers in ascending order. Anything else sorts after "sp", by name.
_QUALIFIERS = ("alpha", "beta", "milestone", "rc", "snapshot", "", "sp")
_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}
_RELEASE_KEY = str(_QUALIFIERS.index(""))
_OSV_EVENTS = ("introduced", "fixed", "last_affected")
_GHSA_CLAUSE = re.compile(r"\s*(>=|<=|>|<|=)\s*(\S+)\s*")
_PRERELEASE = re.compile(
    r"[.\-](?:alpha|beta|milestone|m|rc|cr|pr|snapshot)[.\-]?\d*(?:[.\-].*)?$",
    re.IGNORECASE,
)
_VERSION_LINE = re.compile(r"(\d+\.\d+)(?:[.\-].+)?")


def _qualifier_key(value: str) -> str:
    name = _ALIASES.get(value, value)
    if name in _QUALIFIERS:
        return str(_QUALIFIERS.index(name))
    return f"{len(_QUALIFIERS)}-{name}"


def _token(text: str, followed_by_digit: bool) -> object:
    if text.isascii() and text.isdigit():
        return int(text)
    if followed_by_digit and text in ("a", "b", "m"):
        return {"a": "alpha", "b": "beta", "m": "milestone"}[text]
    return text


def _is_null(item: object) -> bool:
    if isinstance(item, int):
        return item == 0
    if isinstance(item, str):
        return _qualifier_key(item) == _RELEASE_KEY
    return isinstance(item, list) and not item


def _normalize(items: list[object]) -> None:
    # Drop trailing nulls, so that "1.0", "1" and "1-ga" are the same version.
    for index in range(len(items) - 1, -1, -1):
        item = items[index]
        if _is_null(item):
            del items[index]
        elif not isinstance(item, list):
            break


@functools.lru_cache(maxsize=4096)
def _parse(version: str) -> list[object]:
    text = version.lower()
    root: list[object] = []
    lists: list[list[object]] = [root]
    current = root
    is_digit = False
    start = 0

    def open_sublist(parent: list[object]) -> list[object]:
        child: list[object] = []
        parent.append(child)
        lists.append(child)
        return child

    for index, char in enumerate(text):
        if char in ".-":
            if index == start:
                current.append(0)
            else:
                current.append(_token(text[start:index], followed_by_digit=False))
            start = index + 1
            if char == "-":
                current = open_sublist(current)
        elif "0" <= char <= "9":
            if not is_digit and index > start:
                # A letter run before digits opens a sub-list: "pr1" is ["pr", [1]].
                current.append(_token(text[start:index], followed_by_digit=True))
                start = index
                current = open_sublist(current)
            is_digit = True
        else:
            if is_digit and index > start:
                current.append(_token(text[start:index], followed_by_digit=False))
                start = index
                current = open_sublist(current)
            is_digit = False
    if len(text) > start:
        current.append(_token(text[start:], followed_by_digit=False))

    for items in reversed(lists):
        _normalize(items)
    return root


def _compare_strings(left: str, right: str) -> int:
    a, b = _qualifier_key(left), _qualifier_key(right)
    return (a > b) - (a < b)


def _compare_items(left: object, right: object) -> int:
    if left is None and right is None:
        return 0
    if left is None:
        return -_compare_items(right, None)
    if right is None:
        if isinstance(left, int):
            return 0 if left == 0 else 1
        if isinstance(left, str):
            return _compare_strings(left, "")
        assert isinstance(left, list)
        return _compare_items(left[0], None) if left else 0
    if isinstance(left, int):
        if isinstance(right, int):
            return (left > right) - (left < right)
        return 1
    if isinstance(left, str):
        if isinstance(right, str):
            return _compare_strings(left, right)
        return -1
    assert isinstance(left, list)
    if isinstance(right, list):
        return _compare_lists(left, right)
    return -1 if isinstance(right, int) else 1


def _compare_lists(left: list[object], right: list[object]) -> int:
    for index in range(max(len(left), len(right))):
        a = left[index] if index < len(left) else None
        b = right[index] if index < len(right) else None
        result = _compare_items(a, b)
        if result:
            return result
    return 0


def compare_versions(a: str, b: str) -> int:
    """Return -1, 0 or 1 as version a sorts before, equal to or after version b."""
    return _compare_lists(_parse(a), _parse(b))


def _compare_bounds(a: str, b: str) -> int:
    # "0" is the lowest possible bound, as OSV uses it for "from the start".
    if a == b:
        return 0
    if a == "0":
        return -1
    if b == "0":
        return 1
    return compare_versions(a, b)


def _event(event: Mapping[str, str]) -> tuple[str, str]:
    if len(event) != 1:
        raise ValueError("an OSV event has exactly one key")
    ((kind, bound),) = event.items()
    if kind not in _OSV_EVENTS:
        raise ValueError("unsupported OSV event type")
    return kind, bound


def _compare_events(a: tuple[str, str], b: tuple[str, str]) -> int:
    return _compare_bounds(a[1], b[1])


def in_osv_range(version: str, events: Sequence[Mapping[str, str]]) -> bool:
    """Whether version is affected by one OSV range, given as its events.

    introduced is inclusive, fixed is exclusive and last_affected is inclusive.
    """
    parsed = [_event(event) for event in events]
    if not any(kind == "introduced" for kind, _ in parsed):
        # Without introduced, the range would match nothing and could hide a version.
        raise ValueError("an OSV range needs an introduced event")
    ordered = sorted(parsed, key=functools.cmp_to_key(_compare_events))
    affected = False
    for kind, bound in ordered:
        if kind == "introduced":
            if bound == "0" or compare_versions(version, bound) >= 0:
                affected = True
        elif kind == "fixed":
            if compare_versions(version, bound) >= 0:
                affected = False
        elif compare_versions(version, bound) > 0:
            affected = False
    return affected


def in_ghsa_range(version: str, text: str) -> bool:
    """Whether version matches a GitHub advisory range such as ">= 2.0, < 2.9.7"."""
    result = True
    for clause in text.split(","):
        match = _GHSA_CLAUSE.fullmatch(clause)
        if match is None:
            raise ValueError("unsupported GHSA version range")
        operator, bound = match.groups()
        order = compare_versions(version, bound)
        result = (
            result
            and {
                "<": order < 0,
                "<=": order <= 0,
                ">": order > 0,
                ">=": order >= 0,
                "=": order == 0,
            }[operator]
        )
    return result


def parse_metadata(xml: str) -> tuple[str, ...]:
    """Return the versions listed in a Maven maven-metadata.xml document."""
    if "<!DOCTYPE" in xml or "<!ENTITY" in xml:
        raise ValueError("maven metadata must not declare a DTD or entities")
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise ValueError("maven metadata is not well-formed XML") from exc
    versions = tuple(
        element.text or "" for element in root.findall("./versioning/versions/version")
    )
    if not versions or not all(versions):
        raise ValueError("maven metadata lists no usable versions")
    return versions


def is_prerelease(version: str) -> bool:
    """Whether version is an alpha, beta, milestone, release candidate or snapshot."""
    return _PRERELEASE.search(version) is not None


def version_line(version: str) -> str | None:
    """Return the major.minor line of version, or None if it has no such line.

    Guava's r03 style versions have no line.
    """
    match = _VERSION_LINE.fullmatch(version)
    return match.group(1) if match else None
