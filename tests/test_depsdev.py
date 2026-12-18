import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest

from pharos.advisories import (
    MAVEN_METADATA_URL,
    IngestError,
    NotFoundError,
    Response,
)
from pharos.depsdev import (
    DEPSDEV_DEPENDENTS_URL,
    DEPSDEV_PACKAGE_URL,
    fetch_release_dates,
    fetch_usage,
    load_usage,
)
from pharos.models import TrackedProjects

COORDS = "org.example:demo"
META_URL = MAVEN_METADATA_URL.format(group="org/example", artifact="demo")
PACKAGE_URL = DEPSDEV_PACKAGE_URL.format(package=quote(COORDS, safe=""))


def dependents_url(version: str, coordinates: str = COORDS) -> str:
    return DEPSDEV_DEPENDENTS_URL.format(
        package=quote(coordinates, safe=""), version=quote(version, safe="")
    )


class FakeDepsDev:
    """Answers each URL from canned data. An unknown URL fails the test.

    A value that is an Exception is raised. Bytes are returned as is. Anything
    else is JSON-encoded.
    """

    def __init__(self, responses: dict[str, Any]) -> None:
        self.responses = responses
        self.requests: list[str] = []

    def __call__(self, url: str, body: bytes | None) -> Response:
        self.requests.append(url)
        value = self.responses[url]
        if isinstance(value, Exception):
            raise value
        if isinstance(value, bytes):
            return Response(value)
        return Response(json.dumps(value).encode())


def not_found(url: str) -> NotFoundError:
    return NotFoundError(f"{url}: HTTP 404")


def projects() -> TrackedProjects:
    return TrackedProjects.model_validate(
        {
            "ecosystem": "maven",
            "projects": [
                {
                    "name": "Demo",
                    "coordinates": COORDS,
                    "upstream": "https://example.org/demo",
                }
            ],
        }
    )


def package_document(*versions: dict[str, Any]) -> dict[str, Any]:
    return {
        "packageKey": {"system": "MAVEN", "name": COORDS},
        "versions": list(versions),
    }


def version_entry(
    version: str, published: str | None = "2024-01-02T03:04:05Z"
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "versionKey": {"system": "MAVEN", "name": COORDS, "version": version}
    }
    if published is not None:
        entry["publishedAt"] = published
    return entry


def metadata(*versions: str) -> bytes:
    items = "".join(f"<version>{version}</version>" for version in versions)
    return (
        f"<metadata><versioning><versions>{items}</versions></versioning></metadata>"
    ).encode()


def count(value: int) -> dict[str, Any]:
    return {
        "dependentCount": value,
        "directDependentCount": 0,
        "indirectDependentCount": 0,
    }


def test_release_dates_come_from_the_package_document() -> None:
    fake = FakeDepsDev(
        {
            PACKAGE_URL: package_document(
                version_entry("1.0", "2020-05-06T07:08:09Z"),
                version_entry("1.1", "2021-05-06T07:08:09Z"),
            )
        }
    )

    dates = fetch_release_dates(COORDS, fake)

    assert dates == {
        "1.0": datetime(2020, 5, 6, 7, 8, 9, tzinfo=UTC),
        "1.1": datetime(2021, 5, 6, 7, 8, 9, tzinfo=UTC),
    }
    assert fake.requests == [PACKAGE_URL]


def test_version_without_a_publication_time_is_left_out() -> None:
    fake = FakeDepsDev(
        {PACKAGE_URL: package_document(version_entry("1.0", published=None))}
    )

    assert fetch_release_dates(COORDS, fake) == {}


def test_coordinates_are_percent_encoded_in_the_package_url() -> None:
    assert PACKAGE_URL.endswith("/packages/org.example%3Ademo")


def test_malformed_package_document_fails() -> None:
    fake = FakeDepsDev({PACKAGE_URL: b"not json"})

    with pytest.raises(IngestError, match="malformed JSON"):
        fetch_release_dates(COORDS, fake)


@pytest.mark.parametrize("published", [12345, "2024-01-02T03:04:05", "yesterday"])
def test_bad_publication_time_fails(published: object) -> None:
    fake = FakeDepsDev(
        {PACKAGE_URL: package_document(version_entry("1.0", published=published))}  # type: ignore[arg-type]
    )

    with pytest.raises(IngestError, match="publication time"):
        fetch_release_dates(COORDS, fake)


def test_usage_counts_every_released_version() -> None:
    fake = FakeDepsDev(
        {
            META_URL: metadata("1.0", "1.1"),
            dependents_url("1.0"): count(12),
            dependents_url("1.1"): count(30),
        }
    )

    snapshot = fetch_usage(projects(), fake)

    assert snapshot.source == "deps.dev"
    assert snapshot.packages == {COORDS: {"1.0": 12, "1.1": 30}}
    assert snapshot.retrieved_at.tzinfo is not None


def test_one_version_with_no_count_is_left_out() -> None:
    fake = FakeDepsDev(
        {
            META_URL: metadata("1.0", "1.1"),
            dependents_url("1.0"): count(12),
            dependents_url("1.1"): not_found(dependents_url("1.1")),
        }
    )

    snapshot = fetch_usage(projects(), fake)

    assert snapshot.packages == {COORDS: {"1.0": 12}}


def test_package_with_no_count_at_all_fails_the_run() -> None:
    fake = FakeDepsDev(
        {
            META_URL: metadata("1.0", "1.1"),
            dependents_url("1.0"): not_found(dependents_url("1.0")),
            dependents_url("1.1"): not_found(dependents_url("1.1")),
        }
    )

    with pytest.raises(IngestError, match=f"0 of 2 versions of {COORDS}"):
        fetch_usage(projects(), fake)


def test_exactly_half_the_versions_with_counts_is_accepted() -> None:
    fake = FakeDepsDev(
        {
            META_URL: metadata("1.0", "1.1", "1.2", "1.3"),
            dependents_url("1.0"): count(12),
            dependents_url("1.1"): count(30),
            dependents_url("1.2"): not_found(dependents_url("1.2")),
            dependents_url("1.3"): not_found(dependents_url("1.3")),
        }
    )

    snapshot = fetch_usage(projects(), fake)

    assert snapshot.packages == {COORDS: {"1.0": 12, "1.1": 30}}


def test_fewer_than_half_the_versions_with_counts_fails_the_run() -> None:
    fake = FakeDepsDev(
        {
            META_URL: metadata("1.0", "1.1", "1.2", "1.3"),
            dependents_url("1.0"): count(12),
            dependents_url("1.1"): not_found(dependents_url("1.1")),
            dependents_url("1.2"): not_found(dependents_url("1.2")),
            dependents_url("1.3"): not_found(dependents_url("1.3")),
        }
    )

    with pytest.raises(IngestError, match=f"1 of 4 versions of {COORDS}"):
        fetch_usage(projects(), fake)


def test_version_with_plus_is_percent_encoded() -> None:
    fake = FakeDepsDev(
        {
            META_URL: metadata("1.0+build"),
            dependents_url("1.0+build"): count(3),
        }
    )

    snapshot = fetch_usage(projects(), fake)

    assert snapshot.packages == {COORDS: {"1.0+build": 3}}
    assert "/versions/1.0%2Bbuild:dependents" in fake.requests[-1]


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"[]",
        {"dependentCount": "12"},
        {"dependentCount": True},
        {"dependentCount": -1},
        {},
    ],
)
def test_malformed_dependents_response_fails(body: Any) -> None:
    fake = FakeDepsDev(
        {
            META_URL: metadata("1.0"),
            dependents_url("1.0"): body,
        }
    )

    with pytest.raises(IngestError):
        fetch_usage(projects(), fake)


def test_other_http_errors_are_not_treated_as_no_count() -> None:
    fake = FakeDepsDev(
        {
            META_URL: metadata("1.0"),
            dependents_url("1.0"): IngestError("https://api.deps.dev: HTTP 410"),
        }
    )

    with pytest.raises(IngestError, match="HTTP 410"):
        fetch_usage(projects(), fake)


def test_load_usage_reads_a_valid_snapshot(tmp_path: Path) -> None:
    snapshot = tmp_path / "usage-snapshot.json"
    snapshot.write_text(
        json.dumps(
            {
                "source": "deps.dev",
                "retrieved_at": "2026-12-18T03:00:00Z",
                "packages": {COORDS: {"1.0": 12}},
            }
        ),
        encoding="utf-8",
    )

    assert load_usage(snapshot).packages == {COORDS: {"1.0": 12}}


def test_load_usage_missing_file_says_to_run_pharos_usage(tmp_path: Path) -> None:
    with pytest.raises(IngestError, match="run pharos usage"):
        load_usage(tmp_path / "missing.json")


def test_load_usage_invalid_file_says_to_run_pharos_usage(tmp_path: Path) -> None:
    snapshot = tmp_path / "usage-snapshot.json"
    snapshot.write_text('{"source": "npm"}', encoding="utf-8")

    with pytest.raises(IngestError, match="run pharos usage"):
        load_usage(snapshot)
