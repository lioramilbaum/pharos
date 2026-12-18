import http.server
import io
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator, Mapping
from email.message import Message
from pathlib import Path
from typing import Any

import pytest

from pharos import advisories
from pharos.advisories import (
    GHSA_URL,
    MAVEN_METADATA_URL,
    OSV_QUERY_URL,
    IngestError,
    NotFoundError,
    Response,
    collect,
    load_tracked,
    make_fetch,
)
from pharos.models import AffectedList, TrackedProjects

COORDS = "org.example:demo"
META_URL = MAVEN_METADATA_URL.format(group="org/example", artifact="demo")
VERSIONS = ("1.0", "1.5", "2.0")


def tracked(*coordinates: str) -> TrackedProjects:
    return TrackedProjects.model_validate(
        {
            "ecosystem": "maven",
            "projects": [
                {
                    "name": coordinate,
                    "coordinates": coordinate,
                    "upstream": "https://example.org/upstream",
                }
                for coordinate in coordinates
            ],
        }
    )


def metadata_xml(versions: tuple[str, ...] = VERSIONS) -> bytes:
    items = "".join(f"<version>{version}</version>" for version in versions)
    return (
        f"<metadata><versioning><versions>{items}</versions></versioning></metadata>"
    ).encode()


def osv_record(
    record_id: str,
    *,
    aliases: tuple[str, ...] = (),
    affected: list[dict[str, Any]] | None = None,
    references: tuple[str, ...] = (),
    withdrawn: str | None = None,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "id": record_id,
        "aliases": list(aliases),
        "affected": affected or [],
        "references": [{"type": "WEB", "url": url} for url in references],
    }
    if withdrawn is not None:
        record["withdrawn"] = withdrawn
    return record


def osv_affected(
    events: list[dict[str, str]],
    *,
    package: str = COORDS,
    ecosystem: str = "Maven",
    range_type: str = "ECOSYSTEM",
    versions: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "package": {"ecosystem": ecosystem, "name": package},
        "ranges": [{"type": range_type, "events": events}] if events else [],
        "versions": versions or [],
    }


def ghsa_record(
    ghsa_id: str,
    *,
    cve: str | None = None,
    vulnerable: str = "< 2.0",
    patched: str | None = None,
    withdrawn_at: str | None = None,
    references: tuple[str, ...] = (),
    severity: str | None = None,
) -> dict[str, Any]:
    identifiers = [{"type": "GHSA", "value": ghsa_id}]
    if cve is not None:
        identifiers.append({"type": "CVE", "value": cve})
    return {
        "ghsa_id": ghsa_id,
        "cve_id": cve,
        "severity": severity,
        "identifiers": identifiers,
        "references": list(references),
        "withdrawn_at": withdrawn_at,
        "vulnerabilities": [
            {
                "package": {"ecosystem": "maven", "name": COORDS},
                "vulnerable_version_range": vulnerable,
                "first_patched_version": patched,
            }
        ],
    }


def ghsa_url(after: str | None = None) -> str:
    query = {"ecosystem": "maven", "affects": COORDS, "per_page": 100}
    if after is not None:
        query["after"] = after
    return f"{GHSA_URL}?{urllib.parse.urlencode(query)}"


class FakeUpstream:
    """Answers collect()'s fetches from canned data and records every request.

    A value that is an Exception is raised. Bytes are returned as is. Anything
    else is JSON-encoded.
    """

    def __init__(
        self,
        *,
        osv: Mapping[str, Mapping[str | None, Any]] | None = None,
        ghsa: Mapping[str, Mapping[str | None, Any]] | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self.osv = osv or {COORDS: {None: {"vulns": []}}}
        self.ghsa = ghsa or {COORDS: {None: ([], None)}}
        self.metadata = metadata if metadata is not None else {META_URL: metadata_xml()}
        self.requests: list[tuple[str, bytes | None]] = []

    def __call__(self, url: str, body: bytes | None) -> Response:
        self.requests.append((url, body))
        if url == OSV_QUERY_URL:
            query = json.loads(body or b"{}")
            page = self.osv[query["package"]["name"]][query.get("page_token")]
            return _respond(page)
        if url.startswith(GHSA_URL):
            params = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            pages = self.ghsa[params["affects"][0]]
            value = pages[params.get("after", [None])[0]]
            if isinstance(value, Exception):
                raise value
            records, next_url = value
            return Response(json.dumps(records).encode(), next_url)
        return _respond(self.metadata[url])


def _respond(value: Any) -> Response:
    if isinstance(value, Exception):
        raise value
    if isinstance(value, bytes):
        return Response(value)
    return Response(json.dumps(value).encode())


def run(upstream: FakeUpstream, *coordinates: str) -> tuple[AffectedList, list[str]]:
    warnings: list[str] = []
    result = collect(
        tracked(*(coordinates or (COORDS,))), fetch=upstream, warn=warnings.append
    )
    return result, warnings


def by_id(result: AffectedList, identifier: str) -> Any:
    matches = [a for a in result.advisories if a.vulnerability.id == identifier]
    assert len(matches) == 1, identifier
    return matches[0]


def test_same_advisory_from_both_sources_is_one_entry() -> None:
    upstream = FakeUpstream(
        osv={
            COORDS: {
                None: {
                    "vulns": [
                        osv_record(
                            "GHSA-aaaa-bbbb-cccc",
                            aliases=("CVE-2021-1000",),
                            affected=[
                                osv_affected([{"introduced": "0"}, {"fixed": "2.0"}])
                            ],
                        )
                    ]
                }
            }
        },
        ghsa={
            COORDS: {
                None: ([ghsa_record("GHSA-aaaa-bbbb-cccc", cve="CVE-2021-1000")], None)
            }
        },
    )

    result, warnings = run(upstream)

    assert [a.vulnerability.id for a in result.advisories] == ["CVE-2021-1000"]
    advisory = result.advisories[0]
    assert advisory.sources == ("osv", "ghsa")
    assert advisory.vulnerability.aliases == ("GHSA-aaaa-bbbb-cccc",)
    assert advisory.affected[0].versions == ("1.0", "1.5")
    assert warnings == []


def test_aliases_merge_transitively() -> None:
    upstream = FakeUpstream(
        osv={
            COORDS: {
                None: {
                    "vulns": [
                        osv_record(
                            "GHSA-xxxx-xxxx-xxxx",
                            aliases=("CVE-2020-1000",),
                            affected=[
                                osv_affected([{"introduced": "0"}, {"fixed": "1.5"}])
                            ],
                        ),
                        osv_record(
                            "GHSA-yyyy-yyyy-yyyy",
                            aliases=("GHSA-xxxx-xxxx-xxxx",),
                            affected=[
                                osv_affected([{"introduced": "0"}, {"fixed": "2.0"}])
                            ],
                        ),
                        osv_record(
                            "GHSA-zzzz-zzzz-zzzz",
                            aliases=("GHSA-yyyy-yyyy-yyyy", "CVE-2021-9000"),
                            affected=[
                                osv_affected([{"introduced": "0"}, {"fixed": "2.0"}])
                            ],
                        ),
                    ]
                }
            }
        }
    )

    result, _ = run(upstream)

    assert len(result.advisories) == 1
    advisory = result.advisories[0]
    assert advisory.vulnerability.id == "CVE-2020-1000"
    assert advisory.vulnerability.aliases == (
        "CVE-2021-9000",
        "GHSA-xxxx-xxxx-xxxx",
        "GHSA-yyyy-yyyy-yyyy",
        "GHSA-zzzz-zzzz-zzzz",
    )


def test_withdrawn_record_is_dropped_and_does_not_bridge_others() -> None:
    # If the withdrawn record were kept, it would join CVE-2021-1000
    # and GHSA-bbbb-bbbb-bbbb.
    affected = [osv_affected([{"introduced": "0"}, {"fixed": "2.0"}])]
    upstream = FakeUpstream(
        osv={
            COORDS: {
                None: {
                    "vulns": [
                        osv_record(
                            "GHSA-wwww-wwww-wwww",
                            aliases=("CVE-2021-1000", "GHSA-bbbb-bbbb-bbbb"),
                            affected=affected,
                            withdrawn="2026-01-01T00:00:00Z",
                        ),
                        osv_record("CVE-2021-1000", affected=affected),
                        osv_record("GHSA-bbbb-bbbb-bbbb", affected=affected),
                    ]
                }
            }
        },
        ghsa={
            COORDS: {
                None: (
                    [
                        ghsa_record(
                            "GHSA-wwww-2222-wwww",
                            cve="CVE-2021-1000",
                            withdrawn_at="2026-01-01T00:00:00Z",
                        )
                    ],
                    None,
                )
            }
        },
    )

    result, _ = run(upstream)

    assert [a.vulnerability.id for a in result.advisories] == [
        "CVE-2021-1000",
        "GHSA-bbbb-bbbb-bbbb",
    ]
    assert by_id(result, "CVE-2021-1000").vulnerability.aliases == ()
    assert by_id(result, "CVE-2021-1000").sources == ("osv",)


def test_advisory_without_cve_keeps_its_ghsa_id() -> None:
    upstream = FakeUpstream(
        ghsa={COORDS: {None: ([ghsa_record("GHSA-aaaa-bbbb-cccc")], None)}}
    )

    result, _ = run(upstream)

    advisory = by_id(result, "GHSA-aaaa-bbbb-cccc")
    assert advisory.vulnerability.aliases == ()
    assert advisory.sources == ("ghsa",)


def test_several_affected_entries_are_unioned_and_other_packages_ignored() -> None:
    upstream = FakeUpstream(
        osv={
            COORDS: {
                None: {
                    "vulns": [
                        osv_record(
                            "CVE-2022-2000",
                            affected=[
                                osv_affected([{"introduced": "0"}, {"fixed": "1.5"}]),
                                osv_affected([], versions=["2.0"]),
                                osv_affected(
                                    [{"introduced": "0"}],
                                    package="org.other:lib",
                                ),
                                osv_affected(
                                    [{"introduced": "0"}],
                                    ecosystem="npm",
                                ),
                            ],
                        )
                    ]
                }
            }
        }
    )

    result, _ = run(upstream)

    advisory = by_id(result, "CVE-2022-2000")
    assert [a.package for a in advisory.affected] == [COORDS]
    assert advisory.affected[0].versions == ("1.0", "2.0")


def test_explicit_osv_version_missing_from_metadata_is_kept() -> None:
    upstream = FakeUpstream(
        osv={
            COORDS: {
                None: {
                    "vulns": [
                        osv_record(
                            "CVE-2022-3000",
                            affected=[osv_affected([], versions=["3.0-m1"])],
                        )
                    ]
                }
            }
        }
    )

    result, _ = run(upstream)

    assert by_id(result, "CVE-2022-3000").affected[0].versions == ("3.0-m1",)


def test_both_paginations_are_followed_including_a_token_only_page() -> None:
    upstream = FakeUpstream(
        osv={
            COORDS: {
                None: {"next_page_token": "t1"},
                "t1": {
                    "vulns": [
                        osv_record(
                            "CVE-2023-1000",
                            affected=[
                                osv_affected([{"introduced": "0"}, {"fixed": "2.0"}])
                            ],
                        )
                    ]
                },
            }
        },
        ghsa={
            COORDS: {
                None: (
                    [ghsa_record("GHSA-p111-aaaa-bbbb", vulnerable="< 1.5")],
                    ghsa_url("c2"),
                ),
                "c2": ([ghsa_record("GHSA-p222-aaaa-bbbb", vulnerable="< 2.0")], None),
            }
        },
    )

    result, _ = run(upstream)

    assert {a.vulnerability.id for a in result.advisories} == {
        "CVE-2023-1000",
        "GHSA-p111-aaaa-bbbb",
        "GHSA-p222-aaaa-bbbb",
    }
    osv_calls = [body for url, body in upstream.requests if url == OSV_QUERY_URL]
    assert [json.loads(body or b"{}").get("page_token") for body in osv_calls] == [
        None,
        "t1",
    ]
    assert sum(1 for url, _ in upstream.requests if url.startswith(GHSA_URL)) == 2


def test_failure_on_second_osv_page_fails_the_whole_run() -> None:
    upstream = FakeUpstream(
        osv={
            COORDS: {
                None: {
                    "vulns": [
                        osv_record(
                            "CVE-2023-2000",
                            affected=[
                                osv_affected([{"introduced": "0"}, {"fixed": "2.0"}])
                            ],
                        )
                    ],
                    "next_page_token": "t1",
                },
                "t1": IngestError("OSV page 2 failed"),
            }
        }
    )

    with pytest.raises(IngestError, match="page 2"):
        run(upstream)


def test_failure_on_second_ghsa_page_fails_the_whole_run() -> None:
    upstream = FakeUpstream(
        ghsa={
            COORDS: {
                None: ([ghsa_record("GHSA-q111-aaaa-bbbb")], ghsa_url("c2")),
                "c2": IngestError("GHSA page 2 failed"),
            }
        }
    )

    with pytest.raises(IngestError, match="page 2"):
        run(upstream)


def test_pagination_link_outside_github_api_is_refused() -> None:
    upstream = FakeUpstream(
        ghsa={
            COORDS: {
                None: (
                    [ghsa_record("GHSA-r111-aaaa-bbbb")],
                    "https://evil.example/advisories?after=c2",
                ),
            }
        }
    )

    with pytest.raises(IngestError, match=r"outside api\.github\.com"):
        run(upstream)


def test_unknown_metadata_fails_the_run() -> None:
    upstream = FakeUpstream(metadata={META_URL: IngestError("HTTP 404")})

    with pytest.raises(IngestError, match="404"):
        run(upstream)


def test_malformed_json_fails_the_run() -> None:
    upstream = FakeUpstream(osv={COORDS: {None: b"{not json"}})

    with pytest.raises(IngestError, match="malformed JSON"):
        run(upstream)


def test_unsupported_osv_range_type_fails_but_git_ranges_are_skipped() -> None:
    skipped = FakeUpstream(
        osv={
            COORDS: {
                None: {
                    "vulns": [
                        osv_record(
                            "CVE-2024-1000",
                            affected=[
                                osv_affected(
                                    [{"introduced": "0"}, {"fixed": "1.0"}],
                                    range_type="GIT",
                                ),
                                osv_affected([], versions=["1.5"]),
                            ],
                        )
                    ]
                }
            }
        }
    )
    result, _ = run(skipped)
    assert by_id(result, "CVE-2024-1000").affected[0].versions == ("1.5",)

    unsupported = FakeUpstream(
        osv={
            COORDS: {
                None: {
                    "vulns": [
                        osv_record(
                            "CVE-2024-2000",
                            affected=[
                                osv_affected([{"introduced": "0"}], range_type="SEMVER")
                            ],
                        )
                    ]
                }
            }
        }
    )
    with pytest.raises(IngestError, match="range type"):
        run(unsupported)


def test_unexpected_identifier_fails_the_run() -> None:
    upstream = FakeUpstream(
        osv={
            COORDS: {
                None: {
                    "vulns": [
                        osv_record(
                            "../../evil",
                            affected=[osv_affected([], versions=["1.0"])],
                        )
                    ]
                }
            }
        }
    )

    with pytest.raises(IngestError, match="unexpected ID"):
        run(upstream)


def test_non_http_references_are_dropped_and_counted() -> None:
    upstream = FakeUpstream(
        osv={
            COORDS: {
                None: {
                    "vulns": [
                        osv_record(
                            "CVE-2025-1000",
                            affected=[osv_affected([], versions=["1.0"])],
                            references=(
                                "https://example.org/advisory",
                                "javascript:alert(1)",
                                "ftp://example.org/x",
                            ),
                        )
                    ]
                }
            }
        }
    )

    result, warnings = run(upstream)

    references = [str(url) for url in by_id(result, "CVE-2025-1000").references]
    assert references == ["https://example.org/advisory"]
    assert "dropped 2 reference(s) that are not usable http(s) URLs" in warnings


def test_advisory_from_one_source_only_is_warned_not_failed() -> None:
    upstream = FakeUpstream(
        osv={
            COORDS: {
                None: {
                    "vulns": [
                        osv_record(
                            "CVE-2025-2000",
                            affected=[osv_affected([], versions=["1.0"])],
                        )
                    ]
                }
            }
        }
    )

    result, warnings = run(upstream)

    assert [a.vulnerability.id for a in result.advisories] == ["CVE-2025-2000"]
    assert warnings == ["CVE-2025-2000 is reported by osv only"]


def test_package_with_no_advisories_is_still_listed() -> None:
    result, warnings = run(FakeUpstream())

    assert result.advisories == ()
    assert [p.package for p in result.packages] == [COORDS]
    assert result.packages[0].released_versions == len(VERSIONS)
    assert list(result.triples()) == []
    assert warnings == []


def test_collect_triples_match_ranges_and_explicit_versions() -> None:
    upstream = FakeUpstream(
        osv={
            COORDS: {
                None: {
                    "vulns": [
                        osv_record(
                            "CVE-2026-1000",
                            aliases=("GHSA-t111-aaaa-bbbb",),
                            affected=[
                                osv_affected([{"introduced": "1.0"}, {"fixed": "2.0"}])
                            ],
                        )
                    ]
                }
            }
        },
        ghsa={
            COORDS: {
                None: (
                    [
                        ghsa_record(
                            "GHSA-t111-aaaa-bbbb",
                            cve="CVE-2026-1000",
                            vulnerable="< 2.0",
                        )
                    ],
                    None,
                )
            }
        },
    )

    result, _ = run(upstream)

    assert list(result.triples()) == [
        (COORDS, "1.0", "CVE-2026-1000"),
        (COORDS, "1.5", "CVE-2026-1000"),
    ]
    assert by_id(result, "CVE-2026-1000").affected[0].fixed_versions == ("2.0",)


def test_load_tracked_reads_the_real_projects_file() -> None:
    real = Path(__file__).parent.parent / "tracked-projects.yaml"

    projects = load_tracked(real)

    assert len(projects.projects) == 10
    assert "org.slf4j:slf4j-api" in {p.coordinates for p in projects.projects}


def test_load_tracked_rejects_missing_and_invalid_files(tmp_path: Path) -> None:
    with pytest.raises(IngestError, match="cannot read"):
        load_tracked(tmp_path / "missing.yaml")

    broken = tmp_path / "broken.yaml"
    broken.write_text("ecosystem: [unclosed", encoding="utf-8")
    with pytest.raises(IngestError, match="not valid YAML"):
        load_tracked(broken)

    wrong = tmp_path / "wrong.yaml"
    wrong.write_text("ecosystem: npm\nprojects: []\n", encoding="utf-8")
    with pytest.raises(IngestError, match="invalid"):
        load_tracked(wrong)


class _FakeHttp:
    """Stands in for advisories._open. Each call pops the next outcome."""

    def __init__(self, outcomes: list[object]) -> None:
        self.outcomes = outcomes
        self.requests: list[Any] = []

    def __call__(self, request: Any) -> Any:
        self.requests.append(request)
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class _Body:
    headers: dict[str, str]

    def __init__(self, body: bytes, headers: dict[str, str] | None = None) -> None:
        self._body = body
        self.headers = headers or {}

    def read(self, size: int = -1) -> bytes:
        return self._body

    def __enter__(self) -> "_Body":
        return self

    def __exit__(self, *exc: object) -> None:
        return None


@pytest.fixture
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(time, "sleep", lambda seconds: None)


def _install(monkeypatch: pytest.MonkeyPatch, http: _FakeHttp) -> None:
    monkeypatch.setattr(advisories, "_open", http)


def test_token_is_sent_only_to_the_github_api(monkeypatch: pytest.MonkeyPatch) -> None:
    http = _FakeHttp(
        [
            _Body(b'{"vulns": []}'),
            _Body(metadata_xml()),
            _Body(b"[]"),
        ]
    )
    _install(monkeypatch, http)
    fetch = make_fetch("secret-token")

    fetch(OSV_QUERY_URL, b"{}")
    fetch(META_URL, None)
    fetch(ghsa_url(), None)

    osv_request, meta_request, ghsa_request = http.requests
    for request in (osv_request, meta_request):
        assert "Authorization" not in request.unredirected_hdrs
        assert "Authorization" not in request.headers
    assert ghsa_request.unredirected_hdrs["Authorization"] == "Bearer secret-token"
    assert "Authorization" not in ghsa_request.headers


def test_http_404_raises_ingest_error(monkeypatch: pytest.MonkeyPatch) -> None:
    error = urllib.error.HTTPError(META_URL, 404, "Not Found", {}, None)  # type: ignore[arg-type]
    _install(monkeypatch, _FakeHttp([error]))

    with pytest.raises(IngestError, match="HTTP 404"):
        make_fetch(None)(META_URL, None)


def test_transient_failures_are_retried(
    monkeypatch: pytest.MonkeyPatch, no_sleep: None
) -> None:
    rate_limited = urllib.error.HTTPError(OSV_QUERY_URL, 429, "Slow", {}, None)  # type: ignore[arg-type]
    http = _FakeHttp([rate_limited, urllib.error.URLError("reset"), _Body(b"{}")])
    _install(monkeypatch, http)

    assert make_fetch(None)(OSV_QUERY_URL, b"{}").body == b"{}"
    assert len(http.requests) == 3


def test_transient_failures_give_up_after_three_attempts(
    monkeypatch: pytest.MonkeyPatch, no_sleep: None
) -> None:
    http = _FakeHttp([urllib.error.URLError("down")] * 3)
    _install(monkeypatch, http)

    with pytest.raises(IngestError, match="3 attempts"):
        make_fetch(None)(OSV_QUERY_URL, b"{}")
    assert len(http.requests) == 3


def test_oversized_response_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(advisories, "MAX_RESPONSE_BYTES", 8)
    _install(monkeypatch, _FakeHttp([_Body(b"0123456789")]))

    with pytest.raises(IngestError, match="larger than"):
        make_fetch(None)(META_URL, None)


def test_link_header_next_page_is_read(monkeypatch: pytest.MonkeyPatch) -> None:
    next_url = ghsa_url("c2")
    header = f'<{next_url}>; rel="next", <{ghsa_url()}>; rel="last"'
    _install(monkeypatch, _FakeHttp([_Body(b"[]", {"Link": header})]))

    assert make_fetch(None)(ghsa_url(), None).next_url == next_url


@pytest.mark.parametrize(
    "bad_id",
    ["CVE-foo-1", "CVE-2020-1-5", "CVE-2020-1234567890", "GHSA-short"],
)
def test_malformed_cve_or_ghsa_id_fails_without_echo(bad_id: str) -> None:
    upstream = FakeUpstream(
        osv={
            COORDS: {
                None: {
                    "vulns": [
                        osv_record(
                            bad_id, affected=[osv_affected([], versions=["1.0"])]
                        )
                    ]
                }
            }
        }
    )

    with pytest.raises(IngestError, match="unexpected ID") as excinfo:
        run(upstream)
    assert bad_id not in str(excinfo.value)


def test_oversized_version_fails_cleanly_without_echo() -> None:
    huge = "9" * 4301
    upstream = FakeUpstream(
        osv={
            COORDS: {
                None: {
                    "vulns": [
                        osv_record(
                            "CVE-2022-7000",
                            affected=[osv_affected([], versions=[huge])],
                        )
                    ]
                }
            }
        }
    )

    with pytest.raises(IngestError, match="unexpected version") as excinfo:
        run(upstream)
    assert huge not in str(excinfo.value)


def test_references_pydantic_rejects_are_dropped_and_counted() -> None:
    too_long = "https://example.org/" + "a" * 2100
    upstream = FakeUpstream(
        osv={
            COORDS: {
                None: {
                    "vulns": [
                        osv_record(
                            "CVE-2025-9000",
                            affected=[osv_affected([], versions=["1.0"])],
                            references=(
                                "https://example.org/ok",
                                too_long,
                                "https://example.org:99999/x",
                                "https://exa mple.org/x",
                            ),
                        )
                    ]
                }
            }
        }
    )

    result, warnings = run(upstream)

    references = [str(url) for url in by_id(result, "CVE-2025-9000").references]
    assert references == ["https://example.org/ok"]
    assert "dropped 3 reference(s) that are not usable http(s) URLs" in warnings


def _forbidden_with(code: int, headers: Any) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(GHSA_URL, code, "Rejected", headers, None)


def _forbidden(headers: Any) -> urllib.error.HTTPError:
    return _forbidden_with(403, headers)


@pytest.fixture
def sleeps(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Record every backoff delay instead of sleeping."""
    recorded: list[float] = []
    monkeypatch.setattr(time, "sleep", recorded.append)
    return recorded


def test_rate_limited_403_is_retried(
    monkeypatch: pytest.MonkeyPatch, sleeps: list[float]
) -> None:
    http = _FakeHttp([_forbidden({"X-RateLimit-Remaining": "0"}), _Body(b"[]")])
    _install(monkeypatch, http)

    assert make_fetch(None)(ghsa_url(), None).body == b"[]"
    assert len(http.requests) == 2
    assert sleeps == [advisories.RETRY_DELAY_SECONDS]


def test_other_403_fails_at_once(
    monkeypatch: pytest.MonkeyPatch, sleeps: list[float]
) -> None:
    http = _FakeHttp([_forbidden({})])
    _install(monkeypatch, http)

    with pytest.raises(IngestError, match="HTTP 403"):
        make_fetch(None)(ghsa_url(), None)
    assert len(http.requests) == 1
    assert sleeps == []


def test_retry_after_on_403_is_honoured_up_to_the_cap(
    monkeypatch: pytest.MonkeyPatch, sleeps: list[float]
) -> None:
    http = _FakeHttp([_forbidden({"Retry-After": "100000"}), _Body(b"[]")])
    _install(monkeypatch, http)

    make_fetch(None)(ghsa_url(), None)
    assert sleeps == [advisories.MAX_RETRY_AFTER_SECONDS]


def test_retry_after_on_429_is_honoured(
    monkeypatch: pytest.MonkeyPatch, sleeps: list[float]
) -> None:
    limited = _forbidden_with(429, {"Retry-After": "5"})
    _install(monkeypatch, _FakeHttp([limited, _Body(b"{}")]))

    make_fetch(None)(OSV_QUERY_URL, b"{}")
    assert sleeps == [5.0]


def test_malformed_retry_after_falls_back_to_default_backoff(
    monkeypatch: pytest.MonkeyPatch, sleeps: list[float]
) -> None:
    http = _FakeHttp([_forbidden({"Retry-After": "soon"}), _Body(b"[]")])
    _install(monkeypatch, http)

    make_fetch(None)(ghsa_url(), None)
    assert sleeps == [advisories.RETRY_DELAY_SECONDS]


def test_rate_limited_403_gives_up_within_three_attempts(
    monkeypatch: pytest.MonkeyPatch, sleeps: list[float]
) -> None:
    http = _FakeHttp([_forbidden({"X-RateLimit-Remaining": "0"})] * 3)
    _install(monkeypatch, http)

    with pytest.raises(IngestError, match="3 attempts") as excinfo:
        make_fetch(None)(ghsa_url(), None)
    assert "HTTP 403 (rate limited)" in str(excinfo.value)
    assert len(http.requests) == 3
    assert len(sleeps) == 2


def test_final_error_names_the_last_transient_cause(
    monkeypatch: pytest.MonkeyPatch, sleeps: list[float]
) -> None:
    http = _FakeHttp([urllib.error.URLError("down")] * 3)
    _install(monkeypatch, http)

    with pytest.raises(IngestError) as excinfo:
        make_fetch(None)(OSV_QUERY_URL, b"{}")
    assert "(URLError)" in str(excinfo.value)


@pytest.fixture
def local_server() -> Iterator[tuple[int, list[str]]]:
    """Loopback server: /start redirects to plain http; /target hits are recorded."""
    targets: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/target":
                targets.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"[]")
                return
            self.send_response(302)
            # Relative, so it resolves against this plain http URL.
            self.send_header("Location", "/target")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1], targets
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_real_opener_refuses_a_plain_http_redirect(
    local_server: tuple[int, list[str]],
) -> None:
    # No fake _open here: this runs the module's own _OPENER on loopback only.
    port, targets = local_server

    with pytest.raises(IngestError, match="non-https"):
        make_fetch(None)(f"http://127.0.0.1:{port}/start", None)
    assert targets == []


def test_redirect_to_plain_http_is_refused() -> None:
    request = urllib.request.Request(ghsa_url())
    handler = advisories._HttpsOnlyRedirects()

    with pytest.raises(IngestError, match="non-https"):
        handler.redirect_request(
            request,
            io.BytesIO(),
            302,
            "Found",
            Message(),
            "http://evil.example/advisories",
        )


def test_https_redirect_to_another_host_does_not_carry_the_token() -> None:
    request = urllib.request.Request(ghsa_url())
    request.add_unredirected_header("Authorization", "Bearer secret-token")
    handler = advisories._HttpsOnlyRedirects()

    redirected = handler.redirect_request(
        request,
        io.BytesIO(),
        302,
        "Found",
        Message(),
        "https://other.example/advisories",
    )

    assert redirected is not None
    assert redirected.full_url == "https://other.example/advisories"
    assert not redirected.has_header("Authorization")


@pytest.mark.parametrize("events", [[], [{"fixed": "2.0"}]])
def test_ecosystem_range_without_introduced_is_refused(
    events: list[dict[str, str]],
) -> None:
    range_only = {
        "package": {"ecosystem": "Maven", "name": COORDS},
        "ranges": [{"type": "ECOSYSTEM", "events": events}],
        "versions": [],
    }
    upstream = FakeUpstream(
        osv={
            COORDS: {
                None: {"vulns": [osv_record("CVE-2024-5000", affected=[range_only])]}
            }
        }
    )

    with pytest.raises(IngestError, match="introduced"):
        run(upstream)


def test_advisory_severity_is_the_highest_reported_by_ghsa() -> None:
    upstream = FakeUpstream(
        ghsa={
            COORDS: {
                None: (
                    [
                        ghsa_record(
                            "GHSA-aaaa-bbbb-cccc",
                            cve="CVE-2021-1000",
                            severity="medium",
                        ),
                        ghsa_record(
                            "GHSA-dddd-eeee-ffff",
                            cve="CVE-2021-1000",
                            severity="high",
                        ),
                    ],
                    None,
                )
            }
        },
    )

    result, _ = run(upstream)

    assert by_id(result, "CVE-2021-1000").severity == "high"


def test_unknown_or_missing_ghsa_severity_is_none() -> None:
    upstream = FakeUpstream(
        ghsa={
            COORDS: {
                None: (
                    [
                        ghsa_record(
                            "GHSA-aaaa-bbbb-cccc",
                            cve="CVE-2021-1000",
                            severity="unknown",
                        ),
                        ghsa_record("GHSA-dddd-eeee-ffff", cve="CVE-2021-2000"),
                    ],
                    None,
                )
            }
        },
    )

    result, _ = run(upstream)

    assert by_id(result, "CVE-2021-1000").severity is None
    assert by_id(result, "CVE-2021-2000").severity is None


def test_osv_only_advisory_has_no_severity() -> None:
    upstream = FakeUpstream(
        osv={
            COORDS: {
                None: {
                    "vulns": [
                        osv_record(
                            "CVE-2021-1000",
                            affected=[
                                osv_affected([{"introduced": "0"}, {"fixed": "2.0"}])
                            ],
                        )
                    ]
                }
            }
        },
    )

    result, _ = run(upstream)

    assert by_id(result, "CVE-2021-1000").severity is None


def test_unexpected_ghsa_severity_fails_without_echo() -> None:
    upstream = FakeUpstream(
        ghsa={
            COORDS: {
                None: (
                    [
                        ghsa_record(
                            "GHSA-aaaa-bbbb-cccc",
                            cve="CVE-2021-1000",
                            severity="MARKER-SEVERITY",
                        )
                    ],
                    None,
                )
            }
        },
    )

    with pytest.raises(IngestError, match="unexpected severity") as excinfo:
        run(upstream)
    assert "MARKER" not in str(excinfo.value)


def test_http_404_is_a_not_found_error(monkeypatch: pytest.MonkeyPatch) -> None:
    error = urllib.error.HTTPError(META_URL, 404, "Not Found", {}, None)  # type: ignore[arg-type]
    _install(monkeypatch, _FakeHttp([error]))

    with pytest.raises(NotFoundError, match="HTTP 404"):
        make_fetch(None)(META_URL, None)


def test_http_400_is_not_a_not_found_error(
    monkeypatch: pytest.MonkeyPatch, no_sleep: None
) -> None:
    error = urllib.error.HTTPError(META_URL, 400, "Bad Request", {}, None)  # type: ignore[arg-type]
    _install(monkeypatch, _FakeHttp([error]))

    with pytest.raises(IngestError) as excinfo:
        make_fetch(None)(META_URL, None)
    assert not isinstance(excinfo.value, NotFoundError)
