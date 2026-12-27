"""Ingest advisories for the tracked projects (#6).

collect() asks OSV, the GitHub Advisory Database (GHSA) and Maven Central about
each tracked package, merges the advisories that share an ID, and returns an
AffectedList of every (package, version, vulnerability) that is affected.

It is all or nothing: any fetch, parse or validation failure raises IngestError,
and no partial list is returned. Advisory summaries and details are not kept.
Upstream text is treated as data and is never copied into error messages.
"""

import http.client
import json
import math
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime
from functools import cmp_to_key
from pathlib import Path
from typing import IO, Any, Literal, NamedTuple

import yaml
from pydantic import HttpUrl, TypeAdapter, ValidationError

from pharos.maven import compare_versions, in_ghsa_range, in_osv_range, parse_metadata
from pharos.models import (
    SEVERITY_ORDER,
    VERSION_PATTERN,
    Advisory,
    AffectedList,
    AffectedPackage,
    ScannedPackage,
    Severity,
    TrackedProjects,
    Vulnerability,
)

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
GHSA_URL = "https://api.github.com/advisories"
GHSA_PREFIX = "https://api.github.com/"
MAVEN_METADATA_URL = (
    "https://repo1.maven.org/maven2/{group}/{artifact}/maven-metadata.xml"
)
USER_AGENT = "pharos-advisories"
TIMEOUT_SECONDS = 30
MAX_RESPONSE_BYTES = 50 * 1024 * 1024
ATTEMPTS = 3
RETRY_DELAY_SECONDS = 2
MAX_RETRY_AFTER_SECONDS = 60

# CVE numbers are capped at 9 digits, so int() below cannot be given a huge run.
CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,9}")
GHSA_PATTERN = re.compile(r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}")
OTHER_ID_PATTERN = re.compile(r"[A-Z][A-Z0-9]*-[A-Za-z0-9._-]+")
VERSION_RE = re.compile(VERSION_PATTERN)
HTTP_URL: TypeAdapter[HttpUrl] = TypeAdapter(HttpUrl)
NEXT_LINK = re.compile(r'<([^>]+)>;\s*rel="next"')


class IngestError(Exception):
    """Ingestion failed. Nothing is written."""


class NotFoundError(IngestError):
    """The server answered 404. A caller may treat this as a missing record."""


class Response(NamedTuple):
    body: bytes
    next_url: str | None = None


# A fetch takes a URL and a body (None for GET, bytes for a JSON POST).
Fetch = Callable[[str, bytes | None], Response]
Warn = Callable[[str], None]


class _TransientError(Exception):
    """A failure worth retrying: a 429, a rate-limited 403, a 5xx or a connection error.

    retry_after is the server's Retry-After in seconds, if it sent a usable one.
    """

    def __init__(self, reason: str, retry_after: float | None = None) -> None:
        super().__init__(reason)
        self.retry_after = retry_after


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to https, so the token is never sent over plain http.

    This checks redirect targets only, not the first URL. The first URL is never
    checked here: every request this module makes starts from an https constant.

    urllib copies ordinary headers to a redirect target but not the unredirected
    Authorization header, so the token stays with the original host.
    """

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise IngestError("refused a redirect to a non-https URL")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_HttpsOnlyRedirects())


class _Claim(NamedTuple):
    """What one upstream record says about one tracked package."""

    source: Literal["osv", "ghsa"]
    package: str
    ids: frozenset[str]
    references: tuple[str, ...]
    affected: frozenset[str]
    fixed: frozenset[str]
    severity: Severity | None = None


def _discard(message: str) -> None:
    """Drop a warning. The default when the caller does not ask for warnings."""


def load_tracked(path: Path) -> TrackedProjects:
    """Read and validate the tracked projects file."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise IngestError(f"cannot read {path}: {exc}") from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise IngestError(f"{path} is not valid YAML") from exc
    try:
        return TrackedProjects.model_validate(data)
    except ValidationError as exc:
        raise IngestError(f"{path} is invalid: {_describe(exc)}") from exc


def make_fetch(token: str | None) -> Fetch:
    """Return an HTTP fetch. The token, if any, is sent only to api.github.com."""

    def fetch(url: str, body: bytes | None) -> Response:
        for attempt in range(1, ATTEMPTS + 1):
            try:
                return _send(url, body, token)
            except _TransientError as exc:
                if attempt == ATTEMPTS:
                    # str(exc) is a fixed text from _send, never upstream content.
                    raise IngestError(
                        f"{url}: no usable response after {ATTEMPTS} attempts ({exc})"
                    ) from exc
                time.sleep(_delay(attempt, exc.retry_after))
        raise AssertionError("unreachable")

    return fetch


def _delay(attempt: int, retry_after: float | None) -> float:
    if retry_after is None:
        return RETRY_DELAY_SECONDS * attempt
    return min(retry_after, MAX_RETRY_AFTER_SECONDS)


def _retry_after(headers: Any) -> float | None:
    """Seconds from a Retry-After header. A malformed value counts as absent."""
    value = headers.get("Retry-After") if headers else None
    if value is None:
        return None
    try:
        seconds = float(value)
    except ValueError:
        return None
    return seconds if math.isfinite(seconds) and seconds >= 0 else None


def _is_rate_limited(headers: Any) -> bool:
    """A 403 is a rate limit if the remaining count is 0 or Retry-After is set."""
    if not headers:
        return False
    return headers.get("X-RateLimit-Remaining") == "0" or (
        headers.get("Retry-After") is not None
    )


def _open(request: urllib.request.Request) -> Any:
    return _OPENER.open(request, timeout=TIMEOUT_SECONDS)


def _send(url: str, body: bytes | None, token: str | None) -> Response:
    request = urllib.request.Request(url, data=body)
    request.add_header("User-Agent", USER_AGENT)
    if body is not None:
        request.add_header("Content-Type", "application/json")
    if token is not None and url.startswith(GHSA_PREFIX):
        # add_unredirected_header keeps the token off a redirect to another host.
        request.add_unredirected_header("Authorization", f"Bearer {token}")
    try:
        with _open(request) as response:
            data = response.read(MAX_RESPONSE_BYTES + 1)
            link = response.headers.get("Link")
    except urllib.error.HTTPError as exc:
        if exc.code == 429 or exc.code >= 500:
            raise _TransientError(
                f"HTTP {exc.code}", _retry_after(exc.headers)
            ) from exc
        if exc.code == 403 and _is_rate_limited(exc.headers):
            raise _TransientError(
                "HTTP 403 (rate limited)", _retry_after(exc.headers)
            ) from exc
        if exc.code == 404:
            raise NotFoundError(f"{url}: HTTP {exc.code}") from exc
        raise IngestError(f"{url}: HTTP {exc.code}") from exc
    except (OSError, http.client.HTTPException) as exc:
        raise _TransientError(type(exc).__name__) from exc
    if len(data) > MAX_RESPONSE_BYTES:
        raise IngestError(f"{url}: response is larger than {MAX_RESPONSE_BYTES} bytes")
    return Response(data, _next_link(link))


def _next_link(header: str | None) -> str | None:
    if header is None:
        return None
    match = NEXT_LINK.search(header)
    return match.group(1) if match else None


def collect(
    projects: TrackedProjects,
    fetch: Fetch | None = None,
    warn: Warn = _discard,
) -> AffectedList:
    """Query all sources for the tracked projects and merge what they report.

    fetch defaults to HTTP, with GITHUB_TOKEN from the environment if it is set.
    Tests pass a fake fetch. warn receives messages that do not fail the run.
    """
    if fetch is None:
        fetch = make_fetch(os.environ.get("GITHUB_TOKEN") or None)
    released = {
        project.coordinates: released_versions(project.coordinates, fetch)
        for project in projects.projects
    }
    collector = _Collector(fetch)
    for package, versions in released.items():
        collector.scan(package, versions)

    advisories: list[Advisory] = []
    try:
        for members in _group(collector.claims):
            advisory = _advisory(members, tuple(released))
            if advisory is None:
                continue
            advisories.append(advisory)
            if len(advisory.sources) == 1:
                warn(
                    f"{advisory.vulnerability.id} is reported by "
                    f"{advisory.sources[0]} only"
                )
        advisories.sort(key=lambda advisory: advisory.vulnerability.id)
        if collector.dropped_references:
            warn(
                f"dropped {collector.dropped_references} reference(s) "
                "that are not usable http(s) URLs"
            )
        return AffectedList(
            generated_at=datetime.now(UTC),
            sources=("osv", "ghsa"),
            packages=tuple(
                ScannedPackage(package=package, released_versions=len(versions))
                for package, versions in released.items()
            ),
            advisories=tuple(advisories),
        )
    except ValidationError as exc:
        raise IngestError(f"merged advisories are invalid: {_describe(exc)}") from exc


def released_versions(coordinates: str, fetch: Fetch) -> tuple[str, ...]:
    """Versions that Maven Central lists. A 404 means the coordinates are wrong."""
    group, artifact = coordinates.split(":")
    url = MAVEN_METADATA_URL.format(group=group.replace(".", "/"), artifact=artifact)
    body = fetch(url, None).body
    try:
        versions = parse_metadata(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise IngestError(f"{url}: {exc}") from exc
    for version in versions:
        _version(version, url)
    return tuple(dict.fromkeys(versions))


class _Collector:
    """Fetches and interprets OSV and GHSA records, one tracked package at a time."""

    def __init__(self, fetch: Fetch) -> None:
        self._fetch = fetch
        self.claims: list[_Claim] = []
        self.dropped_references = 0

    def scan(self, package: str, released: tuple[str, ...]) -> None:
        for record in self._osv_records(package):
            if record.get("withdrawn"):
                continue
            try:
                claim = self._osv_claim(record, package, released)
            except ValueError as exc:
                raise IngestError(f"OSV record for {package}: {exc}") from exc
            if claim is not None:
                self.claims.append(claim)
        for record in self._ghsa_records(package):
            if record.get("withdrawn_at") is not None:
                continue
            try:
                claim = self._ghsa_claim(record, package, released)
            except ValueError as exc:
                raise IngestError(f"GHSA record for {package}: {exc}") from exc
            if claim is not None:
                self.claims.append(claim)

    def _osv_records(self, package: str) -> list[Mapping[str, Any]]:
        records: list[Mapping[str, Any]] = []
        token: str | None = None
        seen: set[str] = set()
        while True:
            query: dict[str, Any] = {"package": {"name": package, "ecosystem": "Maven"}}
            if token is not None:
                query["page_token"] = token
            response = self._fetch(OSV_QUERY_URL, json.dumps(query).encode())
            page = _as_object(_parse_json(response.body, "OSV"), "OSV page")
            records.extend(
                _as_object(record, "OSV record")
                for record in _as_list(page.get("vulns", []), "OSV vulns")
            )
            next_token = page.get("next_page_token")
            if not next_token:
                return records
            if not isinstance(next_token, str):
                raise IngestError("OSV page token has an unexpected shape")
            if next_token in seen:
                raise IngestError("OSV repeated a page token")
            seen.add(next_token)
            token = next_token

    def _ghsa_records(self, package: str) -> list[Mapping[str, Any]]:
        query = urllib.parse.urlencode(
            {"ecosystem": "maven", "affects": package, "per_page": 100}
        )
        url: str | None = f"{GHSA_URL}?{query}"
        records: list[Mapping[str, Any]] = []
        seen: set[str] = set()
        while url is not None:
            response = self._fetch(url, None)
            page = _as_list(_parse_json(response.body, "GHSA"), "GHSA page")
            records.extend(_as_object(record, "GHSA record") for record in page)
            url = response.next_url
            if url is not None:
                # Only follow pagination links to the API, so the token stays there.
                if not url.startswith(GHSA_PREFIX):
                    raise IngestError("GHSA pagination link is outside api.github.com")
                if url in seen:
                    raise IngestError("GHSA repeated a pagination link")
                seen.add(url)
        return records

    def _osv_claim(
        self, record: Mapping[str, Any], package: str, released: tuple[str, ...]
    ) -> _Claim | None:
        ids = {_id(record.get("id"), "OSV")}
        ids.update(
            _id(alias, "OSV") for alias in _as_list(record.get("aliases", []), "OSV")
        )
        affected: set[str] = set()
        fixed: set[str] = set()
        for entry_value in _as_list(record.get("affected", []), "OSV affected"):
            entry = _as_object(entry_value, "OSV affected entry")
            info = _as_object(entry.get("package", {}), "OSV package")
            if info.get("ecosystem") != "Maven" or info.get("name") != package:
                continue
            for version in _as_list(entry.get("versions", []), "OSV versions"):
                affected.add(_version(version, "OSV"))
            for range_value in _as_list(entry.get("ranges", []), "OSV ranges"):
                osv_range = _as_object(range_value, "OSV range")
                if osv_range.get("type") == "GIT":
                    continue
                if osv_range.get("type") != "ECOSYSTEM":
                    raise IngestError("OSV range type is not supported")
                events = [
                    _as_object(event, "OSV event")
                    for event in _as_list(osv_range.get("events", []), "OSV events")
                ]
                for event in events:
                    for kind, value in event.items():
                        version = _version(value, "OSV")
                        if kind == "fixed":
                            fixed.add(version)
                affected.update(v for v in released if in_osv_range(v, events))
        if not affected:
            return None
        return _Claim(
            source="osv",
            package=package,
            ids=frozenset(ids),
            references=self._references(record.get("references", []), "OSV"),
            affected=frozenset(affected),
            fixed=frozenset(fixed),
        )

    def _ghsa_claim(
        self, record: Mapping[str, Any], package: str, released: tuple[str, ...]
    ) -> _Claim | None:
        severity = _ghsa_severity(record.get("severity"))
        ids = {_id(record.get("ghsa_id"), "GHSA")}
        if record.get("cve_id") is not None:
            ids.add(_id(record.get("cve_id"), "GHSA"))
        for identifier in _as_list(record.get("identifiers", []), "GHSA identifiers"):
            value = _as_object(identifier, "GHSA identifier").get("value")
            ids.add(_id(value, "GHSA"))
        affected: set[str] = set()
        fixed: set[str] = set()
        for vulnerability in _as_list(
            record.get("vulnerabilities", []), "GHSA vulnerabilities"
        ):
            entry = _as_object(vulnerability, "GHSA vulnerability")
            info = _as_object(entry.get("package", {}), "GHSA package")
            if str(info.get("ecosystem", "")).lower() != "maven":
                continue
            if info.get("name") != package:
                continue
            text = entry.get("vulnerable_version_range")
            if not isinstance(text, str):
                raise IngestError("GHSA version range has an unexpected shape")
            affected.update(v for v in released if in_ghsa_range(v, text))
            patched = entry.get("first_patched_version")
            if patched is not None:
                fixed.add(_version(patched, "GHSA"))
        if not affected:
            return None
        return _Claim(
            source="ghsa",
            package=package,
            ids=frozenset(ids),
            references=self._references(record.get("references", []), "GHSA"),
            affected=frozenset(affected),
            fixed=frozenset(fixed),
            severity=severity,
        )

    def _references(self, items: object, source: str) -> tuple[str, ...]:
        """Keep reference URLs of any type. Drop anything that is not http(s)."""
        kept: set[str] = set()
        for item in _as_list(items, f"{source} references"):
            url = item.get("url") if isinstance(item, dict) else item
            if isinstance(url, str) and _is_http_url(url):
                kept.add(url)
            else:
                self.dropped_references += 1
        return tuple(sorted(kept))


def _is_http_url(url: str) -> bool:
    """Whether pydantic accepts url as an HttpUrl, the type the output model uses."""
    try:
        HTTP_URL.validate_python(url)
    except ValidationError:
        return False
    return True


def _group(claims: Sequence[_Claim]) -> list[list[_Claim]]:
    """Group claims whose ID sets overlap, transitively (union-find over IDs)."""
    parent: dict[str, str] = {}

    def find(identifier: str) -> str:
        while parent[identifier] != identifier:
            parent[identifier] = parent[parent[identifier]]
            identifier = parent[identifier]
        return identifier

    for claim in claims:
        ordered = sorted(claim.ids)
        for identifier in ordered:
            parent.setdefault(identifier, identifier)
        for other in ordered[1:]:
            parent[find(other)] = find(ordered[0])
    buckets: dict[str, list[_Claim]] = {}
    for claim in claims:
        buckets.setdefault(find(min(claim.ids)), []).append(claim)
    return list(buckets.values())


def _advisory(members: Sequence[_Claim], packages: Sequence[str]) -> Advisory | None:
    ids: set[str] = set()
    references: set[str] = set()
    sources: list[Literal["osv", "ghsa"]] = []
    severities: list[Severity] = []
    for claim in members:
        ids.update(claim.ids)
        references.update(claim.references)
        if claim.source not in sources:
            sources.append(claim.source)
        if claim.severity is not None:
            severities.append(claim.severity)
    affected: list[AffectedPackage] = []
    for package in packages:
        versions: set[str] = set()
        fixed: set[str] = set()
        for claim in members:
            if claim.package == package:
                versions.update(claim.affected)
                fixed.update(claim.fixed)
        if versions:
            affected.append(
                AffectedPackage(
                    package=package,
                    versions=_sorted_versions(versions),
                    fixed_versions=_sorted_versions(fixed),
                )
            )
    if not affected:
        return None
    canonical = _canonical(ids)
    return Advisory(
        vulnerability=Vulnerability(
            id=canonical, aliases=tuple(sorted(ids - {canonical}))
        ),
        sources=tuple(sources),
        severity=max(severities, key=SEVERITY_ORDER.index) if severities else None,
        references=tuple(sorted(references)),
        affected=tuple(affected),
    )


def _canonical(ids: Iterable[str]) -> str:
    """The lowest CVE by (year, number), else the lowest GHSA ID, else the lowest ID."""
    values = list(ids)
    cves = [identifier for identifier in values if identifier.startswith("CVE-")]
    if cves:
        return min(cves, key=_cve_order)
    ghsas = [identifier for identifier in values if identifier.startswith("GHSA-")]
    if ghsas:
        return min(ghsas)
    return min(values)


def _cve_order(identifier: str) -> tuple[int, int]:
    _, year, number = identifier.split("-")
    return int(year), int(number)


def _sorted_versions(versions: Iterable[str]) -> tuple[str, ...]:
    def compare(a: str, b: str) -> int:
        # Equal-ordering versions such as "1.0" and "1" are still ordered by text.
        return compare_versions(a, b) or (a > b) - (a < b)

    return tuple(sorted(versions, key=cmp_to_key(compare)))


def _parse_json(body: bytes, source: str) -> Any:
    try:
        return json.loads(body)
    except ValueError as exc:
        raise IngestError(f"{source} returned malformed JSON") from exc


def _as_object(value: object, what: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise IngestError(f"{what} has an unexpected shape")
    return value


def _as_list(value: object, what: str) -> list[Any]:
    if not isinstance(value, list):
        raise IngestError(f"{what} has an unexpected shape")
    return value


def _ghsa_severity(value: object) -> Severity | None:
    """Map a GHSA severity to Severity. unknown or missing means no severity."""
    if value is None or value == "unknown":
        return None
    for severity in SEVERITY_ORDER:
        if value == severity:
            return severity
    # The message does not echo the value, for the same reason as _id.
    raise IngestError("GHSA advisory has an unexpected severity")


def _id(value: object, source: str) -> str:
    if isinstance(value, str):
        if value.startswith("CVE-"):
            pattern = CVE_PATTERN
        elif value.startswith("GHSA-"):
            pattern = GHSA_PATTERN
        else:
            pattern = OTHER_ID_PATTERN
        if pattern.fullmatch(value):
            return value
    # The message does not echo the value: upstream text is data, not output.
    raise IngestError(f"{source} advisory has an unexpected ID")


def _version(value: object, source: str) -> str:
    if not isinstance(value, str) or not VERSION_RE.fullmatch(value):
        raise IngestError(f"{source} has an unexpected version string")
    return value


def _describe(exc: ValidationError) -> str:
    """Name each problem by location and message, never by the input value."""
    return "; ".join(
        f"{'.'.join(str(part) for part in error['loc']) or 'value'}: {error['msg']}"
        for error in exc.errors(include_input=False)
    )
