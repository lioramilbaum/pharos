import json
import re
from datetime import datetime
from typing import Any

from conftest import RELEASE_SPEC_PATH

from pharos.models import ReleaseSpec
from pharos.toolchain import load_release_spec
from pharos.vex import release_vex

JAR_SHA256 = "ab" * 32
PACKAGE = "pkg:maven/org.springframework/spring-context@5.3.39.1-pharos"
PRODUCT = {
    "@id": PACKAGE,
    "identifiers": {"purl": PACKAGE},
    "hashes": {"sha-256": JAR_SHA256},
}


def _spec(**updates: Any) -> ReleaseSpec:
    data = load_release_spec(RELEASE_SPEC_PATH).model_dump()
    data["vex"] = {
        "reviewed_at": "2027-01-02T05:04:05+02:00",
        "fixed": [{"id": "CVE-2000-1", "aliases": ["GHSA-aaaa-bbbb-cccc"]}],
        "affected": [{"id": "CVE-2000-2", "action": "Do this instead."}],
    } | updates
    return ReleaseSpec.model_validate(data)


def _vex(spec: ReleaseSpec, jar_sha256: str = JAR_SHA256) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(release_vex(spec, jar_sha256))
    return data


def test_vex_gives_each_vulnerability_its_status() -> None:
    assert _vex(_spec())["statements"] == [
        {
            "vulnerability": {
                "name": "CVE-2000-1",
                "aliases": ["GHSA-aaaa-bbbb-cccc"],
            },
            "products": [PRODUCT],
            "status": "fixed",
        },
        {
            "vulnerability": {"name": "CVE-2000-2"},
            "products": [PRODUCT],
            "status": "affected",
            "action_statement": "Do this instead.",
        },
    ]


def test_vex_names_its_format_author_and_review_time() -> None:
    vex = _vex(_spec())

    assert vex["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert (vex["author"], vex["version"]) == ("Pharos", 1)
    assert vex["timestamp"] == "2027-01-02T03:04:05Z"


def test_vex_of_equal_builds_is_equal() -> None:
    assert release_vex(_spec(), JAR_SHA256) == release_vex(_spec(), JAR_SHA256)


def test_vex_id_follows_the_content() -> None:
    vex_id = _vex(_spec())["@id"]

    assert re.fullmatch(r"urn:uuid:[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", vex_id)
    assert _vex(_spec(), "cd" * 32)["@id"] != vex_id
    assert _vex(_spec(affected=[]))["@id"] != vex_id


def test_committed_release_says_what_it_fixes_and_what_it_does_not() -> None:
    vex = _vex(load_release_spec(RELEASE_SPEC_PATH))

    statuses = {s["vulnerability"]["name"]: s["status"] for s in vex["statements"]}
    # The last two are in the same package, and 5.3.39.1-pharos has no fix for them.
    assert statuses == {
        "CVE-2024-38820": "fixed",
        "CVE-2025-22233": "affected",
        "CVE-2026-123897": "affected",
    }
    assert datetime.fromisoformat(vex["timestamp"]).tzinfo is not None
