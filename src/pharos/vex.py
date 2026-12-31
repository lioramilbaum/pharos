"""The VEX file of a release (#13), as OpenVEX JSON.

release_vex() writes the statuses in the release spec, which a person reviewed. It
decides nothing about a vulnerability itself. The result depends only on the spec and
the main jar, so two builds of one release write the same bytes.
"""

import json
import uuid
from datetime import UTC
from typing import Any

from pharos.models import OpenVulnerability, ReleaseSpec, Vulnerability
from pharos.sbom import package_purl

CONTEXT = "https://openvex.dev/ns/v0.2.0"


def _vulnerability(vulnerability: Vulnerability) -> dict[str, Any]:
    names: dict[str, Any] = {"name": vulnerability.id}
    if vulnerability.aliases:
        names["aliases"] = list(vulnerability.aliases)
    return names


def release_vex(spec: ReleaseSpec, jar_sha256: str) -> bytes:
    """The VEX file of the release whose main jar has this SHA-256."""
    purl = package_purl(spec.package, spec.version)
    product = {
        "@id": purl,
        "identifiers": {"purl": purl},
        "hashes": {"sha-256": jar_sha256},
    }
    statements: list[dict[str, Any]] = []
    for vulnerability in (*spec.vex.fixed, *spec.vex.affected):
        statement = {
            "vulnerability": _vulnerability(vulnerability),
            "products": [product],
            "status": "fixed",
        }
        if isinstance(vulnerability, OpenVulnerability):
            statement["status"] = "affected"
            statement["action_statement"] = vulnerability.action
        statements.append(statement)

    reviewed_at = spec.vex.reviewed_at.astimezone(UTC).isoformat()
    vex: dict[str, Any] = {
        "@context": CONTEXT,
        "author": "Pharos",
        "timestamp": reviewed_at.replace("+00:00", "Z"),
        "version": 1,
        "statements": statements,
    }
    # The ID is made from the content, so that equal builds write the same one.
    document_id = uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(vex))
    vex = {"@context": CONTEXT, "@id": f"urn:uuid:{document_id}"} | vex
    return (json.dumps(vex, indent=2) + "\n").encode()
