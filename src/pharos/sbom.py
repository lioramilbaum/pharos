"""The SBOM of a release (#13), as CycloneDX JSON.

release_sbom() lists the package and the direct dependencies that its POM names. The
result depends only on the release spec, the POM and the main jar, so two builds of one
release write the same bytes: it has no timestamp, and its serial number is made from
its content. The files that only the build uses are in the build record instead.
"""

import json
import re
import uuid
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote
from xml.etree import ElementTree

from pharos.models import PACKAGE_PATTERN, VERSION_PATTERN, ReleaseSpec

SPEC_VERSION = "1.6"
# The scopes that a consumer of the package gets.
SCOPES = ("compile", "runtime")


def package_purl(package: str, version: str) -> str:
    group, _, name = package.partition(":")
    return f"pkg:maven/{group}/{name}@{quote(version, safe='')}"


def _component(package: str, version: str) -> dict[str, Any]:
    group, _, name = package.partition(":")
    purl = package_purl(package, version)
    return {
        "type": "library",
        "bom-ref": purl,
        "group": group,
        "name": name,
        "version": version,
        "purl": purl,
    }


def _texts(element: ElementTree.Element) -> dict[str, str]:
    """The text of each child of a POM element, by its name without the namespace."""
    texts: dict[str, str] = {}
    for child in element:
        name = child.tag.rpartition("}")[2]
        if name in texts:
            raise ValueError(f"the POM gives <{name}> more than once in one element")
        texts[name] = (child.text or "").strip()
    return texts


def _coordinates(texts: Mapping[str, str]) -> tuple[str, str]:
    """The package and version, which must be written out in the POM.

    A version that is missing, a property or a range would come from somewhere else.
    """
    package = f"{texts.get('groupId', '')}:{texts.get('artifactId', '')}"
    version = texts.get("version", "")
    if not re.fullmatch(PACKAGE_PATTERN, package):
        raise ValueError(f"the POM has no plain groupId and artifactId: {package!r}")
    if not re.fullmatch(VERSION_PATTERN, version):
        raise ValueError(f"the POM has no plain version for {package}: {version!r}")
    return package, version


def _dependency(element: ElementTree.Element) -> dict[str, Any]:
    texts = _texts(element)
    package, version = _coordinates(texts)
    unknown = texts.keys() - {"groupId", "artifactId", "version", "scope"}
    if unknown:
        raise ValueError(f"the POM gives {sorted(unknown)} for {package}")
    # Maven's default scope is compile.
    if texts.get("scope", "compile") not in SCOPES:
        raise ValueError(f"the POM gives scope {texts['scope']!r} for {package}")
    return _component(package, version)


def _license(element: ElementTree.Element) -> dict[str, Any]:
    texts = _texts(element)
    if not texts.get("name"):
        raise ValueError("the POM gives a license without a name")
    return {"license": {key: texts[key] for key in ("name", "url") if texts.get(key)}}


def release_sbom(spec: ReleaseSpec, pom: bytes, jar_sha256: str) -> bytes:
    """The SBOM of the release whose POM and main jar these are.

    Raises ValueError for a POM with anything that would make the list incomplete, such
    as a parent POM or a dependency without a version.
    """
    try:
        project = ElementTree.fromstring(pom)
    except ElementTree.ParseError as exc:
        raise ValueError(f"the POM is not valid XML: {exc}") from exc
    if project.find("{*}parent") is not None:
        raise ValueError("the POM has a parent, which may add dependencies")
    own = _coordinates(_texts(project))
    if own != (spec.package, spec.version):
        raise ValueError(f"the POM is of {' '.join(own)}, not of this release")

    package = _component(spec.package, spec.version)
    package["hashes"] = [{"alg": "SHA-256", "content": jar_sha256}]
    licenses = project.iterfind("{*}licenses/{*}license")
    package["licenses"] = [_license(element) for element in licenses]
    dependencies = sorted(
        map(_dependency, project.iterfind("{*}dependencies/{*}dependency")),
        key=lambda component: str(component["purl"]),
    )
    refs = [component["purl"] for component in dependencies]
    if len(set(refs)) != len(refs):
        raise ValueError("the POM names a dependency more than once")

    sbom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "version": 1,
        "metadata": {"manufacturer": {"name": "Pharos"}, "component": package},
        "components": dependencies,
        "dependencies": [{"ref": package["purl"], "dependsOn": refs}],
        # The dependencies' own dependencies are not looked up.
        "compositions": [{"aggregate": "unknown", "dependencies": refs}],
    }
    serial = uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(sbom))
    sbom["serialNumber"] = f"urn:uuid:{serial}"
    return (json.dumps(sbom, indent=2) + "\n").encode()
