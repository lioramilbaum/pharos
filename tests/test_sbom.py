import json
import re
from typing import Any

import pytest
from conftest import RELEASE_SPEC_PATH

from pharos.models import ReleaseSpec
from pharos.sbom import release_sbom
from pharos.toolchain import load_release_spec

JAR_SHA256 = "ab" * 32
PACKAGE = "pkg:maven/org.springframework/spring-context@5.3.39.1-pharos"
CORE = "pkg:maven/org.springframework/spring-core@5.3.39"
OTHER = "pkg:maven/org.example/other-lib@2.0%2Bbuild"
POM = """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <!-- a comment -->
  <groupId>org.springframework</groupId>
  <artifactId>spring-context</artifactId>
  <version>5.3.39.1-pharos</version>
  <licenses>
    <license>
      <name>Apache License, Version 2.0</name>
      <url>https://www.apache.org/licenses/LICENSE-2.0</url>
      <distribution>repo</distribution>
    </license>
  </licenses>
  <dependencies>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-core</artifactId>
      <version>5.3.39</version>
      <scope>compile</scope>
    </dependency>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>other-lib</artifactId>
      <version>2.0+build</version>
      <scope>runtime</scope>
    </dependency>
  </dependencies>
</project>
"""


def _spec() -> ReleaseSpec:
    return load_release_spec(RELEASE_SPEC_PATH)


def _sbom(pom: str = POM, jar_sha256: str = JAR_SHA256) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(release_sbom(_spec(), pom.encode(), jar_sha256))
    return data


def test_sbom_describes_the_package() -> None:
    sbom = _sbom()

    assert (sbom["bomFormat"], sbom["specVersion"]) == ("CycloneDX", "1.6")
    assert sbom["metadata"]["component"] == {
        "type": "library",
        "bom-ref": PACKAGE,
        "group": "org.springframework",
        "name": "spring-context",
        "version": "5.3.39.1-pharos",
        "purl": PACKAGE,
        "hashes": [{"alg": "SHA-256", "content": JAR_SHA256}],
        "licenses": [
            {
                "license": {
                    "name": "Apache License, Version 2.0",
                    "url": "https://www.apache.org/licenses/LICENSE-2.0",
                }
            }
        ],
    }


def test_sbom_lists_the_direct_dependencies() -> None:
    sbom = _sbom()

    assert [component["purl"] for component in sbom["components"]] == [OTHER, CORE]
    assert sbom["components"][1] == {
        "type": "library",
        "bom-ref": CORE,
        "group": "org.springframework",
        "name": "spring-core",
        "version": "5.3.39",
        "purl": CORE,
    }
    assert sbom["dependencies"] == [{"ref": PACKAGE, "dependsOn": [OTHER, CORE]}]
    # Nothing is claimed about the dependencies of the dependencies.
    assert sbom["compositions"] == [
        {"aggregate": "unknown", "dependencies": [OTHER, CORE]}
    ]


def test_sbom_of_equal_builds_is_equal() -> None:
    first = release_sbom(_spec(), POM.encode(), JAR_SHA256)

    assert release_sbom(_spec(), POM.encode(), JAR_SHA256) == first
    assert "timestamp" not in json.loads(first)["metadata"]


def test_serial_number_follows_the_content() -> None:
    serial = _sbom()["serialNumber"]

    assert re.fullmatch(r"urn:uuid:[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", serial)
    assert _sbom(jar_sha256="cd" * 32)["serialNumber"] != serial
    assert _sbom(POM.replace("2.0+build", "2.1"))["serialNumber"] != serial


def test_dependency_without_a_scope_is_listed() -> None:
    sbom = _sbom(POM.replace("      <scope>compile</scope>\n", ""))

    assert CORE in [component["purl"] for component in sbom["components"]]


def test_pom_without_dependencies_gives_an_empty_list() -> None:
    start, end = POM.index("  <dependencies>"), POM.index("</project>")
    sbom = _sbom(POM[:start] + POM[end:])

    assert sbom["components"] == []
    assert sbom["dependencies"] == [{"ref": PACKAGE, "dependsOn": []}]


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("</project>", "", "not valid XML"),
        ("5.3.39.1-pharos", "5.3.39", "not of this release"),
        ("  <licenses>", "  <parent/>\n  <licenses>", "has a parent"),
        ("      <version>5.3.39</version>\n", "", "no plain version for .*spring-core"),
        ("<version>5.3.39</version>", "<version>${v}</version>", "no plain version"),
        ("<version>5.3.39</version>", "<version>[5,6)</version>", "no plain version"),
        ("spring-core", "${name}", "no plain groupId and artifactId"),
        ("<scope>compile", "<scope>test", "scope 'test' for .*spring-core"),
        (
            "<scope>compile</scope>",
            "<type>pom</type>",
            r"gives \['type'\] for .*spring-core",
        ),
        (
            "<scope>compile</scope>",
            "<version>1</version>",
            "gives <version> more than once",
        ),
        (
            "<groupId>org.example</groupId>\n      <artifactId>other-lib</artifactId>\n"
            "      <version>2.0+build",
            "<groupId>org.springframework</groupId>\n"
            "      <artifactId>spring-core</artifactId>\n      <version>5.3.39",
            "names a dependency more than once",
        ),
        ("<name>Apache License, Version 2.0</name>", "", "license without a name"),
    ],
)
def test_pom_that_would_make_the_list_wrong_is_refused(
    old: str, new: str, message: str
) -> None:
    assert old in POM

    with pytest.raises(ValueError, match=message):
        _sbom(POM.replace(old, new))
