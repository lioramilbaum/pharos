"""How the real Maven and Gradle treat Pharos versions (#3).

The tests use a small repository on disk and no network. They are skipped when the tool
is not installed.
"""

import itertools
import shutil
import subprocess
from pathlib import Path

import pytest

PROJECT = Path(__file__).parent / "version_order"
# From the lowest to the highest.
VERSIONS = [
    "5.3.38",
    "5.3.39",
    "5.3.39.1-pharos",
    "5.3.39.2-pharos",
    "5.3.39.10-pharos",
    "5.3.40",
    "5.4.0",
]
POM = """\
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.example</groupId>
  <artifactId>{artifact}</artifactId>
  <version>{version}</version>
  <packaging>{packaging}</packaging>
  {extra}
</project>
"""
MANAGED = """\
<dependencyManagement><dependencies><dependency>
    <groupId>org.example</groupId><artifactId>lib</artifactId><version>5.3.39</version>
  </dependency></dependencies></dependencyManagement>"""
METADATA = """\
<metadata><groupId>org.example</groupId><artifactId>lib</artifactId>
<versioning><release>5.4.0</release><versions>{versions}</versions></versioning></metadata>
"""


def _write_pom(root: Path, artifact: str, version: str, extra: str = "") -> None:
    directory = root / "org/example" / artifact / version
    directory.mkdir(parents=True)
    pom = POM.format(
        artifact=artifact,
        version=version,
        packaging="pom" if extra else "jar",
        extra=extra,
    )
    (directory / f"{artifact}-{version}.pom").write_text(pom, encoding="utf-8")


def _run(command: list[str], cwd: Path) -> dict[str, str]:
    """Run the command and return its "case -> result" lines, and the others as keys."""
    result = subprocess.run(
        command, cwd=cwd, capture_output=True, text=True, timeout=300, check=False
    )
    assert result.returncode == 0, result.stdout + result.stderr
    lines = [line.partition(" -> ") for line in result.stdout.splitlines() if line]
    return {case: selected for case, _, selected in lines}


def test_maven_orders_pharos_versions(tmp_path: Path) -> None:
    maven, java = shutil.which("mvn"), shutil.which("java")
    if maven is None or java is None:
        pytest.skip("Maven or Java is not installed")
    libraries = Path(maven).resolve().parents[1] / "lib"
    if not list(libraries.glob("maven-artifact-*.jar")):
        pytest.skip(f"Maven's own libraries are not in {libraries}")
    program = str(PROJECT / "Order.java")

    results = _run([java, "-cp", f"{libraries}/*", program, *VERSIONS], tmp_path)

    order = itertools.pairwise(VERSIONS)
    assert results == {
        **{f"{low} < {high}": "" for low, high in order},
        "[5.3.39]": "5.3.39",
        # A range that ends at 5.3.39 keeps the vulnerable version.
        "[5.3,5.3.39]": "5.3.39",
        "[5.3.39,5.3.40)": "5.3.39.10-pharos",
        "[5.3.39.1-pharos,5.3.40)": "5.3.39.10-pharos",
        "[5.3,5.4)": "5.3.40",
    }


def test_gradle_selects_pharos_versions(tmp_path: Path) -> None:
    gradle = shutil.which("gradle")
    if gradle is None:
        pytest.skip("Gradle is not installed")
    repository = tmp_path / "repository"
    for version in VERSIONS:
        _write_pom(repository, "lib", version)
    _write_pom(repository, "bom", "5.3.39", MANAGED)
    versions = "".join(f"<version>{version}</version>" for version in VERSIONS)
    metadata = repository / "org/example/lib/maven-metadata.xml"
    metadata.write_text(METADATA.format(versions=versions), encoding="utf-8")
    project = tmp_path / "project"
    shutil.copytree(PROJECT, project)
    command = [gradle, "--offline", "--no-daemon", "--quiet", "order"]
    command += [f"-Prepository={repository}", "--gradle-user-home", str(tmp_path / "g")]

    results = _run(command, project)

    assert results == {
        "5.3.39 and 5.3.39.1-pharos": "5.3.39.1-pharos",
        "5.3.39.1-pharos and 5.3.39.2-pharos": "5.3.39.2-pharos",
        "5.3.39.10-pharos and 5.3.39.2-pharos": "5.3.39.10-pharos",
        "5.3.39.10-pharos and 5.3.40": "5.3.40",
        "[5.3.39]": "5.3.39",
        "[5.3.39,5.3.40)": "5.3.39.10-pharos",
        "5.3.39.+": "5.3.39.10-pharos",
        "5.3.+": "5.3.40",
        "latest.release": "5.4.0",
        "strictly 5.3.39 and 5.3.39.1-pharos": "fails",
        "platform 5.3.39 and 5.3.39.1-pharos": "5.3.39.1-pharos",
        # Gradle gives no error here, so the site warns about it.
        "enforcedPlatform 5.3.39 and 5.3.39.1-pharos": "5.3.39",
    }
