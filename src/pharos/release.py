"""Checks for the release build (#12). No Docker and no network.

release_init_script() is the Gradle init script that makes the build reproducible and
sets the Pharos version. check_release_jar() limits how the built jar may differ from
the published one, and check_release_pom(), check_release_module(), check_sources_jar()
and check_javadoc_jar() do the same for the other files. verification_metadata() makes
Gradle refuse a dependency that is not pinned, dependency_hashes() records what Gradle
downloaded, and check_dependencies() compares that with the pins. compare_builds()
compares the output directories of two builds.
"""

import hashlib
import os
import re
from collections.abc import Mapping, Sequence
from itertools import zip_longest
from pathlib import Path
from xml.etree import ElementTree

from pharos.models import (
    ArtifactComparison,
    BuildRecord,
    EntryDifference,
    ExpectedDifference,
    ReleaseSpec,
)

RECORD_NAME = "build-record.json"
# Where Gradle keeps the downloaded files, inside its home directory.
DEPENDENCY_FILES = "caches/modules-2/files-2.1"
# Where Gradle reads the checksums from, inside the source tree. The path is fixed.
VERIFICATION_FILE = "gradle/verification-metadata.xml"

# Groovy has its own $ and braces, so the values replace markers instead of being
# formatted in. The version is set on one project only: gradle.properties holds it for
# every module, and the POM must keep asking for the upstream versions of the others.
# It is set in projectsLoaded, because in beforeProject the manifest and the notice
# still had the upstream version.
# The javadoc sources are sorted because javadoc keeps their order for entries with
# equal names, and the file system's order, which Gradle passes on, differs between
# hosts.
_INIT_SCRIPT = r"""gradle.projectsLoaded { it.rootProject.project("@PROJECT@").version = "@VERSION@" }
allprojects {
    tasks.withType(AbstractArchiveTask).configureEach {
        preserveFileTimestamps = false
        reproducibleFileOrder = true
    }
    tasks.withType(Javadoc).configureEach { options.noTimestamp = true }
}
gradle.projectsEvaluated {
    rootProject.project("@PROJECT@").tasks.named("jar").configure {
        eachFile { d ->
            if (d.path == "META-INF/notice.txt") {
                d.filter { String l -> l.replaceAll('2002-(\\d{4}|\\$\\{copyright\\})', '2002-@YEAR@') }
            }
        }
    }
    rootProject.project("@PROJECT@").tasks.withType(Javadoc).configureEach { t ->
        t.source = t.project.files(t.source.files.sort { it.path })
    }
}
"""  # noqa: E501


def release_init_script(spec: ReleaseSpec) -> str:
    """The init script, passed with -I in both phases. The source is not changed."""
    return (
        _INIT_SCRIPT.replace("@PROJECT@", spec.project)
        .replace("@VERSION@", spec.version)
        .replace("@YEAR@", str(spec.copyright_year))
    )


def expected_version_differences(spec: ReleaseSpec) -> tuple[ExpectedDifference, ...]:
    """Allow only the Pharos suffix, after the base version, in version-only entries."""
    suffix = spec.version.removeprefix(spec.base_version)
    pattern = f"(?<={re.escape(spec.base_version)}){re.escape(suffix)}"
    return tuple(
        ExpectedDifference(
            path=path, pattern=pattern, reason="Only the version text differs."
        )
        for path in spec.version_only_entries
    )


def check_release_jar(spec: ReleaseSpec, comparison: ArtifactComparison) -> None:
    """Raise ValueError unless exactly the listed entries differ, in the allowed way.

    A changed entry must have the content that was reviewed, by its pinned SHA-256. A
    listed entry that does not differ is an error too: the jar then lacks the fix, or
    was not built with the Pharos version.
    """
    _refuse([d for d in comparison.differences if not d.expected])
    listed = [*spec.version_only_entries]
    listed += [entry.path for entry in spec.changed_entries]
    _require_differences(listed, comparison)


def check_sources_jar(spec: ReleaseSpec, comparison: ArtifactComparison) -> None:
    """Raise ValueError unless exactly the changed sources differ, as reviewed."""
    _refuse([d for d in comparison.differences if not d.expected])
    _require_differences([entry.path for entry in spec.changed_sources], comparison)


def check_javadoc_jar(comparison: ArtifactComparison) -> None:
    """Raise ValueError unless the entries are the published ones, except in HTML pages.

    The pages must have the published names, but their content is not checked: the build
    has no network, so it leaves out the links to external documentation.
    """
    _refuse(
        [
            d
            for d in comparison.differences
            if d.kind != "content" or not d.path.endswith(".html")
        ]
    )


def _refuse(unexpected: Sequence[EntryDifference]) -> None:
    if unexpected:
        names = [f"{d.path} ({d.reason})" if d.reason else d.path for d in unexpected]
        raise ValueError(f"unexpected differences in {', '.join(names)}")


def _require_differences(listed: Sequence[str], comparison: ArtifactComparison) -> None:
    differing = {difference.path for difference in comparison.differences}
    same = [path for path in listed if path not in differing]
    if same:
        raise ValueError(f"entries that must differ do not differ: {', '.join(same)}")


def check_release_pom(spec: ReleaseSpec, built: bytes, published: bytes) -> None:
    """Raise ValueError unless only the project's own version differs.

    The versions of the dependencies must stay the upstream ones.
    """
    artifact = spec.package.partition(":")[2]
    own = f"<artifactId>{artifact}</artifactId>\n  <version>{{}}</version>\n"
    _require_text(built, _with_own_version(spec, published, own))


def check_release_module(
    spec: ReleaseSpec,
    built: bytes,
    published: bytes,
    *,
    built_jar: bytes,
    published_jar: bytes,
) -> None:
    """Raise ValueError unless only the version and the main jar's details differ.

    The name, size and hashes in the module file must be those of the built main jar.
    """
    artifact = spec.package.partition(":")[2]
    own = f'"module": "{artifact}",\n    "version": "{{}}"'
    expected = _with_own_version(spec, published, own)
    name = f"{artifact}-{spec.base_version}.jar"
    if f'"name": "{name}"'.encode() not in expected:
        raise ValueError(f"the published file does not name {name}")
    before = _jar_details(name, published_jar)
    for old, new in zip(before, _jar_details(spec.jar_name, built_jar), strict=True):
        expected = expected.replace(old, new)
    _require_text(built, expected)


def _with_own_version(spec: ReleaseSpec, published: bytes, own: str) -> bytes:
    """The published text with the Pharos version in the one place own describes."""
    before = own.format(spec.base_version).encode()
    if published.count(before) != 1:
        raise ValueError("the published file does not give its own version once")
    return published.replace(before, own.format(spec.version).encode())


def _jar_details(name: str, jar: bytes) -> list[bytes]:
    """What Gradle writes about a jar in a module file, one item for each line."""
    lines = [f'"name": "{name}"', f'"url": "{name}"', f'"size": {len(jar)},']
    for algorithm in ("sha512", "sha256", "sha1", "md5"):
        lines.append(f'"{algorithm}": "{hashlib.new(algorithm, jar).hexdigest()}"')
    return [line.encode() for line in lines]


def _require_text(built: bytes, expected: bytes) -> None:
    if built == expected:
        return
    lines = zip_longest(built.splitlines(), expected.splitlines())
    for number, (found, wanted) in enumerate(lines, start=1):
        if found != wanted:
            raise ValueError(
                f"unexpected difference in line {number}: found {_shown(found)}, "
                f"expected {_shown(wanted)}"
            )
    raise ValueError("the line endings differ")


def _shown(line: bytes | None) -> str:
    if line is None:
        return "no line"
    return repr(line.decode("utf-8", errors="replace").strip()[:200])


def _sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _unlisted(error: OSError) -> None:
    # os.walk skips a directory it cannot list, which would leave its files unrecorded.
    # A missing cache is not one of these: it is reported as having no files.
    if isinstance(error, FileNotFoundError):
        return
    raise ValueError(f"cannot list {error.filename}: {error.strerror}") from error


def dependency_hashes(gradle_home: Path) -> dict[str, str]:
    """The SHA-256 of every dependency file in the Gradle cache, by relative path.

    Upstream code can write to the cache, so a symlink is refused rather than followed.
    An empty result is refused too, so that two builds cannot agree on nothing.
    """
    root = gradle_home / DEPENDENCY_FILES
    if root.resolve() != gradle_home.resolve() / DEPENDENCY_FILES:
        raise ValueError(f"{root} is reached through a symlink")
    hashes: dict[str, str] = {}
    for directory, directories, files in os.walk(root, onerror=_unlisted):
        for name in [*directories, *files]:
            path = Path(directory) / name
            if path.is_symlink():
                raise ValueError(f"{path} is a symlink")
        for name in files:
            path = Path(directory) / name
            if not path.is_file():
                raise ValueError(f"{path} is not a regular file")
            hashes[path.relative_to(root).as_posix()] = _sha256(path)
    if not hashes:
        raise ValueError(f"there are no dependency files in {root}")
    return dict(sorted(hashes.items()))


def verification_metadata(pins: Mapping[str, str]) -> bytes:
    """The pins as Gradle's dependency verification file.

    With it, Gradle checks each file before the build uses it, and refuses a file that
    is not listed. That includes POMs, plugins and the dependencies of buildSrc.
    """
    root = ElementTree.Element(
        "verification-metadata",
        xmlns="https://schema.gradle.org/dependency-verification",
    )
    configuration = ElementTree.SubElement(root, "configuration")
    ElementTree.SubElement(configuration, "verify-metadata").text = "true"
    ElementTree.SubElement(configuration, "verify-signatures").text = "false"
    components = ElementTree.SubElement(root, "components")
    files: dict[tuple[str, str, str], dict[str, list[str]]] = {}
    for key, digest in sorted(pins.items()):
        group, name, version, _, file = key.split("/")
        files.setdefault((group, name, version), {}).setdefault(file, []).append(digest)
    for (group, name, version), artifacts in files.items():
        component = ElementTree.SubElement(
            components, "component", group=group, name=name, version=version
        )
        for file, digests in artifacts.items():
            artifact = ElementTree.SubElement(component, "artifact", name=file)
            first = ElementTree.SubElement(artifact, "sha256", value=digests[0])
            # Two repositories can serve different files under one name.
            for other in digests[1:]:
                ElementTree.SubElement(first, "also-trust", value=other)
    ElementTree.indent(root)
    text = ElementTree.tostring(root, encoding="unicode")
    return f'<?xml version="1.0" encoding="UTF-8"?>\n{text}\n'.encode()


def check_dependencies(pins: Mapping[str, str], found: Mapping[str, str]) -> None:
    """Raise ValueError unless the downloaded files are exactly the pinned ones.

    Gradle has checked the files already, but build code can switch that check off.
    """
    lines: list[str] = []
    for name in sorted(pins.keys() | found.keys()):
        if name not in pins:
            lines.append(f"{name} is not pinned")
        elif name not in found:
            lines.append(f"{name} is pinned but was not downloaded")
        elif pins[name] != found[name]:
            lines.append(f"{name} has sha256 {found[name]}, not the pinned one")
    if lines:
        raise ValueError(
            "the dependencies differ from the pinned ones:\n  " + "\n  ".join(lines)
        )


def _regular_file(path: Path) -> bool:
    return path.is_file() and not path.is_symlink()


def _load_record(directory: Path) -> BuildRecord:
    path = directory / RECORD_NAME
    if not _regular_file(path):
        raise ValueError(f"cannot read {path}: it is missing or not a regular file")
    try:
        return BuildRecord.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"{path} is invalid: {exc}") from exc


def _check_files(
    directory: Path, record: BuildRecord
) -> tuple[list[str], dict[str, str]]:
    """Check that the directory holds exactly the recorded files, with their hashes.

    Returns the problems, and the hash of each recorded file that is there.
    """
    lines = [
        f"{path} is not in its build record"
        for path in sorted(directory.iterdir())
        if path.name != RECORD_NAME and path.name not in record.outputs
    ]
    hashes: dict[str, str] = {}
    for name, digest in sorted(record.outputs.items()):
        path = directory / name
        if not _regular_file(path):
            lines.append(f"{path} is missing or is not a regular file")
            continue
        hashes[name] = _sha256(path)
        if hashes[name] != digest:
            lines.append(f"{path} does not match its build record")
    return lines, hashes


def _differing(
    kind: str, first: Mapping[str, str], second: Mapping[str, str]
) -> list[str]:
    lines: list[str] = []
    for name in sorted(first.keys() | second.keys()):
        if name not in second:
            lines.append(f"{kind} {name} is only in the first build")
        elif name not in first:
            lines.append(f"{kind} {name} is only in the second build")
        elif first[name] != second[name]:
            lines.append(f"{kind} {name} differs")
    return lines


def compare_builds(first: Path, second: Path) -> list[str]:
    """One line for every way two build outputs differ. An empty list means identical.

    The files are hashed again, so a record is never trusted for its own outputs.
    Raises ValueError or OSError when a directory or record cannot be read.
    """
    left = _load_record(first)
    right = _load_record(second)
    left_lines, left_hashes = _check_files(first, left)
    right_lines, right_hashes = _check_files(second, right)
    lines = left_lines + right_lines
    # A recorded file that is missing is reported above, and not a second time here.
    missing = (left.outputs.keys() & right.outputs.keys()) - (
        left_hashes.keys() & right_hashes.keys()
    )
    lines += _differing(
        "output",
        {name: h for name, h in left_hashes.items() if name not in missing},
        {name: h for name, h in right_hashes.items() if name not in missing},
    )
    lines += _differing("dependency", left.dependencies, right.dependencies)
    for field in BuildRecord.model_fields:
        if field in ("outputs", "dependencies"):
            continue
        if getattr(left, field) != getattr(right, field):
            lines.append(f"build record field {field} differs")
    return lines
