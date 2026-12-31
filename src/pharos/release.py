"""Checks for the release build (#12). No Docker and no network.

release_init_script() is the Gradle init script that makes the build reproducible and
sets the Pharos version. check_release_jar() limits how the built jar may differ from
the published one. verification_metadata() makes Gradle refuse a dependency that is not
pinned, dependency_hashes() records what Gradle downloaded, and check_dependencies()
compares that with the pins. compare_builds() compares the output directories of two
builds.
"""

import hashlib
import os
import re
from collections.abc import Mapping
from pathlib import Path
from xml.etree import ElementTree

from pharos.models import (
    ArtifactComparison,
    BuildRecord,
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
    unexpected = [
        f"{d.path} ({d.reason})" if d.reason else d.path
        for d in comparison.differences
        if not d.expected
    ]
    if unexpected:
        raise ValueError(f"unexpected differences in {', '.join(unexpected)}")
    listed = [*spec.version_only_entries]
    listed += [entry.path for entry in spec.changed_entries]
    differing = {difference.path for difference in comparison.differences}
    same = [path for path in listed if path not in differing]
    if same:
        raise ValueError(f"entries that must differ do not differ: {', '.join(same)}")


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
