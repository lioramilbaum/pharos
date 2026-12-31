"""The public Maven repository, as a directory of static files (#14). No network.

build_site() takes the files of one release, checks them against the reviewed list of
their SHA-256, and lays them out as a Maven repository. The list is committed before the
release, so a published version can only ever have the reviewed bytes.
"""

import hashlib
import re
import shutil
import zipfile
from collections.abc import Mapping
from pathlib import Path
from xml.etree import ElementTree

from pydantic import ValidationError

from pharos.models import BuildRecord
from pharos.release import RECORD_NAME

ATTESTATIONS_NAME = "attestations.jsonl"
# What Maven and Gradle look for beside a file.
CHECKSUMS = ("md5", "sha1", "sha256", "sha512")
# In the main jar, as upstream ships them. The site also has them as separate files.
LEGAL_ENTRIES = ("META-INF/license.txt", "META-INF/notice.txt")
DECLARATION = '<?xml version="1.0" encoding="UTF-8"?>'
CHECKSUM_LINE = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9_][A-Za-z0-9._+\-]*)")


class SiteError(Exception):
    """The site cannot be made from these files."""


def read_checksums(text: str) -> dict[str, str]:
    """Read the reviewed list, which has the format of sha256sum, by file name."""
    checksums: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), start=1):
        match = CHECKSUM_LINE.fullmatch(line)
        if match is None:
            raise SiteError(f"line {number} of the checksum list is not valid")
        digest, name = match.groups()
        if name in checksums:
            raise SiteError(f"the checksum list has {name} twice")
        checksums[name] = digest
    return checksums


def build_site(
    release_dir: Path,
    attestations: Path,
    checksums: Mapping[str, str],
    page: Path,
    output_dir: Path,
) -> Path:
    """Write the site and return the directory of the version in it."""
    files = {path.name: path.read_bytes() for path in sorted(release_dir.iterdir())}
    _check_files(files, checksums)
    record = _read_record(files)
    group, _, artifact = record.package.partition(":")
    signatures = attestations.read_bytes()
    if not signatures.strip():
        raise SiteError(f"{attestations} is empty")
    if output_dir.exists() and any(output_dir.iterdir()):
        raise SiteError(f"{output_dir} is not empty")

    package_dir = output_dir.joinpath(*group.split("."), artifact)
    version_dir = package_dir / record.version
    version_dir.mkdir(parents=True)
    for name, content in files.items():
        _write_with_checksums(version_dir / name, content)
    for name, content in _legal_files(version_dir, artifact, record.version).items():
        (version_dir / name).write_bytes(content)
    (version_dir / ATTESTATIONS_NAME).write_bytes(signatures)
    _write_with_checksums(
        package_dir / "maven-metadata.xml",
        _maven_metadata(group, artifact, record.version),
    )
    shutil.copyfile(page, output_dir / "index.html")
    return version_dir


def _check_files(files: Mapping[str, bytes], checksums: Mapping[str, str]) -> None:
    found = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
    problems = [
        *(f"{name} is missing" for name in sorted(checksums.keys() - found.keys())),
        *(f"{name} is not listed" for name in sorted(found.keys() - checksums.keys())),
        *(
            f"{name} has the SHA-256 {found[name]}, not {checksums[name]}"
            for name in sorted(found.keys() & checksums.keys())
            if found[name] != checksums[name]
        ),
    ]
    if problems:
        raise SiteError(
            "the files are not the reviewed ones:\n  " + "\n  ".join(problems)
        )


def _read_record(files: Mapping[str, bytes]) -> BuildRecord:
    if RECORD_NAME not in files:
        raise SiteError(f"the release has no {RECORD_NAME}")
    try:
        record = BuildRecord.model_validate_json(files[RECORD_NAME])
    except ValidationError as exc:
        raise SiteError(f"{RECORD_NAME} is not valid: {exc}") from exc
    if set(record.outputs) != files.keys() - {RECORD_NAME}:
        raise SiteError(f"{RECORD_NAME} does not name the files of the release")
    return record


def _legal_files(version_dir: Path, artifact: str, version: str) -> dict[str, bytes]:
    jar = version_dir / f"{artifact}-{version}.jar"
    try:
        with zipfile.ZipFile(jar) as archive:
            return {Path(name).name: archive.read(name) for name in LEGAL_ENTRIES}
    except (OSError, KeyError, zipfile.BadZipFile) as exc:
        raise SiteError(f"cannot read the license files of {jar.name}: {exc}") from exc


def _maven_metadata(group: str, artifact: str, version: str) -> bytes:
    # No lastUpdated, which is optional: the same release gives the same bytes.
    root = ElementTree.Element("metadata")
    ElementTree.SubElement(root, "groupId").text = group
    ElementTree.SubElement(root, "artifactId").text = artifact
    versioning = ElementTree.SubElement(root, "versioning")
    ElementTree.SubElement(versioning, "latest").text = version
    ElementTree.SubElement(versioning, "release").text = version
    versions = ElementTree.SubElement(versioning, "versions")
    ElementTree.SubElement(versions, "version").text = version
    ElementTree.indent(root)
    return f"{DECLARATION}\n{ElementTree.tostring(root, encoding='unicode')}\n".encode()


def _write_with_checksums(path: Path, content: bytes) -> None:
    path.write_bytes(content)
    for algorithm in CHECKSUMS:
        digest = hashlib.new(algorithm, content, usedforsecurity=False).hexdigest()
        Path(f"{path}.{algorithm}").write_text(digest, encoding="ascii")
