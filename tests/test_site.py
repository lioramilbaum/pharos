"""The public Maven repository (#14), and the page and the projects that use it."""

import hashlib
import html
import io
import json
import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree

import pytest
from conftest import fixture_path

from pharos.cli import main
from pharos.site import SiteError, build_site, read_checksums
from pharos.toolchain import load_release_spec

ROOT = Path(__file__).resolve().parents[1]
RELEASES = ROOT / "releases" / "org.springframework" / "spring-context"
SPEC = load_release_spec(RELEASES / "5.3.39.1-pharos.yaml")
CHECKSUMS = RELEASES / "5.3.39.1-pharos.sha256"
PAGE = ROOT / "site" / "index.html"
CONSUMERS = ROOT / "tests" / "consumers"
URL = "https://pharos.lioramilbaum.com"
STEM = "spring-context-5.3.39.1-pharos"
VERSION_DIR = Path("org/springframework/spring-context/5.3.39.1-pharos")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _jar(names: tuple[str, ...] = ("license.txt", "notice.txt")) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in names:
            archive.writestr(f"META-INF/{name}", f"the {name}")
    return buffer.getvalue()


class Release:
    """The files of a small release, and the reviewed list that fits them."""

    def __init__(self, root: Path, jar: bytes | None = None) -> None:
        self.directory = root / "release"
        self.directory.mkdir()
        self.attestations = root / "signed.jsonl"
        self.attestations.write_text('{"signed": true}\n', encoding="utf-8")
        self.output = root / "public"
        outputs = {f"{STEM}.jar": jar or _jar(), f"{STEM}.pom": b"<project/>"}
        record = json.loads(fixture_path("build-record").read_text(encoding="utf-8"))
        record["package"] = SPEC.package
        record["version"] = SPEC.version
        record["outputs"] = {name: _sha256(data) for name, data in outputs.items()}
        files = {**outputs, "build-record.json": json.dumps(record).encode()}
        for name, data in files.items():
            (self.directory / name).write_bytes(data)
        self.checksums = {name: _sha256(data) for name, data in files.items()}

    def build(self) -> Path:
        return build_site(
            self.directory, self.attestations, self.checksums, PAGE, self.output
        )


def test_site_has_the_layout_of_a_maven_repository(tmp_path: Path) -> None:
    release = Release(tmp_path)

    assert release.build() == release.output / VERSION_DIR

    version_dir = release.output / VERSION_DIR
    for name, digest in release.checksums.items():
        data = (version_dir / name).read_bytes()
        assert _sha256(data) == digest
        for algorithm in ("md5", "sha1", "sha256", "sha512"):
            beside = version_dir / f"{name}.{algorithm}"
            assert beside.read_text() == hashlib.new(algorithm, data).hexdigest()
    assert (version_dir / "license.txt").read_text() == "the license.txt"
    assert (version_dir / "notice.txt").read_text() == "the notice.txt"
    signed = (version_dir / "attestations.jsonl").read_bytes()
    assert signed == release.attestations.read_bytes()
    assert (release.output / "index.html").read_bytes() == PAGE.read_bytes()


def test_metadata_lists_the_version_and_has_no_time(tmp_path: Path) -> None:
    release = Release(tmp_path)
    metadata = release.build().parent / "maven-metadata.xml"

    root = ElementTree.fromstring(metadata.read_bytes())
    assert root.findtext("groupId") == "org.springframework"
    assert root.findtext("artifactId") == "spring-context"
    assert root.findtext("versioning/release") == SPEC.version
    versions = [version.text for version in root.findall("versioning/versions/version")]
    assert versions == [SPEC.version]
    assert root.find("versioning/lastUpdated") is None
    digest = hashlib.sha1(metadata.read_bytes()).hexdigest()
    assert Path(f"{metadata}.sha1").read_text() == digest


def test_a_file_that_is_not_the_reviewed_one_is_refused(tmp_path: Path) -> None:
    release = Release(tmp_path)
    (release.directory / f"{STEM}.pom").write_bytes(b"<project />")

    with pytest.raises(SiteError, match=rf"{re.escape(STEM)}\.pom has the SHA-256"):
        release.build()
    assert not release.output.exists()


def test_a_missing_file_and_an_unlisted_file_are_refused(tmp_path: Path) -> None:
    release = Release(tmp_path)
    (release.directory / f"{STEM}.pom").rename(release.directory / ".hidden")

    with pytest.raises(SiteError) as error:
        release.build()
    assert f"{STEM}.pom is missing" in str(error.value)
    assert ".hidden is not listed" in str(error.value)


def test_a_list_that_the_build_record_does_not_match_is_refused(tmp_path: Path) -> None:
    release = Release(tmp_path)
    (release.directory / "extra.txt").write_bytes(b"extra")
    release.checksums["extra.txt"] = _sha256(b"extra")

    with pytest.raises(SiteError, match="does not name the files"):
        release.build()


def test_a_jar_without_its_license_files_is_refused(tmp_path: Path) -> None:
    release = Release(tmp_path, _jar(("license.txt",)))

    with pytest.raises(SiteError, match="cannot read the license files"):
        release.build()


def test_empty_signatures_are_refused(tmp_path: Path) -> None:
    release = Release(tmp_path)
    release.attestations.write_text("\n", encoding="utf-8")

    with pytest.raises(SiteError, match="is empty"):
        release.build()


def test_an_output_directory_with_files_is_refused(tmp_path: Path) -> None:
    release = Release(tmp_path)
    release.output.mkdir()
    (release.output / "old").write_text("old", encoding="utf-8")

    with pytest.raises(SiteError, match="is not empty"):
        release.build()


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("0" * 63 + "  a.jar\n", "line 1"),
        ("0" * 64 + "  ../a.jar\n", "line 1"),
        ("0" * 64 + "  a.jar\n\n", "line 2"),
        (("0" * 64 + "  a.jar\n") * 2, "twice"),
    ],
)
def test_a_wrong_checksum_list_is_refused(text: str, message: str) -> None:
    with pytest.raises(SiteError, match=message):
        read_checksums(text)


def test_site_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    release = Release(tmp_path)
    reviewed = tmp_path / "reviewed.sha256"
    lines = [f"{digest}  {name}\n" for name, digest in release.checksums.items()]
    reviewed.write_text("".join(lines), encoding="utf-8")
    args = ["site", "--release-dir", str(release.directory), "--page", str(PAGE)]
    args += ["--attestations", str(release.attestations)]
    args += ["--checksums", str(reviewed), "--output-dir", str(release.output)]

    assert main(args) == 0
    assert (release.output / VERSION_DIR / f"{STEM}.jar").exists()
    # The second time, the output directory is not empty.
    assert main(args) == 1
    assert "is not empty" in capsys.readouterr().err


def test_the_reviewed_list_names_every_file_of_the_release() -> None:
    names = {output.name for output in SPEC.outputs}
    names |= {SPEC.sbom_name, SPEC.vex_name, "build-record.json"}
    assert read_checksums(CHECKSUMS.read_text(encoding="utf-8")).keys() == names


def test_the_page_names_the_version_and_its_vulnerabilities() -> None:
    page = PAGE.read_text(encoding="utf-8")
    fixed, _, not_fixed = page.partition("What it does not fix")

    assert f"{SPEC.package} {SPEC.version}" in fixed
    for vulnerability in SPEC.vex.fixed:
        assert vulnerability.id in fixed
    for affected in SPEC.vex.affected:
        assert affected.id in not_fixed
        assert affected.id not in fixed


def test_the_page_says_what_the_release_workflow_tests() -> None:
    """The projects in tests/consumers/ use the text that the page has for users."""
    blocks = re.findall(
        r"<pre><code>(.*?)</code></pre>", PAGE.read_text(encoding="utf-8"), re.DOTALL
    )
    maven, gradle, _ = (" ".join(html.unescape(block).split()) for block in blocks)
    pom = " ".join((CONSUMERS / "maven/pom.xml").read_text(encoding="utf-8").split())
    build = (CONSUMERS / "gradle/build.gradle").read_text(encoding="utf-8")

    assert URL in maven
    assert maven in pom
    assert URL in gradle
    assert gradle in " ".join(build.split())
