import hashlib
import json
import os
import zipfile
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

import pytest
from conftest import RELEASE_SPEC_PATH, fixture_path

from pharos.baseline import compare_jars
from pharos.models import ArtifactComparison, ArtifactRef, ReleaseSpec
from pharos.release import (
    check_dependencies,
    check_javadoc_jar,
    check_release_jar,
    check_release_module,
    check_release_pom,
    check_sources_jar,
    compare_builds,
    dependency_hashes,
    expected_version_differences,
    release_init_script,
    verification_metadata,
)
from pharos.toolchain import load_release_spec

DATA_BINDER = "org/springframework/validation/DataBinder.class"
VERSIONED = ("META-INF/MANIFEST.MF", "META-INF/notice.txt", "META-INF/license.txt")
REFERENCE = ArtifactRef(uri="https://example.invalid/demo.jar", sha256="0" * 64)
FIXED_CLASS = b"\xca\xfe\xba\xbe fixed"


def _spec() -> ReleaseSpec:
    return load_release_spec(RELEASE_SPEC_PATH)


def test_init_script_sets_the_version_on_one_project_only() -> None:
    script = release_init_script(_spec())

    assert (
        'gradle.projectsLoaded { it.rootProject.project(":spring-context").version '
        '= "5.3.39.1-pharos" }'
    ) in script
    assert script.count(".version = ") == 1
    assert "beforeProject" not in script
    assert "preserveFileTimestamps = false" in script
    assert "reproducibleFileOrder = true" in script
    assert "options.noTimestamp = true" in script
    assert (
        "d.filter { String l -> l.replaceAll("
        "'2002-(\\\\d{4}|\\\\$\\\\{copyright\\\\})', '2002-2024') }"
    ) in script
    assert "@" not in script


def test_init_script_sorts_the_javadoc_sources_of_the_release_project() -> None:
    script = release_init_script(_spec())

    evaluated = script.split("gradle.projectsEvaluated {")[1]
    assert (
        'rootProject.project(":spring-context").tasks.withType(Javadoc)'
        ".configureEach { t ->\n"
        "        t.source = t.project.files(t.source.files.sort { it.path })\n"
    ) in evaluated
    assert script.count("t.source = ") == 1


def _jar(path: Path, entries: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w") as jar:
        for name, data in entries.items():
            jar.writestr(name, data)
    return path


def _published() -> dict[str, bytes]:
    entries = {name: b"Spring 5.3.39\n" for name in VERSIONED}
    entries[DATA_BINDER] = b"\xca\xfe\xba\xbe old"
    entries["a/A.class"] = b"\xca\xfe\xba\xbe same"
    return entries


def _built() -> dict[str, bytes]:
    entries = _published()
    for name in VERSIONED:
        entries[name] = b"Spring 5.3.39.1-pharos\n"
    entries[DATA_BINDER] = FIXED_CLASS
    return entries


def _comparison(tmp_path: Path, built: dict[str, bytes]) -> ArtifactComparison:
    spec = _spec()
    digest = hashlib.sha256(FIXED_CLASS).hexdigest()
    return compare_jars(
        _jar(tmp_path / "built.jar", built),
        _jar(tmp_path / "published.jar", _published()),
        REFERENCE,
        expected_version_differences(spec),
        changed=[
            entry.model_copy(update={"sha256": digest})
            for entry in spec.changed_entries
        ],
    )


def test_jar_with_the_four_listed_differences_is_accepted(tmp_path: Path) -> None:
    comparison = _comparison(tmp_path, _built())

    check_release_jar(_spec(), comparison)

    assert len(comparison.differences) == 4


def test_a_fifth_difference_is_refused(tmp_path: Path) -> None:
    built = _built()
    built["a/A.class"] = b"\xca\xfe\xba\xbe other"

    with pytest.raises(ValueError, match=r"a/A\.class"):
        check_release_jar(_spec(), _comparison(tmp_path, built))


def test_a_changed_class_that_is_not_the_reviewed_one_is_refused(
    tmp_path: Path,
) -> None:
    built = _built()
    built[DATA_BINDER] = FIXED_CLASS + b" and more"
    digest = hashlib.sha256(built[DATA_BINDER]).hexdigest()

    with pytest.raises(
        ValueError, match=rf"DataBinder\.class \(it has sha256 {digest}, not the pinned"
    ):
        check_release_jar(_spec(), _comparison(tmp_path, built))


@pytest.mark.parametrize(
    "manifest",
    [
        b"Spring 5.3.39.1-pharos\nClass-Path: evil.jar\n",
        b"Spring 5.3.39.2-pharos\n",
        b"Spring.1-pharos 5.3.39\n",
    ],
)
def test_more_than_the_version_suffix_in_the_manifest_is_refused(
    tmp_path: Path, manifest: bytes
) -> None:
    built = _built()
    built["META-INF/MANIFEST.MF"] = manifest

    with pytest.raises(ValueError, match="MANIFEST"):
        check_release_jar(_spec(), _comparison(tmp_path, built))


@pytest.mark.parametrize("name", [DATA_BINDER, "META-INF/MANIFEST.MF"])
def test_listed_entry_that_did_not_change_is_refused(tmp_path: Path, name: str) -> None:
    built = _built()
    built[name] = _published()[name]

    with pytest.raises(ValueError, match="do not differ"):
        check_release_jar(_spec(), _comparison(tmp_path, built))


POM = """<project>
  <groupId>org.springframework</groupId>
  <artifactId>spring-context</artifactId>
  <version>{}</version>
  <dependencies>
    <dependency>
      <artifactId>spring-core</artifactId>
      <version>5.3.39</version>
    </dependency>
  </dependencies>
</project>
"""


def test_pom_with_only_its_own_version_changed_is_accepted() -> None:
    built = POM.format("5.3.39.1-pharos").encode()

    check_release_pom(_spec(), built, POM.format("5.3.39").encode())


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("5.3.39.1-pharos", "5.3.39", "line 4: found '<version>5.3.39</version>'"),
        ("<version>5.3.39</version>", "<version>5.3.39.1-pharos</version>", "line 8"),
        ("spring-core", "evil", "line 7: found '<artifactId>evil</artifactId>'"),
        ("</project>\n", "</project>\n<!-- -->\n", "line 12: .* expected no line"),
        ("</project>\n", "", "line 11: found no line"),
        ("\n", "\r\n", "the line endings differ"),
    ],
)
def test_any_other_change_in_the_pom_is_refused(
    old: str, new: str, message: str
) -> None:
    built = POM.format("5.3.39.1-pharos").replace(old, new).encode()

    with pytest.raises(ValueError, match=message):
        check_release_pom(_spec(), built, POM.format("5.3.39").encode())


def test_published_pom_without_the_expected_version_is_refused() -> None:
    with pytest.raises(ValueError, match="does not give its own version once"):
        check_release_pom(_spec(), b"<project/>", b"<project/>")


def _module(version: str, jar: bytes) -> str:
    """A module file as Gradle writes it, with the jar in one variant."""
    name = f"spring-context-{version}.jar"
    details = {"name": name, "url": name, "size": len(jar)}
    hashes = {
        algorithm: hashlib.new(algorithm, jar).hexdigest()
        for algorithm in ("sha512", "sha256", "sha1", "md5")
    }
    dependency = {"module": "spring-core", "version": {"requires": "5.3.39"}}
    return json.dumps(
        {
            "formatVersion": "1.1",
            "component": {"module": "spring-context", "version": version},
            "variants": [{"dependencies": [dependency], "files": [details | hashes]}],
        },
        indent=2,
    )


def _check_module(built: str, published: str | None = None) -> None:
    check_release_module(
        _spec(),
        built.encode(),
        (published or _module("5.3.39", b"published jar")).encode(),
        built_jar=b"the built jar",
        published_jar=b"published jar",
    )


def test_module_with_the_version_and_the_built_jar_is_accepted() -> None:
    _check_module(_module("5.3.39.1-pharos", b"the built jar"))


def test_module_that_describes_another_jar_is_refused() -> None:
    with pytest.raises(ValueError, match="unexpected difference in line"):
        _check_module(_module("5.3.39.1-pharos", b"another jar"))


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('"requires": "5.3.39"', '"requires": "5.3.39.1-pharos"'),
        ("spring-core", "evil"),
        ('"formatVersion": "1.1"', '"formatVersion": "1.0"'),
    ],
)
def test_any_other_change_in_the_module_is_refused(old: str, new: str) -> None:
    built = _module("5.3.39.1-pharos", b"the built jar").replace(old, new)

    with pytest.raises(ValueError, match="unexpected difference in line"):
        _check_module(built)


def test_published_module_without_the_main_jar_is_refused() -> None:
    published = _module("5.3.39", b"published jar").replace("5.3.39.jar", "x.jar")

    with pytest.raises(ValueError, match="does not name spring-context-5"):
        _check_module(_module("5.3.39.1-pharos", b"the built jar"), published)


SOURCE = "org/springframework/validation/DataBinder.java"


def _sources(tmp_path: Path, built: dict[str, bytes]) -> None:
    spec = _spec()
    digest = hashlib.sha256(b"fixed").hexdigest()
    changed = [
        entry.model_copy(update={"sha256": digest}) for entry in spec.changed_sources
    ]
    comparison = compare_jars(
        _jar(tmp_path / "built.jar", built),
        _jar(tmp_path / "published.jar", {SOURCE: b"old", "a/A.java": b"same"}),
        REFERENCE,
        (),
        changed=changed,
    )
    check_sources_jar(spec, comparison)


def test_sources_jar_with_the_reviewed_source_is_accepted(tmp_path: Path) -> None:
    _sources(tmp_path, {SOURCE: b"fixed", "a/A.java": b"same"})


@pytest.mark.parametrize(
    ("built", "message"),
    [
        ({SOURCE: b"other", "a/A.java": b"same"}, r"DataBinder\.java \(it has sha256"),
        ({SOURCE: b"old", "a/A.java": b"same"}, "do not differ"),
        ({SOURCE: b"fixed", "a/A.java": b"other"}, r"unexpected .* a/A\.java"),
        ({SOURCE: b"fixed"}, r"unexpected .* a/A\.java"),
        (
            {SOURCE: b"fixed", "a/A.java": b"same", "a/B.java": b"new"},
            r"unexpected .* a/B\.java",
        ),
    ],
)
def test_any_other_change_in_the_sources_jar_is_refused(
    tmp_path: Path, built: dict[str, bytes], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        _sources(tmp_path, built)


def _javadoc(tmp_path: Path, built: dict[str, bytes]) -> None:
    published = {"index.html": b"old", "script.js": b"same"}
    check_javadoc_jar(
        compare_jars(
            _jar(tmp_path / "built.jar", built),
            _jar(tmp_path / "published.jar", published),
            REFERENCE,
            (),
        )
    )


def test_javadoc_pages_may_differ_in_content(tmp_path: Path) -> None:
    _javadoc(tmp_path, {"index.html": b"new", "script.js": b"same"})


@pytest.mark.parametrize(
    ("built", "name"),
    [
        ({"index.html": b"old", "script.js": b"other"}, r"script\.js"),
        ({"script.js": b"same"}, r"index\.html"),
        (
            {"index.html": b"old", "script.js": b"same", "new.html": b"new"},
            r"new\.html",
        ),
    ],
)
def test_any_other_change_in_the_javadoc_jar_is_refused(
    tmp_path: Path, built: dict[str, bytes], name: str
) -> None:
    with pytest.raises(ValueError, match=f"unexpected differences in {name}"):
        _javadoc(tmp_path, built)


def _cache(home: Path) -> Path:
    files = home / "caches" / "modules-2" / "files-2.1"
    target = files / "org.example" / "demo" / "1.0" / "abc"
    target.mkdir(parents=True)
    (target / "demo-1.0.jar").write_bytes(b"jar")
    return files


def test_dependency_hashes_are_keyed_by_relative_path(tmp_path: Path) -> None:
    _cache(tmp_path)

    assert dependency_hashes(tmp_path) == {
        "org.example/demo/1.0/abc/demo-1.0.jar": hashlib.sha256(b"jar").hexdigest()
    }


@pytest.mark.parametrize("make", [False, True])
def test_empty_or_missing_cache_is_refused(tmp_path: Path, make: bool) -> None:
    if make:
        (tmp_path / "caches" / "modules-2" / "files-2.1").mkdir(parents=True)

    with pytest.raises(ValueError, match="no dependency files"):
        dependency_hashes(tmp_path)


@pytest.mark.parametrize("name", ["link.jar", "linked-directory"])
def test_symlink_in_the_cache_is_refused(tmp_path: Path, name: str) -> None:
    files = _cache(tmp_path)
    target = tmp_path if name == "linked-directory" else Path("/etc/hosts")
    (files / name).symlink_to(target)

    with pytest.raises(ValueError, match="symlink"):
        dependency_hashes(tmp_path)


@pytest.mark.skipif(os.geteuid() == 0, reason="root can list any directory")
def test_cache_directory_that_cannot_be_listed_is_refused(tmp_path: Path) -> None:
    files = _cache(tmp_path)
    hidden = files / "hidden"
    hidden.mkdir()
    (hidden / "hidden.jar").write_bytes(b"jar")
    mode = hidden.stat().st_mode
    hidden.chmod(0o111)
    try:
        with pytest.raises(ValueError, match="cannot list"):
            dependency_hashes(tmp_path)
    finally:
        hidden.chmod(mode)


def test_symlinked_cache_directory_is_refused(tmp_path: Path) -> None:
    elsewhere = _cache(tmp_path / "other")
    modules = tmp_path / "home" / "caches" / "modules-2"
    modules.mkdir(parents=True)
    (modules / "files-2.1").symlink_to(elsewhere)

    with pytest.raises(ValueError, match="symlink"):
        dependency_hashes(tmp_path / "home")


JAR = "spring-context-5.3.39.1-pharos.jar"


NS = "{https://schema.gradle.org/dependency-verification}"


def test_verification_metadata_lists_every_pin() -> None:
    root = ElementTree.fromstring(
        verification_metadata(
            {
                "org.a/x/1.0/abc/x-1.0.jar": "1" * 64,
                "org.a/x/1.0/def/x-1.0.pom": "2" * 64,
                "org.a/x/2.0/abc/x-2.0.jar": "3" * 64,
            }
        )
    )

    assert root.findtext(f"{NS}configuration/{NS}verify-metadata") == "true"
    assert root.find(f".//{NS}trusted-artifacts") is None
    listed = {
        (component.get("group"), component.get("version"), artifact.get("name")): [
            checksum.get("value") for checksum in artifact
        ]
        for component in root.iter(f"{NS}component")
        for artifact in component
    }
    assert listed == {
        ("org.a", "1.0", "x-1.0.jar"): ["1" * 64],
        ("org.a", "1.0", "x-1.0.pom"): ["2" * 64],
        ("org.a", "2.0", "x-2.0.jar"): ["3" * 64],
    }


def test_verification_metadata_accepts_both_files_of_one_name() -> None:
    root = ElementTree.fromstring(
        verification_metadata(
            {
                "org.a/x/1.0/abc/x-1.0.pom": "1" * 64,
                "org.a/x/1.0/def/x-1.0.pom": "2" * 64,
            }
        )
    )

    (artifact,) = root.iter(f"{NS}artifact")
    assert [e.get("value") for e in artifact.iter() if e.get("value")] == [
        "1" * 64,
        "2" * 64,
    ]


def test_dependencies_equal_to_the_pins_are_accepted() -> None:
    check_dependencies({"a": "1" * 64}, {"a": "1" * 64})


@pytest.mark.parametrize(
    ("found", "message"),
    [
        ({"a": "1" * 64, "b": "2" * 64}, "b is not pinned"),
        ({}, "a is pinned but was not downloaded"),
        ({"a": "2" * 64}, f"a has sha256 {'2' * 64}, not the pinned one"),
    ],
)
def test_dependencies_that_differ_from_the_pins_are_refused(
    found: dict[str, str], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        check_dependencies({"a": "1" * 64}, found)


def _record(directory: Path, content: bytes = b"jar", **updates: Any) -> Path:
    directory.mkdir()
    (directory / JAR).write_bytes(content)
    data = json.loads(fixture_path("build-record").read_text(encoding="utf-8"))
    data["outputs"] = {JAR: hashlib.sha256(content).hexdigest()}
    data["dependencies"] = {"a/a.jar": "1" * 64}
    data.update(updates)
    (directory / "build-record.json").write_text(json.dumps(data), encoding="utf-8")
    return directory


def test_equal_builds_have_no_difference(tmp_path: Path) -> None:
    first = _record(tmp_path / "a")
    second = _record(tmp_path / "b")

    assert compare_builds(first, second) == []


def test_changed_output_names_the_file(tmp_path: Path) -> None:
    first = _record(tmp_path / "a")
    second = _record(tmp_path / "b", content=b"other")

    assert compare_builds(first, second) == [f"output {JAR} differs"]


def test_tampered_output_does_not_match_its_record(tmp_path: Path) -> None:
    first = _record(tmp_path / "a")
    second = _record(tmp_path / "b")
    (second / JAR).write_bytes(b"jaR")

    lines = compare_builds(first, second)

    assert f"{second / JAR} does not match its build record" in lines
    assert f"output {JAR} differs" in lines


@pytest.mark.parametrize(
    ("dependencies", "expected"),
    [
        ({"a/a.jar": "2" * 64}, ["dependency a/a.jar differs"]),
        (
            {"a/a.jar": "1" * 64, "b/b.jar": "1" * 64},
            ["dependency b/b.jar is only in the second build"],
        ),
        (
            {"b/b.jar": "1" * 64},
            [
                "dependency a/a.jar is only in the first build",
                "dependency b/b.jar is only in the second build",
            ],
        ),
    ],
)
def test_dependency_differences_are_named(
    tmp_path: Path, dependencies: dict[str, str], expected: list[str]
) -> None:
    first = _record(tmp_path / "a")
    second = _record(tmp_path / "b", dependencies=dependencies)

    assert compare_builds(first, second) == expected


def test_different_platform_is_reported(tmp_path: Path) -> None:
    first = _record(tmp_path / "a")
    second = _record(tmp_path / "b", platform="linux/arm64")

    assert compare_builds(first, second) == ["build record field platform differs"]


def test_extra_and_missing_files_are_reported(tmp_path: Path) -> None:
    first = _record(tmp_path / "a")
    second = _record(tmp_path / "b")
    (first / "extra.txt").write_text("x", encoding="utf-8")
    (second / JAR).unlink()

    assert compare_builds(first, second) == [
        f"{first / 'extra.txt'} is not in its build record",
        f"{second / JAR} is missing or is not a regular file",
    ]


def test_symlinked_output_is_refused(tmp_path: Path) -> None:
    first = _record(tmp_path / "a")
    second = _record(tmp_path / "b")
    (second / JAR).unlink()
    (second / JAR).symlink_to(first / JAR)

    assert compare_builds(first, second) == [
        f"{second / JAR} is missing or is not a regular file"
    ]


def test_missing_record_is_an_error(tmp_path: Path) -> None:
    first = _record(tmp_path / "a")
    (tmp_path / "b").mkdir()

    with pytest.raises(ValueError, match="build-record"):
        compare_builds(first, tmp_path / "b")


def test_output_name_in_a_record_cannot_leave_the_directory(tmp_path: Path) -> None:
    first = _record(tmp_path / "a")
    second = _record(tmp_path / "b", outputs={"../a/x.jar": "1" * 64})

    with pytest.raises(ValueError, match="invalid"):
        compare_builds(first, second)
