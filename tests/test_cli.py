import errno
import hashlib
import importlib
import importlib.metadata
import json
import shutil
import stat
import urllib.error
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
from conftest import fixture_path

import pharos
from pharos import __version__, advisories
from pharos.advisories import MAVEN_METADATA_URL, IngestError, NotFoundError, Response
from pharos.cli import main
from pharos.depsdev import DEPSDEV_DEPENDENTS_URL, DEPSDEV_PACKAGE_URL
from pharos.models import BuildBaseline, BuildRecord, DependencyPins
from pharos.toolchain import BuildError


def test_schema_prints_json_schema(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["schema", "work-item"]) == 0
    schema = json.loads(capsys.readouterr().out)
    assert schema["title"] == "WorkItem"


def test_validate_accepts_fixture() -> None:
    assert main(["validate", "signed-build", str(fixture_path("signed-build"))]) == 0


def test_validate_rejects_broken_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text('{"version": "2.17.1"}', encoding="utf-8")

    assert main(["validate", "signed-build", str(broken)]) == 1
    err = capsys.readouterr().err
    assert "work_item_id" in err
    assert "Field required" in err


def test_validate_rejects_work_item_with_mismatched_id(tmp_path: Path) -> None:
    data = json.loads(fixture_path("work-item").read_text(encoding="utf-8"))
    data["id"] = "bogus"
    bad = tmp_path / "work_item.json"
    bad.write_text(json.dumps(data), encoding="utf-8")

    assert main(["validate", "work-item", str(bad)]) == 1


def test_validate_accepts_work_item_with_matching_id(tmp_path: Path) -> None:
    data = json.loads(fixture_path("work-item").read_text(encoding="utf-8"))
    data["id"] = "maven:com.fasterxml.jackson.core:jackson-databind@2.13:CVE-2022-42003"
    good = tmp_path / "work_item.json"
    good.write_text(json.dumps(data), encoding="utf-8")

    assert main(["validate", "work-item", str(good)]) == 0


def test_validate_reports_unreadable_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["validate", "signed-build", str(tmp_path / "missing.json")]) == 1
    assert "cannot read" in capsys.readouterr().err


def test_validate_reports_file_that_is_not_utf8(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.json"
    bad.write_bytes(b'{"a":"\xe9"}')

    assert main(["validate", "build-baseline", str(bad)]) == 1
    assert f"pharos: cannot read {bad}" in capsys.readouterr().err


def test_unknown_model_name_exits_non_zero() -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["schema", "no-such-model"])
    assert excinfo.value.code != 0


def test_version_matches_installed_distribution(
    capsys: pytest.CaptureFixture[str],
) -> None:
    installed = importlib.metadata.version("pharos")
    assert __version__ == installed
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert capsys.readouterr().out.strip() == f"pharos {installed}"


def test_version_falls_back_when_not_installed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def not_installed(name: str) -> str:
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "version", not_installed)
    try:
        importlib.reload(pharos)
        assert pharos.__version__ == "0+unknown"
    finally:
        monkeypatch.undo()
        importlib.reload(pharos)
    assert pharos.__version__ == importlib.metadata.version("pharos")


PROJECTS = """\
ecosystem: maven
projects:
  - name: Demo
    coordinates: org.example:demo
    upstream: https://example.org/demo
"""

OSV_PAGE = {
    "vulns": [
        {
            "id": "CVE-2021-1000",
            "aliases": [],
            "affected": [
                {
                    "package": {"ecosystem": "Maven", "name": "org.example:demo"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "1.5"}],
                        }
                    ],
                }
            ],
        }
    ]
}


class _Body:
    def __init__(self, body: bytes) -> None:
        self.headers: dict[str, str] = {}
        self._body = body

    def read(self, size: int = -1) -> bytes:
        return self._body

    def __enter__(self) -> "_Body":
        return self

    def __exit__(self, *exc: object) -> None:
        return None


def _offline_upstream(
    monkeypatch: pytest.MonkeyPatch, osv_page: dict[str, Any] = OSV_PAGE
) -> None:
    """Answer the three sources from canned data, so no test touches the network."""

    def open_offline(request: Any) -> _Body:
        url: str = request.full_url
        if url.startswith("https://api.osv.dev/"):
            return _Body(json.dumps(osv_page).encode())
        if url.startswith("https://api.github.com/"):
            return _Body(b"[]")
        if url.endswith("/org/example/demo/maven-metadata.xml"):
            xml = "<metadata><versioning><versions><version>1.0</version>"
            xml += "<version>1.5</version><version>2.0</version></versions>"
            return _Body((xml + "</versioning></metadata>").encode())
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)  # type: ignore[arg-type]

    monkeypatch.setattr(advisories, "_open", open_offline)
    monkeypatch.setattr("time.sleep", lambda seconds: None)


def test_advisories_writes_a_list_that_validates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _offline_upstream(monkeypatch)
    projects = tmp_path / "projects.yaml"
    projects.write_text(PROJECTS, encoding="utf-8")
    output = tmp_path / "affected.json"

    assert (
        main(["advisories", "--projects", str(projects), "--output", str(output)]) == 0
    )

    assert "org.example:demo" in capsys.readouterr().err
    assert main(["validate", "affected-list", str(output)]) == 0
    written = json.loads(output.read_text(encoding="utf-8"))
    assert written["advisories"][0]["vulnerability"]["id"] == "CVE-2021-1000"


def test_advisories_failure_returns_one_and_writes_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # A coordinate that Maven Central does not know: the metadata request returns 404.
    _offline_upstream(monkeypatch)
    projects = tmp_path / "projects.yaml"
    projects.write_text(
        PROJECTS.replace("org.example:demo", "org.example:nope"), encoding="utf-8"
    )
    output = tmp_path / "affected.json"

    assert (
        main(["advisories", "--projects", str(projects), "--output", str(output)]) == 1
    )

    assert not output.exists()
    assert "nothing written" in capsys.readouterr().err


def test_advisories_malformed_id_exits_one_without_echoing_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    page = {
        "vulns": [
            {
                "id": "CVE-MARKER-1",
                "aliases": [],
                "affected": [
                    {
                        "package": {"ecosystem": "Maven", "name": "org.example:demo"},
                        "versions": ["1.0"],
                    }
                ],
            }
        ]
    }
    _offline_upstream(monkeypatch, osv_page=page)
    projects = tmp_path / "projects.yaml"
    projects.write_text(PROJECTS, encoding="utf-8")
    output = tmp_path / "affected.json"

    assert (
        main(["advisories", "--projects", str(projects), "--output", str(output)]) == 1
    )

    err = capsys.readouterr().err
    assert "unexpected ID" in err
    assert "MARKER" not in err
    assert not output.exists()


JACKSON = "com.fasterxml.jackson.core:jackson-databind"


def _metadata_url(coordinates: str) -> str:
    group, artifact = coordinates.split(":")
    return MAVEN_METADATA_URL.format(group=group.replace(".", "/"), artifact=artifact)


def _listing(versions: tuple[str, ...]) -> bytes:
    items = "".join(f"<version>{version}</version>" for version in versions)
    return (
        f"<metadata><versioning><versions>{items}</versions></versioning></metadata>"
    ).encode()


def _ranking_sources(
    monkeypatch: pytest.MonkeyPatch, listed: dict[str, tuple[str, ...]]
) -> None:
    """Answer Maven Central and deps.dev package dates; no other request is allowed."""

    def fetch(url: str, body: bytes | None) -> Response:
        for coordinates, versions in listed.items():
            if url == _metadata_url(coordinates):
                return Response(_listing(versions))
            if url == DEPSDEV_PACKAGE_URL.format(package=quote(coordinates, safe="")):
                entries = [
                    {
                        "versionKey": {"version": version},
                        "publishedAt": "2021-01-01T00:00:00Z",
                    }
                    for version in versions
                ]
                return Response(json.dumps({"versions": entries}).encode())
        raise AssertionError(f"unexpected request to {url}")

    monkeypatch.setattr("pharos.stages.selection.make_fetch", lambda token: fetch)


def test_rank_writes_a_work_queue_that_validates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # The fixed 2.13.4 is not listed, so the 2.13 line's base is an affected 2.13.3.
    _ranking_sources(
        monkeypatch,
        {
            JACKSON: ("2.13.0", "2.13.1", "2.13.2", "2.13.3"),
            "org.slf4j:slf4j-api": ("1.7.36",),
        },
    )
    usage = tmp_path / "usage-snapshot.json"
    shutil.copy(fixture_path("usage-snapshot"), usage)
    output = tmp_path / "work-queue.json"

    assert (
        main(
            [
                "rank",
                "--affected",
                str(fixture_path("affected-list")),
                "--usage",
                str(usage),
                "--output",
                str(output),
            ]
        )
        == 0
    )

    assert main(["validate", "work-queue", str(output)]) == 0
    written = json.loads(output.read_text(encoding="utf-8"))
    assert written["items"][0]["work_item"]["base_version"] == "2.13.3"
    assert written["items"][0]["usage"] == 10011
    err = capsys.readouterr().err
    assert f"{JACKSON}@2.13:CVE-2022-42003 usage=10011" in err


def test_rank_failed_source_exits_one_and_writes_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def down(url: str, body: bytes | None) -> Response:
        raise IngestError(f"{url}: HTTP 503")

    monkeypatch.setattr("pharos.stages.selection.make_fetch", lambda token: down)
    usage = tmp_path / "usage-snapshot.json"
    shutil.copy(fixture_path("usage-snapshot"), usage)
    output = tmp_path / "work-queue.json"

    assert (
        main(
            [
                "rank",
                "--affected",
                str(fixture_path("affected-list")),
                "--usage",
                str(usage),
                "--output",
                str(output),
            ]
        )
        == 1
    )

    assert not output.exists()
    assert "nothing written" in capsys.readouterr().err


def test_rank_with_missing_usage_file_exits_one_and_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "work-queue.json"

    assert (
        main(
            [
                "rank",
                "--affected",
                str(fixture_path("affected-list")),
                "--usage",
                str(tmp_path / "missing.json"),
                "--output",
                str(output),
            ]
        )
        == 1
    )

    assert not output.exists()
    assert "run pharos usage" in capsys.readouterr().err


def test_rank_rejects_an_invalid_affected_list(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    affected = tmp_path / "affected.json"
    affected.write_text("{}", encoding="utf-8")
    output = tmp_path / "work-queue.json"

    assert main(["rank", "--affected", str(affected), "--output", str(output)]) == 1

    assert not output.exists()
    assert "invalid affected-list" in capsys.readouterr().err


def test_rank_reports_affected_list_that_is_not_utf8(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    affected = tmp_path / "bad.json"
    affected.write_bytes(b'{"a":"\xe9"}')
    output = tmp_path / "work-queue.json"

    assert main(["rank", "--affected", str(affected), "--output", str(output)]) == 1

    assert not output.exists()
    assert f"pharos: cannot read {affected}" in capsys.readouterr().err


def _usage_sources(
    monkeypatch: pytest.MonkeyPatch, dependents: dict[str, object]
) -> None:
    """Answer Maven Central and the deps.dev dependents method for org.example:demo."""
    coordinates = "org.example:demo"

    def fetch(url: str, body: bytes | None) -> Response:
        if url == _metadata_url(coordinates):
            return Response(_listing(("1.0", "1.5", "2.0")))
        for version, value in dependents.items():
            if url == DEPSDEV_DEPENDENTS_URL.format(
                package=quote(coordinates, safe=""), version=quote(version, safe="")
            ):
                if isinstance(value, Exception):
                    raise value
                return Response(json.dumps(value).encode())
        raise AssertionError(f"unexpected request to {url}")

    monkeypatch.setattr("pharos.cli.make_fetch", lambda token: fetch)


def test_usage_writes_a_snapshot_that_validates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    projects = tmp_path / "projects.yaml"
    projects.write_text(PROJECTS, encoding="utf-8")
    output = tmp_path / "usage-snapshot.json"
    _usage_sources(
        monkeypatch,
        {
            "1.0": {
                "dependentCount": 5,
                "directDependentCount": 1,
                "indirectDependentCount": 4,
            },
            "1.5": NotFoundError("HTTP 404"),
            "2.0": {
                "dependentCount": 9,
                "directDependentCount": 0,
                "indirectDependentCount": 9,
            },
        },
    )

    assert main(["usage", "--projects", str(projects), "--output", str(output)]) == 0

    assert "org.example:demo" in capsys.readouterr().err
    assert main(["validate", "usage-snapshot", str(output)]) == 0
    written = json.loads(output.read_text(encoding="utf-8"))
    assert written["packages"] == {"org.example:demo": {"1.0": 5, "2.0": 9}}


def test_usage_failure_exits_one_and_keeps_the_committed_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    projects = tmp_path / "projects.yaml"
    projects.write_text(PROJECTS, encoding="utf-8")
    output = tmp_path / "usage-snapshot.json"
    output.write_text("committed", encoding="utf-8")
    _usage_sources(
        monkeypatch,
        {
            "1.0": IngestError("https://api.deps.dev: HTTP 410"),
            "1.5": IngestError("https://api.deps.dev: HTTP 410"),
            "2.0": IngestError("https://api.deps.dev: HTTP 410"),
        },
    )

    assert main(["usage", "--projects", str(projects), "--output", str(output)]) == 1

    assert output.read_text(encoding="utf-8") == "committed"
    assert "nothing written" in capsys.readouterr().err


def _rank_arguments(tmp_path: Path, output: Path) -> list[str]:
    usage = tmp_path / "usage-snapshot.json"
    shutil.copy(fixture_path("usage-snapshot"), usage)
    return [
        "rank",
        "--affected",
        str(fixture_path("affected-list")),
        "--usage",
        str(usage),
        "--output",
        str(output),
    ]


def test_failed_write_keeps_the_existing_output_and_leaves_no_temporary_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _ranking_sources(
        monkeypatch,
        {
            JACKSON: ("2.13.0", "2.13.1", "2.13.2", "2.13.3"),
            "org.slf4j:slf4j-api": ("1.7.36",),
        },
    )
    output = tmp_path / "work-queue.json"
    output.write_text("committed", encoding="utf-8")

    def disk_full(source: str, target: str) -> None:
        raise OSError("disk full")

    monkeypatch.setattr("pharos.cli.os.replace", disk_full)

    assert main(_rank_arguments(tmp_path, output)) == 1

    assert output.read_text(encoding="utf-8") == "committed"
    assert sorted(path.name for path in tmp_path.iterdir()) == [
        "usage-snapshot.json",
        "work-queue.json",
    ]
    assert "cannot write" in capsys.readouterr().err


def test_written_output_has_the_mode_of_a_new_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _ranking_sources(
        monkeypatch,
        {
            JACKSON: ("2.13.0", "2.13.1", "2.13.2", "2.13.3"),
            "org.slf4j:slf4j-api": ("1.7.36",),
        },
    )
    output = tmp_path / "work-queue.json"
    reference = tmp_path / "reference.txt"
    reference.write_text("", encoding="utf-8")

    assert main(_rank_arguments(tmp_path, output)) == 0

    assert stat.S_IMODE(output.stat().st_mode) == stat.S_IMODE(reference.stat().st_mode)


def test_symlinked_output_is_written_through_and_stays_a_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ranking_sources(
        monkeypatch,
        {
            JACKSON: ("2.13.0", "2.13.1", "2.13.2", "2.13.3"),
            "org.slf4j:slf4j-api": ("1.7.36",),
        },
    )
    target = tmp_path / "queue-target.json"
    target.write_text("committed", encoding="utf-8")
    link = tmp_path / "work-queue.json"
    link.symlink_to(target)

    assert main(_rank_arguments(tmp_path, link)) == 0

    assert link.is_symlink()
    assert main(["validate", "work-queue", str(target)]) == 0


def test_existing_output_keeps_its_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ranking_sources(
        monkeypatch,
        {
            JACKSON: ("2.13.0", "2.13.1", "2.13.2", "2.13.3"),
            "org.slf4j:slf4j-api": ("1.7.36",),
        },
    )
    output = tmp_path / "work-queue.json"
    output.write_text("committed", encoding="utf-8")
    output.chmod(0o600)

    assert main(_rank_arguments(tmp_path, output)) == 0

    assert stat.S_IMODE(output.stat().st_mode) == 0o600


def test_bare_output_filename_is_written_in_the_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ranking_sources(
        monkeypatch,
        {
            JACKSON: ("2.13.0", "2.13.1", "2.13.2", "2.13.3"),
            "org.slf4j:slf4j-api": ("1.7.36",),
        },
    )
    monkeypatch.chdir(tmp_path)

    assert main(_rank_arguments(tmp_path, Path("work-queue.json"))) == 0

    assert main(["validate", "work-queue", "work-queue.json"]) == 0


def test_special_file_output_is_written_in_place(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _ranking_sources(
        monkeypatch,
        {
            JACKSON: ("2.13.0", "2.13.1", "2.13.2", "2.13.3"),
            "org.slf4j:slf4j-api": ("1.7.36",),
        },
    )

    assert main(_rank_arguments(tmp_path, Path("/dev/null"))) == 0

    assert "/dev/null: 1 work items" in capsys.readouterr().out


def test_write_error_names_the_given_path_not_the_temporary_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _ranking_sources(
        monkeypatch,
        {
            JACKSON: ("2.13.0", "2.13.1", "2.13.2", "2.13.3"),
            "org.slf4j:slf4j-api": ("1.7.36",),
        },
    )
    output = tmp_path / "work-queue.json"

    def no_space(source: str, target: str) -> None:
        raise OSError(errno.ENOSPC, "No space left on device", source)

    monkeypatch.setattr("pharos.cli.os.replace", no_space)

    assert main(_rank_arguments(tmp_path, output)) == 1

    err = capsys.readouterr().err
    assert f"pharos: cannot write {output}: No space left on device" in err
    assert "/.work-queue.json." not in err


def _baseline_arguments(tmp_path: Path, output: Path, runs: str = "3") -> list[str]:
    return [
        "baseline",
        "--spec",
        str(tmp_path / "spec.yaml"),
        "--work-dir",
        str(tmp_path / "work"),
        "--output",
        str(output),
        "--runs",
        runs,
    ]


def test_baseline_writes_a_file_that_validates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    measured = BuildBaseline.model_validate_json(
        fixture_path("build-baseline").read_text(encoding="utf-8")
    )
    monkeypatch.setattr("pharos.cli.build_baseline", lambda *args, **kwargs: measured)
    output = tmp_path / "baseline.json"

    assert main(_baseline_arguments(tmp_path, output)) == 0

    assert main(["validate", "build-baseline", str(output)]) == 0
    assert "matches: True" in capsys.readouterr().out


def test_baseline_failure_exits_one_and_writes_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        raise BuildError("the build did not produce the jar")

    monkeypatch.setattr("pharos.cli.build_baseline", fail)
    output = tmp_path / "baseline.json"
    output.write_text("committed", encoding="utf-8")

    assert main(_baseline_arguments(tmp_path, output)) == 1

    assert output.read_text(encoding="utf-8") == "committed"
    assert "nothing written" in capsys.readouterr().err


def test_baseline_needs_at_least_two_runs(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(_baseline_arguments(tmp_path, tmp_path / "out.json", runs="1"))
    assert excinfo.value.code == 2


def test_baseline_checks_the_output_directory_before_building(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def must_not_build(*args: object, **kwargs: object) -> None:
        raise AssertionError("the build must not start")

    monkeypatch.setattr("pharos.cli.build_baseline", must_not_build)
    output = tmp_path / "missing" / "baseline.json"

    assert main(_baseline_arguments(tmp_path, output)) == 1

    assert not output.exists()
    assert "nothing written" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["advisories", "usage"])
def test_projects_file_that_is_not_utf8_is_reported(
    command: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    projects = tmp_path / "projects.yaml"
    projects.write_bytes(b'projects: "\xe9"\n')
    output = tmp_path / "output.json"

    assert main([command, "--projects", str(projects), "--output", str(output)]) == 1

    assert not output.exists()
    assert f"cannot read {projects}" in capsys.readouterr().err


def test_baseline_reports_a_spec_that_is_not_utf8(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spec = tmp_path / "spec.yaml"
    spec.write_bytes(b'projects: "\xe9"\n')
    output = tmp_path / "baseline.json"

    assert main(_baseline_arguments(tmp_path, output)) == 1

    assert not output.exists()
    assert f"cannot read {spec}" in capsys.readouterr().err


def _build_arguments(tmp_path: Path) -> list[str]:
    return [
        "build",
        "--spec",
        str(tmp_path / "spec.yaml"),
        "--work-dir",
        str(tmp_path / "work"),
        "--output-dir",
        str(tmp_path / "out"),
    ]


def _record() -> BuildRecord:
    return BuildRecord.model_validate_json(
        fixture_path("build-record").read_text(encoding="utf-8")
    )


def test_build_writes_a_record_that_validates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def build(spec: Path, work: Path, output: Path, **kwargs: object) -> BuildRecord:
        output.mkdir()
        return _record()

    monkeypatch.setattr("pharos.cli.build_release", build)

    assert main(_build_arguments(tmp_path)) == 0

    record = tmp_path / "out" / "build-record.json"
    assert main(["validate", "build-record", str(record)]) == 0


def test_build_failure_exits_one_and_writes_no_record(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        raise BuildError("the build did not produce the jar")

    monkeypatch.setattr("pharos.cli.build_release", fail)

    assert main(_build_arguments(tmp_path)) == 1

    assert not (tmp_path / "out").exists()
    assert "no build record was written" in capsys.readouterr().err


def _built(directory: Path, content: bytes) -> str:
    directory.mkdir()
    data = _record().model_dump(mode="json")
    data["outputs"] = {"a.jar": hashlib.sha256(content).hexdigest()}
    (directory / "a.jar").write_bytes(content)
    (directory / "build-record.json").write_text(json.dumps(data), encoding="utf-8")
    return str(directory)


def test_compare_builds_accepts_equal_builds(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    first = _built(tmp_path / "a", b"same")
    second = _built(tmp_path / "b", b"same")

    assert main(["compare-builds", first, second]) == 0

    assert "identical" in capsys.readouterr().out


def test_compare_builds_names_the_differing_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    first = _built(tmp_path / "a", b"one")
    second = _built(tmp_path / "b", b"two")

    assert main(["compare-builds", first, second]) == 1

    assert "output a.jar differs" in capsys.readouterr().err


def test_compare_builds_reports_a_missing_record(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["compare-builds", str(tmp_path), str(tmp_path)]) == 1

    assert "cannot read" in capsys.readouterr().err


def test_pin_dependencies_writes_the_pins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pins = DependencyPins(dependencies={"org.a/x/1.0/abc/x-1.0.jar": "0" * 64})
    monkeypatch.setattr("pharos.cli.pin_dependencies", lambda *args: pins)
    output = tmp_path / "pins.json"
    arguments = ["pin-dependencies", "--spec", "s.yaml", "--work-dir", "w"]

    assert main([*arguments, "--output", str(output)]) == 0

    assert DependencyPins.model_validate_json(output.read_bytes()) == pins
    assert "1 dependencies, not checked" in capsys.readouterr().out


def test_pin_dependencies_failure_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*args: object) -> None:
        raise BuildError("prepare failed")

    monkeypatch.setattr("pharos.cli.pin_dependencies", fail)
    output = tmp_path / "pins.json"
    arguments = ["pin-dependencies", "--spec", "s.yaml", "--work-dir", "w"]

    assert main([*arguments, "--output", str(output)]) == 1

    assert not output.exists()
    assert "no pins were written" in capsys.readouterr().err
