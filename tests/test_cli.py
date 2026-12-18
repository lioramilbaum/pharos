import importlib
import importlib.metadata
import json
import urllib.error
from pathlib import Path
from typing import Any

import pytest
from conftest import fixture_path

import pharos
from pharos import __version__, advisories
from pharos.cli import main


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
