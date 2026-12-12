import importlib
import importlib.metadata
import json
from pathlib import Path

import pytest
from conftest import fixture_path

import pharos
from pharos import __version__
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
