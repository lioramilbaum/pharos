import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SETUP_UV = re.compile(r'astral-sh/setup-uv@\S+ # \S+\n\s+with:\n\s+version: "([^"]+)"')


def test_mise_uv_version_matches_every_workflow() -> None:
    mise = tomllib.loads((ROOT / "mise.toml").read_text(encoding="utf-8"))
    pins: list[str] = []
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        found = SETUP_UV.findall(text)
        assert len(found) == text.count("astral-sh/setup-uv@"), path.name
        pins.extend(found)
    assert pins, "no setup-uv version found in .github/workflows"
    assert set(pins) == {mise["tools"]["uv"]}
