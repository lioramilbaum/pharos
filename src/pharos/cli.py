"""Command-line interface.

- `schema` prints the JSON Schema of a model.
- `validate` checks a JSON file against a model.
- `advisories` ingests OSV, GHSA and Maven Central into an affected-list file (#6).
"""

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from pydantic import ValidationError

from pharos import __version__
from pharos.advisories import IngestError, collect, load_tracked
from pharos.models import MODELS


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pharos", description="Pharos pipeline tools."
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    commands = parser.add_subparsers(dest="command", required=True)

    schema = commands.add_parser("schema", help="print the JSON Schema of a model")
    schema.add_argument("name", choices=sorted(MODELS))

    validate = commands.add_parser(
        "validate", help="validate a JSON file against a model"
    )
    validate.add_argument("name", choices=sorted(MODELS))
    validate.add_argument("file", type=Path)

    advisories = commands.add_parser(
        "advisories", help="ingest advisories into an affected-list file"
    )
    advisories.add_argument(
        "--projects", type=Path, default=Path("tracked-projects.yaml")
    )
    advisories.add_argument("--output", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.command == "schema":
        print(json.dumps(MODELS[args.name].model_json_schema(), indent=2))
        return 0
    if args.command == "advisories":
        return _advisories(args.projects, args.output)

    try:
        text = args.file.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"pharos: cannot read {args.file}: {exc}", file=sys.stderr)
        return 1
    try:
        MODELS[args.name].model_validate_json(text)
    except ValidationError as exc:
        print(f"{args.file}: invalid {args.name}", file=sys.stderr)
        print(exc, file=sys.stderr)
        return 1
    print(f"{args.file}: valid {args.name}")
    return 0


def _advisories(projects: Path, output: Path) -> int:
    """Write the affected list only if every source succeeds. Return the exit code."""

    def warn(message: str) -> None:
        print(f"pharos: warning: {message}", file=sys.stderr)

    try:
        affected = collect(load_tracked(projects), warn=warn)
    except IngestError as exc:
        print(f"pharos: advisories failed, nothing written: {exc}", file=sys.stderr)
        return 1
    for package in affected.packages:
        advisories = [
            advisory
            for advisory in affected.advisories
            if any(item.package == package.package for item in advisory.affected)
        ]
        triples = sum(1 for item, _, _ in affected.triples() if item == package.package)
        print(
            f"{package.package}: {package.released_versions} released versions, "
            f"{len(advisories)} advisories, {triples} affected versions",
            file=sys.stderr,
        )
    try:
        output.write_text(affected.model_dump_json(indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"pharos: cannot write {output}: {exc}", file=sys.stderr)
        return 1
    total = sum(1 for _ in affected.triples())
    print(f"{output}: {len(affected.advisories)} advisories, {total} affected versions")
    return 0
