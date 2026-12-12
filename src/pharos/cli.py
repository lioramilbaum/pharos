"""Command-line interface: print model JSON Schemas and validate stage outputs."""

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from pydantic import ValidationError

from pharos import __version__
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

    args = parser.parse_args(argv)
    if args.command == "schema":
        print(json.dumps(MODELS[args.name].model_json_schema(), indent=2))
        return 0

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
