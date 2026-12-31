"""Command-line interface.

- `schema` prints the JSON Schema of a model.
- `validate` checks a JSON file against a model.
- `advisories` ingests OSV, GHSA and Maven Central into an affected-list file (#6).
- `usage` writes the deps.dev usage snapshot for the tracked projects (#7).
- `rank` ranks an affected list by the usage snapshot into a work queue (#7).
- `baseline` builds and tests the pinned upstream version and compares its jar (#8).
- `build` builds the release a release spec names, and writes its build record (#12).
- `pin-dependencies` lists what a release build downloads, for a person to review (#52).
- `compare-builds` fails when the outputs of two builds differ (#12).
- `site` makes the public Maven repository from the files of a release (#14).
"""

import argparse
import json
import os
import stat
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from pydantic import ValidationError

from pharos import __version__
from pharos.advisories import IngestError, collect, load_tracked, make_fetch
from pharos.depsdev import fetch_usage, load_usage
from pharos.models import MODELS, AffectedList
from pharos.ranking import RankError
from pharos.release import RECORD_NAME, compare_builds
from pharos.site import SiteError, build_site, read_checksums
from pharos.stages.selection import build_queue
from pharos.toolchain import (
    BuildError,
    build_baseline,
    build_release,
    pin_dependencies,
)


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

    usage = commands.add_parser(
        "usage", help="write the deps.dev usage snapshot for the tracked projects"
    )
    usage.add_argument("--projects", type=Path, default=Path("tracked-projects.yaml"))
    usage.add_argument("--output", type=Path, required=True)

    rank = commands.add_parser(
        "rank", help="rank an affected-list file into a work-queue file"
    )
    rank.add_argument("--affected", type=Path, required=True)
    rank.add_argument("--usage", type=Path, default=Path("usage-snapshot.json"))
    rank.add_argument("--output", type=Path, required=True)

    baseline = commands.add_parser(
        "baseline",
        help="build and test the pinned upstream version, and compare its jar",
    )
    baseline.add_argument("--spec", type=Path, required=True)
    baseline.add_argument("--work-dir", type=Path, required=True)
    baseline.add_argument("--output", type=Path, required=True)
    baseline.add_argument("--runs", type=int, default=3)

    build = commands.add_parser(
        "build", help="build a release from its spec, with a build record"
    )
    build.add_argument("--spec", type=Path, required=True)
    build.add_argument("--work-dir", type=Path, required=True)
    build.add_argument("--output-dir", type=Path, required=True)

    pin = commands.add_parser(
        "pin-dependencies",
        help="list the files a release build downloads, for a person to review",
    )
    pin.add_argument("--spec", type=Path, required=True)
    pin.add_argument("--work-dir", type=Path, required=True)
    pin.add_argument("--output", type=Path, required=True)

    compare = commands.add_parser(
        "compare-builds", help="fail when the outputs of two builds differ"
    )
    compare.add_argument("first", type=Path)
    compare.add_argument("second", type=Path)

    site = commands.add_parser(
        "site", help="make the public Maven repository from the files of a release"
    )
    site.add_argument("--release-dir", type=Path, required=True)
    site.add_argument("--attestations", type=Path, required=True)
    site.add_argument("--checksums", type=Path, required=True)
    site.add_argument("--page", type=Path, default=Path("site/index.html"))
    site.add_argument("--output-dir", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.command == "baseline" and args.runs < 2:
        parser.error("--runs must be at least 2")
    if args.command == "schema":
        print(json.dumps(MODELS[args.name].model_json_schema(), indent=2))
        return 0
    if args.command == "advisories":
        return _advisories(args.projects, args.output)
    if args.command == "usage":
        return _usage(args.projects, args.output)
    if args.command == "rank":
        return _rank(args.affected, args.usage, args.output)
    if args.command == "baseline":
        return _baseline(args.spec, args.work_dir, args.output, args.runs)
    if args.command == "build":
        return _build(args.spec, args.work_dir, args.output_dir)
    if args.command == "pin-dependencies":
        return _pin_dependencies(args.spec, args.work_dir, args.output)
    if args.command == "compare-builds":
        return _compare_builds(args.first, args.second)
    if args.command == "site":
        return _site(
            args.release_dir,
            args.attestations,
            args.checksums,
            args.page,
            args.output_dir,
        )

    try:
        text = args.file.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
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


def _write_atomically(output: Path, text: str) -> None:
    """Replace output with text, or leave output unchanged if the write fails.

    Symlinks are resolved first, so the text goes to a temporary file beside the real
    target, which is then renamed over it and the link survives. A special file, or a
    target whose directory is not writable such as /dev/stdout, is written in place,
    since no file can be created beside it. mkstemp creates files readable by the
    owner only, so an existing target keeps its mode and a new file gets the default.
    """
    target = output.resolve()
    if (output.exists() and not output.is_file()) or not os.access(
        target.parent, os.W_OK
    ):
        output.write_text(text, encoding="utf-8")
        return
    if target.exists():
        mode = stat.S_IMODE(target.stat().st_mode)
    else:
        umask = os.umask(0)
        os.umask(umask)
        mode = 0o666 & ~umask
    fd, temp_name = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(temp_name, mode)
        os.replace(temp_name, target)
    except BaseException:
        Path(temp_name).unlink(missing_ok=True)
        raise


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
        _write_atomically(output, affected.model_dump_json(indent=2) + "\n")
    except OSError as exc:
        print(f"pharos: cannot write {output}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    total = sum(1 for _ in affected.triples())
    print(f"{output}: {len(affected.advisories)} advisories, {total} affected versions")
    return 0


def _usage(projects: Path, output: Path) -> int:
    """Write the usage snapshot only if every request succeeds. Return the exit code."""
    try:
        snapshot = fetch_usage(load_tracked(projects), make_fetch(None))
    except IngestError as exc:
        print(f"pharos: usage failed, nothing written: {exc}", file=sys.stderr)
        return 1
    for package, counts in snapshot.packages.items():
        print(
            f"{package}: {len(counts)} versions with a dependent count", file=sys.stderr
        )
    try:
        _write_atomically(output, snapshot.model_dump_json(indent=2) + "\n")
    except OSError as exc:
        print(f"pharos: cannot write {output}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    total = sum(len(counts) for counts in snapshot.packages.values())
    print(f"{output}: {len(snapshot.packages)} packages, {total} dependent counts")
    return 0


def _rank(affected_path: Path, usage_path: Path, output: Path) -> int:
    """Write the work queue only if ranking succeeds. Return the exit code."""

    def warn(message: str) -> None:
        print(f"pharos: warning: {message}", file=sys.stderr)

    try:
        text = affected_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        print(f"pharos: cannot read {affected_path}: {exc}", file=sys.stderr)
        return 1
    try:
        affected = AffectedList.model_validate_json(text)
    except ValidationError as exc:
        print(f"{affected_path}: invalid affected-list", file=sys.stderr)
        print(exc, file=sys.stderr)
        return 1
    try:
        queue = build_queue(affected, load_usage(usage_path), warn=warn)
    except (IngestError, RankError) as exc:
        print(f"pharos: rank failed, nothing written: {exc}", file=sys.stderr)
        return 1
    for candidate in queue.items[:10]:
        item = candidate.work_item
        maintained = "maintained" if candidate.upstream_maintained else "unmaintained"
        print(
            f"{candidate.rank:>3}. {item.id} usage={candidate.usage} "
            f"severity={candidate.severity or 'unknown'} {maintained}",
            file=sys.stderr,
        )
    try:
        _write_atomically(output, queue.model_dump_json(indent=2) + "\n")
    except OSError as exc:
        print(f"pharos: cannot write {output}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    print(f"{output}: {len(queue.items)} work items")
    return 0


def _baseline(spec: Path, work_dir: Path, output: Path, runs: int) -> int:
    """Write the baseline only if the build and tests run. Return the exit code.

    Test failures and jar differences are findings: they are written and warned about,
    and the command still succeeds.
    """
    if not output.parent.is_dir():
        print(f"pharos: cannot write {output}, nothing written", file=sys.stderr)
        return 1
    try:
        result = build_baseline(spec, work_dir, runs, fetch=make_fetch(None))
    except (BuildError, IngestError) as exc:
        print(f"pharos: baseline failed, nothing written: {exc}", file=sys.stderr)
        return 1
    for difference in result.artifact.differences:
        if not difference.expected:
            print(
                f"pharos: warning: unexpected {difference.kind} difference in "
                f"{difference.path}",
                file=sys.stderr,
            )
    tests = result.tests
    if tests.failing:
        print(f"pharos: warning: {len(tests.failing)} failing tests", file=sys.stderr)
    if tests.flaky:
        print(f"pharos: warning: {len(tests.flaky)} flaky tests", file=sys.stderr)
    try:
        _write_atomically(output, result.model_dump_json(indent=2) + "\n")
    except OSError as exc:
        print(f"pharos: cannot write {output}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    total = sum(tests.tests_by_class.values())
    print(
        f"{output}: {result.artifact.entries} jar entries, "
        f"{len(result.artifact.differences)} differences "
        f"(matches: {result.artifact.matches}), {total} tests in "
        f"{len(tests.tests_by_class)} classes, {len(tests.failing)} failing, "
        f"{len(tests.flaky)} flaky, {len(tests.skipped)} skipped"
    )
    return 0


def _build(spec: Path, work_dir: Path, output_dir: Path) -> int:
    """Build a release. The record is written last, so it means the build finished."""
    try:
        record = build_release(spec, work_dir, output_dir, fetch=make_fetch(None))
    except (BuildError, IngestError) as exc:
        print(
            f"pharos: build failed, no build record was written: {exc}",
            file=sys.stderr,
        )
        return 1
    output = output_dir / RECORD_NAME
    try:
        _write_atomically(output, record.model_dump_json(indent=2) + "\n")
    except OSError as exc:
        print(f"pharos: cannot write {output}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    print(
        f"{output_dir}: {record.package} {record.version}, "
        f"{len(record.outputs)} files, {len(record.dependencies)} dependencies"
    )
    return 0


def _pin_dependencies(spec: Path, work_dir: Path, output: Path) -> int:
    """Write the pins file. A person must review it: nothing in it is checked."""
    if not output.parent.is_dir():
        print(f"pharos: cannot write {output}, nothing written", file=sys.stderr)
        return 1
    try:
        pins = pin_dependencies(spec, work_dir)
    except BuildError as exc:
        print(f"pharos: no pins were written: {exc}", file=sys.stderr)
        return 1
    try:
        _write_atomically(output, pins.model_dump_json(indent=2) + "\n")
    except OSError as exc:
        print(f"pharos: cannot write {output}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    print(
        f"{output}: {len(pins.dependencies)} dependencies, not checked. "
        "Review each new one before you commit it."
    )
    return 0


def _compare_builds(first: Path, second: Path) -> int:
    """Exit 0 when the two builds are identical, else 1 with one line per difference."""
    try:
        differences = compare_builds(first, second)
    except (OSError, ValueError) as exc:
        print(f"pharos: cannot compare the builds: {exc}", file=sys.stderr)
        return 1
    for line in differences:
        print(f"pharos: {line}", file=sys.stderr)
    if differences:
        return 1
    print(f"{first} and {second}: the files and dependencies are identical")
    return 0


def _site(
    release_dir: Path, attestations: Path, checksums: Path, page: Path, output_dir: Path
) -> int:
    try:
        reviewed = read_checksums(checksums.read_text(encoding="utf-8"))
        version_dir = build_site(release_dir, attestations, reviewed, page, output_dir)
    except (OSError, UnicodeDecodeError, SiteError) as exc:
        print(f"pharos: {exc}", file=sys.stderr)
        return 1
    print(f"pharos: wrote {version_dir}", file=sys.stderr)
    return 0
