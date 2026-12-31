"""Test results and jar comparison for the build baseline (#8). Pure logic, no I/O.

read_results() parses the JUnit XML that Gradle writes for one run. classify() turns
several runs into a TestBaseline. compare_jars() compares a built jar with the
published one, entry by entry. Names are the same for every run only if the tests
are deterministic, so classify() reports what changed rather than assuming it did not.
"""

import hashlib
import re
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path

from pharos.models import (
    ArtifactComparison,
    ArtifactRef,
    ChangedEntry,
    EntryDifference,
    ExpectedDifference,
    TestBaseline,
)

# Outcomes of one run, by name. A name can repeat, so each name keeps a list.
Outcomes = dict[str, list[str]]


def _outcome(case: ET.Element) -> str:
    if case.find("failure") is not None or case.find("error") is not None:
        return "failed"
    if case.find("skipped") is not None:
        return "skipped"
    return "passed"


# The XML declaration and comments that may precede the root element. A DTD can only
# appear here, before the root, so output that merely contains "<!DOCTYPE" is fine.
_PROLOG = re.compile(r"\A\ufeff?(\s*(<\?.*?\?>|<!--.*?-->))*\s*", re.DOTALL)


def _class_of(key: str) -> str:
    return key.partition("#")[0]


def read_results(directory: Path) -> Outcomes:
    """Return the outcome of every test case in one run's JUnit reports.

    The reports are read from `<module>/build/test-results/test/*.xml` under directory.
    A DTD in the prolog is rejected, as in maven.parse_metadata. Entities can only be
    declared in a DTD, so this also rules them out.
    """
    outcomes: Outcomes = {}
    for report in sorted(directory.glob("*/build/test-results/test/*.xml")):
        module = report.relative_to(directory).parts[0]
        text = report.read_text(encoding="utf-8")
        prolog = _PROLOG.match(text)
        assert prolog is not None  # the pattern matches the empty string too
        if text[prolog.end() :].startswith("<!DOCTYPE"):
            raise ValueError(f"{report.name} must not declare a DTD")
        try:
            root = ET.fromstring(text)
        except ET.ParseError as exc:
            raise ValueError(f"{report.name} is not well-formed XML") from exc
        for case in root.iter("testcase"):
            key = f"{module}|{case.get('classname', '')}#{case.get('name', '')}"
            outcomes.setdefault(key, []).append(_outcome(case))
    return outcomes


def classify(runs: Sequence[Mapping[str, Sequence[str]]]) -> TestBaseline:
    """Turn the outcomes of several runs into a TestBaseline.

    A name present in every run is failing if it always fails, skipped if it is always
    skipped, and flaky if its outcomes differ. A name missing from some run is grouped
    with the other missing names of its class as `module|class#*`. That group is failing
    if some name in it fails in every run, and flaky if it fails in some. A class whose
    total differs between runs is flaky as `#*`. Either way its class is unstable.
    """
    if len(runs) < 2:
        raise ValueError("at least two runs are needed to tell flaky from stable")
    totals: list[Counter[str]] = []
    for run in runs:
        total: Counter[str] = Counter()
        for key, outcomes in run.items():
            total[_class_of(key)] += len(outcomes)
        totals.append(total)
    classes = {_class_of(key) for run in runs for key in run}
    counts_differ = {
        cls for cls in classes if len({total[cls] for total in totals}) > 1
    }

    failing: set[str] = set()
    flaky: set[str] = set()
    skipped: set[str] = set()
    unstable: set[str] = set()
    missing: dict[str, set[str]] = {}
    for key in sorted({key for run in runs for key in run}):
        if all(key in run for run in runs):
            # The same name can repeat, so compare each run's sorted list of outcomes.
            mixes = {tuple(sorted(run[key])) for run in runs}
            if len(mixes) > 1:
                flaky.add(key)
            else:
                mix = mixes.pop()
                if "failed" in mix:
                    failing.add(key)
                elif set(mix) == {"skipped"}:
                    skipped.add(key)
        else:
            cls = _class_of(key)
            missing.setdefault(cls, set()).add(key)
            unstable.add(cls)

    for cls in sorted(classes):
        if cls not in missing and cls not in counts_differ:
            continue
        unstable.add(cls)
        names = missing.get(cls, set())
        failed_runs = sum(
            1
            for run in runs
            if any("failed" in run[key] for key in names if key in run)
        )
        group = f"{cls}#*"
        if names and failed_runs == len(runs):
            failing.add(group)
        elif failed_runs or cls in counts_differ:
            flaky.add(group)

    return TestBaseline(
        runs=len(runs),
        tests_by_class=dict(sorted(totals[0].items())),
        failing=tuple(sorted(failing)),
        flaky=tuple(sorted(flaky)),
        skipped=tuple(sorted(skipped)),
        unstable_names=tuple(sorted(unstable)),
    )


def _equal_without(left: bytes, right: bytes, pattern: str) -> bool:
    """Whether two entries are equal once pattern is removed from both."""
    try:
        return re.sub(pattern, "", left.decode("utf-8")) == re.sub(
            pattern, "", right.decode("utf-8")
        )
    except UnicodeDecodeError:
        return False


def compare_jars(
    built: Path,
    published: Path,
    reference: ArtifactRef,
    expected: Sequence[ExpectedDifference],
    changed: Sequence[ChangedEntry] = (),
) -> ArtifactComparison:
    """Compare a built jar with the published one, entry by entry.

    A content difference is expected only when its entry is listed in expected and the
    two sides are equal after that entry's pattern is removed, or when the entry is
    listed in changed and the built side has the SHA-256 pinned there. An entry that is
    added or removed is never expected. Raises ValueError when either jar has two
    entries with the same name.
    """
    with zipfile.ZipFile(built) as left, zipfile.ZipFile(published) as right:
        built_names = left.namelist()
        published_names = right.namelist()
        for names in (built_names, published_names):
            if len(set(names)) != len(names):
                raise ValueError("a jar has duplicate entry names")
        rules = {rule.path: rule for rule in expected}
        pinned = {entry.path: entry for entry in changed}
        built_set = set(built_names)
        published_set = set(published_names)
        common = sorted(built_set & published_set)

        differences: list[EntryDifference] = []
        for name in sorted(built_set - published_set):
            differences.append(
                EntryDifference(path=name, kind="only_built", expected=False)
            )
        for name in sorted(published_set - built_set):
            differences.append(
                EntryDifference(path=name, kind="only_published", expected=False)
            )
        for name in common:
            before = left.read(name)
            after = right.read(name)
            if before == after:
                continue
            rule = rules.get(name)
            entry = pinned.get(name)
            allowed = False
            reason = None
            if entry is not None:
                digest = hashlib.sha256(before).hexdigest()
                allowed = digest == entry.sha256
                reason = (
                    entry.reason
                    if allowed
                    else f"it has sha256 {digest}, not the pinned one"
                )
            elif rule is not None and _equal_without(before, after, rule.pattern):
                allowed = True
                reason = rule.reason
            differences.append(
                EntryDifference(
                    path=name,
                    kind="content",
                    expected=allowed,
                    reason=reason,
                )
            )
        same_timestamps = all(
            left.getinfo(name).date_time == right.getinfo(name).date_time
            for name in common
        )

    differences.sort(key=lambda difference: (difference.path, difference.kind))
    return ArtifactComparison(
        built_sha256=hashlib.sha256(built.read_bytes()).hexdigest(),
        published=reference,
        entries=len(built_names),
        identical=not differences,
        same_entry_order=built_names == published_names,
        same_timestamps=same_timestamps,
        differences=tuple(differences),
        matches=all(difference.expected for difference in differences),
    )
