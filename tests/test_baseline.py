import hashlib
import zipfile
from pathlib import Path

import pytest

from pharos.baseline import classify, compare_jars, read_results
from pharos.models import ArtifactRef, ChangedEntry, ExpectedDifference

NOTICE = "META-INF/notice.txt"
RULE = ExpectedDifference(
    path=NOTICE,
    pattern=r"Copyright \(c\) 2002-\d{4}",
    reason="The year comes from the build date.",
)
REFERENCE = ArtifactRef(
    uri="https://repo1.maven.org/maven2/org/example/demo/1.0/demo-1.0.jar",
    sha256="0" * 64,
    media_type="application/java-archive",
)


def _report(directory: Path, module: str, cases: str) -> None:
    target = directory / module / "build" / "test-results" / "test"
    target.mkdir(parents=True, exist_ok=True)
    (target / "TEST-suite.xml").write_text(
        f'<?xml version="1.0"?><testsuite name="suite">{cases}</testsuite>',
        encoding="utf-8",
    )


PASS = '<testcase classname="{cls}" name="{name}"/>'
FAIL = '<testcase classname="{cls}" name="{name}"><failure message="x"/></testcase>'
SKIP = '<testcase classname="{cls}" name="{name}"><skipped/></testcase>'


def test_read_results_keeps_every_outcome_of_a_repeated_name(tmp_path: Path) -> None:
    cases = PASS.format(cls="a.B", name="t") + FAIL.format(cls="a.B", name="t")
    _report(tmp_path, "core", cases + SKIP.format(cls="a.C", name="s"))

    assert read_results(tmp_path) == {
        "core|a.B#t": ["passed", "failed"],
        "core|a.C#s": ["skipped"],
    }


def test_read_results_rejects_a_dtd(tmp_path: Path) -> None:
    _report(tmp_path, "core", "")
    report = tmp_path / "core" / "build" / "test-results" / "test" / "TEST-suite.xml"
    report.write_text(
        '<!DOCTYPE x [<!ENTITY e "y">]><testsuite name="s"/>', encoding="utf-8"
    )

    with pytest.raises(ValueError, match="must not declare a DTD"):
        read_results(tmp_path)


def test_doctype_inside_test_output_is_not_a_dtd(tmp_path: Path) -> None:
    output = "<system-out><![CDATA[<!DOCTYPE html><html/>]]></system-out>"
    _report(tmp_path, "core", PASS.format(cls="a.B", name="t") + output)

    assert read_results(tmp_path) == {"core|a.B#t": ["passed"]}


@pytest.mark.parametrize(
    "prolog",
    [
        '<!DOCTYPE x [<!ENTITY e "y">]>',
        '<?xml version="1.0"?><!-- note --><!DOCTYPE x SYSTEM "x.dtd">',
    ],
)
def test_dtd_in_the_prolog_is_rejected(tmp_path: Path, prolog: str) -> None:
    _report(tmp_path, "core", "")
    report = tmp_path / "core" / "build" / "test-results" / "test" / "TEST-suite.xml"
    report.write_text(f'{prolog}<testsuite name="s"/>', encoding="utf-8")

    with pytest.raises(ValueError, match="must not declare a DTD"):
        read_results(tmp_path)


def test_always_failing_name_is_failing() -> None:
    runs = [{"core|a.B#t": ["failed"]}, {"core|a.B#t": ["failed"]}]

    baseline = classify(runs)

    assert baseline.failing == ("core|a.B#t",)
    assert baseline.flaky == ()
    assert baseline.unstable_names == ()


def test_name_whose_outcome_differs_between_runs_is_flaky() -> None:
    runs = [{"core|a.B#t": ["passed"]}, {"core|a.B#t": ["failed"]}]

    baseline = classify(runs)

    assert baseline.flaky == ("core|a.B#t",)
    assert baseline.failing == ()


def test_repeated_name_with_the_same_failing_mix_every_run_is_failing() -> None:
    runs = [
        {"core|a.B#t": ["passed", "failed"]},
        {"core|a.B#t": ["failed", "passed"]},
    ]

    baseline = classify(runs)

    assert baseline.failing == ("core|a.B#t",)
    assert baseline.flaky == ()


def test_repeated_name_whose_mix_changes_between_runs_is_flaky() -> None:
    runs = [
        {"core|a.B#t": ["passed", "failed"]},
        {"core|a.B#t": ["passed", "passed"]},
    ]

    baseline = classify(runs)

    assert baseline.flaky == ("core|a.B#t",)
    assert baseline.failing == ()


def test_always_skipped_name_is_skipped() -> None:
    runs = [{"core|a.B#t": ["skipped"]}, {"core|a.B#t": ["skipped"]}]

    assert classify(runs).skipped == ("core|a.B#t",)


def test_random_names_that_all_pass_make_the_class_unstable_only() -> None:
    runs = [
        {"core|a.B#case[1] 1234": ["passed"]},
        {"core|a.B#case[1] 9876": ["passed"]},
    ]

    baseline = classify(runs)

    assert baseline.unstable_names == ("core|a.B",)
    assert baseline.failing == ()
    assert baseline.flaky == ()
    assert baseline.tests_by_class == {"core|a.B": 1}


def test_random_names_that_fail_in_every_run_are_failing() -> None:
    runs = [{"core|a.B#case 1": ["failed"]}, {"core|a.B#case 2": ["failed"]}]

    baseline = classify(runs)

    assert baseline.failing == ("core|a.B#*",)
    assert baseline.unstable_names == ("core|a.B",)


def test_random_names_that_fail_in_some_runs_are_flaky() -> None:
    runs = [{"core|a.B#case 1": ["failed"]}, {"core|a.B#case 2": ["passed"]}]

    baseline = classify(runs)

    assert baseline.flaky == ("core|a.B#*",)
    assert baseline.failing == ()


def test_class_total_that_changes_between_runs_is_flaky() -> None:
    runs = [
        {"core|a.B#a": ["passed"]},
        {"core|a.B#a": ["passed", "passed"]},
    ]

    baseline = classify(runs)

    # The name's own outcomes changed too, so it is flaky as well as its class total.
    assert baseline.flaky == ("core|a.B#*", "core|a.B#a")
    assert baseline.unstable_names == ("core|a.B",)
    assert baseline.tests_by_class == {"core|a.B": 1}


def test_classify_needs_two_runs() -> None:
    with pytest.raises(ValueError, match="two runs"):
        classify([{"core|a.B#t": ["passed"]}])


def _jar(path: Path, entries: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w") as jar:
        for name, data in entries.items():
            jar.writestr(name, data)
    return path


NOTICE_2024 = b"Spring Framework 5.3.39\nCopyright (c) 2002-2024 Pivotal, Inc.\n"
NOTICE_2026 = b"Spring Framework 5.3.39\nCopyright (c) 2002-2026 Pivotal, Inc.\n"
CLASS = b"\xca\xfe\xba\xbe class body"


def test_identical_jars_match_with_no_difference(tmp_path: Path) -> None:
    built = _jar(tmp_path / "built.jar", {NOTICE: NOTICE_2024, "a/A.class": CLASS})
    published = _jar(tmp_path / "pub.jar", {NOTICE: NOTICE_2024, "a/A.class": CLASS})

    result = compare_jars(built, published, REFERENCE, [RULE])

    assert result.identical
    assert result.matches
    assert result.differences == ()
    assert result.entries == 2
    assert result.same_entry_order


def test_year_only_difference_in_the_expected_entry_matches(tmp_path: Path) -> None:
    built = _jar(tmp_path / "built.jar", {NOTICE: NOTICE_2026, "a/A.class": CLASS})
    published = _jar(tmp_path / "pub.jar", {NOTICE: NOTICE_2024, "a/A.class": CLASS})

    result = compare_jars(built, published, REFERENCE, [RULE])

    assert result.matches
    assert not result.identical
    assert [(d.path, d.expected) for d in result.differences] == [(NOTICE, True)]
    assert result.differences[0].reason == RULE.reason


def test_year_plus_other_text_in_the_same_entry_is_unexpected(tmp_path: Path) -> None:
    changed = NOTICE_2026.replace(b"Pivotal", b"Someone Else")
    built = _jar(tmp_path / "built.jar", {NOTICE: changed})
    published = _jar(tmp_path / "pub.jar", {NOTICE: NOTICE_2024})

    result = compare_jars(built, published, REFERENCE, [RULE])

    assert not result.matches
    assert [(d.path, d.expected) for d in result.differences] == [(NOTICE, False)]


def test_year_change_without_a_rule_is_unexpected(tmp_path: Path) -> None:
    built = _jar(tmp_path / "built.jar", {NOTICE: NOTICE_2026})
    published = _jar(tmp_path / "pub.jar", {NOTICE: NOTICE_2024})

    result = compare_jars(built, published, REFERENCE, [])

    assert not result.matches


def test_changed_class_is_unexpected(tmp_path: Path) -> None:
    built = _jar(tmp_path / "built.jar", {"a/A.class": CLASS + b"!"})
    published = _jar(tmp_path / "pub.jar", {"a/A.class": CLASS})

    result = compare_jars(built, published, REFERENCE, [RULE])

    assert not result.matches
    assert result.differences[0].kind == "content"


def test_extra_entry_in_the_build_is_unexpected(tmp_path: Path) -> None:
    built = _jar(tmp_path / "built.jar", {"a/A.class": CLASS, "a/B.class": CLASS})
    published = _jar(tmp_path / "pub.jar", {"a/A.class": CLASS})

    result = compare_jars(built, published, REFERENCE, [])

    assert not result.matches
    assert [(d.path, d.kind) for d in result.differences] == [
        ("a/B.class", "only_built")
    ]


def test_different_entry_order_is_recorded_but_is_not_a_difference(
    tmp_path: Path,
) -> None:
    built = _jar(tmp_path / "built.jar", {"a/A.class": CLASS, "a/B.class": CLASS})
    published = _jar(tmp_path / "pub.jar", {"a/B.class": CLASS, "a/A.class": CLASS})

    result = compare_jars(built, published, REFERENCE, [])

    assert result.identical
    assert not result.same_entry_order


def _duplicated_jar(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as jar:
        jar.writestr("a/A.class", CLASS)
        jar.writestr("a/A.class", CLASS)
    return path


def test_duplicate_entry_names_are_rejected(tmp_path: Path) -> None:
    with pytest.warns(UserWarning, match="Duplicate name"):
        built = _duplicated_jar(tmp_path / "built.jar")
    published = _jar(tmp_path / "pub.jar", {"a/A.class": CLASS})

    with pytest.raises(ValueError, match="duplicate"):
        compare_jars(built, published, REFERENCE, [])


FIXED = ChangedEntry(
    path="a/A.class",
    reason="The fix.",
    sha256=hashlib.sha256(CLASS + b"!").hexdigest(),
)


def test_listed_changed_binary_entry_is_expected(tmp_path: Path) -> None:
    built = _jar(tmp_path / "built.jar", {"a/A.class": CLASS + b"!"})
    published = _jar(tmp_path / "pub.jar", {"a/A.class": CLASS})

    result = compare_jars(built, published, REFERENCE, [], changed=[FIXED])

    assert result.matches
    assert [(d.path, d.expected, d.reason) for d in result.differences] == [
        ("a/A.class", True, "The fix.")
    ]


def test_listed_changed_entry_with_other_content_is_unexpected(tmp_path: Path) -> None:
    built = _jar(tmp_path / "built.jar", {"a/A.class": CLASS + b"?"})
    published = _jar(tmp_path / "pub.jar", {"a/A.class": CLASS})

    result = compare_jars(built, published, REFERENCE, [], changed=[FIXED])

    digest = hashlib.sha256(CLASS + b"?").hexdigest()
    assert not result.matches
    assert [(d.path, d.expected, d.reason) for d in result.differences] == [
        ("a/A.class", False, f"it has sha256 {digest}, not the pinned one")
    ]


def test_unlisted_changed_entry_is_still_unexpected(tmp_path: Path) -> None:
    built = _jar(tmp_path / "built.jar", {"a/B.class": CLASS + b"!"})
    published = _jar(tmp_path / "pub.jar", {"a/B.class": CLASS})

    result = compare_jars(built, published, REFERENCE, [], changed=[FIXED])

    assert not result.matches


@pytest.mark.parametrize("side", ["only_built", "only_published"])
def test_listed_entry_that_is_added_or_removed_is_unexpected(
    tmp_path: Path, side: str
) -> None:
    both = {"a/B.class": CLASS}
    more = {**both, "a/A.class": CLASS}
    built = _jar(tmp_path / "built.jar", more if side == "only_built" else both)
    published = _jar(tmp_path / "pub.jar", both if side == "only_built" else more)

    result = compare_jars(built, published, REFERENCE, [], changed=[FIXED])

    assert not result.matches
    assert [(d.kind, d.expected) for d in result.differences] == [(side, False)]
