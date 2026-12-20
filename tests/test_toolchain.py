import hashlib
import subprocess
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

import pytest
import yaml
from conftest import BASELINE_PATH, REPO, SPEC_PATH

from pharos.advisories import Response
from pharos.models import BuildBaseline, BuildSpec
from pharos.toolchain import (
    BUILD_TIMEOUT,
    DOCKER_TIMEOUT,
    GIT_TIMEOUT,
    GRADLE_MAX_WORKERS,
    PREPARE_TIMEOUT,
    PULL_TIMEOUT,
    SOURCE_TIMEOUT,
    TEST_TIMEOUT,
    TOOL_SCRIPT,
    TOOL_TIMEOUT,
    BuildError,
    Mount,
    Result,
    _container,
    _execute,
    _fetch_source,
    _gradle,
    _java_version,
    _pull_image,
    _server_platform,
    _test_run,
    build_baseline,
    gradle_command,
    load_spec,
    run_process,
)

PLATFORM = "linux/arm64"
COMMIT = "f1b128b88d734670b4e1842e9ecf41f5252c778d"


class FakeRunner:
    """Record every command and answer it with respond. No process is started."""

    def __init__(self, respond: Callable[[list[str]], Result] | None = None) -> None:
        self.calls: list[list[str]] = []
        self._respond = respond or (lambda args: Result(0, ""))

    def __call__(self, args: Sequence[str], timeout: float, log: Path) -> Result:
        self.calls.append(list(args))
        return self._respond(list(args))


def _spec() -> BuildSpec:
    return load_spec(SPEC_PATH)


def _small_spec(**updates: object) -> BuildSpec:
    """The committed spec with a one-module test list, for tests that write reports."""
    values: dict[str, object] = {"test_modules": ("core",), "minimum_tests": 1}
    values.update(updates)
    return _spec().model_copy(update=values)


def _work(tmp_path: Path) -> Path:
    work = tmp_path / "work"
    for name in ("logs", "source", "tool", "gradle-home", "published", "results"):
        (work / name).mkdir(parents=True)
    return work


def _option(args: Sequence[str], name: str) -> str:
    return args[args.index(name) + 1]


def _report(copy: Path, module: str, cases: str) -> None:
    target = copy / module / "build" / "test-results" / "test"
    target.mkdir(parents=True, exist_ok=True)
    (target / "TEST-suite.xml").write_text(
        f'<?xml version="1.0"?><testsuite name="s">{cases}</testsuite>',
        encoding="utf-8",
    )


PASSING = '<testcase classname="a.B" name="t"/>'
FAILING = '<testcase classname="a.B" name="t"><failure message="x"/></testcase>'
FAILING_TESTS_LINE = "There were failing tests. See the report at: file:///x.html"


def test_committed_spec_loads() -> None:
    spec = _spec()
    assert spec.source_commit == COMMIT
    assert spec.test_tasks == ("cleanTest", "test")
    assert len(spec.test_modules) == 21
    assert spec.minimum_tests == 23000


def test_load_spec_reports_an_invalid_spec(tmp_path: Path) -> None:
    bad = tmp_path / "spec.yaml"
    bad.write_text("package: nope\n", encoding="utf-8")

    with pytest.raises(BuildError, match="is invalid"):
        load_spec(bad)


def test_committed_baseline_matches_committed_spec() -> None:
    assert BASELINE_PATH.is_file(), "run pharos baseline to create the baseline"
    baseline = BuildBaseline.model_validate_json(
        BASELINE_PATH.read_text(encoding="utf-8")
    )
    spec = _spec()
    assert baseline.spec_sha256 == hashlib.sha256(SPEC_PATH.read_bytes()).hexdigest()
    assert baseline.source_commit == spec.source_commit
    assert baseline.image == spec.image


def test_every_gradle_run_disables_the_remote_build_cache() -> None:
    spec = _spec()
    commands = [
        gradle_command(spec, spec.prepare_tasks, offline=False),
        gradle_command(spec, spec.build_tasks, offline=True),
        gradle_command(spec, spec.test_tasks, offline=True, extra=["--continue"]),
    ]
    for command in commands:
        assert "--no-build-cache" in command
        assert "--no-scan" in command


def test_every_gradle_run_caps_the_workers() -> None:
    spec = _spec()
    commands = [
        gradle_command(spec, spec.prepare_tasks, offline=False),
        gradle_command(spec, spec.build_tasks, offline=True),
        gradle_command(spec, spec.test_tasks, offline=True, extra=["--continue"]),
    ]
    for command in commands:
        assert f"--max-workers={GRADLE_MAX_WORKERS}" in command


def test_build_and_test_run_offline_with_no_network(tmp_path: Path) -> None:
    spec = _spec()
    work = _work(tmp_path)
    runner = FakeRunner()
    for tasks, extra in ((spec.build_tasks, ()), (spec.test_tasks, ("--continue",))):
        _gradle(
            runner,
            spec,
            work,
            PLATFORM,
            phase="phase",
            source=work / "source",
            tasks=tasks,
            timeout=60,
            offline=True,
            network="none",
            extra=extra,
        )

    for args in runner.calls:
        assert _option(args, "--network") == "none"
        assert "--offline" in args[args.index("sh") :]


def test_gradle_tasks_are_passed_through_unchanged() -> None:
    spec = _spec()
    command = gradle_command(spec, spec.build_tasks, offline=True)
    assert command[-1] == ":spring-context:jar"
    assert command.count("--no-build-cache") == 1


def test_prepare_resolves_with_the_init_script_and_the_network(tmp_path: Path) -> None:
    spec = _spec()
    work = _work(tmp_path)
    runner = FakeRunner()
    _gradle(
        runner,
        spec,
        work,
        PLATFORM,
        phase="prepare",
        source=work / "source",
        tasks=spec.prepare_tasks,
        timeout=60,
        offline=False,
        network=None,
        extra=["-I", "/tool/resolve.init.gradle"],
    )

    args = runner.calls[0]
    assert "--network" not in args
    assert "--offline" not in args
    assert _option(args, "-I") == "/tool/resolve.init.gradle"


def test_every_container_is_pinned_and_locked_down(tmp_path: Path) -> None:
    spec = _spec()
    runner = FakeRunner()
    _container(
        runner,
        tmp_path / "log.txt",
        "java",
        image=spec.image,
        platform=PLATFORM,
        mounts=[Mount(tmp_path, "/work", read_only=True)],
        command=["java", "-version"],
        timeout=60,
        network="none",
    )

    args = runner.calls[0]
    assert args[args.index(spec.image)] == spec.image
    assert "@sha256:" in spec.image
    assert _option(args, "--cap-drop") == "ALL"
    assert _option(args, "--security-opt") == "no-new-privileges"
    assert _option(args, "-e") == "HOME=/tmp"
    assert _option(args, "--memory") == "6g"
    assert _option(args, "--platform") == PLATFORM
    assert _option(args, "-v") == f"{tmp_path}:/work:ro"


def test_image_is_pulled_by_digest_in_its_own_call(tmp_path: Path) -> None:
    spec = _spec()
    runner = FakeRunner()

    _pull_image(runner, spec, PLATFORM, tmp_path / "log.txt")

    assert runner.calls == [["docker", "pull", "--platform", PLATFORM, spec.image]]
    assert "@sha256:" in spec.image


def test_timeout_kills_the_named_container(tmp_path: Path) -> None:
    def respond(args: list[str]) -> Result:
        if args[1] == "run":
            raise subprocess.TimeoutExpired(args, 60)
        return Result(0, "")

    runner = FakeRunner(respond)

    with pytest.raises(BuildError, match="timed out"):
        _container(
            runner,
            tmp_path / "log.txt",
            "build",
            image=_spec().image,
            platform=PLATFORM,
            mounts=[],
            command=["true"],
            timeout=60,
        )

    name = _option(runner.calls[0], "--name")
    assert runner.calls[1] == ["docker", "kill", name]


def test_timeout_leaves_the_output_so_far_in_the_log(tmp_path: Path) -> None:
    log = tmp_path / "log.txt"
    script = "import time; print('partial output', flush=True); time.sleep(30)"

    with pytest.raises(BuildError, match="timed out"):
        _execute(run_process, [sys.executable, "-c", script], 2, log, "phase")

    assert "partial output" in log.read_text(encoding="utf-8")


def _phase_limits_total() -> int:
    # Three git steps, the fetch, the pull, the tool, prepare, build, three test runs,
    # and two docker calls (docker version and java -version). See baseline.yml.
    return (
        3 * GIT_TIMEOUT
        + SOURCE_TIMEOUT
        + PULL_TIMEOUT
        + TOOL_TIMEOUT
        + PREPARE_TIMEOUT
        + BUILD_TIMEOUT
        + 3 * TEST_TIMEOUT
        + 2 * DOCKER_TIMEOUT
    )


def test_phase_limits_add_up_to_the_documented_total() -> None:
    assert _phase_limits_total() == 12300


def test_job_timeout_leaves_twenty_minutes_over_the_phase_limits() -> None:
    workflow = yaml.safe_load(
        (REPO / ".github" / "workflows" / "baseline.yml").read_text(encoding="utf-8")
    )
    job_seconds = workflow["jobs"]["baseline"]["timeout-minutes"] * 60
    assert job_seconds - _phase_limits_total() >= 20 * 60


def test_source_commit_mismatch_is_refused(tmp_path: Path) -> None:
    work = _work(tmp_path)

    def respond(args: list[str]) -> Result:
        if "rev-parse" in args:
            return Result(0, "0" * 40 + "\n")
        return Result(0, "")

    with pytest.raises(BuildError, match="is not the pinned"):
        _fetch_source(FakeRunner(respond), _spec(), work)


def test_non_empty_work_directory_is_refused_before_anything_runs(
    tmp_path: Path,
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    (work / "leftover").write_text("old cache", encoding="utf-8")
    runner = FakeRunner()

    def unused_fetch(url: str, body: bytes | None) -> Response:
        raise AssertionError("nothing should be fetched")

    with pytest.raises(BuildError, match="not an empty directory"):
        build_baseline(SPEC_PATH, work, 3, fetch=unused_fetch, runner=runner)

    assert runner.calls == []
    assert (work / "leftover").read_text(encoding="utf-8") == "old cache"


def test_work_directory_with_a_colon_is_refused_before_anything_runs(
    tmp_path: Path,
) -> None:
    runner = FakeRunner()

    def unused_fetch(url: str, body: bytes | None) -> Response:
        raise AssertionError("nothing should be fetched")

    with pytest.raises(BuildError, match="must not contain a colon"):
        build_baseline(
            SPEC_PATH, tmp_path / "a:b", 3, fetch=unused_fetch, runner=runner
        )

    assert runner.calls == []


def test_report_copy_failure_is_a_build_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = _work(tmp_path)
    copy = tmp_path / "copy"
    _report(copy, "core", PASSING)

    def broken(source: object, target: object, **kwargs: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr("pharos.toolchain.shutil.copytree", broken)

    with pytest.raises(BuildError, match="cannot copy the reports"):
        _test_run(FakeRunner(), _small_spec(), work, PLATFORM, copy, 1)


def test_clean_run_with_every_module_is_accepted(tmp_path: Path) -> None:
    work = _work(tmp_path)
    copy = tmp_path / "copy"
    _report(copy, "core", PASSING)

    outcomes = _test_run(FakeRunner(), _small_spec(), work, PLATFORM, copy, 1)

    assert outcomes == {"core|a.B#t": ["passed"]}


def test_legitimate_failing_tests_exit_one_are_a_finding(tmp_path: Path) -> None:
    work = _work(tmp_path)
    copy = tmp_path / "copy"
    _report(copy, "core", FAILING)
    output = f"{FAILING_TESTS_LINE}\nExecution failed for task ':core:test'.\n"
    runner = FakeRunner(lambda args: Result(1, output))

    outcomes = _test_run(runner, _small_spec(), work, PLATFORM, copy, 1)

    assert outcomes == {"core|a.B#t": ["failed"]}
    assert (work / "results" / "run-1" / "core").is_dir()


def test_nonzero_exit_without_a_failing_test_is_an_error(tmp_path: Path) -> None:
    work = _work(tmp_path)
    copy = tmp_path / "copy"
    _report(copy, "core", PASSING)
    runner = FakeRunner(lambda args: Result(1, "compilation failed"))

    with pytest.raises(BuildError, match="partial"):
        _test_run(runner, _small_spec(), work, PLATFORM, copy, 1)


def test_nonzero_exit_without_reports_is_an_error(tmp_path: Path) -> None:
    work = _work(tmp_path)
    copy = tmp_path / "copy"
    copy.mkdir()

    with pytest.raises(BuildError, match="wrote no reports"):
        _test_run(
            FakeRunner(lambda args: Result(1, "")),
            _small_spec(),
            work,
            PLATFORM,
            copy,
            1,
        )


def test_exit_137_with_failing_reports_is_refused(tmp_path: Path) -> None:
    work = _work(tmp_path)
    copy = tmp_path / "copy"
    _report(copy, "core", FAILING)
    runner = FakeRunner(lambda args: Result(137, ""))

    with pytest.raises(BuildError, match="not a finished test run"):
        _test_run(runner, _small_spec(), work, PLATFORM, copy, 1)


def test_failed_compile_beside_a_real_failure_is_refused(tmp_path: Path) -> None:
    work = _work(tmp_path)
    copy = tmp_path / "copy"
    _report(copy, "core", FAILING)
    output = (
        f"{FAILING_TESTS_LINE}\n"
        "Execution failed for task ':spring-x:compileTestJava'.\n"
        "Execution failed for task ':core:test'.\n"
    )
    runner = FakeRunner(lambda args: Result(1, output))

    with pytest.raises(BuildError, match="partial"):
        _test_run(runner, _small_spec(), work, PLATFORM, copy, 1)


def test_missing_module_with_exit_zero_is_refused(tmp_path: Path) -> None:
    work = _work(tmp_path)
    copy = tmp_path / "copy"
    _report(copy, "core", PASSING)
    spec = _small_spec(test_modules=("core", "other"))

    with pytest.raises(BuildError, match=r"missing \['other'\]"):
        _test_run(FakeRunner(), spec, work, PLATFORM, copy, 1)


def test_extra_module_is_refused(tmp_path: Path) -> None:
    work = _work(tmp_path)
    copy = tmp_path / "copy"
    _report(copy, "core", PASSING)
    _report(copy, "extra", PASSING)

    with pytest.raises(BuildError, match=r"extra \['extra'\]"):
        _test_run(FakeRunner(), _small_spec(), work, PLATFORM, copy, 1)


def test_too_few_tests_is_refused(tmp_path: Path) -> None:
    work = _work(tmp_path)
    copy = tmp_path / "copy"
    _report(copy, "core", PASSING)

    with pytest.raises(BuildError, match="below the minimum"):
        _test_run(FakeRunner(), _small_spec(minimum_tests=5), work, PLATFORM, copy, 1)


@pytest.mark.parametrize(
    "message",
    [
        "Gradle build daemon disappeared unexpectedly (it may have been killed or may "
        "have crashed)",
        "Process 'Gradle Test Executor 3' finished with non-zero exit value 137",
    ],
)
def test_killed_worker_is_refused_even_with_failing_reports(
    tmp_path: Path, message: str
) -> None:
    work = _work(tmp_path)
    copy = tmp_path / "copy"
    _report(copy, "core", FAILING)
    runner = FakeRunner(lambda args: Result(1, f"{FAILING_TESTS_LINE}\n{message}"))

    with pytest.raises(BuildError, match="was killed"):
        _test_run(runner, _small_spec(), work, PLATFORM, copy, 1)


def test_tool_script_takes_its_url_and_hash_as_arguments() -> None:
    spec = _spec()
    assert spec.gradle_url not in TOOL_SCRIPT
    assert spec.gradle_sha256 not in TOOL_SCRIPT
    assert "$1" in TOOL_SCRIPT
    assert "$2" in TOOL_SCRIPT


def test_two_failed_tasks_with_one_failing_tests_line_are_refused(
    tmp_path: Path,
) -> None:
    work = _work(tmp_path)
    copy = tmp_path / "copy"
    _report(copy, "core", FAILING)
    _report(copy, "other", FAILING)
    spec = _small_spec(test_modules=("core", "other"))
    output = (
        f"{FAILING_TESTS_LINE}\n"
        "Execution failed for task ':core:test'.\n"
        "Execution failed for task ':other:test'.\n"
    )

    with pytest.raises(BuildError, match="partial"):
        _test_run(
            FakeRunner(lambda args: Result(1, output)), spec, work, PLATFORM, copy, 1
        )


def test_failed_task_whose_module_has_no_failed_case_is_refused(tmp_path: Path) -> None:
    work = _work(tmp_path)
    copy = tmp_path / "copy"
    _report(copy, "core", FAILING)
    _report(copy, "other", PASSING)
    spec = _small_spec(test_modules=("core", "other"))
    output = f"{FAILING_TESTS_LINE}\nExecution failed for task ':other:test'.\n"

    with pytest.raises(BuildError, match="has no failing test"):
        _test_run(
            FakeRunner(lambda args: Result(1, output)), spec, work, PLATFORM, copy, 1
        )


def test_two_modules_that_both_really_fail_are_accepted(tmp_path: Path) -> None:
    work = _work(tmp_path)
    copy = tmp_path / "copy"
    _report(copy, "core", FAILING)
    _report(copy, "other", FAILING)
    spec = _small_spec(test_modules=("core", "other"))
    output = (
        f"{FAILING_TESTS_LINE}\n{FAILING_TESTS_LINE}\n"
        "Execution failed for task ':core:test'.\n"
        "Execution failed for task ':other:test'.\n"
    )

    outcomes = _test_run(
        FakeRunner(lambda args: Result(1, output)), spec, work, PLATFORM, copy, 1
    )

    assert set(outcomes) == {"core|a.B#t", "other|a.B#t"}


def test_docker_warning_before_the_platform_is_ignored(tmp_path: Path) -> None:
    runner = FakeRunner(lambda args: Result(0, "WARNING: odd config\nlinux/arm64\n"))

    assert _server_platform(runner, tmp_path / "log.txt") == "linux/arm64"


def test_missing_platform_is_refused(tmp_path: Path) -> None:
    runner = FakeRunner(lambda args: Result(0, "WARNING: odd config\n"))

    with pytest.raises(BuildError, match="did not report a server platform"):
        _server_platform(runner, tmp_path / "log.txt")


def test_warning_before_the_jdk_version_is_ignored(tmp_path: Path) -> None:
    runner = FakeRunner(
        lambda args: Result(0, 'WARNING: odd\nopenjdk version "1.8.0_422"\n')
    )

    version = _java_version(runner, _spec(), PLATFORM, tmp_path / "log.txt")

    assert version == "1.8.0_422"


def test_git_warning_before_the_commit_is_ignored(tmp_path: Path) -> None:
    work = _work(tmp_path)

    def respond(args: list[str]) -> Result:
        if "rev-parse" in args:
            return Result(0, f"warning: something\n{COMMIT}\n")
        return Result(0, "")

    # The commit check passes, and the run then stops at the archive it cannot unpack.
    with pytest.raises(BuildError, match="cannot unpack the source"):
        _fetch_source(FakeRunner(respond), _spec(), work)


def test_unwritable_log_is_reported_as_a_log_error(tmp_path: Path) -> None:
    runner = FakeRunner()

    # tmp_path is a directory, so it cannot be opened as the log file.
    with pytest.raises(BuildError, match="cannot write the log"):
        _execute(runner, ["docker", "version"], 60, tmp_path, "docker")

    assert runner.calls == []
