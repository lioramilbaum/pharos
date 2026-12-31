import hashlib
import io
import json
import subprocess
import sys
import tarfile
import zipfile
from collections.abc import Callable, Sequence
from pathlib import Path

import pytest
import yaml
from conftest import BASELINE_PATH, RELEASE_SPEC_PATH, REPO, SPEC_PATH

from pharos.advisories import Response
from pharos.models import BuildBaseline, BuildSpec, DependencyPins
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
    build_release,
    gradle_command,
    load_release_spec,
    load_spec,
    pin_dependencies,
    run_process,
)
from pharos.vex import release_vex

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


def _git(repo: Path, *args: str) -> str:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
    command = ["git", "-C", str(repo), *identity, *args]
    return subprocess.run(
        command, check=True, capture_output=True, text=True
    ).stdout.strip()


def _fork(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    """A local repository with a reviewed branch and a commit that is not on it."""
    repo = tmp_path / "fork"
    repo.mkdir()
    _git(repo, "init", "--quiet", "--initial-branch=pharos/5.3.39")
    # GitHub allows both of these.
    _git(repo, "config", "uploadpack.allowFilter", "true")
    _git(repo, "config", "uploadpack.allowAnySHA1InWant", "true")
    commits = {}
    for name in ("fix", "tip"):
        (repo / name).write_text(name, encoding="utf-8")
        _git(repo, "add", name)
        _git(repo, "commit", "--quiet", "--no-gpg-sign", "-m", name)
        commits[name] = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "--quiet", "-b", "other", commits["fix"])
    _git(repo, "commit", "--quiet", "--no-gpg-sign", "--allow-empty", "-m", "stray")
    commits["stray"] = _git(repo, "rev-parse", "HEAD")
    return repo, commits


# These three run the real git on a local repository, with no network.
@pytest.mark.parametrize("name", ["fix", "tip"])
def test_commit_on_the_reviewed_branch_is_accepted(tmp_path: Path, name: str) -> None:
    repo, commits = _fork(tmp_path)
    work = _work(tmp_path)
    spec = _small_spec(source_repository=repo.as_uri(), source_commit=commits[name])

    _fetch_source(run_process, spec, work, "pharos/5.3.39")

    assert (work / "source" / "build" / "fix").read_text(encoding="utf-8") == "fix"


def test_commit_off_the_reviewed_branch_is_refused(tmp_path: Path) -> None:
    repo, commits = _fork(tmp_path)
    work = _work(tmp_path)
    spec = _small_spec(source_repository=repo.as_uri(), source_commit=commits["stray"])

    # The repository serves the commit, so only the branch check can refuse it.
    with pytest.raises(BuildError, match=r"is not on branch pharos/5\.3\.39"):
        _fetch_source(run_process, spec, work, "pharos/5.3.39")

    assert not (work / "source" / "build").exists()


def test_missing_reviewed_branch_is_refused(tmp_path: Path) -> None:
    repo, commits = _fork(tmp_path)
    spec = _small_spec(source_repository=repo.as_uri(), source_commit=commits["fix"])

    with pytest.raises(BuildError, match="git fetch of branch pharos/6 failed"):
        _fetch_source(run_process, spec, _work(tmp_path), "pharos/6")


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


FORK_COMMIT = "78f960b4b39a65d63fe2cf5f453f875663b56090"
DATA_BINDER = "org/springframework/validation/DataBinder.class"
MAIN_JAR = "spring-context-5.3.39.1-pharos.jar"
CACHE_KEY = "org.example/demo/1.0/abc/demo-1.0.jar"
DEPENDENCY_SHA256 = hashlib.sha256(b"dependency").hexdigest()
INIT = "/tool/release.init.gradle"


def _jar_bytes(version: str, binder: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as jar:
        for name in ("MANIFEST.MF", "notice.txt", "license.txt"):
            jar.writestr(f"META-INF/{name}", f"Spring {version}\n")
        jar.writestr(DATA_BINDER, binder)
    return buffer.getvalue()


PUBLISHED_JAR = _jar_bytes("5.3.39", b"\xca\xfe old")
FIXED_CLASS = b"\xca\xfe fixed"
BUILT_JAR = _jar_bytes("5.3.39.1-pharos", FIXED_CLASS)


DATA_BINDER_SOURCE = "org/springframework/validation/DataBinder.java"


def _entry(name: str, data: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as jar:
        jar.writestr(name, data)
    return buffer.getvalue()


def _other_files(version: str, jar: bytes, source: bytes) -> dict[str, bytes]:
    """The files of a release besides the main jar, by what follows the version."""
    name = f"spring-context-{version}.jar"
    module = {
        "component": {"module": "spring-context", "version": version},
        "files": [
            {"name": name, "url": name, "size": len(jar)}
            | {
                algorithm: hashlib.new(algorithm, jar).hexdigest()
                for algorithm in ("sha512", "sha256", "sha1", "md5")
            }
        ],
    }
    return {
        "-sources.jar": _entry(DATA_BINDER_SOURCE, source),
        "-javadoc.jar": _entry("index.html", version.encode()),
        ".pom": (
            "<project>\n  <groupId>org.springframework</groupId>\n"
            "  <artifactId>spring-context</artifactId>\n"
            f"  <version>{version}</version>\n"
            "  <dependencies>\n    <dependency>\n"
            "      <groupId>org.springframework</groupId>\n"
            "      <artifactId>spring-core</artifactId>\n"
            "      <version>5.3.39</version>\n"
            "    </dependency>\n  </dependencies>\n</project>\n"
        ).encode(),
        ".module": json.dumps(module, indent=2).encode(),
    }


PUBLISHED_FILES = _other_files("5.3.39", PUBLISHED_JAR, b"old")


def _release_files(tmp_path: Path, **updates: object) -> Path:
    """A release spec beside a toolchain spec whose published jar is PUBLISHED_JAR.

    The other published files are PUBLISHED_FILES.
    """
    toolchain = yaml.safe_load(SPEC_PATH.read_text(encoding="utf-8"))
    toolchain["published_sha256"] = hashlib.sha256(PUBLISHED_JAR).hexdigest()
    (tmp_path / "toolchain.yaml").write_text(
        yaml.safe_dump(toolchain), encoding="utf-8"
    )
    release = yaml.safe_load(RELEASE_SPEC_PATH.read_text(encoding="utf-8"))
    release["toolchain"] = "toolchain.yaml"
    release["dependencies"] = "pins.json"
    release["changed_entries"][0]["sha256"] = hashlib.sha256(FIXED_CLASS).hexdigest()
    release["changed_sources"][0]["sha256"] = hashlib.sha256(b"fixed").hexdigest()
    for item in release["outputs"]:
        suffix = item["name"].removeprefix("spring-context-5.3.39.1-pharos")
        if suffix != ".jar":
            digest = hashlib.sha256(PUBLISHED_FILES[suffix]).hexdigest()
            item["published_sha256"] = digest
    release.update(updates)
    path = tmp_path / "release.yaml"
    path.write_text(yaml.safe_dump(release), encoding="utf-8")
    _pin(tmp_path, {CACHE_KEY: DEPENDENCY_SHA256})
    return path


def _pin(tmp_path: Path, dependencies: dict[str, str]) -> None:
    (tmp_path / "pins.json").write_text(
        json.dumps({"dependencies": dependencies}), encoding="utf-8"
    )


class ReleaseDocker:
    """Answer the commands of a release build, and create the files they would."""

    def __init__(
        self,
        *,
        jar: bytes = BUILT_JAR,
        others: dict[str, bytes] | None = None,
        missing: str | None = None,
        symlink: str | None = None,
        linked_directory: Path | None = None,
        source_file: str = "README",
    ) -> None:
        self.source_file = source_file
        self.jar = jar
        self.others = _other_files("5.3.39.1-pharos", jar, b"fixed") | (others or {})
        self.missing = missing
        self.symlink = symlink
        self.linked_directory = linked_directory

    def __call__(self, args: list[str]) -> Result:
        if args[:2] == ["docker", "version"]:
            return Result(0, "linux/arm64\n")
        if "rev-parse" in args:
            return Result(0, f"{FORK_COMMIT}\n")
        if "archive" in args:
            output = next(a for a in args if a.startswith("--output="))
            with tarfile.open(output.removeprefix("--output="), "w") as tar:
                tar.addfile(tarfile.TarInfo(self.source_file), io.BytesIO())
            return Result(0, "")
        if args[:2] != ["docker", "run"]:
            return Result(0, "")
        if "java" in args:
            return Result(0, 'openjdk version "1.8.0_422"\n')
        mounts = {
            args[i + 1].split(":")[1]: Path(args[i + 1].split(":")[0])
            for i, arg in enumerate(args)
            if arg == "-v"
        }
        if "pharos-tool" in args:
            gradle = mounts["/tool"] / "gradle-7.5.1" / "bin" / "gradle"
            gradle.parent.mkdir(parents=True)
            gradle.write_text("", encoding="utf-8")
        elif "--offline" not in args:
            cached = mounts["/gradle-home"] / "caches/modules-2/files-2.1" / CACHE_KEY
            cached.parent.mkdir(parents=True)
            cached.write_bytes(b"dependency")
        else:
            # Build code can write to the cache too. None of this may be recorded.
            files = mounts["/gradle-home"] / "caches/modules-2/files-2.1"
            (files / CACHE_KEY).write_bytes(b"changed by the build")
            (files / "added-by-the-build.jar").write_bytes(b"added")
            self._outputs(mounts["/work"])
        return Result(0, "")

    def _outputs(self, source: Path) -> None:
        if self.linked_directory is not None:
            # The POM and module file are then regular files, outside the source copy.
            self.linked_directory.mkdir()
            publications = source / "spring-context" / "build" / "publications"
            publications.mkdir(parents=True)
            (publications / "mavenJava").symlink_to(self.linked_directory)
        for output in load_release_spec(RELEASE_SPEC_PATH).outputs:
            if output.name == self.missing:
                continue
            target = source / output.path
            target.parent.mkdir(parents=True, exist_ok=True)
            if output.name == self.symlink:
                target.symlink_to("/etc/hosts")
            elif output.name == MAIN_JAR:
                target.write_bytes(self.jar)
            else:
                suffix = output.name.removeprefix("spring-context-5.3.39.1-pharos")
                target.write_bytes(self.others[suffix])


def _publisher(url: str, body: bytes | None) -> Response:
    """Serve the published files, and nothing at any other address."""
    base = (
        "https://repo1.maven.org/maven2/org/springframework/spring-context/5.3.39/"
        "spring-context-5.3.39"
    )
    assert url.startswith(base)
    files = {".jar": PUBLISHED_JAR, **PUBLISHED_FILES}
    return Response(files[url.removeprefix(base)], None)


def _gradle_runs(runner: FakeRunner) -> list[list[str]]:
    return [args for args in runner.calls if "--no-daemon" in args]


def test_committed_release_spec_matches_its_toolchain_spec() -> None:
    release = load_release_spec(RELEASE_SPEC_PATH)
    toolchain = load_spec(RELEASE_SPEC_PATH.parent / release.toolchain)

    assert (RELEASE_SPEC_PATH.parent / release.toolchain).resolve() == SPEC_PATH
    assert (release.package, release.base_version) == (
        toolchain.package,
        toolchain.version,
    )
    assert release.source_commit == FORK_COMMIT
    assert release.platform == "linux/amd64"
    assert release.version == "5.3.39.1-pharos"
    pins = RELEASE_SPEC_PATH.parent / release.dependencies
    assert DependencyPins.model_validate_json(pins.read_bytes()).dependencies


def test_release_build_writes_the_outputs_and_the_record(tmp_path: Path) -> None:
    spec_path = _release_files(tmp_path)
    runner = FakeRunner(ReleaseDocker())
    work = tmp_path / "work"
    output = tmp_path / "out"

    record = build_release(spec_path, work, output, fetch=_publisher, runner=runner)

    names = sorted(path.name for path in output.iterdir())
    assert names == sorted(record.outputs)
    assert len(names) == 7
    assert "spring-context-5.3.39.1-pharos.pom" in names
    assert "spring-context-5.3.39.1-pharos.module" in names
    for name, digest in record.outputs.items():
        assert hashlib.sha256((output / name).read_bytes()).hexdigest() == digest
    assert record.dependencies == {CACHE_KEY: hashlib.sha256(b"dependency").hexdigest()}
    assert record.version == "5.3.39.1-pharos"
    assert record.source_commit == FORK_COMMIT
    assert record.platform == "linux/amd64"
    assert record.java_version == "1.8.0_422"
    assert record.spec_sha256 == hashlib.sha256(spec_path.read_bytes()).hexdigest()
    assert (
        record.toolchain_sha256
        == hashlib.sha256((tmp_path / "toolchain.yaml").read_bytes()).hexdigest()
    )
    assert (work / "tool" / "release.init.gradle").is_file()


def test_release_build_writes_the_sbom_of_the_built_files(tmp_path: Path) -> None:
    outputs = [tmp_path / "out1", tmp_path / "out2"]
    for number, output in enumerate(outputs):
        record = build_release(
            _release_files(tmp_path),
            tmp_path / f"work{number}",
            output,
            fetch=_publisher,
            runner=FakeRunner(ReleaseDocker()),
        )

    name = "spring-context-5.3.39.1-pharos.cdx.json"
    first, second = ((output / name).read_bytes() for output in outputs)
    assert first == second
    sbom = json.loads(first)
    assert sbom["metadata"]["component"]["hashes"] == [
        {"alg": "SHA-256", "content": record.outputs[MAIN_JAR]}
    ]
    assert [component["name"] for component in sbom["components"]] == ["spring-core"]


def test_release_build_writes_the_vex_of_the_built_jar(tmp_path: Path) -> None:
    spec_path = _release_files(tmp_path)
    output = tmp_path / "out"

    record = build_release(
        spec_path,
        tmp_path / "work",
        output,
        fetch=_publisher,
        runner=FakeRunner(ReleaseDocker()),
    )

    built = (output / "spring-context-5.3.39.1-pharos.vex.json").read_bytes()
    jar_sha256 = record.outputs[MAIN_JAR]
    assert built == release_vex(load_release_spec(spec_path), jar_sha256)
    assert jar_sha256 in built.decode()


def test_release_commit_off_its_branch_stops_before_any_upstream_code(
    tmp_path: Path,
) -> None:
    docker = ReleaseDocker()
    runner = FakeRunner(
        lambda args: Result(1, "") if "merge-base" in args else docker(args)
    )
    output = tmp_path / "out"

    with pytest.raises(BuildError, match=r"is not on branch pharos/5\.3\.39"):
        build_release(
            _release_files(tmp_path),
            tmp_path / "work",
            output,
            fetch=_publisher,
            runner=runner,
        )

    assert _gradle_runs(runner) == []
    assert not output.exists()


def test_release_build_runs_the_fork_commit_on_amd64(tmp_path: Path) -> None:
    runner = FakeRunner(ReleaseDocker())

    build_release(
        _release_files(tmp_path),
        tmp_path / "work",
        tmp_path / "out",
        fetch=_publisher,
        runner=runner,
    )

    fetch = next(args for args in runner.calls if "fetch" in args)
    assert fetch[-2:] == [
        "https://github.com/pharos-forks/spring-framework",
        FORK_COMMIT,
    ]
    branch = [args for args in runner.calls if "fetch" in args][1]
    assert branch[-2:] == [
        "https://github.com/pharos-forks/spring-framework",
        "refs/heads/pharos/5.3.39",
    ]
    containers = [
        a for a in runner.calls if a[:2] in (["docker", "run"], ["docker", "pull"])
    ]
    assert len(containers) == 5
    for args in containers:
        assert _option(args, "--platform") == "linux/amd64"
    prepare, build = _gradle_runs(runner)
    for args in (prepare, build):
        assert _option(args, "-I") == INIT
        assert ":spring-context:jar" in args
        assert not {"test", "cleanTest", "testClasses"} & set(args)
    assert "--network" not in prepare
    assert "--offline" not in prepare
    assert _option(build, "--network") == "none"
    assert "--offline" in build


@pytest.mark.parametrize(
    ("docker", "message"),
    [
        (
            ReleaseDocker(missing="spring-context-5.3.39.1-pharos.pom"),
            "did not produce",
        ),
        (ReleaseDocker(missing=MAIN_JAR), "did not produce"),
        (
            ReleaseDocker(symlink="spring-context-5.3.39.1-pharos.pom"),
            "not a regular file",
        ),
        (ReleaseDocker(jar=PUBLISHED_JAR), "do not differ"),
        (
            ReleaseDocker(jar=_jar_bytes("5.3.39.1-pharos extra", FIXED_CLASS)),
            "unexpected",
        ),
        (
            ReleaseDocker(jar=_jar_bytes("5.3.39.1-pharos", b"\xca\xfe other")),
            r"DataBinder\.class \(it has sha256 [0-9a-f]{64}, not the pinned one\)",
        ),
        (ReleaseDocker(jar=b"not a zip"), "cannot compare"),
        (
            ReleaseDocker(others={".pom": b"<project/>"}),
            r"pharos\.pom: unexpected difference in line 1",
        ),
        (
            ReleaseDocker(others={".module": PUBLISHED_FILES[".module"]}),
            r"pharos\.module: unexpected difference in line",
        ),
        (
            ReleaseDocker(others={"-sources.jar": _entry(DATA_BINDER_SOURCE, b"x")}),
            r"-sources\.jar: unexpected differences in .*DataBinder\.java \(it has",
        ),
        (
            ReleaseDocker(others={"-javadoc.jar": _entry("script.js", b"x")}),
            r"-javadoc\.jar: unexpected differences in index\.html, script\.js",
        ),
        (
            ReleaseDocker(others={"-sources.jar": b"not a zip"}),
            r"-sources\.jar: cannot compare",
        ),
    ],
)
def test_bad_release_output_is_refused_and_nothing_is_written(
    tmp_path: Path, docker: ReleaseDocker, message: str
) -> None:
    output = tmp_path / "out"

    with pytest.raises(BuildError, match=message):
        build_release(
            _release_files(tmp_path),
            tmp_path / "work",
            output,
            fetch=_publisher,
            runner=FakeRunner(docker),
        )

    assert not output.exists() or not any(output.iterdir())


@pytest.mark.parametrize("suffix", sorted(PUBLISHED_FILES))
def test_published_file_that_is_not_the_pinned_one_is_refused(
    tmp_path: Path, suffix: str
) -> None:
    def fetch(url: str, body: bytes | None) -> Response:
        if url.endswith(f"5.3.39{suffix}"):
            return Response(b"other", None)
        return _publisher(url, body)

    output = tmp_path / "out"

    with pytest.raises(BuildError, match=f"5.3.39{suffix} has sha256 .* not the pinn"):
        build_release(
            _release_files(tmp_path),
            tmp_path / "work",
            output,
            fetch=fetch,
            runner=FakeRunner(ReleaseDocker()),
        )

    assert not output.exists()


def test_output_below_a_directory_linked_outside_the_source_is_refused(
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside"
    output = tmp_path / "out"

    with pytest.raises(BuildError, match="not a regular file"):
        build_release(
            _release_files(tmp_path),
            tmp_path / "work",
            output,
            fetch=_publisher,
            runner=FakeRunner(ReleaseDocker(linked_directory=outside)),
        )

    assert (outside / "pom-default.xml").is_file()
    assert not output.exists()


def test_non_empty_output_directory_is_refused_before_anything_runs(
    tmp_path: Path,
) -> None:
    output = tmp_path / "out"
    output.mkdir()
    (output / "old").write_text("x", encoding="utf-8")
    runner = FakeRunner()

    with pytest.raises(BuildError, match="not an empty directory"):
        build_release(
            _release_files(tmp_path),
            tmp_path / "work",
            output,
            fetch=_publisher,
            runner=runner,
        )

    assert runner.calls == []


def test_release_spec_that_disagrees_with_its_toolchain_is_refused(
    tmp_path: Path,
) -> None:
    spec_path = _release_files(tmp_path, package="org.springframework:spring-core")
    data = yaml.safe_load(spec_path.read_text(encoding="utf-8"))
    for item in data["outputs"]:
        item["name"] = item["name"].replace("spring-context-", "spring-core-")
    spec_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    runner = FakeRunner()

    with pytest.raises(BuildError, match="does not match"):
        build_release(
            spec_path,
            tmp_path / "work",
            tmp_path / "out",
            fetch=_publisher,
            runner=runner,
        )

    assert runner.calls == []


def test_release_build_gives_gradle_the_pins_in_both_phases(tmp_path: Path) -> None:
    runner = FakeRunner(ReleaseDocker())
    work = tmp_path / "work"

    build_release(
        _release_files(tmp_path),
        work,
        tmp_path / "out",
        fetch=_publisher,
        runner=runner,
    )

    for run in _gradle_runs(runner):
        assert run[run.index("--dependency-verification") + 1] == "strict"
    for copy in ("prepare", "build"):
        metadata = work / "source" / copy / "gradle" / "verification-metadata.xml"
        assert DEPENDENCY_SHA256 in metadata.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "pins",
    [
        {CACHE_KEY: "0" * 64},
        {"org.example/other/1.0/abc/other-1.0.jar": DEPENDENCY_SHA256},
        {
            CACHE_KEY: DEPENDENCY_SHA256,
            "org.example/other/1.0/abc/other-1.0.jar": "0" * 64,
        },
    ],
)
def test_dependency_that_is_not_as_pinned_stops_before_the_build_phase(
    tmp_path: Path, pins: dict[str, str]
) -> None:
    spec_path = _release_files(tmp_path)
    _pin(tmp_path, pins)
    runner = FakeRunner(ReleaseDocker())

    with pytest.raises(BuildError, match="the dependencies differ from the pinned"):
        build_release(
            spec_path,
            tmp_path / "work",
            tmp_path / "out",
            fetch=_publisher,
            runner=runner,
        )

    assert len(_gradle_runs(runner)) == 1
    assert not (tmp_path / "out").exists()


def test_missing_pins_file_is_refused_before_anything_runs(tmp_path: Path) -> None:
    spec_path = _release_files(tmp_path)
    (tmp_path / "pins.json").unlink()
    runner = FakeRunner(ReleaseDocker())

    with pytest.raises(BuildError, match=r"pins\.json"):
        build_release(
            spec_path,
            tmp_path / "work",
            tmp_path / "out",
            fetch=_publisher,
            runner=runner,
        )

    assert not runner.calls


def test_verification_file_in_the_source_is_refused(tmp_path: Path) -> None:
    runner = FakeRunner(ReleaseDocker(source_file="gradle/verification-metadata.xml"))

    with pytest.raises(BuildError, match="the source already has gradle/verification"):
        build_release(
            _release_files(tmp_path),
            tmp_path / "work",
            tmp_path / "out",
            fetch=_publisher,
            runner=runner,
        )

    assert not _gradle_runs(runner)


def test_pin_dependencies_runs_only_the_prepare_phase(tmp_path: Path) -> None:
    spec_path = _release_files(tmp_path)
    (tmp_path / "pins.json").unlink()
    runner = FakeRunner(ReleaseDocker())

    pins = pin_dependencies(spec_path, tmp_path / "work", runner=runner)

    assert pins.dependencies == {CACHE_KEY: DEPENDENCY_SHA256}
    (run,) = _gradle_runs(runner)
    assert "--dependency-verification" not in run
