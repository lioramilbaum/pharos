"""Build and test one upstream version in pinned containers (#8), and build a
release of a fixed one (#12).

build_baseline() works through the phases of a build spec and returns a BuildBaseline.

1. Source (host git): fetch the pinned commit and make two clean copies without .git.
2. Tool (network): download Gradle, check its sha256 and unpack it.
3. Prepare (network): compile the first copy, to fill an empty Gradle cache.
4. Build (no network): build the jar in the second copy, then compare it with Maven
   Central.
5. Test (no network): run the whole suite in the second copy, once per run.

Each container runs the image pinned by digest, as a non-root user, with no
capabilities, no host environment and a memory limit. Build and Test run without a
network and with Gradle's remote build cache off, so the output is compiled here and
not downloaded. The work directory must be empty. It is never deleted, so every
baseline starts from a clean Gradle cache and keeps its logs and reports.

build_release() uses the same source, tool, prepare and build phases, with the pins of
the toolchain spec and the patched source of a release spec, on the platform that spec
names. The source commit must be on the reviewed branch that the release spec names. It
runs no tests. Every dependency must be one of the pinned files that the release spec
names. It writes an SBOM and a VEX file beside the built files, records the SHA-256 of
all of them and of every downloaded dependency, and returns a BuildRecord.
pin_dependencies() runs the same prepare phase without the pins, and returns what it
downloaded, for a person to review.
"""

import contextlib
import hashlib
import os
import re
import shlex
import shutil
import subprocess
import tarfile
import uuid
import zipfile
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import NamedTuple

import yaml
from pydantic import BaseModel, ValidationError

from pharos.advisories import Fetch
from pharos.baseline import Outcomes, classify, compare_jars, read_results
from pharos.models import (
    ArtifactComparison,
    ArtifactRef,
    BuildBaseline,
    BuildRecord,
    BuildSpec,
    ChangedEntry,
    DependencyPins,
    ExpectedDifference,
    ReleaseSpec,
)
from pharos.release import (
    VERIFICATION_FILE,
    check_dependencies,
    check_javadoc_jar,
    check_release_jar,
    check_release_module,
    check_release_pom,
    check_sources_jar,
    dependency_hashes,
    expected_version_differences,
    release_init_script,
    verification_metadata,
)
from pharos.sbom import release_sbom
from pharos.vex import release_vex

MEMORY = "6g"
# Gradle runs one worker per CPU by default. Here that is 8, each test worker has a 1 GB
# heap, and the daemon and the Kotlin daemon add more, so 8 workers exceeded the 6 GB
# container limit and the kernel killed a java process (oom-kill in the VM log). Three
# workers fit in the limit. The VM has 7.65 GB and runs other containers too, so the
# limit stays at 6 GB, and this cap is what keeps the build inside it.
GRADLE_MAX_WORKERS = 3
TOOL = "/tool"
SOURCE = "/work"
GRADLE_HOME = "/gradle-home"
INIT_SCRIPT = "resolve.init.gradle"
RELEASE_INIT_SCRIPT = "release.init.gradle"
JAR_MEDIA_TYPE = "application/java-archive"
# Seconds. The phase limits add up to 12,300 s (205 minutes), under the 240-minute job
# limit in baseline.yml, so Pharos stops a hung phase itself and the log upload still
# runs. The sum is three git steps, the fetch, the pull, the tool, prepare, build, three
# test runs, and two docker calls (docker version and java -version).
GIT_TIMEOUT = 60
SOURCE_TIMEOUT = 300
PULL_TIMEOUT = 600
TOOL_TIMEOUT = 300
PREPARE_TIMEOUT = 1800
BUILD_TIMEOUT = 900
TEST_TIMEOUT = 2700
DOCKER_TIMEOUT = 60
# Gradle prints one of these when a worker or the daemon was killed mid-run. The first
# is the wording of Gradle 7.5.1, which quotes the executor's name.
KILLED_WORKER = re.compile(
    r"daemon has disappeared|daemon disappeared"
    r"|Test Executor \d+'? finished with non-zero exit value"
)
# Gradle lines printed when a run had failing tests, and when a task failed.
FAILING_TESTS = "There were failing tests"
EXECUTION_FAILED = re.compile(r"Execution failed for task '([^']+)'")

# The URL and the hash are arguments to sh, never part of the script text.
TOOL_SCRIPT = (
    'curl -fsSL --proto "=https" --proto-redir "=https" -o /tool/gradle.zip "$1"'
    ' && echo "$2  /tool/gradle.zip" | sha256sum -c -'
    " && cd /tool && jar xf gradle.zip && rm gradle.zip"
)

# Resolves the test and compile classpaths, so that an offline run has them.
RESOLVE_INIT_SCRIPT = """\
allprojects {
    tasks.register("pharosResolve") {
        doLast {
            ["compileClasspath", "runtimeClasspath", "testCompileClasspath",
             "testRuntimeClasspath"].each { name ->
                def c = configurations.findByName(name)
                if (c != null && c.canBeResolved) { c.files.size() }
            }
        }
    }
}
"""


class BuildError(Exception):
    """The baseline or the release could not be built or tested. Nothing is written."""


class Result(NamedTuple):
    returncode: int
    output: str


# A runner takes an argument list, a timeout and a log file. It appends the command and
# its output to the log while the command runs, and returns the exit code and output.
Runner = Callable[[Sequence[str], float, Path], Result]


class Mount(NamedTuple):
    source: Path
    target: str
    read_only: bool = False


def run_process(args: Sequence[str], timeout: float, log: Path) -> Result:
    """Run a program without a shell, streaming its output into log as it runs.

    On a timeout the log keeps the output so far, and the exception is raised.
    """
    with log.open("ab") as handle:
        handle.write(f"$ {shlex.join(args)}\n".encode())
        handle.flush()
        start = handle.tell()
        completed = subprocess.run(
            list(args),
            stdout=handle,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )
    text = log.read_bytes()[start:].decode("utf-8", errors="replace")
    return Result(completed.returncode, text)


def _load_yaml[Model: BaseModel](path: Path, model: type[Model]) -> Model:
    """Read a YAML file and validate it against model."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise BuildError(f"cannot read {path}: {exc}") from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise BuildError(f"{path} is not valid YAML") from exc
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        raise BuildError(f"{path} is invalid: {exc}") from exc


def load_spec(path: Path) -> BuildSpec:
    """Read and validate a build spec."""
    return _load_yaml(path, BuildSpec)


def load_release_spec(path: Path) -> ReleaseSpec:
    """Read and validate a release spec."""
    return _load_yaml(path, ReleaseSpec)


def gradle_command(
    spec: BuildSpec, tasks: Sequence[str], *, offline: bool, extra: Sequence[str] = ()
) -> list[str]:
    """The argument list for one Gradle run. The remote build cache is always off."""
    return [
        "sh",
        f"{TOOL}/gradle-{spec.gradle_version}/bin/gradle",
        "--no-daemon",
        "--no-build-cache",
        "--no-scan",
        "--console=plain",
        f"--max-workers={GRADLE_MAX_WORKERS}",
        *(["--offline"] if offline else []),
        *extra,
        *tasks,
    ]


def _start_work_dir(work: Path) -> None:
    # docker -v splits its argument at colons, so a colon in the path would mount the
    # wrong directory.
    if ":" in str(work):
        raise BuildError(f"the work directory path must not contain a colon: {work}")
    if work.exists() and (not work.is_dir() or any(work.iterdir())):
        raise BuildError(f"{work} is not an empty directory; use a new work directory")
    for name in ("logs", "source", "tool", "gradle-home", "published", "results"):
        (work / name).mkdir(parents=True, exist_ok=True)


def _kill(runner: Runner, container: str, log: Path) -> None:
    # The container may have stopped already. --rm removes it then, so nothing is left.
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
        runner(["docker", "kill", container], DOCKER_TIMEOUT, log)


def _execute(
    runner: Runner,
    args: Sequence[str],
    timeout: float,
    log: Path,
    phase: str,
    container: str | None = None,
) -> Result:
    """Run one step. The runner writes its command and output to log as it goes.

    A timed-out container is killed by its name, so only containers this run started
    are stopped.
    """
    try:
        with log.open("ab"):
            pass
    except OSError as exc:
        raise BuildError(
            f"{phase}: cannot write the log {log}: {exc.strerror}"
        ) from exc
    try:
        return runner(args, timeout, log)
    except subprocess.TimeoutExpired as exc:
        if container is not None:
            _kill(runner, container, log)
        raise BuildError(f"{phase} timed out after {timeout:.0f} seconds") from exc
    except OSError as exc:
        raise BuildError(f"{phase}: cannot run {args[0]}: {exc.strerror}") from exc


def _require(result: Result, phase: str, log: Path) -> None:
    if result.returncode != 0:
        raise BuildError(
            f"{phase} failed with exit code {result.returncode}; see {log}"
        )


def _container(
    runner: Runner,
    log: Path,
    phase: str,
    *,
    image: str,
    platform: str,
    mounts: Sequence[Mount],
    command: Sequence[str],
    timeout: float,
    network: str | None = None,
    workdir: str = "/",
) -> Result:
    """Run a command in a new container that is removed when it exits."""
    name = f"pharos-{uuid.uuid4().hex[:12]}"
    args = [
        "docker",
        "run",
        "--rm",
        "--name",
        name,
        "--platform",
        platform,
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        f"{os.getuid()}:{os.getgid()}",
        "-e",
        "HOME=/tmp",
        "-e",
        f"GRADLE_USER_HOME={GRADLE_HOME}",
        "--memory",
        MEMORY,
        "-w",
        workdir,
    ]
    if network is not None:
        args += ["--network", network]
    for mount in mounts:
        option = f"{mount.source}:{mount.target}" + (":ro" if mount.read_only else "")
        args += ["-v", option]
    args += [image, *command]
    return _execute(runner, args, timeout, log, phase, container=name)


def _pull_image(runner: Runner, spec: BuildSpec, platform: str, log: Path) -> None:
    """Pull the pinned image before any step, so the pull has its own limit."""
    result = _execute(
        runner,
        ["docker", "pull", "--platform", platform, spec.image],
        PULL_TIMEOUT,
        log,
        "docker pull",
    )
    _require(result, "docker pull", log)


def _value_lines(output: str, pattern: str) -> list[str]:
    """The lines that are exactly one value. Warnings on the same stream never match."""
    lines = (line.strip() for line in output.splitlines())
    return [line for line in lines if re.fullmatch(pattern, line)]


def _server_platform(runner: Runner, log: Path) -> str:
    result = _execute(
        runner,
        ["docker", "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}"],
        DOCKER_TIMEOUT,
        log,
        "docker",
    )
    values = _value_lines(result.output, r"[a-z0-9]+/[a-z0-9]+")
    if result.returncode != 0 or not values:
        raise BuildError("Docker is not running: it did not report a server platform")
    return values[-1]


def _java_version(runner: Runner, spec: BuildSpec, platform: str, log: Path) -> str:
    result = _container(
        runner,
        log,
        "java",
        image=spec.image,
        platform=platform,
        mounts=(),
        command=["java", "-version"],
        timeout=DOCKER_TIMEOUT,
        network="none",
    )
    _require(result, "java -version", log)
    # java -version prints to stderr, which is merged into the output, so the match is
    # anchored to the start of a line.
    match = re.search(
        r'^(?:openjdk|java) version "([^"]+)"', result.output, re.MULTILINE
    )
    if match is None:
        raise BuildError("cannot read the JDK version from java -version")
    return match.group(1)


def _check_branch(
    runner: Runner, spec: BuildSpec, git: Sequence[str], branch: str, log: Path
) -> None:
    """Refuse a commit that is not on the branch, in the repository it came from.

    GitHub serves a commit of any fork in a network through every repository in it, so
    fetching the commit does not show that it was merged to the reviewed branch.
    """
    _require(
        _execute(
            runner,
            # tree:0 leaves out the files, since only the history is needed.
            [
                *git,
                "fetch",
                "--quiet",
                "--no-tags",
                "--filter=tree:0",
                spec.source_repository,
                f"refs/heads/{branch}",
            ],
            SOURCE_TIMEOUT,
            log,
            "source",
        ),
        f"git fetch of branch {branch}",
        log,
    )
    ancestor = _execute(
        runner,
        [*git, "merge-base", "--is-ancestor", spec.source_commit, "FETCH_HEAD"],
        GIT_TIMEOUT,
        log,
        "source",
    )
    # Git exits with 1 for "not an ancestor". Any other failure is an error.
    if ancestor.returncode == 1:
        raise BuildError(
            f"commit {spec.source_commit} is not on branch {branch} of "
            f"{spec.source_repository}"
        )
    _require(ancestor, "git merge-base", log)


def _fetch_source(
    runner: Runner, spec: BuildSpec, work: Path, branch: str | None = None
) -> None:
    """Fetch the pinned commit on the host, and make two copies without .git.

    With a branch, the commit must also be on it.
    """
    log = work / "logs" / "source.log"
    source = work / "source"
    repo = source / "git"
    git = ["git", "-C", str(repo)]
    repo.mkdir()
    _require(
        _execute(
            runner,
            ["git", "-C", str(repo), "init", "--quiet"],
            GIT_TIMEOUT,
            log,
            "source",
        ),
        "git init",
        log,
    )
    fetch = [*git, "fetch", "--quiet", "--depth", "1", spec.source_repository]
    _require(
        _execute(runner, [*fetch, spec.source_commit], SOURCE_TIMEOUT, log, "source"),
        "git fetch",
        log,
    )
    rev = _execute(
        runner,
        [*git, "rev-parse", "--verify", "FETCH_HEAD^{commit}"],
        GIT_TIMEOUT,
        log,
        "source",
    )
    _require(rev, "git rev-parse", log)
    values = _value_lines(rev.output, r"[0-9a-f]{40}")
    fetched = values[-1] if values else ""
    if fetched != spec.source_commit:
        raise BuildError(
            f"fetched commit {fetched} is not the pinned {spec.source_commit}"
        )
    if branch is not None:
        _check_branch(runner, spec, git, branch, log)

    archive = source / "source.tar"
    _require(
        _execute(
            runner,
            [
                *git,
                "archive",
                "--format=tar",
                f"--output={archive}",
                spec.source_commit,
            ],
            GIT_TIMEOUT,
            log,
            "source",
        ),
        "git archive",
        log,
    )
    try:
        for copy in ("prepare", "build"):
            target = source / copy
            target.mkdir()
            with tarfile.open(archive) as tar:
                tar.extractall(target, filter="data")
    except (OSError, tarfile.TarError) as exc:
        raise BuildError(f"cannot unpack the source: {exc}") from exc
    finally:
        archive.unlink(missing_ok=True)


def _fetch_tool(runner: Runner, spec: BuildSpec, work: Path, platform: str) -> None:
    """Download Gradle into the tool directory, check its hash and unpack it."""
    log = work / "logs" / "tool.log"
    result = _container(
        runner,
        log,
        "tool",
        image=spec.image,
        platform=platform,
        mounts=[Mount(work / "tool", TOOL)],
        command=[
            "sh",
            "-c",
            TOOL_SCRIPT,
            "pharos-tool",
            spec.gradle_url,
            spec.gradle_sha256,
        ],
        timeout=TOOL_TIMEOUT,
        workdir=TOOL,
    )
    _require(result, "tool", log)
    gradle = work / "tool" / f"gradle-{spec.gradle_version}" / "bin" / "gradle"
    if not gradle.is_file():
        raise BuildError(f"the Gradle archive did not unpack to {gradle}")
    (work / "tool" / INIT_SCRIPT).write_text(RESOLVE_INIT_SCRIPT, encoding="utf-8")


def _gradle(
    runner: Runner,
    spec: BuildSpec,
    work: Path,
    platform: str,
    *,
    phase: str,
    source: Path,
    tasks: Sequence[str],
    timeout: float,
    offline: bool,
    network: str | None,
    extra: Sequence[str] = (),
) -> Result:
    """Run Gradle in one copy of the source, with the tool and cache mounted."""
    log = work / "logs" / f"{phase}.log"
    return _container(
        runner,
        log,
        phase,
        image=spec.image,
        platform=platform,
        mounts=[
            Mount(work / "tool", TOOL, read_only=True),
            Mount(work / "gradle-home", GRADLE_HOME),
            Mount(source, SOURCE),
        ],
        command=gradle_command(spec, tasks, offline=offline, extra=extra),
        timeout=timeout,
        network=network,
        workdir=SOURCE,
    )


def _build(
    runner: Runner,
    spec: BuildSpec,
    work: Path,
    platform: str,
    copy: Path,
    extra: Sequence[str] = (),
) -> Path:
    """Build the jar in the second copy, with no network, and return its path."""
    result = _gradle(
        runner,
        spec,
        work,
        platform,
        phase="build",
        source=copy,
        tasks=spec.build_tasks,
        timeout=BUILD_TIMEOUT,
        offline=True,
        network="none",
        extra=extra,
    )
    _require(result, "build", work / "logs" / "build.log")
    artifact = copy / spec.artifact_path
    if not artifact.is_file():
        raise BuildError(f"the build did not produce {spec.artifact_path}")
    return artifact


def _compare(
    spec: BuildSpec,
    built: Path,
    fetch: Fetch,
    work: Path,
    changed: Sequence[ChangedEntry] = (),
) -> ArtifactComparison:
    """Download the published jar, check its pinned hash, and compare the two."""
    published = _published(spec.published_url, spec.published_sha256, fetch, work)
    return _compare_with(
        published,
        built,
        ArtifactRef(
            uri=spec.published_url,
            sha256=spec.published_sha256,
            media_type=JAR_MEDIA_TYPE,
        ),
        spec.expected_differences,
        changed,
    )


def _published(url: str, sha256: str, fetch: Fetch, work: Path) -> Path:
    """Download a published file into the work directory, and check its pinned hash."""
    body = fetch(url, None).body
    digest = hashlib.sha256(body).hexdigest()
    if digest != sha256:
        raise BuildError(f"{url} has sha256 {digest}, not the pinned one")
    published = work / "published" / Path(url).name
    published.write_bytes(body)
    return published


def _compare_with(
    published: Path,
    built: Path,
    reference: ArtifactRef,
    expected: Sequence[ExpectedDifference],
    changed: Sequence[ChangedEntry],
) -> ArtifactComparison:
    try:
        return compare_jars(built, published, reference, expected, changed)
    except (ValueError, zipfile.BadZipFile) as exc:
        raise BuildError(f"cannot compare the jar: {exc}") from exc


def _copy_reports(copy: Path, target: Path) -> None:
    for reports in sorted(copy.glob("*/build/test-results/test")):
        shutil.copytree(reports, target / reports.relative_to(copy))


def _report_modules(run_dir: Path) -> set[str]:
    """The modules that wrote at least one report in one run."""
    return {
        report.relative_to(run_dir).parts[0]
        for report in run_dir.glob("*/build/test-results/test/*.xml")
    }


def _check_exit(
    spec: BuildSpec,
    number: int,
    result: Result,
    log: Path,
    outcomes: Outcomes,
) -> None:
    """Accept a run that finished: exit 0, or exit 1 where every failed test task failed
    its own tests.

    Exit 1 needs one "There were failing tests" line per "Execution failed" line. Each
    failed task must be a test task of the spec, and its module must have a failed case
    in these reports. Otherwise the run did not finish cleanly, so its reports are
    partial and it is not a baseline.
    """
    if result.returncode == 0:
        return
    if result.returncode != 1:
        raise BuildError(
            f"test run {number} exited {result.returncode}, not a finished test run; "
            f"see {log}"
        )
    tasks = EXECUTION_FAILED.findall(result.output)
    if not tasks or result.output.count(FAILING_TESTS) != len(tasks):
        raise BuildError(
            f"test run {number}: a task failed for a reason other than failing tests, "
            f"so the run is partial; see {log}"
        )
    failed = [key for key, found in outcomes.items() if "failed" in found]
    for task in tasks:
        parts = task.removeprefix(":").split(":")
        if len(parts) != 2 or parts[1] not in spec.test_tasks:
            raise BuildError(
                f"test run {number}: task {task!r} is not a test task, so the run is "
                f"partial; see {log}"
            )
        if not any(key.startswith(f"{parts[0]}|") for key in failed):
            raise BuildError(
                f"test run {number}: task {task!r} failed, but module {parts[0]!r} has "
                f"no failing test, so the run is partial; see {log}"
            )


def _test_run(
    runner: Runner, spec: BuildSpec, work: Path, platform: str, copy: Path, number: int
) -> Outcomes:
    """Run the whole suite once and return the outcome of every test case.

    A non-zero exit is accepted only when the reports contain a failing test, since
    that is what a failing suite looks like. Anything else is a BuildError. So is a
    killed worker or daemon, even when the reports also contain failures: its
    reports are incomplete, so the run is not a baseline.
    """
    phase = f"test-run-{number}"
    log = work / "logs" / f"{phase}.log"
    result = _gradle(
        runner,
        spec,
        work,
        platform,
        phase=phase,
        source=copy,
        tasks=spec.test_tasks,
        timeout=TEST_TIMEOUT,
        offline=True,
        network="none",
        extra=["--continue"],
    )
    if KILLED_WORKER.search(result.output):
        raise BuildError(
            f"test run {number}: a worker or the daemon was killed; see {log}"
        )
    run_dir = work / "results" / f"run-{number}"
    try:
        _copy_reports(copy, run_dir)
    except OSError as exc:
        raise BuildError(f"test run {number}: cannot copy the reports: {exc}") from exc
    try:
        outcomes = read_results(run_dir)
    except (OSError, ValueError) as exc:
        raise BuildError(f"test run {number}: cannot read the reports: {exc}") from exc
    if not outcomes:
        raise BuildError(f"test run {number} wrote no reports; see {log}")
    _check_exit(spec, number, result, log, outcomes)
    if result.returncode != 0 and not any(
        "failed" in found for found in outcomes.values()
    ):
        raise BuildError(
            f"test run {number} exited {result.returncode} with no failing test; "
            f"see {log}"
        )
    modules = _report_modules(run_dir)
    expected = set(spec.test_modules)
    missing = sorted(expected - modules)
    extra = sorted(modules - expected)
    if missing or extra:
        raise BuildError(
            f"test run {number}: the modules with reports differ from the spec; "
            f"missing {missing or 'none'}, extra {extra or 'none'}"
        )
    total = sum(len(found) for found in outcomes.values())
    if total < spec.minimum_tests:
        raise BuildError(
            f"test run {number} has {total} test cases, below the minimum of "
            f"{spec.minimum_tests}"
        )
    return outcomes


def _setup(
    runner: Runner,
    spec: BuildSpec,
    work: Path,
    platform: str | None = None,
    branch: str | None = None,
) -> tuple[str, str]:
    """Pull the image, then fetch the source and Gradle into the work directory.

    Returns the platform and the JDK version. The platform is the Docker server's
    unless one is given. The server is asked either way, to check that Docker runs.
    With a branch, the source commit must be on it.
    """
    log = work / "logs" / "setup.log"
    server = _server_platform(runner, log)
    platform = platform or server
    _pull_image(runner, spec, platform, log)
    java = _java_version(runner, spec, platform, log)
    _fetch_source(runner, spec, work, branch)
    _fetch_tool(runner, spec, work, platform)
    return platform, java


def build_baseline(
    spec_path: Path,
    work: Path,
    runs: int,
    *,
    fetch: Fetch,
    runner: Runner = run_process,
) -> BuildBaseline:
    """Build and test the pinned upstream version, and return what was measured.

    Raises BuildError when a step fails. The work directory is then kept for inspection.
    The paths are made absolute first, because git and docker both need absolute paths.
    """
    spec = load_spec(spec_path)
    spec_sha256 = hashlib.sha256(spec_path.read_bytes()).hexdigest()
    work = work.absolute()
    _start_work_dir(work)
    platform, java = _setup(runner, spec, work)

    prepare = work / "source" / "prepare"
    build = work / "source" / "build"
    prepared = _gradle(
        runner,
        spec,
        work,
        platform,
        phase="prepare",
        source=prepare,
        tasks=spec.prepare_tasks,
        timeout=PREPARE_TIMEOUT,
        offline=False,
        network=None,
        extra=["-I", f"{TOOL}/{INIT_SCRIPT}"],
    )
    _require(prepared, "prepare", work / "logs" / "prepare.log")

    built = _build(runner, spec, work, platform, build)
    artifact = _compare(spec, built, fetch, work)
    outcomes = [
        _test_run(runner, spec, work, platform, build, number)
        for number in range(1, runs + 1)
    ]
    return BuildBaseline(
        package=spec.package,
        version=spec.version,
        source_commit=spec.source_commit,
        spec_sha256=spec_sha256,
        image=spec.image,
        platform=platform,
        java_version=java,
        gradle_version=spec.gradle_version,
        generated_at=datetime.now(UTC),
        artifact=artifact,
        tests=classify(outcomes),
    )


def _built_outputs(release: ReleaseSpec, copy: Path) -> list[tuple[Path, str]]:
    """The built files and their Maven names, all checked to be in the source copy.

    Upstream code wrote them, so a symlink, which could name a file on the host, is
    refused.
    """
    outputs: list[tuple[Path, str]] = []
    for output in release.outputs:
        path = copy / output.path
        if not path.exists() and not path.is_symlink():
            raise BuildError(f"the build did not produce {output.path}")
        if (
            path.is_symlink()
            or not path.is_file()
            or not path.resolve().is_relative_to(copy.resolve())
        ):
            raise BuildError(f"{output.path} is not a regular file in the source")
        outputs.append((path, output.name))
    return outputs


def _check_other_outputs(
    release: ReleaseSpec,
    spec: BuildSpec,
    files: Sequence[tuple[Path, str]],
    jar: Path,
    fetch: Fetch,
    work: Path,
) -> None:
    """Compare every output except the main jar with the published file of its kind.

    The main jar was compared before, so its published copy is in the work directory.
    """
    base_url = spec.published_url.rpartition("/")[0]
    pins = {output.name: output.published_sha256 for output in release.outputs}
    for path, name in files:
        pin = pins[name]
        if pin is None:
            continue
        url = f"{base_url}/{name.replace(release.version, release.base_version)}"
        published = _published(url, pin, fetch, work)
        try:
            if name.endswith(".pom"):
                check_release_pom(release, path.read_bytes(), published.read_bytes())
            elif name.endswith(".module"):
                check_release_module(
                    release,
                    path.read_bytes(),
                    published.read_bytes(),
                    built_jar=jar.read_bytes(),
                    published_jar=(
                        work / "published" / Path(spec.published_url).name
                    ).read_bytes(),
                )
            else:
                sources = name.endswith("-sources.jar")
                comparison = _compare_with(
                    published,
                    path,
                    ArtifactRef(uri=url, sha256=pin, media_type=JAR_MEDIA_TYPE),
                    (),
                    release.changed_sources if sources else (),
                )
                if sources:
                    check_sources_jar(release, comparison)
                else:
                    check_javadoc_jar(comparison)
        except (BuildError, ValueError) as exc:
            raise BuildError(f"{name}: {exc}") from exc


def _load_release(spec_path: Path) -> tuple[ReleaseSpec, Path, BuildSpec]:
    """The release spec, the path of its toolchain spec, and the build spec they make.

    The pins stay those of the toolchain spec. Only the source and what is built from it
    change.
    """
    release = load_release_spec(spec_path)
    toolchain_path = spec_path.parent / release.toolchain
    toolchain = load_spec(toolchain_path)
    if (release.package, release.base_version) != (
        toolchain.package,
        toolchain.version,
    ):
        raise BuildError(
            f"{spec_path} does not match {toolchain_path}: the package and the base "
            "version must be the same"
        )
    jar_path = next(o.path for o in release.outputs if o.name == release.jar_name)
    spec = toolchain.model_copy(
        update={
            "source_repository": release.source_repository,
            "source_commit": release.source_commit,
            "prepare_tasks": release.tasks,
            "build_tasks": release.tasks,
            "artifact_path": jar_path,
            "expected_differences": expected_version_differences(release),
        }
    )
    return release, toolchain_path, spec


def _write_verification(copy: Path, pins: DependencyPins) -> None:
    """Add Gradle's verification file to a copy of the source. The fork has none."""
    path = copy / VERIFICATION_FILE
    path.parent.mkdir(exist_ok=True)
    try:
        with path.open("xb") as handle:
            handle.write(verification_metadata(pins.dependencies))
    except FileExistsError as exc:
        raise BuildError(f"the source already has {VERIFICATION_FILE}") from exc


def _prepare_release(
    runner: Runner,
    release: ReleaseSpec,
    spec: BuildSpec,
    work: Path,
    pins: DependencyPins | None,
) -> tuple[str, str, list[str], dict[str, str]]:
    """Set up the work directory and run the prepare phase, which has network access.

    Returns the platform, the JDK version, the extra Gradle arguments for the build
    phase, and the hashes of the downloaded dependencies. They are not checked when pins
    is None.
    """
    _start_work_dir(work)
    platform, java = _setup(runner, spec, work, release.platform, release.source_branch)
    (work / "tool" / RELEASE_INIT_SCRIPT).write_text(
        release_init_script(release), encoding="utf-8"
    )
    extra = ["-I", f"{TOOL}/{RELEASE_INIT_SCRIPT}"]
    if pins is not None:
        for name in ("prepare", "build"):
            _write_verification(work / "source" / name, pins)
        # On the command line, so that the source's gradle.properties cannot weaken it.
        extra += ["--dependency-verification", "strict"]
    prepared = _gradle(
        runner,
        spec,
        work,
        platform,
        phase="prepare",
        source=work / "source" / "prepare",
        tasks=spec.prepare_tasks,
        timeout=PREPARE_TIMEOUT,
        offline=False,
        network=None,
        extra=extra,
    )
    _require(prepared, "prepare", work / "logs" / "prepare.log")
    # Hashed now, before upstream code runs again and could change the cache.
    dependencies = dependency_hashes(work / "gradle-home")
    if pins is not None:
        check_dependencies(pins.dependencies, dependencies)
    return platform, java, extra, dependencies


def _build_release(
    spec_path: Path,
    work: Path,
    output: Path,
    *,
    fetch: Fetch,
    runner: Runner,
) -> BuildRecord:
    release, toolchain_path, spec = _load_release(spec_path)
    pins = _load_yaml(spec_path.parent / release.dependencies, DependencyPins)
    spec_sha256 = hashlib.sha256(spec_path.read_bytes()).hexdigest()
    toolchain_sha256 = hashlib.sha256(toolchain_path.read_bytes()).hexdigest()
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise BuildError(f"{output} is not an empty directory; use a new one")
    platform, java, extra, dependencies = _prepare_release(
        runner, release, spec, work, pins
    )

    copy = work / "source" / "build"
    built = _build(runner, spec, work, platform, copy, extra=extra)
    files = _built_outputs(release, copy)
    comparison = _compare(spec, built, fetch, work, release.changed_entries)
    check_release_jar(release, comparison)
    _check_other_outputs(release, spec, files, built, fetch, work)
    # From the checked files, so nothing in it comes only from the upstream build.
    pom = next(path for path, name in files if name == release.pom_name)
    jar_sha256 = hashlib.sha256(built.read_bytes()).hexdigest()
    written = {
        release.sbom_name: release_sbom(release, pom.read_bytes(), jar_sha256),
        release.vex_name: release_vex(release, jar_sha256),
    }

    output.mkdir(parents=True, exist_ok=True)
    hashes: dict[str, str] = {}
    for path, name in files:
        target = output / name
        shutil.copyfile(path, target)
        hashes[name] = hashlib.sha256(target.read_bytes()).hexdigest()
    for name, content in written.items():
        (output / name).write_bytes(content)
        hashes[name] = hashlib.sha256(content).hexdigest()
    return BuildRecord(
        package=release.package,
        version=release.version,
        source_repository=release.source_repository,
        source_commit=release.source_commit,
        spec_sha256=spec_sha256,
        toolchain_sha256=toolchain_sha256,
        image=spec.image,
        platform=platform,
        java_version=java,
        gradle_version=spec.gradle_version,
        outputs=hashes,
        dependencies=dependencies,
    )


def build_release(
    spec_path: Path,
    work: Path,
    output: Path,
    *,
    fetch: Fetch,
    runner: Runner = run_process,
) -> BuildRecord:
    """Build the release a spec names, copy its files to output and return the record.

    Raises BuildError when a step or a check fails. The work directory is then kept for
    inspection. The record itself is not written here.
    """
    try:
        return _build_release(
            spec_path,
            work.absolute(),
            output.absolute(),
            fetch=fetch,
            runner=runner,
        )
    except (OSError, ValueError) as exc:
        raise BuildError(str(exc)) from exc


def pin_dependencies(
    spec_path: Path, work: Path, *, runner: Runner = run_process
) -> DependencyPins:
    """Run only the prepare phase of a release, and return the files it downloaded.

    They are not checked against anything, so a person must review them before they are
    committed.
    """
    try:
        release, _, spec = _load_release(spec_path)
        *_, dependencies = _prepare_release(
            runner, release, spec, work.absolute(), None
        )
        return DependencyPins(dependencies=dependencies)
    except (OSError, ValueError) as exc:
        raise BuildError(str(exc)) from exc
