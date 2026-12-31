# 0003. Building the unpatched upstream, and its test baseline

- Status: Accepted

## Context

Stage 2 (#9, #10) must show that a backported fix builds with the version's
original toolchain, that it adds no test failure, and that its regression test
passes. Each check needs a reference: the unpatched source, built and tested the
same way, with a recorded result. Reproducibility (#12) and the test gate (#10)
also need that reference.

The first target is `org.springframework:spring-context` 5.3.39 for
CVE-2024-38820 (see [ADR 0002](0002-work-queue-ranking.md)). The issue asks for
the project's own test suite, and not one module, so the baseline covers the
whole Gradle build.

Facts found while preparing the build, on a development machine (arm64, Docker
29.10.2, 8 CPUs, 7.65 GB in the Docker VM). These are inputs, not results:

- The tag `v5.3.39` is commit `f1b128b88d734670b4e1842e9ecf41f5252c778d`.
- The Maven Central jar records `Created-By: 1.8.0_422`. Upstream's release
  workflow uses Liberica 8. `.sdkmanrc` says 8.0.382, and the jar's own record
  was followed. JDK 17 and 21 run only as extra test toolchains in upstream CI.
- The repository's Gradle wrapper is 7.3.3. It is not run, since a binary from
  the source tree should not run on a host or in a build. Gradle 7.5.1 is
  downloaded from `services.gradle.org` and checked against its published
  SHA-256.
- `gradle.properties` enables the build cache, and the `io.spring.ge.conventions`
  plugin adds the remote cache `https://ge.spring.io`. A default build can
  download compiled output instead of building it, so the build disables the
  cache.
- `testClasses` does not resolve `testRuntimeOnly` dependencies, so an offline
  test run fails. An init script that resolves the classpaths fixes this.
- `repo.spring.io/release` returns 401 for a plugin POM. Central and the Gradle
  Plugin Portal come first, and the cache starts empty, so this does not affect
  the build.
- The published jar and the jar built on that machine had the same 979 entries
  and names. Only `META-INF/notice.txt` differed in content, in the year, which
  `new Date().format("yyyy")` in `gradle/spring-module.gradle` sets. Entry order
  and timestamps also differed. Every class file and the manifest were identical.
  This was arm64. The amd64 baseline from Actions is in "Measured result".
- On the same machine, one full test run was killed mid-suite. The Gradle daemon
  disappeared during the test phase, and the Docker VM log shows the kernel's
  memory-cgroup OOM killer ending java processes in the container (see
  "Memory and workers" below).

## Decision

### Where the baseline is built: GitHub Actions

The baseline is built by `.github/workflows/baseline.yml` on an
`ubuntu-24.04` runner, not on a developer's machine. The reasons:

- **A clean, repeatable machine.** The runner starts empty each time, with the
  pinned image and no state from an earlier build.
- **Not anyone's laptop.** Results do not depend on one machine's Docker VM,
  memory or other containers.
- **Public logs.** The phase logs are kept as an artifact, and the run page is
  public.
- **amd64.** Runners are amd64, so this is the first baseline for that platform.
  Results from arm64 do not carry over to amd64 without a new run.
- **The base for provenance in #12.** A build made on a known runner image, with
  its logs, is what #12 needs to build on for signed provenance.

The workflow runs on a pull request that changes a build spec or the code that
runs it (`toolchains/**`, `src/pharos/toolchain.py`, `src/pharos/baseline.py`,
`.github/workflows/baseline.yml`), and on demand with `workflow_dispatch`. A
pull request builds the Spring Framework 5.3.39 spec. `workflow_dispatch` takes a
`spec` path input, and works only once the workflow is on the default branch.
The job has a 240-minute timeout and a concurrency group per ref. The phase limits
add up to 205 minutes, so Pharos stops a hung phase itself and the log upload still
runs. It has
`contents: read` and no secrets. Nothing is passed to the build, and the workflow
never commits.

The workflow fails before the build if less than 8 GB is free on the work volume.
The work directory was 1.6 GB when a local run stopped in the test phase. The peak
disk use of a completed run was not recorded, so the check asks for 8 GB as a margin.

### Adding a spec, and committing its baseline

1. Add `toolchains/<group>/<artifact>/<version>.yaml`. Pin the image by digest,
   the source by commit, and Gradle by SHA-256. Every task is checked against a
   pattern that does not allow a leading `-`. Fill `test_modules` with the module
   directories that hold `build/test-results/test` in a complete run, and set
   `minimum_tests` a little below that run's case count. Every run must report
   exactly these modules and at least that many cases, or it fails.
2. Open a pull request. Its `baseline` run builds the spec and uploads the
   artifact `build-baseline`, which is the JSON, and the artifact `build-logs`.
3. Download `build-baseline`, check it, and copy it to
   `baselines/<group>/<artifact>/<version>.json`. Its `spec_sha256` must equal the
   committed spec, and `uv run pharos validate build-baseline <file>` must pass.
   Commit the JSON in the same pull request. The test
   `test_committed_baseline_matches_committed_spec` fails until it is there, and
   fails again if the spec changes without a new baseline.

The local command is optional. It runs the same phases on a machine with Docker,
about 6 GB of memory for the container, and at least 8 GB of free disk. It is useful
for debugging a spec, not for producing a committed baseline.

```sh
uv run pharos baseline --spec toolchains/org.springframework/spring-context/5.3.39.yaml \
  --work-dir build-work/spring-context-5.3.39 \
  --output baselines/org.springframework/spring-context/5.3.39.json
```

### Phases

Each container phase has its own `docker run --rm`. The phases are:

1. **Source** (host git): fetch the pinned commit with `--depth 1`, check that it
   is the pinned commit, and make two copies from `git archive`, without `.git`.
2. **Tool** (network): download Gradle, check its SHA-256 with `sha256sum`, and
   unpack it. The URL and hash are passed as arguments to `sh`, not spliced into
   the script.
3. **Prepare** (network): compile the first copy, which fills an empty Gradle
   cache, and run the init script.
4. **Build** (no network, `--offline`): build the jar in the second copy, then
   download the published jar, check its hash and compare the two.
5. **Test** (no network, `--offline --continue`): run the whole suite in the
   second copy, once per run. Each run's JUnit reports are copied out.

Every container runs the image pinned by digest, as the runner's uid, with
`--cap-drop ALL`, `no-new-privileges`, `HOME=/tmp`, a 6 GB memory limit and no
host environment. The Gradle cache, the tool directory and the source copies are
mounted, and the tool directory is read-only after the Tool phase. Each step
streams its command and output to `<work-dir>/logs/` while it runs, so a timeout or
a cancelled job still leaves the output so far. On a timeout the named container is
killed, and nothing else is stopped. The image is pulled in its own step, with its
own limit, before the first container runs.

Gradle always runs with `--no-daemon --no-build-cache --no-scan --console=plain
--max-workers=3`. A test in `tests/test_toolchain.py` checks the flags.

### Memory and workers

The first full run on the development machine, with Gradle's default of one
worker per CPU (8), was killed in the test phase. The Gradle daemon disappeared,
and the VM log shows the memory-cgroup OOM killer ending java processes in the
container. Each test worker has a 1 GB heap (`build.gradle`, test task), and
`org.gradle.parallel=true` runs test tasks side by side. The daemon has a 2 GB
heap, and the Kotlin daemon adds more. Eight workers do not fit in 6 GB.

Two settings follow from this:

- **`--max-workers=3`** caps Gradle's workers in every Gradle phase. The cap
  is a constant in `src/pharos/toolchain.py`, so results do not depend on the
  size of the runner. Runs are slower with the cap, so the limits leave room for
  it: Prepare 30 minutes, Build 15, and each test run 45. The limits of every phase
  add up to 12,300 seconds (205 minutes): three git steps of 1 minute, the fetch of
  5, the image pull of 10, the tool download of 5, Prepare, Build, three test runs,
  and two docker calls of 1 minute. That is under the 240-minute job limit, which leaves 35 minutes for checkout, setup and uploads.
- **The 6 GB container limit stays.** The development machine's VM has 7.65 GB and
  runs other containers, so a larger limit there would not be a fair test. The
  cap is what keeps the build inside the limit.

A killed worker or daemon is always a `BuildError`, even when the reports also
contain failing tests. Its reports are incomplete, so the run is not a baseline.
Gradle prints "daemon has disappeared" or "Test Executor N finished with
non-zero exit value"; either one stops the run.

### What is compared, and how

`compare_jars` compares the two jars entry by entry. Duplicate names are
rejected. An entry that differs is expected only if the spec lists it and the
two sides are equal once the spec's pattern is removed from both. Only the text
the pattern matches may differ. The rest of the entry must be identical.

For `spring-context` 5.3.39 there is one expected difference: `META-INF/notice.txt`,
with the pattern `Copyright \(c\) 2002-\d{4}`. The year changes with the build
date, so this difference is not a sign of a different build.

Entry order and timestamps are recorded in the baseline. They are not
differences. Reproducibility (#12) decides whether they matter.

The command does not fail on a jar difference. The difference is written to the
baseline and a warning is printed, and #12 enforces reproducibility.

### Test results, and how they are judged

A test run writes a JUnit XML report for each module. A test case is named
`module|class#name`. Names are compared across runs:

- A name in every run is **failing** if it always fails, **skipped** if it is
  always skipped, and **flaky** if its outcomes differ.
- Some test classes produce names that change from run to run, for example
  parameterized names that contain an object hash or `Instant.now()`. A name
  missing from some run is grouped with the others of its class as
  `module|class#*`. The group is failing if some name in it fails in every run,
  and flaky if it fails in some. The class is listed as **unstable**.
- A class whose total differs between runs is flaky as `#*`.

A run is accepted only when it finished. That means exit 0, or exit 1 where Gradle
printed one "There were failing tests" line for each "Execution failed for task"
line, each failed task is a test task whose module has a failed case in the
reports. Any other exit code, and a failed compile of a test source, fails the
command. So does a run whose reports
come from a different set of modules than `test_modules`, or that has fewer than
`minimum_tests` cases. Both are checked on every run, including exit 0. The command
then fails and writes nothing.

Failing and flaky tests are findings. They are written to the baseline, and the
command still succeeds. #10 gates on "no new failing test", which means a test
that is not in `failing` before the fix and is in it after.

## Measured result

The first baseline ran in GitHub Actions, in
[run 50581685812](https://github.com/lioramilbaum/pharos/actions/runs/50581685812)
on 2026-12-20. The committed file is
`baselines/org.springframework/spring-context/5.3.39.json`, copied unchanged from
the run's `build-baseline` artifact. Its `generated_at` is `2026-12-20T04:55:17Z`.

- Platform `linux/amd64`, JDK `1.8.0_422`, Gradle 7.5.1, source commit
  `f1b128b88d734670b4e1842e9ecf41f5252c778d`.
- Jar: 979 entries, the same names as Central's jar, and `matches` is true. There is
  one difference in content, `META-INF/notice.txt`, which differs only in the year.
  The jars are not byte-identical either: entry order and timestamps differ. Those
  differences are left to #12.
- Tests: 3 runs. Each run executed all 21 module test tasks, and no task came from
  the build cache. Each run has 23,568 test cases in 2,382 classes and 21 modules.
  0 failing and 0 flaky over the three runs. 197 test names are skipped.
  Some names repeat, so the number of skipped cases is higher; the baseline does
  not record it.
- Unstable classes, whose names changed between runs: `InstantFormatterTests` and
  `CronTriggerTests` in `spring-context`, and `WebSocketIntegrationTests` in
  `spring-webflux`.
- Time: the build-and-test step took 17 min 34 s. The Gradle phases in the logs
  were prepare 2 min 28 s, build 27 s, and the three test runs 5 min 36 s, 4 min 20 s
  and 4 min 16 s. The remaining time is the image pull and the source and tool steps,
  which the logs do not time.
- Peak disk use of this completed run was not recorded.

Three runs with no flaky test do not prove that a test is stable. A test that fails
rarely could pass all three. The unstable classes are the evidence that the names
change, and #10 must still treat a new failure as real.

## Consequences

- #10 compares its test results with this baseline, on the same platform. The
  platform is recorded because the jar and the tests ran on it. The committed
  baseline is amd64. Results from another platform need their own baseline.
- The baseline is not reproducible yet. A rebuild in another year, or with
  different timestamps, will differ in the ways recorded above, so #12 must
  normalise them before it can claim a match.
- The unstable tests are recorded by name, so #10 can tell a new failure from one
  of these.
- The build runs in the baseline workflow and not in the unit-test CI. It is slow
  and uses about 6 GB of memory, so it does not run on every pull request.
- Gradle and the JDK are pinned by hash. The baseline build does not check
  dependency checksums: a dependency is pinned only by version and by the build's
  own resolution. The release build checks every dependency against a committed
  list (#52).
- Maven is not supported. A Maven target, such as the jackson-databind
  fallback, needs its own phases and will be added with that target.
- The workflow's path filter includes `src/pharos/models.py`, since the spec and
  baseline models are there.

## Rejected alternatives

- **A Dockerfile.** Renovate's default managers update the `FROM` line of a
  Dockerfile, which would move the JDK without a review. A plain YAML spec is not
  matched by those managers. This was not tested, so it is an assumption.
- **The repository's Gradle wrapper.** It is a binary from the source tree.
- **Building one module.** The issue asks for the project's suite, and 16 other
  Gradle modules depend on spring-context. A module alone would leave out the 16 other modules that depend on spring-context,
and the issue asks for the project's suite.
- **One test run.** Without a second run a flaky test cannot be told from a
  failing one, and a regression gate would fail on noise.
- **Ignoring a whole notice file.** The pattern removes only the year, so other
  text in the same file still counts.
- **Building on a developer's machine as the source of the committed baseline.**
  See "Where the baseline is built".

## Left to #12

- The year in `notice.txt`, normalised by the pattern for now.
- Entry order and timestamps in the jar.
- Dependency checksums, and a check that the resolved dependencies are the
  ones Central serves. Done for release builds in #52.
- Signed provenance for the build, on the runner that made it.
