# Development

The pipeline is a Python 3.13 package managed with [uv](https://docs.astral.sh/uv/).
The code layout and the data contracts between stages are described in
[ADR 0001](decisions/0001-pipeline-codebase.md).

## Prerequisites

- [uv](https://docs.astral.sh/uv/getting-started/installation/). uv installs
  Python 3.13 for you if it is not already present.
- `make`.

## Commands

| Command | What it does |
| --- | --- |
| `make install` | Create `.venv` and install the locked dependencies (`uv sync --locked`). |
| `make lint` | Run `ruff check`, `ruff format --check` and `mypy` (strict). |
| `make format` | Apply `ruff format` and fix auto-fixable lint issues. |
| `make test` | Run the pytest suite. |
| `make build` | Build the source distribution and wheel into `dist/`. |
| `make check` | Run `lint`, `test` and `build`. This is what CI runs. |

Dependencies are pinned in `uv.lock`. Use `uv add` or `uv remove` to change
them, and commit the updated lock file with the change.

## Using the models from the command line

The `pharos` command ships with the package. After `make install`, run it
through uv:

```sh
uv run pharos schema work-item          # print the JSON Schema of a model
uv run pharos validate signed-build build.json   # exit 0 if valid, 1 with errors
```

Model names are listed by `uv run pharos schema --help`: `work-item`,
`work-queue`, `candidate-patch`, `review-decision`, `upstream-submission`,
`signed-build`, `publication`, `pipeline-state`, `affected-list`,
`usage-snapshot` and `build-baseline`. Example inputs are in `tests/fixtures/`.

## Ingesting advisories

`pharos advisories` reads `tracked-projects.yaml`, asks OSV, the GitHub Advisory
Database and Maven Central about each tracked package, and writes every affected
`(package, version, vulnerability)` to a file that validates as `affected-list`:

```sh
uv run pharos advisories --output affected-list.json
uv run pharos validate affected-list affected-list.json
```

- It is all or nothing. If a request fails or a response has an unexpected
  shape, the command exits 1 and writes no file.
- It prints the counts per package to stderr. It also prints a warning for each
  advisory that only one source reports. A warning does not fail the run.
- Set `GITHUB_TOKEN` to raise the GitHub API rate limit (60 requests an hour
  without a token). The token is sent only to `api.github.com`. It is optional.
- Advisory summaries and details are not stored, because they are untrusted text.

## Ranking the work queue

`pharos usage` writes `usage-snapshot.json`, the deps.dev dependent count of each
released version of the tracked projects. A version deps.dev has no count for is
left out. The file is committed. `pharos rank` ranks an affected list by it and
writes a file that validates as `work-queue`. The rules are in
[ADR 0002](decisions/0002-work-queue-ranking.md).

```sh
uv run pharos usage --output usage-snapshot.json             # calls deps.dev, about 4 minutes
uv run pharos advisories --output affected-list.json
uv run pharos rank --affected affected-list.json --output work-queue.json
uv run pharos validate work-queue work-queue.json
```

- `pharos rank` makes no dependents request. It asks deps.dev only for release
  dates, and Maven Central for versions.
- Both commands are all or nothing. A failure exits 1 and writes no file.
- `pharos usage` also fails if deps.dev gives counts for fewer than half of a
  package's released versions, so that a partly retired method cannot produce a
  misleading snapshot. The committed file is then left unchanged.
- `pharos rank` prints the top ten items to stderr.
- The usage method is announced as retired. deps.dev says it stops working on
  2027-05-20. Refresh `usage-snapshot.json` before that date. After it, `pharos
  usage` can no longer count versions, and packages added later have no counts.

`.github/workflows/advisories.yml` runs the advisory ingestion every day and
uploads `affected-list.json` as a workflow artifact. It then runs `pharos rank`
and uploads `work-queue.json`. If ingestion fails, nothing is uploaded. If only
ranking fails, `affected-list` is already uploaded and `work-queue` is not.

## Building the baseline of an old version

`pharos baseline` builds one upstream version in pinned containers, runs its
whole test suite several times, compares its jar with Maven Central, and writes a
`BuildBaseline`. The build specs are in `toolchains/` and the baselines are in
`baselines/`. The design and the measured result are in
[ADR 0003](decisions/0003-build-baseline.md).

The real baseline is built by `.github/workflows/baseline.yml`, on an
`ubuntu-24.04` runner. It runs on a pull request that changes a spec or the code
that runs it, and on demand with `workflow_dispatch`, which takes a `spec` path.
The workflow uploads the baseline as the artifact `build-baseline` and the phase
logs as `build-logs`. It commits nothing. A person downloads the JSON, copies it
to `baselines/`, checks it with `pharos validate build-baseline`, and commits it
with the spec.

The local command is optional. Each spec must list `test_modules` and
`minimum_tests`, which the run checks. To fill them for a new target, run the
build once and read the module directories that hold `build/test-results/test`
in a complete run's work directory, or copy them from its reports. Set
`minimum_tests` a little below that run's case count. It needs:

- Docker running, with at least 8 GB of memory for the Docker VM, since the
  container is limited to 6 GB. Gradle runs with `--max-workers=3`, and that cap
  is what keeps the build inside the limit. Leave the cap in place.
- At least 8 GB of free disk. The work directory was 1.6 GB when a local run stopped
  in the test phase. The peak disk use of a completed run was not recorded. Each run needs a new
  work directory, because a non-empty one is refused.
- Network access to GitHub, Gradle's download site, Maven Central and the
  container registry.

```sh
uv run pharos baseline --spec toolchains/org.springframework/spring-context/5.3.39.yaml \
  --work-dir build-work/spring-context-5.3.39 \
  --output baselines/org.springframework/spring-context/5.3.39.json
uv run pharos validate build-baseline baselines/org.springframework/spring-context/5.3.39.json
```

- The command exits 1 and writes nothing if the build or a test run fails. Test
  failures and jar differences do not fail it: they are written to the baseline,
  with a warning.
- `build-work/` is ignored by git. It is kept, so the logs and reports stay.

## Tests

- `tests/test_baseline.py` covers how test outcomes are classified over several
  runs (failing, flaky, skipped, and unstable names), the DTD rule for reports,
  and the jar comparison, including the expected year-only difference.
- `tests/test_toolchain.py` checks the Gradle flags (no build cache, the worker
  cap, offline builds and tests with no network), the pinned image, the source
  commit check, the refused non-empty work directory, the timeout that kills the
  named container, and the rules for failing and killed test runs. It also checks
  that the committed baseline matches the committed spec. That check fails until
  the baseline is committed.
- `tests/test_models.py` checks that each fixture validates, round-trips through
  JSON, and that the rules on each model (for example, an approved review must
  name a commit) are enforced.
- `tests/test_pipeline.py` runs the per-item runner with fake stages. It checks
  that nothing reaches build and signing without an approved review.
- `tests/test_maven.py` checks Maven version ordering and the OSV and GHSA range
  rules against the examples in the Maven specification.
- `tests/test_advisories.py` runs the merge and fetch logic against small fake
  responses in the shape the real APIs return. No test uses the network.
- `tests/test_ranking.py` covers each ranking rule: order, the maintained
  boundary, the fixed newest release, usage sums, missing counts and dates, and
  the base versions of lines such as `2.4` and `31.1-jre`.
- `tests/test_depsdev.py` covers the deps.dev parsing, URL encoding, the rule
  that a single 404 means no count and that all 404s fail, and malformed
  responses.
- `tests/test_cli.py` covers the `pharos` command, including `advisories`,
  `usage` and `rank`.

Stage modules in `src/pharos/stages/` raise `NotImplementedError` until their
issue is implemented. The error names the issue.

## Continuous integration

`.github/workflows/ci.yml` runs on pull requests and on pushes to `main`. It
installs the locked dependencies with uv and runs `make install`, `make lint`,
`make test` and `make build` on Ubuntu. Action versions are pinned to commit
SHAs.

`.github/workflows/advisories.yml` runs daily and on demand. It ingests
advisories (see [Ingesting advisories](#ingesting-advisories)), uploads the
result, ranks it (see [Ranking the work queue](#ranking-the-work-queue)) and
uploads the queue. Only this workflow's ingest step receives `GITHUB_TOKEN`.

## Tool versions

`mise.toml` pins `uv` to the version CI uses. Run `mise install` in the
repository to install it.
