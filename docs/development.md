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
`signed-build`, `publication`, `pipeline-state` and `affected-list`. Example
inputs are in `tests/fixtures/`.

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

`.github/workflows/advisories.yml` runs the command every day and uploads
`affected-list.json` as a workflow artifact. A failed run uploads nothing.

## Tests

- `tests/test_models.py` checks that each fixture validates, round-trips through
  JSON, and that the rules on each model (for example, an approved review must
  name a commit) are enforced.
- `tests/test_pipeline.py` runs the per-item runner with fake stages. It checks
  that nothing reaches build and signing without an approved review.
- `tests/test_maven.py` checks Maven version ordering and the OSV and GHSA range
  rules against the examples in the Maven specification.
- `tests/test_advisories.py` runs the merge and fetch logic against small fake
  responses in the shape the real APIs return. No test uses the network.
- `tests/test_cli.py` covers the `pharos` command, including `advisories`.

Stage modules in `src/pharos/stages/` raise `NotImplementedError` until their
issue is implemented. The error names the issue.

## Continuous integration

`.github/workflows/ci.yml` runs on pull requests and on pushes to `main`. It
installs the locked dependencies with uv and runs `make install`, `make lint`,
`make test` and `make build` on Ubuntu. Action versions are pinned to commit
SHAs.

`.github/workflows/advisories.yml` runs daily and on demand. It ingests
advisories (see [Ingesting advisories](#ingesting-advisories)) and uploads the
result. Only this workflow's ingest step receives `GITHUB_TOKEN`.
