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
`signed-build`, `publication` and `pipeline-state`. Example inputs are in
`tests/fixtures/`.

## Tests

- `tests/test_models.py` checks that each fixture validates, round-trips through
  JSON, and that the rules on each model (for example, an approved review must
  name a commit) are enforced.
- `tests/test_pipeline.py` runs the per-item runner with fake stages. It checks
  that nothing reaches build and signing without an approved review.
- `tests/test_cli.py` covers the `pharos` command.

Stage modules in `src/pharos/stages/` raise `NotImplementedError` until their
issue is implemented. The error names the issue.

## Continuous integration

`.github/workflows/ci.yml` runs on pull requests and on pushes to `main`. It
installs the locked dependencies with uv and runs `make install`, `make lint`,
`make test` and `make build` on Ubuntu. Action versions are pinned to commit
SHAs.
