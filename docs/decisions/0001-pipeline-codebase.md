# 0001. Pipeline codebase, where its jobs run, and the data passed between stages

- Status: Accepted. Amended by [ADR 0004](0004-mvp-system-design.md) for the MVP: no
  LangGraph, GitHub artifact attestations instead of `slsa-github-generator`, the
  version format `<upstream version>.<N>-pharos`, and Send upstream as the last
  stage (4. Build and sign, 5. Publish, 6. Send upstream).

## Context

Pharos is a six-stage pipeline (see [architecture](../architecture.md)). Its
first implementation issues cover selection, an AI-assisted fix, human review,
upstream pull requests, reproducible builds with Sigstore signing, and
publication. Three questions must be settled before those issues start:

1. Which language and tooling the pipeline is written in.
2. Where each stage runs, given that some stages hold signing and publishing
   rights and one stage runs an AI agent over untrusted code.
3. What data passes between stages, so that stages can be built and tested
   independently.

The orchestration design (#22) is still open. It is expected to use LangGraph,
with a checkpointer for durable, resumable per-item runs. This ADR chooses a
codebase that does not rule that out.

## Decision

### Language and tooling

Python 3.13, managed with [uv](https://docs.astral.sh/uv/), with
[pydantic](https://docs.pydantic.dev/) v2 for the data models, pytest for tests,
ruff for linting and formatting, and mypy in strict mode for types.

Reasons:

- LangGraph, the planned orchestrator (#22), is a Python library. Running the
  orchestration in another language would mean a second runtime or an RPC
  boundary, which adds more moving parts than it removes.
- Most AI cyber-reasoning systems from the AIxCC competition, which are the
  closest prior art (see [architecture](../architecture.md)), are mostly Python.
  Their agent code can be reused or studied directly.
- The Sigstore and SLSA tooling we rely on has mature Python clients
  (for example `sigstore-python`).
- Pydantic gives typed models, validation, JSON round trips and JSON Schema
  export from one definition.

Java was considered, because Pharos targets Maven. It was rejected: LangGraph
cannot run on the JVM, and the old Maven builds that stage 5 must reproduce
(#8) run as subprocesses inside pinned JDK and Maven containers regardless of
the pipeline's language.

### Layout

- `src/pharos/`: the package. `models.py` holds the data contracts.
  `stages/` holds one module per stage, each with a typed `run(...)` function.
  Until its issue lands, a stage raises `NotImplementedError` naming that issue.
  `pipeline.py` runs the per-item stages sequentially; #22 replaces it with a
  LangGraph `StateGraph` where each stage function is a node. `ranking.py` is the
  pure ranking of stage 1, and `depsdev.py` holds the usage and release-date
  sources. `cli.py` provides `pharos schema`, `pharos validate`,
  `pharos advisories`, `pharos usage`, `pharos rank` and `pharos baseline`.
  `toolchain.py` runs the build of an old version in pinned containers, with a
  committed build spec, and `baseline.py` holds the pure test-result and jar
  comparison. See [ADR 0003](0003-build-baseline.md).
- `tests/`: pytest tests, with one valid JSON fixture per model in
  `tests/fixtures/`.
- `Makefile`: the entry points used locally and in CI (`install`, `lint`,
  `format`, `test`, `build`, `check`). See [development](../development.md).

### Where jobs run

The pipeline is split by trust level.

- **Build and sign, and Publish (stages 5 and 6, #12 to #15)** run on
  GitHub-hosted Actions runners, in isolated workflows. Only these workflows
  hold signing and publishing rights. Signing uses OIDC keyless Sigstore
  signing, and SLSA Build Level 3 provenance is produced with
  `slsa-github-generator`. Signing and publishing credentials are never
  available to the AI agent.
- **Select, Fix and Review (stages 1 to 3, #6 to #11)** run in a containerized
  Python worker that executes the LangGraph graph with a Postgres checkpointer.
  Where that worker is hosted is decided in #22. Until then, these stages can
  run as `workflow_dispatch` or scheduled Actions jobs. Select's queue refresh
  fits a cron schedule.
- The Fix agent runs sandboxed, with no credentials. Each old-toolchain build
  runs in its own container.

Stages 1 to 3 produce only data and never touch signing or publishing
credentials. Today the runner and the data models enforce that Build and sign
runs only after an approved review, with a matching commit. The future build
and sign and publish workflows must re-verify this themselves: they check that
the review status is `approved` and that `approved_commit` equals the source
commit they build, instead of trusting the runner.

### Data passed between stages

Each stage's output is a pydantic model in `src/pharos/models.py`.

| Stage | Model | Key fields | Consumed by |
| --- | --- | --- | --- |
| 1. Select (#6, #7) | `WorkQueue` | `items` ranked `Candidate`s, each with a `WorkItem`, `usage`, `upstream_maintained` and `severity` | Fix (#8) |
| Baseline (#8) | `BuildBaseline` | `artifact` (jar compared with Central), `tests` (per-test outcomes over several runs) | Fix (#9, #10), as the reference for the test gate |
| 2. Fix (#8 to #10) | `CandidatePatch` | `patch`, `regression_tests`, `upstream_fix_commits`, `gates` | Review (#11) |
| 3. Review (#11) | `ReviewDecision` | `status`, `reviewers`, `approved_commit` | Send upstream (#16), Build and sign (#12) |
| 4. Send upstream (#16) | `UpstreamSubmission` (or `PipelineState.upstream_error` if the stage raises) | `status` (`opened`, `merged`, `closed`, `not_possible`) | Recorded only; never blocks Publish |
| 5. Build and sign (#12, #13) | `SignedBuild` | `source_commit`, `version`, `artifacts`, `sbom`, `vex`, `provenance` | Publish (#14, #15) |
| 6. Publish (#14, #15) | `Publication` | `version`, `repository_url`, `osv_advisory_id` | OSV advisory |

A `WorkItem` identifies one vulnerability in one version line of one package.
Its `id` (`maven:<groupId>:<artifactId>@<line>:<vulnerability>`) is derived
from its fields, so it is deterministic and can serve as the LangGraph thread
id. It carries `base_version` (for example `2.17.1`), the version that the
`.<N>-pharos` suffix is appended to, so the stages do not have to infer it from
the version line.

Rules that apply to every model:

- **Artifacts are held by reference.** Patches, builds, SBOMs, VEX documents,
  provenance and signature bundles are stored elsewhere and referred to by
  `ArtifactRef` (URI, SHA-256, and optional media type). No model or
  `PipelineState` embeds an artifact or a credential. This keeps graph state
  small and keeps secrets out of it.
- **Versioned output.** Each top-level stage output has `schema_version: 1`.
- **Strict parsing.** Models reject unknown fields and invalid values, and
  immutable models are frozen. `PipelineState` is the one mutable model, so it
  can serve as LangGraph state.
- **Approval is enforced by data.** `ReviewDecision` with status `approved`
  must name `approved_commit` and at least one reviewer. The per-item runner
  does not run Build and sign unless the review is approved, and it checks that
  the build's `source_commit` equals `approved_commit`.
- **Upstream never blocks publication.** An upstream pull request that is not
  possible, or that is closed, is recorded and publication continues, as
  [GOVERNANCE.md](../../GOVERNANCE.md) rule 1 and the architecture require. If
  the upstream stage raises an `Exception`, the runner stores
  `f"{type(exc).__name__}: {exc}"` in `PipelineState.upstream_error`, leaves
  `upstream` empty, and still runs Build and sign and Publish. Two kinds of
  error are not caught and propagate: `NotImplementedError`, which means a
  stage is not written yet (a configuration gap, not an upstream failure), and
  `BaseException` subclasses such as `KeyboardInterrupt`.

The version suffix is a function, `pharos_version(base_version, n)`, giving
`2.17.1.1-pharos`. Models require the `.<N>-pharos` suffix on signed builds and
publications.

Tests and fixtures that pin these rules are in
[`tests/test_models.py`](../../tests/test_models.py),
[`tests/test_pipeline.py`](../../tests/test_pipeline.py) and
[`tests/fixtures/`](../../tests/fixtures/).

Deferred to #22: the LangGraph graph itself, the checkpointer, and the
replacement of the sequential runner. Those issues may change how stages are
wired, but they should not change the models without a new ADR or a
`schema_version` bump.

## Consequences

- One Python codebase covers the orchestrator, the stage logic, the data
  contracts and the CLI. Contributors need uv and Python 3.13 only; uv installs
  the interpreter.
- The lockfile (`uv.lock`) pins dependencies, and CI runs `make` targets with
  `--locked`, so a dependency change must be committed with its lock update.
- Signing and publishing stay outside the AI-agent process. This costs some
  duplication of the approval contract across workflows, which the models make
  explicit.
- Because stage outputs are validated models, a stage that returns the wrong
  work item, an unapproved build, or a build from another commit fails loudly
  at the runner instead of publishing silently.
- Artifact-by-reference means every stage needs access to the artifact store.
  Its location and access policy are decided with the stages that need it.
- Java/Maven build fidelity is handled by containers, not by the host
  language, so the pipeline's language does not constrain which JDK or Maven
  version a build uses.
- The sequential runner is temporary. Moving to LangGraph (#22) may change the
  runner's code, but the stage functions and models are intended to be reused
  as they are.
