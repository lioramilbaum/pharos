# 0004. System design for the MVP

- Status: Accepted
- Amends: [ADR 0001](0001-pipeline-codebase.md) (orchestration, provenance tool,
  version format and stage order)

## Context

The MVP (#19) takes one CVE in one affected package through all six stages and
publishes a fix that anyone can download and verify. Selection (#6, #7) and the
build baseline (#8) exist. Before the remaining stages are built, these questions
needed an answer: how work moves between stages, where patches live, how the
package relates to upstream, and which formats and tools the release uses.

The maintainer made the choices below on 2026-12-27.

## Decision

### Scope

One CVE in one affected package: CVE-2024-38820 in
`org.springframework:spring-context` 5.3.39 (see
[ADR 0002](0002-work-queue-ranking.md)). Out of scope: a second CVE, any other
package the same CVE affects (including `spring-web`), other ecosystems, Maven
Central, embargoed vulnerabilities (#21), and the AI agent that writes backports
(#48).

### Flow

```
 Fix ──► Review in the fork ──► Build & sign ──► temporary store ◄── retires ──┐
                                                       │                       │
                                                       ▼                       │
                                             upstream pull request ──► upstream release
```

1. The fix and its test are reviewed in a pull request in the Pharos fork. It
   merges only when CI is green and a maintainer has approved it.
2. The merged commit is built, signed and loaded into the Pharos store.
3. Only then does Pharos open the pull request in the upstream repository, with the
   same fix and test.

The lasting home for a fix is the upstream project. The Pharos package serves users
until upstream releases the fix. This order replaces the one settled in #2, where
the upstream pull request came before building and publishing. Send upstream becomes
stage 6, after Build and sign (4) and Publish (5).

### Choices

| Question | Choice | Why |
| --- | --- | --- |
| Version format (#3) | `<upstream version>.<N>-pharos`, for example `5.3.39.1-pharos` | See [Version format](#version-format). |
| Orchestration (#22) | GitHub Actions jobs and a review pull request. LangGraph is left out of the MVP and can be added later. | One CVE does not need a hosted worker and a Postgres database. The pull request holds the state while a run waits for review. |
| Where patches live (#11) | On a branch in a Pharos fork of the upstream repository | The upstream pull request needs a fork anyway. The fix is reviewed, built and sent upstream from one place. |
| Backport (#10) | Spring's public fix, backported in the fork without the AI agent. The agent (#48) comes after the MVP | One CVE with a small public fix does not need an agent that iterates on patches. The build and test gates still apply, as CI in the fork. |
| Regression test (#9) | One short test in Spring's own `DataBinderTests`, in the fork next to the fix, and part of the upstream pull request | The upstream suite passes on 5.3.39 although the vulnerability is there, so a new test is needed. General tooling that finds fix commits and checks tests is not needed for one CVE. |
| Approval (#5, #11) | A bot account opens each fix's pull request. It merges only when CI is green and a maintainer has approved it | GitHub does not let authors approve their own pull requests, and GOVERNANCE.md requires a reviewer who did not write the fix. |
| Provenance (#12) | GitHub artifact attestations, from a reusable workflow | It is built into GitHub Actions, where the builds run, and signs through Sigstore, so there are no signing keys to manage. [GitHub's documentation](https://docs.github.com/en/actions/concepts/security/artifact-attestations) says attestations give SLSA Build Level 2, and that a reusable workflow can reach Level 3. |
| Signatures (#13) | GitHub artifact attestations are the signatures. The provenance, the SBOM and the VEX file are each attested for every file of the release | An attestation is a Sigstore signature over the names and digests of the files, so one tool signs and verifies everything. |
| Package store (#14) | A static HTTPS site on a domain the project's owner controls. Planned address: `https://pharos.lioramilbaum.com` | GitHub Packages [needs an access token even for public packages](https://docs.github.com/en/enterprise-server@latest/packages/working-with-a-github-packages-registry/working-with-the-apache-maven-registry). Owning the domain lets the host change later. The site is on GitHub Pages, which the release workflow can publish to without a stored key. |

### Version format

The earlier form, `5.3.39-pharos.1`, is unsafe in Gradle. When a build asks for
both `5.3.39` and `5.3.39-pharos.1`, Gradle selects `5.3.39`, the vulnerable
version. Putting the number before the name avoids this.

| Compared | Maven 3.9.11 ranks higher | Gradle 8.10.2 selects |
| --- | --- | --- |
| `5.3.39` and `5.3.39-pharos.1` | `5.3.39-pharos.1` | **`5.3.39`** |
| `5.3.39` and `5.3.39.1-pharos` | `5.3.39.1-pharos` | `5.3.39.1-pharos` |
| `5.3.39.1-pharos` and `5.3.40` | `5.3.40` | `5.3.40` |

Gradle also selects `5.3.39.2-pharos` over `5.3.39.1-pharos`. These were one-off
checks on 2026-12-27, with Maven's `ComparableVersion` and with Gradle conflict
resolution against a local repository. Since 2026-12-31, `tests/test_version_order.py`
repeats them with the installed Maven and Gradle, and also checks version ranges:

- A range takes the highest version in it. `[5.3.39,5.3.40)` selects the Pharos version,
  but `[5.3.39]` and `[5.3,5.3.39]` keep the vulnerable `5.3.39`.
- In Gradle, `strictly 5.3.39` makes the build fail when something asks for the Pharos
  version. An `enforcedPlatform` with `5.3.39` keeps `5.3.39` and gives no error, so the
  repository's front page warns about it.

Renovate and OSV-Scanner are not tested yet. Their tests need the Pharos advisories (#15).

### When a Pharos package retires

A package retires when both are true: the upstream pull request is merged, and a
fixed version built by the upstream project's own workflows is publicly
available. A merge alone is not enough, because users would have nothing to move
to.

Retiring marks the package as replaced and points its advisory at the upstream
version. The files stay available, so builds that pin the Pharos version keep
working.

If upstream never releases the fix, Pharos keeps producing and serving its
package, marked as having no public upstream release. This is likely for the MVP
target: [Spring's notice](https://spring.io/security/cve-2024-38820) lists the 5.3
fix, 5.3.41, as Enterprise Support only.

### The model API key

This applies when the agent is built (#48), after the MVP.

ADR 0001 says that the Fix agent runs with no credentials, but the agent must call
a model. The key stays in the process that drives the agent. It is never passed
into the containers that run upstream code.

## Consequences

- The code follows the version format since #12. #3 keeps the ordering tests.
- The code does not follow the stage order yet. `run_pipeline()` calls Send upstream
  before Build and sign, and the docstrings use the old stage numbers. #16 changes
  both.
- The Fix stage in `run_pipeline()` stays a stub in the MVP, because the backport is
  made in the fork. #48 implements it.
- If building or publishing fails, nothing is offered upstream until it is fixed.
- Retiring a package (#46) needs a job that watches for the upstream release, and a
  way to mark a package as replaced.
- The store's address is `pharos.lioramilbaum.com` (#14). Users put it in their build
  settings, so it should not change after the first release.
- GitHub Pages limits a site to 1 GB and about 100 GB of traffic a month, and is not meant
  for commercial services. One release is 6 MB. The store must move to another host before
  it reaches those limits.
- A published version cannot change. The release publishes only files whose SHA-256 is in a
  list that a person reviewed and committed.
- Scanners may keep flagging the fixed jar. The public advisory lists every
  version up to 5.3.40 as affected, and a Pharos advisory cannot change that entry.
  Clearing it depends on tools that read the VEX statement (#13).
- `spring-web` stays flagged. The advisory names it too, and whether it needs its
  own patch is not checked in the MVP.
- CVE-2025-22233 follows up on this fix in the same file and is not covered. Neither are
  the other known vulnerabilities of 5.3.39 and of its dependencies. The repository's
  front page names them.

## Rejected alternatives

- **Patch files in this repository.** The upstream pull request would still need a
  fork, so the fix would live in two places.
- **`slsa-github-generator`,** named in ADR 0001. GitHub artifact attestations
  need no extra tool.
- **A separate cosign signature for each file.** It would add a second tool, and prove
  nothing that the attestations do not.
- **Switching to a CVE that upstream still accepts fixes for.** The maintainer
  chose to stay with the 5.3 target.
- **Deleting retired packages.** It would break builds that pin them.
