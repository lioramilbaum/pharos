# Architecture

Pharos is a pipeline that turns a known vulnerability in an unmaintained
version into a signed, tested, published fix.

The pipeline's code layout, where its jobs run and the data passed between stages
are recorded in [ADR 0001](decisions/0001-pipeline-codebase.md).

```
advisories + usage data
        │
        ▼
 1. Select ──► 2. Fix ──► 3. Review ──► 4. Send upstream ──► 5. Build & sign
                                                                │
                                                                ▼
                                                                6. Publish
```

## 1. Select

- Ingest advisories from [OSV](https://osv.dev) and the GitHub Advisory Database.
- Match them against the versions of [tracked projects](../tracked-projects.yaml),
  using the versions that Maven Central lists. `pharos advisories` does this
  daily and writes the result as an `AffectedList`.
- Rank candidates by how widely each vulnerable version line is still used: the
  sum of [deps.dev](https://deps.dev) dependent counts over its affected
  versions. The counts are committed as a snapshot (`pharos usage`). See
  [ADR 0002](decisions/0002-work-queue-ranking.md) for the rules and the usage
  source.
- Prefer versions that upstream no longer patches.

Output: `AffectedList`, every affected `(package, version, vulnerability)` of the
tracked projects. Ranking takes it as input and produces `WorkQueue`, a ranked
queue of work items (`(package, version line, vulnerability)`).

## 2. Fix

- Locate the upstream fix if one exists and backport it to the older version
  line; otherwise write a minimal fix.
- An AI agent proposes the patch; it must:
  - build cleanly with the version's original toolchain,
  - pass the project's own test suite,
  - pass a regression test that reproduces the vulnerability and fails without
    the fix.

Before a patch is written, the unpatched upstream version is built and tested
with its original toolchain, in pinned containers, on GitHub Actions. Its jar is
compared with Maven Central, and its test results over several runs are recorded
as a `BuildBaseline`. See [ADR 0003](decisions/0003-build-baseline.md).

Output: `CandidatePatch`, a candidate patch with tests and an explanation.

## 3. Review

- At least one human reviewer approves each patch before it ships.
- Reviewers check correctness, minimality and API/behavior compatibility.

Output: `ReviewDecision`, the decision and the approved commit.

## 4. Send upstream

- Pharos opens a pull request with each fix on the upstream project and tracks
  it until it is merged or closed, recording whether the fix was accepted.
- Publishing does not wait for the outcome. If upstream cannot accept a pull
  request (for example, an archived repository such as Log4j 1.x), Pharos
  records that and still publishes.
- Building, signing and publishing (stages 5 and 6) come after this step.
  [GOVERNANCE.md](../GOVERNANCE.md) rule 1 requires the pull request before a
  fix is published, where upstream can accept one; Pharos opens it before
  building and signing release artifacts.

Output: `UpstreamSubmission`, recording the pull request's status.

Open question: how embargoed vulnerabilities are handled, including how they are
reported upstream and how their fixes are built and signed without exposing
them (signing with the public Sigstore instance writes to a public log by
default). Pharos follows upstream embargo dates; until embargo handling is
defined (including in the MVP), it works only on publicly disclosed
vulnerabilities.

## 5. Build and sign

- Reproducible builds, aiming for [SLSA](https://slsa.dev) Build Level 3.
- Artifacts signed with [Sigstore](https://www.sigstore.dev).
- Each artifact ships with an SBOM and a VEX statement describing which
  vulnerabilities it fixes.

Output: `SignedBuild`, the signed artifacts with their SBOM, VEX and provenance.

## 6. Publish

- Patched artifacts go to Pharos package repositories (Maven first), under the
  original coordinates with a marked version, for example `2.17.1-pharos.1`.
- Pharos publishes OSV advisories whose fixed versions point at these
  artifacts, intended for tools that consume OSV data (Renovate, OSV-Scanner).

Output: `Publication`, recording the published version and its advisory.

Open question: how each ecosystem's version ordering treats the `-pharos.N`
suffix. This must be tested per ecosystem before publishing.

Open question: Renovate's OSV-based alerts come from the OSV.dev database (the
experimental, opt-in osvVulnerabilityAlerts option, direct dependencies only),
not from arbitrary feeds. It can also read GitHub's vulnerability alerts.
Through the OSV route, Pharos advisories reach it only if OSV.dev imports them,
or if a self-hosted Renovate is pointed at a database mirror that includes them.
It is not yet verified that OSV-Scanner picks up Pharos advisories either. Both
must be tested before the docs claim that Renovate or OSV-Scanner suggests
Pharos fixes.

## Prior art to build on

- AI Cyber Challenge (AIxCC) finalist systems, released as open source, for
  automated vulnerability finding and patching.
- OSV-Scanner and OpenSSF Scorecard for detection and project health.
- Sigstore and SLSA for signing and provenance.
