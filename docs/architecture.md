# Architecture

Pharos is a pipeline that turns a known vulnerability in an unmaintained
version into a signed, tested, published fix.

```
advisories + usage data
        │
        ▼
 1. Select ──► 2. Fix ──► 3. Review ──► 4. Build & sign ──► 5. Publish
                                                              │
                                                              ▼
                                                     6. Send upstream
```

## 1. Select

- Ingest advisories from [OSV](https://osv.dev) and the GitHub Advisory Database.
- Match them against the versions of [tracked projects](../tracked-projects.yaml).
- Rank candidates by how widely each vulnerable version is still used
  (download counts, dependents, SBOMs that users choose to share).
- Prefer versions that upstream no longer patches.

Output: a queue of `(package, version line, vulnerability)` work items.

## 2. Fix

- Locate the upstream fix if one exists and backport it to the older version
  line; otherwise write a minimal fix.
- An AI agent proposes the patch; it must:
  - build cleanly with the version's original toolchain,
  - pass the project's own test suite,
  - pass a regression test that reproduces the vulnerability and fails without
    the fix.

Output: a candidate patch with tests and an explanation.

## 3. Review

- At least one human reviewer approves each patch before it ships.
- Reviewers check correctness, minimality and API/behavior compatibility.

## 4. Build and sign

- Reproducible builds, aiming for [SLSA](https://slsa.dev) Build Level 3.
- Artifacts signed with [Sigstore](https://www.sigstore.dev).
- Each artifact ships with an SBOM and a VEX statement describing which
  vulnerabilities it fixes.

## 5. Publish

- Patched artifacts go to Pharos package repositories (Maven first), under the
  original coordinates with a marked version, for example `2.17.1-pharos.1`.
- Pharos publishes OSV advisories whose fixed versions point at these
  artifacts, so dependency tools (Renovate, Dependabot, OSV-Scanner) can
  suggest them automatically.

Open question: how each ecosystem's version ordering treats the `-pharos.N`
suffix. This must be tested per ecosystem before publishing.

## 6. Send upstream

- Fixes are offered to the upstream project through its security process,
  following coordinated disclosure and embargo dates.
- Pharos tracks whether each fix was accepted upstream.

## Prior art to build on

- AI Cyber Challenge (AIxCC) finalist systems, released as open source, for
  automated vulnerability finding and patching.
- OSV-Scanner and OpenSSF Scorecard for detection and project health.
- Sigstore and SLSA for signing and provenance.
