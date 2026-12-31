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
`usage-snapshot`, `build-baseline` and `build-record`. Example inputs are in
`tests/fixtures/`.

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

## Building a release

A release spec in `releases/` names a reviewed commit in a Pharos fork, the
`pharos/` branch it was merged to, the base version and the toolchain spec whose
pins it uses. `pharos build` builds it and `pharos compare-builds` checks that two
builds are identical:

```sh
uv run pharos build --spec releases/org.springframework/spring-context/5.3.39.1-pharos.yaml \
  --work-dir build-work/r1 --output-dir build-work/out1
uv run pharos build --spec releases/org.springframework/spring-context/5.3.39.1-pharos.yaml \
  --work-dir build-work/r2 --output-dir build-work/out2
uv run pharos compare-builds build-work/out1 build-work/out2
uv run pharos validate build-record build-work/out1/build-record.json
```

- The output directory gets the jar, sources jar, javadoc jar, POM, Gradle module
  file, [SBOM](#the-sbom), [VEX file](#the-vex-file) and `build-record.json`. The
  record names the source commit, the spec and toolchain spec hashes, the image,
  platform, JDK and Gradle versions, and the SHA-256 of each file and of each
  dependency in the Gradle cache.
- The build fails, and writes nothing, unless the jar differs from the published
  one only in the entries the release spec lists, and each of those differs. An entry
  in `changed_entries` must also have the SHA-256 pinned there. See
  [Changed entries](#changed-entries).
- The build fails in the same way unless the other files match the published ones. See
  [The other files](#the-other-files).
- The build also fails, before it runs any upstream code, unless the source commit is
  on `source_branch` in `source_repository`. GitHub serves a commit from any fork in a
  network through any repository in it, so the commit SHA alone does not show that.
- The build also fails unless its dependencies are exactly the files pinned in the
  `dependencies` file that the release spec names. See
  [Pinned dependencies](#pinned-dependencies).
- Each build needs a new work directory and a new or empty output directory. It
  needs Docker, memory and network access as for `pharos baseline`.
- Two builds on one disk can hide a dependence on file order. To check locally,
  put the second work directory on a file system that lists the files in a different
  order (compare `ls -f` of a source directory in both), for example an HFS+ disk
  image on a Mac whose own disk is APFS. The Release workflow uses two runners.
- With Docker's overlay2 image store, a host that already has the pinned image for
  another platform (for example an arm64 Mac after `pharos baseline`) fails with
  "cannot overwrite digest". Remove the local image by its digest
  (`docker rmi <image>`) and run the build again.
- The release platform is `linux/amd64`, whatever the Docker host is. On an arm64
  host it is emulated, which is much slower and may exceed the phase limits.
- Use `umask 022`. File modes can reach the jars, so another umask may change
  their bytes.
- The build phase has no network. Keep it that way: the javadoc task has links
  to external documentation, so with a network its output could depend on what
  those sites serve.

The release itself is built by `.github/workflows/release.yml`, started by hand
with `workflow_dispatch`. It calls `release-build.yml`, which builds twice on
separate runners, compares the two builds and, only on `main`, signs the files and
verifies the signatures. By default it publishes nothing: the files, the build record and
the signatures are workflow artifacts. With the `publish` box ticked, it then publishes
them. See [Publishing a release](#publishing-a-release). The compare job passes the SHA-256 of each file it
compared to the attest job, which downloads the files again. The attest job fails, and
attests nothing, unless it has exactly those files.

The signatures are three GitHub artifact attestations: the provenance, the SBOM and the
VEX file. Each one is signed through Sigstore and covers every file of the release. They
are together in `attestations.jsonl`, in the `release-attestation` artifact.

The verify job then downloads the files and the attestations, and fails unless:

- the files are exactly the compared ones, and the SBOM and the VEX file are among them,
- each file has all three attestations, made by this workflow, on a GitHub-hosted runner,
  from this commit on `main`,
- the signed SBOM and the signed VEX have the same content as the two files.

### Pinned dependencies

`<version>.dependencies.json` beside the release spec lists the SHA-256 of every file
that Gradle may download: jars, POMs and module files, for the build, its plugins and
`buildSrc`. The keys are those of `dependencies` in the build record. The list is used
twice:

- Pharos writes it as `gradle/verification-metadata.xml` into its copies of the
  source, so Gradle refuses a file that is not listed, or that differs, before it uses
  it. The fork is not changed.
- After the prepare phase, Pharos compares the Gradle cache with the list. This catches
  a file that got past Gradle's check, for example because build code switched the
  check off. An entry that was not downloaded also fails the build, so the list cannot
  hold old entries.

When the dependencies change, make a new list and review the difference:

```sh
uv run pharos pin-dependencies \
  --spec releases/org.springframework/spring-context/5.3.39.1-pharos.yaml \
  --work-dir build-work/pins \
  --output releases/org.springframework/spring-context/5.3.39.1-pharos.dependencies.json
```

This runs the prepare phase, with upstream code and network access, and checks
nothing. A person must review every new or changed entry. Do not accept a hash only
because a build produced it: compare it with the checksum that the repository
publishes for the file, and check that the release needs the dependency.

### Changed entries

`changed_entries` in the release spec lists the entries of the main jar that the fix
changes, each with the SHA-256 of the reviewed content. For any other content the build
fails, and names the entry and the SHA-256 that it found.

A person must review every new or changed SHA-256. Do not accept one only because a
build produced it. For a class file, compile its source file without the build and
compare the result:

1. Read the difference between the source file at the upstream tag and at
   `source_commit`. It must be the reviewed fix and nothing else.
2. Compile both files with the `javac` in the image that the toolchain spec pins. Use
   the options of the upstream build, and the published jars of the base version as the
   class path. For Spring Framework 5.3 the options are
   `-proc:none -g -parameters -encoding UTF-8 -source 1.8 -target 1.8`.
3. The class from the upstream file must be identical to the class in the published
   jar. This shows that the options and the compiler are right.
4. The class from the file at `source_commit` must have the pinned SHA-256.

`changed_sources` is the same list for the sources jar. The pinned SHA-256 must be that
of the source file at `source_commit`, whose difference you read in step 1.

### The other files

Each output except the main jar has a `published_sha256`, the SHA-256 of the same file on
Maven Central for the base version. The build downloads that file, checks the hash and
compares the two:

- **POM:** only the project's own version may differ. The versions of the dependencies
  must stay the upstream ones.
- **Module file:** only the project's own version and the name, size and hashes of the
  main jar may differ. They must be those of the main jar from this build.
- **Sources jar:** only the entries in `changed_sources` may differ, and each one must.
- **Javadoc jar:** the entries must have the same names, and all of them except the HTML
  pages must be identical. The content of the pages is not checked. The build has no
  network, so its pages leave out the links to external documentation, such as the JDK's.

A person must review each `published_sha256`. Compare the file with the checksum that
Maven Central publishes for it, in the file with the same name and `.sha1` at the end.

### The SBOM

`<artifact>-<version>.cdx.json` is the SBOM, as [CycloneDX](https://cyclonedx.org/) 1.6
JSON. Pharos makes it from the POM and the main jar, after both passed the checks above:

- `metadata.component` is the package, with the SHA-256 of the main jar and the license
  that the POM names.
- `components` and `dependencies` are the direct dependencies in the POM. The build fails
  if the POM has anything that could make this list incomplete, for example a parent POM
  or a dependency without a version.

It does not list:

- The dependencies of the dependencies. The SBOM says that these are unknown.
- Optional libraries that the package can use but its POM does not name.
- The files that only the build uses. They are under `dependencies` in the build record.

The SBOM has no timestamp, and its serial number is made from its content. So the two
builds write the same bytes, and `pharos compare-builds` compares it like the other files.

### The VEX file

`<artifact>-<version>.vex.json` is the VEX file, as [OpenVEX](https://openvex.dev/) 0.2.0
JSON. It says which known vulnerabilities this version of the package fixes and which it
still has, and what a user can do about those. Pharos writes it from `vex` in the release
spec, and adds the package URL and the SHA-256 of the main jar.

It covers only the package itself. It says nothing about the dependencies, which can have
known vulnerabilities of their own. A vulnerability that it does not name is not
known to be fixed.

The build does not check the statuses, so a person must review each one:

1. List every advisory for the package whose affected versions include the base version.
   Check which package each one is about: some Spring Framework advisories do not name it.
2. List a vulnerability under `fixed` only if the reviewed fix is in `source_commit`.
3. List each of the others under `affected`, with an `action` in your own words. Do not
   copy text from an advisory.
4. Set `reviewed_at` to the time of this review. It is the timestamp of the VEX file.

Like the SBOM, the file has no build time and its ID is made from its content, so the two
builds write the same bytes.

### Verifying the provenance

1. Verify the build record:

   ```sh
   gh attestation verify build-record.json --repo lioramilbaum/pharos \
     --signer-workflow lioramilbaum/pharos/.github/workflows/release-build.yml \
     --source-ref refs/heads/main \
     --deny-self-hosted-runners
   ```

   `--source-ref` is required. Without it, an attestation made from another branch,
   which someone with write access could do, would also pass.
2. Check that `package`, `version` and `source_commit` in the record are the values
   you expect.
3. Check that the SHA-256 of each file equals its entry under `outputs` in the
   record, for example with `shasum -a 256 <file>`.

The build record is what ties the files to the source. `gh attestation verify`
matches a file by its digest, not by its name, so a file that passes it on its own
may be any of the attested files. Compare each file with the entry for its name.

### Verifying the SBOM and the VEX file

`outputs` in the build record also has the SHA-256 of the SBOM and of the VEX file, so the
steps above cover both files.

They are also attested for each file of the release. This prints the signed SBOM of a
file:

```sh
gh attestation verify spring-context-5.3.39.1-pharos.jar --repo lioramilbaum/pharos \
  --signer-workflow lioramilbaum/pharos/.github/workflows/release-build.yml \
  --source-ref refs/heads/main \
  --deny-self-hosted-runners \
  --predicate-type https://cyclonedx.org/bom \
  --format json --jq '.[].verificationResult.statement.predicate'
```

For the VEX, use `--predicate-type https://openvex.dev/ns/v0.2.0`. A file that has more
than one attestation of the type, for example from two Release runs, prints each of them.

### Publishing a release

The public Maven repository is `https://pharos.lioramilbaum.com`, a static site on GitHub
Pages. A Release run on `main` with `publish` ticked replaces the whole site, after the
release build and its verification have passed:

1. The site job runs `pharos site`. It makes the Maven layout with checksum files, a
   `maven-metadata.xml`, the signatures, the license and notice files from the main jar,
   and `site/index.html` as the front page.
2. The deploy job publishes the result. It is the only job with that permission, and it
   runs no code from this repository.
3. The check job uses the public site without an account. It compares every file with the
   reviewed list, verifies the signatures, and gets the package with Maven and with Gradle
   for the projects in `tests/consumers/`, which are set up as the front page says.

`<version>.sha256` beside the release spec is the reviewed list: the SHA-256 of every file
of the release. The site job publishes nothing unless the files are exactly the listed
ones. So a published version cannot change, and a later run can only publish the same bytes
again. The signatures are new in each run and are not in the list. Do not change the list
after the version is published. A new fix gets a new version.

Before the first run with `publish` ticked, a person must:

- Compare the list with the files of a Release run on `main` that did not publish, and with
  an own build. Do not accept a SHA-256 only because one build produced it.
- Read `site/index.html`. It must name the vulnerabilities that the version fixes, those
  that it still has, and those of its dependencies.
- In the repository settings, set the source of GitHub Pages to GitHub Actions, set the
  custom domain, and enforce HTTPS.

To make the site locally from the files of a Release run:

```sh
uv run pharos site --release-dir release --attestations attestations.jsonl \
  --checksums releases/org.springframework/spring-context/5.3.39.1-pharos.sha256 \
  --output-dir build-work/site
```

The site holds one version. Before a second one is published, the site job must also carry
the files of the first, or they disappear.

### Gaps to SLSA Build Level 3

Level 3 is the aim. It is not claimed. The known gaps are:

- Dependencies are pinned, but the first pins came from a build. They were compared
  with the checksums that the repositories publish, which does not show that the files
  were good when they were published.
- The provenance statement does not name the fork commit. It is made from the workflow
  run, so it names this repository's commit, as the attestation of
  [Release run 52622124242](https://github.com/lioramilbaum/pharos/actions/runs/52622124242)
  shows. The fork commit is only in the attested build record.
- The caller and the reusable workflow are in one repository, so the same
  maintainers can change both.
- The content of the HTML pages in the javadoc jar is not compared with the published
  pages.
- The prepare phase runs build code with network access, and its whole Gradle home
  passes to the build phase. Only the dependency files in it are checked, so other
  files that the build code leaves there are not.

## Tests

- `tests/test_baseline.py` covers how test outcomes are classified over several
  runs (failing, flaky, skipped, and unstable names), the DTD rule for reports,
  and the jar comparison, including the expected year-only difference and a
  listed changed entry with the pinned and with other content.
- `tests/test_release.py` covers the release init script, the allowed differences in
  each file, the dependency hashes and pins, and the comparison of two builds.
- `tests/test_sbom.py` covers what the SBOM lists, that equal builds give the same SBOM,
  and the POMs that are refused.
- `tests/test_vex.py` covers what the VEX file says about each vulnerability, that equal
  builds give the same file, and the statuses for the committed release.
- `tests/test_site.py` covers the layout of the public repository, the files that are
  refused, and that the front page names the release and its vulnerabilities and matches
  the projects in `tests/consumers/`.
- `tests/test_toolchain.py` checks the Gradle flags (no build cache, the worker
  cap, offline builds and tests with no network), the pinned image, the source
  commit check, the reviewed branch check, the pinned dependencies, the refused
  non-empty work directory, the timeout that kills the named container, and the rules
  for failing and killed test runs. It also checks that the committed baseline matches
  the committed spec. That check fails until the baseline is committed. It also runs a
  release build with a fake Docker, and the branch check with the real git on a local
  repository.
- `tests/test_models.py` checks that each fixture validates, round-trips through
  JSON, and that the rules on each model (for example, an approved review must
  name a commit) are enforced.
- `tests/test_pipeline.py` runs the per-item runner with fake stages. It checks
  that nothing reaches build and signing without an approved review.
- `tests/test_maven.py` checks Maven version ordering and the OSV and GHSA range
  rules against the examples in the Maven specification, and the order of Pharos versions.
- `tests/test_version_order.py` checks how the installed Maven and Gradle order Pharos
  versions and select from ranges, against a repository on disk. It is skipped if the tool
  is not installed.
- `tests/test_advisories.py` runs the merge and fetch logic against small fake
  responses in the shape the real APIs return. No test uses the network.
- `tests/test_ranking.py` covers each ranking rule: order, the maintained
  boundary, the fixed newest release, usage sums, missing counts and dates, and
  the base versions of lines such as `2.4` and `31.1-jre`.
- `tests/test_depsdev.py` covers the deps.dev parsing, URL encoding, the rule
  that a single 404 means no count and that all 404s fail, and malformed
  responses.
- `tests/test_cli.py` covers the `pharos` command, including `advisories`,
  `usage`, `rank`, `build`, `pin-dependencies` and `compare-builds`. The test of `site` is
  in `tests/test_site.py`.
- `tests/test_tooling.py` checks the workflows: the `uv` version, actions pinned
  to commits, and the write permissions and time limit of the release build. It also
  runs the workflow's own check that the files to attest are the compared ones, with
  the same files and with changed, added and missing ones. It runs the verify job's
  script with a fake `gh`: a complete release passes, and a changed file, a missing
  signature, and an SBOM or a VEX that differs from the signed one fail. It also checks
  that only a run from `main` with `publish` ticked can publish.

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

`.github/workflows/release.yml` runs on demand and calls the reusable
`release-build.yml` (see [Building a release](#building-a-release)). Only the attest
job can write attestations, and only the deploy job can publish. Those two and the verify
job run no code from this repository or upstream.

## Tool versions

`mise.toml` pins `uv` to the version CI uses. Run `mise install` in the
repository to install it.
