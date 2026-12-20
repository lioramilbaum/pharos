# 0002. Ranking the work queue by usage, and the usage source

- Status: Accepted

## Context

Stage 1 turns the `AffectedList` from `pharos advisories` (#6) into a `WorkQueue`
of `(package, version line, vulnerability)` items, ranked so that the most
widely used unmaintained lines come first (#7). Ranking is pure. Its inputs are
the affected list, the release dates and a usage snapshot.

The usage source is the first question. Verified on 2026-12-18:

- The deps.dev v3alpha method `GET /v3alpha/systems/maven/packages/{pkg}/versions/{v}:dependents`
  works for Maven without authentication. It returns `dependentCount`,
  `directDependentCount` and `indirectDependentCount`. The same path in v3
  returns 404.
- deps.dev's API docs mark that method "should not be used and will stop working
  on May 20, 2027". Its announcement of 2026-12-04 says deps.dev has stopped
  computing new counts. Counts cover public dependents only and are described as
  "indicative of relative popularity rather than precisely accurate".
- The v3 `GetPackage` method returns every version with `publishedAt`, and the
  v3 API has a stability guarantee. All 1,243 versions of the ten tracked
  packages had a date.
- The v3 `:downloadStats` method returns 404 for Maven.
- Caching is permitted, and the generated data is CC-BY 4.0.
- Fourteen versions returned "dependents not found". All were published after
  2026-11-08.

Alternatives checked and not used: ecosyste.ms has a live package-level count, but
no per-version count, and it rejects default HTTP client User-Agents.
mvnrepository.com returned 403 to a script. BigQuery `deps_dev_v1.Dependents` is
announced as staying available, but it needs a Google account and was not tested.
endoflife.date covers only Spring Framework and Log4j, so it can serve as a
cross-check only.

## Decision

### Usage source

- **Usage comes from a committed snapshot**, `usage-snapshot.json`, written by
  `pharos usage` (`fetch_usage` in `src/pharos/depsdev.py`). `pharos rank` reads
  the snapshot and never calls the dependents method. Calling a method that is
  being retired about 1,240 times on every run would gain nothing, and the run
  would break in May 2027.
- **Release dates are fetched live** from deps.dev v3 `GetPackage`, one request
  per package. The version list comes from Maven Central, because deps.dev also
  lists five versions that Central does not.
- **The snapshot is refreshed before 2027-05-20.** After that date the dependents
  method stops working, so `pharos usage` can no longer produce counts. Packages
  added after that date have no counts unless a replacement source is chosen,
  for example BigQuery or a new criticality metric. deps.dev says it is developing
  new metrics. This is inferred, not verified.
- A 404 for one version means "no count", and that version is left out of the
  snapshot. If deps.dev gives counts for fewer than half of a package's released
  versions (`MIN_COUNTED_FRACTION` in `src/pharos/depsdev.py`), `pharos usage`
  fails and writes nothing, so a partly retired method cannot silently produce a
  misleading snapshot. Every package in the committed snapshot passes this guard,
  and the lowest share is commons-lang3 with 27 of 28 versions counted.

### Ranking rules

Implemented in `src/pharos/ranking.py`.

1. **Version line** is `major.minor`. Prereleases are ignored. A version with no
   line, such as Guava's `r03`, is skipped.
2. **`base_version`** is the line's highest non-prerelease version on Maven
   Central.
3. **Candidate**: a (line, vulnerability) pair whose `base_version` is affected.
   If the newest release on the line has the fix, there is nothing for Pharos to
   do, and the pair is dropped.
4. **`upstream_maintained`** is true if any non-prerelease version on the line
   was published within 365 days. If a release date is missing, one warning is
   printed for the line and the line is treated as maintained, so Pharos never
   claims abandonment without evidence.
5. **Usage** is the sum of `dependentCount` over the line's affected,
   non-prerelease versions. It is `None` if none of them has a count.
6. **Order**: unmaintained lines first, then usage (highest first, `None` last),
   then severity (critical first, unknown last), then work item ID. Maintained
   lines stay in the queue, at the end.

The severity comes from the GHSA record of each advisory. The highest severity
across the merged records is kept, and `unknown` or a missing value is recorded
as no severity.

### Usage is a sum, and it has a known bias

A package can be counted once for each version that ever depended on it, so the
sum favours lines with many releases. Spring Framework 5.3 has 40 versions. The
planner's simulation on the 2026-12-18 data gave these first places:

| Method | First place |
| --- | --- |
| Sum over the line (chosen) | spring-context 5.3 |
| Maximum over the line | commons-lang3 3.12 |
| Sum, high and critical first | jackson-databind 2.13 |

The sum is kept, and the bias is documented here. The ranking therefore favours
lines with many releases over a line with one very popular release.

### Rejected alternatives

- **Severity first.** The issue asks for ranking by usage.
- **Counting a line as abandoned when a fix shipped elsewhere 90 or more days
  ago.** In the simulation it changed 10 of 957 rows, all jackson 2.20 rows and
  none near the top.
- **Lines with a fix in the same major version ranking lower.** The README asks
  for fixes "without forcing a major upgrade", but the simulation showed that the
  top two stay the same and log4j 1.2 would move up to third. Deferred.
- **GUAC (#28) and LangGraph (#22).** Out of scope.

### MVP target

The first target is **CVE-2024-38820** on `org.springframework:spring-context`,
version line 5.3, base version **5.3.39**. The simulation ranks it first, with
summed usage of 102,875 and an unmaintained line. Its severity is medium.

| Check | spring-context 5.3.39 / CVE-2024-38820 |
| --- | --- |
| Unpatched upstream | Verified: 5.3.39 is the newest 5.3 release on Maven Central (published 2024-08-14), and the public `5.3.x` branch ends that day. |
| Public upstream fix | Verified: commit `23656aebc6c7d0f9faff1080981eb4d55eff296c`. The relevant change is `Locale.ROOT` in two `toLowerCase()` calls in `DataBinder.java`. Both unfixed calls are in the v5.3.39 source (lines 485 and 828). |
| Buildable on paper | Verified: tag `v5.3.39` is commit `f1b128b88d734670b4e1842e9ecf41f5252c778d`. The build uses Gradle wrapper 7.5.1 and `.sdkmanrc` pins JDK 8.0.382. The published jar was built with 1.8.0_422. The licence is Apache-2.0. **Not built here.** The build and test baseline are specified in [ADR 0003](0003-build-baseline.md) and run in GitHub Actions. |
| Reproducible | **Unproven.** Reproducible Central has no Spring Framework recipe. The jar also has wall-clock timestamps, so a bit-for-bit match is unlikely without normalisation. Reproducibility is for #12; see [ADR 0003](0003-build-baseline.md). |

Inferred, not verified:

- The 5.3 fix for CVE-2024-38820 is available only commercially. OSV's last
  affected version is 5.3.40, which is not on Central.
- Counts for old versions no longer change, following from the deps.dev
  announcement.

Caveats for the MVP:

- The advisory also names `spring-web`, which is not tracked. Scanners may keep
  flagging `spring-web` after Pharos ships `spring-context`.
- CVE-2025-22233 is an incomplete-fix follow-up in the same file, and it would
  remain open. Its upstream fix uses a `PatternMatchUtils` ignore-case option.
  Per OSV, the 5.3 fix (5.3.43) is commercial only.
- Upstream will probably close a pull request to the `5.3.x` branch. GOVERNANCE.md
  allows for that.
- Issue #31 adds Spring artifacts to the tracked list but not `spring-core` or
  `spring-web`. `spring-web` is named in this CVE's own advisory. Adding
  `spring-core` would change the top result, to a CVE in the same repository and
  release. The planner's simulation found that adding #31's other Spring
  artifacts keeps this result first.

Fallback, if the reproducibility check in #8 fails: **jackson-databind 2.13**
with **CVE-2026-54512**, as chosen at approval. Reproducible Central covers
databind only from 2.14, so this fallback is also unproven.

Why not the others:

- **log4j 1.2.17** has the most serious CVEs, but it was built with JDK 1.6, the
  repository is archived, and reload4j already exists as a maintained drop-in
  replacement.
- **jackson-databind 2.13.5** would still have ten other CVEs after one fix. It is
  the fallback above.

This choice is not a claim that the fix is ready. Whether the target reproduces is
for #8 to test, and #9 holds the fix commit and regression test.

## Consequences

- `pharos rank` needs no token, and a deps.dev outage during ranking fails the
  run without writing a queue.
- The usage snapshot is committed, so changing it is a reviewable change. It is
  regenerated by `pharos usage` and is subject to CC-BY 4.0 attribution (see
  [NOTICE](../../NOTICE)).
- Usage figures are relative indicators. A line with a large sum is not proof
  that the line is more used than another. The queue order can change as the
  snapshot is refreshed.
- The desk check in this ADR is recorded here, not re-run by the pipeline. Its
  reproducibility and build steps belong to #8 and #9.
