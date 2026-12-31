"""Typed data passed between pipeline stages.

Every top-level stage output carries a schema_version. Large or binary outputs
(patches, builds, SBOMs, signatures) are held by reference through ArtifactRef,
so no artifact or credential is embedded in a model or in PipelineState.
"""

import re
from collections.abc import Iterator
from pathlib import PurePosixPath
from typing import Annotated, Any, ClassVar, Literal

from pydantic import (
    AnyUrl,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    computed_field,
    field_validator,
    model_validator,
)

PACKAGE_PATTERN = r"^[A-Za-z0-9_.\-]+:[A-Za-z0-9_.\-]+$"
VERSION_PATTERN = r"^[0-9A-Za-z][0-9A-Za-z._+\-]{0,127}$"
PHAROS_VERSION_PATTERN = r"^.+\.[1-9][0-9]*-pharos$"
Severity = Literal["low", "medium", "high", "critical"]
# Lowest first. Ranking and the advisory merge both compare severities with this.
SEVERITY_ORDER: tuple[Severity, ...] = ("low", "medium", "high", "critical")


class PharosModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ArtifactRef(PharosModel):
    uri: AnyUrl
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    media_type: str | None = None


class Vulnerability(PharosModel):
    id: str = Field(pattern=r"^\S+$")
    aliases: tuple[str, ...] = ()


class WorkItem(PharosModel):
    """One vulnerability in one version line of one package.

    `id` is derived from the other fields, so it is never stored or accepted
    as input: it is computed and always consistent.
    """

    schema_version: Literal[1] = 1
    ecosystem: Literal["maven"]
    package: str = Field(pattern=r"^[A-Za-z0-9_.\-]+:[A-Za-z0-9_.\-]+$")
    version_line: str = Field(pattern=r"^[0-9A-Za-z_.\-]+$")
    base_version: str = Field(min_length=1)
    vulnerability: Vulnerability

    @model_validator(mode="before")
    @classmethod
    def _check_supplied_id(cls, data: Any) -> Any:
        # Round trips carry "id". It is accepted only when it equals the computed id.
        if isinstance(data, dict) and "id" in data:
            data = dict(data)
            supplied = data.pop("id")
            computed = cls.model_validate(data).id
            if supplied != computed:
                raise ValueError(f"id {supplied!r} does not match {computed!r}")
        return data

    @model_validator(mode="after")
    def _base_version_on_line(self) -> "WorkItem":
        # "2.4" is line "2.4" itself, and "31.1-jre" is line "31.1" with a suffix.
        line = self.version_line
        base = self.base_version
        if not (base == line or base.startswith((line + ".", line + "-"))):
            raise ValueError(
                f"base_version {self.base_version!r} is not on version line "
                f"{self.version_line!r}"
            )
        return self

    @computed_field  # type: ignore[prop-decorator]
    @property
    def id(self) -> str:
        return (
            f"{self.ecosystem}:{self.package}@{self.version_line}"
            f":{self.vulnerability.id}"
        )


class Candidate(PharosModel):
    work_item: WorkItem
    rank: int = Field(ge=1)
    usage: int | None = Field(default=None, ge=0)
    upstream_maintained: bool
    severity: Severity | None = None


class WorkQueue(PharosModel):
    """Output of ranking (#7): the ranked work items, made from an AffectedList."""

    schema_version: Literal[1] = 1
    generated_at: AwareDatetime
    sources: tuple[Literal["osv", "ghsa"], ...]
    usage_retrieved_at: AwareDatetime | None = None
    items: tuple[Candidate, ...]

    @model_validator(mode="after")
    def _ranks_contiguous(self) -> "WorkQueue":
        # Equality with 1..n also means items are stored in rank order.
        ranks = [candidate.rank for candidate in self.items]
        if ranks != list(range(1, len(ranks) + 1)):
            raise ValueError("ranks must be unique, contiguous from 1, and sorted")
        return self


class FixGates(PharosModel):
    builds: bool
    no_new_test_failures: bool
    regression_test_passes: bool


class CandidatePatch(PharosModel):
    """Stage 2 output (Fix)."""

    schema_version: Literal[1] = 1
    work_item_id: str = Field(min_length=1)
    patch: ArtifactRef
    regression_tests: tuple[str, ...] = Field(min_length=1)
    # Empty means no upstream fix exists and the patch is written from scratch.
    upstream_fix_commits: tuple[Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")], ...]
    explanation: str = Field(min_length=1)
    attempts: int = Field(ge=1)
    gates: FixGates

    @model_validator(mode="after")
    def _all_gates_pass(self) -> "CandidatePatch":
        failed = [
            name for name, passed in self.gates.model_dump().items() if not passed
        ]
        if failed:
            raise ValueError(f"gates not passed: {', '.join(failed)}")
        return self


class ReviewDecision(PharosModel):
    """Stage 3 output (Review)."""

    schema_version: Literal[1] = 1
    work_item_id: str = Field(min_length=1)
    status: Literal["approved", "changes_requested", "rejected"]
    pull_request_url: HttpUrl
    reviewers: tuple[str, ...]
    approved_commit: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")
    decided_at: AwareDatetime

    @model_validator(mode="after")
    def _approval_is_pinned(self) -> "ReviewDecision":
        if self.status == "approved":
            if self.approved_commit is None:
                raise ValueError("an approved review must name approved_commit")
            if not self.reviewers:
                raise ValueError("an approved review needs at least one reviewer")
        elif self.approved_commit is not None:
            raise ValueError("only an approved review may name approved_commit")
        return self


class UpstreamSubmission(PharosModel):
    """Stage 4 output (Send upstream). Never blocks publication."""

    schema_version: Literal[1] = 1
    work_item_id: str = Field(min_length=1)
    status: Literal["opened", "merged", "closed", "not_possible"]
    pull_request_url: HttpUrl | None = None
    reason: str | None = None
    recorded_at: AwareDatetime

    @model_validator(mode="after")
    def _url_matches_status(self) -> "UpstreamSubmission":
        if self.status == "not_possible":
            if self.reason is None:
                raise ValueError("status not_possible requires a reason")
            if self.pull_request_url is not None:
                raise ValueError("status not_possible must not have a pull_request_url")
        elif self.pull_request_url is None:
            raise ValueError(f"status {self.status!r} requires a pull_request_url")
        return self


class SignedArtifact(PharosModel):
    artifact: ArtifactRef
    signature_bundle: ArtifactRef


class SignedBuild(PharosModel):
    """Stage 5 output (Build and sign)."""

    schema_version: Literal[1] = 1
    work_item_id: str = Field(min_length=1)
    source_commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    version: str = Field(pattern=PHAROS_VERSION_PATTERN)
    artifacts: tuple[SignedArtifact, ...] = Field(min_length=1)
    sbom: ArtifactRef
    vex: ArtifactRef
    provenance: ArtifactRef


class Publication(PharosModel):
    """Stage 6 output (Publish)."""

    schema_version: Literal[1] = 1
    work_item_id: str = Field(min_length=1)
    version: str = Field(pattern=PHAROS_VERSION_PATTERN)
    repository_url: HttpUrl
    osv_advisory_id: str = Field(pattern=r"^\S+$")
    osv_advisory_url: HttpUrl
    published_at: AwareDatetime


class UsageSnapshot(PharosModel):
    """Output of `pharos usage` (#7): dependent counts per package version.

    A version missing from packages has no count. The snapshot is committed, so
    ranking does not call the deps.dev dependents method, which is being retired.
    """

    schema_version: Literal[1] = 1
    source: Literal["deps.dev"]
    retrieved_at: AwareDatetime
    packages: dict[
        Annotated[str, Field(pattern=PACKAGE_PATTERN)],
        dict[
            Annotated[str, Field(pattern=VERSION_PATTERN)],
            Annotated[int, Field(ge=0)],
        ],
    ]


class PipelineState(BaseModel):
    """State of one work item moving through the per-item pipeline.

    Not frozen, so it can later serve as LangGraph StateGraph state (#22).
    """

    model_config = ConfigDict(extra="forbid")

    work_item: WorkItem
    patch: CandidatePatch | None = None
    review: ReviewDecision | None = None
    upstream: UpstreamSubmission | None = None
    upstream_error: str | None = None
    build: SignedBuild | None = None
    publication: Publication | None = None
    halted_reason: str | None = None


class TrackedProject(PharosModel):
    """One entry in tracked-projects.yaml. Configuration, not a stage output."""

    name: str = Field(min_length=1)
    coordinates: str = Field(pattern=PACKAGE_PATTERN)
    upstream: HttpUrl
    usages: int | None = Field(default=None, ge=0)
    example_cves: tuple[str, ...] = ()


class TrackedProjects(PharosModel):
    """The whole of tracked-projects.yaml."""

    ecosystem: Literal["maven"]
    projects: tuple[TrackedProject, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _coordinates_unique(self) -> "TrackedProjects":
        coordinates = [project.coordinates for project in self.projects]
        if len(set(coordinates)) != len(coordinates):
            raise ValueError("tracked coordinates must be unique")
        return self


class ScannedPackage(PharosModel):
    """A tracked package and how many released versions Maven Central lists for it."""

    package: str = Field(pattern=PACKAGE_PATTERN)
    released_versions: int = Field(ge=1)


class AffectedPackage(PharosModel):
    """The released versions of one package that one advisory affects."""

    package: str = Field(pattern=PACKAGE_PATTERN)
    versions: tuple[Annotated[str, Field(pattern=VERSION_PATTERN)], ...] = Field(
        min_length=1
    )
    fixed_versions: tuple[Annotated[str, Field(pattern=VERSION_PATTERN)], ...] = ()


class Advisory(PharosModel):
    """One vulnerability, merged across OSV and GitHub advisories."""

    vulnerability: Vulnerability
    sources: tuple[Literal["osv", "ghsa"], ...] = Field(min_length=1)
    severity: Severity | None = None
    references: tuple[HttpUrl, ...] = ()
    affected: tuple[AffectedPackage, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _one_entry_per_package(self) -> "Advisory":
        packages = [affected.package for affected in self.affected]
        if len(set(packages)) != len(packages):
            raise ValueError("an advisory lists each package once")
        return self


class AffectedList(PharosModel):
    """Output of advisory ingestion (#6, `pharos advisories`).

    Every affected version of the tracked projects. It is the input to ranking (#7),
    which produces a WorkQueue, and to locating fix commits (#9).
    """

    schema_version: Literal[1] = 1
    generated_at: AwareDatetime
    sources: tuple[Literal["osv", "ghsa"], ...] = Field(min_length=1)
    packages: tuple[ScannedPackage, ...] = Field(min_length=1)
    advisories: tuple[Advisory, ...] = ()

    @model_validator(mode="after")
    def _consistent(self) -> "AffectedList":
        scanned = [package.package for package in self.packages]
        if len(set(scanned)) != len(scanned):
            raise ValueError("packages must be unique")
        known = set(scanned)
        ids = [advisory.vulnerability.id for advisory in self.advisories]
        if len(set(ids)) != len(ids):
            raise ValueError("vulnerability IDs must be unique")
        for advisory in self.advisories:
            for affected in advisory.affected:
                if affected.package not in known:
                    raise ValueError(
                        f"{affected.package!r} is affected but not in packages"
                    )
        return self

    def triples(self) -> Iterator[tuple[str, str, str]]:
        """Yield every (package, version, vulnerability ID) the list names."""
        for advisory in self.advisories:
            for affected in advisory.affected:
                for version in affected.versions:
                    yield affected.package, version, advisory.vulnerability.id


IMAGE_PATTERN = r"^.+@sha256:[0-9a-f]{64}$"
HTTPS_PATTERN = r"^https://\S+$"
TASK_PATTERN = r"^:?[A-Za-z][A-Za-z0-9:_\-]*$"


class ExpectedDifference(PharosModel):
    """A jar entry that may differ from the published one, and why.

    pattern is removed from both sides before they are compared, so only that text
    may differ. The rest of the entry must match.
    """

    path: str = Field(min_length=1)
    pattern: str = Field(min_length=1)
    reason: str = Field(min_length=1)

    @field_validator("pattern")
    @classmethod
    def _compiles(cls, pattern: str) -> str:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"pattern does not compile: {exc}") from exc
        return pattern


class BuildSpec(PharosModel):
    """One committed build spec (#8). Configuration, not a stage output.

    Every value that reaches a container is pinned: the image by digest, the source by
    commit and Gradle by hash. The task lists are checked so that no option can be
    passed where a task is expected.
    """

    package: str = Field(pattern=PACKAGE_PATTERN)
    version: str = Field(pattern=VERSION_PATTERN)
    source_repository: str = Field(pattern=HTTPS_PATTERN)
    source_tag: str = Field(pattern=r"^[0-9A-Za-z._\-]+$")
    source_commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    image: str = Field(pattern=IMAGE_PATTERN)
    gradle_version: str = Field(pattern=VERSION_PATTERN)
    gradle_url: str = Field(pattern=HTTPS_PATTERN)
    gradle_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    prepare_tasks: tuple[Annotated[str, Field(pattern=TASK_PATTERN)], ...] = Field(
        min_length=1
    )
    build_tasks: tuple[Annotated[str, Field(pattern=TASK_PATTERN)], ...] = Field(
        min_length=1
    )
    test_tasks: tuple[Annotated[str, Field(pattern=TASK_PATTERN)], ...] = Field(
        min_length=1
    )
    artifact_path: str = Field(min_length=1)
    published_url: str = Field(pattern=HTTPS_PATTERN)
    published_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    expected_differences: tuple[ExpectedDifference, ...] = ()
    # Every run must report exactly these modules, by the names read_results gives them,
    # and at least minimum_tests cases. A run with less is partial, not a baseline.
    test_modules: tuple[Annotated[str, Field(pattern=r"^[A-Za-z0-9._\-]+$")], ...] = (
        Field(min_length=1)
    )
    minimum_tests: int = Field(gt=0)

    @field_validator("artifact_path")
    @classmethod
    def _inside_the_tree(cls, path: str) -> str:
        parsed = PurePosixPath(path)
        if parsed.is_absolute() or ".." in parsed.parts:
            raise ValueError("artifact_path must be relative and must not contain '..'")
        return path

    @model_validator(mode="after")
    def _expected_paths_unique(self) -> "BuildSpec":
        paths = [difference.path for difference in self.expected_differences]
        if len(set(paths)) != len(paths):
            raise ValueError("expected_differences must name each path once")
        return self

    @model_validator(mode="after")
    def _modules_sorted_unique(self) -> "BuildSpec":
        if list(self.test_modules) != sorted(set(self.test_modules)):
            raise ValueError("test_modules must be sorted and unique")
        return self


PROJECT_PATTERN = r"^:[A-Za-z0-9_\-]+$"
# Reviewed fixes live on the pharos/ branches of a fork (#52).
BRANCH_PATTERN = r"^pharos/[0-9A-Za-z]+([._\-][0-9A-Za-z]+)*$"
# A plain file name, so a name in a build record cannot leave its directory.
FILE_NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._+\-]*$"
Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
# The files of a release, after <artifact>-<version>.
OUTPUT_SUFFIXES = (".jar", "-sources.jar", "-javadoc.jar", ".pom", ".module")


class ChangedEntry(PharosModel):
    """A jar entry whose content is meant to differ from the published one, and why.

    sha256 is the hash of the reviewed content, the only content that is allowed.
    """

    path: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    sha256: Sha256


class ReleaseOutput(PharosModel):
    """A file the release build makes, and its name in a Maven repository.

    published_sha256 is the hash of the same file of the base version. The main jar has
    none, because the toolchain spec pins it.
    """

    path: str = Field(min_length=1)
    name: str = Field(pattern=FILE_NAME_PATTERN)
    published_sha256: Sha256 | None = None

    @field_validator("path")
    @classmethod
    def _inside_the_tree(cls, path: str) -> str:
        parsed = PurePosixPath(path)
        if parsed.is_absolute() or ".." in parsed.parts:
            raise ValueError("an output path is relative and must not contain '..'")
        return path


class OpenVulnerability(Vulnerability):
    """A known vulnerability that a release still has.

    action says what a user of the release can do about it.
    """

    action: str = Field(min_length=1)


class VexSpec(PharosModel):
    """What the VEX file of a release says (#13). A person reviews every status."""

    # When a person last checked the statuses. It is the timestamp of the VEX file.
    reviewed_at: AwareDatetime
    fixed: tuple[Vulnerability, ...] = Field(min_length=1)
    affected: tuple[OpenVulnerability, ...] = ()

    @model_validator(mode="after")
    def _one_status_per_vulnerability(self) -> "VexSpec":
        ids = [
            name
            for vulnerability in (*self.fixed, *self.affected)
            for name in (vulnerability.id, *vulnerability.aliases)
        ]
        if len(set(ids)) != len(ids):
            raise ValueError("the VEX must name each vulnerability once")
        return self


class ReleaseSpec(PharosModel):
    """One committed release spec (#12). Configuration, not a stage output.

    The image, Gradle and the published jar are pinned by the toolchain spec that
    toolchain names, relative to this spec's directory. This spec adds the patched
    source and what the release build makes from it.
    """

    package: str = Field(pattern=PACKAGE_PATTERN)
    base_version: str = Field(pattern=VERSION_PATTERN)
    release: int = Field(ge=1)
    toolchain: str = Field(min_length=1)
    # The pinned dependencies (#52), also relative to this spec's directory.
    dependencies: str = Field(min_length=1)
    source_repository: str = Field(pattern=HTTPS_PATTERN)
    source_branch: str = Field(pattern=BRANCH_PATTERN)
    source_commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    platform: str = Field(pattern=r"^[a-z0-9]+/[a-z0-9]+$")
    # It is written into a Groovy init script, so its characters are restricted.
    project: str = Field(pattern=PROJECT_PATTERN)
    copyright_year: int = Field(ge=1000, le=9999)
    tasks: tuple[Annotated[str, Field(pattern=TASK_PATTERN)], ...] = Field(min_length=1)
    outputs: tuple[ReleaseOutput, ...] = Field(min_length=1)
    version_only_entries: tuple[Annotated[str, Field(min_length=1)], ...] = ()
    changed_entries: tuple[ChangedEntry, ...] = ()
    # The same for the sources jar.
    changed_sources: tuple[ChangedEntry, ...] = ()
    vex: VexSpec

    @property
    def version(self) -> str:
        return pharos_version(self.base_version, self.release)

    @property
    def jar_name(self) -> str:
        """The name of the main jar, which is compared with the published one."""
        return f"{self.package.partition(':')[2]}-{self.version}.jar"

    @property
    def pom_name(self) -> str:
        return self.jar_name.removesuffix(".jar") + ".pom"

    @property
    def sbom_name(self) -> str:
        """Not one of the outputs: Pharos writes the SBOM, not the upstream build."""
        return self.jar_name.removesuffix(".jar") + ".cdx.json"

    @property
    def vex_name(self) -> str:
        """Not one of the outputs, like the SBOM."""
        return self.jar_name.removesuffix(".jar") + ".vex.json"

    @model_validator(mode="after")
    def _outputs_are_consistent(self) -> "ReleaseSpec":
        names = [output.name for output in self.outputs]
        if len(set(names)) != len(names):
            raise ValueError("output names must be unique")
        # Only these kinds can be compared with the published files.
        prefix = self.jar_name.removesuffix(".jar")
        known = {prefix + suffix for suffix in OUTPUT_SUFFIXES}
        if not known.issuperset(names):
            raise ValueError(f"the output names must be among {sorted(known)}")
        # The SBOM is made from these two.
        for name in (self.jar_name, self.pom_name):
            if name not in names:
                raise ValueError(f"the outputs must include {name!r}")
        for output in self.outputs:
            if (output.published_sha256 is None) != (output.name == self.jar_name):
                raise ValueError(
                    "every output except the main jar needs a published_sha256"
                )
        return self

    @model_validator(mode="after")
    def _entries_named_once(self) -> "ReleaseSpec":
        paths = [*self.version_only_entries]
        paths += [entry.path for entry in self.changed_entries]
        if len(set(paths)) != len(paths):
            raise ValueError("version_only_entries and changed_entries must not repeat")
        sources = [entry.path for entry in self.changed_sources]
        if len(set(sources)) != len(sources):
            raise ValueError("changed_sources must not repeat")
        return self


# <group>/<name>/<version>/<SHA-1 without leading zeros>/<file>, as in Gradle's cache.
DEPENDENCY_PATTERN = (
    r"^([A-Za-z0-9_][A-Za-z0-9._+\-]*/){3}[0-9a-f]{1,40}/[A-Za-z0-9_][A-Za-z0-9._+\-]*$"
)


class DependencyPins(PharosModel):
    """The dependency files a release build may use, reviewed by a person (#52).

    The keys are those of BuildRecord.dependencies, so the two can be compared.
    """

    schema_version: Literal[1] = 1
    dependencies: dict[Annotated[str, Field(pattern=DEPENDENCY_PATTERN)], Sha256] = (
        Field(min_length=1)
    )


class BuildRecord(PharosModel):
    """Output of `pharos build` (#12): what was built, from what, and the hashes.

    It has no timestamp, so the records of two builds can be compared in full.
    toolchain_sha256 is recorded because the release spec only refers to the pins.
    """

    schema_version: Literal[1] = 1
    package: str = Field(pattern=PACKAGE_PATTERN)
    version: str = Field(pattern=PHAROS_VERSION_PATTERN)
    source_repository: str = Field(pattern=HTTPS_PATTERN)
    source_commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    spec_sha256: Sha256
    toolchain_sha256: Sha256
    image: str = Field(pattern=IMAGE_PATTERN)
    platform: str = Field(pattern=r"^[a-z0-9]+/[a-z0-9]+$")
    java_version: str = Field(min_length=1)
    gradle_version: str = Field(pattern=VERSION_PATTERN)
    # By output file name.
    outputs: dict[Annotated[str, Field(pattern=FILE_NAME_PATTERN)], Sha256] = Field(
        min_length=1
    )
    # By path inside the Gradle cache's files directory.
    dependencies: dict[str, Sha256] = Field(min_length=1)


class EntryDifference(PharosModel):
    """One jar entry that differs between the build and Maven Central."""

    path: str = Field(min_length=1)
    kind: Literal["only_built", "only_published", "content"]
    expected: bool
    reason: str | None = None

    @model_validator(mode="after")
    def _expected_needs_reason(self) -> "EntryDifference":
        if self.expected and (self.kind != "content" or self.reason is None):
            raise ValueError("an expected difference is a content change with a reason")
        return self


class ArtifactComparison(PharosModel):
    """The jar built from source, compared entry by entry with the published jar.

    identical means every entry has the same name and content. Entry order and
    timestamps are recorded but are not differences. matches means no difference
    is unexpected.
    """

    built_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    published: ArtifactRef
    entries: int = Field(ge=1)
    identical: bool
    same_entry_order: bool
    same_timestamps: bool
    differences: tuple[EntryDifference, ...] = ()
    matches: bool

    @model_validator(mode="after")
    def _consistent(self) -> "ArtifactComparison":
        if self.identical != (not self.differences):
            raise ValueError(
                "identical must be true exactly when there are no differences"
            )
        if self.matches != all(difference.expected for difference in self.differences):
            raise ValueError(
                "matches must be true exactly when no difference is unexpected"
            )
        return self


class TestBaseline(PharosModel):
    """The whole test suite, run several times.

    A name is `module|class#name`. A name `module|class#*` stands for the tests of a
    class whose names or total changed between runs. Each list is sorted and unique,
    and the first three do not overlap.
    """

    __test__: ClassVar[bool] = False

    runs: int = Field(ge=2)
    tests_by_class: dict[
        Annotated[str, Field(pattern=r"^[^|#]+\|[^|#]+$")],
        Annotated[int, Field(ge=0)],
    ]
    failing: tuple[str, ...] = ()
    flaky: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()
    unstable_names: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _sorted_and_disjoint(self) -> "TestBaseline":
        lists = {
            "failing": self.failing,
            "flaky": self.flaky,
            "skipped": self.skipped,
            "unstable_names": self.unstable_names,
        }
        for name, values in lists.items():
            if list(values) != sorted(set(values)):
                raise ValueError(f"{name} must be sorted and unique")
        seen: set[str] = set()
        for values in (self.failing, self.flaky, self.skipped):
            if seen & set(values):
                raise ValueError("failing, flaky and skipped must not overlap")
            seen |= set(values)
        return self


class BuildBaseline(PharosModel):
    """Output of `pharos baseline` (#8): the unpatched upstream build and its tests.

    platform is recorded because the jar and the tests are built and run on it.
    """

    schema_version: Literal[1] = 1
    package: str = Field(pattern=PACKAGE_PATTERN)
    version: str = Field(pattern=VERSION_PATTERN)
    source_commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    spec_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    image: str = Field(pattern=IMAGE_PATTERN)
    platform: str = Field(pattern=r"^[a-z0-9]+/[a-z0-9]+$")
    java_version: str = Field(min_length=1)
    gradle_version: str = Field(pattern=VERSION_PATTERN)
    generated_at: AwareDatetime
    artifact: ArtifactComparison
    tests: TestBaseline


def pharos_version(base_version: str, n: int) -> str:
    """Return the n-th Pharos version of base_version, e.g. 2.17.1.1-pharos."""
    if n < 1:
        raise ValueError("n must be at least 1")
    return f"{base_version}.{n}-pharos"


MODELS: dict[str, type[BaseModel]] = {
    "work-item": WorkItem,
    "work-queue": WorkQueue,
    "candidate-patch": CandidatePatch,
    "review-decision": ReviewDecision,
    "upstream-submission": UpstreamSubmission,
    "signed-build": SignedBuild,
    "publication": Publication,
    "pipeline-state": PipelineState,
    "affected-list": AffectedList,
    "usage-snapshot": UsageSnapshot,
    "build-baseline": BuildBaseline,
    "build-record": BuildRecord,
}
