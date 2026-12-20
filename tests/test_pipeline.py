import dataclasses
import json
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest

from pharos.advisories import (
    GHSA_URL,
    MAVEN_METADATA_URL,
    OSV_QUERY_URL,
    IngestError,
    Response,
)
from pharos.depsdev import DEPSDEV_PACKAGE_URL
from pharos.models import (
    CandidatePatch,
    Publication,
    ReviewDecision,
    SignedBuild,
    UpstreamSubmission,
    WorkItem,
)
from pharos.pipeline import PipelineError, Stages, run_pipeline
from pharos.stages import build_sign, fix, publish, review, selection, upstream

LoadJson = Callable[[str], dict[str, Any]]


class FakeStages:
    """Stage fakes returning fixture-built outputs and recording the call order."""

    def __init__(self, load_json: LoadJson) -> None:
        self.calls: list[str] = []
        self.item = WorkItem.model_validate(load_json("work-item"))
        self.patch = CandidatePatch.model_validate(load_json("candidate-patch"))
        self.review = ReviewDecision.model_validate(load_json("review-decision"))
        self.upstream = UpstreamSubmission.model_validate(
            load_json("upstream-submission")
        )
        self.build = SignedBuild.model_validate(load_json("signed-build"))
        self.publication = Publication.model_validate(load_json("publication"))

    def stages(self) -> Stages:
        return Stages(
            fix=self._fix,
            review=self._review,
            upstream=self._upstream,
            build_sign=self._build_sign,
            publish=self._publish,
        )

    def _fix(self, item: WorkItem, /) -> CandidatePatch:
        self.calls.append("fix")
        return self.patch

    def _review(self, item: WorkItem, patch: CandidatePatch, /) -> ReviewDecision:
        self.calls.append("review")
        return self.review

    def _upstream(
        self, item: WorkItem, patch: CandidatePatch, review: ReviewDecision, /
    ) -> UpstreamSubmission:
        self.calls.append("upstream")
        return self.upstream

    def _build_sign(self, item: WorkItem, review: ReviewDecision, /) -> SignedBuild:
        self.calls.append("build_sign")
        return self.build

    def _publish(self, item: WorkItem, build: SignedBuild, /) -> Publication:
        self.calls.append("publish")
        return self.publication


def test_happy_path_runs_all_stages_in_order(load_json: LoadJson) -> None:
    fakes = FakeStages(load_json)
    state = run_pipeline(fakes.item, fakes.stages())

    assert fakes.calls == ["fix", "review", "upstream", "build_sign", "publish"]
    assert state.work_item == fakes.item
    assert state.patch == fakes.patch
    assert state.review == fakes.review
    assert state.upstream == fakes.upstream
    assert state.build == fakes.build
    assert state.publication == fakes.publication
    assert state.halted_reason is None


@pytest.mark.parametrize("status", ["changes_requested", "rejected"])
def test_unapproved_patch_never_reaches_build_sign(
    load_json: LoadJson, status: str
) -> None:
    fakes = FakeStages(load_json)
    data = load_json("review-decision")
    data["status"] = status
    data["approved_commit"] = None
    fakes.review = ReviewDecision.model_validate(data)

    state = run_pipeline(fakes.item, fakes.stages())

    assert fakes.calls == ["fix", "review"]
    assert state.halted_reason == f"review {status}"
    assert state.upstream is None
    assert state.build is None
    assert state.publication is None


def test_upstream_not_possible_still_publishes(load_json: LoadJson) -> None:
    fakes = FakeStages(load_json)
    data = load_json("upstream-submission")
    data["status"] = "not_possible"
    data["pull_request_url"] = None
    data["reason"] = "Upstream repository is archived."
    fakes.upstream = UpstreamSubmission.model_validate(data)

    state = run_pipeline(fakes.item, fakes.stages())

    assert fakes.calls == ["fix", "review", "upstream", "build_sign", "publish"]
    assert state.upstream is not None
    assert state.upstream.status == "not_possible"
    assert state.publication is not None


def test_build_from_other_commit_than_approved_raises(load_json: LoadJson) -> None:
    fakes = FakeStages(load_json)
    data = load_json("signed-build")
    data["source_commit"] = "f" * 40
    fakes.build = SignedBuild.model_validate(data)

    with pytest.raises(PipelineError, match="differs from approved commit"):
        run_pipeline(fakes.item, fakes.stages())
    assert "publish" not in fakes.calls


def test_output_for_another_work_item_raises(load_json: LoadJson) -> None:
    fakes = FakeStages(load_json)
    data = load_json("candidate-patch")
    data["work_item_id"] = "maven:other:thing@1.0:CVE-0000-0000"
    fakes.patch = CandidatePatch.model_validate(data)

    with pytest.raises(PipelineError, match="expected work item"):
        run_pipeline(fakes.item, fakes.stages())
    assert fakes.calls == ["fix"]


def test_stub_stages_raise_not_implemented(load_json: LoadJson) -> None:
    item = WorkItem.model_validate(load_json("work-item"))
    patch = CandidatePatch.model_validate(load_json("candidate-patch"))
    decision = ReviewDecision.model_validate(load_json("review-decision"))
    build = SignedBuild.model_validate(load_json("signed-build"))

    calls: list[Callable[[], object]] = [
        lambda: fix.run(item),
        lambda: review.run(item, patch),
        lambda: upstream.run(item, patch, decision),
        lambda: build_sign.run(item, decision),
        lambda: publish.run(item, build),
        lambda: run_pipeline(item),
    ]
    for call in calls:
        with pytest.raises(NotImplementedError, match=r"Implemented in #\d+"):
            call()


def test_stub_message_names_issue(load_json: LoadJson) -> None:
    item = WorkItem.model_validate(load_json("work-item"))
    with pytest.raises(NotImplementedError, match="Implemented in #10"):
        fix.run(item)


def _raising_upstream(exc: BaseException) -> Callable[..., UpstreamSubmission]:
    def upstream(*args: object) -> UpstreamSubmission:
        raise exc

    return upstream


def test_upstream_exception_is_recorded_and_publication_continues(
    load_json: LoadJson,
) -> None:
    fakes = FakeStages(load_json)
    stages = dataclasses.replace(
        fakes.stages(),
        upstream=_raising_upstream(RuntimeError("forge unreachable")),
    )

    state = run_pipeline(fakes.item, stages)

    assert fakes.calls == ["fix", "review", "build_sign", "publish"]
    assert state.upstream is None
    assert state.upstream_error == "RuntimeError: forge unreachable"
    assert state.build == fakes.build
    assert state.publication == fakes.publication
    assert state.halted_reason is None


def test_keyboard_interrupt_in_upstream_propagates(load_json: LoadJson) -> None:
    fakes = FakeStages(load_json)
    stages = dataclasses.replace(
        fakes.stages(), upstream=_raising_upstream(KeyboardInterrupt())
    )

    with pytest.raises(KeyboardInterrupt):
        run_pipeline(fakes.item, stages)
    assert "build_sign" not in fakes.calls


def test_not_implemented_in_upstream_propagates(load_json: LoadJson) -> None:
    fakes = FakeStages(load_json)
    stages = dataclasses.replace(
        fakes.stages(),
        upstream=_raising_upstream(NotImplementedError("Implemented in #16")),
    )

    with pytest.raises(NotImplementedError, match="Implemented in #16"):
        run_pipeline(fakes.item, stages)
    assert "build_sign" not in fakes.calls
    assert "publish" not in fakes.calls


PROJECT = "org.example:demo"
PROJECTS_YAML = """\
ecosystem: maven
projects:
  - name: Demo
    coordinates: org.example:demo
    upstream: https://example.org/demo
"""
OSV_PAGE = {
    "vulns": [
        {
            "id": "CVE-2021-1000",
            "aliases": [],
            "affected": [
                {
                    "package": {"ecosystem": "Maven", "name": PROJECT},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "1.5"}],
                        }
                    ],
                }
            ],
        }
    ]
}
META_URL = MAVEN_METADATA_URL.format(group="org/example", artifact="demo")
PACKAGE_URL = DEPSDEV_PACKAGE_URL.format(package=quote(PROJECT, safe=""))


def _fake_network(url: str, body: bytes | None) -> Response:
    """Answer every source from canned data. Any other URL fails the test."""
    if url == OSV_QUERY_URL:
        return Response(json.dumps(OSV_PAGE).encode())
    if url.startswith(GHSA_URL):
        return Response(b"[]")
    if url == META_URL:
        return Response(
            b"<metadata><versioning><versions>"
            b"<version>1.0</version><version>1.5</version><version>2.0</version>"
            b"</versions></versioning></metadata>"
        )
    if url == PACKAGE_URL:
        return Response(
            json.dumps(
                {
                    "versions": [
                        {
                            "versionKey": {"version": "1.0"},
                            "publishedAt": "2020-01-01T00:00:00Z",
                        },
                        {
                            "versionKey": {"version": "1.5"},
                            "publishedAt": "2020-06-01T00:00:00Z",
                        },
                        {
                            "versionKey": {"version": "2.0"},
                            "publishedAt": "2020-09-01T00:00:00Z",
                        },
                    ]
                }
            ).encode()
        )
    raise AssertionError(f"unexpected request to {url}")


def test_select_run_ranks_from_a_fake_fetch(tmp_path: Path) -> None:
    projects = tmp_path / "tracked-projects.yaml"
    projects.write_text(PROJECTS_YAML, encoding="utf-8")
    usage = tmp_path / "usage-snapshot.json"
    usage.write_text(
        json.dumps(
            {
                "source": "deps.dev",
                "retrieved_at": "2026-12-18T03:00:00Z",
                "packages": {PROJECT: {"1.0": 42, "1.5": 7}},
            }
        ),
        encoding="utf-8",
    )

    queue = selection.run(projects, usage=usage, fetch=_fake_network)

    assert [candidate.work_item.id for candidate in queue.items] == [
        "maven:org.example:demo@1.0:CVE-2021-1000"
    ]
    assert queue.items[0].usage == 42
    assert queue.items[0].upstream_maintained is False
    assert queue.usage_retrieved_at == datetime(2026, 12, 18, 3, tzinfo=UTC)


def test_select_run_fails_without_a_usage_snapshot(tmp_path: Path) -> None:
    projects = tmp_path / "tracked-projects.yaml"
    projects.write_text(PROJECTS_YAML, encoding="utf-8")

    with pytest.raises(IngestError, match="run pharos usage"):
        selection.run(projects, usage=tmp_path / "missing.json", fetch=_fake_network)
