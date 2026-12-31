"""Stage 5: reproducible build and Sigstore signing of an approved fix (#12, #13)."""

from pharos.models import ReviewDecision, SignedBuild, WorkItem


def run(item: WorkItem, review: ReviewDecision) -> SignedBuild:
    """Build the approved commit and sign its artifacts, SBOM, VEX and provenance."""
    # `pharos build` builds it and writes the SBOM and the VEX. The signatures need the
    # identity of the workflow, so `.github/workflows/release-build.yml` makes them.
    raise NotImplementedError("Implemented in #13, by the Release workflow.")
