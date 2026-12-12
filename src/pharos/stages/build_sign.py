"""Stage 5: reproducible build and Sigstore signing of an approved fix (#12, #13)."""

from pharos.models import ReviewDecision, SignedBuild, WorkItem


def run(item: WorkItem, review: ReviewDecision) -> SignedBuild:
    """Build the approved commit and sign its artifacts, SBOM, VEX and provenance."""
    raise NotImplementedError("Implemented in #12")
