"""Stage 6: publish signed artifacts and their OSV advisory (#14, #15)."""

from pharos.models import Publication, SignedBuild, WorkItem


def run(item: WorkItem, build: SignedBuild) -> Publication:
    """Publish the signed build to the package repository and record the advisory."""
    raise NotImplementedError("Implemented in #14")
