# Governance

Pharos is an open source project, owned and currently stewarded by
Liora Milbaum Ltd. This document describes how the project is run. It will
evolve as the community grows.

## Goals

- Publish trustworthy, verifiable security fixes for widely used open source
  versions that are no longer maintained upstream.
- Keep every fix public and freely available.
- Strengthen, not fragment, the upstream projects Pharos depends on.

## Roles

- **Contributors**: anyone who opens an issue, proposes a fix, reviews a patch
  or improves the tooling.
- **Reviewers**: contributors trusted to approve fixes for specific ecosystems
  or projects. Every published fix needs approval from at least one reviewer
  who did not write it.
- **Maintainers**: responsible for the project's direction, releases, signing
  infrastructure and security process. Listed in `MAINTAINERS.md` (to be added).

## Decisions

Day-to-day decisions are made in issues and pull requests by lazy consensus.
Disputes and changes to this document or to the project's principles are
decided by the maintainers.

As the project grows, the intent is to form a technical steering committee
with members from more than one organization, and to seek a home in a neutral
foundation.

## Rules for fixes

1. **Upstream first.** Every fix is offered upstream. Once the Pharos package
   is published, Pharos opens a pull request on the upstream project and tracks
   it until it is merged or closed. If upstream cannot accept a pull request,
   Pharos records that and keeps the package available. The Pharos package is
   temporary: once upstream has merged the fix and publicly released it, the
   package is marked as replaced, and its files stay available. Pharos follows
   upstream embargo dates; until embargo handling is defined, it works only on
   publicly disclosed vulnerabilities.
2. **Public by default.** Once disclosure allows, every fix, its tests and its
   build provenance are published openly. There is no paid early access.
3. **Human review.** No fix ships without human review, whatever tools produced it.
4. **Minimal change.** A fix changes only what is needed to remove the
   vulnerability, keeping the version's behavior and API.
5. **Upstream license.** Fixes keep the license of the project they apply to.

## Code of conduct

Participants are expected to follow the
[Contributor Covenant](https://www.contributor-covenant.org/) (file to be added).

## Security

Vulnerabilities in Pharos itself, or in a fix it publishes, should be reported
privately. A `SECURITY.md` with the reporting process will be added.
