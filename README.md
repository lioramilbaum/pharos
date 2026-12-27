# Pharos

**Open, signed security fixes for the open source versions people actually run.**

Pharos keeps the versions you already run CVE-free, without forcing a major upgrade.

## The problem

Most applications depend on open source libraries pinned to versions that their
maintainers no longer patch. When a vulnerability is found, the fix usually lands
only on the newest release line. Teams are left with two bad options: stay exposed,
or take on a disruptive upgrade just to get one security fix.

## What Pharos does

Pharos backports security fixes to the older versions that are still widely used,
and publishes them openly:

1. **Selects** vulnerable versions that matter, using public advisory data
   (OSV, GitHub Advisory Database) and real-world usage.
2. **Writes the fix**, with AI-assisted backporting, then builds it and runs the
   project's own tests plus a test that reproduces the vulnerability.
3. **Reviews** every patch by a human before it ships.
4. **Builds and signs** each artifact reproducibly (SLSA), with Sigstore
   signatures, an SBOM and a VEX statement.
5. **Publishes** patched artifacts to public package repositories with clearly
   marked versions (for example `5.3.39.1-pharos`), plus OSV advisories intended
   for OSV-based tools such as Renovate and OSV-Scanner.
6. **Sends fixes upstream** as pull requests once the package is published, and
   tracks them until they are merged or closed, so the original project can adopt
   them.

See [docs/architecture.md](docs/architecture.md) for details.

## Principles

- **Open by default.** Every fix is public from day one. There is no paid
  early-access tier.
- **Upstream first.** Fixes are offered to the original project as pull
  requests, and Pharos does not wait for upstream to accept them before
  publishing. Pharos is a bridge for versions upstream no longer maintains, not
  a fork: its package is replaced once upstream releases the fix.
- **Verifiable.** Every artifact can be rebuilt and its signature checked, so you
  do not have to take our word for it.
- **Respectful of maintainers.** No unreviewed, AI-generated reports or patches
  are sent upstream.

## Scope

The first release covers the Java/Maven ecosystem and a small set of heavily used
libraries. See [tracked-projects.yaml](tracked-projects.yaml).

## Status

Early planning. Nothing is published yet.

## Development

The pipeline is a Python package. See [docs/development.md](docs/development.md)
for setup and commands, and
[docs/decisions/0001-pipeline-codebase.md](docs/decisions/0001-pipeline-codebase.md)
for the code layout and the data passed between stages.

## Governance

See [GOVERNANCE.md](GOVERNANCE.md).

## License

Pharos's own code and documentation are licensed under the
[Apache License 2.0](LICENSE). Fixes published for third-party projects remain
under each project's own license. See [NOTICE](NOTICE).
