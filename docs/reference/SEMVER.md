# Keeper Manifest Semantic Versioning Contract

Keeper Manifest is currently a `0.x` project. The current release line is an internal-handoff drop, not a GA claim: the CLI, manifest schemas, and Tier 1 Python imports are intended to be useful and tested, while preview families and some manifest surfaces may still evolve before `1.x`. Release gaps are tracked in [`docs/capabilities/CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md).

## Version Format

Keeper Manifest uses Semantic Versioning-style `MAJOR.MINOR.PATCH` numbers.

- `MAJOR`: incompatible public API or CLI contract changes after `1.x`.
- `MINOR`: backward-compatible public API additions, manifest-family additions, and documented deprecations.
- `PATCH`: backward-compatible bug fixes, documentation corrections, packaging fixes, and security fixes that preserve the documented safe behavior.

## Pre-1.0 Rule

Before `1.x`, maintainers may change preview-gated or Tier 2 surfaces in a minor release. Tier 1 surfaces listed in [`LIBRARY_API.md`](./LIBRARY_API.md), stable CLI exit codes, and documented JSON envelope fields should still be treated as compatibility commitments.

## Public API

For versioning purposes, public API means:

- Names exported by `src/keeper_manifest/__init__.py` through `__all__`.
- Functions, classes, and invariants documented in [`LIBRARY_API.md`](./LIBRARY_API.md).
- CLI commands and exit-code behavior documented in [`AGENTS.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/AGENTS.md), [`README.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/README.md), and command `--help` output.
- Manifest schemas available under `src/keeper_manifest/core/schemas/`.

Anything else is internal unless a document explicitly marks it public.

## Internal Surfaces

The following are not semver-protected:

- Python names starting with `_`.
- CLI implementation helpers not wrapped by a documented command or shim.
- Provider internals under `keeper_manifest.providers.*`.
- Test fixtures, generated caches, and local tooling output.
- Preview-gated families while they remain marked `preview-gated` or `upstream-gap` in `docs/capabilities/CAPABILITY_MATRIX.md`.

## Deprecation Policy

A public API deprecation requires:

- A runtime `DeprecationWarning` when practical.
- A changelog entry under the relevant release.
- A documented replacement path when one exists.
- At least one minor release between the first warning and removal after `1.x`.

## Security Exceptions

Fail-closed security hardening may ship in a patch or minor release even when it rejects inputs that were previously accepted. The changelog must mark the change and explain the risk being closed.

Examples include rejecting unverifiable audit logs, blocking ambiguous path traversal, or refusing network exposure without explicit bearer authentication.

## Sibling distributions

The following sibling packages are versioned together with the main `keeper-manifest` package:
- `keeper-manifest-mcp-server`
- `keeper-manifest-drift-watch`

Integration adapters (Crossplane, Pulumi, Kubernetes, Terraform) are versioned together
and tagged at the same time as the main package.

## Consumer Guidance

Production consumers should pin an exact tag:

```text
keeper_manifest @ git+https://github.com/Keeper-Security/keeper-manifest.git@vX.Y.Z
```

Compatibility-test environments may use a bounded range while still testing the resolved version:

```text
keeper_manifest>=0.1,<1.0
```

Consumers that depend on internals should move to a documented public API before relying on upgrade compatibility.

## Release Yanking

Keeper may yank a release that is unsafe, cannot install on supported Python versions, corrupts output, or exposes secrets. Existing release tags and artifacts must not be silently modified; fixes ship as new version numbers.
