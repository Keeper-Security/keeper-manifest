# Keeper Manifest Semantic Versioning Contract

Keeper Manifest's `1.0.0` GA contract covers **44 Supported families** (the
`Live` and `Partial` public tiers). Schema (`*.v1`), plan/diff semantics, and
documented CLI/API behavior carry `1.x` compatibility guarantees within each
family's documented field and provider limits. **14 Preview families** remain
opt-in behind `KEEPER_MANIFEST_PREVIEW` and may evolve in minor releases until
promoted to Supported. There are **0 Schema-only families** at `1.0.0` GA.
See [Capability Status](../capabilities/CAPABILITY_STATUS.md) for current limits.

## Version Format

Keeper Manifest uses Semantic Versioning-style `MAJOR.MINOR.PATCH` numbers.

- `MAJOR`: incompatible changes to the Supported public API, schema, or CLI contract.
- `MINOR`: backward-compatible public API additions, manifest-family additions, and documented deprecations.
- `PATCH`: backward-compatible bug fixes, documentation corrections, packaging fixes, and security fixes that preserve the documented safe behavior.

## 1.x Compatibility

Supported surfaces preserve compatibility throughout `1.x`. Preview families
may evolve in minor releases until promotion; opting into a Preview family does
not extend the Supported guarantee to its experimental behavior.

## Public API

For versioning purposes, public API means:

- Names exported by `src/keeper_manifest/__init__.py` through `__all__`.
- Functions, classes, and invariants documented in [`LIBRARY_API.md`](./LIBRARY_API.md).
- CLI commands and exit-code behavior documented in [CLI Reference](CLI_REFERENCE.md), [Validation Stages](VALIDATION_STAGES.md), [`README.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/README.md), and command `--help` output.
- Stable CLI exit codes `0`, `1`, `2`, `3`, `4`, and `5`, and documented `--json` envelopes.
- Supported `*.v1` manifest schemas under `src/keeper_manifest/core/schemas/`.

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
- At least one minor release of warning before removal in the next major release.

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

Production consumers can pin an exact PyPI release:

```text
keeper-manifest==1.0.0
```

Compatibility-test environments may use a bounded range while still testing the resolved version:

```text
keeper-manifest>=1.0,<2.0
```

Consumers that depend on internals should move to a documented public API before relying on upgrade compatibility.

## Release Yanking

Keeper may yank a release that is unsafe, cannot install on supported Python versions, corrupts output, or exposes secrets. Existing release tags and artifacts must not be silently modified; fixes ship as new version numbers.
