# Changelog

All notable changes for Keeper Manifest are recorded here.

## [Unreleased]

- Add manifest family **`keeper-manifest-spec.v1`** — store Keeper Manifest YAMLs as clear-text records in the Keeper Vault so operators can author once on disk and edit in place via the Web Vault UI. Ships with a packaged JSON Schema, typed Pydantic model, diff function, standalone `KeeperManifestSpecProvider` (plus an in-memory backend for tests / mock flow and a Commander-wired backend for live use), `keeper-manifest pull` CLI command, customer-facing brief at `docs/families/keeper-manifest-spec.v1.md`, a worked example under `examples/use-cases/manifests-in-vault/`, and 26 new regression tests. Composes cleanly with the lock pre-loader; provider-side live verification is operator-gated through `keeper-manifest live-smoke`.

## [0.1.0] - Initial Keeper Manifest release

- Introduces the `keeper-manifest` CLI and Python package for `validate`, `plan`, `apply`, `diff`, `import`, `import-from-keepercmd`, `export`, `report`, `run`, `pre-commit`, `live-smoke`, `audit`, `verify`, `webui`, `mcp serve`, `drift-watch`, `integrations`, `spiffe-verify`, and `orient` workflows.
- Covers 52 manifest families across PAM, vault, sharing, MSP, KSM, enterprise, SCIM, NHI, AI-token, GitOps, Kubernetes, compliance, database access, rotation policy, and manifest-in-vault scenarios.
- Ships optional sibling distributions for the MCP server, local WebUI, and drift-watch daemon.
- Defines stable JSON envelopes, stable exit codes, field-level redaction, ownership-marker enforcement, provider capability conflicts, and fail-closed security defaults.
- Includes examples, runbooks, alignment notes, and quality gates for first-commit review.
