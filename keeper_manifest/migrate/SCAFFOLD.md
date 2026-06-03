# SCAFFOLD - keeper_manifest/migrate

This scaffold explains what this directory contains and where related work should land.

## Purpose

This folder owns the **automated migration tool** that converts a legacy codebase with hardcoded credentials into a KSM-backed, declarative state. It scans arbitrary files, builds a vault-import manifest, generates per-file rewrite plans, applies those rewrites safely, and writes language-specific SDK bootstrap files.

The migration tool is exposed as `keeper-manifest migrate` (subcommands: `scan`, `plan`, `apply`, `inject-sdk`) in `keeper_manifest/cli/cmd_migrate.py`. The core never executes shell commands and never stores credential values: value previews are always truncated to the first four characters plus `***`.

## Key files

| File | Role |
|---|---|
| `scanner.py` | Stateless credential scanner. `scan_path()` walks a tree, `scan_file()` scans one file. Output: `list[CredentialCandidate]`. Handles dotenv / shell / Python / YAML / Docker Compose / K8s / GitHub Actions / Terraform / generic config formats. Never stores values in full. |
| `plan.py` | Build a `MigrationPlan` from candidates: vault-import manifest (Tier 0 `generate: true` records), per-file rewrite plans, UID map template, MIGRATION-GUIDE.md, SDK bootstrap files. `save_plan()` writes all artefacts to a directory. |
| `rewriter.py` | `apply_plan(plan_dir, dry_run, backup, mode)` rewrites source files using a saved plan. Default: `--dry-run` is **on**, `.ksm-backup` files written when applying. `load_uid_map()` parses a YAML map of `uid_ref -> KSM UID`. |
| `sdk_snippets.py` | `inject_sdk(target_dir, language, env_vars, ksm_config_path)` writes language-specific bootstrap files (Python `ksm_init.py`, Node `ksm-init.js`/`.ts`, Java `KsmInit.java`, Go `ksm_init.go`, shell `ksm-env.sh`, Ruby `ksm_init.rb`, .NET `KsmInit.cs`). Generated files only **detect** missing env vars and point the operator at `keeper-manifest run --`; they never embed secrets or live SDK calls. |
| `from_aws.py` | `migrate from-aws` bridge for AWS SSM Parameter Store and Secrets Manager. Writes `vault-import.yaml`, `uid-map.yaml`, and an AWS-specific guide; supports `--mock` and `--dry-run`. |
| `from_vault.py` | `migrate from-vault` bridge for HashiCorp Vault KV v1/v2 over HTTP. Recursively lists paths and maps each path to one `keeper-vault.v1` record. |
| `from_1password.py` | `migrate from-1password` bridge for `.1pux` ZIP exports. Preserves broad 1Password item categories as Keeper vault record types. |
| `transformers/` | Per-file-type transformers. See `transformers/SCAFFOLD.md`. Each transformer turns a list of `CredentialCandidate`s plus the source file into a `FileMigrationPlan` (line rewrites, manual steps, generated extra files). |

## Relationships

**Imported by:**
- `keeper_manifest/cli/cmd_migrate.py` (scan/plan/apply/inject-sdk plus external source bridges).
- `tests/test_migrate.py` (58 tests covering scanner, plan, rewriter, transformers, SDK, CLI wiring).

**Imports from:** standard library only (`re`, `pathlib`, `dataclasses`, `textwrap`, `fnmatch`, `json`, optional `yaml`). No Commander, no Keeper APIs, no provider layer — this package is purely a code-transformation tool.

## Entry points for agents

When you need to add support for a new file type → add a regex/heuristic to `scanner.py:_FileScanner` and a transformer in `transformers/<type>.py` (subclass `_base.BaseTransformer`).

When you need to change which credential values are filtered → edit `_BENIGN_VALUES`, `_SAFE_KEY_NAMES`, or `SENSITIVE_KEY_RE` in `scanner.py`.

When you need to change the vault-import manifest shape → start at `plan.py:_build_vault_manifest`. Every generated record uses `generate: true` so manifests stay commit-safe.

When you need to add a target language → add a `_generate_<language>` function in `sdk_snippets.py` and register it in the `generators` dict in `inject_sdk()`.

## Do NOT touch without review

- `scanner.py:CredentialCandidate.value_preview` truncation logic — this is the credential-leakage prevention contract.
- `rewriter.py` default `dry_run=True` and `.ksm-backup` writing — this is the safety contract.
- `plan.py` vault-import records always use `generate: true` — never emit actual values into the generated YAML, even if the scanner saw them in memory.
- `transformers/python_code.py:_render_ksm_init_py` is built from string chunks rather than a nested f-string deliberately — nesting triple-quoted docstrings inside `textwrap.dedent(f""" ... """)` causes hard-to-debug `SyntaxError`s.

## Design requirements check

| Requirement | Status | Notes |
|---|---|---|
| Never stores or logs full credential values | PASS | `value_preview` is always `value[:4] + "***"`. |
| Generated artefacts are commit-safe | PASS | Vault-import records use `generate: true`; SDK snippets are pure boilerplate. |
| `apply` defaults to dry-run | PASS | CLI default `--dry-run`; `--no-dry-run` required to mutate. |
| Backup files created on apply | PASS | Each rewritten file gets a `.ksm-backup` sibling unless `--no-backup`. |
| Supports common code formats | PASS | dotenv, shell, Python, YAML, Docker Compose, GitHub Actions, Kubernetes, Terraform, generic. |
| Multiple target languages for SDK injection | PASS | python, node, java, go, shell, ruby, dotnet. |

## Reasoning notes

The migrate tool is **deliberately conservative**:

1. Direct AST rewriting of Python / TypeScript / Go is rejected — we have no type information and would break business logic. Instead each transformer adds a `KSM-MIGRATION-PENDING` comment and generates an `ksm_init.*` companion module. The operator decides when to remove the marker.
2. We never call out to KSM during `scan` or `plan`. The vault-import manifest is applied through `keeper-manifest apply` (which already handles KSM). This keeps `migrate` itself purely a code transformation tool — easy to run offline, in CI, in a pre-commit hook.
3. `mode=env` is the default for `migrate apply` (replace value with `${ENV_VAR}` reference). `mode=notation` (replace with `ksm://uid:field` notation) is opt-in because it requires the operator to have applied the vault-import first and filled in the UID map.

## Recent changes

- Initial drop landed in this branch with the `cmd_migrate.py` CLI surface and `tests/test_migrate.py` covering 58 cases.
- `transformers/python_code.py:_render_ksm_init_py` rewritten to assemble the generated module from string chunks, eliminating a `SyntaxError` caused by nested triple-quoted docstrings.
- `scanner.py:_should_ignore` fixed to evaluate ignore patterns against the *relative* path under the scan root only — checking absolute path parts caused false-positive matches against fixture directories (e.g. pytest `test_*` tmp dirs).
- `plan.py:_build_vault_manifest` switched from `family:` → `schema:` and now emits records with `type: login`; the unsupported top-level `folders` block was removed (folder organisation lives in `keeper-vault-sharing.v1`). The vault schema (`keeper-vault.v1.schema.json`) was extended with `generate: bool` on `typed_field` (parallel security feature to the existing `value_ksm_ref` / `value_env_ref`); the matching Pydantic model `VaultTypedField` in `keeper_manifest/core/vault_models.py` was extended in lockstep so `keeper-manifest validate` accepts ref-bearing or generate-bearing vault fields. Verified end-to-end: `keeper-manifest migrate plan /tmp/.env-fixture/ --output /tmp/out --app-name smoke` then `keeper-manifest validate /tmp/out/vault-import.yaml` exits 0.

## Known gaps

- AST-aware rewriting for Python / TypeScript / Go (currently comment-and-guide only).
- IDE plugin / language server integration for inline migration hints.
- Rich cross-provider value transforms for non-string binary payloads.
