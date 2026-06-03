# SCAFFOLD - keeper_manifest/migrate/transformers

This scaffold explains what this directory contains and where related work should land.

## Purpose

This folder owns the **per-file-type rewrite logic** used by `keeper-manifest migrate plan` and `keeper-manifest migrate apply`. Each transformer takes a list of `CredentialCandidate`s and the source file path, then returns a `FileMigrationPlan` describing exactly which lines to replace, which extra files to write, and which manual steps the operator must take.

Transformers never call out to KSM, never run shell commands, and never embed actual credential values in the generated artefacts. The generated rewrites either reference an environment variable (`${VAR}`) or a KSM notation string (`ksm://uid:field`), depending on the `mode` chosen at apply time.

## Key files

| File | Role |
|---|---|
| `_base.py` | `BaseTransformer` abstract base. Subclasses implement `build_file_plan(file_path, candidates, uid_map, env_var_map, source_root) -> FileMigrationPlan`. |
| `dotenv.py` | `.env` / `.env.*` / `.envrc` files. Replaces `KEY=value` with `KEY=${KEY}` (env mode) or `KEY=ksm://...` (notation mode). |
| `shell.py` | `*.sh` / `*.bash` / `*.zsh` / `*.fish`. Replaces `export KEY="value"` with `export KEY="${KEY}"` and prepends a `# ksm-env.sh sourced from migrate inject-sdk` hint. |
| `python_code.py` | `*.py`. Comment-and-guide approach (no AST rewrite). Adds a `# ⚠ MIGRATE TO KSM: <uid_ref>` annotation above the offending line and generates a companion `ksm_init.py` for the project root. The generated module checks env vars at import time and points the operator at `keeper-manifest run --`. |
| `yaml_config.py` | Generic `*.yaml` / `*.yml` config files. Replaces the offending scalar value with `${ENV_VAR}` and emits a manual step pointing to env-var injection. |
| `docker_compose.py` | `docker-compose.yml` / `compose.yaml`. Routes credentials to the `environment:` block as `${VAR}` references and recommends `--env-file .env`. |
| `github_actions.py` | `.github/workflows/*.yml`. Rewrites hardcoded values to `${{ secrets.NAME }}` and emits the GitHub Secrets repository-setting step as a manual action. |
| `kubernetes.py` | Kubernetes `Secret` manifests. Replaces the inline `data:` / `stringData:` values with placeholders and points at `keeper-manifest` + ESO operator integration. |
| `terraform.py` | `*.tf` / `*.tfvars`. Rewrites hardcoded variable values to `var.<name>` references with a KSM migration comment recommending the Keeper Terraform provider. |
| `generic.py` | Fallback for unsupported file types — emits manual steps only, no automatic rewrites. |

## Relationships

**Imported by:** `keeper_manifest/migrate/plan.py` via the `_select_transformer(file_type)` helper. Each transformer registers its `file_type` class attribute so the planner can route candidates correctly.

**Imports from:** standard library plus `keeper_manifest.migrate.scanner.CredentialCandidate` and `keeper_manifest.migrate.plan.{FileMigrationPlan, LineRewrite}`.

## Entry points for agents

When you need to add a new file type → subclass `_base.BaseTransformer`, set `file_type = "<name>"`, implement `build_file_plan(...)`, and register the new class in `plan.py:_select_transformer`.

When you need to tighten a transformer's safety (e.g. block destructive rewrites) → add the guard inside `build_file_plan` and return manual steps instead of `LineRewrite` entries.

When you need to add a new target language for the SDK companion → edit `sdk_snippets.py` (separate module — it owns *generated* boilerplate; transformers own *source-file* rewrites).

## Do NOT touch without review

- `python_code.py:_render_ksm_init_py` is intentionally a chunked string builder rather than a nested f-string. Reintroducing triple-quoted docstrings inside a `textwrap.dedent(f""" ... """)` block re-creates the `SyntaxError` that previously broke this module. If the generated content needs to grow, append more `parts.append(...)` calls and keep the builder pattern.
- The `LineRewrite.replacement` field — kept opaque so downstream rewriter logic can treat it as a single-line or multi-line replacement uniformly. Don't introduce structured fields without updating `rewriter.py`.
- The `mode` switch (`env` vs `notation`) is owned by the rewriter, not the transformer. Transformers should produce replacements that are mode-agnostic where possible, or stash both forms in `LineRewrite.replacement` / `LineRewrite.ref_notation`.

## Design requirements check

| Requirement | Status | Notes |
|---|---|---|
| Stateless and pure | PASS | Transformers do not write files; they return plans. |
| Conservative for code files (Python/TS/Go) | PASS | Comment-and-guide only; AST rewriting deliberately avoided. |
| Each rewrite carries a uid_ref + ref_notation | PASS | `LineRewrite` schema. |
| No credential values in generated output | PASS | Replacements reference env vars or KSM notation only. |

## Reasoning notes

- Python / TypeScript / Go transformers avoid AST manipulation because we have no type information. Instead they add comments and a `ksm_init.*` companion module so the operator can review and adopt at their pace.
- Docker Compose, K8s, GitHub Actions, and Terraform transformers all standardise on environment-variable references at the surface and recommend a single point of injection (`keeper-manifest run --`, ESO, GitHub Secrets, Terraform Vault provider) so the source file becomes commit-safe immediately, regardless of which secret manager the operator ultimately wires up.
- The generic / fallback transformer never rewrites lines — it only records manual steps. This preserves the no-surprise contract for unsupported file types.
