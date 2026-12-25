# `keeper-manifest migrate` and `keeper-manifest ksm-ref` - command reference

Two command groups close the gap between "credentials live in files" and "credentials live in KSM":

- `migrate` - automated migration of a legacy codebase. Scans arbitrary files, generates a vault-import manifest, rewrites the source files, and writes language-specific SDK bootstrap.
- `ksm-ref` - Tier-2 credential reference workflow. Connects existing KSM records to manifest credential fields (`password_ksm_ref`, `value_ksm_ref`, etc.) without ever printing a value.

For the conceptual model see [`docs/security/credential-handling.md`](../security/credential-handling.md). For the end-to-end walkthrough see [`docs/start/MIGRATION.md`](../start/MIGRATION.md).

---

## `keeper-manifest migrate scan PATH`

Detect credential patterns in any file or directory.

```text
keeper-manifest migrate scan PATH
                              [--min-confidence FLOAT]
                              [--type {dotenv|shell|python|yaml|docker|github|k8s|terraform}]
                              [--ignore GLOB]...
                              [--json]
```

**Description.** Walks `PATH` recursively (or scans a single file), routing each file through the matching detector. Skips binaries, lockfiles, virtualenvs, `node_modules`, `.git`, and user-supplied `--ignore` globs. Returns a list of `CredentialCandidate`s with file, line, key name, four-character value preview (never full), confidence (0.0-1.0), pattern type, severity, and a suggested `uid_ref` slug. The scanner never reads, transmits, or logs full credential values.

**Options.**

| Flag | Default | Meaning |
|---|---|---|
| `--min-confidence FLOAT` | `0.6` | Drop findings below this confidence score. |
| `--type STRING` | (all types) | Only scan files of this type. Useful for narrowing scope. |
| `--ignore GLOB` | (empty, repeatable) | Extra glob patterns to skip, evaluated against the path *relative* to the scan root. |
| `--json` | off | Emit machine-readable JSON instead of the human table. |

**Exit codes.** `0` when no CRITICAL findings, `2` when at least one CRITICAL finding, `1` on internal error.

**Example.**

```bash
keeper-manifest migrate scan . --min-confidence 0.7 --ignore "legacy/**" --json
```

---

## `keeper-manifest migrate plan PATH`

Generate a complete migration plan from a codebase scan or Keeper Secrets Scanner (`ss`).

```text
keeper-manifest migrate plan PATH
                              [--output DIR]
                              [--app-name STRING]
                              [--vault-folder STRING]
                              [--min-confidence FLOAT]
                              [--ignore GLOB]...
                              [--from-keeper-ss PATH]
                              [--require-liveness-verified]
                              [--json]
```

**Description.** Runs the scanner (or ingests a Keeper Secrets Scanner `ss scan --output sarif|json` report via `--from-keeper-ss`), deduplicates by normalised key name, then writes a complete migration artefact bundle to `--output` (default `./ksm-migration/`):

| File | Purpose |
|---|---|
| `vault-import.yaml` | A `keeper-vault.v1` manifest with one record per unique credential. Every field uses `generate: true` so the file is commit-safe. **Keeper therefore creates new random passwords, not your existing values.** See [the walkthrough](../start/MIGRATION.md#step-4-put-the-real-values-in-keeper). |
| `rewrite-plan.json` | Machine-readable per-file rewrite plan. Consumed by `migrate apply`. |
| `uid-map.yaml` | Skeleton mapping `uid_ref → KSM UID` shipped with `PASTE_UID_HERE` markers. Fill in after applying the vault import; this is the same file `migrate apply --uid-map` consumes (no rename step). |
| `vault-folders.yaml` | Optional `keeper-vault-sharing.v1` companion (only emitted when the plan has at least one record). Creates a named shared folder and places every migrated record into it declaratively via `share_folders[].kind=record`. Apply with `keeper-manifest --provider commander apply vault-folders.yaml` after `vault-import.yaml`. The folder name comes from `--vault-folder` (default `ksm-migrated`). |
| `secret-scanner-bridge.yaml` | Emitted when `--from-keeper-ss` is used (`secret-scanner-bridge.v1`). |
| `MIGRATION-GUIDE.md` | Step-by-step guide tailored to this project's findings. |
| `ksm-env.sh`, `ksm_init.py` | Universal SDK bootstraps (shell + Python). |

**Options.**

| Flag | Default | Meaning |
|---|---|---|
| `--output DIR` | `./ksm-migration` | Where to write the artefact bundle. |
| `--app-name STRING` | `my-app` | Short app name prefix for generated vault record titles. |
| `--vault-folder STRING` | `ksm-migrated` | `folder:` value in the generated vault-import manifest. |
| `--min-confidence FLOAT` | `0.6` | Forwarded to the scanner. |
| `--ignore GLOB` | (empty, repeatable) | Forwarded to the scanner. |
| `--from-keeper-ss PATH` | none | Ingest findings from Keeper Secrets Scanner (`ss scan --output sarif\|json`). |
| `--require-liveness-verified` | off | With `--from-keeper-ss`, only include findings verified live by `ss`. |
| `--json` | off | Emit the plan summary as JSON instead of writing files. |

**Exit codes.** `0` on success. `1` on internal error.

**Example.**

```bash
keeper-manifest migrate plan . --output ./ksm-migration --app-name acme
keeper-manifest migrate plan . --from-keeper-ss findings.sarif --require-liveness-verified --output ./ksm-migration
```

---

## `keeper-manifest migrate apply PLAN_DIR`

Rewrite source files using a saved plan or a Keeper Secrets Scanner report.

```text
keeper-manifest migrate apply PLAN_DIR
                               [--uid-map PATH]
                               [--mode {env|notation|keeper-uri}]
                               [--from-keeper-ss PATH]
                               [--require-liveness-verified]
                               [--project-root DIR]
                               [--dry-run] [--no-dry-run]
                               [--no-backup]
```

**Description.** Reads `rewrite-plan.json` from `PLAN_DIR` (or generates it directly from `--from-keeper-ss`), then visits each source file and applies the recorded `LineRewrite`s. **`--dry-run` is the default** - you must pass `--no-dry-run` to mutate files. Every modified file gets a `.ksm-backup` sibling unless `--no-backup` is passed. In `--mode notation` or `--mode keeper-uri`, value references are rendered as `keeper://UID/field/password` notation strings; in the default `--mode env` they become environment references. In `.env` files the value is removed and a comment names the record; `ksm-env.sh` supplies it at runtime.

**Options.**

| Flag | Default | Meaning |
|---|---|---|
| `--uid-map PATH` | none | YAML mapping `uid_ref → KSM UID`, used by `--mode notation` and `--mode keeper-uri`. |
| `--mode {env\|notation\|keeper-uri}` | `env` | `env` → `${VAR}` (universal); `notation` / `keeper-uri` → `keeper://UID/field/password` URI. |
| `--from-keeper-ss PATH` | none | One-step pipeline from Keeper Secrets Scanner (`ss scan --output sarif\|json`). |
| `--require-liveness-verified` | off | With `--from-keeper-ss`, only include findings verified live by `ss`. |
| `--project-root DIR` | `.` | Trusted project root; rewritten source files must reside under this directory. |
| `--dry-run` / `--no-dry-run` | `--dry-run` | `--dry-run` (default) prints the diff; `--no-dry-run` writes files. |
| `--no-backup` | off | Skip creating `.ksm-backup` files. Not recommended. |

**Exit codes.** `0` on success (including dry-run). `1` on internal error or missing plan file.

**Examples.**

```bash
# Preview only (safe default)
keeper-manifest migrate apply ./ksm-migration/

# Actually rewrite, env-var mode
keeper-manifest migrate apply ./ksm-migration/ --no-dry-run

# Rewrite with KSM notation
keeper-manifest migrate apply ./ksm-migration/ \
  --uid-map ./ksm-migration/uid-map.yaml \
  --mode notation --no-dry-run

# One-step pipeline from Keeper Secrets Scanner (ss)
keeper-manifest migrate apply ./ksm-migration/ \
  --from-keeper-ss findings.sarif \
  --project-root . \
  --mode keeper-uri --no-dry-run
```

---

## `keeper-manifest migrate inject-sdk PATH`

Write KSM SDK bootstrap files into a project.

```text
keeper-manifest migrate inject-sdk PATH
                                   [--language LANG]
                                   [--output DIR]
                                   [--ksm-config PATH]
                                   [--plan DIR]
```

**Description.** Writes a language-specific bootstrap file that detects missing KSM-managed env vars at startup and tells the developer how to supply them. The generated file never embeds credential values or a live KSM SDK call.

| Language | Generated file(s) |
|---|---|
| `python` | `ksm_init.py` |
| `node` / `javascript` / `typescript` | `ksm-init.js`, `ksm-init.ts` |
| `java` | `KsmInit.java` |
| `go` | `ksm_init.go` |
| `shell` / `bash` | `ksm-env.sh` |
| `ruby` | `ksm_init.rb` |
| `dotnet` / `csharp` | `KsmInit.cs` |

**Options.**

| Flag | Default | Meaning |
|---|---|---|
| `--language LANG` | `python` | Target language / runtime. |
| `--output DIR` | (alongside source) | Write the bootstrap file(s) here instead. |
| `--ksm-config PATH` | `ksm-config.json` | Path string embedded in the generated boilerplate. |
| `--plan DIR` | none | Read env-var names from a `rewrite-plan.json` in this directory instead of re-scanning. |

**Exit codes.** `0` on success. `1` on internal error.

**Example.**

```bash
keeper-manifest migrate inject-sdk . --language python --plan ./ksm-migration/
```

---

## Importing from external secret stores

All `migrate from-*` bridges write the same core artifacts:

| File | Purpose |
|---|---|
| `vault-import.yaml` | `keeper-vault.v1` manifest with records generated from the source store. |
| `uid-map.yaml` | `uid_ref -> PASTE_UID_HERE` template to fill after applying the vault import. |
| `MIGRATION-GUIDE.md` | Store-specific migration steps and safety notes. |

Generated bridge artifacts can contain secret values. Keep output directories out of git.

### `migrate from-aws`

**Description.** Imports AWS SSM Parameter Store and Secrets Manager values into a `keeper-vault.v1` manifest. Uses `boto3` and the ambient AWS credential chain.

**Required options.** `--region` or `AWS_DEFAULT_REGION`. Optional `--path-prefix` limits SSM discovery; optional `--source {ssm|secretsmanager|all}` narrows the AWS source.

```bash
keeper-manifest migrate from-aws --region us-east-1 --path-prefix /prod/app --output ./ksm-migration --allow-plaintext-output
```

### `migrate from-vault`

**Description.** Imports HashiCorp Vault KV v1/v2 secret paths into a `keeper-vault.v1` manifest.

**Required options.** `--address` or `VAULT_ADDR`, and `--token` or `VAULT_TOKEN`. Optional `--path` selects the KV path; optional `--kv-version` selects v1 or v2.

```bash
keeper-manifest migrate from-vault --address https://vault.example.com --token "$VAULT_TOKEN" --path secret/app --output ./ksm-migration --allow-plaintext-output
```

### `migrate from-1password`

**Description.** Imports a local 1Password `.1pux` export into a `keeper-vault.v1` manifest. No 1Password API call is made.

**Required options.** `--input PATH` to the `.1pux` export. Optional `--vault` filters one exported vault.

```bash
keeper-manifest migrate from-1password --input ./export.1pux --vault Engineering --output ./ksm-migration
```

### `migrate from-azure`

**Description.** Imports Azure Key Vault secrets into a `keeper-vault.v1` manifest. Uses `azure-keyvault-secrets` plus `azure-identity` and authenticates with `DefaultAzureCredential`.

**Required options.** `--vault-url`, for example `https://myvault.vault.azure.net/`.

```bash
keeper-manifest migrate from-azure --vault-url https://myvault.vault.azure.net/ --output ./ksm-migration --allow-plaintext-output
```

### `migrate from-gcp`

**Description.** Imports latest versions from GCP Secret Manager into a `keeper-vault.v1` manifest. Uses `google-cloud-secret-manager` and Application Default Credentials.

**Required options.** `--project` with the GCP project ID.

```bash
keeper-manifest migrate from-gcp --project acme-prod --output ./ksm-migration --allow-plaintext-output
```

### `migrate from-kubernetes`

**Description.** Imports Kubernetes `Secret` YAML/JSON manifests from a GitOps repo. Base64 `data:` values are decoded; non-reference `stringData:` values are imported directly.

**Required options.** `PATH` to a file or directory. Optional `--namespace` filters one namespace.

```bash
keeper-manifest migrate from-kubernetes ./clusters/prod --namespace production --output ./ksm-migration --allow-plaintext-output
```

### `migrate from-env`

**Description.** Imports `.env` files directly without scanner pattern matching. Every explicit non-placeholder `KEY=VALUE` line becomes one KSM record.

**Required options.** `PATH` to a `.env` file or directory containing `.env`, `.env.*`, or `*.env` files.

```bash
keeper-manifest migrate from-env ./.env --output ./ksm-migration --allow-plaintext-output
```

### `migrate from-keeper-ss`

**Description.** Ingests a Keeper Secrets Scanner (`ss scan --output sarif|json`) report and writes `vault-import.yaml` (`keeper-vault.v1`), `secret-scanner-bridge.yaml` (`secret-scanner-bridge.v1`), `rewrite-plan.json`, and `uid-map.yaml`.

**Required options.** `FINDINGS_PATH` to the SARIF or JSON report from `ss`. Optional `--require-liveness-verified` restricts import to findings verified active by `ss`.

```bash
ss scan --output sarif > findings.sarif
keeper-manifest migrate from-keeper-ss findings.sarif --source-root . --require-liveness-verified --output ./ksm-migration
```

### CyberArk account exports and native import

Convert a CyberArk accounts JSON export (`value`, `accounts`, or a top-level list) into real `keeper-vault.v1` login records. Account IDs must be unique; original account metadata is preserved. File/document attachments are rejected rather than silently dropped. Value-bearing output requires explicit plaintext opt-in and files use owner-only permissions.

```bash
keeper-manifest import --cyberark-json ./cyberark-accounts.json --output ./cyberark-vault.yaml --allow-plaintext-output
```

`import --from-aws`, `--from-azure`, `--from-gcp`, and `--from-cyberark --pvwa-host HOST` default to a metadata-only invocation preview: `executed: false`, with no Keeper login or cloud contact. `--dry-run` always keeps that preview behavior. AWS/Azure/GCP execution requires all of `--auto-approve`, `--provider commander`, and an explicit `--folder-uid`; the authenticated native Commander importer runs in process. This reports successful invocation, not a verified imported count. Native importer output is not echoed. CyberArk native execution from this top-level command is refused: the pinned command cannot honor the requested Vault folder scope. Use local account-export conversion or the explicit existing-configuration lane below.

```bash
keeper-manifest --provider commander --folder-uid SHARED_FOLDER_UID import --from-aws --cloud-region us-east-1 --auto-approve
```

The separate `migrate from-cyberark --server HOST` bridge prepares native PAM-import arguments. `--execute-live --config CONFIG_UID` is its explicit live execution lane: the UID must identify an accessible existing PAM configuration in the authenticated session. The target identity is checked before and after native invocation; imported counts and full resource convergence are not verified. `--execute-live --dry-run` explicitly invokes the native remote preview (which authenticates to PVWA); plain `--dry-run` remains metadata-only and does not contact PVWA. This command does not accept `--input`. Local account-export conversion uses the top-level `import --cyberark-json` command above.

Native folder modes are `safe`, `ksm`, `exact`, and `flat`. Compatibility aliases `per_safe` and `single` map to `safe` and `flat`. `--safe-filter` maps to the native safe selector, and `--resources-only` maps to `skip_users`. Unsupported folder targets, platform/type filters, API-key authentication, and explicit concurrency are rejected before execution. Username/password/authentication controls are consumed by the wrapper and scoped through the native `KEEPER_CYBERARK_*` environment, then restored. Credentials must form one complete account pair; partial canonical and legacy ambient accounts are never combined. Native stdout, stderr, logging and returned payloads are discarded; failures retain a generic error type. On-prem TLS verification uses the configured CA bundle or the default trusted CA bundle unless explicitly disabled.

---

## `keeper-manifest ksm-ref list`

List all KSM records visible to the current application.

```text
keeper-manifest ksm-ref list [--ksm-config PATH] [--json]
```

**Description.** Calls `CredentialResolver.list_records()` and renders a table of UIDs, titles, field shapes, and the default notation to paste into `password_ksm_ref:` in a manifest. **No credential values are ever printed.**

**Options.**

| Flag | Default | Meaning |
|---|---|---|
| `--ksm-config PATH` | `$KEEPER_MANIFEST_KSM_CONFIG` | Path to a KSM config file. |
| `--json` | off | Emit JSON instead of a table. |

**Exit codes.** `0` on success. `1` on KSM error.

---

## `keeper-manifest ksm-ref show UID`

Show every copy-paste notation for a single KSM record.

```text
keeper-manifest ksm-ref show UID [--ksm-config PATH] [--json]
```

**Description.** Prints one line per field in the record, each prefixed by the recommended manifest key (`password_ksm_ref` for `password`/`secret`/`pincode`, `otp_ksm_ref` for `oneTimeCode`/`otp`, `value_ksm_ref` for everything else). The first row is the shorthand form (UID only) which resolves the default `password` field.

**Exit codes.** `0` on success. `1` on KSM error.

---

## `keeper-manifest ksm-ref scan MANIFEST`

Scan a manifest and categorise every credential field.

```text
keeper-manifest ksm-ref scan MANIFEST [--show-linked] [--json]
```

**Description.** Walks the manifest AST and reports every credential-bearing field under one of five patterns:

| Pattern | Meaning |
|---|---|
| `ksm_ref` | Already backed by a `*_ksm_ref` notation. |
| `env_ref` | Already backed by a `*_env_ref` notation. |
| `generate` | Uses `generate: true` - commit-safe, no ref needed. |
| `empty` | No value set yet - candidate for `ksm-ref inject`. |
| `plain` | Explicit plain-text value - security risk. |

By default `ksm_ref` and `env_ref` rows are hidden; pass `--show-linked` to include them.

**Exit codes.** `0` when no `plain` rows. `2` when at least one `plain` row.

---

## `keeper-manifest ksm-ref inject MANIFEST`

Rewrite a manifest to add KSM credential references.

```text
keeper-manifest ksm-ref inject MANIFEST
                               [--uid-ref REF --ksm-uid UID]...
                               [--ksm-field FIELD]...
                               [--interactive] [--auto-match]
                               [--ksm-config PATH]
                               [--dry-run] [--output PATH]
```

**Description.** Three operating modes:

1. **Explicit** - repeat `--uid-ref / --ksm-uid` pairs (and optional `--ksm-field`, default `password`).
2. **Interactive (`-i` / `--interactive`)** - lists available KSM records, then prompts for each unlinked credential field. Numeric or UID input both accepted.
3. **Auto-match (`--auto-match`)** - fuzzy title match between manifest field titles and KSM record titles. Only mappings with score ≥ 0.7 are applied. Combine with `--dry-run` to preview.

**Options.**

| Flag | Default | Meaning |
|---|---|---|
| `--uid-ref REF` | (empty, repeatable) | Manifest `uid_ref` to target. Paired with `--ksm-uid`. |
| `--ksm-uid UID` | (empty, repeatable) | KSM record UID to link. Paired with `--uid-ref`. |
| `--ksm-field FIELD` | `password` | Per-pair KSM field type (`password`, `login`, `secret`, `oneTimeCode`, custom). |
| `--interactive` / `-i` | off | Guided per-field prompts. |
| `--auto-match` | off | Title-similarity matching with `min_score=0.7`. |
| `--dry-run` | off | Show the diff without writing. |
| `--output PATH` | overwrite input | Write to a different file. |
| `--ksm-config PATH` | `$KEEPER_MANIFEST_KSM_CONFIG` | Path to a KSM config file. |

**Exit codes.** `0` on success. `1` on argument or KSM error.

---

## How `apply` resolves the refs

When you run `keeper-manifest apply manifest.yaml` and the manifest contains any `*_ksm_ref` or `*_env_ref` keys:

1. `resolve_credential_refs_in_memory()` walks the loaded document.
2. For each ref it calls `CredentialResolver.resolve_ref(notation)` - either a KSM read or an env-var lookup.
3. The resolved document is held strictly in memory via a `ContextVar`-scoped registry on the active `manifest_input_operation`. No plaintext temporary manifest file is written to disk, and the original on-disk file is never touched.
4. `apply` proceeds against the in-memory resolved document and discards the context scope when the operation exits.

`validate`, `plan`, `diff`, and `export` do **not** resolve refs. They emit the notation strings unchanged, which the redaction allow-list recognises and never masks. This keeps the round-trip property: `export` of a ref-bearing tenant always produces commit-safe YAML.

---

## See also

- [`docs/security/credential-handling.md`](../security/credential-handling.md) - three-tier model + the redaction allow-list.
- [`docs/start/MIGRATION.md`](../start/MIGRATION.md) - end-to-end walkthrough.
- [`docs/families/KSM_INTEGRATION.md`](../families/KSM_INTEGRATION.md) - referencing KSM records from any manifest family.
- [`src/keeper_manifest/cli/cmd_migrate.py`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper_manifest/cli/cmd_migrate.py) and [`src/keeper_manifest/cli/cmd_ksm_ref.py`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper_manifest/cli/cmd_ksm_ref.py) - implementation.

### Cloud inventory dry runs

`migrate from-aws`, `from-azure`, and `from-gcp --dry-run` list metadata without retrieving secret values or writing artifacts. Deleted, disabled, or known inaccessible items produce explicit incomplete-inventory warnings while other items continue. Metadata-only results cannot be written as generated secrets. AWS binary values and non-UTF-8 GCP payloads are preserved as base64 with an encoding marker. Empty observed values remain empty; missing values cannot request generated credentials.

### `.env` parsing and report evidence

The direct `.env` importer preserves empty values, matching quote pairs, escaped quotes, and multiline quoted values. It never executes source text or interpolates ambient environment variables. Exact placeholder-only values continue to be skipped. Malformed assignments, unterminated quotes, unsupported syntax or invalid encodings refuse the inventory before artifact creation.

NHI control metadata is tri-state: known true, known false, or unknown. Unknown activity is not classified as dormant or reclaimable; missing controls cannot yield a full compliance score. `tier_compliance.evidence_complete` describes required controls for the inventoried rows. `capacity_compliant` describes only an explicit purchased count limit; `control_compliant` and legacy `tier_compliant` remain unknown when required evidence is missing. This is distinct from unknown entitlement. Declared policies do not prove live enforcement.
