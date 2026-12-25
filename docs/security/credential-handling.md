# Credential Handling in Manifests

Keeper Manifest is a **declarative** tool for Keeper Security. Because the whole point of Keeper is to store sensitive information, any explicit value in a manifest file is a potential credential - not just passwords. SSH keys, recovery phrases, bank account data, software licenses, and free-form notes should all be treated as secrets.

This document explains the three-tier model that prevents credentials from living in git.

---

## The Three Tiers

### Tier 0 - Commit-safe (default, always preferred)

These patterns produce a YAML file with **no credential values**. They are safe to commit and code-review.

**For PAM users with rotation:**
```yaml
resources:
  - type: pamMachine
    title: demo-host
    users:
      - uid_ref: pamuser.root
        type: pamUser
        login: root
        # ↑ No password field - rotation_settings sets the live credential on first run
        rotation_settings:
          rotation: general
          enabled: "on"
          schedule: {type: CRON, cron: "0 3 * * 0"}
```

**For non-rotated records (e.g. RBI autofill login):**
```yaml
users:
  - uid_ref: pamuser.rbi-portal
    type: login
    login: admin@acme.local
    generate: true   # provider generates a secure random password at apply time
```

**For vault records managed externally (rotation, import):**
```yaml
records:
  - uid_ref: rec.db-password
    type: login
    fields:
      - type: password
```

---

### Tier 1 - Sealed seed manifest (apply-once, never commit)

Use this when you have existing credentials to bulk-import - migrating from another system, snapshotting an existing environment, or bootstrapping a new tenant with known secrets.

**Mark the file as sealed:**
```yaml
# ─────────────────────────────────────────────────────────────
# SEALED MANIFEST - contains plain-text credential values.
# NEVER commit. Apply once, then DELETE or encrypt (SOPS/age).
# ─────────────────────────────────────────────────────────────
sealed: true

schema: keeper-vault.v1

records:
  - uid_ref: rec.aws-iam-key
    type: login
    title: "AWS IAM Access Key"
    fields:
      - type: login
        value: ["AKIADEMOEXAMPLE0001"]
      - type: password
        value: ["actual-secret-access-key-goes-here"]
```

**Apply with acknowledgement:**
```bash
keeper-manifest --provider commander apply --ack-sealed my-org-seed.yaml
```

**After apply - delete the seed file:**
```bash
rm my-org-seed.yaml
# OR encrypt at rest:
sops --encrypt my-org-seed.yaml > my-org-seed.yaml.enc
rm my-org-seed.yaml
```

**File name convention** (also triggers sealed mode without the `sealed: true` key):
- `*-seed.yaml` / `*-seed.yml`
- `*-sealed.yaml` / `*-sealed.yml`
- `*-secrets.yaml` / `*-secrets.yml`
- `*-credentials.yaml` / `*-creds.yaml`

These patterns are included in `.gitignore` by `keeper-manifest pre-commit install`.

---

### Tier 2 - External credential reference (shipped)

Reference secrets from KSM or environment variables at apply time. The manifest stays commit-safe - only the *notation* of the reference is stored in YAML, never a value.

**Supported reference keys (whitelisted in the redaction layer):**

| Manifest family | Key | Resolved from |
|---|---|---|
| `pam-environment.v1` (on `pam_user` and `login_record`) | `password_ksm_ref` | KSM record's `password` field (or `:field` / `:field:label` override) |
| `pam-environment.v1` | `password_env_ref` | Environment variable (e.g. `env:DB_PASSWORD`) |
| `pam-environment.v1` | `otp_ksm_ref` / `otp_env_ref` | KSM `oneTimeCode` field or env var |
| `keeper-vault.v1` (on `typed_field`) | `value_ksm_ref` / `value_env_ref` | Same - for arbitrary record fields |

**Notation forms:**

| Form | Resolves to |
|---|---|
| `"AbCdEf1234567890123456"` | The default `password` field of that KSM record |
| `"AbCdEf1234567890123456:login"` | The `login` field of that record |
| `"AbCdEf1234567890123456:custom:My Label"` | A typed custom field by `(type, label)` |
| `"env:DATABASE_PASSWORD"` | An environment variable at apply time |

**Example - PAM user with password sourced from KSM:**

```yaml
schema: pam-environment.v1
version: "1"
name: acme-db
resources:
  - uid_ref: res.db-primary
    type: pamMachine
    title: db-primary
    users:
      - uid_ref: pamuser.db-admin
        type: pamUser
        title: db-admin
        login: db_admin
        password_ksm_ref: "AbCdEf1234567890123456:password"
        # ↑ resolved from KSM at apply time - never appears in YAML or git
```

**Example - vault record with a typed field sourced from env:**

```yaml
schema: keeper-vault.v1
records:
  - uid_ref: rec.api-key
    type: login
    title: "Production API"
    fields:
      - type: secret
        label: "Production API key"
        value_env_ref: "env:ACME_PROD_API_KEY"
```

**How each command treats refs:**

| Command | Behaviour |
|---|---|
| `validate` | Parses ref notation, checks key whitelisting, does **not** call out to KSM or read env. Refs are reported as "linked" in `ksm-ref scan`. |
| `plan` | Same - no resolution. Refs appear in the plan summary as `<ref>` references. |
| `apply` | At the last possible moment, `resolve_credential_refs_in_memory()` resolves each ref to its live value strictly in memory (scoped to the active `manifest_input_operation` via a `ContextVar` registry), with zero plaintext `.km-resolved-*` tempfiles written to disk. Original on-disk manifest is never mutated. |
| `export` / `diff` | Always emits ref keys (never their resolved values) so round-trip is commit-safe. |

**The redaction allow-list** in both `src/keeper_manifest/core/redact.py` and `src/keeper-manifest-mcp-server/keeper_manifest_mcp_server/redact.py` whitelists every `*_ksm_ref` / `*_env_ref` key by glob - the notation strings are deliberately not masked because they are structurally non-secret. The redactor still masks the resolved values whenever they appear elsewhere in the document.

---

## Automated migration for legacy codebases - `keeper-manifest migrate`

For projects that already have hardcoded credentials, the `migrate` command group does most of the work. You still put the real values into Keeper yourself: the records it creates hold new random passwords. Follow [the walkthrough](../start/MIGRATION.md).

**Four subcommands:**

| Subcommand | Purpose | Mutates files? |
|---|---|---|
| `migrate scan PATH` | Detect credential patterns in any file or directory. Reports findings with severity (CRITICAL / HIGH) and confidence. Value previews are always truncated to `value[:4] + "***"`. | No |
| `migrate plan PATH` | Generate `vault-import.yaml` (Tier 0 records with `generate: true`), `rewrite-plan.json`, `uid-map.yaml` (with `PASTE_UID_HERE` markers), and `MIGRATION-GUIDE.md` in an output directory. | No |
| `migrate apply PLAN_DIR` | Rewrite source files using the saved plan. **Dry-run by default** - must pass `--no-dry-run` to mutate. Creates `.ksm-backup` siblings for every modified file unless `--no-backup` is passed. | Yes (gated) |
| `migrate inject-sdk PATH` | Write a language-specific KSM bootstrap file (`ksm_init.py`, `ksm-init.js`, `KsmInit.java`, `ksm_init.go`, `ksm-env.sh`, `ksm_init.rb`, `KsmInit.cs`) that detects missing env vars at startup. Generated files never contain credentials or live SDK calls. | Writes new files only |

**Safety model:**

1. The vault-import manifest always emits `generate: true` records, never plaintext values. The values from the scanned files exist only in memory during `plan`; they are dropped on write.
2. `migrate apply --dry-run` (the default) prints the diff but does not touch any file.
3. Every rewritten file gets a `.ksm-backup` sibling. Roll back by `mv file.ksm-backup file`.
4. Default `mode=env` replaces values with environment references; in `.env` files the value is removed and a comment names the record. `mode=notation` writes `keeper://UID/field/password` references but requires `--uid-map` to be filled with real KSM UIDs first.
5. Python / TypeScript / Go transformers do not perform AST rewrites - they add comments and emit a companion `ksm_init.*` module so the operator stays in control.

Full walkthrough: [`docs/start/MIGRATION.md`](../start/MIGRATION.md). Command reference: [`docs/reference/MIGRATE.md`](../reference/MIGRATE.md).

---

## Headless authentication via KSM-stashed admin record

`keeper-manifest --provider commander apply` normally authenticates through Commander's persistent-login state (device token + `clone_code` in the OS keychain). That is unreachable from CI agents, sandboxed automation, and most non-TTY contexts.

The `KsmLoginHelper` (`src/keeper_manifest/auth/helper.py`) reads three typed fields from a KSM record and performs a full `api.login` flow headlessly:

| KSM record typed field | Used as |
|---|---|
| `login` | Commander email |
| `password` | Commander master password |
| `oneTimeCode` (full `otpauth://` URI) | base32 TOTP seed for the 2FA step |

This is the same record shape `msp-target-admin-bootstrap.v1` writes when provisioning per-MC admin stashes (see `enrol_totp: true` default), so any admin bootstrapped through that family is immediately usable as a headless service identity.

**One-flag invocation:**

```bash
keeper-manifest --provider commander \
  --ksm-creds-record-uid <UID-of-admin-stash-record> \
  apply manifest.yaml --auto-approve
```

The flag is equivalent to exporting

```bash
export KEEPER_MANIFEST_LOGIN_HELPER=ksm
export KEEPER_MANIFEST_KSM_CREDS_RECORD_UID=<UID>
```

before invoking the CLI. The flag uses `setdefault` semantics so an operator who has already exported either env var keeps their value - your shell wins over the CLI flag.

**KSM client config:** the helper still needs a KSM SDK device config to read the record itself. Set `KEEPER_MANIFEST_KSM_CONFIG` to the KSM client device JSON path (NOT a Commander config). Without it the helper falls back to the SDK's auto-discovery via `KSM_CONFIG` / `KSM_CONFIG_BASE64`.

**Field-name overrides:** if your stash record uses non-default field names, set `KEEPER_MANIFEST_KSM_LOGIN_FIELD`, `KEEPER_MANIFEST_KSM_PASSWORD_FIELD`, and `KEEPER_MANIFEST_KSM_TOTP_FIELD`.

**Threat model:** the resolved credentials are passed only to the in-process Commander login flow and never logged. The retry envelope around the login is `_keeper_login_with_totp_retry` in `src/keeper_manifest/auth/helper.py` (single retry on TOTP rotation race; everything else propagates verbatim).

---

## Ephemeral Workload Brokering - `keeper-manifest run`

When running automation or AI workloads under [`docs/families/KEEPER_MANIFEST_RUN.md`](../families/KEEPER_MANIFEST_RUN.md) (`ai-token.v1`), the broker enforces four credential-isolation boundaries:

1. **Ambient credential stripping:** `build_child_env` removes all ambient `KEEPER_*`, `KSM_*`, `KEEPER_CREDENTIAL`, `KSM_CONFIG_FILE`, and `TF_VAR_ksm_config` variables from the inherited environment before overlaying granted broker variables, while preserving benign runtime settings (`PATH`, `HOME`, `LANG`, `LC_*`) and leaving the caller's `os.environ` unmutated.
2. **Fail-closed acquisition & explicit passthrough honesty:** Production runs refuse to execute when scoped per-invocation KSM minting is unavailable (`exit 2`). Opting into `KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH=1` emits a `stderr` warning explicitly labeling the forwarded KSM config **unscoped** and manifest scope/TTL **unenforced**.
3. **Truthful pre-exec intent audit:** Because `os.execvpe` replaces the broker process image, audit rows record `"audit_phase": "pre_exec_intent"` with `"exit_code": null` and `"duration_seconds": null` before child launch. Explicit `--audit-sink` files are opened `0600` without following symlinks and fail closed with exit code `5` (zero child executions) if the sink write fails; default `stderr` audit remains best-effort.
4. **Provenance-bounded redaction:** Only actual secret values granted during acquisition (`acquired_secret_values`, excluding non-secret broker metadata `KEEPER_MANIFEST_IDENTITY`, `KEEPER_MANIFEST_SCOPE`, `KEEPER_MANIFEST_TTL_SECONDS`, and `KEEPER_MANIFEST_KSM_CONFIG`) are fed into `extra_secrets` redaction across pre-exec audit `child_argv`, `AuditSinkError` messages, `exec_child` launch diagnostics, and CLI `stderr` - scrubbing both high-entropy tokens and low-entropy passphrases while keeping `PATH` and `HOME` diagnostics readable.

---

## Snapshot an Existing Environment

`export --tenant` never writes secret values. It lists secret fields by name, and the live values stay in Keeper. See [Snapshot an existing tenant](../start/snapshot-existing-tenant.md).

When you convert a PAM project file instead, use `--split-sealed` to separate credentials from the commit-safe file:

```bash
keeper-manifest export pam-export.json --split-sealed --output my-env.yaml
```

This produces:
- `my-env.yaml` - commit-safe: all credential fields replaced with `generate: true` or empty `[]`. Safe for git, code review, and reuse.
- `my-env-seed.yaml` - sealed: actual credential values, marked `sealed: true`. Apply once, then delete.

---

## CLI Safety Gates

| Command | Behaviour |
|---------|-----------|
| `validate` | Warns on stderr when plain credentials found; suppressed with `--json` |
| `plan` | Same as validate |
| `apply` | Warns; **blocks** if `sealed: true` or sealed filename unless `--ack-sealed` is passed |
| `export` | Redacts credentials by default; `--split-sealed` produces two-file output; `--tenant` never writes secret values |
| `pre-commit scan` | Blocks commit if secrets detected in staged diff |

---

## MCP Server Hardening

The MCP server is read+propose-only. All tool responses run through the redaction layer before leaving the server boundary:

- `validate_manifest`, `plan_manifest`, `apply_manifest_dry` - stdout/stderr and all change rows are redacted
- `inspect_record`, `list_records`, `blast_radius` - credential fields stripped at provider layer
- Every response carries `"redacted": true` to confirm the redaction pass ran

The redaction layer covers: passwords, passphrases, private keys (PEM + OpenSSH), SSH keys, OTP/TOTP seeds, recovery phrases, backup codes, bank account numbers, card numbers, CVV/PIN, SSN, software license keys, and all Keeper vault field types that can carry credential or PII content.

---

## What Is Never Acceptable

- `password: "REPLACE_ME_ON_FIRST_APPLY"` in a committed manifest - this is a stub that looks real, triggers the credential scanner, and trains operators to expect credentials in YAML.
- Committing `*-seed.yaml` or any file with `sealed: true`.
- Embedding private keys, TOTP seeds, or recovery phrases in any committed file.

---

## See Also

- [`docs/security/threat-model.md`](threat-model.md) - full threat model
- [`src/keeper_manifest/core/sealed.py`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper_manifest/core/sealed.py) - detection and scanning logic
- [`src/keeper_manifest/core/redact.py`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper_manifest/core/redact.py) - redaction engine
- [`src/keeper-manifest-mcp-server/keeper_manifest_mcp_server/redact.py`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper-manifest-mcp-server/keeper_manifest_mcp_server/redact.py) - MCP redaction
