# KSM integration - login helper, SecretStore, and declarative apps

**Family schema:** `keeper-ksm.v1` (apps, shares, tokens, outputs)  
**Support classification:** Commander-backed only for UID-bound, native-owned
app/client/share operations. App creation, supported client rows, and shares
remain available after ownership proof; token creation, client editing, and
owner-sharing routes without same-session UID guarantees now fail closed with
`CapabilityError`. Declarative ApplicationRecord marker re-plan remains a
readback limit; check [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)
for the broader family classification.

## What this gives you

Run Commander and Keeper Manifest with `KsmLoginHelper` so credentials live in audited KSM-backed records instead of exported env vars. Programmatic jobs use `KsmSecretStore` for field reads, and **`KsmBus` / `BusClient`** coordinate low-volume agent metadata. Declarative `keeper-ksm.v1` manifests describe apps, record shares, optional tokens, and optional config outputs for plan/apply.

Treat `tokens[]` and `config_outputs[]` blocks as bounded automation: Commander-backed paths run where the provider has a concrete verb, and unsupported rows fail closed with a `next_action` instead of silently dropping intent.

## When you'd reach for it

Reach for this when CI jobs or scheduled automation need to sign in to Keeper without passwords in environment variables, or when you want KSM apps and shares reviewed in Git.

## Shape

```yaml
schema: keeper-ksm.v1

apps:
  - uid_ref: ksm.app.acme-automation
    name: "ACME Platform Automation - KSM App"
    scopes:
      - CONFIGURATION
      - RECORD

tokens:
  - uid_ref: ksm.token.acme-bootstrap
    name: "acme-platform-bootstrap-2026Q2"
    app_uid_ref: keeper-ksm:apps:ksm.app.acme-automation
    one_time: true
    expiry: "2026-12-31"
```

## What's supported today

App create via `add_new_v5_app`, UID-bound delete via `remove_v5_app`, and
supported share/client operations require fresh native owner proof on the same
session. A matching name or editable marker is never enough. Unsupported
token creation, client editing, and app owner-sharing routes refuse before a
write; inspect Commander capability and re-plan rather than retrying an
uncertain create. [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)
records the broader **`apply(commander)` yes / discover partial** classification,
not a guarantee for every verb.

## Existing applications

Export and adopt them with [`export --tenant` and `import`](../operations/adopt-existing-tenant.md). Only the account that owns an application can adopt it. Client devices are not exported.

## What's still upstream

Rows without a stable Commander verb remain explicit `CapabilityError` cases. **`KsmBus` multi-writer races** remain preview-class until live proof documents `SecretsManager.save` behavior.

## How it combines

- CLI bootstrap path: [`KSM_BOOTSTRAP.md`](KSM_BOOTSTRAP.md).
- Pairs with **MCP** and CI personas once manifests declare allowed record scopes.
- Example: [`examples/use-cases/ksm-owner/acme-ksm-apps.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ksm-owner/acme-ksm-apps.yaml).

## Try it

```
keeper-manifest validate examples/use-cases/ksm-owner/acme-ksm-apps.yaml
keeper-manifest --provider mock plan examples/use-cases/ksm-owner/acme-ksm-apps.yaml --json
keeper-manifest --provider mock apply examples/use-cases/ksm-owner/acme-ksm-apps.yaml --dry-run
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/ksm-owner.md`](../use-cases/ksm-owner.md)
- **Example folder:** [`examples/use-cases/ksm-owner/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ksm-owner/)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#preview)

## Referencing KSM records from manifests

Tier-2 credential references let any manifest cite a KSM record by UID without ever embedding a value. Two key families participate today:

| Family | Field | Maps to |
|---|---|---|
| `pam-environment.v1` (on `pam_user` and `login_record`) | `password_ksm_ref` | Default `password` field of the named KSM record |
| `pam-environment.v1` | `otp_ksm_ref` | `oneTimeCode` field |
| `pam-environment.v1` | `password_env_ref` / `otp_env_ref` | Environment variable (`env:VAR_NAME`) |
| `keeper-vault.v1` (on `typed_field`) | `value_ksm_ref` / `value_env_ref` | Any field in a KSM record, or an env var |

**Three notation forms** (same shape for `password_ksm_ref`, `otp_ksm_ref`, `value_ksm_ref`):

| Form | Resolves to |
|---|---|
| `"AbCdEf1234567890123456"` | The default `password` field of that record |
| `"AbCdEf1234567890123456:login"` | The `login` field of that record |
| `"AbCdEf1234567890123456:custom:Production API key"` | A typed custom field by `(type, label)` |

**Example.**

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
```

`validate`, `plan`, `diff`, and `export` emit the notation strings unchanged. `apply` resolves them in memory immediately before calling Commander. No resolved values are written to disk. The original manifest is never mutated.

To go from "I have these KSM records" to "my manifest cites them", use the `ksm-ref` workflow:

```bash
keeper-manifest ksm-ref list                                  # list KSM records visible to this app
keeper-manifest ksm-ref show AbCdEf1234567890123456           # copy-paste notations for one record
keeper-manifest ksm-ref scan my-manifest.yaml                 # see which fields are linked / unlinked
keeper-manifest ksm-ref inject my-manifest.yaml --interactive # rewrite manifest to add refs
```

Full reference: [`docs/reference/MIGRATE.md`](../reference/MIGRATE.md). Three-tier credential model: [`docs/security/credential-handling.md`](../security/credential-handling.md).

## Design notes

Environment variables: `KEEPER_MANIFEST_KSM_CONFIG`, `KEEPER_MANIFEST_KSM_CREDS_RECORD_UID`, field-type overrides, optional `KEEPER_MANIFEST_KSM_ALLOW_OTPAUTH_PASSTHROUGH`. `KsmSecretStore.describe()` returns shape only - never values in logs. Bus envelopes use JSON with schema `keeper-sdk.ksm-bus.v1`; `publish` uses client-side CAS via custom-field versions. `BusClient` channels are for handoffs, not durable queues - see module docstrings for `send`/`receive`/`ack` semantics.

If multiple automations share one bus record, standardize label naming to avoid field collisions - bus keys map to custom field labels, and accidental reuse shows up as version conflicts surfaced as `VersionConflict` exceptions during `publish`.

For CI, pin `keeper-manifest[ksm]` extras in lockfiles so bus helpers and `SecretsManager` bindings stay reproducible across reruns.

Treat `record_shares[]` edits like firewall changes: each delta should cite the downstream workload owner since SDK share mutations immediately impact automation auth.

`config_outputs[]` paths should remain repo-relative or clearly documented artifacts directories - never default to `/tmp` in shared CI runners.

Document token expiry calendars next to manifests - `tokens[]` entries with `expiry` strings should feed the same calendar system finance uses for audit.

For air-gapped builds, mirror wheels and KSM installers ahead of time - bootstrap failures mid-flight are harder when no outbound HTTPS exists.
