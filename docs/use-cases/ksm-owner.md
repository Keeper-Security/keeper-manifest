# KSM Owner / DevSecOps - SDK apps, configs, downstream automation identities

**Who this is for:** DevSecOps leads who onboard CI clusters, ephemeral agents, and platform services onto Keeper Secrets Manager. They marry vault records consumed by manifests with Keeper Manifest families that advertise `keeper-ksm.v1` ownership.

## Current operating surface

`bootstrap-ksm` is the supported CLI runway for provisioning a KSM application, sharing the admin credential, emitting `ksm-config.json`, and validating OTAT scaffolding. **`keeper-ksm.v1` itself is Commander-backed for app create/delete + share updates per** [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md), while richer declarative client/token graphs remain incrementally gated (preview bullets in [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)). When docs disagree, defer to Capability Status plus the matrix.

## Snapshot your existing tenant

Use [`examples/use-cases/ksm-owner/acme-ksm-apps.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ksm-owner/acme-ksm-apps.yaml) as the copy-paste `keeper-ksm.v1` baseline with ACME record pointers; [`../../examples/use-cases/ksm-owner/evidence/bootstrap-help.txt`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ksm-owner/evidence/bootstrap-help.txt) snapshots `bootstrap-ksm --help` without touching a tenant.

Run `bootstrap-ksm` whenever you bootstrap a lab or production app envelope:

```
python3 -P -m keeper_manifest.cli bootstrap-ksm \
  --app-name platform-manifest-ci \
  --admin-record-uid <LOGIN_UID> \
  --config-out ~/.keeper/platform-manifest-ci-ksm-config.json
```

Already have KSM applications? Write them, and the records and folders they can read, as a manifest:

```
keeper-manifest --provider commander export --tenant --family keeper-ksm.v1 -o ksm-snapshot/
```

Client devices are not exported, and only the account that owns an application can adopt it. Next: [Adopt an existing tenant](../operations/adopt-existing-tenant.md).

Steady-state automation typically exports:

```
export KEEPER_MANIFEST_LOGIN_HELPER=ksm
export KEEPER_MANIFEST_KSM_CREDS_RECORD_UID=<admin-login-uid>
export KEEPER_MANIFEST_KSM_CONFIG=~/.keeper/platform-manifest-ci-ksm-config.json
```

See [`../families/KSM_BOOTSTRAP.md`](../families/KSM_BOOTSTRAP.md) for full bootstrap caveats (`--with-bus`, `--first-access-minutes`, IP lock toggles).

Treat `examples/templates/ksm-application.yaml` plus [`examples/templates/vault-records-basic.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/templates/vault-records-basic.yaml) as pairing references for UID graphs.

## A first apply

```
keeper-manifest --provider commander validate ksm/stack.yaml
keeper-manifest --provider commander plan ksm/stack.yaml --json
keeper-manifest --provider commander apply ksm/stack.yaml --dry-run
keeper-manifest --provider commander apply ksm/stack.yaml --auto-approve
```

When Commander raises `CapabilityError`, read `stderr` carefully - Capability Status documents which payloads still await Commander readback proofs.

## Combining families

**KSM reads + Vault records.**

```
schema: keeper-vault.v1
records:
  - uid_ref: rec.vault.agent.control-plane
    type: login
    title: "Agent control plane"
```

```yaml
schema: keeper-ksm.v1
apps:
  - uid_ref: ksm.app.platform-automation
    name: automation-plane
```

**Pre-commit interception.** Hook `keeper-manifest pre-commit scan` (see [`../integrations/PRE_COMMIT_INTERCEPT.md`](../integrations/PRE_COMMIT_INTERCEPT.md)) before commits land plaintext secrets destined for Keeper records.

**MCP binding.** Declare `mcp-secrets-binding.v1` intents next to MCP server manifests so auditors know which MCP processes can touch which records, and run `keeper-manifest report nhi-audit --tier-limit 50` or `keeper-manifest report ksm-usage` to audit KSM client devices and NHI license tier compliance.

## Where to go next

- [`./secrets-ksm-owner.md`](./secrets-ksm-owner.md)
- [`../families/KSM_BOOTSTRAP.md`](../families/KSM_BOOTSTRAP.md)
- [`../families/KSM_INTEGRATION.md`](../families/KSM_INTEGRATION.md)
- [`../mcp/MCP_SECRETS_BINDING.md`](../mcp/MCP_SECRETS_BINDING.md)
- [`../integrations/PRE_COMMIT_INTERCEPT.md`](../integrations/PRE_COMMIT_INTERCEPT.md)

## Verification status

[`examples/use-cases/ksm-owner/evidence/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ksm-owner/evidence/)
