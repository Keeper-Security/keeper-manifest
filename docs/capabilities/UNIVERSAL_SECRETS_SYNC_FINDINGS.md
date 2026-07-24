# Universal Secrets Sync (USS) — investigation + design note

Status: implemented offline (mock + plan) and Commander-mapped (capability-guarded).
Live readback is **not yet proven** (needs live tenant + gateway). See "Honest gap".

## STEP 1 — what USS actually is

Universal Secrets Sync synchronizes Keeper Secrets Manager folder contents to
external cloud secret stores (AWS Secrets Manager, Azure Key Vault, GCP Secret
Manager). The sync runs through a Keeper PAM **Gateway** tied to a PAM cloud
**network** configuration record.

There are two distinct Keeper CLIs that touch "sync":

| CLI | Verb | Scope |
|---|---|---|
| `keeper-secrets-manager-cli` (`ksm`) | `ksm sync --type aws\|azure\|gcp\|json` | one-shot push from a KSM profile, requires `[aws]` extra for boto3 |
| **Keeper Commander** (`keepercommander`) | `pam universal-sync-config` / `pam universal-sync-run` | declarative config attached to a PAM cloud config record, executed by a Gateway |

Keeper Manifest is built on **Commander**, so the relevant surface is the
Commander `pam universal-sync-*` command group.

### Commander command surface (verbatim from the 18.0.7 wheel)

Source: `keepercommander/commands/universalsecretsync.py`
(Commander v18.0.7, git `8f125060a695914f3a17ab353b113b426bc2d709`).

`pam universal-sync-config` (alias `usc`) — `GroupCommand`:

- `list` / `l` — `--network/-n`, `--format {table,json}`
- `add` / `a` — `--network/-n` (required), `--enabled/-e {true,false}` (default `true`),
  `--dry-run/-dr {true,false}` (default `false`), `--folder/-f` (repeatable source
  folder UID/name), `--sync-identity/-si` (Identity record UID), `--vault-name/-vn`
- `edit` / `e` — same args as `add`; unset args preserve the live config
- `remove` / `rm` — `--network/-n` (required); empty request signals removal

`pam universal-sync-run` (alias `usr`):

- `--network/-n` (required) — dispatches `GatewayActionUniversalSyncRun` to the
  Gateway bound to the network's controller (`CMT_USS` router message). Imperative;
  requires a connected Gateway.

The "network" is a **record version 6** PAM cloud configuration whose
`record_type` is one of `pamAwsConfiguration`, `pamAzureConfiguration`,
`pamGcpConfiguration`. The USS config is stored as a `universal_sync` DAG loop
edge on that record (router-managed); source folders are `universal_sync_folder`
edges; per-folder results are `universal_sync_complete` edges.

### Version availability

- USS commands first shipped in **Commander 18.0.5** (config + run); 18.0.6
  added the `usc`/`usr` aliases and `list/add/edit/remove` subcommands.
- KM pins `keepercommander==18.0.13` (`pyproject.toml`) — USS is still present at this pin.
- The repo e2e venv (`.venv-e2e/`) ships **18.0.13**, which includes
  `keepercommander/commands/universalsecretsync.py`.

## STEP 2 — Keeper Manifest design

### Decision: new family `keeper-secrets-sync.v1`

Rationale: USS is a distinct Commander command group operating on PAM cloud
config records, unrelated to `keeper-saas-rotation.v1` (`pam action saas`, plugin
rotation) and to `keeper-ksm.v1` (KSM app lifecycle). A new family keeps the
provider mapping clean and matches the per-command-group family pattern used
across the registry.

### Schema (`keeper-secrets-sync.v1`)

Top-level `sync_configs: [SecretsSyncConfig]`. Each config:

| Field | Required | Maps to Commander |
|---|---|---|
| `uid_ref` | yes | manifest-local identity |
| `network_uid_ref` / `network_uid` | one required | `--network` (PAM cloud config record UID) |
| `enabled` | no (default true) | `--enabled` |
| `dry_run` | no (default false) | `--dry-run` |
| `folders` | no | repeated `--folder` (source folder UIDs/refs) |
| `sync_identity_uid` | no | `--sync-identity` |
| `vault_name` | no | `--vault-name` |
| `run_after_apply` | no (default false) | triggers `pam universal-sync-run` after add/edit (live only) |

### plan / diff / apply semantics

- **discover** → `PAMUniversalSyncConfigListCommand(format='json')` per declared
  network; live configs keyed by network UID.
- **diff** → per config: CREATE when the network has no `universal_sync` edge;
  UPDATE when `enabled`/`dry_run`/`folders`/`vault_name`/`sync_identity` drift;
  NOOP otherwise.
- **apply** →
  - CREATE → `PAMUniversalSyncConfigAddCommand`
  - UPDATE → `PAMUniversalSyncConfigEditCommand`
  - DELETE → `PAMUniversalSyncConfigRemoveCommand`
  - `run_after_apply: true` → `PAMUniversalSyncRunCommand` post-pass (live only).
- **ownership markers**: USS config is a router-managed DAG edge on the network
  record, not a standalone vault record, so it carries no `keeper-pam-declarative`
  marker (same model as `keeper-saas-rotation.v1`). The manifest is the source of
  truth; `remove` deletes the edge.

### Provider modes

- `mock` — full offline simulation (CREATE/UPDATE/DELETE/NOOP, dry-run aware).
- `commander` — real `pam universal-sync-*` command classes, imported lazily and
  guarded by a presence check (`keepercommander.commands.universalsecretsync`).
  When the installed Commander lacks the module (e.g. 18.0.0), apply/discover
  raise `CapabilityError` with a precise upgrade `next_action`.
- `service` — not wired (Service Mode has no USS verb today).

## Honest gap

- **Live apply/readback is not proven here yet.** The e2e venv now pins Commander
  18.0.13 (USS available), but there is no live-tenant proof in this repo.
- **`run_after_apply` requires a connected Gateway** and is therefore live-only;
  mock simulates it as a no-op action row.
- Schema `x-keeper-live-proof.status = "capability-available"` (Commander path
  registered + importable, not yet live-proven).
