# Craig-review manifests — schema reconciliation notes

This folder mirrors the demo specification sent by orchestration, but several fields were **normalized to match committed JSON Schema / typed models** in checkout `057192a`.

## Authoring deltas vs the narrative brief

### `00-msp-add-craig-review.yaml`

- **Canonical schema**: `msp-environment.v1` allows only `name`, `plan`, `seats`, optional `file_plan`, optional `addons` per MC (`keeper_manifest/core/schemas/msp-environment/msp-environment.v1.schema.json`).
- **Dropped / rewritten**: `uid_ref`, `company_name`, `node_id_ref`, `user_count_limit`, `file_storage_gb`, top-level `version`, symbolic plan slug `business_plus`.
- **Why**: Additional keys fail validation (`additionalProperties: false`).
- **Posture**: `manager` matches `demo/msp-lab/manifests/00-msp-environment.yaml` (`Keeper Manifest Demo MSP Lab`) to avoid MSP drift/conflict classification during MC discovery diff.

### `01-bootstrap-craig-admin.yaml`

- **Canonical schema**: `msp-target-admin-bootstrap.v1` requires `admin_bootstraps[]` rows `{ uid_ref, email, optional name, … }`; passwords cannot appear (`additionalProperties: false`).
- **Dropped**: Invite/email-kit prose, nested `target_admin`, `generate_password`, TOTP seeds (`totp:` blocks), `stashed_record`, `audit.role`.
- **Why**: Typed bootstrap applies Commander-generated passwords only—matching MSP lab bootstraps (see `demo/msp-lab/manifests/01-mc-admin-bootstraps/acme-corp.yaml`).
- **`target_mc`**: Uses symbolic MC handle `craig-review`, permitted by schema (`string | integer`).

### `02-pam-environment.yaml`

- **Dropped**: Manifest-level `target_mc` (`pam-environment.v1` has no such property).
- **Gateway**: Narrative requested `mode: create_new`; schema enum uses **`create`**.
- **RBI URLs**: `http://127.0.0.1:8080/` / `:8081/` per locked operator decision; permissive URL patterns mirror lab convenience (tighten for production recordings).

### `03-keeper-ksm.yaml`

- **Canonical keys**: Root allows `apps`, `clients`, `tokens`, `record_shares`, optional `target_mc`, optional `metadata`—**not** `name`, `version`, or `ksm_apps` / `devices` / `shares`.
- **Record share flag**: Schema uses `editable`, not `can_edit`.

### `04-keeper-vault-and-records.yaml`

- **Dropped**: Manifest-level `target_mc` (`keeper-vault.v1` model has no MC pin).
- **Host fields**: Must use `{ hostName, port }` objects (`hostname` fails validation).

### `05-rotation-and-workflow.yaml`

- **Contains**: `rotation-policy.v1` targeting `rec.craig.demo-rotation-target` (offline scaffold; see schema `x-keeper-live-proof` banner for Commander wiring notes).

### `05-keeper-workflow.yaml`

- **Contains**: paired `keeper-workflow.v1` approval gate on `keeper-vault:records:rec.craig.demo-rotation-target` with MSP operator approver `msawczyn+msplab@acme-demo.com`.
- **Validation**: uses packaged `workflow/workflow.v1.schema.json`.

### `06-ai-token-broker.yaml`

- **Broker readiness**: YAML conforms to `AiTokenManifestV1`; validates against packaged `ai-token/ai-token.v1.schema.json`.
- **Extra identity**: `craig-review-ssh-app01` so `launchers/run/ssh-app01.run.sh` can scope `rec.craig.demo-app01-creds` without reusing another token.

## Recommended apply order (dependency-aware)

1. `00-*` — create MC.
2. `01-*` — bootstrap admin (needs MC live).
3. `04-*` — vault rows referenced by KSM + ai-token brokers.
4. `03-*` — KSM app/client/token/shares reference vault UIDs.
5. `02-*` — PAM project (placeholder hosts—operator reconciles).
6. `05-rotation-and-workflow.yaml` + `05-keeper-workflow.yaml` — rotation intent with paired approval gate (same MC phase).
7. `06-*` — ai-token definitions for broker runs.

Adjust if Commander requires different ordering for your tenant hygiene policies.
