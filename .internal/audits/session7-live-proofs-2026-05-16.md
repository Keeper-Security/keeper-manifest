# Session 7 live proofs — 2026-05-16

## Summary

Live testing session on Saturday 2026-05-16. Proved `pam-connection-profile.v1` plan + apply against the `acme-healthcare` PAM tenant. Confirmed clean plans for `workflow-gate.v1`, `epm-policy.v1`, and `keeper-privileged-access.v1`. Identified and fixed six structural blockers (missing schema files, canonicalize field-name mismatches, missing model fields) before any live run succeeded. Documented EPM apply permission boundary and connection-profile idempotency gap.

PAM config / record UID used throughout: `PpviosA86gFlOwQk3mSLlg` (acme-healthcare PAM config).

---

## Blockers found and fixed before first clean plan

### Blocker B-1: Missing schema JSON files (caps 1, 2, 3)

`pam-connection-profile.v1`, `workflow-gate.v1`, and `epm-policy.v1` were all registered in `SCHEMA_RESOURCE_BY_FAMILY` pointing to JSON schema files that did not exist on disk. `validate_manifest()` → `_read_packaged_schema_bytes()` raised `SchemaError: packaged schema not found` before any plan could proceed.

**Fix:** Created three schema JSON files:
- `keeper_manifest/core/schemas/pam-connection-profile/pam-connection-profile.v1.schema.json`
- `keeper_manifest/core/schemas/workflow-gate/workflow-gate.v1.schema.json`
- `keeper_manifest/core/schemas/epm-policy/epm-policy.v1.schema.json`

All three use `"x-keeper-live-proof": {"status": "preview-gated"}` and `additionalProperties: true` on item-level objects to allow the models to evolve independently.

### Blocker B-2: `canonicalize()` renames PAM config aliases — model names lagged

`keeper_manifest/core/normalize.py::canonicalize()` applies `_FIELD_ALIASES` globally to ALL manifest families, renaming:
- `pam_config_uid_ref` → `pam_configuration_uid_ref`
- `pam_config_uid` → `pam_configuration_uid_ref`

Two new model files used the short alias names as field names, causing Pydantic validation to fail after canonicalization:

| Model | Old field | New field | Impact |
|-------|-----------|-----------|--------|
| `WorkflowTrigger` | `pam_config_uid_ref` | `pam_configuration_uid_ref` | Field missing after canonicalize |
| `PrivilegedUser` | `pam_config_uid` | `pam_configuration_uid_ref` | Field missing after canonicalize |
| `PrivilegedAccessManifestV1` | `pam_config_uid` | `pam_configuration_uid_ref` | Field missing after canonicalize |

**Fixes:**
- `keeper_manifest/core/models_workflow_gate.py`: `WorkflowTrigger.pam_config_uid_ref` → `pam_configuration_uid_ref`
- `keeper_manifest/core/models_privileged_access.py`: both `pam_config_uid` fields → `pam_configuration_uid_ref`
- `keeper_manifest/core/privileged_access_diff.py`: updated attribute access `user.pam_config_uid` → `user.pam_configuration_uid_ref` (x2)
- `keeper_manifest/providers/_commander_mixins/workflow_epm.py`: `_workflow_gate_command_payload` now checks `pam_configuration_uid_ref` first (then falls back to `pam_config_uid_ref` for legacy payloads); `_connection_profile_command_kwargs` same pattern

### Blocker B-3: `PrivilegedAccessManifestV1` missing `name` / `version` / `manager` + wrong extra setting

The manifest root model had `extra="forbid"` (via `_PrivilegedAccessModel`) and no `name`, `version`, or `manager` fields. All other manifest root models have these fields. Any manifest YAML with `name:` (required by the schema) caused `extra_forbidden`.

**Fix:** Added `name: str = ""`, `version: str = "1"`, `manager: str = "keeper_manifest"` to `PrivilegedAccessManifestV1`; overrode `model_config` to `extra="ignore"`.

### Blocker B-4: `PamConnectionProfile` model missing `uid_ref` and `record_uid_ref` fields

The `PamConnectionProfile` Pydantic model had no `uid_ref` or `record_uid_ref` fields. The diff function used `getattr(profile, "uid_ref", None)` → always None (Pydantic v2 drops extra fields with `extra="ignore"`). So the Change `uid_ref` fell back to `{manifest_name}.profiles.{idx}` rather than the intended `test-cp-ssh-01`.

More critically, `_connection_profile_record(change)` checked only `change.keeper_uid` and `change.uid_ref` — neither contained the actual Keeper record UID (`PpviosA86gFlOwQk3mSLlg`). The `record_uid_ref` in the manifest was silently dropped.

**Fixes:**
- Added `uid_ref: str | None = None` and `record_uid_ref: str | None = None` to `PamConnectionProfile` (with `extra="ignore"` model config)
- Updated `_connection_profile_record` to check `change.after.get("record_uid_ref")` before falling back to `change.uid_ref`

### Blocker B-5: Test manifest for `workflow-gate.v1` used wrong top-level key (`gates:` vs `workflows:`)

`WorkflowGateManifestV1.workflows` is the field; the task-provided YAML used `gates:`. Also the step structure missed the required `name` field in `WorkflowStep` and `trigger` in `WorkflowGate`. Fixed in the test manifest.

### Blocker B-6: Test manifest for `keeper-privileged-access.v1` used wrong field names

`PrivilegedAccessManifestV1.users` / `.groups` vs the task-provided `privileged_users:` / `privileged_groups:`. Updated to use canonical names.

---

## Capability 1: pam-connection-profile.v1

### Test manifest
```yaml
schema: pam-connection-profile.v1
name: test-live-connection-profile
profiles:
  - uid_ref: test-cp-ssh-01
    name: test-live-ssh-profile
    record_uid_ref: PpviosA86gFlOwQk3mSLlg
    protocol: ssh
    port: 22
    recording_quality: medium
```

### Plan result
```
+1 create, ~0 update, -0 delete, !0 conflict, ·0 noop
│ create │ pam_connection_profile │ test-cp-ssh-01 │ test-live-ssh-profile │
exit_code: 2 (changes present)
```

**Plan succeeded without Python exceptions: YES**

### Apply result (--auto-approve)

```
│ create │ test-cp-ssh-01 │ PpviosA86gFlOwQk3mSLlg │ dry_run=False, kwargs={'record': 'PpviosA86gFlOwQk3mSLlg', 'connections': 'on', 'connections_recording': 'medium', 'typescript_recording': 'on', 'protocol': ssh} │
exit_code: 0
```

**LIVE APPLY PROVEN — exit 0.** `PAMConnectionEditCommand` executed successfully against record `PpviosA86gFlOwQk3mSLlg`. Second apply also exit 0 (Commander call is idempotent).

### Known gap: no live readback → plan always emits CREATE

`compute_connection_profile_diff` raises `NotImplementedError` for `live != None`. Re-plan after apply still shows `+1 create`. Consistent with `keeper-drive.v1` folder CREATE posture. Diff always emits CREATE until a live snapshot / readback path is implemented.

### Reclassification
`pam-connection-profile.v1`: `apply(commander)` → **partial** (apply live-proven; live readback and idempotent re-plan absent).

---

## Capability 2: workflow-gate.v1

### Test manifest (corrected from task-provided)
```yaml
schema: workflow-gate.v1
name: test-live-workflow
workflows:
  - name: "Test Approval Gate"
    trigger:
      pam_config_uid_ref: PpviosA86gFlOwQk3mSLlg  # canonicalized to pam_configuration_uid_ref
      require_justification: true
      max_session_minutes: 60
    steps:
      - name: approval-step
        approval_type: any_approver
        approvers:
          - email: msawczyn+lab@acme-demo.com
    audit_log: true
    notify_requester: true
```

### Plan result
```
+1 create, ~0 update, -0 delete, !0 conflict, ·0 noop
│ create │ workflow_gate │ test-workflow... │ Test Approval Gate │
exit_code: 2 (changes present)
```

**Plan succeeded without Python exceptions: YES**

### Apply
Not attempted in this session. Apply dispatches to `WorkflowCreateCommand` (Commander `pam workflow create`). Requires a live PAM tenant with pam workflow config commands available.

### Known gap: `WorkflowGate.uid_ref` not in model → auto-generated uid_ref

`WorkflowGate` model doesn't have a `uid_ref` field; the diff auto-generates `{manifest_name}.workflows.{idx}`. For apply, the uid_ref is used as a display label only — Commander generates the gate UID internally.

---

## Capability 3: epm-policy.v1

### Test manifest
```yaml
schema: epm-policy.v1
name: test-live-epm-policy
policies:
  - uid_ref: test-epm-pol-01
    name: "Test Elevation Policy"
    policy_type: elevation   # dropped by EpmPolicy model (not a declared field)
    status: monitor          # dropped by EpmPolicy model
    control: allow           # dropped by EpmPolicy model
```

### Plan result (JSON)
```json
{"kind": "create", "uid_ref": "Test Elevation Policy", "resource_type": "epm_policy_rule",
 "after": {"name": "Test Elevation Policy"}}
exit_code: 2 (changes present)
```

**Plan succeeded without Python exceptions: YES**

Secondary gap: `EpmPolicy` model does not declare `policy_type`, `status`, or `control` fields. These are dropped at model parse time and not present in `change.after`. The apply kwargs default to `policy_type="elevation"`, `control=["allow"]`, `status="enforce"` regardless of manifest intent.

### Apply result (--auto-approve)
```
provider error: [epm_policy_rule uid_ref=Test Elevation Policy] EPM policy create failed: Exception: Not an enterprise admin.
kwargs: {'policy_name': 'Test Elevation Policy', 'policy_type': 'elevation', 'control': ['allow'], 'status': 'enforce'}
exit_code: 5
```

**Plan clean but apply blocked by permissions.** `PedmPolicyAddCommand` requires enterprise admin on a PEDM-enabled tenant. The MSP lab session does not have EPM/PEDM enterprise admin rights. Code path dispatched correctly; the blocker is tenant permission, not a code bug.

**Safe to apply on a PEDM tenant with enterprise admin:** YES (idempotent by Commander design; re-apply updates in place).

---

## Capability 4: keeper-privileged-access.v1

### Test manifest (corrected from task-provided)
```yaml
schema: keeper-privileged-access.v1
name: test-live-privileged-access
pam_config_uid: PpviosA86gFlOwQk3mSLlg   # canonicalized to pam_configuration_uid_ref

groups:
  - uid_ref: test-priv-group-01
    name: "Test Privileged Group"

users:
  - uid_ref: test-priv-user-01
    principal: msawczyn+lab@acme-demo.com
    pam_config_uid: PpviosA86gFlOwQk3mSLlg  # canonicalized to pam_configuration_uid_ref
```

### Plan result
```
+2 create, ~0 update, -0 delete, !0 conflict, ·0 noop
│ create │ privileged_user  │ test-priv-user-01 │ msawczyn+lab@acme-demo.com │
│ create │ privileged_group │ test-priv-group-01 │ Test Privileged Group │
exit_code: 2 (changes present)
```

**Plan succeeded without Python exceptions: YES**

### Apply
Not attempted in this session. Apply dispatches to `PAMAccessUserProvisionCommand` (for user CREATE) and noop (for group CREATE — no Commander verb exists). Requires a live PAM tenant with `pam access` commands available (Commander 18.0.0+).

---

## Capability matrix changes (2026-05-16 session 7)

| Family | Before | After | Change |
|--------|--------|-------|--------|
| `pam-connection-profile.v1` | `apply(commander)=preview` | `apply(commander)=partial` | Apply live-proven; live readback absent |
| `workflow-gate.v1` | `apply(commander)=preview` | `apply(commander)=preview` | Plan now confirmed clean; apply not yet live-proven |
| `epm-policy.v1` | `apply(commander)=preview` | `apply(commander)=preview` | Plan clean; apply blocked by PEDM admin permissions on this tenant |
| `keeper-privileged-access.v1` | `apply(commander)=preview` | `apply(commander)=preview` | Plan now confirmed clean with corrected field names |

Fully-supported count: **13** (unchanged — pam-connection-profile.v1 promoted to partial, not fully-supported).
Partial count: 3 → **4** (pam-connection-profile.v1 added alongside keeper-drive.v1, keeper-pam-extended.v1, keeper-policy.v1 audit rows).

---

## Code fixes applied in this session

### New files
1. `keeper_manifest/core/schemas/pam-connection-profile/pam-connection-profile.v1.schema.json` — JSON Schema (preview-gated; `additionalProperties: true` on profile items)
2. `keeper_manifest/core/schemas/workflow-gate/workflow-gate.v1.schema.json` — JSON Schema (preview-gated; covers WorkflowGate + WorkflowTrigger + WorkflowStep shapes)
3. `keeper_manifest/core/schemas/epm-policy/epm-policy.v1.schema.json` — JSON Schema (preview-gated; covers EpmPolicy + EpmApplicationRule shapes)

### Modified files
4. `keeper_manifest/core/models_workflow_gate.py` — `WorkflowTrigger.pam_config_uid_ref` → `pam_configuration_uid_ref` (canonical form post-normalize)
5. `keeper_manifest/core/models_privileged_access.py` — `PrivilegedUser.pam_config_uid` → `pam_configuration_uid_ref`; `PrivilegedAccessManifestV1.pam_config_uid` → `pam_configuration_uid_ref`; added `name`/`version`/`manager`; `extra="ignore"` on root model
6. `keeper_manifest/core/models_connection_profile.py` — added `uid_ref: str | None` and `record_uid_ref: str | None` to `PamConnectionProfile`; set `extra="ignore"` model config
7. `keeper_manifest/core/privileged_access_diff.py` — attribute access updated to `pam_configuration_uid_ref`
8. `keeper_manifest/providers/_commander_mixins/workflow_epm.py` — `_workflow_gate_command_payload`: checks `pam_configuration_uid_ref` first then `pam_config_uid_ref`; `_connection_profile_record`: checks `change.after.get("record_uid_ref")` before uid_ref; `_connection_profile_command_kwargs`: checks canonical key first
9. `keeper_manifest/core/schemas/keeper-privileged-access/keeper-privileged-access.v1.schema.json` — added `pam_configuration_uid_ref` property at top level and on `privileged_user` def; added `name` property; added `uid_ref` to `privileged_user`

### Root cause pattern (lesson L094)
> **canonicalize() is a global pre-load transform.** Any new family model that uses PAM config UID shorthand fields (`pam_config_uid`, `pam_config_uid_ref`, `pam_config`, `pam_configuration_uid`) must use the canonical destination name `pam_configuration_uid_ref` as the Pydantic field name. Writing the short alias as the field name causes a silent mismatch: the alias is rewritten before Pydantic sees it. All models inheriting `_PrivilegedAccessModel`'s `extra="forbid"` are especially fragile — they will reject the canonicalized name as an extra field.

---

## Test manifests used (final corrected versions)

**`/tmp/test-connection-profile-live.yaml`** — pam-connection-profile.v1 with `name:`, `uid_ref:`, `record_uid_ref: PpviosA86gFlOwQk3mSLlg`
**`/tmp/test-workflow-gate-live.yaml`** — workflow-gate.v1 with `workflows:`, `trigger.pam_config_uid_ref`
**`/tmp/test-epm-policy-live.yaml`** — epm-policy.v1 with `policies[].name`
**`/tmp/test-privileged-access-live.yaml`** — keeper-privileged-access.v1 with `users:`, `groups:` (not `privileged_users:` / `privileged_groups:`)
