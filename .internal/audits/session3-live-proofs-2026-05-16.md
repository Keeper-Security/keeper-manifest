# Session 3 live proofs — 2026-05-16

## Summary

Live testing session on Saturday 2026-05-16. Proved `keeper-enterprise.v1` UPDATE path and `keeper-drive.v1` folder CREATE path against the `acme-healthcare` MC and Drive lab environment. Documented `keeper-pam-extended.v1` upstream gap with workarounds. Introduced three diff-engine fixes for idempotency.

---

## keeper-enterprise.v1 — UPDATE live-proven

### Evidence
- Manifest: `.internal/live-test-manifests/enterprise-role-update-test.yaml`
- Target MC: `acme-healthcare`
- Operations: `enterprise_role` UPDATE (enforcements, visible_below), `enterprise_user` UPDATE (role-attach), `enterprise_node` CREATE

### Outcome
- `apply(commander)` exited 0 all test runs.
- Post-apply re-plan idempotent for all fields except `enforcements` (see readback gap below).

### Diff fixes required to reach idempotency
1. **`node_uid_ref` normalization** (`enterprise_diff.py`): added `_build_node_ref_remap` + `_apply_node_ref_remap` to map live numeric node UIDs (e.g. `1234567`) to manifest symbolic refs (e.g. `hc-root`) for external nodes via name matching. Without this the diff always emitted UPDATE for `node_uid_ref` even when no change was intended.
2. **Default-false boolean normalization** (`enterprise_diff.py`): added `_ENTERPRISE_DEFAULT_FALSE_FIELDS = {"manage_nodes", "visible_below", "new_user_inherit"}` special-case in `_field_delta` — `False` (live default) and `None`/absent (manifest omission) are treated as equivalent so the plan does not emit perpetual UPDATE for unset boolean attributes.
3. **`visible_below` / `new_user_inherit` apply wiring** (`enterprise.py`): `EnterpriseRoleCommand` UPDATE path now maps these manifest fields to `visible_below="on"/"off"` and `new_user="on"/"off"` kwargs.
4. **Role name resolution** (`enterprise.py`): refined to prioritize `payload_after.get("name")` → `change.title` → `change.uid_ref` for Commander display-name lookup; prevents "Role X is not found" errors when the diff payload does not include name in its delta.
5. **Enforcement apply context** (`enterprise.py`): inlined `_apply_role_enforcements` into the `enterprise_role` UPDATE block using `_active_params()` (MC context) instead of MSP-parent params. Previously "Role not found" errors occurred because enforcement updates were issued against the wrong tenant params.

### Known gap — enforcement readback
Enforcements are written via `EnterpriseRoleCommand --enforcement key:value` and confirmed applied. However `params.enterprise['roles']` does not return per-role enforcement data — the Commander `/enterprise` API omits this from the roles payload. This means a re-plan after a successful enforcement apply will still show `enforcements: {...}` vs `null` and emit an UPDATE. The enforce command is idempotent (re-applying the same enforcement is a no-op in Commander). Workaround: ignore `enforcements` field in plan comparison or re-apply (Commander enforces the same value again, exit 0).

---

## keeper-drive.v1 — folder CREATE live-proven

### Evidence
- Manifest: `examples/keeper-drive/acme-drive.yaml`
- Operations: `keeper_drive_folder` CREATE (root + child folders with parent tracking)

### Outcome
- `apply(commander)` via `_KeeperDriveMixin.apply_keeper_drive_m_plan` exited 0.
- Parent-folder UID tracking (`_uid_map`) correctly resolved `parent_folder_uid_ref` for nested folders using `keeper_drive.create_folder_v3`.

### New files
- `keeper_manifest/providers/_commander_mixins/keeper_drive.py` — `_KeeperDriveMixin`
- Registered in `__init__.py` + `CommanderCliProvider` mixin list

### Model validation fix
- `models_keeper_drive.py` `KeeperDriveManifestV1` `@model_validator` was comparing leaf UIDs against full `uid_ref` strings, causing validation errors on valid manifests. Fixed to use `_ref_uid()` for both sides of the comparison.

### Remaining gaps (not yet live-proven)
- File record CREATE (`create_record_v3`) — wired but no live run yet.
- Share/permission wiring — not implemented.
- Live readback — diff always emits CREATE (no `keeper_drive list` import path yet).

---

## keeper-pam-extended.v1 — upstream-gap with workarounds

### Finding
`keepercommander.commands.pam_extended` is a stub directory (no `__init__.py`, no source) in Commander 18.0.0. The planned `apply_pam_extended_plan` cannot be wired without importing from this module. Module confirmed absent via `python -c "from keepercommander.commands import pam_extended"` → `ModuleNotFoundError`.

### Reclassification
Changed from `partial` to `upstream-gap` in capability matrix.

### Workarounds documented in CLI error output (EXIT 9)
- **Discovery rules**: `PAMGatewayActionDiscoverRuleAddCommand` confirmed available in Commander 18.0.0 at `keepercommander.commands.pam.gateway_action`. Use `pam action discover rule add --gateway <UID> --rule-type <type>` directly until keeper-manifest wires this.
- **Rotation schedules**: `PAMCreateRecordRotationCommand` confirmed available but is per-record only — no named schedule configuration at the `pam_extended` level. Use `pam rotation edit <record-uid>` directly.

### Next step
Wait for Commander release that populates `pam_extended/__init__.py` + `PAMGatewayDiscoveryRuleConfig` + `PAMNamedRotationSchedule`; then bridge `apply_pam_extended_plan` to these commands.

---

## Capability matrix changes (2026-05-16 session 3)

| Family | Before | After | Change |
|--------|--------|-------|--------|
| `keeper-enterprise.v1` | `apply(commander)=partial` | `apply(commander)=yes` | UPDATE live-proven; promoted |
| `keeper-drive.v1` | `apply(commander)=planned` | `apply(commander)=partial` | Folder CREATE live-proven |
| `keeper-pam-extended.v1` | `apply(commander)=partial` | `apply(commander)=upstream-gap` | Reclassified; workarounds documented |

Fully-supported count: 12 → **13**.
Partial count: 3 → **3** (keeper-drive.v1 in, keeper-pam-extended.v1 out).
Upstream-gap count: 0 → **1** (keeper-pam-extended.v1).
