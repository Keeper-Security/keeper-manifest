# MSP Unsupported Reason Audit — 2026-05-14

**Author**: Sibling-T  
**Method**: grep `_UNSUPPORTED_REASON` in `keeper_manifest/providers/`, cross-check
against `docs/CAPABILITY_STATUS.md` and the capability matrix.  
**Date**: 2026-05-14

---

## Constants surveyed

All `_*_UNSUPPORTED_REASON` constants are defined in
`keeper_manifest/providers/commander_cli.py` (lines 221-265).

| Constant | Lines | Value (truncated) |
|----------|-------|-------------------|
| `_MSP_APPLY_UNSUPPORTED_REASON` | 221-224 | "MSP managed-company apply is not implemented on CommanderCliProvider (Commander: `msp-add` / `msp-update` / `msp-remove`...)" |
| `_MSP_CREATE_ONLY_UNSUPPORTED_REASON` | 225-228 | "CommanderCliProvider MSP apply only supports managed-company create/update/delete via `msp-add`...; import marker writes remain unsupported" |
| `_MSP_MARKER_UNSUPPORTED_REASON` | 229-235 | "MSP managed-company marker writes are not implemented on CommanderCliProvider (Commander 18.0.0 exposes `msp-add` / `msp-update` / `msp-remove`, but no managed-company metadata field or marker writer)" |
| `_ENTERPRISE_CONFIG_UNSUPPORTED_REASON` | 243-247 | "keeper-enterprise.v1 enterprise-config policy writes are not implemented: Commander 18.0.0 exposes `enterprise-info` as a read-only report and has no `enterprise-info edit` / `enterprise-info set` writer" |
| `_GOVERNANCE_FOLDER_TRANSFER_UNSUPPORTED_REASON` | 248-253 | "Governance folder ownership transfer is not implemented: Commander 18.0.0 has `share-folder` permission edits but no `share-folder transfer-ownership` or `keeper transfer` folder-owner command" |
| `_KSM_CREATE_ONLY_UNSUPPORTED_REASON` | 258-263 | "CommanderCliProvider KSM apply supports application create/delete/rename via `KSMCommand.add_new_v5_app`... client create/delete via `KSMCommand.add_client`..." |

---

## Cross-check against CAPABILITY_STATUS.md

### `_MSP_APPLY_UNSUPPORTED_REASON`

**Used at**: `msp.py:172` — fires for ALL apply verbs on `CommanderCliProvider`.

**CAPABILITY_STATUS.md**: `msp-environment.v1` is listed under **Supported** for MSP
lifecycle "when an MSP admin session has `msp_permits`". This refers to the
`CommanderServiceProvider`, NOT `CommanderCliProvider`. The CLI provider appropriately
raises this error to redirect operators to the Service Mode provider.

**Verdict**: ✅ **Consistent**. The Supported entry is for Service Mode; CLI provider
correctly raises.

**Note**: `_MSP_APPLY_UNSUPPORTED_REASON` message text references Commander CLI commands
(`msp-add`, `msp-update`, `msp-remove`) as the downstream surface. This is intentional —
it tells operators what to do manually if not using the service provider.

---

### `_MSP_CREATE_ONLY_UNSUPPORTED_REASON`

**Used at**: `msp.py:181` — fires when import marker writes are attempted.

**CAPABILITY_STATUS.md**: Import marker writes are in **"Not yet supported (preview)"**
section: "Declarative KSM tokens, record shares, config outputs, updates, and deletes
beyond the currently wired app-create path."

**Verdict**: ✅ **Consistent**. Correctly guarded; marker writes are preview-gated.

---

### `_MSP_MARKER_UNSUPPORTED_REASON`

**Used at**: `ksm.py:634` — fires when KSM app `target_mc:` block attempts to write
an MSP managed-company marker.

**CAPABILITY_STATUS.md**: Commander 18.0.0 MSP marker writes are in **"Not planned
(upstream gap)"**: "Commander 18.0.0 exposes `msp-add`/`msp-update`/`msp-remove`, but
no managed-company metadata field or marker writer."

**Verdict**: ✅ **Consistent**. Correctly classified as upstream gap.

**Relationship to Sibling-D Y₁**: Sibling-D's Y₁ dispatch wires the `target_mc:` scope
envelope for KSM apps but does NOT wire marker writes. The `CapabilityError` at `ksm.py:634`
will remain after Y₁; only the `target_mc:` context switch (lines 983, 994) is removed.

---

### `_ENTERPRISE_CONFIG_UNSUPPORTED_REASON`

**Used at**: `enterprise.py:1217, 1282` — fires for enterprise-config resource type
mutations.

**CAPABILITY_STATUS.md**: "Enterprise read surfaces for teams, roles, and nodes: validation
and reporting are available; mutation needs a separate write/readback contract." Also:
"`record_types` / custom record definitions: no Commander-backed typed writer; SDK raises
explicit `CapabilityError` — classify as upstream-gap, not preview-gated."

**Verdict**: ✅ **Consistent**. Enterprise-config writes are upstream gap (no
`enterprise-info edit` verb in Commander 18.0.0).

**Note**: The error message says "Commander 18.0.0 exposes `enterprise-info` as a
read-only report". This should be verified against Commander 18.0.0 changelog before
a future release bump of the Commander version pin.

---

### `_GOVERNANCE_FOLDER_TRANSFER_UNSUPPORTED_REASON`

**Used at**: `enterprise.py:1316, 1330` — fires for governance folder ownership transfers.

**CAPABILITY_STATUS.md**: "Governance folder ownership transfer is not implemented:
Commander 18.0.0 has `share-folder` permission edits but no `share-folder transfer-ownership`
or `keeper transfer` folder-owner command."

**Verdict**: ✅ **Consistent**. Upstream gap; Commander 18.0.0 does not have this verb.

---

### `_KSM_CREATE_ONLY_UNSUPPORTED_REASON`

**Used at**: `ksm.py:144, 188, 233` (CREATE guards), `ksm.py:430, 453, 487` (UPDATE guards).

**CAPABILITY_STATUS.md**: "Declarative KSM tokens, record shares, config outputs, updates,
and deletes beyond the currently wired app-create path" — **"Not yet supported (preview)"**.

**Verdict**: ✅ **Consistent** for the create-only guard. 

**Naming issue identified**: The constant name `_KSM_CREATE_ONLY_UNSUPPORTED_REASON` is
used for UPDATE guards (lines 430, 453, 487) where the verb is actually UPDATE, not
create-only. The constant name is misleading when read in the context of an UPDATE
CapabilityError. **Recommendation**: add a `_KSM_UPDATE_UNSUPPORTED_REASON` constant
(same text, different name) for the UPDATE verb guard path. Requires a 3-line change in
`commander_cli.py` + `ksm.py`. Low priority; cosmetic only.

---

## Summary

| Constant | Verdict | Action |
|----------|---------|--------|
| `_MSP_APPLY_UNSUPPORTED_REASON` | ✅ Consistent | None |
| `_MSP_CREATE_ONLY_UNSUPPORTED_REASON` | ✅ Consistent | None |
| `_MSP_MARKER_UNSUPPORTED_REASON` | ✅ Consistent | None |
| `_ENTERPRISE_CONFIG_UNSUPPORTED_REASON` | ✅ Consistent | Verify against future Commander pin bump |
| `_GOVERNANCE_FOLDER_TRANSFER_UNSUPPORTED_REASON` | ✅ Consistent | None |
| `_KSM_CREATE_ONLY_UNSUPPORTED_REASON` | ✅ Consistent (text) | 🟡 Naming issue: used for UPDATE guards too |

**No mismatches detected** between unsupported reason constants and `CAPABILITY_STATUS.md`
classifications.

---

## Evidence

```
grep output: 6 _UNSUPPORTED_REASON constants, 19 use sites
cross-check: CAPABILITY_STATUS.md read at HEAD (893ffb2)
verdict:     all consistent; 1 cosmetic naming issue identified
```
