# Post-patch live apply — newly discovered blockers (run 2026-05-14T23:55Z)

After the Phase A bootstrap-gap patches landed (commits `558c07d` +
`15074fb`), the live apply chain was resumed. Manifest 04 applied
cleanly + idempotently. Manifest 03 KSM, 02 PAM, 05-rotation,
05-workflow, and 06 ai-token each surfaced **independent product
gaps unrelated to the empty-state bootstrap blockers** that were
the in-scope target of this run. They are documented here so the
operator/maintainer can prioritise follow-up patches.

The orchestrator's stop condition for Phase B was: "If Phase B
aborts partway: return where + evidence committed." The chain
proceeded as far as each manifest's plan + apply could be exercised
without `--allow-delete` (every step had `delete=0`). 04 succeeded
end-to-end; the remaining manifests halted on apply-time provider
errors that need code fixes outside the scope of this subagent.

## Live state (committed, end of run)

| Surface | UID | Source manifest | State |
| --- | --- | --- | --- |
| Operator project folder `keeper-manifest` | `pil8SYlU73pdHBFl9EqXww` | (auto-created by Patch 1) | OK; pin via `KEEPER_DECLARATIVE_FOLDER` |
| Vault record `rec.craig.demo-readme` | `C3Cw7SLY0gPqN26Oy033BQ` | 04-keeper-vault-and-records | OK; marker_written=True |
| Vault record `rec.craig.demo-bastion-creds` | `8gkVx98F3pfU8m6peurGgA` | 04-keeper-vault-and-records | OK; marker_written=True |
| Vault record `rec.craig.demo-mysql-creds` | `cNWp98-gJ8VmrrrrUgIb-w` | 04-keeper-vault-and-records | OK; marker_written=True |
| Vault record `rec.craig.demo-rotation-target` | `MabY21ywFDdF17ttdwdlNA` | 04-keeper-vault-and-records | OK; marker_written=True |
| Vault record `rec.craig.demo-app01-creds` | `LCwVejyVuLauuDN79a0toA` | 04-keeper-vault-and-records | OK; marker_written=True |
| KSM app `craig-review-demo-app` | `D2c_kTXw4ml3e7LFbtkp8Q` | 03-keeper-ksm | **ORPHAN** — created live but ownership marker write failed; not safely re-appliable |
| KSM app `06-ai-token-broker Application` | `YHDMNU4vcf2qzMNLjIJ-MA` | 06-ai-token-broker | **ORPHAN** — created live by 06 apply path before later step failed; 1 record attached |

## 1. KSM ownership-marker writer can't tag ApplicationRecord (manifest 03)

**Where**: `keeper_manifest/providers/_commander_mixins/vault.py:_write_marker`
called from `keeper_manifest/providers/_commander_mixins/ksm.py:743`
(`_KsmMixin._apply_ksm_app_create`).

**Stderr** from `live-apply-03-keeper-ksm.txt`:
```
provider error: cannot write ownership marker: record D2c_kTXw4ml3e7LFbtkp8Q
is not a TypedRecord. Next: confirm the record type and retry
```

**Root cause**: `KSMCommand.add_new_v5_app` returns an
`ApplicationRecord` (subclass of `KeeperRecord`, NOT `TypedRecord`).
`_write_marker` calls `vault.KeeperRecord.load(params, keeper_uid)`
and asserts `isinstance(record, vault.TypedRecord)`; KSM app records
fail that assertion so the marker write raises before any
custom-field mutation. Apply exits before token/client/share creation
runs. Re-running the manifest right now would create a duplicate KSM
app because the discover step's `_ksm_app_marker(app_uid)` returns
None for un-tagged apps — they're not visible to the planner as
managed inventory.

**Live impact**: KSM app `D2c_kTXw4ml3e7LFbtkp8Q` exists in the
operator vault but has no ownership marker, no client, no OTAT, and
no record_share to `rec.craig.demo-readme`. Craig still has no KSM
bootstrap token.

**Unblock options for maintainer**:

(A) Implement an alternative marker mechanism for `ApplicationRecord`
    — e.g. write the marker to a sibling "marker record" inside the
    operator project folder, keyed by KSM app UID; or extend
    `_ksm_app_marker` to read it from there.
(B) Switch the KSM-app discovery to a name-based heuristic (treat any
    KSM app whose name matches the manifest's declared `name` field
    as managed) — fragile but unblocks the demo without a marker
    schema change.
(C) Pre-clean the orphan: `keeper secrets-manager app remove
    --app D2c_kTXw4ml3e7LFbtkp8Q --purge --force`, then patch (A) /
    (B) before re-applying 03.

## 2. pamRemoteBrowser text_session_recording is plan-time conflict (manifest 02)

**Stderr** from `live-apply-02-pam-environment.stderr.txt`:
```
conflict: upstream-gap: pamRemoteBrowser 'res.craig.webui-mc' declares
unsupported RBI field(s): pam_settings.options.text_session_recording;
not implemented until `pam rbi` writer/readback proof is complete
conflict: upstream-gap: pamRemoteBrowser 'res.craig.webui-msp' declares
unsupported RBI field(s): pam_settings.options.text_session_recording;
not implemented until `pam rbi` writer/readback proof is complete
2 conflict(s) must be resolved first.
```

**Live impact**: Apply refused cleanly with exit 4 BEFORE any vault
mutation. No live state change. Manifest 02 declares 13 creates
(gateway, pamMachine ×3, pamDatabase, pamUser ×4, pamRemoteBrowser
×2, pam_configuration, login) — none applied.

**Unblock**: either remove `pam_settings.options.text_session_recording`
from the two `pamRemoteBrowser` resources in the manifest, OR
complete the upstream `pam rbi` writer/readback work flagged in the
provider's conflict message.

## 3. rotation-policy.v1 passes logical uid_ref to Commander (manifest 05-rotation)

**Stderr** from `live-apply-05-rotation-and-workflow.stderr.txt`:
```
provider error: [rotation_policy uid_ref=keeper-vault:records:rec.craig.demo-rotation-target]
rotation-policy.v1 apply failed: AttributeError: 'NoneType' object has no
attribute 'subfolders'. Next: verify the PAM record UID/path, optional
resource/config UIDs, schedule payload, and Commander session permissions
  kwargs: {'record_name': 'keeper-vault:records:rec.craig.demo-rotation-target',
           'force': True, 'schedule_cron_data': ['0 5 * * 1'],
           'enable': True, 'disable': False}
```

**Root cause** (revised — previous diagnosis "missing target record"
was wrong): the rotation-policy provider passes the manifest's
**logical uid_ref** (`keeper-vault:records:rec.craig.demo-rotation-target`)
to Commander as `record_name`. Commander's `pam rotation edit` resolves
the name through the folder tree, can't find a record at that path,
returns `None` for the folder, then `None.subfolders` blows up. The
target vault record DOES exist (`MabY21ywFDdF17ttdwdlNA`). The
provider needs to resolve the uid_ref → Keeper UID via its
manifest+live record map before invoking Commander.

**Live impact**: No live mutation (apply atomic-failed before any
write). Re-apply will keep failing until the provider resolves
uid_refs first.

## 4. keeper-workflow.v1 has the same uid_ref-resolution bug (manifest 05-workflow)

**Stderr** from `live-apply-05-keeper-workflow.stderr.txt`:
```
provider error: [workflow_config uid_ref=wf.craig.rotation-target-approval]
keeper-workflow.v1 create failed: CommandError: Record
"rec.craig.demo-rotation-target" not found. Next: verify the PAM record
UID, approver emails, workflow settings, and Commander session permissions
  kwargs: {'record': 'rec.craig.demo-rotation-target', 'approvals_needed': 1,
           'approver': ['keeper-workflow:approvers:approver.craig.msp-operator'],
           'duration': '1d'}
```

**Root cause**: same shape as (3). `record='rec.craig.demo-rotation-target'`
is the manifest-local short name, not the Keeper UID. Commander rejects.

**Live impact**: No mutation.

## 5. ai-token-broker apply emits orphan KSM app + cascades into rotation (manifest 06)

**Stderr** from `live-apply-06-ai-token-broker.stderr.txt`:
```
provider error: rotation apply failed after resource writes: cannot apply
resources[].users[].rotation_settings: manifest data is required to build
pam rotation edit argv. Next: confirm pam project import/extend created
the nested pamUser, parent resource, admin user, and PAM configuration;
then rerun plan/apply
  partial_outcomes: [...3 ai_capability create outcomes with reason='record not found after apply']
```

**Root cause**: 06's apply path created KSM app
`YHDMNU4vcf2qzMNLjIJ-MA` ("06-ai-token-broker Application", 1
record) before the rotation-settings hook ran. The rotation hook
then complains it has no manifest data — the ai-token-broker apply
path appears to be re-using the rotation-settings code from PAM
even though the manifest schema is `ai-token.v1`, not
`pam-environment.v1`. Cross-schema code re-use leaves a broken
final state.

**Live impact**: Orphan KSM app `YHDMNU4vcf2qzMNLjIJ-MA` exists.
Three ai_capability "outcomes" reported `record not found after
apply` — meaning even the records the apply tried to create may
not have landed.

## Net effect of this resume run

| Manifest | Plan exit | Apply exit | Live mutation? | Re-runnable? |
| --- | --- | --- | --- | --- |
| 04-keeper-vault-and-records | 2 | 0 | YES — 5 records created, all marker-tagged | YES — replan = noop=5 |
| 03-keeper-ksm | 2 | 5 | PARTIAL — orphan KSM app `D2c_kTXw4ml3e7LFbtkp8Q` | NO — re-apply would dup |
| 02-pam-environment | 4 | 4 | NO — refused on conflicts | YES (after manifest fix) |
| 05-rotation-and-workflow | 2 | 5 | NO — atomic-failed pre-write | NO until provider fix |
| 05-keeper-workflow | 2 | 5 | NO — atomic-failed pre-write | NO until provider fix |
| 06-ai-token-broker | 2 | 5 | PARTIAL — orphan KSM app `YHDMNU4vcf2qzMNLjIJ-MA` | NO — re-apply would dup |

## What this resume run **did** prove

1. The Phase A operator project folder auto-discover/auto-create
   (Patch 1) works end-to-end against a live tenant: vault
   apply succeeded, idempotence replan returned `noop=5`, and the
   WARN log surfaced the new folder UID exactly as designed.
2. The Phase A KSM empty-inventory shortcut (Patch 2) is correct in
   spirit (it correctly does NOT swallow the rc=1+User(Email):
   prompt case as empty); the operational blocker on this tenant
   was actually subprocess auth routing, fixed by Patch 3
   (commit `15074fb`) which routes
   `secrets-manager app list --format json` through in-process
   Commander.
3. Five additional, independent product gaps (this document) need
   provider patches before the chain runs end-to-end. They are
   orthogonal to the empty-state bootstrap problem and out of scope
   for this subagent.
