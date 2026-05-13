# Post-patch blockers — demoview vault visibility + PAM (2026-05-15)

This file captures the residual gaps after the demoview-vault-fix pass. The
patch landed:

1. **`02-pam-environment.yaml`** — `text_session_recording: "on"` removed from
   the two `pamRemoteBrowser` rows (`res.craig.webui-msp`, `res.craig.webui-mc`)
   so the planner no longer surfaces the upstream-gap CONFLICT (matches
   `_RBI_UPSTREAM_GAP_OPTION_FIELDS` detection in `commander_cli.py:1438`).
2. **`08-demoview-sharing.yaml`** — new `keeper-vault-sharing.v1` manifest with
   stacked share paths (`share_records[]` direct + `shared_folders[]` +
   `share_folders[]` parked-but-correct) so demoview's vault sees the 5 demo
   records on next sync_down.

Both manifests `validate` clean; offline plan against the mock provider shows
**+15 / 0 conflicts** for `02` and **+12 / 0 conflicts** for `08`. Live plan +
apply require operator-side Commander credentials (Cursor IDE subagents cannot
read the OS-keychain `clone_code` for the MSP admin login — same constraint as
`evidence/live-fixitall-FAILED.json`).

## Deliverable scoreboard

| ID | Description | Status | Evidence |
|----|-------------|--------|----------|
| **A** — vault records visible to demoview | New `08-demoview-sharing.yaml` (`share_records[]` + parked-but-correct shared-folder grouping) | **Manifest landed offline; live apply gated on operator + marker-folder gap** | `evidence/apply-08-demoview-sharing-postfix-plan.{json,txt}` (12 CREATE / 0 conflict) |
| **B** — Rocky SSH + Web UI via PAM | `02-pam-environment.yaml` upstream-gap blocker resolved by dropping `text_session_recording` from RBI rows | **Manifest landed offline (plan now clean); live apply gated on operator** | `evidence/apply-02-pam-environment-postfix-plan.{json,txt}` (15 CREATE / 0 conflict, was 13/2 conflicts) |
| **C** — share PAM resources with demoview | `keeper-vault-sharing.v1` schema does not cross-reference `pam-environment.v1` shared folders (sharing_ref pattern requires `keeper-vault-sharing:<kind>:<uid_ref>`); `pam-environment.v1.shared_folder_block.permissions[]` is schema-defined but its provider wire-through is unverified | **Deferred to operator follow-up via direct Commander `share-folder -a grant`** | See § "Gap C residual" below |

## Live-apply runbook (operator action required)

The operator runs these commands in a TTY-backed shell with Commander credentials
loaded from the OS keychain. The subagent cannot run them.

```bash
# Pin the operator's project folder so re-applies of family manifests
# remain idempotent.
export KEEPER_DECLARATIVE_FOLDER=pil8SYlU73pdHBFl9EqXww

# 1) PAM environment — should now apply cleanly (no RBI conflicts).
python3 -m keeper_manifest --provider commander plan \
  .internal/craig-review/manifests/02-pam-environment.yaml | tee \
  .internal/craig-review/evidence/apply-02-pam-environment-postfix-plan-live.txt

python3 -m keeper_manifest --provider commander apply \
  .internal/craig-review/manifests/02-pam-environment.yaml --auto-approve | tee \
  .internal/craig-review/evidence/apply-02-pam-environment-postfix-apply.txt

# 2) Demoview share — apply the share_records[] rows. The
#    shared_folders[]/share_folders[] kind=record block is parked-but-correct
#    pending V9b record-share lifecycle (sharing.py _sharing_apply_record_share
#    is wired; folder-record placement may still surface CapabilityError).
python3 -m keeper_manifest --provider commander plan \
  .internal/craig-review/manifests/08-demoview-sharing.yaml | tee \
  .internal/craig-review/evidence/apply-08-demoview-sharing-postfix-plan-live.txt

python3 -m keeper_manifest --provider commander apply \
  .internal/craig-review/manifests/08-demoview-sharing.yaml --auto-approve | tee \
  .internal/craig-review/evidence/apply-08-demoview-sharing-postfix-apply.txt

# 3) Gap C — share PAM resources shared folder with demoview after 02 lands.
#    Look up the live shared_folder_uid from the apply transcript or via
#    `commander share-folder list`.
SF_UID="<UID of sf.craig.pam-resources from step 1 transcript>"
python3 -m keepercommander.commands share-folder grant \
  -e demoview@augenblik.eu --manage-records=on --manage-users=off \
  -f "$SF_UID" | tee \
  .internal/craig-review/evidence/share-pam-resources-to-demoview.txt

# 4) demoview verification — log in as demoview (or use Commander
#    sync_down with the demoview user record loaded via KSM helper) and
#    confirm at least the orientation record (rec.craig.demo-readme)
#    appears in the listing.
python3 -m keepercommander.commands record list --format json \
  > .internal/craig-review/evidence/demoview-vault-listing-postfix.txt
```

## Gap C residual — sharing the PAM shared folder with demoview

`pam-environment.v1` defines `shared_folders.{users,resources}` as
`shared_folder_block` objects whose `permissions[]` array accepts
`{name, manage_users, manage_records, can_edit, can_share}` rows. The
`name` field is the user email or team name in Keeper Commander naming.
The schema accepts the addition; provider wiring through the
`pam_core.py` apply path was not exercised in this pass and the apply
chain has never landed end-to-end against the lab tenant, so we did not
add `permissions:` to the `02-pam-environment.yaml` shared_folder blocks
in this commit. Once `02` applies cleanly the operator can grant
demoview directly via the Commander CLI step (3) above; total cost is one
extra command and no manifest re-author.

If/when a follow-up subagent wants to make this declarative-by-default,
the safe path is:

1. Confirm `pam_core.py`'s `_ensure_shared_folder_exists` chain calls
   into `_vault_apply_shared_folder_permissions_update` (or equivalent
   share-folder-grant primitive) when the manifest declares
   `shared_folders.resources.permissions[]`.
2. If the wire is missing, add it with a TDD pair (mock + provider) and
   ship the wire fix in a separate commit BEFORE adding the
   `permissions:` block to `02-pam-environment.yaml`.
3. Add the demoview row:

   ```yaml
   shared_folders:
     resources:
       uid_ref: sf.craig.pam-resources
       manage_users: true
       manage_records: true
       can_edit: true
       can_share: true
       permissions:
         - name: demoview@augenblik.eu
           manage_users: false
           manage_records: false
           can_edit: false
           can_share: false
   ```

## Known upstream gaps still open

### Gap 1 — `keeper-vault-sharing.v1` apply requires marker shared-folder UID

Same upstream gap previously documented in
`.internal/environments/DEMOVIEW-BLOCKER.md` Gap 1. The provider's
`_apply_sharing_plan` (`sharing.py:73-86`) writes sidecar metadata
records into a pre-provisioned shared folder. The apply will reject
with:

```
provider error: keeper-vault-sharing apply requires a marker shared folder uid.
Next: pass --folder-uid or set KEEPER_DECLARATIVE_FOLDER
```

**Mitigation**: the runbook above sets `KEEPER_DECLARATIVE_FOLDER=pil8SYlU73pdHBFl9EqXww`
(the operator's project folder, which is a regular folder, not a shared
folder). If the apply path requires a *shared* folder UID specifically
(not a regular folder), the operator runs:

```bash
python3 -m keepercommander.commands shared-folder add \
  --name "keeper-manifest-marker-craig-review"
# capture the UID from stdout, then re-export
export KEEPER_DECLARATIVE_FOLDER=<new shared-folder UID>
```

### Gap 2 — `share_folders[].kind=record` (V9b)

The `share_folders[]` rows with `kind=record` in `08-demoview-sharing.yaml`
are V9b-pending per `keeper-vault-sharing.v1.schema.json#x-keeper-live-proof`.
Validate + plan succeed offline; apply may surface CapabilityError on
those rows. The `share_records[]` block above them uses the V9a-live
`_sharing_apply_record_share` writer and is the working primary path
until V9b lands.

### Gap 3 — keeper-vault.v1 `target_mc` envelope absent

Confirmed by `rg -n 'KEEPER_MANIFEST_TARGET_MC' keeper_manifest/`: zero
hits. The keeper-vault.v1 provider does not honor a target_mc
envelope, so the 5 records applied by `04-keeper-vault-and-records.yaml`
landed in MSP scope (operator's vault, folder
`pil8SYlU73pdHBFl9EqXww`), not in MC craig-review tenant. This is why
demoview's vault is empty despite the records existing.

This is **NOT** a blocker for the demoview-fix path — `share-record`
works cross-enterprise per Keeper's record-sharing API. But the
declarative path via `target_mc` is a future enhancement that would
make the demo cleaner.

## What changes between this state and the operator's next refresh

1. After step 1 (apply `02`): the gateway, 5 PAM resources
   (4 pamMachine + 1 pamDatabase + 2 pamRemoteBrowser including the
   Craig Demo Terminal at `127.0.0.1:22` and the 2 RBI Web UI rows),
   and 6 pamUser rows land. Plus `sf.craig.pam-users` and
   `sf.craig.pam-resources` shared folders. The `Rocky SSH PAM
   resource` and `Web UI RBI resources` requested by the operator
   exist after this step.
2. After step 2 (apply `08`): 5 record-share rows attach demoview to
   each demo record. demoview's next sync_down surfaces the records in
   their personal vault.
3. After step 3 (Commander `share-folder grant`): demoview is added to
   `sf.craig.pam-resources`, so the gateway, PAM resources, and RBI
   rows appear in their sidebar.
4. After step 4 (verification): the recorded transcript proves at
   least `rec.craig.demo-readme` is visible to demoview.

## Test suite + hygiene

- **3628 passed**, 66 skipped, 1 xfailed (no regressions; floor held
  per task constraint).
- L076 hygiene: only the 4 listed paths (`02-pam-environment.yaml`,
  `08-demoview-sharing.yaml`, evidence files, this doc, the RR doc,
  `CAPSTONE.md`) were staged — no inadvertent files.
- No code-level changes in this pass; all schema/provider wires were
  already in place. The blocker was a manifest-side declaration that
  made the planner refuse on a known upstream gap.
