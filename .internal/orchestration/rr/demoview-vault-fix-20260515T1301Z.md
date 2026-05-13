# RR — Demoview Vault Visibility + PAM Fix (2026-05-15T13:01Z)

**Subagent**: `demoview-vault-fix`
**HEAD at start**: `e992d33`
**HEAD at close**: <pending — set by commit batch>
**Branch**: `chore/initial-drop`

---

## Mission

Operator observed an empty vault when logging in as `demoview@augenblik.eu`
on `keepersecurity.com/vault/#`. CAPSTONE claims 5 demo vault records
exist (UIDs `C3Cw7SLY…` etc.) but they are not visible to demoview.
Decompose into three deliverables:

1. **A** — make 5 demo records visible in demoview's vault.
2. **B** — land `02-pam-environment.yaml` (Rocky SSH + Web UI via PAM)
   by working around the `text_session_recording` upstream-gap.
3. **C** — share PAM resources with demoview.

Constraints:
- Test floor 3628 passes (must not regress).
- No `git add -A` / no `git add .` — explicit paths only.
- No reverting prior subagent commits (`ebf23b9` / `3683fa2` /
  `b82ee0e` / `e992d33`).
- Live apply requires operator-side Commander credentials (Cursor
  IDE subagent cannot read OS-keychain `clone_code`; same constraint
  as `evidence/live-fixitall-FAILED.json`).

## RR-gate findings

- **Latest commit observed**: `e992d33`.
- **My scope's last activity**: `039c8de` (Phase B Rocky-runner Craig
  Demo Terminal added to `02-pam-environment.yaml`); no edits to my
  two target manifests since.
- **Stale assumption corrected**: task description suggests
  `keeper-vault.v1` has `shared_folders:` at top-level; the schema
  actually has neither `shared_folders` nor `folder_uid_ref` — only
  per-record `folder_ref` with cross-family pattern
  `^keeper-vault-sharing:folders:.+$`. The fallback path
  (`keeper-vault-sharing.v1`) is the actual primary path, not the
  fallback.
- **`KEEPER_MANIFEST_TARGET_MC` env**: confirmed not used by any
  provider (`rg -n 'KEEPER_MANIFEST_TARGET_MC' keeper_manifest/` = 0
  hits). The 5 records applied at MSP scope, owned by the operator
  (`msawczyn+msplab@acme-demo.com`) in folder
  `pil8SYlU73pdHBFl9EqXww`. Demoview is in MC craig-review (separate
  enterprise) — cross-enterprise direct shares (`share-record`) are
  the realistic path.
- **`text_session_recording` blocker**: the codebase already has
  `_RBI_UPSTREAM_GAP_OPTION_FIELDS = {'text_session_recording'}` in
  `commander_cli.py:1438` plus
  `_detect_rbi_upstream_gap_capabilities` (line 1768) emitting the
  CONFLICT. The fix is to drop the field from the manifest's
  `pamRemoteBrowser` rows; the schema accepts the field on
  `pamMachine` (and the `_CONNECTION_TUNING_OPTION_KEYS` constant
  proves the writer wires it through there). No code change needed.

**Reorient decision**: PROCEED, with deliverables re-shaped into
"land manifests offline + parked-correct + clear operator runbook".
Live apply gated on operator follow-up.

## Changes shipped

### Manifest edits

**`02-pam-environment.yaml`** (lines 207-238 surrounding):
- Removed `text_session_recording: "on"` from `res.craig.webui-msp`
  (`pamRemoteBrowser` MSP scope) and `res.craig.webui-mc`
  (`pamRemoteBrowser` MC scope).
- Annotated each removal with a referencing comment pointing to the
  `_detect_rbi_upstream_gap_capabilities` function and the CAPSTONE.
- Left `text_session_recording: "on"` intact on `pamMachine` rows
  (correct per the codebase's `_CONNECTION_TUNING_OPTION_KEYS` write
  path).
- Touch zone: 2 lines removed, ~12 lines of comments added. No other
  resources touched.

### Manifest additions

**`08-demoview-sharing.yaml`** (NEW, 138 lines): `keeper-vault-sharing.v1`
manifest with two stacked share paths:

1. **Primary — `share_records[]`**: 5 direct user-by-email record
   shares (one per demo record). Cross-references the 5 record
   uid_refs from `04-keeper-vault-and-records.yaml` via
   `keeper-vault:records:rec.craig.<name>`. Resolves to live Keeper
   UIDs via the planner's cross-family ref resolver.
2. **Parked-but-correct — `shared_folders[] + share_folders[]`**:
   creates `sf.craig.demoview-vault` shared folder, grants demoview
   as grantee with read-only permissions, and places each of the 5
   records into the folder via `share_folders[].kind=record`. The
   `kind=record` placement is V9b-pending per the schema's
   `x-keeper-live-proof.notes`; primary path covers the gap until
   V9b lands.

### Documentation

- **`POST-PATCH-BLOCKERS.md`** (NEW): full deliverable scoreboard,
  live-apply runbook, residual gap analysis (Gap 1 marker-folder, Gap
  2 V9b record-share, Gap 3 keeper-vault target_mc absent, Gap C
  unverified pam-environment provider permissions wiring).
- **`CAPSTONE.md`** (UPDATE): "What is NOT live (and why)" section for
  `02-pam-environment.yaml` flipped to "What landed in the vault-fix
  pass"; "What Craig can do today" section gained "log in as demoview
  and see Rocky SSH + Web UI via PAM" once operator runs the runbook.

### Evidence

```
.internal/craig-review/evidence/
  apply-02-pam-environment-postfix-validate.json     (offline, validate-only, exit 0)
  apply-02-pam-environment-postfix-plan.txt          (mock plan; +15 / 0 conflicts; was 13/2)
  apply-02-pam-environment-postfix-plan.json         (mock plan json — summary { create:15, conflict:0 })
  apply-08-demoview-sharing-postfix-validate.json    (offline, validate-only, exit 0)
  apply-08-demoview-sharing-postfix-plan.txt         (mock plan; +12 / 0 conflicts)
  apply-08-demoview-sharing-postfix-plan.json        (mock plan json — summary { create:12, conflict:0 })
```

Live `--provider commander` plan + apply transcripts + the
`demoview-vault-listing-postfix.txt` verification are documented in
the runbook (operator action; subagent cannot run them).

## Test results

```
3628 passed, 66 skipped, 1 xfailed, 32 warnings in 47.67s
```

Floor held. No code-level changes in this pass.

## Decisions worth flagging to next subagent

1. The `02-pam-environment.yaml` shared-folder `permissions[]`
   wire-through is unverified for `pam-environment.v1` (vs proven for
   `keeper-vault.v1` via `_vault_apply_shared_folder_permissions_update`
   in `vault.py:676`). I deferred adding `demoview` to
   `sf.craig.pam-resources.permissions[]` until either the wire is
   verified or the operator confirms it works post-apply. The
   declarative path is documented in `POST-PATCH-BLOCKERS.md` § "Gap
   C residual" with a 3-step path for a future subagent to add it
   safely.
2. `share_records[]` is the working primary path; the parked
   `share_folders[].kind=record` rows in `08-demoview-sharing.yaml`
   are deliberately left in place so the V9b lifecycle rollout
   doesn't need a manifest edit — just a re-apply.
3. `keeper-vault.v1` lacks a `target_mc:` envelope today
   (`grep KEEPER_MANIFEST_TARGET_MC` = 0 hits). A future subagent
   adding that envelope (similar to `keeper-ksm.v1` Y₁ in
   commit `bdefa01`) would let `04-keeper-vault-and-records.yaml`
   re-apply CREATE the records inside MC craig-review tenant and
   sidestep the cross-enterprise share constraint entirely. Out of
   scope for this pass.

## Operator next steps (handoff)

1. Pin: `export KEEPER_DECLARATIVE_FOLDER=pil8SYlU73pdHBFl9EqXww`
   (or a freshly-created shared-folder UID if Gap 1 surfaces — see
   `POST-PATCH-BLOCKERS.md`).
2. Apply `02-pam-environment.yaml` via Commander provider.
3. Apply `08-demoview-sharing.yaml` via Commander provider.
4. Run `commander share-folder grant -e demoview@augenblik.eu …` to
   close Gap C.
5. Verify by logging in as demoview at `keepersecurity.com/vault/`
   and refreshing — the orientation record + 4 other records + Rocky
   SSH PAM resource + 2 Web UI RBI rows should now appear.
