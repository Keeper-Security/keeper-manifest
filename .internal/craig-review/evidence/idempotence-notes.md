# Craig-review live-apply — idempotence drift notes

Captured during interleaved apply-then-replan run on 2026-05-14T22:30Z.
Per the orchestrator's refined guard rules, asymmetric drift on
`craig-review`-scoped resources with `delete=0` is logged here and
does NOT block the chain.

## 00-msp-add-craig-review (post-apply re-plan)

- `summary`: `create=0, update=1, delete=0, conflict=0, noop=0`
- UPDATE row: `craig-review` (the MC we just created).
- Drift:
  - Manifest declared `file_plan: STORAGE_100GB`; live MC came up with
    `STORAGE_1TB`.
  - Manifest declared addons:
      connection_manager(25), password_rotation(0),
      privileged_access_manager(25), remote_browser_isolation(25),
      secrets_manager(0)
  - Live MC has additionally:
      enterprise_audit_and_reporting(0),
      enterprise_breach_watch(0),
      keeper_endpoint_privilege_manager(50)
- Interpretation: the MSP tenant's plan template injects default
  storage tier + audit/breach/EPM addons on MC creation regardless of
  the create-call's explicit kwargs. The provider's diff engine flags
  this as `update` because the manifest does not declare the extra
  addons / STORAGE_1TB.
- Risk: NONE for this run. `delete=0`, no cross-MC effect, and the
  rendered "update" is purely descriptive — applying it again would
  re-set `file_plan` and addon list back to manifest-declared values
  (manifest does NOT pass `--allow-delete`, so addon removals would
  still be skipped; the file_plan change would attempt to flip the
  storage tier, which is the legitimate question the operator can
  address by either reconciling the manifest to live, or applying
  with explicit consent).
- Decision: CONTINUE. Do NOT re-apply 00. The MC exists at
  `mc_enterprise_id=329236`; downstream manifests can now scope to it.
- RESOLUTION (2026-05-14T23:02Z): manifest 00 reconciled to live —
  `file_plan: STORAGE_1TB`, addons list extended with
  `enterprise_audit_and_reporting`, `enterprise_breach_watch`,
  `keeper_endpoint_privilege_manager(50)`. Re-plan against live:
  `create=0 update=0 delete=0 noop=1`, exit 0. Idempotence proven.

## 01-bootstrap-craig-admin (post-apply re-plan)

- `summary`: `create=0, update=0, delete=0, conflict=0, noop=1`
- Exit 0. Clean idempotence on first apply — no drift.
- Re-plan reason field: "email match: live tenant already has user
  'demoview@augenblik.eu' (keeper_uid='1414057852665863'); bootstrap is
  a no-op". This is Phase F of the apply path doing
  email-presence reconciliation correctly.

## 05-rotation-and-workflow (failed apply, re-plan)

- `summary`: `create=0, update=1, delete=0` (same as pre-apply plan).
- Confirms the AttributeError cascade was atomic — no partial state
  was written. The provider raised before any Commander mutation
  reached the wire.

## 04-keeper-vault-and-records (resume run 2026-05-14T23:39Z, post-apply re-plan)

- `summary`: `create=0, update=0, delete=0, conflict=0, noop=5`, exit 0.
- Clean idempotence on first apply — five vault records created and
  marker-tagged via the auto-discovered/auto-created operator project
  folder `keeper-manifest` (UID `pil8SYlU73pdHBFl9EqXww`). Replan
  with `KEEPER_DECLARATIVE_FOLDER` pinned to that UID returned five
  noop rows, confirming the marker round-trip works end-to-end.
- This is the first proof that the Phase A folder auto-create patch
  (commit `558c07d`) cleanly handles the empty-state bootstrap case
  on a live tenant.

## 03-keeper-ksm (resume run, failed apply, re-plan)

- `summary`: `create=4, update=0, delete=0, conflict=0, noop=0` —
  identical to pre-apply plan. Re-plan does NOT see the just-created
  orphan KSM app `D2c_kTXw4ml3e7LFbtkp8Q` because the
  ApplicationRecord marker writer crashed before tagging it (see
  `post-patch-blockers.md` §1). Re-applying without cleanup would
  create a duplicate KSM app — captured as ORPHAN, not as an
  idempotence drift to fix.

## 05-rotation-and-workflow (resume run, failed apply, no replan captured)

- Apply still emits `'NoneType' object has no attribute 'subfolders'`
  with the target vault record now live. Diagnosis revised — see
  `post-patch-blockers.md` §3. No live mutation; not re-planned this
  run because the failure mode is now understood as a pure provider
  bug (uid_ref → keeper_uid resolution missing), not cascade.

## 05-keeper-workflow (resume run, failed apply, no replan captured)

- Apply emits `CommandError: Record "rec.craig.demo-rotation-target"
  not found`. Same uid_ref-resolution gap as 05-rotation; see
  `post-patch-blockers.md` §4. No live mutation.

## 06-ai-token-broker (resume run, failed apply, no replan captured)

- Apply emits `rotation apply failed after resource writes: cannot
  apply resources[].users[].rotation_settings: manifest data is
  required to build pam rotation edit argv`. Cross-schema code
  re-use bug — see `post-patch-blockers.md` §5. PARTIAL live
  mutation: orphan KSM app `YHDMNU4vcf2qzMNLjIJ-MA` left behind.

