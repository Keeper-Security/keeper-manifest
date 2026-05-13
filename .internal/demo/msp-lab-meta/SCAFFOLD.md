# SCAFFOLD — `demo/msp-lab/`

Multi-tenant MSP lab demo. Provisions 5 managed companies on the Keeper MSP lab
tenant, each with a family-specific manifest set. Mirrors a real MSP customer
engagement shape.

## Status snapshot — 2026-05-14 ~13:45 UTC+1

- **5 MCs provisioned** in tenant — `00-msp-environment.yaml` applied
  2026-05-14T10:13Z; re-plan post-R2 patches green (5×noop). True idempotency
  proven.
- **5 MC admin invitations sent** (Phase D / `01-mc-admin-users/*.yaml`) —
  emitted 2026-05-14T11:23-11:31Z (acme-corp via 11:31Z retry after the L063
  TOTP race). **All 5 admin users are in `status: invited`**, gated on the
  operator's 5 invite-accept clicks at
  `msawczyn+{acme-corp,acme-pam,acme-policy,acme-msp-child,acme-agents}-admin@augenblik.eu`.
- **5 Phase D-post role-attach manifests authored** (`02-mc-admin-roles/*.yaml`)
  — Option 3 (`external: true`) shape; validate 5/5 exit 0; mock-plan 5/5 exit
  2 with **zero CREATE for `enterprise_role` or `enterprise_node`**; live plan
  5/5 exit 2 via `with-msp-auth.sh`. Pre-Phase-F the live plan emitted 1
  false-CREATE per MC for the user row; post-Phase-F that resolves to a real
  UPDATE keyed on `keeper_uid` via email match (single MC re-planned;
  cohort-wide re-plan flagged for next dispatch).
- **L063 codified in source** — `KsmLoginHelper.keeper_login` wraps a single
  bounded retry on `KeeperApiError: two_factor_code_invalid` / `Two-Factor
  code`, sleeping `(30 - now() % 30) + 2` s into the next TOTP rotation
  window. Walks `__cause__`/`__context__` for the `CapabilityError` unwrap.
  Full suite 2863 passed (+8); ruff clean.
- **Single remaining blocker:** operator clicks 5 invite-accept emails. 0/5
  done as of this snapshot. Until then, Phase D-post live apply silent-no-ops
  the role attach (Commander rejects role binding to pending-invite users —
  DESIGN.md §3).

## Phase status table

| Phase | Status | 1-line | Canonical evidence |
|---|---|---|---|
| **C1** — MSP env true idempotency (R2 drift patches) | **DONE** | 5/5 noop on `00-*` re-plan; `file_plan` slug normalisation + plan-tier auto-bundle subset + `mc_enterprise_id` read-only filter | `evidence/08-commander-replan-clean-2026-05-14.json` |
| **C2** — `target_mc` framing wired in apply | **DONE** | `_with_mc_context` SwitchToMc/SwitchToMsp wrap in `enterprise.py:609-617` | `evidence/15-phase-d-replan-summary-2026-05-14.md` |
| **C3** — `enterprise_user` CREATE + UPDATE wires | **DONE** | invite + post-acceptance role attach paths; tests green | `tests/test_enterprise_user_apply.py` (`test_update_user_adds_roles_from_diff`) |
| **D-pre** — 5 invite manifests authored + validate + mock-plan + live-plan | **DONE** | 5/5 plans exit 2, single CREATE row, byte-identical 8-row MSP-parent skip set | `evidence/15-phase-d-replan-summary-2026-05-14.md` |
| **D-plan** — Phase D plan-only re-run (post auth-routing fix) | **DONE** | 5/5 green; auth-routing gap closed (in-process `_run_enterprise_info_in_process`) | `evidence/15-phase-d-replan-summary-2026-05-14.md` |
| **D-apply** — Phase D live apply (5 invites issued) | **DONE** | 5/5 invitation emails sent (4 + 1 retry on acme-corp after TOTP race) | `evidence/17-phase-d-apply-summary-2026-05-14.md` |
| **E-framing** — plan-time `discover_enterprise()` wrapped in `_with_mc_context` | **DONE** | `_PamCoreMixin.discover_enterprise_for_target_mc(target_mc, …)`; live smoke 8→0 MSP-parent skip rows; 2904 tests passing | `evidence/19-framing-fix-note-2026-05-14.md` |
| **Option-3** — `external: true` adoption marker on role + node | **DONE** | schema + loader + graph + diff + apply; NOOP-not-CREATE for external desired rows; +13 tests, suite 2917 passed | `evidence/23-external-marker-summary-2026-05-14.md` |
| **D-post-manifests** — 5× `02-mc-admin-roles/<mc>.yaml` authored | **DONE** | 5 files × 40 lines; validate 5/5 exit 0; mock-plan 5/5 with 0 CREATE for role/node; live plan 5/5 exit 2 | `evidence/25-mc-admin-roles-authoring-summary-2026-05-14.md` |
| **Phase-F** — `enterprise_user` email-as-secondary-key match | **DONE** | diff engine: primary `uid_ref` then secondary email; CONFLICT on identity ambiguity; consumed-tenant-row tracking; +7 tests, suite 2932 passed | `evidence/26-phase-f-identity-resolution-summary-2026-05-14.md` |
| **L063-source** — `KsmLoginHelper` auto-retry on TOTP rotation race | **DONE** | one bounded retry, sleeps to next rotation window; walks `__cause__`/`__context__`; +8 tests, suite 2863 passed | `evidence/27-ksm-totp-autoretry-summary-2026-05-14.md` |
| **operator-gate** — 5 invite-accept clicks | **PENDING-OPERATOR** | 0/5 done; emails sit at `msawczyn+<mc-slug>-admin@augenblik.eu` | (operator inbox) |
| **D-post-apply** — `02-mc-admin-roles/*` live apply | **PENDING-OPERATOR** | 5/5 plans green; apply blocks on operator-gate above | `evidence/24-commander-plan-<slug>-roles-2026-05-14.json` (5×) |
| **Scraper TLS** — keeper_public_scrape TLS pin refresh | **DEFERRED** | non-blocking for this lab | `~/.cursor-daybook-sync/JOURNAL.md` (Stream 4) |

## Layout

```text
demo/msp-lab/
├── SCAFFOLD.md                         # this file
├── design/
│   └── DESIGN.md                       # full design (Phase A recon + Phase B/C TDD + Phase D/E plans)
├── manifests/
│   ├── 00-msp-environment.yaml         # 5-MC provisioning (msp-environment.v1) — APPLIED 2026-05-14T10:13Z
│   ├── 01-mc-admin-users/              # Phase D — 5× per-MC invite manifest (keeper-enterprise.v1 + target_mc)
│   │   ├── acme-corp.yaml              # APPLIED — invite sent 11:31Z (retry)
│   │   ├── acme-pam.yaml               # APPLIED — invite sent 11:26Z
│   │   ├── acme-policy.yaml            # APPLIED — invite sent 11:25Z
│   │   ├── acme-msp-child.yaml         # APPLIED — invite sent 11:23Z
│   │   └── acme-agents.yaml            # APPLIED — invite sent 11:24Z
│   ├── 02-mc-admin-roles/              # Phase D-post — 5× per-MC role-attach (AUTHORED via Option 3 external: true)
│   │   ├── acme-corp.yaml              # plan green; live apply pending operator invite-accept
│   │   ├── acme-pam.yaml               # plan green; live apply pending operator invite-accept
│   │   ├── acme-policy.yaml            # plan green; live apply pending operator invite-accept
│   │   ├── acme-msp-child.yaml         # plan green; live apply pending operator invite-accept
│   │   └── acme-agents.yaml            # plan green; live apply pending operator invite-accept
│   ├── 04-mc-test-users/               # Subagent-X dogfooding matrix — 5× per-MC test-user bootstraps (msp-target-admin-bootstrap.v1; non-admin re-use, see gap-C)
│   │   ├── acme-corp.yaml              # 2 personas: corp-power-user + corp-end-user
│   │   ├── acme-pam.yaml               # 2 personas: pam-operator + pam-rotator
│   │   ├── acme-policy.yaml            # 2 personas: policy-enforcer + policy-end-user
│   │   ├── acme-msp-child.yaml         # 2 personas: child-admin + child-user
│   │   └── acme-agents.yaml            # 2 personas: agent-bot + agent-rotator
│   ├── 05-mc-test-user-roles/          # Subagent-X dogfooding matrix — 5× per-MC role attach (keeper-enterprise.v1 + external: true; Phase F email-match)
│   │   ├── acme-corp.yaml              # corp-power-user → Keeper Administrator
│   │   ├── acme-pam.yaml               # pam-operator → Keeper Administrator (Privileged Manager deferred — gap-F)
│   │   ├── acme-policy.yaml            # policy-enforcer → Keeper Administrator (Compliance Officer deferred — gap-F)
│   │   ├── acme-msp-child.yaml         # child-admin → Keeper Administrator
│   │   └── acme-agents.yaml            # users: [] — both personas non-admin; only external-marker NOOPs
│   ├── 06-mc-test-ksm-apps/            # Subagent-X dogfooding matrix — 5× per-MC KSM apps + OTATs (keeper-ksm.v1; gap-A blocks MC-scope envelope, gap-B blocks OTAT live apply)
│   │   ├── acme-corp.yaml              # 2 apps + 2 OTATs (corp-power, corp-end)
│   │   ├── acme-pam.yaml               # 2 apps + 2 OTATs (pam-operator, pam-rotator)
│   │   ├── acme-policy.yaml            # 2 apps + 2 OTATs (policy-enforcer, policy-end-user)
│   │   ├── acme-msp-child.yaml         # 2 apps + 2 OTATs (child-admin, child-user)
│   │   └── acme-agents.yaml            # 2 apps + 2 OTATs (agent-bot, agent-rotator)
│   └── 99-teardown.yaml                # Phase E — destructive teardown stub (operator-gated; --allow-delete CLI flag)
├── scripts/
│   └── with-msp-auth.sh                # KsmLoginHelper env-var wrapper (KEEPER_MANIFEST_LOGIN_HELPER=ksm)
└── evidence/                           # apply + plan + diagnostic logs (see evidence/INDEX.md for the full per-file map)
```

## MC inventory (live tenant — 2026-05-14)

| Slug | Display name | mc_enterprise_id (`target_mc`) | Plan / seats | Admin email | Admin keeper_uid | Admin status |
|---|---|---|---|---|---|---|
| `acme-corp` | "Acme Corp" | **329108** | enterprisePlus / 25 | `msawczyn+acme-corp-admin@augenblik.eu` | `user.1413508096851974` | `invited` |
| `acme-pam` | "Acme PAM" | **329110** | businessPlus / 10 | `msawczyn+acme-pam-admin@augenblik.eu` | `user.1413516686786566` | `invited` |
| `acme-policy` | "Acme Policy" | **329111** | enterprisePlus / 10 | `msawczyn+acme-policy-admin@augenblik.eu` | `user.1413520981753862` | `invited` |
| `acme-msp-child` | "Acme MSP Child" | **329109** | business / 5 | `msawczyn+acme-msp-child-admin@augenblik.eu` | `user.1413512391819270` | `invited` |
| `acme-agents` | "Acme Agents" | **329107** | enterprisePlus / 5 | `msawczyn+acme-agents-admin@augenblik.eu` | `user.1413503801884678` | `invited` |

Admin `keeper_uid`s are the Commander-synthetic `user.<keeper_uid>` strings
observed in the SKIP-row `before.uid_ref` of the `24-commander-plan-<slug>-roles-2026-05-14.json`
files. They are recorded here so the Phase F email-match path's expected
`keeper_uid` resolution is verifiable from this doc alone.

Three pre-existing tenant MCs (NOT in any manifest; marked `noop`/`skip` by
plan & apply, untouched by teardown):

- SDK-Test-MC (327071)
- agent-collab-test-source-persistent (328526)
- agent-collab-test-target-persistent (328527)

## The 5 MCs — demo angles

| MC | Demo scenario | Rocky F2 attach |
|---|---|---|
| `acme-corp` | Baseline enterprise — vault, sharing, KSM, enterprise (users/roles/teams) | No (lab-dashboard webhook only) |
| `acme-pam` | PAM showcase — Linux SSH + MySQL + Postgres + LDAP + RBI, all on `ec2-user_gateway-net` | Yes (gateway + 4 targets + RBI portal) |
| `acme-policy` | Compliance + policy + reporting baseline | LDAP shared with `acme-corp` |
| `acme-msp-child` | Nested-MSP scenario — this MC receives its own `msp-environment.v1` manifest | No |
| `acme-agents` | Agentic / NHI baseline — KSM + SPIFFE only (most agent families are roadmap-tracking) | No |

## Family-to-MC matrix

Recon §4 (full 51-family map) lives at `/tmp/demo-recon-2026-05-14.md`. The
Atlassian-revised demo-eligible set:

| Family | Tag | Goes into |
|---|---|---|
| `keeper-vault.v1` | closing-live-evidence-needed | acme-corp, acme-msp-child, acme-agents |
| `keeper-vault-sharing.v1` | closing-live-evidence-needed | acme-corp |
| `keeper-ksm.v1` | closing-ksm-wiring-needed | acme-corp, acme-agents |
| `keeper-enterprise.v1` | **closing-live-evidence-needed** (CREATE done 2026-05-14; UPDATE plan-side closed via Phase F; live UPDATE pending operator-gate) | acme-corp, acme-policy, all 5 (admin invites Phase D done; admin role attach plans green) |
| `pam-environment.v1` | supported-verified (per CAPABILITY_STATUS) | acme-pam |
| `keeper-tunnel.v1` | closing-ksm-wiring-needed | acme-pam (Keeper Tunnel IS GA upstream — confirmed via Confluence pages 3012263987, 3508830468, 3161980995) |
| `msp-environment.v1` | **supported-verified** (5/5 noop on 00-* re-plan post R2 patches; 5 MCs created live 2026-05-14T10:13Z) | (parent + nested into acme-msp-child) |
| `compliance-bundle.v1` | closing-live-evidence-needed | acme-policy |
| `spiffe-binding.v1` | closing-live-evidence-needed | acme-agents |

Roadmap-tracking stubs (declared in the per-MC trees as evidence-of-design,
NOT applied) — see DESIGN.md / CAPABILITY_STATUS for the long list.

## Provisioned MCs — extended view (2026-05-14T10:13Z apply + post-Phase-D state)

| MC | enterprise_id | plan | seats | manifest addons | plan-tier auto-bundled (added by Commander) | actual file_plan | invite status (UTC) | role attach status |
|---|---|---|---|---|---|---|---|---|
| acme-agents | **329107** | enterprisePlus | 5 | breach_watch, PAM(5), SM | enterprise_audit_and_reporting | 1TB | `pending-accept` (sent 11:24Z) | `authored-pending-acceptance` |
| acme-corp | **329108** | enterprisePlus | 25 | compliance, breach_watch, SM | enterprise_audit_and_reporting | 1TB | `pending-accept` (sent 11:31Z, retry) | `authored-pending-acceptance` |
| acme-msp-child | **329109** | business | 5 | SM | (none) | 1TB | `pending-accept` (sent 11:23Z) | `authored-pending-acceptance` |
| acme-pam | **329110** | businessPlus | 10 | KCM(10), rotation, PAM(10), RBI(0→10), SM | enterprise_audit_and_reporting, breach_watch, KEPM(20) | 1TB | `pending-accept` (sent 11:26Z) | `authored-pending-acceptance` |
| acme-policy | **329111** | enterprisePlus | 10 | compliance, audit_reporting, SM | (none — already declared) | 1TB | `pending-accept` (sent 11:25Z) | `authored-pending-acceptance` |

Invite-status enum:
- `not-sent` — manifest authored, plan green, apply not yet executed.
- `sent` — apply exit=0, Commander emitted invitation email, no operator action.
- `pending-accept` — invite emitted; operator has not clicked. Role attach silent-no-ops here (DESIGN.md §3).
- `accepted` — operator clicked link + set master password. Role attach (Phase D-post) becomes meaningful.

Role-attach-status enum:
- `not-authored` — `02-*.yaml` does not exist on disk.
- `authored-pending-acceptance` — current state: manifest on disk, mock-plan green, live plan green; live apply gated on operator invite-accept.
- `applied` — Phase D-post live apply complete; admin user has Keeper Administrator role.

## Idempotency drift — RESOLVED via R2 patches landed 2026-05-14

The original 2026-05-14T10:14Z re-plan reported 5 × `update` (not `noop`).
Three drift sources were identified and closed:

1. **`file_plan` slug-vs-display mismatch.** Manifest declared `STORAGE_100GB`;
   tenant returned `1TB`. Resolved: read-back path normalises `"1TB"` → slug
   `"STORAGE_1TB"` via `MSP_FILE_PLANS`, AND the manifest now declares
   `STORAGE_1TB` consistently.
2. **Plan-tier auto-bundled addons.** Commander auto-adds plan-tier defaults
   (e.g. `enterprise_audit_and_reporting` for enterprisePlus). Resolved:
   addons use **manifest-subset semantics** — read-back `extra` addons are
   tolerated; only addons explicitly removed from the manifest produce a
   `remove_addon` kwarg.
3. **`mc_enterprise_id` read-only attribute.** Resolved: diff engine excludes
   `mc_enterprise_id` from the compare path.

**Verification:** post-R2 re-plan against the live tenant produces `5 × noop`
for `00-msp-environment.yaml`. Re-applying `00-msp-environment.yaml` is now
safe. This promotes `msp-environment.v1` from `closing-live-evidence-needed`
to **`supported-verified`**.

### Historical reconciliation-path table (institutional memory)

| Path | What | Outcome | Status |
|---|---|---|---|
| R1 — Pad manifest to tenant reality | Add auto-bundled addons; `STORAGE_100GB` → `STORAGE_1TB` | Re-apply becomes noop; hides the diff-engine bug. | NOT taken |
| R2 — Fix the diff engine | Patch `_msp_update_command_kwargs` / read-back to normalize slugs + treat auto-bundles as read-only + drop `mc_enterprise_id` | Real fix; clean re-plan. | **TAKEN — landed 2026-05-14** |
| R3 — Don't re-apply | Treat `00-*` as "apply once" | Loses idempotency claim. | Superseded by R2 |

## Drift posture summary (3-dimensional)

The lab proves idempotency along three orthogonal dimensions, each with its
own evidence anchor. A clean re-plan must score noop / NOOP / managed across
all three to be considered "true idempotent":

1. **`file_plan` slug normalisation** (R2) — manifest `STORAGE_1TB` ↔ tenant
   display `"1TB"`; the diff engine round-trips through `MSP_FILE_PLANS` so
   slug-vs-display differences never surface as drift. Evidence:
   `evidence/08-commander-replan-clean-2026-05-14.json` (5×noop).
2. **Addon manifest-subset semantics** (R2) — plan-tier auto-bundled addons
   read back as `extra`-on-tenant rather than `extra`-on-manifest; only
   explicit manifest deletions produce mutation kwargs. Same evidence.
3. **`target_mc` framing across plan and apply** (Phase C2/C3 + Phase E) —
   apply path wraps `EnterpriseUserCommand` in `_with_mc_context`; plan path
   wraps `discover_enterprise()` in `discover_enterprise_for_target_mc`. The
   8-row MSP-parent skip leakage observed pre-Phase-E (`18-…-postapply-…json`)
   reduces to 0 post-Phase-E (`19-…-post-framing-fix-…json`). Evidence:
   `evidence/19-framing-fix-note-2026-05-14.md`.

Phase F adds a fourth, narrower dimension scoped to `enterprise_user` only:
identity resolution by email-as-secondary-key, so the manifest's symbolic
`<mc>-admin` uid_ref can match the tenant's synthetic `user.<keeper_uid>`
without producing a false-CREATE. Evidence:
`evidence/26-phase-f-identity-resolution-summary-2026-05-14.md`.

## Per-MC operation pattern — `target_mc` framing (Phase C2/C3 + Phase E)

Path **(a)** from the original design question is fully wired:

- `keeper-enterprise.v1` accepts a top-level `target_mc:` field (numeric
  `mc_enterprise_id` or MC name).
- `apply_enterprise_plan` wraps the entire enterprise apply in
  `_with_mc_context(target_mc, …)` (`enterprise.py:609-617`), which issues
  `SwitchToMcCommand` → executes the wrapped commands in MC scope →
  restores via `SwitchToMspCommand` even on exception.
- Plan-time `discover_enterprise()` is wrapped via
  `_PamCoreMixin.discover_enterprise_for_target_mc(target_mc, …)`. The first
  MC switch in a fresh `KsmLoginHelper` session is robust because
  `_with_mc_context` defensively warms `params.enterprise` via
  `api.query_enterprise(msp_params)` from cold (no `NoneType` subscriptable).
- Diff engine matches `enterprise_user` rows on `uid_ref` first, then
  `email` (case-insensitive). Ambiguous matches produce `CONFLICT`, not a
  silent merge.

Live evidence: 5 invitation emails verified the apply wire 2026-05-14T11:23-11:31Z;
live smoke acme-corp confirms 8→0 MSP-parent skip rows post-Phase-E; live
smoke acme-corp post-Phase-F confirms the user-row CREATE→UPDATE shape change.

## Operations cookbook (operator-facing)

Quick recipes for the common lab operations. All use `with-msp-auth.sh` to
inject MSP-admin creds via `KsmLoginHelper`. Substitute `<mc-slug>` ∈
`{acme-corp, acme-pam, acme-policy, acme-msp-child, acme-agents}`.

### Plan a single MC's `02-*` role-attach manifest against live commander

```bash
demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main \
    --provider commander plan demo/msp-lab/manifests/02-mc-admin-roles/<mc-slug>.yaml --json
```

Expected (post-Phase-F, pre-operator-accept): exit 2 (`EXIT_CHANGES`),
summary `{"create":0,"update":1,"delete":0,"conflict":0,"noop":2}`, the
`UPDATE` row keyed on the tenant's `keeper_uid` (`user.<id>`), the 2 NOOPs
on the external role + node rows with reason
`"external: tenant-pre-existing object adopted by reference"`.

Pre-Phase-F the same command emitted `summary.create=1` for the user with a
SKIP for the live `user.<keeper_uid>` row — the documented false-CREATE
identity-resolution gap that Phase F closed. Pre-Phase-F evidence:
`evidence/24-commander-plan-<slug>-roles-2026-05-14.json`. Post-Phase-F
evidence (acme-corp only so far): `evidence/26-commander-plan-acme-corp-roles-post-phase-f-2026-05-14.json`.

### Re-plan a single MC's `01-*` invite manifest (sanity / pre-apply)

```bash
demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main \
    --provider commander plan demo/msp-lab/manifests/01-mc-admin-users/<mc-slug>.yaml --json
```

Expected post-Phase-D-apply + post-Phase-E + post-Phase-F: exit 2 with a
real `UPDATE` row keyed on the tenant's `keeper_uid` reflecting any
post-invite-accept drift; pre-Phase-F the same shape emitted a false-CREATE.

### Apply a single MC's `02-*` role attach (operator-gated)

**Pre-condition:** operator has accepted that MC's invite and set the master
password. Until then this apply silent-no-ops (Commander rejects role
binding to pending-invite users — DESIGN.md §3).

```bash
demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main \
    --provider commander apply demo/msp-lab/manifests/02-mc-admin-roles/<mc-slug>.yaml \
    --auto-approve \
    > .internal/evidence/msp-lab/<NN>-commander-apply-<mc-slug>-roles-2026-05-14.stdout \
    2> .internal/evidence/msp-lab/<NN>-commander-apply-<mc-slug>-roles-2026-05-14.err
```

Apply path issues `enterprise-user --add-role "Keeper Administrator" --email <addr>`
inside MC scope via `_with_mc_context`. Post-apply re-plan: expect a clean
NOOP / managed shape modulo any unmanaged-tenant SKIPs.

### Invite a new admin into an existing MC (full Phase D loop)

1. Author `demo/msp-lab/manifests/01-mc-admin-users/<mc-slug>.yaml` mirroring
   an existing file (one user, `target_mc:` set, `name:` optional,
   `node_uid_ref:` omitted defaults to MC root).
2. `validate` → exit 0.
3. `mock-plan` → exit 2, `{"create":1,…}`.
4. `live-plan` → see "Re-plan a single MC's invite manifest".
5. `live-apply` → swap `plan` → `apply --auto-approve`. Capture stdout/err
   to `.internal/evidence/msp-lab/`.
6. Operator checks `msawczyn+<mc-slug>-admin@augenblik.eu` inbox, clicks
   link, sets master password.

### Parallel MC provisioning (Phase 1, 2026-05-14 — subagent W)

Closes the implicit per-MC serialization in the single-Commander-session
model by spawning N independent CLI invocations, one per MC, each with
its own MSP-admin login. Use for bulk plans across the cohort. Driver:
`demo/msp-lab/scripts/parallel-mc-apply.sh` (defaults `--verb plan`,
`-j 5`, manifest dir `demo/msp-lab/manifests/01-mc-admin-bootstraps`).
Pilot evidence rows 100-109 (`evidence/INDEX.md` § W parallel MC
provisioning pilot). Pilot-observed concurrency ceiling on this tenant:
`-j 2` clean; `-j 3+` hits Keeper-side `two_factor_code_invalid` on the
shared MSP-admin TOTP. Phase 2 (per-MC local-admin parallel — each
subprocess has its own TOTP secret, no SwitchToMc) is **designed
only**; ships once G4-retry lands. Full rationale + diagrams + risk
tables: [`docs/msp/parallel-mc-provisioning.md`](../../docs/msp/parallel-mc-provisioning.md).

```bash
demo/msp-lab/scripts/parallel-mc-apply.sh --verb plan -j 2 acme-corp acme-pam
demo/msp-lab/scripts/parallel-mc-apply.sh --dry-run --verb apply acme-corp acme-pam
```

### Tear down the lab (destructive)

`99-teardown.yaml` declares `managed_companies: []`. Diff computes 5 DELETEs
against the populated tenant. Apply requires the `--allow-delete` CLI flag
(`additionalProperties: false` on the schema; no manifest-level
`allow_delete` field).

```bash
# Mandatory pre-apply
demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main \
    --provider commander plan demo/msp-lab/manifests/99-teardown.yaml --json

# Apply (DESTRUCTIVE — only after explicit operator confirmation)
demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main \
    --provider commander apply demo/msp-lab/manifests/99-teardown.yaml \
    --allow-delete --auto-approve --json
```

The 3 pre-existing tenant MCs are NOT touched — they appear as `skip` rows.

### Diagnose: false-CREATE on `enterprise_user` (pre-Phase-F signature)

Symptom: live plan of an `02-*.yaml` manifest emits
`summary.create=1` for the user row even though the live admin user is in
the SKIP set as `user.<keeper_uid>`.

Cause: diff engine matched on `uid_ref` only; manifest's symbolic
`<mc>-admin` did not match Commander's synthetic `user.<keeper_uid>`.

Resolution: **closed by Phase F** (`evidence/26-phase-f-identity-resolution-summary-2026-05-14.md`).
The diff engine now matches users by `uid_ref` first, then by `email`
(case-insensitive, whitespace-stripped). If the false-CREATE shape persists
on a particular MC, confirm `keeper_manifest/core/enterprise_diff.py` has
the Phase F changes (`_index_users_by_email` + `matched_live_keys`); regen
the 26-* re-plan evidence for that MC.

### Diagnose: TOTP race on sequential applies (pre-L063-source-fix signature)

Symptom: `KeeperApiError: two_factor_code_invalid` / `The Two-Factor code
provided is invalid` mid-loop, exit 5 (`CapabilityError`).

Cause: KSM-backed TOTP read at the rotation boundary expires in-flight
before Commander validates it.

Resolution: **codified in source** (`evidence/27-ksm-totp-autoretry-summary-2026-05-14.md`).
`KsmLoginHelper.keeper_login` extracts `_do_login` and wraps it with a
single bounded retry that sleeps `(30 - now() % 30) + 2` s into the next
rotation window. Walks `__cause__`/`__context__` so the production-path
`CapabilityError`-wrap is detected. Look for the INFO log line
`Retrying login after TOTP rotation race (waited %ds)` on the next
sequential apply — a first-in-the-wild sighting closes the loop on
L063 §codify item 2.

### Diagnose: external-marker NOOP

Symptom: live plan of an `02-*.yaml` manifest shows
`kind: noop` rows on the role + node entries with reason
`"external: tenant-pre-existing object adopted by reference"`.

Cause: **expected behaviour** (Option 3, landed 2026-05-14). The
`external: true` marker on `roles[]` / `nodes[]` declares "this object
already exists in the target tenant — the manifest only NAMES it for
reference, not for creation". Diff emits NOOP-not-CREATE, apply path
short-circuits to an `action="adopt"` outcome.

Confirm: payload normalisation strips the `external` field from the diff
input so a desired-side `False` never produces a spurious UPDATE against a
live snapshot with no `external` key. Evidence:
`evidence/23-external-marker-summary-2026-05-14.md`.

## Operational gotchas (curated summary)

- **L063 — KSM-backed TOTP rotation race.** **CODIFIED IN SOURCE
  2026-05-14** (`KsmLoginHelper._do_login` + retry envelope). Pre-fix
  signature: `KeeperApiError: two_factor_code_invalid`. Manual mitigation
  (sleep 30s + retry) is still valid but should be unnecessary going
  forward. Evidence: `evidence/27-ksm-totp-autoretry-summary-2026-05-14.md`.
- **Phase E framing-gap.** **CLOSED 2026-05-14T12:54Z.** Plan-time
  `discover_enterprise()` now respects `manifest.target_mc` via
  `_PamCoreMixin.discover_enterprise_for_target_mc(...)`. Evidence:
  `evidence/19-framing-fix-note-2026-05-14.md`.
- **`enterprise_user` invite-time role attach not supported by Commander.**
  Unchanged constraint (DESIGN.md §3 / `enterprise.py:797-812`). Manifests
  must split CREATE (invite, `01-*`) from UPDATE (post-acceptance role
  attach, `02-*`). The file naming reflects this.
- **Phase F — user identity resolution.** **CLOSED 2026-05-14.** Diff
  engine matches `enterprise_user` rows on `uid_ref` (primary) then
  `email` (secondary, case-insensitive); ambiguous matches produce
  `CONFLICT`. Cohort-wide re-plan across all 5 MCs is the next
  mechanical follow-up. Evidence:
  `evidence/26-phase-f-identity-resolution-summary-2026-05-14.md`.

## Drift + framing notes (single-pane reference)

| Topic | Status | Land here |
|---|---|---|
| MSP file_plan slug normalisation | RESOLVED (R2) | `keeper_manifest/providers/_commander/msp.py` |
| MSP plan-tier auto-bundled addons (read-only) | RESOLVED (R2) | manifest-subset semantics in diff |
| MSP `mc_enterprise_id` read-only filter | RESOLVED (R2) | excluded from compare path |
| `keeper-enterprise.v1` `target_mc` apply framing | LANDED (Phase C2/C3) | `enterprise.py:609-617` |
| `keeper-enterprise.v1` plan-time discover wrap | LANDED 2026-05-14T12:54Z (Phase E) | `_PamCoreMixin.discover_enterprise_for_target_mc(...)`; live smoke 8→0 MSP-parent skip rows |
| `enterprise_user` UPDATE wire (role attach) | LANDED (Phase C3) | `enterprise.py:858-913`; live evidence pending operator invite-accept |
| `keeper-enterprise.v1` `external: true` adoption marker | LANDED 2026-05-14 (Option 3) | schema + loader + graph + diff + apply; +13 tests; live smoke green |
| `enterprise_user` email-as-secondary-key match | LANDED 2026-05-14 (Phase F) | `enterprise_diff.py` `_index_users_by_email` + `matched_live_keys`; +7 tests; single-MC live smoke green |
| KSM-backed TOTP rotation race (L063) | CODIFIED IN SOURCE 2026-05-14 | `KsmLoginHelper._do_login` + retry envelope; +8 tests; happy-path live smoke clean |

## Credentials & profile

The MSP apply requires an MSP-admin Commander session for
**`msawczyn+msplab@acme-demo.com`**. Credentials live in KSM record
`gu9SvWBHRlPsmRhtjvRX9A` (title: "Lab Master ADMIN msawczyn+msplab@acme-demo.com").

Current state (verified 2026-05-14):
- `~/.config/dsk/profiles/default/commander-config.json` → user `msawczyn+lab@acme-demo.com` (showcase tenant)
- `~/.config/dsk/profiles/lab/commander-config.json` → user `msawczyn+lab@acme-demo.com` (sharing-scenarios alt)
- **No** existing profile for `msawczyn+msplab@...` — runtime env-var injection (Option A) is used by the lab

### Auth chosen: Option A — env-var injection via in-tree `KsmLoginHelper`

`scripts/with-msp-auth.sh` exports the four env vars and exec's the wrapped
command:

| Env var | Value | Source |
|---|---|---|
| `KEEPER_MANIFEST_LOGIN_HELPER` | `ksm` | Helper selector |
| `KEEPER_MANIFEST_KSM_CREDS_RECORD_UID` | `gu9SvWBHRlPsmRhtjvRX9A` | MSP admin record |
| `KEEPER_MANIFEST_KSM_CONFIG` | `~/.keeper/ksm-config.json` | KSM SDK config (lab KSM app `wxNn0UfiavpSDehFzg8Mig`) |
| `KEEPER_SERVER` (optional) | `keepersecurity.com` | Default; only set if region differs |

### First-run device approval

Even with valid KSM-resolved credentials, the **first** `--provider commander`
invocation may trigger a Commander device approval flow. If this happens,
operator approves on phone/email; device-token then persists in `~/.keeper/`.
Subsequent runs are non-interactive.

## Risks (from recon §8)

- Non-TTY auth flow may fail. Mitigation: device-token pre-warmed in
  profile, KSM-resolved password injected, L063 auto-retry now codified.
- `msp-environment.v1` schema says `scaffold-only` while code has apply
  paths. Mitigation: schema marker update is part of the live-evidence
  promotion step (already promoted to `supported-verified`).
- `msp-remove` is destructive. Mitigation: NO delete operations in the
  provisioning manifest; teardown lives in `99-teardown.yaml` gated on
  `--allow-delete` CLI flag.

## Where to land work

| Change | Land here |
|---|---|
| Add a new MC to the lab | Edit `manifests/00-msp-environment.yaml` + add `manifests/<mc-name>/` subdir + add a `01-mc-admin-users/<mc>.yaml` and (post-invite-accept) `02-mc-admin-roles/<mc>.yaml` |
| Add a family to an existing MC | New manifest in `manifests/<mc-name>/0N-<family>.yaml` |
| Move a family from roadmap to apply | Update the tag table above + `../SCAFFOLD.md` taxonomy + add to apply set |
| Capture live evidence | `evidence/<NN>-<artifact-kind>-<scope>-2026-05-14.<ext>` and add a row to `evidence/INDEX.md` |
| Add a test-matrix persona | Append a row to `04-mc-test-users/<mc>.yaml`, a corresponding row (or no row) to `05-mc-test-user-roles/<mc>.yaml`, and an app/OTAT pair to `06-mc-test-ksm-apps/<mc>.yaml`. Update [`docs/msp/dogfooding-test-matrix-design.md`](../../docs/msp/dogfooding-test-matrix-design.md) persona table |
| File a keeper-manifest gap surfaced by the matrix | Add a section to [`docs/msp/keeper-manifest-dogfood-gap-audit-2026-05-14.md`](../../docs/msp/keeper-manifest-dogfood-gap-audit-2026-05-14.md); add a row to the recursive-flywheel section in the design doc |

## MCP demo climax (subagent-AA dispatch, 2026-05-14)

The MCP layer is the demo's climax: an AI agent in Cursor uses the
read+propose `dsk` MCP server (== `keeper-manifest-mcp-server`, in-repo) to
inspect manifest state, run a blast-radius preflight, and emit unsigned
SCITT-style receipts for rotate / revoke / offboard proposals; the human
operator counter-signs and runs the apply via `keeper-manifest` CLI under
`with-msp-auth.sh`. Every layer (MCP server, manifest CLI, KSM auth, MSP
tenant) is a Keeper-shop product. Subagent AA exercised all 9 DSK tools live
against the bundled fixture (and a deliberately-failing >3-principals
fixture for the refusal path) — 9/9 green; evidence rows 150-167. The
companion design dossier covers architecture, narrative, pre-Friday
checklist (3 ✓ / 6 ▶ / 3 ✗), a gap audit (8 gaps, 2 CRITICAL on
`mcp-secrets-binding.v1` family — JSON Schema missing, no live provider —
fix shapes proposed), and 3 recursive-flywheel follow-up dispatch shapes:

- [MCP governance climax design (internal)](../../docs/msp-internal/mcp-demo-climax-design-2026-05-14.md)

## Dogfooding test matrix (subagent-X dispatch)

The dogfooding test matrix layers on top of the per-MC admin tiers
(00 → 01 → 02). Adds 10 personas across the 5 MCs as a forcing
function for keeper-manifest improvements. See:

- [`docs/msp/dogfooding-test-matrix-design.md`](../../docs/msp/dogfooding-test-matrix-design.md)
  — 10-persona table, family coverage map, apply ordering, recursive
  flywheel recommendation.
- [`docs/msp/keeper-manifest-dogfood-gap-audit-2026-05-14.md`](../../docs/msp/keeper-manifest-dogfood-gap-audit-2026-05-14.md)
  — 8 gaps surfaced (2 CRITICAL: gap-A `keeper-ksm.v1` MC-scope
  envelope, gap-B OTAT live apply), proposed shapes, severity +
  difficulty estimates, Friday-EOD workarounds.
- Manifests under `manifests/04-mc-test-users/`,
  `manifests/05-mc-test-user-roles/`, `manifests/06-mc-test-ksm-apps/`
  (15 files; 5 MCs × 3 tiers).
- Evidence rows 120-149 (15 validates + 15 mock plans). See INDEX.

Apply path is **deferred to follow-up dispatches**; this dispatch is
plan-only (per the W in-flight constraint and the 120-149 evidence
budget cap).
