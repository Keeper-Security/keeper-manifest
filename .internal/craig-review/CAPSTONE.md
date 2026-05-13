# Craig-review live state — capstone

On **2026-05-15**, tenant **msplab** (`keepersecurity.com`) holds managed company **craig-review** (`mc_enterprise_id=329236`). The operator session authenticated via **KSM** record `gu9SvWBHRlPsmRhtjvRX9A`, resolving to **msawczyn+msplab@acme-demo.com** (lab MSP admin).

This note captures what is live after the Craig-review live-apply chain; what was cleaned in the capstone pass (two orphan KSM applications left when manifests **03** and **06** atomic-failed); and what remains blocked for a focused product pass. Head at documentation time: **`84aedfb`** on branch `chore/initial-drop` (see git log for the provider commits referenced below).

**Audience:** Craig (hands-on reviewer), the operator continuing the lab, and agents resuming work—use this file plus `evidence/applied-uids.json` as the single “what’s real in tenant” brief.

## What is live in msplab → craig-review

| Resource | Count | Identifiers / UIDs |
|----------|------:|-------------------|
| Managed company (MC) | 1 | `craig-review`, `mc_enterprise_id=329236` |
| Admin user | 1 | `demoview@augenblik.eu`, `keeper_uid=1414057852665863` |
| Stash record (master password) | 1 | `bKJ3p5UdopFeVT7w54qaVw` — *Keeper Account: demoview@augenblik.eu* |
| Operator project folder (auto-created) | 1 | `pil8SYlU73pdHBFl9EqXww` (`keeper-manifest`) |
| Vault records | 5 | `C3Cw7SLY0gPqN26Oy033BQ`, `8gkVx98F3pfU8m6peurGgA`, `cNWp98-gJ8VmrrrrUgIb-w`, `MabY21ywFDdF17ttdwdlNA`, `LCwVejyVuLauuDN79a0toA` |
| KSM apps (orphan) | 0 | Cleaned in capstone pass (`D2c_kTXw4ml3e7LFbtkp8Q`, `YHDMNU4vcf2qzMNLjIJ-MA` removed under MC scope) |
| PAM resources / KSM clients / rotation policies / workflows / AI tokens | 0 | Blocked by remaining product gaps (no successful apply) |

Canonical mapping: `evidence/applied-uids.json`.

## What Craig can do today, hands-on, with no further apply

1. Sign in to the **Keeper Web Vault** as `demoview@augenblik.eu`, using the master password delivered through a **Keeper One-Time Share** from stash record `bKJ3p5UdopFeVT7w54qaVw` (operator vault).
2. Read the **nine** numbered manifests under `.internal/craig-review/manifests/` (including the new `08-demoview-sharing.yaml`) to see the full declarative description of the demo.
3. Run **`validate`** and **`plan`** locally: `python3 -m keeper_manifest.cli validate manifests/<file>.yaml` needs no vault; use `--provider commander` once a Commander session is available for live planning.
4. Point **Claude Desktop** or **Cursor** at the packaged MCP server using the JSON stubs in `mcp/` (MSP-wide vs MC-scoped variants).
5. Launch the **MSP-scope Web UI** on port **8080** to browse manifests visually; that UI does not depend on craig-review vault contents being complete.

## What Craig can do **after the operator runs the vault-fix runbook**

After the operator runs `POST-PATCH-BLOCKERS.md`'s 4-step runbook (apply
`02`, apply `08`, share PAM resources folder, verify), demoview's vault on
`keepersecurity.com/vault/#` will show on next refresh:

1. The **five demo records** in their personal vault: orientation note,
   bastion login, MySQL login, rotation-demo target, app01 SSH login.
2. The **Rocky SSH PAM resource** (`Craig Demo Terminal`, host
   `127.0.0.1:22`, login `keeper-demo`) — launchable as a tunneled SSH
   session.
3. The **two RBI Web UI rows** (`RBI — Keeper Manifest Web UI (MSP scope)`
   at `http://127.0.0.1:8080/`, `RBI — Keeper Manifest Web UI (MC scope)`
   at `http://127.0.0.1:8081/`) — launchable as remote-browser-isolated
   sessions with autofill credentials.
4. The bastion / app01 / Windows / MySQL PAM resources visible in the
   `sf.craig.pam-resources` shared folder.

## What is NOT live (and why)

### `03-keeper-ksm.yaml`

The apply path reaches KSM application creation under the managed company, then **atomic-fails** at the **`ApplicationRecord`** marker write that should precede the OTAT mint step.

- **Symptom:** apply exits with provider error once the app exists but ownership metadata cannot be persisted on the application record shape Commander returned.
- **Live impact:** no end-to-end KSM app + device + OTAT bundle pre-staged from this manifest alone.
- **Evidence:** `evidence/applied-uids.json` lists orphan `ksm.craig.demo` / `D2c_kTXw4ml3e7LFbtkp8Q` prior to capstone cleanup; `post-patch-blockers.md` §1 expands the marker-writer diagnosis.
- **Demo workaround:** Craig can still stand up a KSM app interactively from the Web Vault if he wants Secrets Manager hands-on.
- **Product gap:** `_apply_ksm_plan` in `keeper_manifest/providers/_commander_mixins/ksm.py` must write the marker and mint the OTAT in an **atomic** sequence so mid-apply failures cannot strand tenant-visible apps (capstone removed the stranded UIDs manually).

### `02-pam-environment.yaml` — vault-fix pass landed manifest-side fix (2026-05-15)

The previous blocker — planner CONFLICT on `pamRemoteBrowser` rows where the
manifest set `text_session_recording`, which the Commander API path behind
`pam rbi` does not accept — was resolved by removing that field from the two
RBI rows (`res.craig.webui-msp`, `res.craig.webui-mc`) per the
`_RBI_UPSTREAM_GAP_OPTION_FIELDS` detection in `commander_cli.py:1438`.

- **Pre-fix state:** plan summary `{create: 13, conflict: 2, …}` — apply
  exited 4 cleanly without partial mutation.
- **Post-fix state:** plan summary `{create: 15, conflict: 0, …}` (offline
  mock provider; see `evidence/apply-02-pam-environment-postfix-plan.{json,txt}`).
  The `+15` includes the `res.craig.demo-runner` Craig Demo Terminal row +
  its `pamuser.craig.demo-runner-admin` companion, plus the 13 prior rows.
- **Live impact when operator runs apply:** gateway, 4 pamMachine, 1
  pamDatabase, 2 pamRemoteBrowser (RBI Web UI MSP + MC scopes), and 6
  pamUser rows land under MC craig-review; `sf.craig.pam-users` and
  `sf.craig.pam-resources` shared folders provisioned.
- **Sub-gap still open:** `text_session_recording` on RBI is not declarative
  until Commander's `pam rbi edit` writer accepts it. Field stays valid on
  `pamMachine` resources (writer path proven in
  `_CONNECTION_TUNING_OPTION_KEYS` / `_build_pam_connection_edit_argv`).
- **Live-apply runbook:** `.internal/craig-review/POST-PATCH-BLOCKERS.md`.

### Vault-fix pass — demoview vault visibility (2026-05-15)

Operator observed an empty vault when logging in as
`demoview@augenblik.eu`. Root cause: the 5 demo records applied at MSP
scope (operator's vault, folder `pil8SYlU73pdHBFl9EqXww`) and were never
shared with demoview. Demoview lives in MC craig-review (separate
enterprise from MSP msplab), so personal-vault visibility requires explicit
share grants.

- **Manifest landed:** `.internal/craig-review/manifests/08-demoview-sharing.yaml`
  — `keeper-vault-sharing.v1` with stacked share paths:
  (1) `share_records[]` direct user-by-email record shares (V9a-live;
  primary path); (2) `shared_folders[]` + `share_folders[]` with
  `kind=record` placement parked-but-correct pending the V9b record-share
  lifecycle.
- **Plan summary** (mock provider): `{create: 12, conflict: 0, …}` — see
  `evidence/apply-08-demoview-sharing-postfix-plan.{json,txt}`.
- **Live apply** is gated on operator-side Commander credentials; the
  apply also requires `KEEPER_DECLARATIVE_FOLDER` to be set to a marker
  shared-folder UID (sharing.py:73-86 — same upstream gap as
  `.internal/environments/DEMOVIEW-BLOCKER.md` Gap 1).
- **Demoview verification** (operator-run): log in as
  `demoview@augenblik.eu` after apply — the 5 demo records should appear
  on next sync_down.

### `05-rotation-and-workflow.yaml` + `05-keeper-workflow.yaml`

Both manifests reference vault records (for example `rec.craig.demo-rotation-target`) created in **`04-keeper-vault-and-records.yaml`**, but the **rotation** and **workflow** providers resolve `uid_ref` through Commander discovery that does not yet see **in-session** creates.

- **Symptom:** logical `uid_ref` values reach Commander argv instead of numeric Keeper UIDs; apply fails before writing policies/workflows.
- **Live impact:** no rotation policy object and no keeper-workflow approval graph pre-staged.
- **Demo workaround:** treat the pair as readable policy-as-code specimens; pair with `04` to show the intended credential target.
- **Product gap:** rotation + workflow providers need a resolver that merges **live vault** + **pending apply mutations** (or replays the current plan graph) when expanding `uid_ref`.

### `06-ai-token-broker.yaml`

The broker path provisions a KSM application, then cascades into **PAM rotation-settings** machinery that assumes PAM resources from `02` already exist.

- **Symptom:** atomic apply rolls back after the KSM app is visible in tenant, leaving a stray app until manual cleanup (capstone removed `YHDMNU4vcf2qzMNLjIJ-MA`).
- **Live impact:** no broker identities or related vault records staged from this manifest.
- **Demo workaround:** `ai-token.v1` remains a strong read-aloud; `keeper-manifest run --dry-run` exercises the broker without touching tenant.
- **Product gap:** decouple **ai-token-broker** from the PAM rotation hook (or gate the hook when PAM manifest data is absent) so KSM partials cannot recur.

## Provider patches landed this session

- **`558c07d`** — fix(providers): close empty-state bootstrap gaps in vault, PAM, AI-token, workflow, and KSM. Notable behaviors: `secrets-manager app list` empty inventory is treated as `[]` instead of a hard error; applying without `KEEPER_DECLARATIVE_FOLDER` can auto-create the **`keeper-manifest`** folder at vault root (name overridable via env).
- **`15074fb`** — fix(transport): route `secrets-manager app list --format json` through the **in-process** Commander session so listing shares auth with apply-time KSM paths (fixes subprocess / session drift during MSP lab runs).
- **New env:** `KEEPER_MANIFEST_PROJECT_FOLDER_NAME` (default `keeper-manifest`) pairs with the auto-folder behavior above.
- **Tests:** count moved **3195 → 3210** (+15); full `tests/` plus hygiene tripwire verified green at capstone commit time.

### TOTP-at-creation (msp-target-admin-bootstrap.v1)

TOTP pre-enrolment is now the **standard** for every admin/user the `msp-target-admin-bootstrap.v1` provider creates. Two new schema keys on `admin_bootstraps[]` rows — `enrol_totp: bool` (default **true**) and `totp_issuer: string` (default `Keeper Manifest`) — drive the provider to generate a fresh base32 TOTP secret via `pyotp.random_base32()` at apply time and write an `otpauth://` URI into the stash record's `oneTimeCode` typed field. The stash record now matches the shape `KsmLoginHelper` expects exactly (`login` + `password` + `oneTimeCode`), so any downstream automation that authenticates as the bootstrapped admin works end-to-end via the KSM bus.

Commander has no admin-on-behalf TOTP enrolment API today (verified 2026-05-15: only `authentication/2fa_add` exists, which is strictly self-enrolment requiring a 6-digit code from the user). The provider's `_try_enrol_totp_admin_on_behalf` carries an empty probe list and falls back to seed-stash-only; when/if Commander ships an admin-set endpoint, the single probe-list point is where the wire lands. Outcome `details.totp_enrolled_server_side` records the live state so operators can decide whether to walk the user through manual first-login enrolment.

**Demoview remediated live this session.** Demoview's stash record (`bKJ3p5UdopFeVT7w54qaVw`) was created before the TOTP-at-creation patch and carried only `login` + `password`. A standalone re-runnable script — `.internal/craig-review/scripts/remediate_demoview_totp.py` — generates a fresh seed, writes the `oneTimeCode` field, and confirms the post-state. Re-running the script is idempotent (NOOP when `oneTimeCode` is already populated). Evidence in `evidence/applied-stash-record-post-totp.json`, transcript in `evidence/live-apply-01-totp-remediation.txt`.

Architectural note: the diff engine for this family remains **bootstrap-only** (`CREATE`/`NOOP`/`CONFLICT`). The "existing user without TOTP" remediation is **not** routed through the planner as an `UPDATE` — it's a separate one-shot script. This preserves the existing invariant ("don't UPDATE existing tenant users from a bootstrap manifest") and avoids growing the planner's surface area before there's a second remediation use case to share it with.

Tests: 3226 → 3245 (+19; 9 schema + 10 provider in `tests/test_msp_target_admin_bootstrap_totp_{schema,provider}.py`). Full suite + L076 hygiene tripwire green.

### Locked manifests (Option A)

Declarative immutability shipped end-to-end on top of the Craig-review work. A `lock:` field on any manifest (top-level default) and any resource item (per-resource override) drives a planner gate: `mode: enforce` refuses UPDATE/DELETE before any provider call (`LockedResourceError`, exit 5); `mode: warn` downgrades to a WARN log; `mode: off` is bookkeeping only. CREATE is always permitted (additive-only posture).

- **Family-agnostic pre-loader** strips `lock:` from the parsed YAML before family schema validation, so all 51 family registrations work unchanged. Family count stays 51.
- **Unlock paths (Phase 1):** `gitops` (default — change `mode` to `off` in YAML and re-apply; version-control review IS the protection), `env_flag` (`KEEPER_MANIFEST_UNLOCK=<manifest-path>` — per-manifest scope, multiple via `:` separation), and `workflow_approval` (declared in the schema fragment but raises `NotImplementedError` until Gap #2 — uid_ref in-flight resolver — lands).
- **Plan-side override:** `KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY=1` downgrades plan/diff to warn-mode while apply stays strict.
- **Tests:** 3210 → 3226 (+16) in `tests/test_lock_planner_gate.py` (RED → GREEN); L076 hygiene tripwire green.
- **Demo:** `manifests/07-locked-records-demo.yaml` (three locked records: manifest-default, env_flag override, explicit `mode: "off"`) + `manifests/07b-attempt-delete-locked.yaml` (negative; planner refuses with formatted error listing every uid_ref + its declared unlock path).
- **Design memo:** `.internal/proposals/locked-manifests.md` (`c49d56e`) for the full design conversation, prior art, and Phase 2/3/4 sequencing.

### Fix-it-all + Rocky-runner (2026-05-15, commits `e524248` + `039c8de`)

The half-baked-demoview gap (2FA Off, Roles 0, login blocked) plus the zero-local-install demo flow shipped in this pass. Two cohesive commits — Phase A (provider closures, offline TDD) and Phase B (Craig-review wiring + operator runbook).

**Phase A — `e524248` (provider/schema closures, +31 tests, 3266 → 3297, 0 failures, L076 hygiene green):**

- `keeper_manifest/providers/_commander_mixins/device_approval.py` (NEW, 7 tests): pre-approves pending device-approval requests for a target user. Bulk REST against `enterprise/approve_user_devices`; ECC/AES helpers reused from upstream `DeviceApproveCommand`. Clean NOOP on no-pending; `CapabilityError` with operator next_action on RPC failure or missing user.
- `keeper_manifest/providers/_commander_mixins/auth_as_user.py` (NEW, 9 tests): authenticates AS a freshly-bootstrapped MC admin using the temp master password from the stash record. Pre-approves devices, runs LoginV3Flow with `new_password_if_reset_required` to handle forced password change, returns `(authenticated_params, new_permanent_password)`. Bounded retry on device-not-approved (1) and password-complexity rejection (2 regenerations); `CapabilityError` with operator next_action on invalid-password / 2FA-already-enrolled / sync_down failure.
- `msp_target_admin_bootstrap._try_enrol_totp_via_auth_as_user` (NEW path, 8 tests): replaces the empty-probe `_try_enrol_totp_admin_on_behalf` placeholder with a real two-step `authentication/2fa_add` + `authentication/2fa_add_validate` flow. Validates the seed format (regex) before pyotp instantiation, computes the 6-digit code, posts validate (1 retry on mismatch). On success the stash record's `oneTimeCode` URI is overwritten with the SERVER seed and the outcome carries `totp_seed_source: "server-generated"`, `totp_enrolled_server_side: True`, `totp_enrolment_required: False`. On any failure, falls back to legacy seed-stash with `totp_seed_source: "operator-vault"`. Restash failure after successful server enrol surfaces `restash_succeeded: False` while keeping the server-side flag True.
- `msp_target_admin_bootstrap._maybe_attach_admin_role` (Y₂.2 closure, 7 tests): replaces the placeholder block at lines 437-442 with an inline `EnterpriseUserCommand(email=[email], add_role=["Keeper Administrator"], force=True)` invocation INSIDE the MC context manager. `admin: true` (default) attaches; `admin: false` skips with `role_attached: []`. Missing role → WARN log + `role_attach_skipped_no_admin_role: True`. API failure → user CREATE persists, outcome carries `role_attach_failed: True` + actionable `role_attach_next_action`. The user is never rolled back (no good rollback path mid-bootstrap).
- New outcome fields: `totp_seed_source`, `restash_succeeded`, `role_attached` (always present, list[str]), `role_attach_skipped_no_admin_role`, `role_attach_failed`, `role_attach_next_action`.

**Phase B — `039c8de` (zero-local-install Craig demo wired through the existing Rocky gateway box):**

- **Gateway-reuse decision and trade-off** (operator constraint 2026-05-15): no new VM. The Craig Demo Terminal SSH target overlays the existing Rocky gateway host (the same box `scripts/rocky/` deploys self-heal onto). The PAM tunnel targets `127.0.0.1:22` so the gateway tunnels SSH to itself via loopback. Trade-off: demo workload shares the gateway host — negligible for one Craig session, real for multiple concurrent demos or for running Phase C live remediation simultaneously with a Craig demo. The `ROCKY-GATEWAY-EXTENSION.md` runbook documents this disclosure and the hard "do not run Phase C while Craig is active" rule. Decision was deliberate (not accidental) and is fully reversible via the documented Teardown.
- `manifests/02-pam-environment.yaml`: adds `res.craig.demo-runner` (pamMachine, "Craig Demo Terminal", host: 127.0.0.1) + `pamuser.craig.demo-runner-admin` (login: keeper-demo, REPLACE_ME password). Manifest validates: `ok: craig-review-pam (17 uid_refs)`. Header comment documents the loopback choice.
- `ROCKY-GATEWAY-EXTENSION.md` (NEW): operator runbook framed as overlay-on-existing-gateway. Sections: prerequisite (existing Rocky gateway with PAM daemon healthy), trade-offs, install steps (Python 3.11, repo clone, pip install -e), KSM isolation (separate `craig-demo-runner-ksm` app, separate config at `/etc/keeper-manifest/demo-ksm-config.json`), demo user setup with optional sshd loopback Match block, MOTD/bashrc/demo-readme install, demo material populated from `examples/use-cases/`, verification (incl. `scripts/rocky/rocky_gw_health.sh` post-install gateway health check), teardown.
- `gateway-overlay/{motd,bashrc,demo-readme}.template` (NEW directory): the welcome banner Craig sees on SSH login, the alias definitions (`tour`, `families`, `apply-demo`, `lock-demo`, `mcp-demo`), and the five-step walkthrough Craig follows once inside the terminal.
- `README.md` rewrite: removed laptop-CLI section; demoted MCP to "Advanced lane" paragraph; updated Mermaid diagram to show Vault → PAM → Rocky → KMcli → Cmd → Cloud wiring; rewrote try-blocks to run on the Rocky terminal; added "What to try on the Rocky terminal" alias overview; corrected TOTP narrative (server-side at creation for FUTURE bootstraps; demoview's existing record carries the legacy seed-stash-only state until post-fix remediation runs).

**Phase C — live remediation status: aborted-with-evidence (operator action required).**

The unattended subagent path could not execute the live remediation. The MSP admin's Commander config at `~/.keeper/msp-target-commander-config.json` carries only `{server, device_token, private_key}` — no `user`, no `clone_code`. Those fields live in the OS keychain (secure-storage plugin) which the Cursor IDE subagent cannot read. `LoginV3Flow.login(params)` raises "Username is required." before any pre-state read, so we aborted before any mutation. Evidence: `evidence/live-fixitall-FAILED.json` documents the abort point and the operator runbook to drive the remediation interactively (steps 1-9; the steps map directly onto the Phase A surfaces). **demoview's account state is unchanged from the start of this session.** The Phase A code is ready to drive the remediation; the operator runs it interactively from a TTY-backed Commander session.

**Lab-cleanup deferral acknowledgement.** The lab-cleanup destructive apply (commit `ce7059b`) stays in pending state per the operator gate. This subagent did not touch the master manifest, did not run any `--allow-delete` calls, and did not modify the deferral.

## What the next session needs

1. **KSM marker-writer atomic-write fix** (`03-keeper-ksm.yaml`) — `_apply_ksm_plan` must write the `ApplicationRecord` marker and mint OTAT in an atomic sequence; add a regression test that simulates mid-apply failure and proves no orphan KSM app remains.
2. **`uid_ref` resolution from in-flight apply state** (`05-rotation-and-workflow.yaml`, `05-keeper-workflow.yaml`) — providers must see records created in the current apply when resolving `uid_ref`.
3. **PAM `pam rbi` `text_session_recording` reconciliation** (`02-pam-environment.yaml`, `06-ai-token-broker.yaml`) — align manifests with Commander or coordinate upstream API support.
4. **`ai-token-broker` independence from PAM rotation-settings** (`06-ai-token-broker.yaml`) — broker must not atomic-fail when PAM resources are absent.
5. **Orphan KSM regression** — after (1), add CI coverage for partial-failure scenarios.

## Operator next steps

1. **Pin folder scope:** `export KEEPER_DECLARATIVE_FOLDER=pil8SYlU73pdHBFl9EqXww` before future applies.
2. From the **Keeper Vault**, open stash record `bKJ3p5UdopFeVT7w54qaVw` and send Craig a **One-Time Share** with the admin master password **and** the `oneTimeCode` TOTP URI. After 2026-05-15 the record carries both — Craig enrols the seed in his authenticator app at first login and the account is TOTP-protected.
3. *(Optional, only if the operator wants to rotate Craig's TOTP seed)* re-run `.internal/craig-review/scripts/remediate_demoview_totp.py` — the script first checks for an existing `oneTimeCode` field and NOOPs if one is present, so rotation requires deleting the field first.
4. *(Optional)* Replace placeholder PAM IPs in `02-pam-environment.yaml` with real lab addresses when tunnel demos should run live.
5. *(Optional)* Run the MC-scoped Web UI: `KEEPER_MANIFEST_TARGET_MC=craig-review keeper-manifest webui --port 8081 --bind 127.0.0.1`.

**Orphan KSM cleanup note:** `CommanderCliProvider.ksm_app_remove()` uses `_get_keeper_params()`, which stays on the **MSP** session. Apps created under **`target_mc: craig-review`** require **`_with_mc_context('craig-review', lambda mc_params: KSMCommand.remove_v5_app(mc_params, uid, True, True))`** (plus `sync_down` as in the transcripts). See `evidence/cleanup-ksm-*.txt` for successful runs.

## Capstone evidence (this pass)

| Artifact | Purpose |
|----------|---------|
| `evidence/cleanup-ksm-D2c.txt` | Transcript — MC-scoped delete for manifest **03** orphan UID |
| `evidence/cleanup-ksm-YHDMNU.txt` | Transcript — MC-scoped delete for manifest **06** orphan UID |
| `evidence/post-cleanup-ksm-app-list.json` | `secrets-manager app list --format json` after cleanup (only non-orphan lab apps remain) |
| `evidence/live-plan-01-totp-remediation.json` | `keeper-manifest plan` against `01-bootstrap-craig-admin.yaml` after TOTP defaults landed — confirms NOOP=1, DELETE=0 (bootstrap-only diff engine, no UPDATE classification on existing users) |
| `evidence/live-apply-01-totp-remediation.txt` | Transcript — `remediate_demoview_totp.py` first run (writes `oneTimeCode` typed field) |
| `evidence/live-replan-01-totp-remediation.json` | Re-plan post-remediation — confirms idempotent NOOP |
| `evidence/applied-stash-record-post-totp.json` | Post-state — `oneTimeCode_field_populated=true` on `bKJ3p5UdopFeVT7w54qaVw`, two-run history (initial add + idempotent NOOP) |

## Files of interest

- `manifests/` — eight numbered YAML files describing the full demo declaratively.
- `evidence/applied-uids.json` — bridge from manifest symbolic names to live UIDs.
- `evidence/applied-stash-record.json` — master-password stash for the new admin.
- `evidence/post-patch-blockers.md` — full diagnostic of the five remaining product gaps.
- `evidence/operator-followup.md` — ongoing operator checklist.
- `launchers/run/*.run.sh` + `launchers/bash/*.sh` — connection demos (placeholders until PAM is live).
- `mcp/*.json` — Claude Desktop + Cursor configs (MSP + MC scopes).
