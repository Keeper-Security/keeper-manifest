# Live Test Results

## Phase G lab and MSP proof - 2026-06-03

**Tenants:** lab sandbox and MSP admin sandbox (sanitized)
**Provider:** `--provider commander`
**Evidence:** raw transcripts are held internally and are not published in this documentation tree.
**Worker boundary:** evidence was captured before this documentation pass; no additional live Keeper commands are implied by this report.

| Surface | Command shape | Result | Level proven |
|---|---|---|---|
| Vault record types | `keeper-manifest --provider commander plan examples/vault-record-types.yaml` | RC 2; `+2 create` (`breakGlassAdmin`, `serviceAccount`) | Live plan/delta only |
| Live pytest suite | `KEEPER_LIVE_TENANT=1 KEEPER_LIVE_KSM_CONFIG=<ksm-config.json> KEEPER_LIVE_KSM_RECORD_UID=<lab-admin-record> pytest src/tests/live/` | `7 passed, 2 skipped, 1 failed` before the enterprise test-isolation fix | Seven live test functions green under KSM helper auth |
| Enterprise online validate | `KEEPER_CONFIG=<keeper-config.json> keeper-manifest --provider commander validate src/tests/fixtures/examples/enterprise-teams/environment.yaml --online` | RC 0; `online: 20 enterprise objects` | Online validation/read proof |
| Workflow live smoke | `KEEPER_MANIFEST_SMOKE_PAM_CONFIG_UID=<pam-config-uid> pytest src/tests/live/test_workflow_live.py` | RC 0; `test_workflow_create_and_delete` passed in about 10.4s | Full create, readback, delete round-trip |
| MSP environment | `KEEPER_CONFIG=<msp-commander-config.json> keeper-manifest --provider commander plan examples/msp/02-with-modules.yaml` | RC 2; `+1 create` managed company `Example Partner` | MSP authenticated plan/delta only |
| MSP target-admin bootstrap | `KEEPER_CONFIG=<msp-commander-config.json> keeper-manifest --provider commander plan examples/06-msp-target-admin-bootstrap/manifest.yaml` | RC 0; clean noop (`+0/~0/-0`) | MSP authenticated idempotent plan only |

### Phase G green surfaces

| Family | Evidence | Outcome |
|---|---|---|
| `keeper-ksm.v1` | `test_ksm_lifecycle_live`, `test_ksm_usage_live` | App create/delete helper path, one-time token generation, share readback, config output, and usage report passed. |
| `epm-policy.v1` | `test_epm_policy_live` | EPM policy add, list-verify, delete, and absent-verify passed. |
| `keeper-scim.v1` | `test_scim_apply_live` | Structural enterprise node create via `keeper-manifest apply`, snapshot verify, and teardown passed. |
| `keeper-enterprise.v1` | Direct online validate command | `ok: keeper-enterprise.v1 (3 uid_refs); online: 20 enterprise objects`. |
| `keeper-workflow.v1` | Focused workflow live test | Workflow create/readback/delete passed once `KEEPER_MANIFEST_SMOKE_PAM_CONFIG_UID=<pam-config-uid>` was supplied. |

### Phase G gap

`keeper-saas-rotation.v1` remains skipped because the lab registry has a PAM
config UID but no provisioned PAM user UID. The required focused-smoke shape is:

```bash
KEEPER_MANIFEST_SMOKE_PAM_CONFIG_UID=<pam-config-uid> \
KEEPER_MANIFEST_SMOKE_PAM_USER_UID=<pam-user-uid> \
pytest src/tests/live/test_saas_rotation_live.py
```

No SaaS rotation apply proof is claimed until that PAM user UID exists.

### Phase G summary

**green_live_tests=8** (7 from the main live-suite capture plus the focused workflow test)
**enterprise_online_validate=1/1** (`20` enterprise objects)
**saas_rotation_gap=1** (missing lab PAM user UID)
**msp_plan_proven=2/2** (`msp-environment.v1`, `msp-target-admin-bootstrap.v1`)

## Lab PAM smoke - 2026-05-26

**Tenant:** Keeper lab tenant (sanitized)
**Profile:** `lab` smoke profile with KSM-backed credentials
**Commander provider:** `--provider commander`
**Commander version:** see `keeper-manifest doctor` for the runtime version
**Lab infrastructure:** lab SSH tunnel to lab host; Keeper Gateway container healthy; Linux, PostgreSQL, MySQL, LDAP, and RBI target containers running
**Smoke command:** `python3 scripts/smoke/smoke.py --profile lab --log-level INFO`
**Lifecycle contract:** create -> verify -> re-plan NOOP -> destroy

| Scenario | Surface | Result | Notes |
|---|---|---|---|
| `pamMachine` | Linux PAM machine resource | PASS | Live create, readback, NOOP re-plan, destroy |
| `pamDatabase` | PostgreSQL/MySQL PAM database resources | PASS | Live create, readback, NOOP re-plan, destroy |
| `pamDirectory` | LDAP directory resource | PASS | Live create, readback, NOOP re-plan, destroy |
| `pamRemoteBrowser` | RBI resource | PASS | Live create, readback, NOOP re-plan, destroy |
| `pamUserNested` | Nested PAM user on a resource | PASS | Uses `generate: true`; no plaintext seed credential in committed manifest |
| `pamUserNestedRotation` | Nested PAM user with rotation schedule | PASS | Commander requires six-field Quartz CRON; smoke uses `0 30 18 * * ?` |
| `pamMachineWithAttach` | PAM machine with file attachment | PASS | Runtime-only attachment file is created before apply and removed after the run |

### Lab notes

- Dry-run matrix was green before live apply: `python3 scripts/smoke/smoke.py --dry-run --profile lab --log-level INFO`.
- The MSP commander plan row is skipped in the dry-run matrix when MSP-specific environment is absent; that is expected and does not affect the PAM smoke.
- `src/tests/live/test_pam_update_live.py` changes, renames and extends a live PAM project and checks that the generated password survives.
- `generate: true` is a create-time secret instruction. Commander does not read the flag back, so the diff engine ignores it after a managed create.
- Dash-prefixed Keeper folder UIDs are handled with `ls --format json -- <folder>` so Commander does not parse them as options.
- No live tenant UIDs, email addresses, passwords, TOTP values, or KSM config material are stored in this report.

### Lab summary

**live_pam_scenarios=7/7**
**noop_verified=7/7**
**destroy_verified=7/7**
**schema_surface= pam-environment.v1**
**promotion_effect:** PAM machine, database, directory, remote-browser, nested user, nested rotation, and attachment paths are supported slices for the current release line.

## L02 Enterprise Live Results - 2026-05-17

**Tenant:** reviewer-lab.invalid (lab sandbox)
**Profile:** live_smoke env helper (`ksm_login_preflight.sh`: `env=caller-sourced helper=present`)
**Commander provider:** `--provider commander`
**Test window:** 2026-05-17T10:08:13Z through 2026-05-17T10:31:25Z
**Apply flag:** `--yes` / `--auto-approve`

## Results

| Family | Plan | Apply | Re-plan NOOP | Exit | Schema Proof |
|---|---|---|---|---:|---|
| keeper-policy.v1 | PASS: +1 create | PARTIAL: exit 0 but role skipped | FAIL: still +1 create | 0 | partial-live |
| keeper-siem.v1 | PASS: +1 create | FAIL: provider error | FAIL: still +1 create | 5 | wired |
| keeper-ksm.v1 | PASS: +1 create after manifest schema fix | PARTIAL: app created | FAIL: still +1 create | 0 | partial-live |
| keeper-scim.v1 | PASS: +1 update | FAIL: endpoint not found | not run after failed apply | 5 | partial |
| rotation-policy.v1 | PASS: +1 update on dedicated example | not applied: no confirmed PAM user record UID | not run | 2 | partial |
| keeper-workflow.v1 | PASS: +1 create | not applied in L02 | not run | 2 | partial |
| mock policy | PASS | PASS | n/a | 0 | mock regression ok |
| mock siem | PASS | PASS | n/a | 0 | mock regression ok |

## Live Details

### keeper-policy.v1

- Manifest: `/tmp/lab_test_policy.yaml`
- Plan: `create password_policy pw.lab-test`, title `lab test password policy`
- Apply exit: `0`
- Apply warning: `Role hc-root is not found: Skipping`
- Apply result showed `Keeper UID hc-root`, but no role enforcement was proven because the role was missing.
- Re-plan after apply still showed `create password_policy pw.lab-test`.
- Decision: not live-proven; needs valid lab role UID and NOOP readback.

### keeper-siem.v1

- Manifest: `/tmp/lab_test_siem.yaml`
- Plan: `create siem_alert alert.lab-test`, title `keeper-manifest lab test alert`
- Apply exit: `5`
- Error: `provider error: audit-alert apply failed: AttributeError: 'NoneType' object has no attribute 'get'`
- Next action from CLI: verify Commander session has enterprise audit-alert write permission.
- Re-plan after failed apply still showed `create siem_alert alert.lab-test`.
- Decision: wiring reached Commander path, but live apply is not proven.

### keeper-ksm.v1

- Manifest: `/tmp/lab_test_ksm.yaml`
- Task prompt manifest needed schema correction: root `name` and app `enabled` are not valid in `keeper-ksm.v1`.
- Corrected shape: `schema` plus `apps[].uid_ref` and `apps[].name`.
- Plan: `create ksm_app app.lab-test`
- Apply exit: `0`
- Created Keeper UID: `-dLUua1seJKPQnUMOsvM1Q`
- Warning: `ownership marker not persisted for ApplicationRecord -dLUua1seJKPQnUMOsvM1Q (KSM v5 app - identity tracked by name, not marker)`
- Re-plan after apply still showed `create ksm_app app.lab-test`.
- Decision: app creation live-proven, idempotent readback not proven; keep `partial-live`.

### keeper-scim.v1

- Manifest: `/tmp/lab_test_scim.yaml`
- Commander probe: `keeper enterprise-scim list` printed generic Commander command help, not SCIM endpoint rows.
- Plan: `update scim_push ep.lab-root`, title `scim push 0`
- Apply exit: `5`
- Error: `SCIM push failed: Exception: SCIM endpoint with ID "0" not found`
- Decision: apply path reached `ScimPushCommand`, but lab endpoint `0` is not valid; keep `partial`.

### rotation-policy.v1

- User-requested showcase command (legacy `05-jit-and-rotation.yaml`, superseded by `examples/jit/jit-access-with-rotation-link.yaml`) planned two `jit_access` CREATE rows and did not exercise `rotation-policy.v1`.
- Dedicated plan: `examples/rotation/rotation-policy.yaml`
- Plan result: `update rotation_policy res.prod-pam-web-01`, title `prod-linux-pam-daily`
- Apply not run: no confirmed lab PAM user record UID in this pass.
- Decision: plan-only evidence; keep `partial`.

### keeper-workflow.v1

- Task prompt workflow manifest needed schema correction: root `name` and workflow `type` are not valid in `keeper-workflow.v1`.
- Corrected manifest: `schema` plus `workflows[].uid_ref`, `name`, `requires_approval`.
- Plan: `create workflow_config wf.lab-test`, title `keeper-manifest lab test workflow`
- Apply not run in L02.
- Decision: plan-only evidence; keep `partial`.

## Mock Regression

| Command | Result |
|---|---|
| `python3 -m keeper_manifest apply --yes --provider mock /tmp/lab_test_policy.yaml` | PASS, exit 0 |
| `python3 -m keeper_manifest apply --yes --provider mock /tmp/lab_test_siem.yaml` | PASS, exit 0 |

## Auth And Runner Notes

- Parallel Commander logins caused `two_factor_code_invalid`; live commands were re-run sequentially with a sleep between runs.
- Live `apply` prompts without `--yes`; first policy apply aborted before mutation with `Proceed? [y/N]: Aborted!`.
- KSM plan/apply cold starts emitted vault decrypt warnings and throttling retries during Commander sync.
- Worker registry status was unavailable from this sandbox (`Operation not permitted`).

## Summary

**applied_live_exit0=2** (keeper-policy.v1, keeper-ksm.v1)
**noop_verified=0**
**schemas_live_proven=0**
**families_failed_or_partial=4** (keeper-policy.v1 role missing, keeper-siem.v1 provider error, keeper-ksm.v1 readback gap, keeper-scim.v1 endpoint missing)
**families_plan_only=2** (rotation-policy.v1, keeper-workflow.v1)

## L04 Enterprise Live Results - 2026-05-17

**Tenant:** reviewer-lab.invalid (lab sandbox)
**Provider:** commander via live_smoke env helper
**Preflight:** `ksm_login_preflight.sh` ok (`env=caller-sourced helper=present`)
**Apply flag:** `--yes` added where CLI prompted for confirmation

| Family | Plan | Apply | Re-plan NOOP | Exit | Schema Proof |
|---|---|---|---|---:|---|
| keeper-scim.v1 | PASS: `~1 update` for `ep.lab-scim-root` | FAIL: `SCIM endpoint with ID "0" not found` | FAIL: still `~1 update` | 5 | partial |
| keeper-enterprise-api-key.v1 | PASS: `+1 create` after schema-correct manifest | PASS: created `key.lab-test`, token redacted | FAIL: still `+1 create` | 0 | live-proven |
| keeper-workflow.v1 | PASS: `+2 create` on PAM config `<lab-pam-config-uid>` | PASS: created workflow + added approver | FAIL: still `+2 create` | 0 | live-proven |
| keeper-siem.v1 | PASS: `+1 create` with valid `login_failure` event | PASS: created alert ID `2` + email recipient | FAIL: `~1 update` | 0 | live-proven |
| jit-access.v1 | PASS: `+2 create` from showcase manifest | FAIL: target record `res.demo.linux-bastion` not found | not run | 5 | partial |

### L04 Notes

- Enterprise state probe on `examples/enterprise/acme-enterprise-setup.yaml` returned `+9 create` (nodes, roles, users, teams); no enterprise apply was run.
- The prompt API-key manifest used stale fields (`name`, `expiration_days`, `enabled`) and was replaced with current schema fields (`roles`, `expires`).
- The prompt workflow manifest used stale fields (`name`, workflow `type`, inline approver objects) and was replaced with current schema fields plus PAM config UID `<lab-pam-config-uid>`.
- First workflow target `<lab-workflow-target-uid>` already had a workflow; clean apply succeeded on `<lab-pam-config-uid>`.
- SIEM required two fixes before live apply: warm Commander enterprise settings before `AuditAlertAdd`, and avoid generic vault `discover()` for SIEM plan/apply. The prompt event `login_fail` is not a Commander event; valid event `login_failure` was used.
- TOTP rotation races and one Keeper throttle retry occurred; commands were run sequentially and retried only after the helper produced fresh codes.

## L04 Summary

**applied_live_exit0=3** (keeper-enterprise-api-key.v1, keeper-workflow.v1, keeper-siem.v1)
**noop_verified=0**
**schemas_live_proven=3**
**families_failed_or_partial=2** (keeper-scim.v1 endpoint ID 0 invalid, jit-access.v1 target record missing)
