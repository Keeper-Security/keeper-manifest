# 2026-06-03 Lab Live Proof

Sanitized evidence captured against the Keeper Manifest lab tenant on 2026-06-03.
This file records command shapes and outcomes only; it does not contain tenant URLs,
real emails, device tokens, passwords, TOTP values, KSM config material, or secret UIDs.

## Auth Paths

| Path | Sanitized shape | Outcome |
|---|---|---|
| KSM login helper | `KEEPER_MANIFEST_LOGIN_HELPER=ksm KEEPER_MANIFEST_KSM_CONFIG=<ksm-config.json> KEEPER_MANIFEST_KSM_CREDS_RECORD_UID=<lab-admin-record>` | Used for the live pytest suite. |
| Device-token config | `KEEPER_CONFIG=<keeper-config.json>` | Used for enterprise online validate. |

## Command Evidence

| Command shape | RC | Outcome |
|---|---:|---|
| `keeper-manifest --provider commander plan examples/vault-record-types.yaml` | 2 | Live Commander sync succeeded; real delta was `+2 create` for record types `breakGlassAdmin` and `serviceAccount`. |
| `KEEPER_LIVE_TENANT=1 KEEPER_LIVE_KSM_CONFIG=<ksm-config.json> KEEPER_LIVE_KSM_RECORD_UID=<lab-admin-record> pytest tests/live/` | 1 | Captured run produced `7 passed, 2 skipped, 1 failed` in about 52s. The failure was isolated to inherited KSM-helper env in the enterprise device-token subprocess, not product behavior. |
| `KEEPER_CONFIG=<keeper-config.json> keeper-manifest --provider commander validate tests/fixtures/examples/enterprise-teams/environment.yaml --online` | 0 | `stage 5: 3 create, 0 update, 0 delete-candidates, 0 conflicts, 0 noop, 20 skip`; `ok: keeper-enterprise.v1 (3 uid_refs); online: 20 enterprise objects`. |
| `KEEPER_MANIFEST_SMOKE_PAM_CONFIG_UID=<pam-config-uid> pytest tests/live/test_workflow_live.py` | 0 | `test_workflow_create_and_delete` passed; full workflow create, verify, and delete round-trip completed in about 10.4s. |

## Green Live Tests

The captured live pytest evidence includes these green surfaces:

| Surface | Evidence | Level proven |
|---|---|---|
| `keeper-ksm.v1` | `test_ksm_lifecycle_live`, `test_ksm_usage_live` | KSM app create/delete helper path, one-time token generation, app share readback, config output, and usage report. |
| `epm-policy.v1` | `test_epm_policy_live` | EPM policy add, verify by list, delete, verify absent. |
| `keeper-scim.v1` | `test_scim_apply_live` | Structural enterprise node create via `keeper-manifest apply`, verify in enterprise snapshot, teardown. |
| `keeper-workflow.v1` | `test_workflow_live.py` | Workflow create, readback, delete on a lab PAM config UID. |

Summary for this capture: 8 green live test functions are documented (`7` from
the main live-suite run plus the focused workflow test), enterprise online
validate returned 20 enterprise objects, and SaaS rotation remains skipped
pending a provisioned PAM user UID.

## Open Gap

`keeper-saas-rotation.v1` live smoke requires both:

```bash
KEEPER_MANIFEST_SMOKE_PAM_CONFIG_UID=<pam-config-uid>
KEEPER_MANIFEST_SMOKE_PAM_USER_UID=<pam-user-uid>
pytest tests/live/test_saas_rotation_live.py
```

The lab registry had a PAM config UID but no provisioned PAM user UID on
2026-06-03. The focused SaaS rotation proof therefore remains skipped pending
PAM user provisioning. No SaaS rotation apply proof is claimed here.
