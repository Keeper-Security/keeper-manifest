# Demoview Multi-MC — Open Blockers

**Date**: 2026-05-15
**Branch**: `chore/initial-drop`
**Author**: persona-environments demoview closure subagent

---

## Status: PARTIAL — bootstrap + role attach landed live for all three MCs; share apply gated by upstream gaps

`msp-target-admin-bootstrap.v1` provisioned demoview-fintech / demoview-saas /
demoview-healthcare directly into each MC as Keeper Administrator without any
operator-side invite acceptance. The hard constraint (zero manual invite
acceptance) is met for the bootstrap + role-membership half of the demo flow.

The remaining two gaps below do **not** require a code-level fix to keeper_manifest;
they are upstream / lifecycle gaps documented for transparency.

---

## Gap 1 — `keeper-vault-sharing.v1` apply path requires a marker shared folder

**Symptom** (from `apply --provider commander` against `13-demoview-share.yaml`):

```
provider error: keeper-vault-sharing apply requires a marker shared folder uid.
Next: pass --folder-uid or set KEEPER_DECLARATIVE_FOLDER
```

**Cause**: the `_apply_sharing_plan` mixin (
`keeper_manifest/providers/_commander_mixins/sharing.py:73-86`) writes sidecar
metadata records ("markers") into a pre-provisioned shared folder so that the
declarative-state diff engine has somewhere to record the manifest's manager
+ uid_ref pairing. The lab tenant does not currently have a marker folder
provisioned for the MSP scope.

**Mitigation today**: validate + plan succeed cleanly. The `13-*.yaml` file in
each MC's environment dir is parked-but-correct: as soon as the operator
provisions a marker folder and exports `KEEPER_DECLARATIVE_FOLDER=<uid>` (or
passes `--folder-uid`), the apply will land.

**Mitigation tomorrow**: when the V9b record-share lifecycle ships (see
`keeper_manifest/core/schemas/keeper-vault-sharing/keeper-vault-sharing.v1.schema.json`
`x-keeper-live-proof.notes`), the manifest gains a `share_folders[].kind=record`
row that moves orientation + governance records into the demoview shared
folder. Until then, demoview's "see vault records" comes via Admin Console
compliance reports — not via personal-vault sharing.

**Why this is acceptable for the demo**: the demoview is a Keeper Administrator
of each MC. Logging in via Web Vault gives them Admin Console with full visibility
into the MC's nodes / users / roles / KSM apps / PAM resources / vault records
(via compliance reports). The personal-vault visibility is a UX nice-to-have, not
a hard constraint.

---

## Gap 2 — `auth-as-user` server-side TOTP enrolment surfaces `session_token` race

**Symptom** (in `apply-11-demoview-bootstrap.stderr` for all three MCs):

```
WARNING:keeper_manifest.providers.commander.msp_target_admin_bootstrap:
auth-as-user failed for demoview-<archetype>@augenblik.eu:
[msp-target-admin-bootstrap.v1] login as demoview-<archetype>@augenblik.eu
succeeded but sync_down failed: KeeperApiError: session_token: Your Keeper
session needs to be refreshed. Please logout and login again.
```

**Cause**: the auth-as-user wire (`auth_as_user.py:authenticate_as_bootstrapped_user`)
authenticates as the freshly-bootstrapped user, hits a forced master-password
rotation (`Resetting expired Master Password.`), and then runs `api.sync_down`.
The session token issued for the rotated password is sometimes rejected by the
backend before it propagates fully — a known transport-layer race documented
in `apply-01-bootstrap-admin.stderr` for the original persona-envs build.

**Mitigation today**: the provider falls back to the **legacy seed-stash path**:
the `oneTimeCode` typed field of the stash record carries the
`otpauth://totp/...` URI with the locally-generated TOTP seed. Operators hand
this URI (or the equivalent QR code) to Craig at first-login time. Craig scans
the QR in his authenticator app and the seed becomes active.

**Verification**: `verify-demoview-stash-shape.json` confirms all three stash
records carry the four-field shape `[login, password, url, oneTimeCode]` with
a valid `otpauth://` URI in the `oneTimeCode` field.

**This is NOT an invite-acceptance step** — the user is fully provisioned and
already has Keeper Administrator role membership; TOTP enrolment is a
self-service action taken by the user themselves at first login. The "no
manual invite acceptance" constraint remains satisfied.

---

## Per-MC outcome summary

| MC | Bootstrap | Role attach | Share apply | Stash record |
|----|-----------|-------------|-------------|--------------|
| acme-fintech | ✓ live (UID 1414182406717459) | ✓ Keeper Administrator | gated on Gap 1 | `Rl9_k9knliXXitOzGpVnAw` |
| acme-saas | ✓ live (UID 1414186701684751) | ✓ Keeper Administrator | gated on Gap 1 | `xt0LiZrdhJ_c7-2hu1U-hQ` |
| acme-healthcare | ✓ live (UID 1414190996652047) | ✓ Keeper Administrator | gated on Gap 1 | `qpQy1kldGmGtD9n6idTaug` |

Navigation record (MSP scope) — `BrXrP6QJixvUWNbApzrxGw` (`MSP — Demo View Credentials (Per-MC Index)`).

---

## Reproduction (operator-side)

```bash
export KEEPER_MANIFEST_LOGIN_HELPER=ksm
export KEEPER_MANIFEST_KSM_CREDS_RECORD_UID=gu9SvWBHRlPsmRhtjvRX9A
export KEEPER_MANIFEST_KSM_CONFIG="$HOME/.keeper/ksm-config.json"
unset KEEPER_EMAIL KEEPER_PASSWORD KEEPER_CONFIG

# Per-MC: bootstrap (creates user + role attach + TOTP seed-stash)
python3 -m keeper_manifest --provider commander apply \
  .internal/environments/acme-fintech/11-demoview-bootstrap.yaml \
  --auto-approve

# Per-MC: belt-and-braces role attach (idempotent)
python3 -m keeper_manifest --provider commander apply \
  .internal/environments/acme-fintech/12-demoview-role-attach.yaml \
  --auto-approve

# Verification: confirm Keeper Administrator role membership
python3 -m keeper_manifest --provider commander \
  report external-roles --target-mc acme-fintech --format json | jq '.roles[] | select(.name=="Keeper Administrator")'
```

The same recipe applies for acme-saas and acme-healthcare with the appropriate
manifest paths.
