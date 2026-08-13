# 2026-06-03 MSP Live Proof

Sanitized evidence captured against the Keeper Manifest MSP lab tenant on
2026-06-03. This file records plan-level evidence for
`msp-target-admin-bootstrap.v1` and apply-level evidence for
`msp-environment.v1`; it does not contain tenant URLs, real emails, device
tokens, passwords, TOTP values, KSM config material, managed-company IDs, or
secret UIDs.

## Auth Nuance

| Path | Sanitized shape | Outcome |
|---|---|---|
| Fresh MSP full login via KSM | `<msp-ksm-login> keeper-manifest --provider commander ...` | MSP managed-company create/apply succeeded. This is the working path for MSP create-apply. |
| Persistent-login device-token config | `KEEPER_CONFIG=<msp-commander-config.json> keeper-manifest --provider commander ...` | MSP planning worked, but managed-company CREATE returned `access_denied: required privilege`. MSP create-apply therefore requires a full-login MSP admin session, not only a persistent-login device token. |

## Apply Round-Trip (msp-environment.v1)

| Step | Sanitized command shape | RC | Outcome |
|---|---|---:|---|
| CREATE | `<msp-ksm-login> keeper-manifest --provider commander apply --auto-approve <disposable-manifest>` | 0 | Created one clearly labelled disposable managed company, `ZZ-DISPOSABLE-SMOKE-<ts>`, with 1 seat and `businessPlus`. The 30 pre-existing managed companies were untouched and appeared as noop/unmanaged rows in the plan. |
| VERIFY | `<msp-ksm-login> keeper-manifest --provider commander plan <disposable-manifest>` | 2 | Re-plan resolved the new managed company live. The delta was near-idempotent, not perfectly clean: one benign update row (`~1 update`) remained for fresh managed-company field re-normalization. |
| TEARDOWN | `<msp-ksm-login> Commander msp-remove <id> -f` | 0 | Surgical single-managed-company teardown removed only the disposable managed company. Managed-company total returned from 31 to 30; the original 30 managed companies were still present, and the disposable row was confirmed gone. |

This promotes the `msp-environment.v1` MSP lab proof from plan-level to
apply-level for create, live verify, and surgical teardown. The verified
re-plan behavior is near-idempotent: the freshly created managed company was
found live, but one minor update row remained.

## Resolved Delete Safety - managed-company marker gate

A dry `plan --allow-delete` against an empty MSP manifest previously planned
`-31 delete`: every managed company in the tenant, including pre-existing
unmanaged companies with no Keeper Manifest ownership marker. That behavior is
now resolved in the planner: omitted live managed companies are DELETE
candidates only when their live `manager` field matches the manifest manager.
Unmarked or foreign-managed companies are SKIP rows even under `--allow-delete`.

The live proof teardown deliberately did **not** use manifest `--allow-delete`;
it used the surgical single-managed-company Commander `msp-remove <id> -f` path.
Commander exposes no persisted per-MC Keeper Manifest ownership marker today, so
live manifest-driven managed-company deletion is effectively disabled against
real tenants on the safe side. Live MSP managed-company removal remains an
explicit `msp-remove` operation until Commander exposes a durable marker/readback
surface.

## Plan-Level Evidence

| Family | Command shape | RC | Outcome |
|---|---|---:|---|
| `msp-environment.v1` | `KEEPER_CONFIG=<msp-commander-config.json> keeper-manifest --provider commander plan examples/msp/02-with-modules.yaml` | 2 | Live Commander sync succeeded; real delta was `+1 create` for managed company `Example Partner`. This row is retained as the earlier device-token planning proof; apply-level proof is recorded above with fresh KSM full login. |
| `msp-target-admin-bootstrap.v1` | `KEEPER_CONFIG=<msp-commander-config.json> keeper-manifest --provider commander plan examples/05-msp-target-admin-bootstrap/manifest.yaml` | 0 | Authenticated sync and idempotent plan against already bootstrapped state; clean noop (`+0/~0/-0`). No new destructive apply proof was added on 2026-06-03 because the family is create-once, provisions an enterprise admin user on a reserved domain, and has no safe automated teardown path without user deletion and reserved-domain reuse risk. |

## Scope Boundary

This 2026-06-03 MSP capture proves authenticated MSP planning for both
families and adds create/verify/surgical-teardown apply proof for
`msp-environment.v1`. It does not add new destructive apply proof for
`msp-target-admin-bootstrap.v1`.
