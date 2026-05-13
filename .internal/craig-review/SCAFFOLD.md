# Craig-review demo — operator scaffold

Internal-only documentation for provisioning / teardown of the Craig Lurey narrative MC on the MSP lab tenant (`msplab`). Customer-visible `demo/` stays untouched; all artifacts live under `.internal/craig-review/`.

## File inventory

| Path | Purpose |
| --- | --- |
| `manifests/00-msp-add-craig-review.yaml` | Additive MSP manifest (`managed_companies[]` contains only `craig-review`). |
| `manifests/01-bootstrap-craig-admin.yaml` | Commander bootstrap for `demoview@augenblik.eu`. |
| `manifests/02-pam-environment.yaml` | Gateway/config/machines/MySQL/RBI twins. |
| `manifests/03-keeper-ksm.yaml` | KSM app/client/OTAT + readme share. |
| `manifests/04-keeper-vault-and-records.yaml` | Orientation + credential mirror rows. |
| `manifests/05-rotation-and-workflow.yaml` | Rotation policy for the demo vault rotation-target record. |
| `manifests/05-keeper-workflow.yaml` | Paired workflow approval gate on the same rotation-target record (MSP operator approver). |
| `manifests/06-ai-token-broker.yaml` | Broker identities + scopes for `keeper-manifest run`. |
| `manifests/README.md` | Schema reconciliation / substitutions log. |
| `launchers/bash/*.sh` | Commander `pam tunnel start` helpers with `<populated-after-apply>` UID placeholders. |
| `launchers/run/*.run.sh` | Broker-wrapped equivalents (`keeper-manifest run`). |
| `mcp/*.json` | Claude Desktop + Cursor MCP stubs (MSP vs MC scope). |
| `mcp/README.md` | Install guidance + trust posture reminders. |
| `README.md` | Craig-facing narrative (safe to share after redaction if needed). |
| `evidence/` | Captured validate/plan transcripts from offline gates. |
| `scripts/remediate_demoview_totp.py` | One-shot, idempotent remediation script — adds a `oneTimeCode` typed field to demoview's stash record (`bKJ3p5UdopFeVT7w54qaVw`) so it matches the post-2026-05-15 TOTP-at-creation contract. Re-runs are NOOP when the field is already populated. Authenticates via `KsmLoginHelper` (same surface every other live command uses). Evidence: `evidence/applied-stash-record-post-totp.json`. |

## Apply sequence (recommended)

1. **Preflight**: Confirm no conflicting MC name `craig-review`, confirm `demoview@augenblik.eu` is on a reserved domain (no mailbox needed; credential stashes in the operator vault), snapshot MSP Commander config (`KEEPER_CONFIG`).
2. **Phase A — Topology**: `python3 -m keeper_manifest.cli apply manifests/00-msp-add-craig-review.yaml --provider commander` (MSP session).
3. **Phase B — Admin bootstrap**: Apply `01-*` still as MSP parent identity; Commander stashes credentials into MSP operator vault—**record `stashed_record_uid`** for One-Time Share delivery.
4. **Phase C — Vault rows**: Apply `04-*` inside MC context (switch-to-MC or rely on manifest families that honor `target_mc`; pam/vault manifests here omit embedded pins—manual Commander scope discipline required).
5. **Phase D — KSM**: Apply `03-*` (`target_mc` embedded).
6. **Phase E — PAM**: Apply `02-*` once hosts/network placeholders are reconciled with Rocky lab inventory.
7. **Phase F — Policy + workflow + broker**: Apply `05-rotation-and-workflow.yaml` and paired `05-keeper-workflow.yaml`, then stage `06-*` broker definitions as documentation until acquisition wiring is ready.

> Exact Commander context switching nuances belong in MSP lab runbooks—the manifests intentionally avoid fictitious CLI flags.

## Secret handling

- No plaintext passwords ship in-repo (`REPLACE_ME`, `ROTATION_DEMO_PLACEHOLDER`, etc.).
- Real secrets originate from Commander/PAM rotation outputs or bootstrap stash flows.
- Forward Craig’s login via **Keeper One-Time Share** from the MSP vault stash record—never email raw credentials.

## RBI URL substitution

Default RBI targets assume loopback Manifest UIs:

| Session | Command |
| --- | --- |
| MSP UI | `keeper-manifest webui --port 8080` |
| MC UI | `KEEPER_MANIFEST_TARGET_MC=craig-review keeper-manifest webui --port 8081` |

Update `02-pam-environment.yaml` URLs/patterns if binding to non-loopback interfaces (must pair with `--insecure-bind --token …` per CLI help).

## Post-apply tasks for operators

1. Fill launcher `TARGET_RECORD_UID` placeholders from Commander tunnel/machine records.
2. Smoke RBI sessions from Craig’s vault after gateways synchronize.
3. Capture planner JSON for auditor sanity (`plan … --provider commander --json`).
4. Optional: run `keeper-manifest run --dry-run` per identity to prove broker manifests parse.
5. **TOTP delivery**: open the stash record (`bKJ3p5UdopFeVT7w54qaVw`) in the Keeper Vault, send a One-Time Share that includes the master password **and** the `oneTimeCode` (`otpauth://` URI). Craig pastes the URI into Google Authenticator / Authy / Keeper / 1Password at first login; the account is then TOTP-protected. If the stash record is missing `oneTimeCode`, run `python3 .internal/craig-review/scripts/remediate_demoview_totp.py` (idempotent NOOP when already populated).

## Teardown

1. Delete vault/KSM/PAM artifacts per tenant hygiene scripts (follow MSP lab teardown conventions).
2. Remove MC via `msp-environment` manifest that excludes `craig-review` combined with `--allow-delete`, **only** after backups—msp diff SKIP semantics prevent accidental deletes without the flag.
3. Purge local MCP configs if laptops borrowed.

## Evidence hygiene

Re-run offline gates whenever manifests change:

```bash
for f in .internal/craig-review/manifests/*.yaml; do
  python3 -m keeper_manifest.cli validate "$f"
done | tee .internal/craig-review/evidence/validate-summary.txt
```

Re-run offline gates whenever manifests change. All Craig-review YAML files—including `06-ai-token-broker.yaml`—should validate green in a clean checkout once schemas are packaged.
