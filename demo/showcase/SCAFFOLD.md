# SCAFFOLD — `demo/showcase/`

Single-tenant demo. Seven manifests covering the core supported + preview-gated family set, run against `admin@acme.com` (lab tenant).

This is the directly-ported equivalent of the original multi-directory keeper-manifest demo layout (`01-pam/`, `02-vault/`, etc.), flattened into a single tenant for a fast walkthrough.

## Layout

```text
demo/showcase/
├── DEMO.md                    # operator-facing runbook (credentials, RBI access, devil's advocate)
├── apply-all.sh               # convenience runner
├── 01-pam-environment.yaml    # pam-environment.v1
├── 02-vault-and-ksm.yaml      # keeper-vault.v1 + record set
├── 03-vault-sharing.yaml      # keeper-vault-sharing.v1
├── 04-ksm.yaml                # keeper-ksm.v1 (KSM application + record shares)
├── 05-jit-and-rotation.yaml   # jit-access.v1 (preview-gated apply, plan works)
├── 06-saas-rotation.yaml      # keeper-saas-rotation.v1 (preview-gated apply, plan works)
└── 07-policy.yaml             # keeper-policy.v1 (preview-gated apply, plan works)
```

## Family release-status (per Atlassian audit 2026-05-14)

| Manifest | Family | Tag | Why |
|---|---|---|---|
| `01-pam-environment.yaml` | `pam-environment.v1` | `closing-live-evidence-needed` | Apply path wired in providers; live test exists; evidence not committed |
| `02-vault-and-ksm.yaml` | `keeper-vault.v1` | `closing-live-evidence-needed` | Apply works idempotently; evidence not committed |
| `03-vault-sharing.yaml` | `keeper-vault-sharing.v1` | `closing-live-evidence-needed` | Apply hits Keeper API for share grants; evidence not committed |
| `04-ksm.yaml` | `keeper-ksm.v1` | `closing-ksm-wiring-needed` | Wiring depends on Keeper Vault → KSM app creation; live test thin |
| `05-jit-and-rotation.yaml` | `jit-access.v1` | `tracking-upstream-commander-workflow` | Plan works; apply waits on Commander Workflow Support (TBD per PAM Gateway 1.8.0 release tracker) |
| `06-saas-rotation.yaml` | `keeper-saas-rotation.v1` | `tracking-upstream-commander-workflow` | Plan works; apply waits on rotation router shipping |
| `07-policy.yaml` | `keeper-policy.v1` | `closing-live-evidence-needed` | Apply needs enterprise role IDs; evidence not committed |

## How to use

Read `DEMO.md` for the operator runbook. The agent-facing summary:

```bash
# Schema-only validate (no credentials)
keeper-manifest validate demo/showcase/01-pam-environment.yaml

# Full plan against mock provider (no credentials)
keeper-manifest --provider mock plan demo/showcase/01-pam-environment.yaml --json

# Plan against live tenant (needs Commander session)
keeper-manifest --provider commander plan demo/showcase/01-pam-environment.yaml --json

# Apply to live tenant (mutation)
keeper-manifest --provider commander apply demo/showcase/01-pam-environment.yaml --json
```

## Where to land work

| Change | Land here |
|---|---|
| New showcase manifest | New `0N-<name>.yaml` in this dir + update `DEMO.md` table |
| Family release-status edit | This file's table above + `../SCAFFOLD.md` taxonomy |
| Apply driver | `apply-all.sh` |

## Audit notes (2026-05-14)

- Recon §1 flagged: `demo/showcase/` had no `SCAFFOLD.md` prior to this file.
- Recon §2 flagged: `keeper-manifest-staging/demo/` (this whole tree) is currently untracked in git (`chore/initial-drop` branch shows `?? demo/`). Intentional — operator directive is "no push yet".
- Stream 1 finding: when public push happens, this subtree carries the highest-value artefact for the single-tenant walkthrough.
