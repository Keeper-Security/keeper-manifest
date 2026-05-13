# SCAFFOLD — `demo/`

The `demo/` tree contains two parallel demo modes. Both are working artefacts; neither is committed to the public `keeper-manifest` repo yet (per operator directive 2026-05-14: "no push until go").

## Layout

```text
demo/
├── showcase/      # single-tenant showcase — 7 manifests on admin@acme.com
└── msp-lab/       # multi-tenant MSP demo — 5 managed companies on the MSP lab tenant
```

| Subtree | Mode | Scope | Apply target |
|---|---|---|---|
| [`showcase/`](./showcase/SCAFFOLD.md) | Single-tenant | 7 manifests covering pam-environment / vault / vault-sharing / ksm / jit / saas-rotation / policy | `admin@acme.com` (lab tenant) |
| [`msp-lab/manifests/`](./msp-lab/manifests/SCAFFOLD.md) | Multi-tenant | 5 managed companies provisioned via `msp-environment.v1`, each with its own family set | MSP admin (KSM record `gu9SvWBHRlPsmRhtjvRX9A`) → 5 MCs |

## Which mode to use

- **`showcase/`** — what Craig sees when he runs through the single-tenant keeper-manifest demo flow. Familiar shape. Single account. Fastest to demo.
- **`msp-lab/`** — what Craig sees for the "MSP + multi-MC + complete Commander declarative coverage" pitch. The 5-MC structure mirrors a real customer engagement.

Both should validate (`keeper-manifest validate`) and plan against the mock provider (`keeper-manifest plan --provider mock`) without credentials.

## Release-status taxonomy

Per the Atlassian alignment audit (2026-05-14), every family declared inside this demo tree carries one of these tags:

| Tag | Meaning |
|---|---|
| `supported-verified` | Live apply path exists in code, schema is current, evidence log committed |
| `closing-ksm-wiring-needed` | Apply path exists in code, needs KSM wiring + a live proof run |
| `closing-live-evidence-needed` | Live apply runs, evidence log NOT yet committed |
| `tracking-upstream-keeper-drive` | Upstream feature (Keeper Drive) NOT yet GA — `FeatureFlag.KEEPER_DRIVE`, V1 in design |
| `tracking-upstream-kepm-v2` | KEPM v2.0/2.1/2.2 roadmap (AI Agent, NHI agent, agent-policy families) |
| `tracking-upstream-msp-transfer` | Commander `mc-transfer-*` verbs designed 2025-11-24, not yet in master |
| `tracking-upstream-commander-workflow` | Commander Workflow Support TBD per PAM Gateway 1.8.0 release tracker |
| `retired-design` | Legacy marker in historic schemas — removed families are deleted from `SCHEMA_RESOURCE_BY_FAMILY` instead of lingering as registry clutter |

The taxonomy lives in docs (not in directory structure) per operator directive — light-touch labelling.

## Apply order (msp-lab)

1. `00-msp-environment.yaml` — provisions the 5 MCs (mutates the MSP parent tenant).
2. Per-MC follow-ups: switch to MC, then apply the MC-specific family set. See `msp-lab/manifests/SCAFFOLD.md`.

## Apply order (showcase)

See `showcase/SCAFFOLD.md`. Loosely: validate → plan → apply pam-environment → vault → vault-sharing → ksm → jit → saas-rotation → policy.

## Operator-facing docs

- `showcase/DEMO.md` — single-tenant runbook with credential setup
- `msp-lab/RUNBOOK.md` — _to be authored_ — MSP admin + 5-MC walkthrough
