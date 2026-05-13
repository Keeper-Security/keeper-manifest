# Preview-gated families classification audit (2026-05-14)

**HEAD:** `7395c34`  
**RR:** `latest=7395c34 | promotable=0 | upstream-gap-mislabeled=9 | needs-investigation=0 | reorient-decision=PROCEED`

Subagent mission: classify the nine matrix rows that were preview-labeled on `plan` and/or `apply` columns, honest re `apply(commander)` vs REST/kubectl/terraform, and document why **none** were promoted to `live` `x-keeper-live-proof` (no Commander apply + idempotent NOOP proof executed in this pass).

## Classification table

| Family | Provider mixin (`_commander_mixins/`) | Gate / implementation | Schema `x-keeper-live-proof` | Verdict |
|--------|----------------------------------------|----------------------|-------------------------------|---------|
| `ai-token.v1` | **missing** — uses `AiTokenProvider` (REST) | No Commander path; endpoint override contract | *(schema file not in-tree; models only)* | **UPSTREAM-GAP** (mislabeled as Commander-preview) |
| `keeper-ai-policy.v1` | **missing** — uses `AiPolicyProvider` (REST) | No Commander path | *(schema file not in-tree)* | **UPSTREAM-GAP** |
| `keeper-epm.v1` | **n/a** — PEDM apply lives on `_WorkflowEpmMixin.apply_epm_policy_plan` | **CLI raises `CapabilityError` on `plan` when `provider != mock`** (`keeper_manifest/cli/main.py`); Pedm hooks exist but are unreachable for this family via public CLI | *(schema file not in-tree)* | **UPSTREAM-GAP** |
| `keeper-integrations-events.v1` | **missing** — `IntegrationsEventsProvider` | REST/env; no dedicated Commander apply branch in CLI | *(schema file not in-tree)* | **UPSTREAM-GAP** |
| `keeper-integrations-identity.v1` | **missing** — `IntegrationsIdentityProvider` | REST/env; no dedicated Commander apply branch in CLI | *(schema file not in-tree)* | **UPSTREAM-GAP** |
| `keeper-k8s-eso.v1` | **missing** — `K8sEsoProvider` (`kubectl`) | Non-Commander delivery; `apply` dispatched via `K8sEsoProvider` even under `--provider commander` | `upstream-gap` (updated `since_pin` `7395c34`) | **UPSTREAM-GAP / non-Commander** |
| `keeper-pam-extended.v1` | **partial** — `apply_pam_extended_plan` in `_commander_mixins/rotation.py` | Commander **slice-only** (`pam extended`); `gateway_configs` / `service_mappings` → `unsupported_capabilities` conflicts | `scaffold-only` (schema body) | **PARTIAL Commander** — not promoted (no live NOOP proof) |
| `keeper-siem.v1` | **missing** — `SiemProvider` | REST/env | *(schema file not in-tree)* | **UPSTREAM-GAP** |
| `keeper-terraform.v1` | **missing** — `TerraformProvider` | `terraform` CLI; CLI always uses `TerraformProvider` for apply | *(schema file not in-tree)* | **UPSTREAM-GAP / non-Commander** |

## Phase 2 (live E2E)

**Skipped for all families:** none qualified as **PROMOTABLE** under the mission definition (real Commander apply verifiable end-to-end with NOOP replan). Credentials were present under `~/.keeper/` but no honest Commander-backed family in the set met the bar without code changes or out-of-scope cluster/Terraform proof.

## Docs / matrix actions taken

- `docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md` — removed preview labels where misleading; set `apply(commander)` to `warning` except **partial** for `keeper-pam-extended.v1`; `keeper-epm.v1` `plan` → **partial**.
- `docs/CAPABILITY_STATUS.md` — consolidated upstream-gap bullets for these integrations under **Not planned (upstream gap)**.
- `keeper_manifest/core/schemas/keeper-k8s-eso/keeper-k8s-eso.v1.schema.json` — `x-keeper-live-proof.status` → `upstream-gap`, `since_pin` → `7395c34`.

## Net matrix semantics (this audit)

- **Preview columns → honest `yes` / `partial` / `warning`:** 9 rows reconciled (no remaining `preview` on those rows).
- **`apply(commander)` `preview` → `warning` or `partial`:** 9 (all formerly Commander-preview cells are now upstream-gap or slice-only partial).
