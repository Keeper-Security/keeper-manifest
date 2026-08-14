# Upstream-blocker ledger - keeper-manifest

These capabilities wait on named Keeper product APIs.
They are upstream surface dependencies, not local implementation gaps.
Each row names the concrete Commander or product surface needed and the known arrival path.

Last rechecked: 2026-07-24 against Commander 18.0.13. Current release-surface
verdicts: UNBLOCKED=2 (`pamGitHubConfiguration`, native KSM usage report),
PARTIAL_UNBLOCK=6 (CyberArk import, CNAPP, NSF, Bitwarden import,
`import --no-shortcuts`, trial `whoami` diagnostic fix), STILL_BLOCKED=16
canonical upstream-gap families. Canonical support counts remain 58 families,
21 Commander-backed, 17 partial, 2 REST/env, 2 CLI-shim, 16 upstream-gap.

| Family / slice | Upstream surface | Target | Workaround today |
|----------------|-----------|--------|-----------------|
| `nhi-agent.v1` | NHI PAM identity lifecycle and readback API | Roadmap-aligned with Keeper NHI inventory/governance work; STILL_BLOCKED in Commander 18.0.13 because no lifecycle writer/readback shipped | Schema and mock plan work; keep field model aligned with product roadmap |
| `ai-agent.v1` | AI agent lifecycle API | Roadmap-aligned with Keeper AI governance work; STILL_BLOCKED in Commander 18.0.13 because no lifecycle writer/readback shipped | Schema and mock plan work; keep field model aligned with product roadmap |
| `pqc-policy.v1` | Tenant PQC policy verb | Unscheduled | None - policy must be configured via Admin Console |
| `cloud-jit.v1` (full lifecycle) | Declarative JIT request/approve/revoke hook | Vendor PAM v0.2.0 | `pam workflow` + `pam access` primitives for manual JIT sessions |
| `jit-access.v1` (policy lifecycle) | Declarative JIT policy request/approve/revoke | Vendor PAM v0.2.0 | JIT settings (`pam project import jit_settings`) are wired today; full policy lifecycle waits on Vendor PAM GA |
| `gateway-ha.v1` (topology/health) | Full HA cluster topology and health-policy API | Unscheduled | `max_instances` wired via `pam gateway set-max-instances`; cluster topology must be configured via Admin Console |
| `keeper-ksm.v1` record-share/app-scope readback | Stable Commander KSM app inventory exposing app scopes plus record-share bindings after apply | PARTIAL_UNBLOCK in 18.0.13: native `secrets-manager usage` is available for reporting, but app-scope/share readback remains incomplete | Mock/offline tests cover NOOP with `_noop_if_applied`; live Commander 18.x replans record-share creates/app-scope updates |
| `keeper-drive.v1` readback | Stable Commander Drive list-folders/list-files API with usable folder/file keys after create | Release target TBD | Mock/offline tests cover NOOP with `_noop_if_applied`; re-apply is safe; live Commander 18.x emits CREATE until readback lands |
| `pam-connection-profile.v1` DELETE | No remove-connection-profile Commander verb | Unscheduled | Delete via Admin Console |
| `db-access-policy.v1` RBAC | No DB-level grant/RBAC policy verb | Unscheduled | PAM tunnel + connection profile as the session boundary |
| `keeper-policy.v1` audit-policy rows | No Commander audit-enforcement verb | Unscheduled | Configure audit policy via Admin Console; non-audit enforcements are fully wired |
| `keeper-enterprise.v1` enforcement readback | Commander `/enterprise` API does not return written enforcements | Unscheduled | Re-apply is idempotent; `--plan-ignore-fields enforcements` suppresses perpetual UPDATE noise |
| `keeper-pam-extended.v1` rotation schedules | No named-schedule Commander API | Unscheduled | Per-record rotation via `rotation-policy.v1` |
| `pam_settings` / `ssl_verification` | perpetual UPDATE drift | Commander `get --format json` does not return these fields, so each plan cycle shows spurious updates. Commander structured output closes the drift. Workaround: omit them and configure via Console until manifest-level `ignore_drift` ships. | upstream-gap |
| `slack-approval-gate.v1` | Keeper-owned Slack approval **receipt** issue/verify/consume API (KC-1327 setup helpers landed; KC-1368 receipt lifecycle still in progress) | STILL_BLOCKED | Mock/schema only; external bridge until receipt API ships |
| `mcp-server-allowlist.v1` / `mcp-secrets-binding.v1` | No Commander MCP allowlist or binding enforcement verb | STILL_BLOCKED in Commander 18.0.13 | Schema validation and mock plan work; apply enforcement waits on a Commander hook |
| `agent-memory-policy.v1` / `agentic-skill-policy.v1` | No Commander policy-engine hook for agent isolation | STILL_BLOCKED in Commander 18.0.13 | Validate + mock plan work; OWASP A3/AST10 posture declared in manifest until Commander hook ships |

## Recheck triggers

- Each Commander release → recheck `nhi-agent.v1`, `ai-agent.v1`, JIT lifecycle surfaces, CNAPP schema ownership, and CyberArk migration adoption hooks
- Vendor PAM v0.2.0 GA → recheck `cloud-jit.v1`, `jit-access.v1` policy lifecycle
- KSM readback stable → recheck `keeper-ksm.v1` record-share/app-scope NOOP
- Drive API stable → recheck `keeper-drive.v1` readback
- Commander enterprise API update → recheck `keeper-enterprise.v1` enforcement readback
- Any new PAM or MCP Commander surface → recheck `db-access-policy.v1`, `gateway-ha.v1` topology, `mcp-server-allowlist.v1`
