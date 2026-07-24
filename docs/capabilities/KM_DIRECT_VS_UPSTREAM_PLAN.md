# KM Direct vs Upstream Plan (Commander 18.0.13)

Scope: answer Q1/Q2 with evidence from Keeper Manifest repo, installed `keepercommander` 18.0.13 (`.venv-e2e`), and Keeper docs. No live tenant. Unknowns marked. Rechecked 2026-07-24.

Sources consulted:
- `docs/capabilities/GAP_ANALYSIS.md` (capability gaps + partials)
- `docs/capabilities/COMMANDER_SERVICE_MODE.md` (service-mode scope limits)
- `keepercommander` 18.0.13 modules in `.venv-e2e` (notably: `commands/pam/gateway_helper.py`, `commands/pam/router_helper.py`, `commands/discoveryrotation.py`, `commands/tunnel_and_connections.py`, `commands/pam_cloud/pam_privileged_access.py`, `commands/automator.py`, `commands/audit_alerts.py`, `commands/email_commands.py`, `commands/sso_cloud/config_commands.py`, `commands/pam/cnapp_commands.py`, `commands/pam_import/cyberark_import.py`, `commands/ksm.py`, `enterprise.py`, `enforcement.py`)
- Keeper docs: `keeperpam-commands.md` (PAM connection command surface), Service Mode REST API docs

## Master Table

| Item | Type | Underlying primitive exists? | KM-direct workaround feasible? | How (API/module/endpoint) | Fidelity | Brittleness/risk | Recommendation |
|---|---|---|---|---|---|---|---|
| cloud-jit policy API | backend | no (gap in `GAP_ANALYSIS.md`) | no | none | none | backend missing | Blocked |
| JIT `rotation_on_release` hook | backend | no (gap in `GAP_ANALYSIS.md`) | no | none | none | backend missing | Blocked |
| scoped KSM creds API | backend | partial (KSM client create exists, no scoped ephemeral creds API) | partial | `keepercommander/commands/ksm.py` client creation; long-lived tokens only | partial | scope mismatch, security/debt | Blocked for true scoped creds; KM-direct only with static KSM clients |
| service-mode per-MC scoping | backend | no (service-mode key binds one session) | partial | run separate service-mode instances per MC | partial | operational overhead; no true scoping | Blocked (needs backend/MCP front-door) |
| nhi-agent | commander-code | no (only `commands/nhi_report.py`) | no | report-only audit events | none | backend/API missing | Upstream/blocked |
| ai-agent | commander-code | no evidence in commander | no | none | none | backend/API missing | Upstream/blocked |
| db-access-policy | commander-code | no evidence in commander | no | none | none | backend/API missing | Upstream/blocked |
| gateway-ha | commander-code | partial | partial | `pam/get_controllers`, `pam/set_controller_max_instance_count`, `pam/modify_controller` in `commands/pam/gateway_helper.py` | partial (max_instances + rename only) | internal PAM API | KM-direct now (max_instances only); upstream for full HA |
| pam-connection-profile list/delete | commander-code | partial | partial | `pam connection edit` only (docs `keeperpam-commands.md`); no list/delete verb | partial | record-schema coupling | Upstream PR (add list/delete verbs) |
| privileged-access list | commander-code | partial | partial | `PAMAccessGroupListCommand` exists; `PAMAccessUserListCommand` raises NotImplemented (`pam_privileged_access.py`) | partial | gateway action may be missing | Upstream PR (implement user list) |
| rotation schedules | commander-code | yes | yes | `router_get_rotation_schedules` in `commands/pam/router_helper.py`; schedule parsing in `commands/discoveryrotation.py` | partial | internal router API | KM-direct quick win; add upstream CLI verb later |
| audit-policy enforcement | commander-code | no (audit-policy rows fail closed) | no | none | none | backend/API missing | Upstream/blocked |
| enterprise enforcement readback | commander-code | partial | partial | enterprise data loader exposes `ROLE_ENFORCEMENTS` (`enterprise.py`), mapping to manifest not implemented | partial | mapping ambiguity | Upstream PR (expose enterprise enforcement list + stable JSON) |
| SIEM sinks | commander-code | yes | yes | `audit-alert` commands + webhook recipients (`commands/audit_alerts.py`) | partial (alerts vs full SIEM) | audit-alert API surface | KM-direct quick win |
| event automation rules | commander-code | partial | partial | `commands/automator.py` manages endpoints; rules still gap in `GAP_ANALYSIS.md` | partial | rules API missing | Upstream PR |
| outbound email | commander-code | yes | yes | `commands/email_commands.py` email-config CRUD stored as vault record | partial | config schema stability | KM-direct quick win |
| compliance / CMMC / DORA policies | commander-code | no (report-only) | no | compliance reports only (`commands/compliance.py`) | none | backend policy API missing | Blocked |
| CSPM remediation | commander-code | partial (`pam cnapp queue remediate`) | partial | `commands/pam/cnapp_commands.py`; `cnapp_helper.py` | partial | schema/readback/ownership missing | PARTIAL_UNBLOCK; schema-first before KM apply |
| ai-token | commander-code | no (KM uses REST override) | no | `keeper_manifest/providers/ai_token_provider.py` requires external REST | none | endpoint unknown | Blocked |
| ai-policy | commander-code | no (KM uses REST override) | no | `keeper_manifest/providers/ai_policy_provider.py` requires external REST | none | endpoint unknown | Blocked |
| workflow approval-unlock | commander-code | no (explicit cross-surface gap) | no | none | none | backend/Router API missing | Blocked |
| enterprise-info service-mode | commander-code | partial | partial | enterprise data via SDK (`enterprise.py`), but service-mode is PAM-focused transport | partial | session coupling; no per-MC scoping | KM-direct via SDK provider; service-mode gap remains |
| OIDC SSO | commander-code | partial | partial | SSO Cloud config commands exist (`commands/sso_cloud/config_commands.py`), OIDC fields absent per `GAP_ANALYSIS.md` | partial | backend/API dependency | Upstream PR when OIDC fields exposed |
| pamGitHubConfiguration | commander-code | yes | yes | `pam config new/edit --environment github`; `--github-id`, `--personal-access-token`, `--github-base-url` in `commands/discoveryrotation.py` | full for config create/edit flags | low | KM-direct now (wired/tested in `pam-environment.v1`) |
| KSM native usage report | commander-code | yes | yes | `secrets-manager usage --format json` in `commands/ksm.py` | full for reporting lane | low | KM-direct now (wired/tested with fallback) |
| CyberArk PAM import | commander-code | partial | partial | `pam project cyberark-import`; `commands/pam_import/cyberark_import.py` | partial | direct mutation without manifest plan/readback skeleton | Docs/probe now; upstream/request dry-run JSON skeleton before KM bridge |
| CNAPP remediation queue | commander-code | partial | partial | `pam cnapp config/queue`; `commands/pam/cnapp_commands.py`; `cnapp_helper.py` | partial | queue schema, ownership, and remediation idempotency not modeled | Schema design before KM apply bridge |
| NSF PAM/workflow support | commander-code | partial | partial | `nested_share_folder` helpers and NSF-aware PAM/KSM paths | partial | fixture/readback coverage missing | Add targeted NSF regression harness before claim |

## Q1 — Backend/Server-Blocked Items (Bypass Verdicts)

- cloud-jit policy API: **no bypass**. No Commander or REST primitive surfaced; `GAP_ANALYSIS.md` lists `cloud-jit.v1` as upstream gap.
- JIT `rotation_on_release` hook: **no bypass**. `GAP_ANALYSIS.md` notes `jit-access.v1` rotation_on_release waits on vendor PAM lifecycle APIs.
- scoped KSM creds API: **partial only**. Commander can create KSM clients (long-lived), but there is no scoped, short-lived credential minting API for `keeper-manifest run`.
- service-mode per-MC scoping: **no real bypass**. Service-mode API key binds one Commander session (`COMMANDER_SERVICE_MODE.md`). Only workaround is separate service-mode instances per MC.

## Q2 — Commander-Code-Change Items (KM-direct feasibility)

- **KM-direct feasible now (quick wins):** rotation schedules (router API), SIEM sinks (audit-alerts), outbound email (email-config), gateway HA `max_instances` only, `pamGitHubConfiguration`, native KSM usage report.
- **KM-direct feasible but risky/partial:** enterprise enforcement readback (data exists but mapping not done), pam-connection-profile list/delete (record parsing only), privileged-access group list only.
- **Genuinely blocked (no primitive):** nhi-agent lifecycle, ai-agent, db-access-policy, audit-policy enforcement, compliance/CMMC/DORA policy writers, AI token/policy, workflow approval unlock, cloud-jit policy, JIT rotation hook. CSPM/CNAPP moved to PARTIAL_UNBLOCK but remains schema-first.

## COMMANDER CHANGE PLAN (PR-ready targets)

Only items that should go upstream with concrete modules/verbs.

1) **Rotation schedules list**
   - Module: `keepercommander/commands/discoveryrotation.py`
   - Add verb: `pam rotation schedule list` (and JSON output)
   - Implementation: call `router_helper.router_get_rotation_schedules(...)` and format output.

2) **PAM connection profile list/delete**
   - Module: `keepercommander/commands/tunnel_and_connections.py`
   - Add verbs: `pam connection profile list`, `pam connection profile delete`
   - Implementation: list = scan record cache for `pamSettings.connection` + `pamSettings.portForward`; delete = remove those fields and save record.

3) **Privileged-access user list**
   - Module: `keepercommander/commands/pam_cloud/pam_privileged_access.py`
   - Add verb: `pam access user list`
   - Implementation: define `GatewayActionIdpUserList` in `pam/pam_dto.py` (if gateway supports), call `_dispatch_idp_action` and format output.

4) **Enterprise enforcement readback**
   - Module: `keepercommander/commands/enterprise.py`
   - Add verb: `enterprise enforcement list --format=json`
   - Implementation: consume enterprise loader `ROLE_ENFORCEMENTS` (from `enterprise.py`) and emit stable JSON for KM mapping.

5) **OIDC SSO config**
   - Module: `keepercommander/commands/sso_cloud/config_commands.py`
   - Add flags: `--oidc-*` settings for `sso_cloud_configuration_setting_set`
   - Requirement: backend must expose OIDC config fields via `ssocloud` proto.

6) **Gateway HA lifecycle**
   - Module: `keepercommander/commands/discoveryrotation.py` or new `commands/pam/gateway_ha.py`
   - Add verbs: `pam gateway ha set/list/delete`
   - Implementation: call `pam/get_controllers`, `pam/modify_controller`, and (if backend ships) HA topology endpoints.

7) **CNAPP schema/readback contract**
   - Module: `keepercommander/commands/pam/cnapp_commands.py`
   - Target: stable JSON for config/read and queue/remediation results suitable for manifest ownership.
   - Requirement: define Keeper Manifest desired-state model before applying queued remediations.

## Ranked Recommendation

1) **KM-direct now (quick wins):** rotation schedules, SIEM sinks, outbound email, gateway HA max_instances, `pamGitHubConfiguration`, native KSM usage report.
2) **Schema/probe first:** CyberArk adoption, CNAPP queue remediation, NSF fixtures, Bitwarden import guidance.
3) **Upstream PRs (need clean CLI/SDK):** connection profile list/delete, privileged-access user list, enterprise enforcement readback, OIDC SSO settings, gateway HA topology.
4) **Genuinely blocked:** cloud-jit policy, JIT rotation hook, AI token/policy, NHI/AI agent lifecycles, db-access-policy, audit-policy enforcement, compliance/CMMC/DORA policy writers, workflow approval-unlock, service-mode per-MC scoping.

## Counts (current assessment)

- KM-direct feasible (full/partial): **13**
- Schema/probe first: **4**
- Upstream PR recommended: **7**
- Genuinely blocked: **8**
