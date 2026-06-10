# Upstream Blockers and Workarounds

Scope: upstream-blocked or capability-gap items that prevent full Commander-backed ownership, plus cross-surface gaps called out in the official capability docs. Sources: `docs/capabilities/GAP_ANALYSIS.md`, `docs/capabilities/CAPABILITY_STATUS.md`, `docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`, `CHANGELOG.md` (Known gaps), and `AGENTS.md` (Known gaps). Upstream evidence: Commander release notes and CLI command reference on docs.keeper.io and the Keeper-Security/Commander release feed. Local `keepercommander` inspection now uses `.venv-e2e` (18.0.7) under the repo.

## Master gap table

Re-assessed vs Commander 18.0.7 (`.venv-e2e`). Counts: **KM-fixable now = 4**, **needs-upstream-roadmap = 6**, **genuinely-blocked = 19**.

| Gap | KM symptom (RC/error) | Root cause | Workaround exists? (KM-side / operator-side / none) | Commander code change to unblock (file/command/function) | On Keeper roadmap? (yes/likely/no-evidence) | Verdict (KM-fixable now / needs-upstream-roadmap / genuinely-blocked) | Re-assessed vs 18.0.7 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `nhi-agent.v1` lifecycle | `apply(commander)` mock-only → `CapabilityError` | Commander has NHI reporting only (`nhi-report`); no lifecycle verbs | Operator-side: use reporting only | Add `nhi` create/update/delete/readback command set (new `keepercommander/commands/nhi.py` + API binding) | Yes (explicit roadmap item) | needs-upstream-roadmap | Unchanged (report-only) |
| `ai-agent.v1` lifecycle | `apply(commander)` mock-only → `CapabilityError` | No Commander AI Agent lifecycle verbs | None | Add `ai-agent` CRUD/readback commands (new `keepercommander/commands/ai_agent.py`) | Yes (explicit roadmap item) | needs-upstream-roadmap | Unchanged |
| `cloud-jit.v1` | `apply(commander)` mock-only → `CapabilityError` | No Vendor PAM cloud-JIT policy API in Commander | Operator-side: use PAM workflow-gated temporary access | Add cloud-JIT policy CRUD (extend `pam connection jit` or new `pam cloud-jit` command) | Likely (Vendor PAM v0.2.0 milestone) | needs-upstream-roadmap | Unchanged |
| `jit-access.v1` native lifecycle + `rotation_on_release` | `CONFLICT` outside `KEEPER_MANIFEST_PREVIEW=1`; no discover | Commander has JIT settings command but no rotation-on-release hook | Operator-side: workflow gate + temp user + manual rotate | Extend `pam connection jit` to store policy + add rotation-on-release runtime hook | Likely (Vendor PAM v0.2.0 milestone) | needs-upstream-roadmap | Partial: `pam connection jit` exists (18.0.1+), rotation_on_release still blocked |
| `db-access-policy.v1` | `apply(commander)` mock-only → `CapabilityError` | No DB access-policy writer/readback in Commander | Operator-side: manual DB grants | Add DB access policy CRUD (new `keepercommander/commands/pam_database_access.py`) | No-evidence | genuinely-blocked | Unchanged |
| `gateway-ha.v1` readback/topology | `CapabilityError` on discover; no delete | Commander does not return `max_instances` and has no HA cluster lifecycle verbs | Operator-side: configure HA in Admin Console; keep `max_instances` in manifest | Add `max_instances` to `pam gateway list/get` output + HA cluster CRUD (`keepercommander/commands/pam_gateway.py`) | No-evidence | genuinely-blocked | Unchanged |
| `pam-connection-profile.v1` delete/list | Delete/list unsupported; partial readback | No Commander verb for profile list/delete | Operator-side: manage via Admin Console | Add list/delete commands in `keepercommander/commands/tunnel_and_connections.py` | No-evidence | genuinely-blocked | Unchanged |
| `keeper-drive.v1` stable readback | Re-plan emits CREATE; folder/file list absent | Commander has no Drive list-folders/list-files API with stable keys | KM-side: manifest-scoped resolve via `nested_share_folder` | Add list/get APIs and stable folder/file keys to Commander Drive surface | No-evidence | genuinely-blocked | KM mapping landed; readback still upstream |
| `keeper-privileged-access.v1` empty group create + user list | Partial readback; group create noop | No group-create verb; user list not always available | Operator-side: pre-create groups | Add `PAMAccessGroupCreateCommand` + `PAMAccessUserListCommand` in `keepercommander/commands/pam_cloud/pam_privileged_access.py` | No-evidence | genuinely-blocked | Unchanged |
| `keeper-pam-extended.v1` `rotation_schedules` | `CapabilityError` | No named rotation schedule API | Operator-side: `pam rotation edit` manually | Add schedule CRUD in `keepercommander/commands/discoveryrotation.py` or `pam_rotation.py` | No-evidence | genuinely-blocked | Unchanged |
| `keeper-policy.v1` audit-policy rows | `CapabilityError` (schema-only) | No audit-policy enforcement verb | None | Add audit-policy enforcement to `keepercommander/commands/enterprise_role.py` / `enterprise.py` | No-evidence | genuinely-blocked | Unchanged |
| `keeper-enterprise.v1` enforcement readback | Perpetual UPDATE unless `--plan-ignore-fields enforcements` | `enterprise-info` / `enterprise-down` omits enforcement payload | KM-side: default ignore for enforcements; operator-side `--plan-ignore-fields` | Return enforcement fields in `enterprise-info`/`enterprise-down` (`keepercommander/commands/enterprise.py`) | No-evidence | genuinely-blocked | Unchanged |
| `rotation-policy.v1` full export | Partial discover only; no tenant-wide export | No `pam rotation export/list` surface | Operator-side: per-record `pam rotation info` | Add `pam rotation list/export` in `keepercommander/commands/pam_rotation.py` | No-evidence | genuinely-blocked | Unchanged |
| PAM connection flags (SFTP / port-forward / non-RBI copy/paste / RBI URL edit) | `CapabilityError` on unsupported fields | `pam connection edit` lacks args for these subtrees | Operator-side: Admin Console edits | Add flags in `keepercommander/commands/pam_connection.py` or `tunnel_and_connections.py` | No-evidence | genuinely-blocked | Partial: scrollback added in 18.0.5, others missing |
| `keeper-siem.v1` sinks/routes | Declaration-only rows; no apply | Commander exposes audit-alert rules only | Operator-side: manage sinks/routes in external SIEM | Add sink/route CRUD in `keepercommander/commands/audit_alert.py` | No-evidence | genuinely-blocked | Unchanged |
| `keeper-integrations-events.v1` `automation_rules` | Declaration-only | No Automator rules CRUD in Commander | Operator-side: Automator UI | Add rules CRUD in `keepercommander/commands/automator.py` | No-evidence | genuinely-blocked | Unchanged |
| `keeper-integrations-identity.v1` `outbound_email` | Declaration-only | No Commander outbound-email verb in docs | Operator-side: Admin Console | Add outbound email CRUD (new `keepercommander/commands/enterprise_email.py`) | No-evidence | genuinely-blocked | Unchanged |
| `compliance-bundle.v1` attestation records | `CapabilityError` for attestation rows | No attestation-record writer | Operator-side: manual vault record | Add attestation writer (new `keepercommander/commands/compliance_attestation.py`) | No-evidence | genuinely-blocked | Unchanged |
| `continuous-evidence-stream.v1` scheduler | `CapabilityError` on non-dry-run | No scheduler/streaming evidence API | Operator-side: external scheduler | Add scheduler/streaming API (new `keepercommander/commands/compliance_stream.py`) | No-evidence | genuinely-blocked | Unchanged |
| `cmmc-profile.v1` policy apply | `CapabilityError` (mapping-only) | No CMMC policy writer | Operator-side: manual policy | Add CMMC policy CRUD (new `keepercommander/commands/compliance_cmmc.py`) | No-evidence | genuinely-blocked | Unchanged |
| `dora-profile.v1` policy apply | `CapabilityError` (mapping-only) | No DORA policy writer | Operator-side: manual policy | Add DORA policy CRUD (new `keepercommander/commands/compliance_dora.py`) | No-evidence | genuinely-blocked | Unchanged |
| `cspm-remediation.v1` | Mock-only apply | No CSPM remediation lifecycle API | Operator-side: external CSPM webhook | Add remediation CRUD (new `keepercommander/commands/cspm.py`) | No-evidence | genuinely-blocked | Unchanged |
| `secret-scanner-bridge.v1` | Mock-only apply | No scanner → rotation bridge API | Operator-side: pre-commit/GHAS bridge | Add scanner bridge verb (new `keepercommander/commands/secret_scanner.py`) | No-evidence | genuinely-blocked | Unchanged |
| `ai-token.v1` | `apply(commander)` routes to REST provider | No Commander verb | KM-side: REST endpoint provider | Add `ai-token` command (new `keepercommander/commands/ai_token.py`) | No-evidence | needs-upstream-roadmap | Unchanged |
| `keeper-ai-policy.v1` | `apply(commander)` routes to REST provider | No Commander verb | KM-side: REST endpoint provider | Add `ai-policy` command (new `keepercommander/commands/ai_policy.py`) | No-evidence | needs-upstream-roadmap | Unchanged |
| `keeper-manifest run` scoped KSM creds | `run` fails closed without passthrough | No public KSM scoped-client API | Operator-side: explicit passthrough env | Add KSM scoped-client API (KSM backend, not Commander) | No-evidence | genuinely-blocked | Unchanged |
| Service-mode per-MC scoping | Service-mode single api-key/session | Commander service mode lacks per-MC/impersonation | Operator-side: separate daemons per tenant | Add per-MC auth/scoping in service mode (`keepercommander/service_mode.py`) | No-evidence | genuinely-blocked | Unchanged |
| `lock.unlock: workflow_approval` | Parsed then fails closed | No workflow approval receipt hook | Operator-side: `gitops` / `env_flag` unlock | Add approval receipt hook to `pam workflow` (`keepercommander/commands/workflow/config_commands.py`) | No-evidence | genuinely-blocked | Unchanged |
| `enterprise-info` discover (service mode) | `Path not defined` → RC=5 (live-found) | Service mode command allowlist/path missing `enterprise-info` | Operator-side: use full Commander session | Add `enterprise-info` mapping in service mode registry (`keepercommander/service_mode.py`) | No-evidence | genuinely-blocked | Unchanged |

## Resolved in KM (2026-06-08)

- **Mixed-auth apply (MSP + vault)** — `keeper-manifest-apply-envelope.v1` sequences MSP + vault contexts; commander usage requires explicit `--context` overrides.
- **`keeper-integrations-identity.v1` `sso_providers`** — wired to `sso-cloud` (SAML only; metadata upload + `sso_idp_entity_id` set). `default_role_uid_ref` remains declaration-only.
- **Cedar policy engine** — local `cedar authorize` evaluator now runs when the CLI is present; missing binary returns `evaluated=false`.
- **Gateway HA max instances** — `gateway-ha.v1` `max_instances` applies via `pam gateway set-max-instances`; topology/readback still upstream-gap.
- **SIEM webhook sinks** — `keeper-siem.v1` webhook sinks apply via audit-alert rules; non-webhook sink types remain declaration-only.
- **Rotation schedule discovery** — `rotation-policy.v1` schedules discover via router helper; full tenant export remains upstream-gap.
- **Outbound email configs** — `keeper-email.v1` applies via `email-config create/delete`; list output is stdout-only.

## Genuinely blocked items (no roadmap evidence)

The items below have no public release window or roadmap mention. Each needs new Commander (or Keeper backend) work before KM can own the lifecycle:

- **DB access policy (`db-access-policy.v1`)** — add a Commander-side DB access policy CRUD surface (`keepercommander/commands/pam_database_access.py`) plus readback.
- **Gateway HA topology/readback (`gateway-ha.v1`)** — add HA cluster CRUD and expose `max_instances` in gateway list/get (`keepercommander/commands/pam_gateway.py`).
- **PAM connection profile list/delete (`pam-connection-profile.v1`)** — add list/delete verbs in `keepercommander/commands/tunnel_and_connections.py`.
- **Privileged access group create/user list (`keeper-privileged-access.v1`)** — add `PAMAccessGroupCreateCommand` and `PAMAccessUserListCommand`.
- **Rotation schedules (`keeper-pam-extended.v1`)** — add named schedule CRUD in `keepercommander/commands/discoveryrotation.py` or `pam_rotation.py`.
- **Audit policy enforcement (`keeper-policy.v1`)** — add audit-policy verb in `keepercommander/commands/enterprise_role.py`.
- **Enterprise enforcement readback** — include enforcement payload in `enterprise-info` / `enterprise-down`.
- **Rotation policy export** — add `pam rotation list/export` in `keepercommander/commands/pam_rotation.py`.
- **PAM connection missing flags** — add SFTP/port-forward/copy-paste/RBI URL edit flags to `pam connection edit`.
- **SIEM sinks/routes** — add sink/route lifecycle to `keepercommander/commands/audit_alert.py`.
- **Automator rules** — add rules CRUD to `keepercommander/commands/automator.py`.
- **Outbound email** — add outbound email lifecycle commands.
- **Compliance policies** — add CMMC/DORA policy writers; attestation record writer; scheduler/streaming evidence API.
- **CSPM remediation / secret scanner bridge** — add remediation + scanner bridge verbs.
- **KSM scoped-client API for `keeper-manifest run`** — backend API needed; Commander can only surface it after it exists.
- **Service-mode per-MC scoping** — add scoped auth to Commander service mode.
- **Workflow approval unlock** — add approval receipt hook to `pam workflow`.
- **SPIFFE binding / PQC policy / AI governance primitives** — no Commander verbs published.

## KM-fixable now shortlist (smallest effort first)

1. **No open items** — 2026-06-08 quick wins shipped (gateway-ha max_instances, SIEM webhook sinks, rotation schedule discovery, outbound email).

## STILL NEEDS — upstream required (post-18.0.7)

### (a) Needs Commander code change

- `nhi-agent.v1` lifecycle (`keepercommander/commands/nhi.py`)
- `ai-agent.v1` lifecycle (`keepercommander/commands/ai_agent.py`)
- `db-access-policy.v1` (`keepercommander/commands/pam_database_access.py`)
- `gateway-ha.v1` readback/topology (`keepercommander/commands/pam_gateway.py`)
- `pam-connection-profile.v1` list/delete (`keepercommander/commands/tunnel_and_connections.py`)
- `keeper-privileged-access.v1` group create/user list (`keepercommander/commands/pam_cloud/pam_privileged_access.py`)
- `keeper-pam-extended.v1` rotation schedules (`keepercommander/commands/discoveryrotation.py` or `pam_rotation.py`)
- `keeper-policy.v1` audit-policy enforcement (`keepercommander/commands/enterprise_role.py`)
- `keeper-enterprise.v1` enforcement readback (`keepercommander/commands/enterprise.py`)
- `rotation-policy.v1` export (`keepercommander/commands/pam_rotation.py`)
- PAM connection flags (SFTP/port-forward/non-RBI copy/paste/RBI URL edit) (`keepercommander/commands/pam_connection.py`)
- `keeper-siem.v1` sinks/routes (`keepercommander/commands/audit_alert.py`)
- `keeper-integrations-events.v1` event automation rules (`keepercommander/commands/automator.py`)
- `keeper-integrations-identity.v1` outbound email (`keepercommander/commands/enterprise_email.py`)
- `compliance-bundle.v1` attestation records (`keepercommander/commands/compliance_attestation.py`)
- `continuous-evidence-stream.v1` scheduler (`keepercommander/commands/compliance_stream.py`)
- `cmmc-profile.v1` policy apply (`keepercommander/commands/compliance_cmmc.py`)
- `dora-profile.v1` policy apply (`keepercommander/commands/compliance_dora.py`)
- `cspm-remediation.v1` (`keepercommander/commands/cspm.py`)
- `secret-scanner-bridge.v1` (`keepercommander/commands/secret_scanner.py`)
- `ai-token.v1` (`keepercommander/commands/ai_token.py`)
- `keeper-ai-policy.v1` (`keepercommander/commands/ai_policy.py`)
- `lock.unlock: workflow_approval` (`keepercommander/commands/workflow/config_commands.py`)
- `enterprise-info` in service mode (`keepercommander/service_mode.py`)

### (b) Needs Keeper backend/server change

- `cloud-jit.v1` policy API (Vendor PAM backend)
- `jit-access.v1` rotation_on_release runtime hook (PAM backend)
- `keeper-manifest run` scoped KSM creds (KSM backend scoped-client API)
- Service-mode per-MC scoping (service-mode backend/session scoping)

