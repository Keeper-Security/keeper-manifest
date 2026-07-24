# Gap Analysis — keeper-manifest v0.1.0

Reviewed against the current Keeper Manifest provider code, packaged schemas, and the pinned Commander 18.0.13 tag (`040221b06d900aa8274f8b9f94ed02a7ed356951`). This file states what works today, what is partial, and what waits on an upstream API.

## Verification Method

1. **Registered families** come from `keeper_manifest.core.schema.SCHEMA_RESOURCE_BY_FAMILY`.
2. **Commander-backed** rows require provider dispatch, an `apply_*_plan` implementation, and a concrete Commander command import or module helper.
3. **Partial** rows require an apply path plus a fail-closed `CapabilityError` boundary for unsupported fields or missing readback.
4. **Upstream gap** rows validate and mock-plan, but Commander apply has no live verb; each row names the missing surface and arrival path.
5. **Schema metadata counts** use canonical registry paths only. Deprecated duplicate schema paths marked `x-keeper-support-count-excluded` are compatibility aliases, not additional families.

Automated drift check: `python3 scripts/coverage/capability_audit.py --fail-on-drift`.

Latest audit result: **clean** on 2026-07-24 after the Commander 18.0.13 pin/doc/probe pass. The audit reports **58** canonical families, **21** Commander-backed rows, **17** partial Commander rows, **2** REST/env rows, **2** external CLI rows, and **16** upstream gaps. These counts match `KEEPER_MANIFEST_CAPABILITY_MATRIX.md` and `CAPABILITY_STATUS.md`; any mismatch is a release-blocking documentation defect.

2026-07-24 delta: Commander pin advanced to 18.0.13 with no support-count change. `pamGitHubConfiguration` is now accepted in `pam-environment.v1` and mapped to Commander's GitHub config flags. `report ksm-usage` now prefers native `secrets-manager usage --format json` and falls back to app-list JSON. New 18.0.13 surfaces (`pam project cyberark-import`, CNAPP config/queue, NSF-aware PAM/workflow helpers, Bitwarden collections import, and Slack approval/sync helpers) were inventoried in [`COMMANDER_18.0.13_DELTA.md`](./COMMANDER_18.0.13_DELTA.md); none promote a manifest family without further schema/readback work.

2026-07-08 delta: Commander pin advanced to 18.0.11 with no support-count change. This was an offline pin/doc pass only; USS and policy live smoke remains pending under `docs/live-proof/2026-07-08-commander-18.0.11-uss-policy-smoke.md`.

2026-07-08 delta: `keeper-epm.v1` policy rows promoted to **Commander-backed** after wrapper-level PEDM live proof on msawczyn+lab (Commander 18.0.11). `keeper-secrets-sync.v1` discovery+plan live proof landed; apply promotion remains blocked until a PAM cloud network + Gateway exists on the lab tenant.

2026-06-03 delta: `epm-policy.v1` promoted from partial → **Commander-backed** after Phase G live proof on a PEDM-enabled lab tenant. The live smoke added a disabled monitor/audit policy, verified it via `PedmPolicyListCommand`, deleted it, and verified absence. Phase G also added sanitized lab and MSP proof summaries under `docs/live-proof/`, including KSM helper lifecycle/usage proof, workflow create/readback/delete proof, enterprise online validate with 20 objects, MSP `msp-environment.v1` create/verify/surgical-teardown proof, and an MSP target-admin plan-level row. The managed-company `--allow-delete` whole-state delete footgun is now fixed: omitted live managed companies are deletion candidates only when their live `manager` marker matches the manifest manager.

2026-05-18 delta: `keeper-manifest-spec.v1` promoted from partial → **Commander-backed** after live lab proof (6 records created in Engineering Secrets shared folder, marker sidecars written, pull round-trip validated). CLI `apply` dispatch fixed to route spec manifests through `KeeperManifestSpecProvider` early-exit path. `CommanderSpecBackend.create_record` now calls `sync_down` before `RecordAddCommand` to fix sparse post-login folder cache (Commander 18.0 issue). Demo suite extended: lab SSH PAM (manifest 08, applied live), WebUI KSM app (manifest 09), migration demo bundle (15-credential docker-compose), manifests-in-vault (manifest 10, applied live). Rotation CRON format corrected to 6-part Quartz schedule required by Commander rotation API.

2026-05-26 delta: Commander 18.0.3 live smoke on lab infrastructure passed 7/7 `pam-environment.v1` scenarios: PAM machine, database, directory, RBI, nested user, nested user rotation, and attachment. Each completed create, verify, re-plan NOOP, and destroy. `generate: true` is now treated as create-time-only in diff reconciliation, and nested rotation smoke uses Commander six-field Quartz CRON (`0 30 18 * * ?`). See [`LIVE_TEST_RESULTS.md`](./LIVE_TEST_RESULTS.md).

## Executive View

| Class | Count | Contract |
|---|---:|---|
| **Commander-backed** | 21 | `apply(commander)` has a concrete Keeper Commander write path. |
| **Partial Commander apply** | 17 | A write path exists for the named slice; unsupported fields fail closed with `CapabilityError`. (`keeper-secrets-sync.v1` USS discovery+plan live-proven under Commander 18.0.11; live apply promotion still needs a PAM cloud network + Gateway.) |
| **REST / env provider** | 2 | Delivery uses endpoint-configured providers, not Commander. |
| **External CLI shim** | 2 | Delivery shells to `kubectl` or `terraform`. |
| **Upstream gap** | 16 | Mock plan/apply and schema validation work; live ownership waits on Commander or product APIs. |

## Verified Commander-Backed Rows

| Family | Verified code path | Readback | Executive read |
|---|---|---|---|
| `pam-environment.v1` | `CommanderCliProvider.apply_plan` PAM import/extend | partial | Core PAM lifecycle works today; write-only PAM fields are guarded against false drift. 2026-05-26 lab smoke proved 7/7 key PAM scenarios through create/readback/NOOP/destroy. |
| `keeper-vault.v1` | `_VaultMixin._apply_vault_plan` | yes | Vault record CRUD and marker ownership are live paths. |
| `keeper-vault-sharing.v1` | `_SharingMixin` share-record/share-folder helpers | yes | Shared-folder, user/team grants, and `share_folders[].kind=record` (record-to-folder placement) all apply live through Commander vault APIs. |
| `keeper-ksm.v1` | `_KsmMixin.apply_ksm_plan` | partial | Apps, clients, shares, and KSM bus flows are wired; unsupported KSM fields fail closed. `secrets-manager app get --format json` is unavailable in Commander 18.0; `_ksm_app_detail` degrades gracefully via the existing `_ksm_app_share_rows` + client-list fallback path (no discovery abort). Full app-detail readback activates when Commander 18.1 ships the JSON flag. |
| `msp-environment.v1` | `_MspMixin.apply_msp_plan` | yes | Managed-company CRUD is live-proven; the 2026-06-03 disposable create resolved live, then re-plan emitted one benign update row before surgical teardown. Managed-company delete planning is ownership-marker-gated: unmarked or foreign-managed rows are never deletion candidates, even under `--allow-delete`. |
| `msp-target-admin-bootstrap.v1` | `_MspTargetAdminBootstrapMixin.apply_msp_target_admin_bootstrap_plan` | yes | Target-admin bootstrap creates active admins without an invite-accept loop. |
| `keeper-enterprise.v1` | `_EnterpriseMixin.apply_enterprise_plan` | partial | Nodes, roles, users, role membership, and enforcement writes work; enforcement readback remains absent in Commander 18.0.13. |
| `keeper-enterprise-api-key.v1` | `_EnterpriseApiKeyMixin.apply_enterprise_api_key_plan` | partial | API key generate/revoke works; generated token material is redacted. |
| `keeper-scim.v1` | `_EnterpriseMixin.apply_scim_plan` | partial | SCIM push and endpoint paths are wired; richer identity mutations stay in integration lanes. |
| `keeper-policy.v1` | `_WorkflowEpmMixin.apply_policy_plan` | partial | Non-audit `enterprise-role --enforcement` rows write; audit-policy rows fail closed. |
| `rotation-policy.v1` | `_RotationMixin.apply_rotation_plan` | partial | Record rotation writes through `PAMCreateRecordRotationCommand`; full export/readback is still upstream-limited. Commander's `pam rotation info` runtime-state enum (`RRS_NO_ROTATION`, `RRS_ONLINE`, etc.) is now correctly mapped to `"off"`/`"on"` in both the readback parser and the diff engine — plan output shows human-readable drift instead of opaque enum strings. |
| `keeper-workflow.v1` | `_WorkflowEpmMixin.apply_workflow_plan` | partial | PAM workflow config writes through `WorkflowCreate/Update/DeleteCommand`. |
| `keeper-saas-rotation.v1` | `_WorkflowEpmMixin.apply_saas_rotation_plan` | partial | SaaS config/set/update/remove paths are wired; gateway binding is modeled but live apply proof is still pending. |
| `epm-policy.v1` | `_WorkflowEpmMixin.apply_epm_policy_plan` | yes | EPM policy add/delete is live-proven on a PEDM-enabled tenant; readback uses list verification for the policy slice. |
| `keeper-epm.v1` | `_WorkflowEpmMixin.apply_epm_policy_plan` | yes | Wrapper policy rows use the same PEDM lane as `epm-policy.v1`; live add/list/delete proof on Commander 18.0.11 lab tenant (2026-07-08). |
| `workflow-gate.v1` | `_WorkflowEpmMixin.apply_workflow_gate_plan` | yes | Workflow approver configs have manifest-scoped readback through `WorkflowReadCommand`. |
| `keeper-siem.v1` | `_SiemMixin.apply_siem_plan` | partial | Keeper audit events route to Splunk, Microsoft Sentinel, PagerDuty, or custom HTTP webhooks via audit-alert rules. |
| `keeper-tunnel.v1` | `_TunnelMixin.apply_tunnel_m_plan` | partial | Durable tunnel configs and connection profiles apply; active tunnel sessions stay runtime-owned. |
| `keeper-automator.v1` | `_AutomatorMixin.apply_automator_plan` | partial | Automator create/edit/delete and manifest-scoped list readback are wired via Commander automator commands. |
| `device-approval.v1` | `_DeviceApprovalMixin.apply_device_approval_plan` | partial | Device approval/deny rows apply through Commander device-approval surfaces; richer fleet export remains bounded by Commander readback. |
| `keeper-manifest-spec.v1` | `KeeperManifestSpecProvider.apply` / `CommanderSpecBackend` (early-exit dispatch in `cmd_apply.py`) | partial | Vault record create/update/marker write are live-proven (2026-05-18 lab run, 6 records). CLI plan/diff now route through `KeeperManifestSpecProvider.plan`; mock plan/diff can seed live state with `--state-from`, and Commander plan/diff uses the scoped `KeeperParams` cache. Record-type registration (`keeperManifestSpec`) still requires admin pre-work; fallback to `generalNote` is the default path. Service-mode routing for this family remains unwired. |

## Partial Rows With Explicit Boundaries

| Family | Works today | Boundary | Arrival path |
|---|---|---|---|
| `pam-connection-profile.v1` | `PAMConnectionEditCommand` applies protocol, port, recording, launch/admin user fields; target-record `pamSettings.connection` readback covers protocol/port. | No delete verb; no standalone profile list/export; DAG-only/admin/launch readback remains partial. | Promote after Commander exposes list/delete semantics or a stable project export slice. |
| `keeper-drive.v1` | Folders create via `nested_share_folder.create_folder_v3`; empty file records create via `create_record_v3`; share/permission apply is wired through `share_record_v3` / `update_record_share_v3`. | Upload materialization, deterministic folder placement after create, and stable live folder/file listing are absent. T13-01 live re-plan still emitted CREATE because Commander did not resolve the manifest-scoped Drive rows. | Promote when Commander exposes stable Drive list/readback APIs and a usable folder-key cache for file placement. |
| `keeper-email.v1` | `email-config create/list/delete` wired via Commander email commands; secrets resolved from vault record refs. | `email-config list` prints JSON to stdout, so readback is best-effort and depends on stdout parsing. | Promote after live proof and a stable list/readback contract. |
| `keeper-epm.v1` | Policy rows apply via PEDM; watchlists/approvers/audit_config remain offline-only. | Non-policy wrapper blocks stay schema-only until Commander exposes matching writers. | Promote remaining wrapper blocks when upstream verbs land. |
| `keeper-privileged-access.v1` | PAM access user provision/deprovision, group membership commands, and partial readback are wired. | Empty privileged-group create has no Commander verb; standalone user readback depends on Commander `PAMAccessUserListCommand` availability. | Promote after live PAM tenant proof. |
| `keeper-pam-extended.v1` | Discovery rules add/update/remove work through `PAMGatewayActionDiscoverRule*Command`. | Named rotation schedules, gateway configs, and service mappings are not covered. | Promote discovery-rule subset after live proof; schedules wait for a named-schedule API. |
| `jit-access.v1` | JIT settings and the PAM workflow workaround are modeled. | Native request/approve/revoke policy ownership and `rotation_on_release` wait on Vendor PAM lifecycle APIs. | Vendor PAM v0.2.0 milestone. |
| `gateway-ha.v1` | `max_instances` applies through `PAMSetMaxInstancesCommand`. | HA topology, health policy, failover, membership, and delete have no Commander verb. | No release window published; recheck every Commander release branch. |
| `keeper-integrations-events.v1` | Audit-alert routes and API keys apply; readback covers alerts and keys. | Automator rules remain declaration-only. | Promote each sub-row as its Commander verb lands. |
| `keeper-integrations-identity.v1` | Domains (+ verified domain aliases), SCIM, API keys, Automator rows, and SSO providers (SAML + metadata upload + `sso_idp_entity_id`) apply. | OIDC SSO and `default_role_uid_ref` remain declaration-only; `outbound_email` is declaration-only here (use `keeper-email.v1` for SMTP apply). | Promote each sub-row as its Commander verb lands. |
| `compliance-bundle.v1` | Evidence files generate from Commander reports. | Tenant compliance policy and attestation vault records have no writer. | Promote attestation when Commander exposes an attestation-record writer. |
| `continuous-evidence-stream.v1` | Dry-run emits scheduled export work. | Commander has no scheduler or streaming evidence API. | External scheduler remains the production path until a Keeper streaming API ships. |
| `cmmc-profile.v1` | Dry-run emits mapping-report work. | Commander has no CMMC policy writer. | Promote when Keeper exposes compliance-profile policy apply. |
| `dora-profile.v1` | Dry-run emits mapping-report work. | Commander has no DORA policy writer. | Promote when Keeper exposes compliance-profile policy apply. |
| `cspm-remediation.v1` | Dry-run emits remediation work items for external CSPM tooling. | Keeper has no CSPM remediation lifecycle API exposed through Commander. | Promote when Keeper exposes CSPM remediation writer/readback APIs. |
| `secret-scanner-bridge.v1` | Pre-commit and GHAS bridge flows call Keeper Manifest externally. | Commander has no scanner-to-rotation bridge ownership verb. | Promote when a Keeper scanner event bridge can own rotation/remediation rows directly. |

## Non-Commander Delivery

| Family | Delivery lane | Boundary |
|---|---|---|
| `ai-token.v1` | `AiTokenProvider` REST/env endpoint; CLI `--provider commander` routes to the REST/env provider. | No Commander scoped AI-token issuance API and no scoped KSM credential minting API for `keeper-manifest run`. |
| `keeper-ai-policy.v1` | `AiPolicyProvider` REST/env endpoint; CLI `--provider commander` routes to the REST/env provider. | No Commander AI policy verb. |
| `keeper-k8s-eso.v1` | `K8sEsoProvider` / `kubectl`. | Kubernetes owns the live API surface; Commander is not involved. |
| `keeper-terraform.v1` | `TerraformProvider` / `terraform`. | Terraform owns state and provider execution; Commander is not involved. |

## Upstream Gaps

All rows below are **Roadmap**, not Supported. Validate and mock-plan work; live ownership waits on the named primitive.

| Family | Missing surface | Recheck trigger |
|---|---|---|
| `nhi-agent.v1` | NHI PAM identity lifecycle API. | Commander ships NHI create/update/delete/readback commands, not reporting-only inventory. |
| `ai-agent.v1` | AI Agent lifecycle API tied to NHI identity. | Keeper/Commander ships AI Agent lifecycle writer and readback commands. |
| `cloud-jit.v1` | Cloud JIT policy lifecycle for AWS/Azure/GCP. | Vendor PAM exposes cloud-JIT policy create/update/delete/readback. |
| `db-access-policy.v1` | Database grant/RBAC policy verb. | Commander exposes database access-policy writer and readback for DB session/RBAC grants. |
| `agent-memory-policy.v1` | Memory isolation policy engine. | Keeper exposes a memory-governance enforcement API or Commander command. |
| `agentic-skill-policy.v1` | Skill allowlist enforcement verb. | Keeper exposes a skill-governance allowlist writer/readback API. |
| `mcp-server-allowlist.v1` | MCP allowlist enforcement verb. | Keeper exposes an MCP server registry/allowlist governance API. |
| `mcp-secrets-binding.v1` | MCP credential injection/enforcement verb. | Keeper exposes MCP credential-binding policy APIs. |
| `ai-act-profile.v1` | AI Act profile apply verb. | Keeper exposes tenant AI Act compliance-profile writer/readback. |
| `ai-agent-trust-chain.v1` | Inter-agent delegation trust-chain API. | Keeper exposes trust-chain/delegation lifecycle APIs. |
| `keeper-agent-kit.v1` | Keeper Agent Kit / SAK governance writer. | A product-owned Agent Kit governance API or supported CLI can enforce manifest rows. |
| `pipeline-ephemeral-environment.v1` | Single pipeline environment lifecycle primitive. | Commander or Keeper ships a lifecycle API that owns the KSM token, PAM resource, tunnel, rotation, and workflow bundle. |
| `itsm-approval-gate.v1` | ITSM approval gate API. | A Keeper-owned ServiceNow/Jira approval receipt API or supported bridge can issue and verify receipts. |
| `slack-approval-gate.v1` | Slack approval gate API. | A Keeper-owned Slack approval receipt API or supported bridge can issue and verify receipts. |
| `spiffe-binding.v1` | SPIFFE policy enforcement API. | Keeper exposes SPIFFE/SVID policy binding enforcement; local `spiffe-verify` remains the interim path. |
| `pqc-policy.v1` | Tenant PQC policy verb. | Commander exposes a tenant PQC policy writer/readback command. |

## Resolved cross-surface gaps

| Surface | Resolution | Notes |
|---|---|---|
| Mixed-auth apply | `keeper-manifest-apply-envelope.v1` sequences MSP + vault contexts with explicit `--context` overrides. | Mock/plan/apply wired; service provider unsupported. |

## Cross-surface Gaps

| Surface | Current behavior | Missing primitive |
|---|---|---|
| `lock.unlock: workflow_approval` | Parsed and fails closed before provider calls. | Commander/workflow approval receipt hook that can issue, verify, consume, and audit an approval at plan/apply time. |
| `keeper-agent-kit.v1` | Keeper SAK governance writer. | Marketplace / `npx` skill tooling remains the delivery lane. |
| `pipeline-ephemeral-environment.v1` | Single pipeline environment lifecycle primitive. | Compose KSM token, PAM resource, tunnel, rotation, and workflow today. |
| `itsm-approval-gate.v1` | ITSM approval gate API. | External ServiceNow/Jira bridge remains the delivery lane. |
| `slack-approval-gate.v1` | Slack approval gate API. | External Slack bridge remains the delivery lane. |
| `cspm-remediation.v1` | CSPM remediation API. | External CSPM webhook remains the delivery lane. |
| `secret-scanner-bridge.v1` | Scanner-to-rotation Commander bridge. | Existing pre-commit/GHAS bridge calls Keeper Manifest externally. |
| `spiffe-binding.v1` | SPIFFE policy enforcement API. | Local `spiffe-verify` stays the enforcement point. |
| `pqc-policy.v1` | Tenant PQC policy verb. | No Commander tenant PQC policy verb published. |

## Resolved Cross-surface Gaps

| Surface | Resolution | Follow-up |
|---|---|---|
| MSP managed-company `--allow-delete` | RESOLVED 2026-06-03: delete candidates are now ownership-marker-gated. A live managed-company row is planned as DELETE only when its `manager` field matches the manifest manager; unmarked or foreign-managed rows are never deletion candidates, even under `--allow-delete`. | Commander exposes no persisted per-MC Keeper Manifest ownership marker today, so live manifest-driven managed-company deletion is effectively disabled against real tenants on the safe side. Live MSP managed-company removal remains an explicit surgical `msp-remove` operation until Commander exposes a durable marker/readback surface. |
| Cedar policy engine | Local `cedar authorize` evaluator now runs when the CLI is present; missing binary returns `evaluated=false` with a clear error. | Extend entity mapping as Cedar policy usage expands; keep pace with Cedar CLI contract changes. |

## Next Promotion Order

1. **Live-proof partial rows:** `gateway-ha.v1` max_instances, `keeper-privileged-access.v1`, `keeper-epm.v1`.
2. **Readback closure:** `pam-connection-profile.v1`, `rotation-policy.v1`, `keeper-saas-rotation.v1`, `keeper-siem.v1`.
3. **Integration sub-row completion:** `automation_rules`, `outbound_email`, `sso_providers` OIDC/default-role support, SIEM recipient readback.
4. **Upstream watch:** every Commander release for NHI/AI lifecycle surfaces; Vendor PAM v0.2.0 for native JIT/cloud-JIT.
