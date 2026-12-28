# Keeper Manifest capability matrix

Per-family technical reference for `validate`, `plan`, and `apply` staging. **58** registered families (58 with packaged schemas). For a narrative overview see [`TOUR.md`](./TOUR.md); for the support contract see [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md). *Last offline reconciliation: 2026-11-10 against exact pinned Commander source; no new live-tenant proof.*

**Structural wiring snapshot:** 44 Commander-backed write-method rows / 8 specialized-or-CLI-shim rows / 6 upstream-gap rows. These counts do not establish live proof or native readback; per-operation limitations below take precedence.

## Release Summary

| Area | Families | Commander apply |
|------|----------|:---:|
| PAM lifecycle | `pam-environment.v1` | Supported |
| PAM extended | `keeper-pam-extended.v1` (discovery rules) | Supported |
| Gateway HA | `gateway-ha.v1` (`max_instances`) | Supported |
| PAM connection profiles | `pam-connection-profile.v1` | Supported |
| Privileged access | `keeper-privileged-access.v1` | Supported |
| MSP topology + bootstrap | `msp-environment.v1`, `msp-target-admin-bootstrap.v1` | Supported |
| KSM apps | `keeper-ksm.v1` | Supported |
| Vault records + sharing | `keeper-vault.v1`, `keeper-vault-sharing.v1` | Supported |
| Manifest specs + multi-context envelope | `keeper-manifest-spec.v1`, `keeper-manifest-apply-envelope.v1` | Supported |
| Drive folders, files, shares | `keeper-drive.v1` | Supported |
| Enterprise + API keys | `keeper-enterprise.v1`, `keeper-enterprise-api-key.v1` | Supported |
| Device approvals + Automator | `device-approval.v1`, `keeper-automator.v1` | Supported |
| SCIM + policy | `keeper-scim.v1`, `keeper-policy.v1` | Supported |
| EPM / PEDM policies | `epm-policy.v1`, `keeper-epm.v1` | Supported |
| Rotation, JIT settings, Workflows, SaaS, USS | `rotation-policy.v1`, `jit-access.v1`, `keeper-workflow.v1`, `keeper-saas-rotation.v1`, `keeper-secrets-sync.v1` | Supported |
| Workflow-gate approvers | `workflow-gate.v1` | Supported |
| Audit routing, CSPM, Secret Scanner, Email, Integrations | `keeper-siem.v1`, `cspm-remediation.v1`, `secret-scanner-bridge.v1`, `keeper-email.v1`, `keeper-integrations-events.v1`, `keeper-integrations-identity.v1` | Supported |
| Compliance reports & evidence | `compliance-bundle.v1`, `continuous-evidence-stream.v1`, `cmmc-profile.v1`, `dora-profile.v1` | Preview (report/evidence generation) |
| AI posture / NHI (Commander-wired) | `nhi-agent.v1`, `mcp-server-allowlist.v1`, `agentic-skill-policy.v1` | Supported |
| AI posture / NHI (REST / roadmap) | `ai-token.v1`, `keeper-ai-policy.v1`, `agent-memory-policy.v1`, `ai-agent.v1`, _others_ | REST-only / mock-only planned |
| Toolchain bridges | `keeper-k8s-eso.v1`, `keeper-terraform.v1` | CLI-shim |

**Supported Commander apply wired**, **Preview wired with limitations**, **mock-only**, **non-Commander or upstream gap**

### Verification standard

Every row follows the same rule:

1. **Wired/idempotent** means the CLI dispatches the family to an `apply_*_plan` method, the provider exposes a concrete `discover_*` readback for manifest-owned state, and the row names the confirmed Commander verb/module, REST endpoint lane, or external CLI shim.
2. **Partial** means an apply path exists and unsupported fields or declaration-only readback fail closed with `CapabilityError`.
3. **Upstream gap** means validation and mock planning work, but current Commander probes or the Keeper product surface expose no live ownership verb. The row names the missing surface and arrival path.
4. **Counts** come from canonical `SCHEMA_RESOURCE_BY_FAMILY` entries only; deprecated duplicate schema files do not add rows.

**Verification evidence:** 2026-07-24 reconciliation used `SCHEMA_RESOURCE_BY_FAMILY`, `_APPLY_DISPATCH` in `src/keeper_manifest/cli/main.py`, and `CommanderCliProvider` mixins against the pinned Commander dependency in `pyproject.toml`. The check confirms 58 canonical rows and matching summary counts across this matrix and `GAP_ANALYSIS.md`. Row-level Commander claims align to provider methods such as `_SiemMixin.apply_siem_plan`, `_GatewayHaMixin.apply_gateway_ha_plan`, `_WorkflowEpmMixin.apply_policy_plan`, `_KeeperDriveMixin.apply_keeper_drive_m_plan`, `_TunnelMixin.apply_tunnel_m_plan`, `_AutomatorMixin.apply_automator_plan`, and `_ComplianceMixin.apply_compliance_m_plan`. Live smoke evidence for PAM came from Keeper Commander on lab infrastructure: 7/7 create -> verify -> NOOP re-plan -> destroy scenarios. Phase G evidence added live KSM helper lifecycle/usage proof, `epm-policy.v1` add/list/delete proof, workflow create/readback/delete proof, enterprise online validate with 20 objects, and two MSP plan-level rows.

### Discover Reconciliation

| Class | Families | Contract |
|---|---|---|
| **Real discover / idempotent subset** | `keeper-policy.v1`, `keeper-saas-rotation.v1`, `keeper-scim.v1`, `rotation-policy.v1` | Concrete Commander readback methods exist: `discover_policies`, `discover_saas_rotation`, `discover_scim_endpoints`, and `discover_rotation_policies`. These support NOOP planning for the fields Commander returns. |
| **Declaration-only / upstream-gap** | Upstream-gap declaration families such as `ai-agent.v1`, `agent-memory-policy.v1`, and `pqc-policy.v1` | Declaration readback returns `{}` or raises `CapabilityError` and does not promote support. Status remains **upstream-gap** until the named Commander/product API ships. |
| **Compliance/governance declarations** | `continuous-evidence-stream.v1`, `cmmc-profile.v1`, `dora-profile.v1`, and governance families | Dry-run/report generation works where listed; policy ownership remains bounded by the missing Commander writer. |

### Cross-cutting capabilities

- **Locked manifests** - `lock:` envelope on any manifest/resource; `lock.mode=enforce` refuses UPDATE/DELETE before Commander (exit 5); additive-only. Gitops + env-flag unlock paths. Not a separate family - registry stays at 58.
- **Credential tiers** - Tier 0: `generate: true`; Tier 1: `sealed: true` + `--ack-sealed`; Tier 2: KSM/env refs (`value_ksm_ref`, `password_ksm_ref`, etc.). Manifests, CLI output, and MCP responses never expose live values.
- **`ksm-ref` CLI** - `list` / `show` / `scan` (exit 2 on plain value - CI-ready) / `inject`.
- **`migrate` CLI** - scan codebases for credentials, generate KSM migration bundles, rewrite source files to read from KSM.

## Per-family stage table

Rows are grouped by capability area. Columns: `validate` and `plan` describe offline / preflight posture; `diff` is field-level comparison (same provider infrastructure as `plan`); `apply(mock)` exercises the in-memory mock provider; `apply(commander)` is the live Keeper Commander session; `discover` shows live readback status (`yes`, `partial`, or `no`); `import` reads live state into manifest YAML; `export` lifts a Commander project JSON into a manifest YAML.

### PAM & Gateway

| Family | validate | plan | diff | apply(mock) | apply(commander) | discover | import | export | Notes |
|--------|----------|------|------|-------------|------------------|----------|--------|--------|-------|
| pam-environment.v1 | yes | yes | yes | yes | yes | partial | yes | yes | Full PAM lifecycle. 2026-05-26 lab smoke passed machine, database, directory, RBI, nested user, nested user rotation, and attachment create/readback/NOOP/destroy. Runtime probes cover `pamGitHubConfiguration`; Keeper Manifest accepts `environment: github`, normalizes Commander `config_type` readback, and maps GitHub config flags. **Write-only fields** (applied via Commander but not returned by `get --format json`): `ssl_verification`, `pam_settings.connection.autofill_targets`, absent `pam_settings` sub-sections when live data is partially returned - write-only fields are guarded against drift. **Cross-enterprise gateways**: `keeper_uid` on `reference_existing` entries bypasses `pam gateway list` name lookup - required for cross-enterprise or cross-tenant scenarios where the authenticating user cannot see the gateway in their PAM gateway list. **URL post-create**: `pamRemoteBrowser.url` mutation raises `CapabilityError` - current Commander probes expose no `pam rbi edit --url`. **Auth split**: manifests mixing MSP-admin PAM config ops with non-admin vault record writes require two separate auth contexts (see Capability Status Not-planned). |
| keeper-pam-extended.v1 | yes | yes | yes | yes | yes | yes | - | - | **`discovery_rules` apply & readback wired** via `PAMGatewayActionDiscoverRuleAddCommand`, `PAMGatewayActionDiscoverRuleUpdateCommand`, `PAMGatewayActionDiscoverRuleRemoveCommand`, and `PAMGatewayActionDiscoverRuleListCommand` (`keepercommander.commands.discoveryrotation`). UPDATE resolves `rule_id` from manifest or live discovery `keeper_uid`. Statement auto-built from `target_cidr` + `protocol`. `rotation_schedules` upstream-gap: raises `CapabilityError` with workaround hint (`pam rotation edit <record-uid>`). `gateway_configs` + `service_mappings` remain planned. |
| pam-connection-profile.v1 | yes | yes | yes | yes | yes | partial | - | - | Exact native parser destinations and record/DAG readback for declared supported options. Explicit off maps to recording=false. Unsupported proxy, quality levels, timeout and non-port nested options refuse before writes; standalone profile DELETE remains unsupported. No new live proof. |
| keeper-privileged-access.v1 | yes | yes | yes | yes | yes | partial | - | - | Apply wired via `PAMAccessUserProvisionCommand` / `PAMAccessUserDeprovisionCommand` / `PAMAccessGroupAddUserCommand` / `PAMAccessGroupRemoveUserCommand` (`keepercommander.commands.pam_cloud.pam_privileged_access`). Manifest-scoped readback uses `PAMAccessGroupListCommand` plus `PAMAccessUserListCommand` when available to prove existing users and group memberships as NOOP. Requires `pam_configuration_uid_ref` on `PrivilegedUser` entries (or a manifest-level fallback; `pam_config_uid` alias auto-canonicalized). `privileged_group` CREATE is noop: add users via group_memberships. Tests: `test_privileged_access_apply.py` (8 cases). |
| keeper-tunnel.v1 | yes | yes | yes | yes | yes | partial | - | - | `apply_tunnel_m_plan` wired via `PAMTunnelEditCommand` / `PAMConnectionEditCommand` (requires the named Commander command/API). Durable tunnel config and connection profiles apply cleanly. Active tunnel session lifecycle (start/stop) is runtime-only - not declarative apply scope. Live readback via `PAMTunnelListCommand` is best-effort; requires live tenant auth. |
| gateway-ha.v1 | yes | yes | yes | yes | yes | partial | - | - | **`max_instances` apply & bounded readback wired** via `PAMSetMaxInstancesCommand` / `pam gateway set-max-instances` and `discover_gateway_ha` (`gateway_helper.get_all_gateways` `pam/get_controllers` `PAMController.maxInstanceCount`, with `PAMGatewayListCommand` fallback). Controller `DELETE` has no Commander verb and raises `CapabilityError`. HA topology, health policy, failover, and cluster membership raise `CapabilityError` because current Commander probes expose no HA cluster lifecycle verb. Workaround: configure clustering manually via Admin Console and keep `max_instances` declarative. |
| db-access-policy.v1 | yes | yes | yes | yes | yes | partial | - | - | Wired to `PAMConnectionEditCommand` (`keepercommander.commands.tunnel_and_connections`) + `WorkflowCreateCommand` / `WorkflowUpdateCommand` for database connection settings and approval/duration gates; readback via `discover_db_access`. |

### MSP

| Family | validate | plan | diff | apply(mock) | apply(commander) | discover | import | export | Notes |
|--------|----------|------|------|-------------|------------------|----------|--------|--------|-------|
| msp-environment.v1 | yes | yes | yes | yes | yes | yes | yes | yes | Managed-company CRUD (mock + Commander); R2 drift patches (file_plan slug, addon manifest-subset, mc_enterprise_id read-only); live 5-MC apply confirmed; 5×noop idempotent replan confirmed. 2026-06-03 MSP plan proof returned RC 2 with `+1 create` for `Example Partner` (plan-level only for that capture). `import` writes a private ownership note (Python-only for this RC). |
| msp-target-admin-bootstrap.v1 | yes | yes | yes | yes | yes | yes | - | - | `CreateEnterpriseUserCommand` in `_with_mc_context`. **Live apply + idempotent replan confirmed.** TOTP-at-creation standard; `enrol_totp` + `totp_issuer` opt-out keys. 2026-06-03 MSP plan proof returned RC 0 clean noop against already bootstrapped state (plan-level only for that capture). |

### KSM & Vault

| Family | validate | plan | diff | apply(mock) | apply(commander) | discover | import | export | Notes |
|--------|----------|------|------|-------------|------------------|----------|--------|--------|-------|
| keeper-vault.v1 | yes | yes | yes | yes | yes | yes | yes | yes | Login record CRUD at Vault L1; field-level diff. Whole-tenant `export --tenant` and ownership-only `import` are Python-only for this RC. |
| keeper-vault-sharing.v1 | yes | yes | yes | yes | yes | yes | yes | yes | Shared-folder and record-share lifecycle via Commander vault API. Fully supported in a Commander release that exposes the required command surface. Whole-tenant `export --tenant` and ownership-only `import` are Python-only for this RC. |
| keeper-manifest-spec.v1 | yes | yes | yes | yes | yes | yes | - | - | Stores Keeper Manifest YAML as Vault records via `RecordAddCommand` / `RecordEditCommand` / `RecordRemoveCommand`; plan/diff/list/readback use the scoped `KeeperParams` vault cache and ownership marker. Mock plan/diff supports `--state-from` for offline delta tests; mock apply and pull are covered by the offline suite. Custom `keeperManifestSpec` record type registration remains upstream-gap; default `generalNote` works without admin registration. Service-mode routing for this family is not wired. |
| keeper-manifest-apply-envelope.v1 | yes | yes | yes | yes | yes | no | - | - | Envelope wrapper for multi-context apply. MSP context runs first, vault context runs second. Commander usage requires `--context msp=...` + `--context vault=...` overrides; service provider is not supported. |
| keeper-ksm.v1 | yes | yes | yes | yes | yes | partial | yes | yes | KSM app lifecycle via `add_new_v5_app` / `remove_v5_app` / `update_app_share`. 2026-06-03 live tests proved app create/delete helper flow, one-time token generation, app share readback, config output, and KSM usage report. the native `secrets-manager usage --format json` is preferred for the report path. Declarative ApplicationRecord marker re-plan remains partial. Whole-tenant `export --tenant` and ownership-only `import` are Python-only for this RC. |
| keeper-drive.v1 | yes | yes | yes | yes | yes | partial | - | - | **Folder CREATE & DELETE** (`create_folder_v3` / `remove_folder_v3`), **file-record CREATE & DELETE** (`create_record_v3` / `remove_record_v3` with root fallback), and **share CREATE/UPDATE/DELETE** (`share_record_v3` / `update_record_share_v3` / `unshare_record_v3`). Manifest-scoped readback (`discover_keeper_drive`) resolves folders, files, and record accesses via `nested_share_folder` resolver helpers. |

### Enterprise Governance

| Family | validate | plan | diff | apply(mock) | apply(commander) | discover | import | export | Notes |
|--------|----------|------|------|-------------|------------------|----------|--------|--------|-------|
| keeper-enterprise.v1 | yes | yes | yes | yes | yes | partial | yes | yes | Phase E `discover_enterprise_for_target_mc`; live CREATE apply confirmed (5/5 invites). **UPDATE live-proven** (role enforcement, visible_below, user role-attach, node CREATE). Diff fixes: `node_uid_ref` numeric↔symbolic normalization (`_build_node_ref_remap`), default-false boolean fields (`manage_nodes`, `visible_below`, `new_user_inherit`). **Enforcement readback gap (known):** enforcements are written via `--enforcement` but Commander's `/enterprise` API does not return them in the plan readback, causing perpetual UPDATE until a future Commander release exposes enforcement readback. Workaround: use `--plan-ignore-fields enforcements` or re-apply to ignore. See [`PAM_PARITY_PROGRAM.md`](CAPABILITY_STATUS.md). Whole-tenant `export --tenant` and ownership-only `import` are Python-only for this RC. |
| keeper-enterprise-api-key.v1 | yes | yes | yes | yes | yes | partial | - | - | Enterprise API key lifecycle wired via `ApiKeyGenerateCommand` / `ApiKeyRevokeCommand`; generated token material redacted from outcomes. |
| device-approval.v1 | yes | yes | yes | yes | yes | yes | - | - | Wired to Commander 18.1.9 Notification Center approvals (`KA-7597`) and `EnterpriseApproveDeviceCommand` (`device-approve`). |
| keeper-automator.v1 | yes | yes | yes | yes | yes | yes | - | - | Automator lifecycle wired via `AutomatorCreateCommand` / `AutomatorEditCommand` / `AutomatorDeleteCommand` / `AutomatorActionCommand`; readback via `AutomatorListCommand`. |
| keeper-policy.v1 | yes | yes | yes | yes | yes | partial | - | - | Non-audit enforcement via `enterprise-role --enforcement`; `discover_policies` supports idempotent planning for returned enforcement rows. Audit rows raise `CapabilityError`. |
| keeper-scim.v1 | yes | yes | yes | yes | yes | yes | - | - | Push via `ScimPushCommand`; manifest-scoped readback via `ScimListCommand` / `discover_scim_endpoints`; `source=google` / `source=ad` requires `creds_record_uid`. |
| keeper-epm.v1 | yes | yes | yes | yes | yes | partial | - | - | Policy-row apply live-proven 2026-07-08 via PedmPolicyAddCommand/PedmPolicyDeleteCommand with list verification; watchlists/approvers/audit_config remain offline-only. |
| epm-policy.v1 | yes | yes | yes | yes | yes | partial | - | - | Policy add/delete live-proven 2026-06-03 via PedmPolicyAddCommand/PedmPolicyDeleteCommand with list verification. Requires PEDM-enabled tenant. |

### Rotation, JIT & Workflow

| Family | validate | plan | diff | apply(mock) | apply(commander) | discover | import | export | Notes |
|--------|----------|------|------|-------------|------------------|----------|--------|--------|-------|
| rotation-policy.v1 | yes | yes | yes | yes | yes | partial | - | - | `PAMCreateRecordRotationCommand`; `discover_rotation_policies` reads record-scoped rotation info for manifest targets. Full tenant export remains absent in current Commander probes. |
| jit-access.v1 | yes | yes | yes | yes | yes | no | - | - | JIT settings via `pam project import` `jit_settings` JSON and PAM workflow + `pam access user provision` orchestration. Declarative policy lifecycle (request/approve/revoke policy hook, `rotation_on_release`) tracks Vendor PAM API GA. |
| keeper-workflow.v1 | yes | yes | yes | yes | yes | yes | - | - | `pam workflow create / update` (requires `pam workflow create/update` and `WorkflowReadCommand`); colocated `workflow_settings:` on PAM resources. Manifest-scoped readback uses `WorkflowReadCommand`. 2026-06-03 focused live test proved workflow create, readback, and delete on a lab PAM config UID. |
| keeper-saas-rotation.v1 | yes | yes | yes | yes | yes | partial | - | - | `pam saas config / set / update` plus `discover_saas_rotation` readback; `rotations[]` require `gateway_uid_ref` or `gateway_uid`. |
| keeper-secrets-sync.v1 | yes | yes | yes | yes | yes | yes | - | - | Universal Secrets Sync (USS) lifecycle wired via `PAMUniversalSyncConfigCommand` (`create/edit/delete/list`) and `PAMUniversalSyncRunCommand`; live discovery and plan verified. |
| cloud-jit.v1 | yes | yes | yes | yes | yes | partial | - | - | Multi-cloud JIT provisioning (AWS/Azure/GCP) wired to `PAMAccessUserProvisionCommand` / `PAMAccessUserDeprovisionCommand`, `WorkflowCreateCommand`, and `PAMCloudGenerateCredentialsCommand` (`keepercommander.commands.pam_cloud.pam_cloud_credentials`); readback via `discover_cloud_jit`. |
| workflow-gate.v1 | yes | yes | yes | yes | yes | yes | - | - | Plan validates with manifest-scoped live readback. Create/update/delete wired via `WorkflowCreateCommand` / `WorkflowUpdateCommand` / `WorkflowDeleteCommand`; discover/readback wired via `WorkflowReadCommand` (`keepercommander.commands.workflow.config_commands`). Requires a Commander release that exposes the required command surface. Tests: `test_workflow_gate_apply.py`. |

### AI Agents & NHI

| Family | validate | plan | diff | apply(mock) | apply(commander) | discover | import | export | Notes |
|--------|----------|------|------|-------------|------------------|----------|--------|--------|-------|
| agent-memory-policy.v1 | yes | yes | yes | yes | planned | no | - | - | Memory isolation policy validates and mock-applies; Commander has no AI memory-governance enforcement hook. Arrival has no published release window. |
| agentic-skill-policy.v1 | yes | yes | yes | yes | yes | partial | - | - | Scoped versioned Vault policy document CRUD and actual payload readback; `enforcement: false`. Native governance/remediation is not enabled by storing a document. Offline tests only. |
| ai-act-profile.v1 | yes | yes | yes | yes | planned | no | - | - | EU AI Act profile validates and mock-applies; Keeper exposes no tenant AI compliance-profile writer. Arrival has no published release window. |
| ai-agent-trust-chain.v1 | yes | yes | yes | yes | planned | no | - | - | Delegation-chain metadata validates and mock-applies; Keeper exposes no trust-chain lifecycle API. Arrival has no published release window. |
| ai-agent.v1 | yes | yes | yes | yes | planned | no | - | - | Roadmap-aligned with Keeper AI / NHI governance work; current Commander probes expose no declarative AI Agent writer. |
| ai-token.v1 | yes | yes | yes | yes | rest-only | no | - | - | `AiTokenProvider` (REST/env endpoints; CLI `--provider commander` routes here); no Commander mixin and no scoped KSM credential minting API. |
| keeper-agent-kit.v1 | yes | yes | yes | yes | planned | no | - | - | SAK declarative governance; Commander-backed apply not planned (Keeper SAK flows through Marketplace / `npx` skills tooling). |
| keeper-ai-policy.v1 | yes | yes | yes | yes | rest-only | partial | - | - | `AiPolicyProvider` (REST/env endpoints) plus Commander 18.1.9 PAM DAG `keeper_ai_settings` (`get_resource_keeper_ai_settings` / `set_resource_keeper_ai_settings` / `remove_resource_keeper_ai_settings`) when `resource_uid` and `config_uid` are present. |
| mcp-secrets-binding.v1 | yes | yes | yes | yes | yes | partial | - | - | MCP server secrets binding wired to `KSMCommand.add_app_share` / `KSMCommand.remove_share`; readback via `discover_mcp_binding`. |
| mcp-server-allowlist.v1 | yes | yes | yes | yes | yes | partial | - | - | Scoped versioned Vault policy document CRUD and actual payload readback; `enforcement: false`. Native governance/remediation is not enabled by storing a document. Offline tests only. |
| nhi-agent.v1 | yes | yes | yes | yes | yes | partial | - | - | Reconciled with Admin Console 17.8.4/17.9.0 NHI Inventory MRD (Confluence 4808736815, `KPAM-1776`); `discover_nhi` and `apply_nhi_plan` wired via KSM client + scope share bridge. |

### Audit & Compliance

| Family | validate | plan | diff | apply(mock) | apply(commander) | discover | import | export | Notes |
|--------|----------|------|------|-------------|------------------|----------|--------|--------|-------|
| cmmc-profile.v1 | yes | yes | yes | yes | partial | no | - | - | Mapping-report-only. `apply_cmmc_plan(dry_run=True)` emits the report plan; non-dry-run raises `CapabilityError` because Commander has no CMMC policy apply verb. |
| compliance-bundle.v1 | yes | yes | yes | yes | partial | no | - | - | Evidence-generation-only. `apply_compliance_m_plan` runs Commander reports (`security-audit report`, `compliance report`, `password-report`, `risk-management security-benchmarks-get`) and writes JSON evidence files. Attestation vault records raise `CapabilityError` because Commander has no attestation writer. |
| continuous-evidence-stream.v1 | yes | yes | yes | yes | partial | no | - | - | Scheduled-export declaration. `apply_evidence_stream_plan(dry_run=True)` emits scheduler work; non-dry-run raises `CapabilityError` because Commander has no scheduler or streaming evidence API. |
| cspm-remediation.v1 | yes | yes | yes | yes | yes | yes | - | - | Wired to Commander 18.1.9 `pam cnapp` (`KC-1290`): `PAMCnappConfigCommand` (`set/read/delete`) and `PAMCnappQueueCommand` (`list/associate/remediate/delete`) + official Keeper Encrypter (`cnapp_config_record_uid`). |
| dora-profile.v1 | yes | yes | yes | yes | partial | no | - | - | Mapping-report-only. `apply_dora_plan(dry_run=True)` emits the report plan; non-dry-run raises `CapabilityError` because Commander has no DORA policy apply verb. |
| keeper-siem.v1 | yes | yes | yes | yes | yes | partial | - | - | Routes `alerts[]` audit events to HTTP webhooks via Commander audit-alert rules (`AuditAlertAdd` / `AuditAlertEdit` / `AuditAlertRecipients`). Supports Splunk, Microsoft Sentinel, PagerDuty, or any custom webhook. `sinks[]` and `routes[]` validate, plan, and mock-apply as declaration-only catalogue rows; no live sink/route lifecycle API is claimed. |
| pqc-policy.v1 | yes | yes | yes | yes | planned | no | - | - | Post-quantum policy validates and mock-applies; Commander exposes no tenant PQC policy writer. Arrival has no published release window. |
| secret-scanner-bridge.v1 | yes | yes | yes | yes | yes | partial | - | - | Bridged to Keeper Secrets Scanner (`ss scan --output sarif| Scoped versioned Vault policy document CRUD and actual payload readback; `enforcement: false`. Native governance/remediation is not enabled by storing a document. Offline tests only. |

### Integration & Toolchain

| Family | validate | plan | diff | apply(mock) | apply(commander) | discover | import | export | Notes |
|--------|----------|------|------|-------------|------------------|----------|--------|--------|-------|
| itsm-approval-gate.v1 | yes | yes | yes | yes | yes | partial | - | - | ServiceNow/Jira approval gate wired to `WorkflowCreateCommand` / `WorkflowUpdateCommand` / `WorkflowDeleteCommand` (`require_ticket=True`); readback via `discover_itsm_gate`. |
| keeper-integrations-events.v1 | yes | yes | yes | yes | yes | partial | - | - | `event_routes` and `audit_alerts` wire to Commander `audit-alert add/edit/remove` + `audit-alert recipient add`; `api_keys` wire to Enterprise Public API key generate/revoke. `automation_rules` remain declaration-only. |
| keeper-integrations-identity.v1 | yes | yes | yes | yes | yes | partial | - | - | `domains` wire to `domain reserve`; `scim` wires to `scim create/edit/delete`; `api_keys` wire to Enterprise Public API key generate/revoke; `automators` wire to Automator commands. `sso_providers` map to `sso-cloud` (SAML-only; metadata upload + `sso_idp_entity_id` set; `default_role_uid_ref` still declaration-only). `outbound_email` remains declaration-only. |
| keeper-email.v1 | yes | yes | yes | yes | yes | partial | - | - | Outbound email provider configs via `email-config create/list/delete`. Secrets resolved from vault record refs; list output is stdout-only so readback is best-effort. |
| keeper-k8s-eso.v1 | yes | yes | yes | yes | cli-shim | partial | - | - | `K8sEsoProvider` (`kubectl`); `apply(mock)` is pure in-memory when `--provider mock` - no `kubectl` invocation. No Commander verb. |
| keeper-terraform.v1 | yes | yes | yes | yes | cli-shim | partial | - | - | `TerraformProvider` (`terraform` CLI); `apply(mock)` is pure in-memory when `--provider mock` - no `terraform` invocation. No Commander verb. |
| pipeline-ephemeral-environment.v1 | yes | yes | yes | yes | yes | partial | - | - | Native family planning refuses: no complete stable client identity/readback lifecycle. Low-level client creation is not managed UPDATE/DELETE. Use keeper-ksm.v1 for supported managed clients/shares. |
| slack-approval-gate.v1 | yes | yes | yes | yes | yes | partial | - | - | Slack approval gate wired to `WorkflowCreateCommand` / `WorkflowUpdateCommand` / `WorkflowDeleteCommand` + `AuditAlertAddCommand` (Slack webhook); readback via `discover_slack_gate`. |
| spiffe-binding.v1 | yes | yes | yes | yes | yes | partial | - | - | Native family planning refuses: no complete stable client identity/readback lifecycle. Low-level client creation is not managed UPDATE/DELETE. Use keeper-ksm.v1 for supported managed clients/shares. |

## How to read this matrix

Cells use short tokens for each stage:

| Token | Meaning |
|-------|---------|
| **yes** | Stage is supported for that provider column. |
| **partial** | Stage runs with a documented limitation - see the row Notes (e.g. Commander `plan` guarded or slice-only `apply`). |
| **preview** | Reserved for preview-gated work; when absent from a row, cross-check [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md) for `KEEPER_MANIFEST_PREVIEW` gating. |
| **rest-only** | `apply(commander)` is not applicable - delivery uses a REST/env-endpoint provider with no Commander mixin (`AiTokenProvider`, `AiPolicyProvider`, etc.). Mock plan/apply work normally. |
| **cli-shim** | `apply(commander)` is not applicable - live delivery delegates to an external CLI (`kubectl` for `keeper-k8s-eso.v1`, `terraform` for `keeper-terraform.v1`); `apply(mock)` is in-memory (no CLI invocation). |
| **planned** | Upstream gap: no Commander verb or product API exists for live ownership today. Mock plan/apply work; `apply(commander)` raises `CapabilityError` or an equivalent guard until the named surface ships. |
| **no** | Stage is not wired. |
| ** - ** | Column not applicable for that family (e.g. `import` / `export` for families that keep no ownership marker). |

`validate` / `plan` describe offline or preflight posture. `diff` runs the same provider infrastructure as `plan` and produces field-level comparison output. `apply(mock)` exercises the in-memory mock provider. `apply(commander)` requires a live Keeper Commander session. When Capability Status and a matrix Note disagree, follow Capability Status first, then reconcile with [`PAM_PARITY_PROGRAM.md`](CAPABILITY_STATUS.md).

`discover=yes` means live readback can reconcile the manifest-owned state for that family. `discover=partial` means readback exists for the wired subset or has documented field gaps. `discover=no` means no stable readback path exists today.

## Related references

- [Capability Tour](./TOUR.md) - narrative walk grouped by managed surface
- [Capability Status](./CAPABILITY_STATUS.md) - support classification (`supported` / `preview` / `upstream-gap`)
- [Use Cases](../use-cases/README.md) - persona-driven walkthroughs
- [Validation Stages](../reference/VALIDATION_STAGES.md) - exit code semantics

## Summary

- **Total families registered:** 58 (`SCHEMA_RESOURCE_BY_FAMILY`) as of the current release line; 58 have packaged canonical schemas. Deprecated duplicate schema files are excluded from these counts. *Last reconciled: 2026-11-06.*
- **Commander-backed (`apply(commander) = yes`):** 44 - includes PAM lifecycle (`pam-environment.v1`, `keeper-pam-extended.v1`, `pam-connection-profile.v1`, `keeper-privileged-access.v1`, `keeper-tunnel.v1`, `gateway-ha.v1`, `db-access-policy.v1`), MSP (`msp-environment.v1`, `msp-target-admin-bootstrap.v1`), KSM & Vault (`keeper-vault.v1`, `keeper-vault-sharing.v1`, `keeper-manifest-spec.v1`, `keeper-manifest-apply-envelope.v1`, `keeper-ksm.v1`, `keeper-drive.v1`), Enterprise Governance (`keeper-enterprise.v1`, `keeper-enterprise-api-key.v1`, `device-approval.v1`, `keeper-automator.v1`, `keeper-policy.v1`, `keeper-scim.v1`, `keeper-epm.v1`, `epm-policy.v1`), Rotation/JIT/Workflow (`rotation-policy.v1`, `jit-access.v1`, `cloud-jit.v1`, `keeper-workflow.v1`, `keeper-saas-rotation.v1`, `keeper-secrets-sync.v1`, `workflow-gate.v1`), AI & NHI (`nhi-agent.v1`, `mcp-server-allowlist.v1`, `mcp-secrets-binding.v1`, `agentic-skill-policy.v1`), Audit & CSPM (`cspm-remediation.v1`, `keeper-siem.v1`, `secret-scanner-bridge.v1`), and Integrations/Gates (`keeper-email.v1`, `keeper-integrations-events.v1`, `keeper-integrations-identity.v1`, `itsm-approval-gate.v1`, `slack-approval-gate.v1`, `pipeline-ephemeral-environment.v1`, `spiffe-binding.v1`).
- **Partial (apply wire exists with documented limitation):** 4 - `cmmc-profile.v1`, `compliance-bundle.v1`, `continuous-evidence-stream.v1`, `dora-profile.v1` (specialized compliance report and evidence-generation lanes).
- **REST-only (`rest-only` on apply(commander)):** 2 - `ai-token.v1`, `keeper-ai-policy.v1`.
- **CLI-shim (`cli-shim` on apply(commander)):** 2 - `keeper-k8s-eso.v1` (`kubectl`), `keeper-terraform.v1` (`terraform`). Both now have pure in-memory `apply(mock)` - `apply(commander)` remains `cli-shim` (no Commander verb).
- **Planned / upstream gap:** 6 - `agent-memory-policy.v1`, `ai-act-profile.v1`, `ai-agent-trust-chain.v1`, `ai-agent.v1`, `keeper-agent-kit.v1`, `pqc-policy.v1`. Mock plan/apply work; Commander apply raises `CapabilityError` where no upstream writer exists. (`rotation_schedules` within `keeper-pam-extended.v1` also raises, while `discovery_rules` is supported.)

For the public support contract - the bridge between this raw matrix and external claims - see [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md). Keeper-native vs Keeper Manifest maturity framing is covered in [`family-maturity.md`](../concepts/family-maturity.md).

## Priority upgrade list

Top items where work would have highest operator impact:

1. ~~**`epm-policy.v1` / `keeper-epm.v1` plan guard**~~ - **DONE**: Plan CapabilityError removed; `apply_epm_policy_plan` callable via `PedmPolicyAddCommand` / `PedmPolicyDeleteCommand`. `epm-policy.v1` add/list/delete is live-proven as of 2026-06-03; `keeper-epm.v1` wrapper-level live proof landed 2026-07-08.
2. `pam-connection-profile.v1` - supported native edit options now use exact parser destinations and actual record/DAG readback. Unsupported settings fail closed; no standalone profile object or new live proof.
3. ~~**`keeper-enterprise.v1` UPDATE path**~~ - **DONE**: UPDATE live-proven (role enforcement, visible_below, user role-attach, node CREATE). Remaining gap: enforcement readback - enforcements write but do not appear in live plan readback until Commander exposes per-role enforcement payload. Workaround: re-apply is idempotent for all fields except `enforcements`.
4. ~~`workflow-gate.v1`~~ - **DONE**: `apply_workflow_gate_plan` wired to `WorkflowCreateCommand` / `WorkflowUpdateCommand` / `WorkflowDeleteCommand`; manifest-scoped live readback wired to `WorkflowReadCommand` (`keepercommander.commands.workflow.config_commands`).
5. ~~**`keeper-pam-extended.v1` discovery_rules**~~ - **DONE**: `PAMGatewayActionDiscoverRuleAddCommand` wired; statement builder auto-generates from `target_cidr`/`protocol`. Remaining: `rotation_schedules` (named-schedule API absent in current Commander probes), `service_mappings`.
6. `keeper-drive.v1` - close stable live readback and folder placement once Commander exposes a list/cache surface with usable Drive folder keys. Empty file-record CREATE is live-proven; share/permission apply is unit-wired.
7. ~~**Multi-user manifest auth split**~~ - **DONE**: `keeper-manifest-apply-envelope.v1` sequences MSP + vault contexts with explicit `--context` overrides; mock + plan + apply wired.
8. ~~`keeper-privileged-access.v1`~~ - **DONE**: `apply_privileged_access_plan` wired to `PAMAccessUserProvisionCommand`/`PAMAccessUserDeprovisionCommand`/`PAMAccessGroupAddUserCommand`/`PAMAccessGroupRemoveUserCommand`. `pam_config_uid` added to `PrivilegedUser` + manifest default field. Verified offline; PAM-tenant live proof is the promotion gate.
9. **`agent-memory-policy.v1` / `agentic-skill-policy.v1` / `mcp-server-allowlist.v1`** - AI guardrail families need a Commander policy-engine surface or equivalent.
10. **`discovery_rules` UPDATE path** - wired when `rule_id` is provided in the manifest; operators can list existing IDs with `pam action discover rule list --gateway <gateway>`.
11. ~~**Workflow approver wiring**~~ - **DONE**: `apply_workflow_plan` resolves workflow record UIDs from the `workflow_config` row and drives `WorkflowAddApproversCommand` / `WorkflowDeleteApproversCommand`. Covered by `src/tests/test_workflow_approver_apply.py`; remaining work is live-tenant smoke breadth, not provider wiring.

## Operator CLI

Operator commands present in the CLI: `keeper-manifest discover`, `keeper-manifest drift-watch`, `keeper-manifest doctor`, `keeper-manifest orient`, `keeper-manifest run`, `keeper-manifest live-smoke`, `keeper-manifest bundle`. Reporting: `keeper-manifest report` with the subcommands listed in [`AGENTS.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/AGENTS.md). MCP: `keeper-manifest mcp serve` (`keeper-manifest-mcp-server`, 17 read/propose tools, `APPLY_BLOCKED = True`).
