# Keeper Manifest capability matrix

Per-family technical reference for `validate`, `plan`, and `apply` staging. **52** registered families as of v0.1.0 (51 with packaged schemas). For a narrative overview see [`TOUR.md`](./TOUR.md); for the support contract see [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md). *Last reconciled: v0.1.0.*

## Summary

| Area | Families | Commander apply |
|------|----------|:---:|
| PAM lifecycle | `pam-environment.v1` | ✅ |
| PAM extended | `keeper-pam-extended.v1` (discovery rules) | ⚡ partial |
| PAM connection profiles | `pam-connection-profile.v1` | ⚡ partial |
| Privileged access | `keeper-privileged-access.v1` | ⚡ partial |
| MSP topology + bootstrap | `msp-environment.v1` · `msp-target-admin-bootstrap.v1` | ✅ |
| KSM apps | `keeper-ksm.v1` | ✅ |
| Vault records + sharing | `keeper-vault.v1` · `keeper-vault-sharing.v1` | ✅ |
| Drive folders | `keeper-drive.v1` | ⚡ partial |
| Enterprise | `keeper-enterprise.v1` | ✅ |
| SCIM + policy | `keeper-scim.v1` · `keeper-policy.v1` | ✅ |
| EPM / PEDM policies | `epm-policy.v1` | ⚡ partial |
| Rotation · JIT · Workflows · SaaS | `rotation-policy.v1` · `jit-access.v1` · `keeper-workflow.v1` · `keeper-saas-rotation.v1` | ✅ |
| Workflow-gate approvers | `workflow-gate.v1` | ⚡ partial |
| AI posture / NHI | `agent-memory-policy.v1` · `nhi-agent.v1` · _others_ | 🔵 planned |
| Toolchain bridges | `keeper-k8s-eso.v1` · `keeper-terraform.v1` | 🔶 cli-shim |

**✅ live-proven** · **⚡ wired, pending proof** · **🔵 mock-only** · **🔶 upstream gap**

### Cross-cutting capabilities

- **Locked manifests** — `lock:` envelope on any manifest/resource; `lock.mode=enforce` refuses UPDATE/DELETE before Commander (exit 5); additive-only. Gitops + env-flag unlock paths. Not a separate family — registry stays at 51.
- **Credential tiers** — Tier 0: `generate: true`; Tier 1: `sealed: true` + `--ack-sealed`; Tier 2: KSM/env refs (`value_ksm_ref`, `password_ksm_ref`, etc.). No value ever appears in YAML, CLI output, or MCP responses.
- **`ksm-ref` CLI** — `list` / `show` / `scan` (exit 2 on plain value — CI-ready) / `inject`.
- **`migrate` CLI** — scan codebases for credentials, generate KSM migration bundles, rewrite source files to read from KSM.

## Per-family stage table

Rows are grouped by capability area. Columns: `validate` and `plan` describe offline / preflight posture; `diff` is field-level comparison (same provider infrastructure as `plan`); `apply(mock)` exercises the in-memory mock provider; `apply(commander)` is the live Keeper Commander session; `import` reads live state into manifest YAML; `export` lifts a Commander project JSON into a manifest YAML.

### PAM & Gateway

| Family | validate | plan | diff | apply(mock) | apply(commander) | import | export | Notes |
|--------|----------|------|------|-------------|------------------|--------|--------|-------|
| pam-environment.v1 | yes | yes | yes | yes | yes | yes | yes | Full PAM lifecycle. **Write-only fields** (applied via Commander but not returned by `get --format json`): `ssl_verification`, `pam_settings.connection.autofill_targets`, absent `pam_settings` sub-sections when live data is partially returned — write-only fields are guarded against drift. **Cross-enterprise gateways**: `keeper_uid` on `reference_existing` entries bypasses `pam gateway list` name lookup — required for cross-enterprise or cross-tenant scenarios where the authenticating user cannot see the gateway in their PAM gateway list. **URL post-create**: `pamRemoteBrowser.url` mutation raises `CapabilityError` — no `pam rbi edit --url` in Commander 18.0.0. **Auth split**: manifests mixing MSP-admin PAM config ops with non-admin vault record writes require two separate auth contexts (see Capability Status Not-planned). |
| keeper-pam-extended.v1 | yes | yes | yes | yes | partial | — | — | **`discovery_rules` apply wired (v0.1.0)** via `PAMGatewayActionDiscoverRuleAddCommand` (`keepercommander.commands.discoveryrotation`). UPDATE wired when `rule_id` provided in manifest. Statement auto-built from `target_cidr` + `protocol`; `gateway_uid_ref` + `priority` + `rule_action` + `rule_id` fields added to model/schema. `rotation_schedules` upstream-gap: raises `CapabilityError` with workaround hint (`pam rotation edit <record-uid>`). `gateway_configs` + `service_mappings` remain planned. |
| pam-connection-profile.v1 | yes | yes | yes | yes | partial | — | — | Apply live-proven via `PAMConnectionEditCommand` (`keepercommander.commands.tunnel_and_connections`). Protocol, port, recording, admin/launch credentials applied. DELETE not supported (no remove-connection-profile Commander verb). Live readback absent — diff always emits CREATE. Tests: `test_connection_profile_apply.py`. |
| keeper-privileged-access.v1 | yes | yes | yes | yes | partial | — | — | Apply wired via `PAMAccessUserProvisionCommand` / `PAMAccessUserDeprovisionCommand` / `PAMAccessGroupAddUserCommand` / `PAMAccessGroupRemoveUserCommand` (`keepercommander.commands.pam_cloud.pam_privileged_access`). Requires `pam_configuration_uid_ref` on `PrivilegedUser` entries (or a manifest-level default; `pam_config_uid` alias auto-canonicalized). `privileged_group` CREATE is noop (no Commander verb for empty-group creation — add users via group_memberships). Apply unit-tested; pending live proof against a PAM tenant with Commander 18.0.0+. Tests: `test_privileged_access_apply.py` (5 cases). |
| keeper-tunnel.v1 | yes | yes | yes | yes | planned | — | — | Schema + model scaffold only; `pam tunnel` ops-first — declarative apply explicitly out of scope. |
| gateway-ha.v1 | yes | yes | yes | yes | planned | — | — | Gateway HA cluster config; Commander verb targeted. |
| db-access-policy.v1 | yes | yes | yes | yes | planned | — | — | DB session policy; `KeeperDB Proxy` fields; Commander verb targeted. |

### MSP

| Family | validate | plan | diff | apply(mock) | apply(commander) | import | export | Notes |
|--------|----------|------|------|-------------|------------------|--------|--------|-------|
| msp-environment.v1 | yes | yes | yes | yes | yes | yes | — | Managed-company CRUD (mock + Commander); R2 drift patches (file_plan slug, addon manifest-subset, mc_enterprise_id read-only); live 5-MC apply confirmed; 5×noop idempotent replan confirmed. |
| msp-target-admin-bootstrap.v1 | yes | yes | yes | yes | yes | — | — | `CreateEnterpriseUserCommand` in `_with_mc_context`. **Live apply + idempotent replan confirmed.** TOTP-at-creation standard; `enrol_totp` + `totp_issuer` opt-out keys. |

### KSM & Vault

| Family | validate | plan | diff | apply(mock) | apply(commander) | import | export | Notes |
|--------|----------|------|------|-------------|------------------|--------|--------|-------|
| keeper-vault.v1 | yes | yes | yes | yes | yes | yes | — | Login record CRUD at Vault L1; field-level diff. |
| keeper-vault-sharing.v1 | yes | yes | yes | yes | yes | — | — | Shared-folder and record-share intent; offline re-plan proof confirmed. |
| keeper-ksm.v1 | yes | yes | yes | yes | yes | — | — | KSM app lifecycle via `add_new_v5_app` / `remove_v5_app` / `update_app_share`. |
| keeper-drive.v1 | yes | yes | yes | yes | partial | — | — | **Folder CREATE live-proven (v0.1.0)** (`_KeeperDriveMixin` via `keeper_drive.create_folder_v3`; parent-folder UID tracking). File record CREATE wired (`create_record_v3`) but not yet live-proven. Share/permission operations not wired. **Live readback not implementable** — `keepercommander.keeper_drive` has no list-folders API; `KeeperParams` has no drive folder cache. Diff always emits CREATE; re-apply is safe (idempotent from the vault's perspective but will attempt re-creation). Model validator fixed (leaf-UID comparison). |

### Enterprise Governance

| Family | validate | plan | diff | apply(mock) | apply(commander) | import | export | Notes |
|--------|----------|------|------|-------------|------------------|--------|--------|-------|
| keeper-enterprise.v1 | yes | yes | yes | yes | yes | — | — | Phase E `discover_enterprise_for_target_mc`; live CREATE apply confirmed (5/5 invites). **UPDATE live-proven (v0.1.0)** (role enforcement, visible_below, user role-attach, node CREATE). Diff fixes: `node_uid_ref` numeric↔symbolic normalization (`_build_node_ref_remap`), default-false boolean fields (`manage_nodes`, `visible_below`, `new_user_inherit`). **Enforcement readback gap (known):** enforcements are written via `--enforcement` but Commander's `/enterprise` API does not return them in the plan readback, causing perpetual UPDATE until a future Commander release exposes enforcement readback. Workaround: use `--plan-ignore-fields enforcements` or re-apply to ignore. See [`PAM_PARITY_PROGRAM.md`](PAM_PARITY_PROGRAM.md). |
| keeper-policy.v1 | yes | yes | yes | yes | yes | — | — | Non-audit enforcement via `enterprise-role --enforcement` (Commander 18.0.0+); audit rows raise `CapabilityError`. |
| keeper-scim.v1 | yes | yes | yes | yes | yes | — | — | Push-only via `ScimPushCommand`; `source=google` / `source=ad` requires `creds_record_uid`. |
| keeper-epm.v1 | yes | partial | partial | yes | planned | — | — | **Commander `plan` raises `CapabilityError`** (PEDM write/readback not proven in lab MC context). `PedmPolicyAddCommand` / `PedmPolicyEditCommand` available in Commander 18.0.0 — unblock path: remove plan guard after PEDM lab proof on a managed-company context. |
| epm-policy.v1 | yes | yes | yes | yes | partial | — | — | Plan validated; apply wired to `PedmPolicyAddCommand` (`keepercommander.commands.pedm.pedm_admin`); `PedmPolicyDeleteCommand` for DELETE. Requires enterprise admin on a PEDM-enabled tenant. Commander 18.0.0 policy fields: `--policy-name`, `--policy-type {elevation,file_access,command,least_privilege}`, `--control`, `--status {enforce,monitor,monitor_and_notify}`. Note: `EpmPolicy` model does not yet declare `policy_type`/`status`/`control` fields — extra fields dropped silently at parse time. |

### Rotation, JIT & Workflow

| Family | validate | plan | diff | apply(mock) | apply(commander) | import | export | Notes |
|--------|----------|------|------|-------------|------------------|--------|--------|-------|
| rotation-policy.v1 | yes | yes | yes | yes | yes | — | — | `PAMCreateRecordRotationCommand`; live readback / round-trip not planned (no stable Commander export surface). |
| jit-access.v1 | yes | yes | yes | yes | yes | — | — | `pam project import` `jit_settings` JSON (Commander 17.2.7+); live readback not planned. |
| keeper-workflow.v1 | yes | yes | yes | yes | yes | — | — | `pam workflow create / update` (Commander 17.2.14+ / 18.0.0); colocated `workflow_settings:` on PAM resources. |
| keeper-saas-rotation.v1 | yes | yes | yes | yes | yes | — | — | `pam saas config / set / update` (Commander 18.0.0); colocated `saas_plugins:` on `pamUser` nodes. |
| cloud-jit.v1 | yes | yes | yes | yes | planned | — | — | Multi-cloud JIT provisioning; Commander verb targeted. |
| workflow-gate.v1 | yes | yes | yes | yes | partial | — | — | Plan validated. Apply wired via `WorkflowCreateCommand` / `WorkflowUpdateCommand` / `WorkflowDeleteCommand` (`keepercommander.commands.workflow.config_commands`); not yet live-proven (requires PAM workflow gate tenant setup). Tests: `test_workflow_gate_apply.py`. |

### AI Agents & NHI

| Family | validate | plan | diff | apply(mock) | apply(commander) | import | export | Notes |
|--------|----------|------|------|-------------|------------------|--------|--------|-------|
| agent-memory-policy.v1 | yes | yes | yes | yes | planned | — | — | OWASP A3 memory isolation; Commander policy-engine hook targeted. |
| agentic-skill-policy.v1 | yes | yes | yes | yes | planned | — | — | OWASP AST10 skill allowlist; Commander hook targeted. |
| ai-act-profile.v1 | yes | yes | yes | yes | planned | — | — | EU AI Act compliance profile; Commander hook targeted. |
| ai-agent-trust-chain.v1 | yes | yes | yes | yes | planned | — | — | Inter-agent delegation chain; Commander hook targeted. |
| ai-agent.v1 | yes | yes | yes | yes | planned | — | — | NHI lifecycle; pending Keeper NHI PAM API GA. |
| ai-token.v1 | yes | yes | yes | yes | rest-only | — | — | `AiTokenProvider` (REST/env endpoints); no Commander mixin. |
| keeper-agent-kit.v1 | yes | yes | yes | yes | planned | — | — | SAK declarative governance; Commander-backed apply not planned (Keeper SAK flows through Marketplace / `npx` skills tooling). |
| keeper-ai-policy.v1 | yes | yes | yes | yes | rest-only | — | — | `AiPolicyProvider` (REST/env endpoints); no Commander mixin. |
| mcp-secrets-binding.v1 | yes | yes | yes | yes | planned | — | — | MCP server secrets binding; Commander hook targeted. |
| mcp-server-allowlist.v1 | yes | yes | yes | yes | planned | — | — | MCP tool poisoning allowlist (CVE-2025-6514 mitigations); Commander hook targeted. |
| nhi-agent.v1 | yes | yes | yes | yes | planned | — | — | NHI lifecycle; pending Keeper NHI PAM API GA. |

### Audit & Compliance

| Family | validate | plan | diff | apply(mock) | apply(commander) | import | export | Notes |
|--------|----------|------|------|-------------|------------------|--------|--------|-------|
| cmmc-profile.v1 | yes | yes | yes | yes | planned | — | — | CMMC-2 compliance profile; Commander hook targeted. |
| compliance-bundle.v1 | yes | yes | yes | yes | planned | — | — | FedRAMP / SOC 2 evidence bundle; Commander hook targeted. |
| continuous-evidence-stream.v1 | yes | yes | yes | yes | planned | — | — | Streaming compliance evidence pipeline; Commander hook targeted. |
| cspm-remediation.v1 | yes | yes | yes | yes | planned | — | — | CSPM finding → rotation remediation bridge; Commander verb targeted. |
| dora-profile.v1 | yes | yes | yes | yes | planned | — | — | DORA (EU) compliance profile; Commander hook targeted. |
| keeper-siem.v1 | yes | yes | yes | yes | rest-only | — | — | `SiemProvider` (REST/env endpoints); no Commander mixin. |
| pqc-policy.v1 | yes | yes | yes | yes | planned | — | — | Post-quantum cryptography policy; Commander hook targeted. |
| secret-scanner-bridge.v1 | yes | yes | yes | yes | planned | — | — | GHAS / secret-scanner → rotation bridge; Commander verb targeted. |

### Integration & Toolchain

| Family | validate | plan | diff | apply(mock) | apply(commander) | import | export | Notes |
|--------|----------|------|------|-------------|------------------|--------|--------|-------|
| itsm-approval-gate.v1 | yes | yes | yes | yes | planned | — | — | ServiceNow / Jira approval gate; Commander hook targeted. |
| keeper-integrations-events.v1 | yes | yes | yes | yes | rest-only | — | — | `IntegrationsEventsProvider` (REST/env endpoints); Commander apply not in scope. |
| keeper-integrations-identity.v1 | yes | yes | yes | yes | rest-only | — | — | `IntegrationsIdentityProvider` (REST/env endpoints); Commander apply not in scope. |
| keeper-k8s-eso.v1 | yes | yes | yes | yes | cli-shim | — | — | `K8sEsoProvider` (`kubectl`); `apply(mock)` is pure in-memory when `--provider mock` — no `kubectl` invocation. No Commander verb. |
| keeper-terraform.v1 | yes | yes | yes | yes | cli-shim | — | — | `TerraformProvider` (`terraform` CLI); `apply(mock)` is pure in-memory when `--provider mock` — no `terraform` invocation. No Commander verb. |
| pipeline-ephemeral-environment.v1 | yes | yes | yes | yes | planned | — | — | CI/CD ephemeral environment; Commander hook targeted. |
| slack-approval-gate.v1 | yes | yes | yes | yes | planned | — | — | Slack approval polling; Commander hook targeted. |
| spiffe-binding.v1 | yes | yes | yes | yes | planned | — | — | SPIFFE/SPIRE credential binding; no Commander verb yet. |

## How to read this matrix

Cells use short tokens for each stage:

| Token | Meaning |
|-------|---------|
| **yes** | Stage is supported for that provider column. |
| **partial** | Stage runs with a documented limitation — see the row Notes (e.g. Commander `plan` blocked or slice-only `apply`). |
| **preview** | Reserved for preview-gated work; when absent from a row, cross-check [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md) for `KEEPER_MANIFEST_PREVIEW` gating. |
| **rest-only** | `apply(commander)` is not applicable — delivery uses a REST/env-endpoint provider with no Commander mixin (`AiTokenProvider`, `SiemProvider`, `IntegrationsEventsProvider`, etc.). Mock plan/apply work normally. |
| **cli-shim** | `apply(commander)` is not applicable — live delivery delegates to an external CLI (`kubectl` for `keeper-k8s-eso.v1`, `terraform` for `keeper-terraform.v1`); `apply(mock)` is in-memory (no CLI invocation). |
| **planned** | Commander verb or product API targeted but not yet built. Mock plan/apply work; `apply(commander)` will raise `CapabilityError` or an equivalent guard until the upstream surface lands. |
| **no** | Stage is not wired. |
| **—** | Column not applicable for that family (e.g. `import` / `export` for non-vault families). |

`validate` / `plan` describe offline or preflight posture. `diff` runs the same provider infrastructure as `plan` and produces field-level comparison output. `apply(mock)` exercises the in-memory mock provider. `apply(commander)` requires a live Keeper Commander session. When Capability Status and a matrix Note disagree, follow Capability Status first, then reconcile with [`PAM_PARITY_PROGRAM.md`](./PAM_PARITY_PROGRAM.md).

## Related references

- [Capability Tour](./TOUR.md) — narrative walk grouped by managed surface
- [Capability Status](./CAPABILITY_STATUS.md) — support classification (`supported` / `preview` / `upstream-gap`)
- [Use Cases](../use-cases/README.md) — persona-driven walkthroughs
- [Validation Stages](../reference/VALIDATION_STAGES.md) — exit code semantics

## Summary

- **Total families registered:** 52 (`SCHEMA_RESOURCE_BY_FAMILY`) as of v0.1.0; 51 have packaged schemas. *Last reconciled: v0.1.0.*
- **Fully supported (apply(commander) = yes):** 13 — `pam-environment.v1`, `keeper-vault.v1`, `keeper-vault-sharing.v1`, `keeper-ksm.v1`, `msp-environment.v1`, `msp-target-admin-bootstrap.v1` (live apply + idempotent replan confirmed), `keeper-scim.v1`, `rotation-policy.v1`, `jit-access.v1`, `keeper-workflow.v1`, `keeper-saas-rotation.v1`, `keeper-policy.v1`, **`keeper-enterprise.v1`** (UPDATE live-proven in v0.1.0 — promoted from partial).
- **Partial (apply wire exists with documented limitation):** 6 — **`keeper-drive.v1`** (folder CREATE live-proven; file CREATE wired; shares + readback absent), **`keeper-pam-extended.v1`** (`discovery_rules` wired; `rotation_schedules` upstream-gap), **`epm-policy.v1`** (plan validated; apply wired to `PedmPolicyAddCommand`; requires PEDM-enabled tenant), **`workflow-gate.v1`** (plan validated; apply wired to `WorkflowCreateCommand`; not yet live-proven), **`pam-connection-profile.v1`** (apply live-proven; live readback absent), **`keeper-privileged-access.v1`** (apply wired; unit-tested; requires Commander 18.0.0+ PAM tenant).
- **REST-only (`rest-only` on apply(commander)):** 5 — `ai-token.v1`, `keeper-ai-policy.v1`, `keeper-integrations-events.v1`, `keeper-integrations-identity.v1`, `keeper-siem.v1`.
- **CLI-shim (`cli-shim` on apply(commander)):** 2 — `keeper-k8s-eso.v1` (`kubectl`), `keeper-terraform.v1` (`terraform`). Both now have pure in-memory `apply(mock)` — `apply(commander)` remains `cli-shim` (no Commander verb).
- **Planned (Commander verb targeted, not yet built):** 26 — all remaining families; mock plan/apply work; Commander apply raises `CapabilityError`. (`rotation_schedules` within `keeper-pam-extended.v1` also raises, but the family itself is `partial`; `epm-policy.v1`, `workflow-gate.v1`, `pam-connection-profile.v1`, and `keeper-privileged-access.v1` promoted to partial.)

For the public support contract — the bridge between this raw matrix and external claims — see [`CAPABILITY_STATUS.md`](./CAPABILITY_STATUS.md). For Keeper-native vs Keeper Manifest verdicts (`overlap` / `extends` / `orthogonal` / `gap-filled`), see [`keeper-alignment/capability-matrix.md`](../../keeper-alignment/capability-matrix.md).

## Priority upgrade list

Top items where work would have highest operator impact:

1. ~~**`epm-policy.v1` plan guard**~~ — **DONE** (v0.1.0): Plan CapabilityError removed; `apply_epm_policy_plan` callable via `PedmPolicyAddCommand`. Not yet live-proven. Remaining for `keeper-epm.v1`: remove its plan guard only after PEDM lab proof in MC context.
2. ~~**`pam-connection-profile.v1`**~~ — **DONE** (v0.1.0): `apply_connection_profile_m_plan` wired to `PAMConnectionEditCommand`; protocol, port, recording, admin/launch credentials supported. Not yet live-proven.
3. ~~**`keeper-enterprise.v1` UPDATE path**~~ — **DONE** (v0.1.0): UPDATE live-proven (role enforcement, visible_below, user role-attach, node CREATE). Remaining gap: enforcement readback — enforcements write but do not appear in live plan readback until Commander exposes per-role enforcement payload. Workaround: re-apply is idempotent for all fields except `enforcements`.
4. ~~**`workflow-gate.v1`**~~ — **DONE** (v0.1.0): `apply_workflow_gate_plan` wired to `WorkflowCreateCommand` / `WorkflowUpdateCommand` / `WorkflowDeleteCommand` (`keepercommander.commands.workflow.config_commands`). Not yet live-proven.
5. ~~**`keeper-pam-extended.v1` discovery_rules**~~ — **DONE** (v0.1.0): `PAMGatewayActionDiscoverRuleAddCommand` wired; statement builder auto-generates from `target_cidr`/`protocol`. Remaining: `rotation_schedules` (named-schedule API absent in Commander 18.0.0), `service_mappings`.
6. **`keeper-drive.v1`** — live-prove file record CREATE; add share/permission wiring; implement live readback so diff can emit UPDATE/NOOP instead of always CREATE.
7. **Multi-user manifest auth split** — design a two-context apply pattern for manifests that mix MSP-admin PAM configuration ops with non-admin vault record writes; currently causes silent write failures with no error output (see Capability Status Not-planned).
8. ~~**`keeper-privileged-access.v1`**~~ — **DONE** (v0.1.0): `apply_privileged_access_plan` wired to `PAMAccessUserProvisionCommand`/`PAMAccessUserDeprovisionCommand`/`PAMAccessGroupAddUserCommand`/`PAMAccessGroupRemoveUserCommand`. `pam_config_uid` added to `PrivilegedUser` + manifest default field. Not yet live-proven.
9. **`agent-memory-policy.v1` / `agentic-skill-policy.v1` / `mcp-server-allowlist.v1`** — AI guardrail families need a Commander policy-engine surface or equivalent.
10. **`discovery_rules` UPDATE path** — wired when `rule_id` is provided in the manifest; operators can list existing IDs with `pam action discover rule list --gateway <gateway>`.
11. **Workflow approver wiring** — `WorkflowAddApproversCommand`/`WorkflowDeleteApproversCommand` exist but require cross-referencing a workflow's live record UID with approver changes; a dedicated `workflow_approver` apply pass is needed after `workflow_config` is created.

## Operator CLI

Operator commands present in the CLI: `keeper-manifest discover`, `keeper-manifest drift-watch`, `keeper-manifest doctor`, `keeper-manifest orient`, `keeper-manifest run`, `keeper-manifest live-smoke`, `keeper-manifest bundle`. Reporting: `keeper-manifest report` with the subcommands listed in [`AGENTS.md`](../../AGENTS.md). MCP: `keeper-manifest mcp serve` (preview).
