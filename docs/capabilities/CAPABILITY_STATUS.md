# Keeper Manifest - managed surfaces today

Declarative `apply` through **the Keeper Commander dependency window in `pyproject.toml`**. Latest upstream check: 2026-07-24 pin/doc pass plus offline probes for CyberArk import, CNAPP, native KSM usage, GitHub PAM configs, NSF, and import deltas. This page is the current support contract. For a guided narrative see [`TOUR.md`](./TOUR.md); for per-family staging see the [matrix](./KEEPER_MANIFEST_CAPABILITY_MATRIX.md).

**Latest live smoke:** 2026-07-08: `epm-policy.v1` live add-list-delete re-verified on a lab tenant; `keeper-secrets-sync.v1` live discovery + plan on a lab tenant; plan-only policy example manifests. Prior 2026-07-01 capture: green live proofs for `keeper-workflow.v1` workflow-alias (primary no-approver and secondary single-approver, both `apply` -> NOOP re-plan now that `workflow_settings` is a write-only field), `pam-environment.v1` machine (`scrollback`/`rotate_on_termination`/`clear_launch_user`), AI connection (`connection.ai.enabled`/`session_terminate`), RBI (`allow_file_uploads`/`allow_file_downloads`/`session_persistence`), and `keeper-vault.v1` record labels (`apply` -> NOOP re-plan), plus a KCM-import proof against a KCM appliance. Prior baselines retained: 2026-06-03 Phase G lab proof (8 green live test functions, enterprise online validate with 20 objects, workflow create/readback/delete) and MSP proof (`msp-environment.v1` create/verify/surgical-teardown plus a plan-level `msp-target-admin-bootstrap.v1` row), and the 2026-05-26 7/7 PAM create -> verify -> re-plan NOOP -> destroy matrix. MSP managed-company delete safety is resolved in the planner through ownership-marker gating; live manifest-driven deletion remains effectively disabled until Commander exposes persisted per-MC marker readback. MSP/lab notes are summarized in [`LIVE_TEST_RESULTS.md`](./LIVE_TEST_RESULTS.md); raw transcripts are held internally and are not published in this documentation tree.

## At a glance

| Family / Capability | Status | Commander Verb | Notes |
|---|:---:|---|---|
| `pam-environment.v1` - gateways, configs, machines, databases, browsers | Supported | `pam gateway/config/machine/database/browser` | Full lifecycle; write-only fields guarded against drift; 2026-05-26 lab smoke passed 7/7 |
| `msp-environment.v1`, `msp-target-admin-bootstrap.v1` | Supported | `enterprise add/update/remove`; `CreateEnterpriseUserCommand` | MSP environment create+verify+surgical teardown confirmed on 2026-06-03; managed-company delete planning is marker-gated; target-admin bootstrap remains prior create/idempotent re-plan proof with no safe destructive teardown |
| `keeper-ksm.v1` - app provisioning + inter-agent KSM bus | Supported | `secrets-manager app/share/client`; `secrets-manager usage` | App create/delete helper path, token generation, share readback, config output, and KSM usage report live-green on 2026-06-03; native usage report is now probe-detected and preferred; declarative app-marker re-plan remains a documented readback limit |
| `keeper-vault.v1`, `keeper-vault-sharing.v1` | Supported | `record` / `share-record` / `share-folder` | All three credential tiers; `ksm-ref` and `migrate` tooling |
| `rotation-policy.v1`, `keeper-workflow.v1` | Supported | `PAMCreateRecordRotationCommand` / `pam workflow` | Record-scoped discover/readback wired; full Commander export surface remains absent |
| `keeper-saas-rotation.v1` | Preview | `pam saas` | Gateway binding wired in schema/model/apply kwargs; live proof remains blocked on a provisioned lab PAM user UID |
| `keeper-enterprise.v1`, `keeper-enterprise-api-key.v1`, `keeper-scim.v1` | Supported | `enterprise-role` / `scim push` / `ApiKeyGenerateCommand` / `enterprise-user --add-alias` | Enterprise enforcement readback gap; `--plan-ignore-fields enforcements` suppresses |
| `keeper-policy.v1` - non-audit role enforcements | Preview | `enterprise-role --enforcement` | `discover_policies` readback wired for non-audit rows; lab apply/re-plan proof is the promotion gate; audit-policy rows remain upstream-gap |
| `workflow-gate.v1` - declarative workflow approver configs | Supported | `WorkflowCreate/Update/Delete/ReadCommand` | Live readback via `WorkflowReadCommand`; a Commander release that exposes the required command surface |
| `keeper-tunnel.v1` - durable tunnel config | Supported | `PAMTunnelEditCommand` / `PAMConnectionEditCommand` | Config applies; active tunnel sessions remain runtime-owned |
| Reports - password, compliance, audit, KSM, NHI | Supported | `password-report` / `compliance-report` / `security-audit-report` / `secrets-manager usage` / `nhi-report` | Redacted envelopes; `report nhi-audit` & `audit nhi` unify PAM + KSM + AI/MCP + SCIM NHIs with tier compliance & license optimization |
| MCP server - 17 stdio JSON-RPC tools | Supported | - | `apply` is intentionally unavailable through MCP; validate/plan/dry-run/KSM bus/NHI audit/SS & CyberArk proposals |
| Locked manifests, credential tiers (Tier 0/1/2) | Supported | - | `lock.mode=enforce` → exit 5 before any Commander call |
| `pam-connection-profile.v1` - SSH/RDP/DB profiles | Preview | `PAMConnectionEditCommand` | Apply live-proven; manifest-scoped protocol/port readback; DELETE absent |
| `keeper-drive.v1` - folders + file records | Preview | `nested_share_folder.create_folder_v3`; `create_record_v3`; `share_record_v3` | Folder CREATE live-proven; empty file-record CREATE live-proven with root fallback; share/permission apply wired; stable readback waits on Commander Drive list APIs |
| `keeper-manifest-spec.v1` - manifests in Vault | Preview | `RecordAddCommand` / `RecordEditCommand` / `RecordRemoveCommand`; KeeperParams cache | Vault-backed create/update/list/delete plus plan/diff over the scoped cache are wired; mock plan/diff supports `--state-from` for offline delta tests. Custom record type registration remains operator work |
| `keeper-manifest-apply-envelope.v1` - multi-context apply | Preview | - | Envelope wrapper sequences MSP then vault contexts; Commander usage requires explicit `--context` overrides; service provider not supported |
| `epm-policy.v1` - EPM/PEDM policy | Supported | `PedmPolicyAddCommand / PedmPolicyDeleteCommand` | 2026-06-03 live add, list-verify, delete, and absent-verify passed on a PEDM-enabled tenant; re-verified 2026-07-08 on Keeper Commander (live proof) |
| `keeper-epm.v1` - EPM/PEDM posture wrapper | Supported | `PedmPolicyAddCommand / PedmPolicyDeleteCommand` | Policy-row apply live-proven on PEDM-enabled lab tenant 2026-07-08 (live proof); watchlist/approver/audit_config rows remain offline-only |
| `keeper-privileged-access.v1` | Preview | `PAMAccessUserProvisionCommand / PAMAccessGroupAddUserCommand / PAMAccessGroupListCommand` | Apply wired; partial readback verified; requires a PAM tenant and the named Commander command surface |
| `jit-access.v1` - import-rendered JIT settings | Preview | `pam project import` / PAM workflow workaround | `jit_settings` render; full Vendor PAM lifecycle tracks the Vendor PAM API |
| `keeper-pam-extended.v1` - discovery rules | Preview | `PAMGatewayActionDiscoverRuleAddCommand` | `discovery_rules` wired; `rotation_schedules` upstream gap |
| `agent-memory-policy.v1`, `agentic-skill-policy.v1`, `mcp-server-allowlist.v1` | Roadmap | - | Validates and mock-applies; Commander/Keeper policy-engine hooks are the recheck trigger |
| `keeper-k8s-eso.v1`, `keeper-terraform.v1` | CLI-shim | `kubectl` / `terraform` | External CLI delivery; `apply(mock)` is in-memory |
| `keeper-siem.v1` | Preview | `audit-alert add/edit/delete` + recipients | Commander audit-alert wiring and `discover_siem_alerts` readback are in place; `alerts[]` apply live; `sinks[]` / `routes[]` are declaration-only catalogue rows |
| `keeper-secrets-sync.v1` | Preview | `pam universal-sync-config` / `pam universal-sync-run` | Discovery + plan live-proven on Keeper Commander lab tenant (live proof); apply path ungated in code - **Supported** tier still blocked until live add/edit/remove proof on a PAM cloud network + Gateway |
| `keeper-email.v1` | Preview | `email-config create/list/delete` | Outbound email configs via Commander email-config; secrets resolved from vault refs |
| `ai-token.v1`, `keeper-ai-policy.v1` | REST-only | REST / env endpoints | Endpoint-driven providers; CLI `--provider commander` routes to REST/env providers; mock plan/apply work normally |
| `keeper-integrations-events.v1`, `keeper-integrations-identity.v1` | Preview | `audit-alert` / `scim` / `domain` / `domain alias` / `enterprise-api-key` / `automator` / `sso-cloud` | Commander wiring partial; `sso_providers` wired (SAML + metadata upload only); identity `outbound_email` declaration-only (use `keeper-email.v1`) |
| `nhi-agent.v1`, `ai-agent.v1` | Roadmap | - | Recheck when Keeper/Commander ships NHI and AI Agent lifecycle writers/readback; current Commander probes expose no declarative lifecycle writers |
| `cloud-jit.v1` | Roadmap | PAM workflow workaround | Recheck when Vendor PAM exposes cloud-JIT policy create/update/delete/readback; PAM workflow verbs cover temporary access today |
| `gateway-ha.v1` | Preview | `pam gateway set-max-instances` | `max_instances` applies; discover fails closed because Commander does not return configured max_instances; topology, health policy, failover, and membership remain upstream gaps |
| `compliance-bundle.v1`, `continuous-evidence-stream.v1`, `cmmc-profile.v1`, `dora-profile.v1` | Preview | `security-audit-report`; `compliance-report`; `password-report`; `risk-report` | Evidence generation and mapping reports work; tenant policy apply remains manual |

![Live](../assets/badges/badge-live-light.svg#only-light)![Live](../assets/badges/badge-live-dark.svg#only-dark) **Supported** - concrete Commander write path exists and is live-proven; row notes state readback limits.
![Preview](../assets/badges/badge-preview-light.svg#only-light)![Preview](../assets/badges/badge-preview-dark.svg#only-dark) **Preview** - wired and verified offline; live-tenant proof or Commander verb completion is the promotion gate.
![Coming soon](../assets/badges/badge-coming-soon-light.svg#only-light)![Coming soon](../assets/badges/badge-coming-soon-dark.svg#only-dark) **Roadmap** - validates and mock-applies; no Commander `apply` today; row names the recheck trigger.
**Gap / CLI-shim / REST-only** - Commander gap or non-Commander delivery lane; path documented per family.

Schema metadata (`x-keeper-live-proof.status`) is more granular than this public support contract. Map `supported` and `live-proven` to **Supported**; `wired`, `partial`, `partial-live`, `preview-gated`, `mapping-report-only`, `evidence-generation-only`, and `scheduled-export-pattern` to **Preview** or the named specialized lane; `upstream-gap` to **Gap**; `scaffold-only` to schema-only rehearsal.

Support-count automation uses only canonical paths from `SCHEMA_RESOURCE_BY_FAMILY`. Deprecated duplicate schema files carry `x-keeper-deprecated` and `x-keeper-support-count-excluded`; they are compatibility aliases and must not create extra support or gap rows.

**Support posture is code-derived.** A **Supported** or **Preview** claim requires provider dispatch plus a concrete apply method. A **Commander-backed** claim additionally requires a named Commander verb or module import. A **Gap** claim names the missing product or Commander surface and stays mock-only until that surface ships.

**Latest verification:** 2026-11-06. Result: 58 canonical families, 58 packaged canonical schemas, 22 Commander-backed rows, 19 partial rows, 2 REST/env rows, 2 CLI-shim rows, and 13 upstream gaps. The pinned Commander release probe pass reran `scripts/coverage/capability_audit.py --fail-on-drift` clean. Multi-context apply wiring remains offline-only for now; Commander proof remains pending. Verification reads `SCHEMA_RESOURCE_BY_FAMILY`, this file, `KEEPER_MANIFEST_CAPABILITY_MATRIX.md`, and `GAP_ANALYSIS.md`; drift fails the check.

**Discover/readback reconciliation:** Families with explicit discover posture name their bounded readback path. Real Commander readbacks are wired for `keeper-policy.v1` (`discover_policies`), `keeper-saas-rotation.v1` (`discover_saas_rotation`), `keeper-scim.v1` (`discover_scim_endpoints`), `rotation-policy.v1` (`discover_rotation_policies`), and `epm-policy.v1` list verification through PEDM policy listing. Declaration-only rows stay **upstream-gap** and return empty state or `CapabilityError` by design until the named Commander/product API ships. Compliance/governance declaration families keep **Preview** or **upstream-gap** status according to their apply path; declaration readback alone never promotes a family.

---

## Supported

All slices here work with `--provider commander`. Row notes call out readback gaps where Commander does not return a complete export surface.

- **PAM lifecycle** (`pam-environment.v1`): gateways, PAM configs, machines, databases, directories, users, remote browsers. Gateway create/edit/remove. RBI list-shaped fields (autofill targets, URL allowlists) round-trip via argv. Set `keeper_uid` on `reference_existing` gateway entries to bypass name lookup for cross-enterprise or cross-tenant scenarios. Write-only fields (`ssl_verification`, `autofill_targets`) are guarded against drift. The 2026-05-26 lab smoke proved machine, database, directory, RBI, nested user, nested user rotation, and attachment create/readback/NOOP/destroy.

- **MSP managed companies** (`msp-environment.v1`): discover, plan, diff, add/update/remove managed companies. 5-MC fleet provisioned declaratively. On 2026-06-03, a sanitized MSP lab round-trip created one disposable managed company, verified live readback, observed one benign fresh-create update row on re-plan, then surgically removed only that disposable managed company with Commander `msp-remove <id> -f` (31 -> 30 managed companies; original 30 intact).

  Delete safety resolved: `plan --allow-delete` is now ownership-marker-gated. A live managed-company row is planned as DELETE only when its `manager` field matches the manifest manager; unmarked or foreign-managed rows are never deletion candidates, even under `--allow-delete`. Commander exposes no persisted per-MC Keeper Manifest ownership marker today, so live manifest-driven managed-company deletion is effectively disabled against real tenants on the safe side. Use explicit surgical `msp-remove` for live MSP managed-company removal until Commander exposes a durable marker/readback surface.

- **MSP admin bootstrap** (`msp-target-admin-bootstrap.v1`): provision active enterprise admins in a managed company via Commander - no invite-accept loop. TOTP seed generated at creation, stashed in the MSP admin vault. `apply` exit 0; idle re-plan exit 0. The 2026-06-03 MSP capture kept this family at plan-level/idempotent-replan evidence only; no new destructive apply proof was added because there is no safe automated teardown path for the created admin user and reserved-domain state.

- **Vault records** (`keeper-vault.v1`): login record L1 create/update/diff with all three credential tiers. `keeper-manifest ksm-ref` (scan/inject refs) and `keeper-manifest migrate` (scan codebases, generate KSM migration bundles) ship as companion tooling.

- **Vault sharing** (`keeper-vault-sharing.v1`): shared-folder and record-share lifecycle via Commander vault API. Fully supported in a Commander release that exposes the required command surface.

- **KSM apps** (`keeper-ksm.v1`): app create/delete helper path, one-time token generation, app share readback, config output, and `ksm-usage` reporting passed live on 2026-06-03. The pinned Commander release adds native `secrets-manager usage --format json`; Keeper Manifest now prefers that report and falls back to app-list JSON when unavailable. Declarative ApplicationRecord marker readback remains partial, so clean app re-plan is a documented limitation, not a blocker for the supported KSM app/share/client slice.

- **Rotation** (`rotation-policy.v1`): rotation blocks via `PAMCreateRecordRotationCommand` (rotation command support). `discover_rotation_policies` reads record-scoped rotation info for manifest targets; `discover_rotation_schedules` enumerates named schedules through the router helper. Full tenant export remains an upstream gap.

- **Workflows** (`keeper-workflow.v1`): workflow settings via `pam workflow create/update` (requires `pam workflow create/update` and `WorkflowReadCommand`). Manifest-scoped readback uses `WorkflowReadCommand`; 2026-06-03 lab proof covered create, readback, and delete on a PAM config UID.

- **Workflow-gate approvers** (`workflow-gate.v1`): declarative workflow configs via `WorkflowCreateCommand` / `WorkflowUpdateCommand` / `WorkflowDeleteCommand`; manifest-scoped live readback via `WorkflowReadCommand` for clean plan after apply.

- **Enterprise** (`keeper-enterprise.v1`): nodes, roles, users, role memberships. CREATE and UPDATE live-proven (role enforcement, visible_below, user role-attach, node CREATE). Enforcement rows write correctly; Commander API omits them from plan readback (downstream only, not a drift risk).

- **Enterprise API keys** (`keeper-enterprise-api-key.v1`): create/revoke lifecycle via `ApiKeyGenerateCommand` / `ApiKeyRevokeCommand`; generated token material is redacted and never stored in desired state.

- **SCIM** (`keeper-scim.v1`): Google and Active Directory push with vault-bound `creds_record_uid`.

- **EPM policy** (`epm-policy.v1`): PEDM policy add/delete via `PedmPolicyAddCommand` / `PedmPolicyDeleteCommand`. The 2026-06-03 live smoke added a disabled monitor/audit policy, verified it with `PedmPolicyListCommand`, deleted it, and verified absence.

- **Reports**: `password-report`, `compliance-report`, `security-audit-report`, `ksm-usage` with redacted envelopes. Live proof: 13 apps via Commander; `--sanitize-uids` verified. The KSM report prefers Commander's native `secrets-manager usage` surface when the runtime probe detects it.

- **Locked manifests**: `lock:` envelope on any manifest or resource item; planner refuses UPDATE/DELETE on `lock.mode=enforce` before any Commander call (exit 5). `gitops` and `env_flag` unlock paths.

- **Credential tiers**: `generate: true` (Tier 0), `sealed: true` + `--ack-sealed` (Tier 1), KSM/env refs (Tier 2). Plaintext credential scan is fail-closed. `keeper-manifest seal` and `--allow-plaintext-credentials` provide explicit operator override paths. Manifests, CLI output, and MCP responses never expose live values.

- **MCP server** (14 tools, stdio JSON-RPC): validate, plan, dry-run apply, KSM bus. `apply` through MCP is intentionally unavailable - humans or CI run `keeper-manifest apply`.

- **Tunnel config** (`keeper-tunnel.v1`): durable tunnel config and connection profiles via `PAMTunnelEditCommand` / `PAMConnectionEditCommand` (requires the named Commander command/API). Active tunnel session lifecycle (start/stop) is runtime-only and not declarative apply scope.

## JIT Workarounds

Native `jit-access.v1` / `cloud-jit.v1` policy lifecycle tracks the Vendor PAM surface. Keeper Manifest owns import-rendered `jit_settings` today; request templates, approve/revoke state, auto-revoke timers, and release hooks follow the Vendor PAM lifecycle hook. `jit-access.v1` remains **Preview** for import-rendered `jit_settings`; `cloud-jit.v1` remains an upstream gap.

Current supported workaround is **PAM workflow-gated temporary access**:

1. Gate the PAM resource with `pam workflow create` / `keeper-workflow.v1` approval settings.
2. Provision a temporary IdP user with `pam access user provision` / `keeper-privileged-access.v1`.
3. On release/revoke, deprovision the user and rotate touched credentials with `pam action rotate`.
4. Keep tunnel/connection limits in the PAM config or connection profile.

This is operationally useful JIT, not full declarative JIT. Use [`examples/jit/acme-jit-vendor-access.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/jit/acme-jit-vendor-access.yaml) as the concrete manifest pattern, and treat `rotation_on_release` in `jit-access.v1` as preview metadata until Commander exposes the Vendor PAM lifecycle hook.

Native today: approval gates, temporary user provision/deprovision, and explicit credential rotation. Vendor PAM lifecycle covers policy templates, request/approve/revoke state ownership, auto-revoke timers, and release-trigger automation.

## Preview

Wired and verified offline; live-tenant proof or Commander verb completion is the promotion gate.

- **PAM connection profiles** (`pam-connection-profile.v1`): SSH/RDP/DB profiles via `PAMConnectionEditCommand` (connection-profile command support). Apply live-proven in lab. Manifest-scoped readback uses the target PAM resource record's `pamSettings.connection` fields, so matching `protocol`/`port` rows re-plan as NOOP after apply. Current Commander probes expose no standalone profile list/delete verb; DAG-only fields, admin user, and launch credential readback remain partial.

- **EPM posture wrapper** (`keeper-epm.v1`): policy rows are Commander-backed (same PEDM lane as `epm-policy.v1`; live proof 2026-07-08). Watchlist/approver/audit_config wrapper blocks remain offline-only until upstream writers land.

- **Privileged user access** (`keeper-privileged-access.v1`): provision/deprovision via `PAMAccessUserProvisionCommand` / `PAMAccessUserDeprovisionCommand`; group membership via `PAMAccessGroupAddUserCommand` / `PAMAccessGroupRemoveUserCommand` (requires the named Commander command/API). Partial readback uses `PAMAccessGroupListCommand` with user-list enrichment when available, so matching users and group memberships plan as NOOP. Requires `pam_configuration_uid_ref` per user or as a manifest-level default.

- **PAM discovery rules** (`keeper-pam-extended.v1`): `discovery_rules` via `PAMGatewayActionDiscoverRuleAddCommand`; requires `gateway_uid_ref` in manifest. `rotation_schedules` are an upstream gap.

- **Non-audit policy** (`keeper-policy.v1`): password, sharing, 2FA, IP allowlists, and session timeout rows are wired through `enterprise-role --enforcement` (a Commander release that exposes the required command surface). Commander role-enforcement apply hydrates `params.enterprise` with `api.query_enterprise`; lab apply/re-plan proof promotes this family out of Preview.

- **SaaS plugins** (`keeper-saas-rotation.v1`): SaaS config, set, update, and remove are wired via `pam saas` (requires the named Commander command/API). `rotations[]` require `gateway_uid_ref` or `gateway_uid` so Commander receives the gateway argument. The 2026-06-03 lab had a PAM config UID but no provisioned PAM user UID, so the live rotation smoke remains skipped pending PAM user provisioning.

- **Drive folders** (`keeper-drive.v1`): folder CREATE live-proven; empty file-record CREATE live-proven with explicit root fallback when Commander cannot expose the Drive folder key after create. Share/permission apply is wired through `share_record_v3` / `update_record_share_v3`; live re-plan still emits CREATE because Commander readback cannot resolve the manifest-scoped Drive folder/file rows.

- **Outbound email configs** (`keeper-email.v1`): `email-config create/list/delete` is wired; secrets are resolved from vault record refs; list output is stdout-only so readback is best-effort.

- **Gateway HA limits** (`gateway-ha.v1`): `max_instances` applies through `PAMSetMaxInstancesCommand` / `pam gateway set-max-instances`. Discover/readback raises `CapabilityError`: `pam gateway list --format json` exposes gateway identity and online instance status, not the configured `max_instances` value. Full HA topology, health policy, failover, and cluster membership have no Commander verb; the mixin raises `CapabilityError` for those fields.

- **Inline rotation settings**: nested `resources[].users[].rotation_settings` is live-proven for generated PAM users. Broader colocated resource-level rotation hints remain preview-gated with `KEEPER_MANIFEST_PREVIEW=1` until their readback surface is complete.

- **AI governance posture** (`agent-memory-policy.v1`, `agentic-skill-policy.v1`, `mcp-server-allowlist.v1`): validate and mock apply; Keeper exposes no Commander policy-engine surface for enforcement.

- **SIEM routing** (`keeper-siem.v1`): audit-alert `alerts[]` rules apply through Commander `AuditAlertAdd` / `AuditAlertEdit` / `AuditAlertDelete` plus recipient wiring. `sinks[]` and `routes[]` are retained in the manifest catalogue for compliance architecture and mock planning, but no Keeper live sink/route lifecycle API is claimed.

- **Compliance evidence** (`compliance-bundle.v1`): applies report evidence generation through Commander reports and writes structured JSON evidence files. Attestation vault records remain manual because Commander has no attestation-record writer.

- **Continuous evidence and mappings** (`continuous-evidence-stream.v1`, `cmmc-profile.v1`, `dora-profile.v1`): dry-run emits scheduled export or mapping-report instructions. Non-dry-run raises `CapabilityError` because Commander has no scheduler, streaming evidence API, CMMC policy writer, or DORA policy writer.

- **CLI-shim delivery** (`keeper-k8s-eso.v1`, `keeper-terraform.v1`): delivery is wired through `kubectl` and `terraform` instead of Commander. Use this lane for cluster and IaC publishing.

- **REST-driven families** - provider infrastructure wired; apply requires endpoint configuration via env var. Each raises `CapabilityError` when the env var is unset:
  - `ai-token.v1` → set `KEEPER_MANIFEST_KEEPER_AI_TOKEN_ENDPOINT_BASE` (Keeper AI capability-token REST API; no Commander verb). `keeper-manifest run` still fails closed for scoped KSM credential minting because no upstream scoped-client API is available.
  - `keeper-ai-policy.v1` → set `KEEPER_MANIFEST_KEEPER_AI_POLICY_ENDPOINT_BASE` (AI session-policy REST endpoint; no Commander verb)

- **Integration manifests**:
  - `keeper-integrations-events.v1` maps `event_routes` / `audit_alerts` to `audit-alert add/edit/remove` + `audit-alert recipient add`, and `api_keys` to Enterprise Public API key generate/revoke. `automation_rules` remain declaration-only.
  - `keeper-integrations-identity.v1` maps `domains` to `domain reserve`, verified `domains[].aliases` to `domain alias` create/delete, `scim` to `scim create/edit/delete`, `api_keys` to Enterprise Public API key generate/revoke, `automators` to `automator create/edit/delete`, and `sso_providers` to `sso-cloud` (SAML only; uploads IdP metadata and sets `sso_idp_entity_id`; `default_role_uid_ref` remains a declaration-only hint). `outbound_email` remains declaration-only in this family - use `keeper-email.v1` for SMTP apply.
  - `pam-environment.v1` now accepts `pamGitHubConfiguration` for GitHub PAM configs and maps the probe-detected Commander flags. This is a subresource lift, not a new manifest family, so support counts do not change.

## Upstream gaps

Native lifecycle ownership follows the named upstream surfaces; documented workarounds stay supported.

| Family | Status | Recheck trigger |
|---|---|---|
| `nhi-agent.v1` | Roadmap | Commander ships NHI create/update/delete/readback commands, not reporting-only inventory. |
| `ai-agent.v1` | Roadmap | Keeper/Commander ships AI Agent lifecycle writer and readback commands. |
| `cloud-jit.v1` | Roadmap | Vendor PAM exposes cloud-JIT policy create/update/delete/readback. |
| `db-access-policy.v1` | Roadmap | Commander exposes database access-policy writer and readback for DB session/RBAC grants. |
| `agent-memory-policy.v1` | Roadmap | Keeper exposes a memory-governance enforcement API or Commander command. |
| `agentic-skill-policy.v1` | Roadmap | Keeper exposes a skill-governance allowlist writer/readback API. |
| `mcp-server-allowlist.v1` | Roadmap | Keeper exposes an MCP server registry/allowlist governance API. |
| `mcp-secrets-binding.v1` | Roadmap | Keeper exposes MCP credential-binding policy APIs. |
| `ai-act-profile.v1` | Roadmap | Keeper exposes tenant AI Act compliance-profile writer/readback. |
| `ai-agent-trust-chain.v1` | Roadmap | Keeper exposes trust-chain/delegation lifecycle APIs. |
| `keeper-agent-kit.v1` | Roadmap | A product-owned Agent Kit governance API or supported CLI can enforce manifest rows. |
| `pipeline-ephemeral-environment.v1` | Roadmap | Commander or Keeper ships a lifecycle API that owns the KSM token, PAM resource, tunnel, rotation, and workflow bundle. |
| `itsm-approval-gate.v1` | Roadmap | A Keeper-owned ServiceNow/Jira approval receipt API or supported bridge can issue and verify receipts. |
| `slack-approval-gate.v1` | Roadmap | A Keeper-owned Slack approval receipt API or supported bridge can issue and verify receipts. |
| `spiffe-binding.v1` | Roadmap | Keeper exposes SPIFFE/SVID policy binding enforcement; local `spiffe-verify` remains the interim path. |
| `pqc-policy.v1` | Roadmap | Commander exposes a tenant PQC policy writer/readback command. |

- **Audit-policy rows** (`keeper-policy.v1`) - no Commander enforcement verb. Non-audit enforcement (password, sharing, 2FA, IP allowlist, session timeout) is wired through the Preview role-enforcement path; audit-policy rows raise `CapabilityError`.
- `nhi-agent.v1` / `ai-agent.v1` track Keeper NHI / AI governance roadmap work. The schema model is intentional and roadmap-aligned; current Commander probes expose no declarative create/update/delete/readback, so the family remains mock-only for apply.
- **Native JIT / cloud JIT lifecycle** - JIT access for external vendors is targeting the Vendor PAM surface. `jit-access.v1` already renders limited `jit_settings`; request/approve/revoke state ownership, auto-revoke timers, release hooks, and `cloud-jit.v1` live ownership wait on that surface. PAM workflow verbs cover partial use cases today.
- **`gateway-ha.v1` topology/readback** - `pam gateway set-max-instances` is available and wired. `max_instances` readback fails closed because Commander list/get surfaces do not expose the configured pool limit. Full HA topology, health policy, failover, and member ownership track a Commander HA cluster lifecycle verb. Workaround: configure clustering via Admin Console; keep `max_instances` in the manifest.
- **Rotation live read-back** - no stable `pam rotation export` API.
- **SFTP, port-forward, non-RBI copy/paste, RBI URL post-create** - current Commander probes expose no `pam connection edit` argv for these subtrees.
- **Mixed auth context** - manifests mixing MSP-admin PAM config ops with non-admin vault record writes require an explicit `keeper-manifest-apply-envelope.v1` with separate contexts, or two separate apply runs. `target_mc` can frame a supported single-family Commander operation inside one MSP session; service-mode session multiplexing remains unavailable.
- **Workflow approval locks** - `lock.unlock: workflow_approval` is parsed and fails closed, but does not unlock applies yet because no Commander/workflow runtime hook exists to issue and consume approval receipts at plan time. Use `gitops` or `env_flag` unlock modes.
- **Cedar policy engine** - local evaluator now calls `cedar authorize` when the CLI is available; missing binary returns `evaluated=false` and is not treated as a pass.
- **`--provider` default** is `mock`.
- Live writes require `--provider commander`.

The full upstream-gap register is maintained in [`GAP_ANALYSIS.md`](CAPABILITY_STATUS.md). Rows with no published Keeper or Commander release window are explicitly marked there; they do not borrow dates from adjacent roadmap work.

---

Capability status is maintained against the repository verification gate on every commit. Per-family staging details: [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](./KEEPER_MANIFEST_CAPABILITY_MATRIX.md). Persona walkthroughs: [`../use-cases/`](../use-cases/). **58** schema families registered in the current schema set.

- **Property File (`propertyFile`)** - schema accepts the upstream record type name; Desktop mount/approval UX remains out of scope until KSM/CLI surfaces stabilize (AI-390).
- **`gateway-ha.v1` eval (PG-249 closed):** `max_instances` apply remains wired; full topology/readback still blocked - promote to live only for pool-limit tuning, not cluster lifecycle.
