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
| `keeper-saas-rotation.v1` | Supported | `pam saas` | Gateway binding and `discover_saas_rotation` readback wired (`pam saas config/set/update`) |
| `keeper-enterprise.v1`, `keeper-enterprise-api-key.v1`, `keeper-scim.v1` | Supported | `enterprise-role` / `scim push` / `ApiKeyGenerateCommand` / `enterprise-user --add-alias` | Enterprise enforcement readback gap; structural SCIM (`scim_node`, `scim_role`, `scim_team`, `scim_user`) converges via content-verified enterprise sidecar |
| `device-approval.v1`, `keeper-automator.v1` | Supported | `notification-center` (`KA-7597`) / `device-approve` / `automator` | Live Notification Center approval + Automator CRUD/readback wired |
| `keeper-policy.v1` - non-audit role enforcements | Supported | `enterprise-role --enforcement` | `discover_policies` readback wired for non-audit rows; audit-policy rows remain upstream-gap |
| `workflow-gate.v1` - declarative workflow approver configs | Supported | `WorkflowCreate/Update/Delete/ReadCommand` | Live readback via `WorkflowReadCommand`; a Commander release that exposes the required command surface |
| `keeper-tunnel.v1` - durable tunnel config | Supported | `PAMTunnelEditCommand` / `PAMConnectionEditCommand` | Config applies; active tunnel sessions remain runtime-owned |
| Reports - password, compliance, audit, KSM, NHI | Supported | `password-report` / `compliance-report` / `security-audit-report` / `secrets-manager usage` / `nhi-report` | Redacted envelopes; `report nhi-audit` & `audit nhi` unify PAM + KSM + AI/MCP + SCIM NHIs with tier compliance & license optimization |
| MCP server - stdio JSON-RPC tools | Supported | - | Single server (`keeper-manifest-mcp-server` / `keeper-manifest mcp serve`) with 17 read/propose tools (`APPLY_BLOCKED = True`): manifest inspection, policy/refusal, validate/plan/dry-run, family discovery, NHI audit, and SS & CyberArk import proposals |
| Locked manifests, credential tiers (Tier 0/1/2) | Supported | - | `lock.mode=enforce` → exit 5 before any Commander call |
| `pam-connection-profile.v1` - SSH/RDP/DB profiles | Supported | `PAMConnectionEditCommand` | Apply live-proven; manifest-scoped protocol/port readback; DELETE absent |
| `keeper-drive.v1` - folders, file records, shares | Supported | `nested_share_folder.create_folder_v3` / `remove_folder_v3`; `create_record_v3` / `remove_record_v3`; `share_record_v3` / `unshare_record_v3` | Full folder/file/share CRUD + manifest-scoped readback (`discover_keeper_drive`) |
| `keeper-manifest-spec.v1` - manifests in Vault | Supported | `RecordAddCommand` / `RecordEditCommand` / `RecordRemoveCommand`; KeeperParams cache | Vault-backed create/update/list/delete plus plan/diff over the scoped cache are wired; mock plan/diff supports `--state-from` for offline delta tests |
| `keeper-manifest-apply-envelope.v1` - multi-context apply | Supported | - | Envelope wrapper sequences MSP then vault contexts; Commander usage requires explicit `--context` overrides; service provider not supported |
| `epm-policy.v1` - EPM/PEDM policy | Supported | `PedmPolicyAddCommand / PedmPolicyDeleteCommand` | 2026-06-03 live add, list-verify, delete, and absent-verify passed on a PEDM-enabled tenant; re-verified 2026-07-08 on Keeper Commander (live proof) |
| `keeper-epm.v1` - EPM/PEDM posture wrapper | Supported | `PedmPolicyAddCommand / PedmPolicyDeleteCommand` | Policy-row apply live-proven on PEDM-enabled lab tenant 2026-07-08 (live proof); watchlist/approver/audit_config rows remain offline-only |
| `keeper-privileged-access.v1` | Supported | `PAMAccessUserProvisionCommand / PAMAccessGroupAddUserCommand / PAMAccessGroupListCommand` | Apply and manifest-scoped readback (`PAMAccessGroupListCommand` + `PAMAccessUserListCommand`) wired |
| `jit-access.v1` - import-rendered JIT settings | Supported | `pam project import` / PAM workflow workaround | `jit_settings` render + PAM workflow / access provision orchestration |
| `keeper-pam-extended.v1` - discovery rules | Supported | `PAMGatewayActionDiscoverRuleAdd/Update/Remove/ListCommand` | `discovery_rules` CRUD and live readback (`discover_pam_extended`) wired; `rotation_schedules` upstream gap |
| `nhi-agent.v1`, `mcp-server-allowlist.v1`, `agentic-skill-policy.v1` | Preview | Native NHI inventory; scoped Vault policy artifacts | Inventory is distinct from lifecycle; artifact CRUD/readback reports `enforcement: false`. Native bridge UPDATE/DELETE without a stable identity contract refuses. |
| `cspm-remediation.v1`, `secret-scanner-bridge.v1` | Mixed | Native `pam cnapp`; scoped Vault policy artifacts | CNAPP remains a separate native lane. Legacy webhook/scanner configuration storage has `enforcement: false`; `secret_scanner_bridge` `auto_rotate` fails closed with `rotation_unsupported` in both live and dry-run modes — immediate rotation requires `pam action rotate -r <UID>`. |
| `keeper-k8s-eso.v1`, `keeper-terraform.v1` | CLI-shim | `kubectl` / `terraform` | External CLI delivery; `apply(mock)` is in-memory |
| `keeper-siem.v1` | Supported | `AuditAlertList / AuditAlertAdd / AuditAlertEdit / AuditAlertDelete / AuditAlertRecipients` | `alerts[]` and `type: webhook` `sinks[]` apply live via Commander audit-alert rules (`discover_siem_alerts` readback wired); non-webhook `sinks[]` and `routes[]` stay declaration-only catalogue rows; unsupported controls (custom webhook `token`/`auth_header`, `severity`/`exclude_events` filters, non-default `batch_size`/`flush_interval_sec`, `tls_verify=false`) fail closed with `CapabilityError` before writes |
| `keeper-secrets-sync.v1` | Supported | `pam universal-sync-config` / `pam universal-sync-run` | Universal Secrets Sync (USS) discovery, plan, and apply wired |
| `keeper-email.v1` | Supported | `email-config create/list/delete` | Outbound email configs via Commander email-config; secrets resolved from vault refs |
| `ai-token.v1`, `keeper-ai-policy.v1` | REST-only | REST / env endpoints | Endpoint-driven providers; CLI `--provider commander` routes to REST/env providers; mock plan/apply work normally |
| `keeper-integrations-events.v1`, `keeper-integrations-identity.v1` | Supported | `audit-alert` / `scim` / `domain` / `domain alias` / `enterprise-api-key` / `automator` / `sso-cloud` | Commander apply + discover wired across event routes, alerts, API keys, domains, SCIM, automators, and SAML SSO |
| `agent-memory-policy.v1`, `ai-agent.v1`, `ai-act-profile.v1`, `ai-agent-trust-chain.v1`, `keeper-agent-kit.v1`, `pqc-policy.v1` | Roadmap | - | Validates and mock-applies; Commander/Keeper policy-engine hooks are the recheck trigger |
| `cloud-jit.v1`, `db-access-policy.v1`, `pipeline-ephemeral-environment.v1` | Preview / limited | Native bridge primitives | Full declarative native planning refuses when stable identity/readback is unavailable; mock validation remains available. |
| `itsm-approval-gate.v1`, `slack-approval-gate.v1`, `mcp-secrets-binding.v1`, `spiffe-binding.v1` | Preview / limited | Native notification, alert and KSM primitives | Native primitives do not establish managed family CRUD. Planning refuses unsupported readback; SPIFFE client UPDATE/DELETE is not implemented. |
| `gateway-ha.v1` | Supported | `pam gateway set-max-instances`; `pam/get_controllers` | `max_instances` applies via `PAMSetMaxInstancesCommand` and reads back via `discover_gateway_ha` (`PAMController.maxInstanceCount`); controller `DELETE` and cluster topology remain unsupported (`CapabilityError`) |
| `compliance-bundle.v1`, `continuous-evidence-stream.v1`, `cmmc-profile.v1`, `dora-profile.v1` | Preview | `security-audit-report`; `compliance-report`; `password-report`; `risk-report` | Evidence generation and mapping reports work; tenant policy apply remains manual |

![Live](../assets/badges/badge-live-light.svg#only-light)![Live](../assets/badges/badge-live-dark.svg#only-dark) **Supported** - a concrete Commander write path exists; only explicitly dated evidence establishes live proof. Row notes state readback limits.
![Preview](../assets/badges/badge-preview-light.svg#only-light)![Preview](../assets/badges/badge-preview-dark.svg#only-dark) **Preview** - wired and verified offline; live-tenant proof or Commander verb completion is the promotion gate.
![Coming soon](../assets/badges/badge-coming-soon-light.svg#only-light)![Coming soon](../assets/badges/badge-coming-soon-dark.svg#only-dark) **Roadmap** - validates and mock-applies; no Commander `apply` today; row names the recheck trigger.
**Gap / CLI-shim / REST-only** - Commander gap or non-Commander delivery lane; path documented per family.

Schema metadata (`x-keeper-live-proof.status`) is more granular than this public support contract. Map `supported` and `live-proven` to **Supported**; `wired`, `partial`, `partial-live`, `preview-gated`, `mapping-report-only`, `evidence-generation-only`, and `scheduled-export-pattern` to **Preview** or the named specialized lane; `upstream-gap` to **Gap**; `scaffold-only` to schema-only rehearsal.

Support-count automation uses only canonical paths from `SCHEMA_RESOURCE_BY_FAMILY`. Deprecated duplicate schema files carry `x-keeper-deprecated` and `x-keeper-support-count-excluded`; they are compatibility aliases and must not create extra support or gap rows.

**Support posture is code-derived.** A **Supported** or **Preview** claim requires provider dispatch plus a concrete apply method. A **Commander-backed** claim additionally requires a named Commander verb or module import. A **Gap** claim names the missing product or Commander surface and stays mock-only until that surface ships.

**Latest offline audit:** 2026-12-02. Family registration and packaging counts come from the canonical matrix and audit output. The exact pinned Commander source (`d765a1b4afeb495f3ca03a0283d354b62de22703`) was inspected offline; the installed editable checkout has a different HEAD. These checks establish no new live-tenant proof. Verification reads `SCHEMA_RESOURCE_BY_FAMILY`, this file, `KEEPER_MANIFEST_CAPABILITY_MATRIX.md`, and `GAP_ANALYSIS.md`; drift fails the check.

**Discover/readback reconciliation:** Families with explicit discover posture name their bounded readback path. Real Commander readbacks are wired for `gateway-ha.v1` (`discover_gateway_ha` bounded `max_instances` readback via `PAMController.maxInstanceCount`), `keeper-policy.v1` (`discover_policies`), `keeper-saas-rotation.v1` (`discover_saas_rotation`), `keeper-scim.v1` (`discover_scim_endpoints`), `rotation-policy.v1` (`discover_rotation_policies`), and `epm-policy.v1` list verification through PEDM policy listing. Declaration-only rows stay **upstream-gap** and return `CapabilityError` until the named Commander/product API ships. Compliance/governance declaration families keep **Preview** or **upstream-gap** status according to their apply path; declaration readback alone never promotes a family.

---

## Security & lifecycle limits

- **Live `--auto-approve` requires an approved plan fingerprint:** non-mock `apply --auto-approve` requires `--plan <file> --expected-plan-sha256 <64-hex>` (canonical `plan_sha256` from `plan --json --out`) or an in-process verified `PreparedPlan`. Non-dry-run `migrate apply` similarly requires an external `--expected-plan-sha256`.
- **Fail-closed Keeper Trash observation before `CREATE`:** `TrashObservation` (`verified_records` / `unavailable`) converts candidate vault `CREATE` actions to `CONFLICT` (`EXIT_CONFLICT=4`, `create_count=0`) whenever Trash state cannot be verified, without blocking zero-`CREATE` active-record plans. Parses Commander `18.2.1`+ Title-Case `trash list` rows.
- **`panic-revoke` disabled:** always exits `1` without editing manifests; use `keeper pam action rotate -r <UID>` or `keeper enterprise-user --lock <email>`.
- **`secret_scanner_bridge` `auto_rotate`:** both live and dry-run `auto_rotate` fail closed with `rotation_unsupported`; immediate rotation requires `keeper pam action rotate -r <UID>`.  <!-- pragma: allowlist secret -->
- **K8s ESO pre-existing target `Secret` & duplicate-target `ExternalSecret`:** pre-existing target `Secret` conflicts are mitigated at provider precheck level only; `plan`, `_verify_pre_apply_state`, and pre-`kubectl create` checks additionally scan all live `ExternalSecret`s in the target namespace to refuse another live `ExternalSecret` targeting the same effective `spec.target.name` even when the target `Secret` is absent. Full closure against concurrent Kubernetes multi-writer races still requires cluster RBAC and admission policies.
- **Structural SCIM (`scim_node`, `scim_role`, `scim_team`, `scim_user`):** converges cleanly to `NOOP` via content-verified enterprise sidecar binding; unbound pre-existing objects still refuse silent adoption.
- **Terraform workspace binding:** binds recursive HCL inputs, `.terraform/environment`, and effective `TF_*`/cloud environment variables and applies a saved plan file instead of bare `-auto-approve` (provider/module execution remains unsandboxed).
- **Sealed write-verification gateway & shared verb/flag schema:** `execute_sealed_operation` covers **15 non-gateway production modules** (**45** AST call sites, including Keeper Drive v3, rotation, attachments, TOTP stash, sidecar delete, KSM shares/clients, cloud bridges, `ai_token_provider`, `keeper_manifest_spec_provider`, and `secrets/bootstrap`); only **3** deferred legacy modules (**4** call sites) remain allowlisted on `execute_verified_write` in `src/keeper_manifest/providers/_gateway/_deferred_routes.py`. `providers/_gateway/vault_argv_schema.py` unifies all 10 `ALLOWED_VAULT_MUTATION_VERBS` between builders and the vault gateway.
- **Additional hardening:** `pam workflow read` verification for inline approvers, strict 22-char UIDs + validated staging drafts for unresolved K8s aliases, timezone validation, root-pinned `dir_fd`/`O_NOFOLLOW` migrate reads, plan intent binding on retry, single-resource K8s CREATE/UPDATE with live store verification, primary ID vs display alias namespace separation, 24-hex (96-bit) SHA-256-suffixed `ExternalSecret` names with `allow_retarget=False` (pin `external_secrets[].name` to upgrade from `1.1.3` cleanly), gateway lease payload/argv/session/immutable-marker binding, and exact 1:1 `RS_SUCCESS` batch response verification.
- **Windows DACL check:** executable resolution enforces a fail-closed `icacls.exe` DACL check on Windows; validation on real Windows Server normal installs is still pending. On macOS, Homebrew (`/opt/homebrew`, `/usr/local`), `/Library/Frameworks/Python.framework` (`0775` `wheel`/`admin`), `uv tool`, `pipx`, `.venv`, explicit `KEEPER_BIN` pins, and off-`PATH` `drift-watch` sibling resolution are supported.
- **Python vs Rust runtime split (`1.1.3` / `v0.2.0`):** Whole-tenant `export --tenant` and 6-family ownership-only `import` (vault, PAM, sharing, KSM, enterprise, MSP) are **Python-only in this release** (`keepercommander==18.2.2`). Rust `v0.2.0` includes `mcp serve`, case-insensitive `ots_re` `(?i)` share-link redaction, and `holds_secret()`.

## Stored policy artifacts and lifecycle limits

Record ACL permission edits and grants remain available. Removing a record from a shared folder refuses the entire native sharing plan before any write until a supported non-destructive unlink and readback contract is available. Explicit connection `recording_quality: off` maps to `recording: false`; conflicting flags and unsupported quality/proxy/timeout/nested options refuse before writes.
`agentic-skill-policy.v1`, `mcp-server-allowlist.v1`, `secret-scanner-bridge.v1`, and the legacy `webhook` configuration slice of `cspm-remediation.v1` store scoped, versioned Vault policy artifacts. Their CREATE/UPDATE/DELETE paths verify persisted readback; outcomes explicitly report `enforcement: false`. Storage does not enable a policy engine, approve MCP servers, enforce skill restrictions, or execute scanner remediation. These are **Preview** document-management capabilities, with offline injected-SDK tests only.

`agent-memory-policy.v1`, `ai-agent-trust-chain.v1`, `pqc-policy.v1`, and `keeper-agent-kit.v1` remain **Roadmap** and refuse native planning before any envelope context writes. `pipeline-ephemeral-environment.v1` and `spiffe-binding.v1` also refuse native planning because the bridge cannot prove a stable lifecycle identity/readback contract. Use `keeper-ksm.v1` for managed KSM clients and shares. NHI/AI-agent inventory readback does not establish client UPDATE/DELETE support; those unsupported operations refuse during planning and direct apply.

`keeper-vault.v1` shared-folder declarations remain capability-guarded; use the separate `keeper-vault-sharing.v1` lifecycle. `keeper-email.v1` updates preserve the existing record UID and require scoped versioned ownership plus nonsecret last-applied secret-reference metadata. Missing metadata conflicts rather than claiming the write-only secret matches. Secrets are never stored in intent metadata.

## Supported

The slices below describe their individual Commander limits. Native readback refusals take precedence over historical support labels.

- **PAM lifecycle** (`pam-environment.v1`): gateways, PAM configs, machines, databases, directories, users, remote browsers. Gateway create/edit/remove. RBI list-shaped fields (autofill targets, URL allowlists) round-trip via argv. Set `keeper_uid` on `reference_existing` gateway entries to bypass name lookup for cross-enterprise or cross-tenant scenarios. Write-only fields (`ssl_verification`, `autofill_targets`) are guarded against drift. The 2026-05-26 lab smoke proved machine, database, directory, RBI, nested user, nested user rotation, and attachment create/readback/NOOP/destroy.

- **MSP managed companies** (`msp-environment.v1`): discover, plan, diff, add/update/remove managed companies. 5-MC fleet provisioned declaratively. On 2026-06-03, a sanitized MSP lab round-trip created one disposable managed company, verified live readback, observed one benign fresh-create update row on re-plan, then surgically removed only that disposable managed company with Commander `msp-remove <id> -f` (31 -> 30 managed companies; original 30 intact).

  Delete safety resolved: `plan --allow-delete` is now ownership-marker-gated. A live managed-company row is planned as DELETE only when its `manager` field matches the manifest manager; unmarked or foreign-managed rows are never deletion candidates, even under `--allow-delete`. `import` stores that ownership in a private note in the signed-in account's vault, so an **imported** company that is removed from the manifest is deleted by `apply --allow-delete`. Companies that were never imported, including ones created by `apply`, are not deletion candidates. Manifest-driven deletion of an imported company has not been tested against a live tenant.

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

- **Credential tiers**: `generate: true` (Tier 0), `sealed: true` + `--ack-sealed` (Tier 1), KSM/env refs (Tier 2). Plaintext credential scan is fail-closed. `--allow-plaintext-credentials` provides the explicit operator override path. Manifests, CLI output, and MCP responses never expose live values.

- **MCP server** (stdio JSON-RPC): `keeper-manifest-mcp-server` (`keeper-manifest mcp serve`) exposes 17 read-only and propose-only tools across manifest inspection, policy/refusal checks, child-CLI `validate` / `plan` / `apply --dry-run`, family discovery (`58` registered families), NHI audit (`keeper-manifest.nhi_audit`), Keeper Secrets Scanner SARIF proposal (`keeper-manifest.propose_keeper_ss_migration`), and CyberArk PAM import proposal (`keeper-manifest.propose_cyberark_import`). `apply` through MCP is structurally unavailable (`APPLY_BLOCKED = True`) - humans or CI run `keeper-manifest apply`.

- **Tunnel config** (`keeper-tunnel.v1`): durable tunnel config and connection profiles via `PAMTunnelEditCommand` / `PAMConnectionEditCommand` (requires the named Commander command/API). Active tunnel session lifecycle (start/stop) is runtime-only and not declarative apply scope.

- **Additional families** use the per-family contracts above and the capability matrix. A method or command import is structural wiring evidence; only actual stored-state readback establishes convergence.

## JIT Workarounds

`jit-access.v1` is **Supported** and `cloud-jit.v1` is **Preview-gated** (live proof pending) through Commander PAM workflow, access provision, and `PAMCloudGenerateCredentialsCommand` (`pam cloud-generate-credentials`) bridges; standalone Vendor PAM policy export remains partial.

Current supported orchestration combines **PAM workflow-gated temporary access and cloud credential generation**:

1. Gate the PAM resource with `pam workflow create` / `keeper-workflow.v1` approval settings.
2. Provision a temporary IdP user with `pam access user provision` / `keeper-privileged-access.v1` or generate temporary cloud credentials via `PAMCloudGenerateCredentialsCommand`.
3. On release/revoke, deprovision the user and rotate touched credentials with `pam action rotate`.
4. Keep tunnel/connection limits in the PAM config or connection profile.

Use [`examples/jit/acme-jit-vendor-access.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/jit/acme-jit-vendor-access.yaml) and [`examples/cloud-jit/acme-cloud-jit.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/cloud-jit/acme-cloud-jit.yaml) as concrete manifest patterns.

## Preview

Evidence-generation, CLI-shim, and REST-driven families:

- **Inline rotation settings**: nested `resources[].users[].rotation_settings` is live-proven for generated PAM users. Broader colocated resource-level rotation hints remain preview-gated with `KEEPER_MANIFEST_PREVIEW=1` until their readback surface is complete.

- **Compliance evidence** (`compliance-bundle.v1`): applies report evidence generation through Commander reports and writes structured JSON evidence files. Attestation vault records remain manual because Commander has no attestation-record writer.

- **Continuous evidence and mappings** (`continuous-evidence-stream.v1`, `cmmc-profile.v1`, `dora-profile.v1`): dry-run emits scheduled export or mapping-report instructions. Non-dry-run raises `CapabilityError` because Commander has no scheduler, streaming evidence API, CMMC policy writer, or DORA policy writer.

- **CLI-shim delivery** (`keeper-k8s-eso.v1`, `keeper-terraform.v1`): delivery is wired through `kubectl` and `terraform` instead of Commander. Use this lane for cluster and IaC publishing.

- **REST-driven families** - provider infrastructure wired; apply requires endpoint configuration via env var. Each raises `CapabilityError` when the env var is unset:
  - `ai-token.v1` → set `KEEPER_MANIFEST_KEEPER_AI_TOKEN_ENDPOINT_BASE` (Keeper AI capability-token REST API; no Commander verb). `keeper-manifest run` still fails closed for scoped KSM credential minting because no upstream scoped-client API is available.
  - `keeper-ai-policy.v1` → set `KEEPER_MANIFEST_KEEPER_AI_POLICY_ENDPOINT_BASE` (AI session-policy REST endpoint; no Commander verb)

## Upstream gaps

Native lifecycle ownership follows the named upstream surfaces; documented workarounds stay supported.

| Family | Status | Recheck trigger |
|---|---|---|
| `ai-agent.v1` | Roadmap | Keeper/Commander ships AI Agent lifecycle writer and readback commands. |
| `agent-memory-policy.v1` | Roadmap | Keeper exposes a memory-governance enforcement API or Commander command. |
| `ai-act-profile.v1` | Roadmap | Keeper exposes tenant AI Act compliance-profile writer/readback. |
| `ai-agent-trust-chain.v1` | Roadmap | Keeper exposes trust-chain/delegation lifecycle APIs. |
| `keeper-agent-kit.v1` | Roadmap | A product-owned Agent Kit governance API or supported CLI can enforce manifest rows. |
| `pqc-policy.v1` | Roadmap | Commander exposes a tenant PQC policy writer/readback command. |

- **Audit-policy rows** (`keeper-policy.v1`) - no Commander enforcement verb. Non-audit enforcement (password, sharing, 2FA and 2FA security-audit exclusions, IP allowlist, IP Gold List, country list, session timeout, AI Agent Access) is supported through the role-enforcement path; audit-policy rows raise `CapabilityError`.
- `ai-agent.v1` tracks Keeper AI agent runtime roadmap work. NHI inventory and policy-artifact persistence do not establish native AI/MCP policy enforcement.
- **Native JIT / cloud JIT lifecycle** - JIT access for external vendors is targeting the Vendor PAM surface. `jit-access.v1` already renders limited `jit_settings`; request/approve/revoke state ownership, auto-revoke timers, release hooks, and `cloud-jit.v1` live ownership wait on that surface. PAM workflow verbs cover partial use cases today.
- **`gateway-ha.v1` cluster topology** - `pam gateway set-max-instances` applies the pool limit; `discover_gateway_ha` reads back `max_instances` via `PAMController.maxInstanceCount`. Full HA topology, health policy, failover, member ownership, and controller `DELETE` remain unsupported (`CapabilityError`). Workaround: configure clustering via Admin Console; keep `max_instances` in the manifest.
- **Rotation live read-back** - no stable `pam rotation export` API.
- **SFTP, port-forward, non-RBI copy/paste, RBI URL post-create** - current Commander probes expose no `pam connection edit` argv for these subtrees.
- **Mixed auth context** - manifests mixing MSP-admin PAM config ops with non-admin vault record writes require an explicit `keeper-manifest-apply-envelope.v1` with separate contexts, or two separate apply runs. `target_mc` can frame a supported single-family Commander operation inside one MSP session; service-mode session multiplexing remains unavailable.
- **Workflow approval locks** - `lock.unlock: workflow_approval` is parsed and fails closed, but does not unlock applies yet because no Commander/workflow runtime hook exists to issue and consume approval receipts at plan time. Use `gitops` or `env_flag` unlock modes.
- **Cedar policy engine** - local evaluator now calls `cedar authorize` when the CLI is available; missing binary returns `evaluated=false` and is not treated as a pass.
- **`--provider` default** is `mock`.
- Live writes require `--provider commander`.

The full upstream-gap register is tracked in the [Upstream gaps](#upstream-gaps) section above. Rows with no published Keeper or Commander release window are explicitly marked there; they do not borrow dates from adjacent roadmap work.

---

Capability status is maintained against the repository verification gate on every commit. Per-family staging details: [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](./KEEPER_MANIFEST_CAPABILITY_MATRIX.md). Persona walkthroughs: [`../use-cases/`](../use-cases/). **58** schema families registered in the current schema set.

- **Property File (`propertyFile`)** - schema accepts the upstream record type name; Desktop mount/approval UX remains out of scope until KSM/CLI surfaces stabilize (AI-390).
- **`gateway-ha.v1` eval (PG-249 closed):** `max_instances` apply and bounded native readback are wired. Cluster topology and controller `DELETE` remain unsupported (`CapabilityError`); this offline reconciliation adds no live-tenant proof.
