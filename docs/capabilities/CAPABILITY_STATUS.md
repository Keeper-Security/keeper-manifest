# Keeper Manifest — what you can manage today

Declarative `apply` through **Keeper Commander 18.0.0**. This page is the support contract for `v0.1.0`. For a guided narrative see [`TOUR.md`](./TOUR.md); for per-family staging see the [matrix](./KEEPER_MANIFEST_CAPABILITY_MATRIX.md).

## At a glance

| Capability | Status | Commander |
|---|:---:|:---:|
| PAM lifecycle — gateways, configs, machines, databases, browsers | ✅ | 18.0.0 |
| MSP managed-company lifecycle + admin bootstrap | ✅ | 18.0.0 |
| KSM app provisioning + bootstrap tooling | ✅ | 18.0.0 |
| Vault login records (L1) + sharing graph | ✅ | 18.0.0 |
| Rotation, JIT access, workflows, SaaS plugins | ✅ | 17.2.7 + |
| Enterprise teams, roles, SCIM, non-audit policy | ✅ | 18.0.0 |
| Reports (password, compliance, audit, KSM) | ✅ | 18.0.0 |
| MCP tools — validate, plan, dry-run, KSM bus | ✅ | — |
| Locked manifests · credential tiers (generate / KSM ref / sealed) | ✅ | — |
| PAM connection profiles (SSH / RDP / DB) | ⚡ Preview | 17.2.11 + |
| Drive folders | ⚡ Preview | 18.0.0 |
| EPM / PEDM policies | ⚡ Preview | 18.0.0 |
| Workflow-gate approvers | ⚡ Preview | 18.0.0 |
| Privileged user provisioning | ⚡ Preview | 18.0.0 |
| PAM discovery rules | ⚡ Preview | 18.0.0 |
| AI agent governance posture YAML | 🔵 Rehearsal | — |
| ESO · Terraform · NHI · REST-only families | 🔶 Gap | — |

**✅ Supported** — `apply(commander)` live-proven, idempotent re-plan confirmed.  
**⚡ Preview** — wired and unit-tested; pending Commander verb parity or live-tenant proof.  
**🔵 Rehearsal** — validates and plans against mock; no Commander `apply` today.  
**🔶 Gap** — explicit `CapabilityError`; awaits a Commander verb or product decision.

---

## Supported

All slices here work with `--provider commander` and re-plan clean on re-apply.

- **PAM lifecycle** (`pam-environment.v1`): gateways, PAM configs, machines, databases, directories, users, remote browsers. Gateway create/edit/remove. RBI list-shaped fields (autofill targets, URL allowlists) round-trip via argv. Set `keeper_uid` on `reference_existing` gateway entries to bypass name lookup for cross-enterprise or cross-tenant scenarios. Write-only fields (`ssl_verification`, `autofill_targets`) are guarded against drift.

- **MSP managed companies** (`msp-environment.v1`): discover, plan, diff, add/update/remove managed companies. 5-MC fleet provisioned declaratively; idempotent re-plan confirmed.

- **MSP admin bootstrap** (`msp-target-admin-bootstrap.v1`): provision active enterprise admins in a managed company via Commander — no invite-accept loop. TOTP seed generated at creation, stashed in the MSP admin vault. `apply` exit 0; idle re-plan exit 0.

- **KSM apps** (`keeper-ksm.v1`): app create, delete, share updates via Commander APIs. KSM inter-agent bus (acquire/release/publish/consume) with offline `MockBusStore`.

- **Vault records** (`keeper-vault.v1`): login record L1 create/update/diff with all three credential tiers. `keeper-manifest ksm-ref` (scan/inject refs) and `keeper-manifest migrate` (scan codebases, generate KSM migration bundles) ship as companion tooling.

- **Vault sharing** (`keeper-vault-sharing.v1`): shared-folder and record-share planning; idempotent offline re-plan; `shared_folder_create_count=1` confirmed.

- **Rotation and JIT** (`rotation-policy.v1`, `jit-access.v1`): rotation blocks via `PAMCreateRecordRotationCommand`; JIT settings via `pam project import/extend` (17.2.7+). Live read-back parity is an upstream gap.

- **Workflows and SaaS plugins** (`keeper-workflow.v1`, `keeper-saas-rotation.v1`): workflow settings via `pam workflow create/update` (17.2.14+/18.0.0); SaaS plugins via `pam saas config/set/update` (18.0.0).

- **Enterprise** (`keeper-enterprise.v1`): nodes, roles, users, role memberships. CREATE and UPDATE live-proven (role enforcement, visible_below, user role-attach, node CREATE). Enforcement rows write correctly; Commander API does not yet return them in plan readback (downstream only, not a drift risk).

- **SCIM** (`keeper-scim.v1`): Google and Active Directory push with vault-bound `creds_record_uid`.

- **Non-audit policy** (`keeper-policy.v1`): password, sharing, 2FA, IP allowlists, session timeout via `enterprise-role --enforcement` (18.0.0+). Audit-policy rows are an upstream gap.

- **Reports**: `password-report`, `compliance-report`, `security-audit-report`, `ksm-usage` with redacted envelopes. Live proof: 13 apps via Commander; `--sanitize-uids` verified.

- **Locked manifests**: `lock:` envelope on any manifest or resource item; planner refuses UPDATE/DELETE on `lock.mode=enforce` before any Commander call (exit 5). `gitops` and `env_flag` unlock paths.

- **Credential tiers**: `generate: true` (Tier 0) · `sealed: true` + `--ack-sealed` (Tier 1) · KSM/env refs (Tier 2). No live value ever appears in manifest YAML, CLI output, or MCP responses.

- **MCP server** (14 tools, stdio JSON-RPC): validate, plan, dry-run apply, KSM bus. `apply` through MCP is blocked by design — humans or CI run `keeper-manifest apply`.

## Preview

Wired and unit-tested in v0.1.0; awaiting live-tenant proof or Commander verb completion.

- **PAM connection profiles** (`pam-connection-profile.v1`): SSH/RDP/DB profiles via `PAMConnectionEditCommand` (17.2.11+). Apply live-proven in lab. Live readback absent — plan always shows `+1 create` per profile until a snapshot readback path is added. DELETE not yet supported.

- **EPM / PEDM policies** (`epm-policy.v1`): enterprise endpoint privilege management via `PedmPolicyAddCommand` (18.0.0). Plan validates; apply dispatches correctly; requires a PEDM-enabled tenant with enterprise admin.

- **Workflow-gate approvers** (`workflow-gate.v1`): declarative workflow configs and approver management via `WorkflowCreateCommand` / `WorkflowAddApproversCommand` / `WorkflowDeleteApproversCommand`. Plan validates; apply wired and unit-tested.

- **Privileged user access** (`keeper-privileged-access.v1`): provision/deprovision via `PAMAccessUserProvisionCommand` / `PAMAccessUserDeprovisionCommand`; group membership via `PAMAccessGroupAddUserCommand` / `PAMAccessGroupRemoveUserCommand` (18.0.0+). Requires `pam_configuration_uid_ref` per user or as a manifest-level default.

- **PAM discovery rules** (`keeper-pam-extended.v1`): `discovery_rules` via `PAMGatewayActionDiscoverRuleAddCommand`; requires `gateway_uid_ref` in manifest. `rotation_schedules` are an upstream gap.

- **Drive folders** (`keeper-drive.v1`): folder CREATE live-proven; file record CREATE wired; share/permission wiring and live readback pending.

- **Inline rotation settings**: colocated `rotation_settings` on PAM resources requires `KEEPER_MANIFEST_PREVIEW=1` until GA.

- **AI governance posture** (`agent-memory-policy.v1`, `agentic-skill-policy.v1`, `mcp-server-allowlist.v1`): validate and mock apply; Commander hooks pending.

## Upstream gaps

`apply(commander)` raises `CapabilityError` with a workaround note until the gap closes.

- **`keeper-epm.v1` plan guard** — `epm-policy.v1` (see Preview) is the live path; `keeper-epm.v1` plan guard remains until PEDM apply is proven in an MC context.
- **Audit-policy rows** (`keeper-policy.v1`) — no Commander enforcement verb.
- **NHI / AI agent apply** (`nhi-agent.v1`, `ai-agent.v1`) — pending Keeper NHI PAM API GA.
- **ESO / Terraform** — `kubectl` / `terraform` delivery; not Commander-backed.
- **REST/env-driven families** (`ai-token.v1`, `keeper-ai-policy.v1`, integrations, SIEM) — no Commander mixin.
- **PAM tunnel** (`keeper-tunnel.v1`) — `pam tunnel` is operations-first; declarative apply is out of scope.
- **Rotation / JIT live read-back** — no stable `pam rotation export` API.
- **SFTP, port-forward, non-RBI copy/paste, RBI URL post-create** — Commander 18.0.0 lacks `pam connection edit` argv for these subtrees.
- **Mixed auth context** — manifests mixing MSP-admin PAM config ops with non-admin vault record writes require two separate apply runs with different auth contexts.
- **`--provider` default** is `commander` in v0.1.0. Pass `--provider mock` explicitly in offline and CI contexts.

---

Capability status is maintained against `pytest tests/ -q` on every commit. Per-family staging details: [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](./KEEPER_MANIFEST_CAPABILITY_MATRIX.md). Persona walkthroughs: [`../use-cases/`](../use-cases/). **51** schema families registered as of v0.1.0.
