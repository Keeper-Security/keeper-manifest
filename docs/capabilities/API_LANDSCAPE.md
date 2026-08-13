# Keeper API Landscape & Enhancement Opportunities

**Date:** 2026-05-17  
**Scope:** keeper-manifest integration surfaces, upstream-gap resolution matrix, and
enhancement opportunities beyond the current 58-family scope.

---

## Available Integration Surfaces

keeper-manifest reaches the Keeper platform through seven distinct integration surfaces.
Understanding which surface backs each manifest family - and which surfaces are available
and ready for use - is the key to closing upstream gaps and planning new capabilities.

---

### 1. Commander Python Library (Primary)

**Module:** `keepercommander` (installed in `.venv`)  
**Provider:** `CommanderLibraryProvider` (`providers/commander_library_provider.py`)  
**Auth path:** `EnvLoginHelper` → `KsmLoginHelper` → custom `LoginHelper`

Exposes:
- `api.communicate_rest(params, request, endpoint)` - protobuf REST over HTTPS
- `api.sync_down(params)` - full vault pull
- `api.query_enterprise(params)` - enterprise data pull
- All Commander command classes (`keepercommander.commands.*`)

**How keeper-manifest uses it:**  
`CommanderLibraryProvider` (and the ~25 `_commander_mixins/*.py`) call Commander command
classes via `importlib.import_module()` with version guards. This is the *only* path that
supports live apply for wired families.

---

### 2. Commander Service Mode API v2

**Module:** `providers/service_client.py`  
**Endpoint:** `POST /api/v2/executecommand-async` against a running Commander daemon  
**Auth:** `KEEPER_SERVICE_TOKEN` env var

Headless execution: posts a JSON command descriptor, polls the job queue, returns
structured output. Suitable for CI pipelines where in-process Commander login is
undesirable.

**Families backed today:** same as Commander Library - same command set, different
transport.  
**Enhancement opportunity:** expose a `--provider service` path in the CLI for any family
that already works via Commander Library without requiring code changes.

---

### 3. Keeper Secrets Manager SDK

**Module:** `secrets/ksm.py`  
**Provider:** KSM one-time-token → pulls credentials at runtime  
**Auth:** `KEEPER_KSM_CONFIG` or one-time token in `KSM_OTT`

Used by `KsmLoginHelper` to hydrate `email`, `password`, and `totp_secret` before
Commander login. Not a standalone apply path - it feeds the Commander Library path.

**Families backed:** indirectly all families that use Commander Library auth.

---

### 4. K8s External Secrets Operator (ESO) Bridge

**Module:** `providers/k8s_eso_provider.py`, `integrations/k8s/`  
**Provider:** `K8sEsoProvider` - renders `ExternalSecret` + `ClusterSecretStore` YAML  
**Auth:** none required (offline renderer)

Converts `keeper-k8s-eso.v1` manifests to Kubernetes-native YAML. `apply` pipes output
through `kubectl apply` if `KUBECONFIG` is set.

**Schema status:** `wired`  
**Enhancement opportunity:** Crossplane `KeeperSecret` object type render (a separate
`crossplane/` directory already exists).

---

### 5. Terraform Provider Bridge

**Module:** `providers/terraform_provider.py`  
**Provider:** `TerraformProvider` - generates Keeper PAM Terraform HCL  
**Auth:** none required (offline renderer)

Converts PAM resource declarations to `keeper_pam_*` Terraform resource blocks.
`apply` runs `terraform apply` in the manifest workdir if `terraform` binary is present.

**Schema status:** `wired`

---

### 6. REST Provider Base (Endpoint-Driven Families)

**Module:** `providers/rest_provider_base.py`  
**Class:** `KeeperRestProvider`  
**Auth:** same Commander login path; calls `api.communicate_rest`

Thin base class for families where the Commander CLI has no verb but a REST endpoint
exists or is expected. Subclasses override `_endpoint()` and get plan/apply/discover
for free.

**Families currently using this surface:**

| Family | Provider class | Endpoint base env var | Status |
|--------|---------------|----------------------|--------|
| `ai-token.v1` | `AiTokenProvider` | `KEEPER_MANIFEST_KEEPER_AI_TOKEN_ENDPOINT_BASE` | partial - ENDPOINT-UNKNOWN |
| `keeper-ai-policy.v1` | `AiPolicyProvider` | `KEEPER_MANIFEST_KEEPER_AI_POLICY_ENDPOINT_BASE` | partial - ENDPOINT-UNKNOWN |
| `keeper-integrations-events.v1` | `_IntegrationsMixin` | Commander AuditAlertList + ApiKeyListCommand | partial-live |
| `keeper-integrations-identity.v1` | `_IntegrationsMixin` | Commander ScimPushCommand + AutomatorCommand | partial-live |
| `keeper-siem.v1` | `_SiemMixin` | Commander AuditAlert* commands | wired |

**Note on ENDPOINT-UNKNOWN:** `ai-token.v1` and `keeper-ai-policy.v1` use the REST base
but have no confirmed Keeper API path. The endpoint is override-driven via env var for lab
use. When Keeper publishes the AI capability REST surface, these families move to `wired`
with a one-line change.

---

### 7. Integration Bridges (Webhook / Side-Channel)

These modules live in `keeper_manifest/integrations/` and are NOT Commander-backed apply
paths - they are *webhook receivers* and *gate checks* that run alongside the main
manifest engine.

| Bridge | Module | Direction | Backed by |
|--------|--------|-----------|-----------|
| CSPM finding receiver | `integrations/cspm_bridge.py` | Inbound webhook | Wiz / Orca / Lacework |
| Secret scanner receiver | `integrations/secret_scanner_bridge.py` | Inbound GitHub GHAS webhook | GitHub Advanced Security |
| Ticket gate (ITSM) | `integrations/ticket_gate.py` | Outbound check | Jira / ServiceNow REST |
| Slack approval gate | `integrations/slack_gate.py` | Outbound poll | Slack Web API |
| LangChain tools | `integrations/langchain.py` | Bidirectional | LangChain tool protocol |
| K8s ESO bridge | `integrations/eso_bridge.py` | Renderer | kubectl / kustomize |

---

### 8. SPIFFE/SPIRE Runtime

**Module:** `core/spiffe_runtime.py`  
**CLI:** `keeper-manifest spiffe-verify <jwt-svid>`  
**Auth:** SPIRE JWKS endpoint (no gRPC; HTTP federation bundle)

JWT-SVID validation against `spiffe-binding.v1` manifest rules. Grants resources and
emits audit events. Independent of Keeper Commander - works offline against any SPIRE
server that publishes the standard federation JWKS endpoint.

**Schema status:** `upstream-gap` for the apply path (declaring SPIFFE bindings to
Keeper is upstream-gap). The *verification* runtime is fully wired and production-ready.

---

### 9. Migration Tools

**Module:** `keeper_manifest/migrate/`  
**Tools:**
- YAML config import (`cmd_adopt.py`) - converts Commander YAML exports
- SDK snippet generator - creates KSM code snippets from manifests
- Schema scanner - validates manifests against registered families

---

## Commander REST Endpoints (`communicate_rest`)

Full endpoint inventory discovered by static scan of Commander 18.0.x source:

### `authentication/` - Device and user auth

| Endpoint | Function |
|----------|----------|
| `authentication/validate_master_password` | Master password validation |
| `authentication/request_device_verification` | Trigger device verification email/push |
| `authentication/validate_device_verification_code` | Confirm verification code |
| `authentication/request_device_admin_approval` | Request admin device approval |
| `authentication/register_encrypted_data_key_for_device` | Register device data key after approval |
| `authentication/account_recovery_verify_code` | Account recovery code check |
| `authentication/get_domain_password_rules` | Fetch enterprise password policy |
| `authentication/get_salt_and_iterations` | KDF parameters |
| `authentication/update_device` | Update device metadata |
| `authentication/request_create_user` | Initiate user provisioning |
| `authentication/validate_create_user_verification_code` | Confirm new-user verification |

**Gap-closing relevance:** `request_device_admin_approval` + `register_encrypted_data_key_for_device` underpin the `device-approval.v1` apply path.

### `enterprise/` - Enterprise management

| Endpoint | Function |
|----------|----------|
| `enterprise/approve_user_devices` | **Approve pending device requests** ← device-approval.v1 |
| `enterprise/enterprise_user_provision` | Provision enterprise user |
| `enterprise/enterprise_user_delete_alias` | Remove user alias |
| `enterprise/disable_two_fa` | Disable 2FA for user |
| `enterprise/get_enterprise_data_for_user` | Fetch enterprise membership |
| `enterprise/get_enterprise_data_keys` | Fetch enterprise key bundle |
| `enterprise/get_enterprise_public_key` | Enterprise public key |
| `enterprise/get_enterprise_user_data_key` | Per-user data key |
| `enterprise/get_enterprise_user_data_key_by_node` | Node-scoped data key |
| `enterprise/get_incremental_security_data` | Security scan delta |
| `enterprise/get_security_report_data` | Full security report |
| `enterprise/get_sharing_admins` | Sharing admin list |
| `enterprise/get_transfer_keys` | Key transfer payload |
| `enterprise/get_user_data_key_shared_to_enterprise` | User key shared to enterprise |
| `enterprise/node_to_managed_company` | Promote node to managed company |
| `enterprise/role_team_add` / `role_team_remove` | Role ↔ team membership |
| `enterprise/save_summary_security_report` | Persist security report |
| `enterprise/set_enterprise_key_pair` | Enterprise key pair update |
| `enterprise/set_enterprise_users_data_keys` | Bulk user data key set |
| `enterprise/set_restrict_visibility` | Visibility restriction |
| `enterprise/set_reused_passwords` | Reused-password enforcement |
| `enterprise/update_security_data` | Security data update |

**Gap-closing relevance:** `approve_user_devices` is confirmed working and backs the new `device-approval.v1` family.

### `automator/` - Automator lifecycle

| Endpoint | Function |
|----------|----------|
| `automator/automator_create` | Create automator |
| `automator/automator_delete` | Delete automator |
| `automator/automator_edit` | Update automator |
| `automator/automator_get` | Fetch single automator |
| `automator/automator_get_all_for_enterprise` | List all automators |
| `automator/automator_setup` | Setup automator connection |

**Gap-closing relevance:** Automator endpoints back the `keeper-integrations-identity.v1` identity-provisioning slice (SCIM automator setup). They also back a `keeper-automator.v1` manifest family for declarative automator lifecycle (**medium-effort opportunity**).

### `pam/` - PAM configuration

| Endpoint | Function |
|----------|----------|
| `pam/add_configuration_record` | Add PAM configuration record |
| `pam/get_configuration` | Fetch single configuration |
| `pam/get_configuration_controller` | Fetch controller for config |
| `pam/get_configurations` | List all PAM configurations |
| `pam/get_controllers` | List PAM gateways |
| `pam/get_rotation_info` | Fetch rotation details for record |
| `pam/modify_configuration` | Update PAM configuration |
| `pam/modify_controller` | Update PAM gateway |
| `pam/remove_controller` | Remove PAM gateway |
| `pam/set_configuration_controller` | Assign controller to configuration |
| `pam/set_controller_max_instance_count` | **Set HA max-instances** ← gateway-ha.v1 |

**Gap-closing relevance:** `set_controller_max_instance_count` backs the partial `gateway-ha.v1` apply. Full HA topology API is unscheduled.

### `public_api/` - API token management

| Endpoint | Function |
|----------|----------|
| `public_api/generate_token` | Generate enterprise API token |
| `public_api/list_token` | List enterprise API tokens |
| `public_api/revoke_token` | Revoke API token |

**Status:** Backs `enterprise-api-key.v1` (wired).

### `rmd/` - Risk and security reporting

| Endpoint | Function |
|----------|----------|
| `rmd/get_enterprise_stat` | Enterprise security statistics |
| `rmd/get_enterprise_stat_details` | Detailed security stats |
| `rmd/get_security_alerts_summary` | Security alert summary |
| `rmd/get_security_alerts_detail` | Security alert detail |
| `rmd/get_security_benchmarks` | Benchmark comparisons |
| `rmd/set_security_benchmarks` | Update benchmark targets |

**Gap-closing relevance:** `rmd/*` endpoints provide a candidate lane for a `keeper-security-report.v1` drift-to-report family and enrich the compliance-bundle evidence generation path.

### `vault/` - Vault and KSM

| Endpoint | Key Function |
|----------|-------------|
| `vault/records/v3/add` | Add vault records |
| `vault/records/v3/update` | Update vault records |
| `vault/application_add` | Create KSM application |
| `vault/app_share_add` / `app_share_remove` | KSM app share management |
| `vault/app_client_add` / `app_client_remove` | KSM client management |
| `vault/get_app_info` | KSM app details |
| `vault/get_applications_summary` | KSM app list |
| `vault/sync_down` | Full vault sync |
| `vault/shared_folder_update_v3` | Shared folder management |
| `vault/record_type_add` / `record_type_update` / `record_type_delete` | Record type CRUD |
| `vault/send_share_invite` | Share invitation |

**Status:** These back `keeper-vault.v1`, `keeper-ksm.v1`, `keeper-vault-sharing.v1` (all live-proven or partial-live).

### `distributor/` - MSP distributor

| Endpoint | Function |
|----------|----------|
| `distributor/get_distributor_info` | Fetch distributor details |
| `distributor/update_msp_permits` | Update MSP permissions |

**Status:** Backs MSP family apply paths.

### `breachwatch/` - BreachWatch

| Endpoint | Function |
|----------|----------|
| `breachwatch/initialize` | Initialize BreachWatch |
| `breachwatch/anonymize_token` | Token anonymization |
| `breachwatch/save_token` | Token storage |
| `breachwatch/update_record_data` | Update record BreachWatch data |

**Gap-closing relevance:** Future `keeper-breachwatch-policy.v1` family.

### `ownerless_records/` - Ownerless record management

| Endpoint | Function |
|----------|----------|
| `ownerless_records/get_records` | List ownerless records |
| `ownerless_records/set_owner` | Assign owner to orphaned record |

**Gap-closing relevance:** Backs a future `keeper-record-ownership-policy.v1` remediation family.

---

## Upstream Gap and Adjacent Resolution Matrix

For the 16 upstream-gap families plus adjacent partial or already-closed rows, this table
documents whether a Commander REST endpoint or class exists, the gap type, effort,
workaround quality, and status.

| Family | Commander API / path | Gap type | Effort | Workaround quality | Status |
|--------|---------------------|----------|--------|-------------------|--------|
| `nhi-agent.v1` | Roadmap-aligned NHI inventory/governance work; no lifecycle API in Commander 18.0.3 | API absent for declarative apply | LOW to implement once lifecycle API ships | NONE | Keeper roadmap-aligned; no release date claimed |
| `ai-agent.v1` | Roadmap-aligned AI governance work; no AI Agent lifecycle API in Commander 18.0.3 | API absent | LOW once API ships | NONE | Keeper roadmap-aligned; no release date claimed |
| `ai-agent-trust-chain.v1` | None for delegation trust-chain lifecycle | API absent | MEDIUM once API ships | NONE | Unscheduled |
| `ai-act-profile.v1` | None (governance policy verb pending) | API absent | LOW once policy verb ships | NONE | Unscheduled |
| `spiffe-binding.v1` | None for Keeper-side binding; SPIFFE verification is WIRED | Keeper bind API absent | n/a (verification works today) | PARTIAL - verify is full | Verification wired; Keeper bind unscheduled |
| `mcp-server-allowlist.v1` | None (no Commander MCP allowlist verb) | API absent | LOW once verb ships | NONE - schema+mock work | Unscheduled |
| `mcp-secrets-binding.v1` | None (no Commander MCP binding verb) | API absent | LOW once verb ships | NONE - schema+mock work | Unscheduled |
| `cloud-jit.v1` | `pam workflow` + `pam access` primitives (partial) | Full lifecycle absent | MEDIUM - primitive wiring | PARTIAL | Vendor PAM v0.2.0 |
| `db-access-policy.v1` | None (no DB-level grant verb) | API absent | MEDIUM (PAM tunnel + profile as workaround) | PARTIAL | Unscheduled |
| `pqc-policy.v1` | None (tenant PQC policy verb absent) | API absent | LOW once verb ships | NONE | Unscheduled |
| `pipeline-ephemeral-environment.v1` | KSM + PAM environment (workaround) | Full lifecycle absent | MEDIUM | PARTIAL | Unscheduled |
| `cspm-remediation.v1` | **Bridge code wired** (`cspm_bridge.py`) | Keeper-side apply absent | **QUICK WIN** - bridge routes findings; schema enrichment pending | FULL for webhook routing | **Bridge complete; schema enrichment = quick win** |
| `secret-scanner-bridge.v1` | **Bridge code wired** (`secret_scanner_bridge.py`) | Keeper-side apply absent | **QUICK WIN** - bridge handles GHAS webhooks; schema enrichment pending | FULL for rotation trigger | **Bridge complete; schema enrichment = quick win** |
| `itsm-approval-gate.v1` | `ticket_gate.py` (Jira/ServiceNow) wired as gate check | Keeper-side policy verb absent | **LOW** - gate check works; schema + dispatch integration needed | FULL for gate checks | Gate works; manifest validation wired |
| `slack-approval-gate.v1` | `slack_gate.py` (Slack Web API) wired as gate check | Keeper-side policy verb absent | **LOW** - gate check works | FULL for gate checks | Gate works; manifest validation wired |
| `agent-memory-policy.v1` | None (policy-engine hook absent) | API absent | LOW once hook ships | NONE - schema+mock work | Unscheduled |
| `agentic-skill-policy.v1` | None (policy-engine hook absent) | API absent | LOW once hook ships | NONE - schema+mock work | Unscheduled |
| `keeper-agent-kit.v1` | None (agent kit registration API absent) | API absent | MEDIUM once API ships | NONE | Unscheduled |
| `keeper-vault.v1` | `vault/*` endpoints (partial) | Readback gap | LOW - vault sync works; creation flow confirmed | FULL | live-proven |

**Closed-gap family now in the registry:**

| Family | Commander API | Gap type | Effort | Quality |
|--------|--------------|----------|--------|---------|
| `device-approval.v1` | `enterprise/approve_user_devices` (confirmed working) | Manifest family registered; apply path wired | DONE | FULL for the approved slice |

---

## OPPORTUNITY: Closed-Gap Implementations

### CLOSED: device-approval.v1
**API path:** `enterprise/approve_user_devices`  
**Gap type:** Closed for the approved/denied device slice; richer fleet export remains readback-limited.
**Effort:** Done for v0.1.0
**Workaround quality:** FULL  
**Implementation status:** schema, model, diff, Commander apply path, example, and tests are registered.

### OPPORTUNITY: cspm-remediation.v1 schema enrichment
**API path:** Bridge + webhook receiver (no Commander apply)  
**Gap type:** JSON schema too minimal (just `schema: required`); models are rich  
**Effort:** LOW  
**Implementation sketch:**
1. Replace minimal `cspm-remediation.v1.schema.json` with full field definitions  
2. Match `CspmRemediationManifestV1`, `CspmWebhookConfig`, `CspmFindingRule` models  
3. Update x-keeper-live-proof status to `partial` (bridge is working)  

### OPPORTUNITY: secret-scanner-bridge.v1 schema enrichment
**API path:** Bridge + GHAS webhook receiver (no Commander apply)  
**Gap type:** JSON schema too minimal; models are rich  
**Effort:** LOW  
**Implementation sketch:**
1. Replace minimal `secret-scanner-bridge.v1.schema.json` with full field definitions  
2. Match `SecretScannerBridgeManifestV1`, `AlertPatternMapping`, `WebhookConfig` models  
3. Update x-keeper-live-proof status to `partial` (bridge is working)  

### OPPORTUNITY: keeper-automator.v1 hardening
**API path:** `automator/*` endpoints (full CRUD confirmed)  
**Gap type:** Manifest family and Commander apply path exist; promotion depends on broader live/readback proof.
**Effort:** MEDIUM  
**Implementation sketch:**
1. Extend live proof for create/edit/delete/readback paths.
2. Tighten field-level readback where Commander exposes stable automator metadata.
3. Keep SCIM automator synergy documented in `keeper-integrations-identity.v1`.

---

## Enhancement Opportunities Beyond Current Scope

Ordered by impact × effort:

### 1. CI/CD Gate: `--fail-on-drift` (ADDITIVE - HIGH IMPACT, LOW EFFORT)

```bash
keeper-manifest plan --fail-on-drift manifests/prod.yaml
```

Add a `--fail-on-drift` flag to `keeper-manifest plan` that returns exit code 2 when
any non-NOOP changes are detected. Enables GitHub Actions / GitLab CI gate:

```yaml
- name: Keeper Manifest drift check
  run: keeper-manifest plan --fail-on-drift manifests/prod.yaml
  env:
    KEEPER_EMAIL: ${{ secrets.KEEPER_EMAIL }}
    KEEPER_PASSWORD: ${{ secrets.KEEPER_PASSWORD }}
```

**Effort:** 1 day (flag already exists in `capability_audit.py` as `--fail-on-drift`; expose on `plan` command).  
**Risk:** LOW - additive flag, no behavioral change without it.  
**Status:** **Partially exists** - `capability_audit.py` has `--fail-on-drift`; needs to be wired to `plan` command exit code.

---

### 2. Drift Webhook: Schedule + POST diff JSON (ADDITIVE - HIGH IMPACT, MEDIUM EFFORT)

```yaml
# keeper-manifest-drift-watch.yaml
schema: keeper-manifest-spec.v1
drift_webhook:
  schedule: "0 * * * *"          # hourly
  endpoint: https://hooks.slack.com/services/...
  fail_threshold: 1               # POST on any drift
  format: json                    # or "slack_blocks"
```

`keeper-manifest-drift-watch/` directory already exists. Wire a scheduled plan runner
that POSTs the diff JSON to a webhook URL if `plan` produces any changes.

**Effort:** 3 days.  
**Risk:** LOW - purely additive side-channel.

---

### 3. Compliance Snapshot Export: `report --format=sarif` (ADDITIVE - MEDIUM IMPACT, MEDIUM EFFORT)

```bash
keeper-manifest report --format=sarif --out=keeper-compliance.sarif
```

Generate a SARIF-format compliance report from all live family states (what exists, what
drifts, what's unmanaged). Ingestible by GitHub Code Scanning, Wiz, Splunk SIEM.

The `rmd/*` Commander endpoints (`get_security_alerts_summary`, `get_security_benchmarks`)
already provide the raw data. The `_ComplianceMixin` generates evidence JSON.

**Effort:** 3-5 days.  
**Risk:** LOW - report-only, no apply logic.

---

### 4. KSM Secret Rotation Policy as Code (ADDITIVE - HIGH IMPACT, HIGH EFFORT)

```yaml
schema: rotation-policy.v1
name: acme-rotation-schedules
version: "1"

policies:
  - uid_ref: res.aws-prod-iam
    schedule: "0 0 * * 1"     # weekly Monday midnight
    method: api_key_rotation
    notify: secops@acme.com
```

Declarative rotation schedules backed by Commander `pam rotation edit`. The
`rotation-policy.v1` family already exists as `partial` - extending it with named
schedule declarations would complete the apply loop.

**Effort:** 5-7 days.  
**Risk:** MEDIUM - rotation apply has production impact; requires dry-run gate.

---

### 5. GitOps Mode: Auto-Apply on Git Push (ADDITIVE - HIGH IMPACT, HIGH EFFORT)

```bash
keeper-manifest gitops --watch --repo https://github.com/acme/keeper-configs
```

The `scripts/gitops/` directory already exists. Wire a Git poll / webhook receiver that
runs `keeper-manifest apply` on push to a monitored branch. Adds Atlantis/ArgoCD-style
GitOps UX to Keeper configuration management.

**Effort:** 5-10 days.  
**Risk:** HIGH - auto-apply to production Keeper requires careful audit + dry-run gating.

---

### 6. Secret Leak Remediation Loop (ADDITIVE - HIGH IMPACT, MEDIUM EFFORT)

Integrate `secret_scanner_bridge.py` with the rotation trigger:

```
GitHub GHAS alert → secret_scanner_bridge → find matching uid_ref →
keeper-manifest apply rotation-policy.v1 → Commander PAM rotation → revoke
leaked secret
```

**Effort:** 3-5 days (bridge → rotation wiring).  
**Risk:** MEDIUM - auto-rotation requires human review gate by default.

---

### 7. MSP Multi-Tenant Templating (ADDITIVE - MEDIUM IMPACT, HIGH EFFORT)

```yaml
# template.yaml  
schema: msp-environment.v1
template: true
placeholders:
  - TENANT_NAME
  - TENANT_NODE_ID

# instances.yaml
instances:
  - template: template.yaml
    vars: { TENANT_NAME: acme, TENANT_NODE_ID: 123 }
  - template: template.yaml
    vars: { TENANT_NAME: beta-corp, TENANT_NODE_ID: 456 }
```

**Effort:** 5-7 days.  
**Risk:** MEDIUM - affects MSP tenant scope; needs careful RBAC gating.

---

### 8. Automator Manifest Family: `keeper-automator.v1` (ADDITIVE - MEDIUM IMPACT, MEDIUM EFFORT)

The `automator/*` Commander REST endpoints provide full CRUD. A manifest family would
let operators declare SCIM/SSO automator configuration declaratively.

**Effort:** 3-5 days.  
**Alignment:** Direct synergy with `keeper-integrations-identity.v1`.

---

### 9. Device Approval Policy: `device-approval.v1` (ADDITIVE - MEDIUM IMPACT, LOW EFFORT)

Declare which users and device types receive auto-approval via
`enterprise/approve_user_devices`. Enables GitOps-style device onboarding for zero-touch
fleet management.

**Effort:** 1-2 days.  
**Risk:** LOW - approval-only (no delete path needed).

---

### 10. Compliance Automation: `keeper-security-report.v1` (ADDITIVE - MEDIUM IMPACT, MEDIUM EFFORT)

Use `rmd/get_security_alerts_summary` + `rmd/get_security_benchmarks` to create a
manifest family that *declares* security benchmark targets and *reports* on gaps.

**Effort:** 3-5 days.  
**Alignment:** Complements `compliance-bundle.v1` evidence generation.

---

## Summary Tables

### Integration Surface Coverage by Family

| Surface | Families backed | Status range |
|---------|----------------|-------------|
| Commander Library (via mixins) | 35+ | wired → live-proven |
| REST Provider Base | 4 | partial → partial-live |
| K8s ESO Bridge | 1 | wired |
| Terraform Provider | 1 | wired |
| Integration Bridges (webhook) | 2 | upstream-gap (bridge wired) |
| Approval Gate Checks | 2 | upstream-gap (gate wired) |
| SPIFFE Runtime | 1 | upstream-gap (verify wired) |
| No Commander API yet | 13 | upstream-gap |

### Quick Wins (Ordered by Impact/Effort)

| # | Item | Effort | Impact | Status |
|---|------|--------|--------|--------|
| QW-1 | `device-approval.v1` new family | LOW (1-2d) | HIGH | **IMPLEMENTED** |
| QW-2 | `cspm-remediation.v1` schema enrichment | LOW (2h) | MEDIUM | **IMPLEMENTED** |
| QW-3 | `secret-scanner-bridge.v1` schema enrichment | LOW (2h) | MEDIUM | **IMPLEMENTED** |
| QW-4 | `--fail-on-drift` on `plan` command | LOW (2h) | HIGH | Opportunity |
| QW-5 | `keeper-automator.v1` new family | MEDIUM (3-5d) | HIGH | Opportunity |
| QW-6 | Drift webhook with schedule | MEDIUM (3d) | HIGH | Opportunity |
| QW-7 | SARIF compliance report | MEDIUM (3-5d) | MEDIUM | Opportunity |
| QW-8 | Secret leak → rotation loop | MEDIUM (3-5d) | HIGH | Opportunity |

---

*Generated for keeper-manifest on 2026-05-17 - Craig Lurey documentation standard.*
