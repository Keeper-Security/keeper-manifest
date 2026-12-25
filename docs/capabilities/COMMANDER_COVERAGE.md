# Commander Feature Coverage

Before you promise a customer "we can do X in Keeper Manifest," find the Commander verb that actually does X. This page is that map - Keeper Manifest family → Keeper Commander command (with status).
> For the Commander dependency pin, version requirements, and raw capability
> surface, see [COMMANDER.md](COMMANDER.md).  
> This document is the **operations reference**: which Commander commands Keeper Manifest
> invokes for each manifest family, which CRUD operations are supported,
> and what is explicitly not covered.

---

## 1. Commander command coverage table

| Keeper Manifest Family | Commander commands used | Invocation mode | Keeper Manifest operations |
|---|---|---|---|
| `pam-environment.v1` | `pam project import`, `pam project extend`, `pam gateway list/new/edit/remove`, `pam config list --format json`, `pam rotation list --record-uid <uid> --format json`, `pam connection edit`, `pam rbi edit`, `pam rotation edit`, `ls <folder> --format json`, `get <uid> --format json`, `rm --force <uid>` | In-process (import/extend/gateway lifecycle/rotation/edit) + subprocess (ls/get/rm/list fallbacks) | validate, plan, diff, apply, import, export |
| `keeper-vault.v1` | `ls <folder_uid> --format json`, `get <uid> --format json`, `rm --force <uid>` + in-process `RecordAddCommand`, `record_management.update_record` | In-process (add/marker) + subprocess (ls/get/rm) | validate, plan, diff, apply |
| `keeper-vault-sharing.v1` | `mkdir -uf <path>`, `mkdir -sf --manage-users --manage-records --can-edit --can-share <path>`, `mv --user-folder/--shared-folder <src> <dst>`, `rmdir -f <path_or_uid>`, `share-record -a grant/revoke -e <email>`, `share-folder`, `secrets-manager share add --app <app> --secret <sf_uid> --editable`, `ls --format json`, `get <sf_uid> --format json` | In-process + subprocess | validate, plan, diff, apply |
| `keeper-ksm.v1` | In-process `KSMCommand.add_new_v5_app(params, name)`, `KSMCommand.remove_v5_app(params, app_name_or_uid, purge, force)`, `KSMCommand.update_app_share(params, secret_uids, app_uid, editable)` | In-process only | validate, plan, apply (app create/delete, existing share editable update) |
| `keeper-enterprise.v1` | `api.query_enterprise`, `EnterpriseNodeCommand`, `EnterpriseRoleCommand`, `EnterpriseUserCommand`, `enterprise-role --enforcement` | In-process + subprocess fallbacks | validate, plan, diff, apply, validate --online |
| `keeper-enterprise-api-key.v1` | In-process `ApiKeyGenerateCommand`, `ApiKeyRevokeCommand` | In-process only | validate, plan, diff, apply |
| `keeper-scim.v1` | In-process `ScimPushCommand` plus SCIM endpoint helpers | In-process only | validate, plan, diff, apply, partial readback |
| `keeper-policy.v1` | `enterprise-role --enforcement` | Subprocess / in-process bridge | validate, plan, diff, apply for non-audit enforcement rows |
| `msp-environment.v1` | In-process `api.query_enterprise(params)` for discover; in-process `MSPAddCommand`, `MSPUpdateCommand`, `MSPRemoveCommand` for apply | In-process only | validate, plan, diff, apply (MC create/update/delete with tenant permit) |
| `keeper-workflow.v1` | In-process `WorkflowCreateCommand`, `WorkflowUpdateCommand`, `WorkflowDeleteCommand`, `WorkflowReadCommand` | In-process only | validate, plan, apply, partial readback |
| `workflow-gate.v1` | In-process `WorkflowCreateCommand`, `WorkflowUpdateCommand`, `WorkflowDeleteCommand`, `WorkflowReadCommand` | In-process only | validate, plan, diff, apply, manifest-scoped readback |
| `keeper-privileged-access.v1` | In-process `PAMAccessUserProvisionCommand`, `PAMAccessUserDeprovisionCommand`, `PAMAccessGroupAddUserCommand`, `PAMAccessGroupRemoveUserCommand`, `PAMAccessGroupListCommand`, optional `PAMAccessUserListCommand` | In-process only | validate, plan, apply for users and group memberships, partial readback |
| `pam-connection-profile.v1` | In-process `PAMConnectionEditCommand`; target record `get --format json` (`pamSettings.connection`) | In-process + scoped record discover | validate, plan, diff, apply; partial protocol/port readback |
| `gateway-ha.v1` | In-process `PAMSetMaxInstancesCommand` / `pam gateway set-max-instances` | In-process only; no configured `max_instances` readback in `pam gateway list --format json` | validate, plan, diff, apply for `max_instances`; discover fails closed |
| `keeper-tunnel.v1` | In-process `PAMTunnelEditCommand`, `PAMConnectionEditCommand`, `PAMTunnelListCommand` | In-process only | validate, plan, apply, partial readback |
| `keeper-saas-rotation.v1` | In-process `PAMActionSaasConfigCommand`, `PAMActionSaasSetCommand`, `PAMActionSaasUpdateCommand`, `PAMActionSaasRemoveCommand` | In-process only | validate, plan, apply, partial readback |
| `epm-policy.v1` | In-process `PedmPolicyAddCommand`, `PedmPolicyEditCommand`, `PedmPolicyDeleteCommand`, `PedmPolicyListCommand` | In-process only | validate, plan, apply, partial readback |
| `keeper-siem.v1` | In-process `AuditAlertAdd`, `AuditAlertEdit`, `AuditAlertDelete`, `AuditAlertRecipients`, `AuditAlertList` | In-process only | validate, plan, diff, apply, partial discover |
| `compliance-bundle.v1` | `security-audit-report`, `compliance-report`, `password-report`, `risk-management security-benchmarks-get` | Subprocess Commander reports | validate, plan, evidence-generation apply |
| `keeper-k8s-eso.v1` | None - `K8sEsoProvider` renders ESO YAML and calls `kubectl apply` | Non-Commander delivery | validate, plan, apply |
| `keeper-terraform.v1` | None - `TerraformProvider` renders `keeper_pam_generated.tf` and calls `terraform plan/apply` | Non-Commander delivery | validate, plan, apply |

> **Note:** when native project export is not available, `keeper-manifest export` synthesises export by iterating
> `ls` + `get` over the project folder. Commander adds native
> `pam project export`; Keeper Manifest feature-gates that path at runtime.
>
> Delivery providers (`keeper-k8s-eso.v1`, `keeper-terraform.v1`) are listed for
> routing visibility. They do not use Keeper Commander verbs.

---

## 2. Keeper Manifest operations × Commander verb class matrix

| Keeper Manifest operation | Commander verb class | Mutation? | Notes |
|---|---|---|---|
| `keeper-manifest validate` (offline) | None - schema only | No | Safe; no network |
| `keeper-manifest validate --online` | `list` / `get` (read-only) | No | Discovers live tenant for reference checks |
| `keeper-manifest plan` | `list` / `get` (read-only) | No | Computes delta; no writes |
| `keeper-manifest diff` | `list` / `get` (read-only) | No | Field-level diff; no writes |
| `keeper-manifest apply` (create) | `pam project import`, `pam gateway new`, `RecordAddCommand`, `mkdir`, `MSPAddCommand`, `KSMCommand.add_new_v5_app`, `WorkflowCreateCommand`, `PAMActionSaasConfigCommand`, `PedmPolicyAddCommand`, `PAMGatewayActionDiscoverRuleAddCommand`, `PAMAccessUserProvisionCommand`, `PAMSetMaxInstancesCommand`, `ApiKeyGenerateCommand`, `AuditAlertAdd` | **Yes** | Creates new resources or applies slice-scoped settings |
| `keeper-manifest apply` (update) | `pam project update`, `pam project extend`, `pam gateway edit`, `pam connection edit`, `pam rbi edit`, `pam rotation edit`, `record_management.update_record`, `MSPUpdateCommand`, `KSMCommand.update_app_share`, `WorkflowUpdateCommand`, `PAMActionSaasUpdateCommand`, `PedmPolicyEditCommand`, `enterprise-role --enforcement`, `PAMConnectionEditCommand`, `AuditAlertEdit`, `AuditAlertRecipients` | **Yes** | Modifies existing resources |
| `keeper-manifest apply` (delete) | `rm --force <uid>`, `pam gateway remove`, `rmdir -f`, `MSPRemoveCommand`, `KSMCommand.remove_v5_app`, `WorkflowDeleteCommand`, `PAMActionSaasRemoveCommand`, `PedmPolicyDeleteCommand`, `PAMAccessUserDeprovisionCommand`, `ApiKeyRevokeCommand`, `AuditAlertDelete` | **Yes** | Requires `--allow-delete` for PAM/vault/KSM deletes |
| `keeper-manifest import` | Discovery + marker write via `record_management.update_record`, or a private ownership note | **Yes** (ownership only) | Adopts existing objects; the object itself does not change |
| `keeper-manifest export --tenant` | In-process sync, enterprise, MSP, and `secrets-manager` reads | No | Writes a folder of manifests without secret values |
| `keeper-manifest export` (PAM project file) | `pam project export --project-uid <uid> --format json`, else `ls --format json` + `get --format json` | No | Native when runtime-probed; synthesised on older Commander installs |
| `keeper-manifest report password-report` | `security-audit-report` Commander command | No | Read-only; output redacted |
| `keeper-manifest report compliance-report` | `compliance-report` Commander command | No | Read-only; output redacted |
| `keeper-manifest report security-audit-report` | `security-audit-report` Commander command | No | Read-only; output redacted |

---

## 3. Commander service mode vs CLI mode

Keeper Manifest supports two invocation modes for the `commander` provider:

### CLI mode (subprocess - default)

- Shells out to the `keeper` binary on `PATH`.
- Used for: `ls`, `get`, `rm`, `mkdir`, `mv`, `rmdir`, `share-record`,
  `share-folder`, `secrets-manager share add`, `pam gateway list`,
  `pam config list`, `pam rotation list`, `enterprise-info`.
- Requires an active `keeper login` session (Commander persists session tokens).
- Timeout: 60 s per command (configurable via `CommanderCliProvider`).

### In-process mode (Python module)

- Imports `keepercommander` directly; reuses the logged-in `KeeperParams` object
  produced by `deploy_watcher.keeper_login()`.
- Used for: `pam project import` / `extend` (cannot resume a subprocess session),
  `pam rotation edit`, `pam connection edit`, `pam rbi edit`,
  `RecordAddCommand` (vault record add), `record_management.update_record`
  (marker writes), `api.query_enterprise` (MSP / enterprise discover),
  `MSPAddCommand` / `MSPUpdateCommand` / `MSPRemoveCommand`,
  `KSMCommand.add_new_v5_app`, `KSMCommand.remove_v5_app`,
  `KSMCommand.update_app_share`, `WorkflowCreateCommand` /
  `WorkflowUpdateCommand` / `WorkflowDeleteCommand` / `WorkflowReadCommand`,
  `PAMActionSaasConfigCommand` / `PAMActionSaasSetCommand` /
  `PAMActionSaasUpdateCommand` / `PAMActionSaasRemoveCommand`,
  `PedmPolicyAddCommand` / `PedmPolicyEditCommand` /
  `PedmPolicyDeleteCommand`, PAM Extended discovery-rule command classes,
  `PAMTunnelEditCommand` / `PAMConnectionEditCommand`,
  `PAMAccessUserProvisionCommand` / `PAMAccessUserDeprovisionCommand`,
  `PAMAccessGroupAddUserCommand` / `PAMAccessGroupRemoveUserCommand`,
  and `pam gateway new/edit/remove`.
- Requires the `keepercommander` dependency window from `pyproject.toml` installed as a Python module.
  `apply_plan()` gates on this before any mutation.

### Configuration

```bash
# Minimal: env-var credential path (see docs/start/LOGIN.md for KSM / custom-helper paths)
export KEEPER_EMAIL='you@example.com'
export KEEPER_PASSWORD='...'
export KEEPER_TOTP_SECRET='BASE32SECRET'  # NOT a 6-digit code

# Optional: restrict to a specific session config
export KEEPER_CONFIG='/path/to/keeper-config.json'
export KEEPER_SERVER='keepersecurity.com'

# Optional: custom login helper (KSM pull, device approval, etc.)
export KEEPER_MANIFEST_LOGIN_HELPER=/abs/path/to/helper.py  # overrides above env vars
```

Both modes share the same `KeeperParams` session object; the split is purely
about which Commander Python surface is stable enough to call via subprocess.

---

## 4. Supported operations by resource type

### 4.1 pam-environment.v1

Most PAM resource CRUD routes through `pam project import` or `pam project extend`
(create) and `pam project update` (change). An update is pinned to the record UID,
runs only after ownership is proven again, and never sends credentials. Gateway lifecycle is the exception and uses
`pam gateway new/edit/remove`. Discover reads via `ls` + `get` plus gateway /
config list commands; non-gateway delete uses `rm --force`.

| Resource type | Create | Read (discover) | Update | Delete | Import (adopt) |
|---|---|---|---|---|---|
| `pamGateway` | yes `pam gateway new` | yes `pam gateway list` (for uid resolution) | yes `pam gateway edit` | yes `pam gateway remove` | yes `mode: reference_existing` |
| `pamConfiguration` | yes `pam project import` | yes `pam config list` + `get` | yes `pam project extend` | yes `rm --force` | yes |
| `pamMachine` | yes `pam project import` | yes `ls` + `get` | yes `pam project extend` + `pam connection edit` | yes `rm --force` | yes |
| `pamDatabase` | yes `pam project import` | yes `ls` + `get` | yes `pam project extend` + `pam connection edit` | yes `rm --force` | yes |
| `pamDirectory` | yes `pam project import` | yes `ls` + `get` | yes `pam project extend` + `pam connection edit` | yes `rm --force` | yes |
| `pamUser` | yes `pam project import` | yes `ls` + `get` | yes `pam project extend` | yes `rm --force` | yes |
| `pamRemoteBrowser` | yes `pam project import` | yes `ls` + `get` + TunnelDAG merge | yes `pam project extend` + `pam rbi edit` | yes `rm --force` | yes |

**Post-import field tuning (connection / RBI) - P3.1 readback buckets:**

| Manifest field path | P3.1 bucket | Commander verb |
|---|---|---|
| `resources[].url` (pamRemoteBrowser) | import-supported | `pam project import/extend` |
| `resources[].pam_settings.options.remote_browser_isolation` | edit-supported-clean (when TunnelDAG available) | `pam rbi edit --remote-browser-isolation` |
| `resources[].pam_settings.options.graphical_session_recording` | edit-supported-clean (when TunnelDAG available) | `pam rbi edit --connections-recording` |
| `resources[].pam_settings.connection.autofill_credentials_uid_ref` | edit-supported-clean | `pam rbi edit --autofill-credentials` |
| `resources[].pam_settings.connection.autofill_targets` | edit-supported-dirty | `pam rbi edit --autofill-targets` |
| `resources[].pam_settings.connection.allow_url_manipulation` | edit-supported-clean | `pam rbi edit --allow-url-navigation` |
| `resources[].pam_settings.connection.allowed_url_patterns` | edit-supported-dirty | `pam rbi edit --allowed-urls` |
| `resources[].pam_settings.connection.allowed_resource_url_patterns` | edit-supported-dirty | `pam rbi edit --allowed-resource-urls` |
| `resources[].pam_settings.connection.recording_include_keys` | edit-supported-clean | `pam rbi edit --key-events` |
| `resources[].pam_settings.connection.disable_copy` | edit-supported-clean | `pam rbi edit --allow-copy` (inverted) |
| `resources[].pam_settings.connection.disable_paste` | edit-supported-clean | `pam rbi edit --allow-paste` (inverted) |
| `resources[].pam_settings.connection.ignore_server_cert` | edit-supported-clean | `pam rbi edit --ignore-server-cert` |
| `resources[].pam_settings.connection.protocol` | upstream-gap | None (fixed `http`) |
| `resources[].users[].rotation_settings` | experimental - `KEEPER_MANIFEST_EXPERIMENTAL_ROTATION_APPLY=1` | `pam rotation edit` |

**Rotation scheduling** is gated behind `KEEPER_MANIFEST_EXPERIMENTAL_ROTATION_APPLY=1`.
`pam rotation info --format=json` is used when the installed Commander package exposes the JSON-capable surface
(**[PR #2003](https://github.com/Keeper-Security/Commander/pull/2003)**). Keeper Manifest
probe ``supports_rotation_info_json()`` enables JSON readback automatically on capable
installs; older Commander installs keep the human-readable fallback path.

---

### 4.2 keeper-vault.v1

Operate on `login`-type records in a scoped shared folder. Other record types
are partially supported via the same path (read works; typed-field write for
non-login types lose precision).

| Operation | `login` records | Other record types |
|---|---|---|
| Create | yes In-process `RecordAddCommand` | warning Partial - same path, typed-field fidelity varies |
| Read / plan | yes `ls` + `get` | yes |
| Update (field drift) | yes In-process `record_management.update_record` | warning Partial |
| Marker write | yes Custom field via `record_management.update_record` | yes |
| Delete | yes `rm --force` (requires `--allow-delete`) | yes |

`keeper_fill` resource type (schema-honesty slice): routed through
dedicated `_vault_add_login_record` / keeper_fill helpers - not the generic
login path.

---

### 4.3 keeper-vault-sharing.v1

| Operation | Status | Commander surface |
|---|---|---|
| Create user folder | yes | `mkdir -uf <path>` |
| Create shared folder | yes | `mkdir -sf --manage-users --manage-records --can-edit --can-share <path>` |
| Move folder | yes | `mv --user-folder/--shared-folder <src> <dst>` |
| Delete folder | yes | `rmdir -f <path_or_uid>` |
| Grant share-record | yes | `share-record -a grant -e <email>` |
| Revoke share-record | yes | `share-record -a revoke -e <email>` |
| Share folder | yes | `share-folder` |
| Bind KSM app to shared folder | yes | `secrets-manager share add --app <app> --secret <sf_uid> --editable` |
| Discover shared folder | yes | `ls --format json`, `get <sf_uid> --format json` |

---

### 4.4 keeper-ksm.v1

| Operation | Status | Commander surface | Notes |
|---|---|---|---|
| App create | yes | In-process `KSMCommand.add_new_v5_app(params, name)` | Requires the KSM app helper surface; 2026-06-03 helper lifecycle proof covered live app creation |
| App rename / metadata update (`update_app`) | yes | In-process `KSMCommand.update_app` | Wired in `CommanderCliProvider.apply_ksm_plan` for `ChangeKind.UPDATE`; app-level scopes/allowed IPs are declarative-only |
| App delete | yes | In-process `KSMCommand.remove_v5_app(params, app_name_or_uid, purge, force)` | 2026-06-03 helper lifecycle proof covered live app teardown; declarative owned-state deletes still require a matching live row |
| Token add | yes | `secrets-manager token add <app-uid>` | Keeper Manifest probes the installed package and calls the native command when present; confirmed in Keeper Commander and live-green on 2026-06-03 |
| Existing share editable update | yes | In-process `KSMCommand.update_app_share(params, secret_uids, app_uid, editable)` | Existing shares only; readback fallback verified offline |
| New record share | yes | In-process `KSMCommand.add_app_share(params, secret_uids, app_uid, editable)` | Create/readback wired and live-green on 2026-06-03; declarative app-marker re-plan remains partial |
| Config output | no Upstream-gap | None | Use Secrets Manager console |

---

### 4.5 keeper-enterprise.v1

Enterprise mutations are wired for nodes, roles, users, role membership, and
non-audit enforcement rows. Keeper Commander does not return enforcement payloads
in plan readback, so enforcement drift is suppressed with
`--plan-ignore-fields enforcements` until Commander exposes that export slice.

| Resource | Read (discover) | Create | Update | Delete |
|---|---|---|---|---|
| nodes | yes `api.query_enterprise` / `enterprise-info` fallback | yes | yes | guarded |
| users | yes `api.query_enterprise` / `enterprise-info` fallback | yes | yes | guarded |
| roles | yes `api.query_enterprise` / `enterprise-info` fallback | yes | yes | guarded |
| teams | yes `api.query_enterprise` / `enterprise-info` fallback | partial | partial | guarded |
| enforcements | write-only in Keeper Commander | yes via `enterprise-role --enforcement` | yes | no |

---

### 4.6 msp-environment.v1

MSP discover uses `api.query_enterprise(params)` in-process (not `keeper msp-info`
subprocess). Apply requires MSP admin session and tenant `msp_permits.allowed_mc_products`.

| Operation | Resource type | Status | Commander surface |
|---|---|---|---|
| Discover / plan | `managed_company` | yes | In-process `api.query_enterprise` |
| Create | `managed_company` | yes (with tenant permit) | In-process `MSPAddCommand.execute` |
| Update | `managed_company` | yes (with tenant permit) | In-process `MSPUpdateCommand.execute` |
| Delete | `managed_company` | yes (with tenant permit) | In-process `MSPRemoveCommand.execute` |
| Import marker write | `managed_company` | no upstream gap | No stable marker path |
| Non-MC resource types | any | no | Raises `CapabilityError` |

### 4.7 PAM workflow, SaaS rotation, PAM extended, EPM, tunnel, and access

Reference-only status for Commander groups adjacent to `pam-environment.v1`; these
are not necessarily wired through the standard import/extend table above.

| Commander surface | Commander availability | Keeper Manifest status |
|---|---|---|
| `pam workflow` | `WorkflowCreateCommand` / `WorkflowDeleteCommand` support plus fork hooks | `keeper-workflow.v1` apply uses `WorkflowCreateCommand` / `WorkflowDeleteCommand` in the Commander fork. |
| `pam action saas` | SaaS action command support plus fork hooks | `keeper-saas-rotation.v1` apply uses `PAMActionSaasConfigCommand` / `PAMActionSaasRemoveCommand`. |
| PEDM policy commands | Commander fork / PEDM admin surface | `epm-policy.v1` apply uses `PedmPolicyAddCommand` / `PedmPolicyDeleteCommand`. |
| `pam tunnel` | tunnel command support | Operation-only; not declarative - explicitly out of scope for Keeper Manifest plan/apply. |
| `pam access` | privileged-access command support | Operation-only (IdP provisioning flows); out of scope for declarative management. |

---

## 5. Report coverage

| Report | Commander source | Output format | Status |
|---|---|---|---|
| `keeper-manifest report password-report` | `security-audit-report` Commander command | Redacted JSON envelope | Supported |
| `keeper-manifest report compliance-report` | `compliance-report` Commander command | Redacted JSON envelope | Supported |
| `keeper-manifest report security-audit-report` | `security-audit-report` Commander command | Redacted JSON envelope | Supported |

All reports: exit **0** clean, exit **1** on secret leak detection.
`--sanitize-uids` fingerprints UID values; `--quiet` also fingerprints
`record_uid` / `shared_folder_uid` keys. See `AGENTS.md` command table for
per-report flags.

---

## 6. Explicit capability gaps

### 6.1 Commander capabilities (four PRs merged)

Four upstream Commander pull requests (**#2003 - #2006**) merged on **2026-04-30** into
`Keeper-Security/Commander` `release` and are runtime-probed by Keeper Manifest.

Keeper Manifest behaviour:

- **Version detection** - `keeper_manifest.providers.commander_version.get_commander_version()` reads the installed `keepercommander` wheel via `importlib.metadata` and strips pre-release suffixes (`rc`, `dev`, `a`, `b`) before parsing.
- **Capability probes** - `commander_version.py` checks the imported Commander package for concrete classes/options such as `PAMProjectExportCommand`, `PAMRouterGetRotationInfo --format json`, and `secrets-manager token add`. Keeper Manifest uses the native path when the probe passes and falls back when it does not.

| Capability | Commander PR | Keeper Manifest behaviour |
|---|---|---|
| `pam rotation info --format=json` | [#2003](https://github.com/Keeper-Security/Commander/pull/2003) | Used when the installed Commander package exposes the JSON parser option; confirmed in Keeper Commander |
| `secrets-manager token add <app-uid>` | [#2004](https://github.com/Keeper-Security/Commander/pull/2004) | Used when the installed Commander package exposes token add; confirmed in Keeper Commander |
| `pam project import` duplicate-uid guard | [#2005](https://github.com/Keeper-Security/Commander/pull/2005) | Predicate exposes server-side duplicate-uid guard availability |
| `pam project export` (deterministic JSON) | [#2006](https://github.com/Keeper-Security/Commander/pull/2006) | `keeper-manifest export` prefers native export when the probe passes; older installs keep synthesized `ls`+`get`; confirmed in Keeper Commander |

### 6.2 Gaps still present after the Commander audit

| Gap | Root cause | Workaround | Tracking |
|---|---|---|---|
| Rotation scheduling apply | Top-level `rotation-policy.v1` scheduling readback remains partial; nested `resources[].users[].rotation_settings` is live-proven for generated PAM users with six-field Quartz CRON | Use nested PAM user rotation where it matches the workflow; keep broader schedule ownership behind preview review | Partial readback |
| KSM config-output redemption | Token add is wired when Commander exposes `secrets-manager token add`; config-output redemption has no steady-state Commander surface | Use Secrets Manager console or redeem token out-of-band | Product/API surface gap |
| MSP apply without tenant permit | `msp_permits.allowed_mc_products` required on tenant | Request MSP permit from Keeper; validate-only with `keeper-manifest plan` | Upstream tenant-capability |
| MSP import marker write | No stable marker anchor for managed-company records | Use mock provider for full lifecycle testing | Design pending |
| Enterprise enforcement readback | Commander writes `enterprise-role --enforcement` but does not return the enforcement payload in `/enterprise` readback | Use `--plan-ignore-fields enforcements`; re-apply remains idempotent for other fields | Upstream export gap |
| `record-update` (subprocess) | Version-fragile typed-field syntax | In-process `record_management.update_record` API used instead | N/A - Keeper Manifest workaround ships |
| Standalone declarative JIT lifecycle | Keeper Commander has `pam connection jit` runtime/session primitives but no complete declarative JIT policy lifecycle/readback contract | Use manifest import/extend for `jit_settings` and workflow/access workarounds | Future Commander surface |

---

## 7. Commander version compatibility

| Commander runtime | Keeper Manifest behavior |
|---|---|
| Binary without JSON output support | Not supported |
| Python module below the supported floor | `apply_plan()` raises `CapabilityError` before any mutation; `validate` / `plan` / `diff` work |
| Pinned dependency window from `pyproject.toml` | Supported; re-run smoke on each pin bump |
| Older compatible binary line | Expected compatible - re-run smoke on each patch bump |
| Untested binary line | Run `scripts/smoke/smoke.py` and report |
| Runtime with probed feature surfaces | `pyproject.toml` declares the `keepercommander` dependency window. Runtime `keeper_manifest.providers.commander_version` detects the installed wheel and opens feature predicates when the required classes/options exist. |

Two version concepts apply:

1. **`keeper` binary** with JSON-capable PAM commands - used for subprocess calls (`ls`, `get`,
   `rm`, `pam gateway list`, etc.).
2. **`keepercommander` Python module** (see `pyproject.toml`) - used for in-process
   calls. `apply_plan()` reads `importlib.metadata.version("keepercommander")`
   and fails fast if the wheel is below the floor, even when the binary is newer.

See [COMMANDER.md](COMMANDER.md) for the exact pin SHA and delta table between
older bundled binaries and the pinned Python module.

---

## 8. Commands Keeper Manifest explicitly does not use

| Command | Reason |
|---|---|
| `pam project remove` / `destroy` | Does not exist; destroy is per-record `rm --force` |
| `record-update` (subprocess) | Version-fragile; in-process API used instead |
| Interactive `keeper login` / `keeper sync-down` | Subprocess prompts interactively; `deploy_watcher.keeper_login()` handles both |
| `msp-down` (subprocess) | In-process `api.query_enterprise` used; operators run `keeper msp-down` manually to refresh cache when needed |

---

## 9. Product integrations (separate from Commander verbs)

Keeper Manifest ships GitOps, agent, and cluster adapters that do **not** map 1:1 to a single Commander subprocess. They orchestrate the same `validate` / `plan` / `apply` / `export-hcl` / `drift-watch` CLI and libraries.

| Integration | Location / entry | Notes |
|---|---|---|
| GitHub Actions - offline plan/validate/diff | `.github/actions/keeper-manifest/` | Mock-only composite; use a separate protected workflow for live drift/apply; see `docs/integrations/GITHUB_ACTIONS.md` |
| GitHub Actions - scheduled drift issues | `.github/actions/keeper-manifest-drift/` | Wraps `keeper-manifest plan --json`; opens/updates issues |
| Terraform module | `integrations/terraform/modules/keeper_pam_environment/` | External data + `null_resource` local-exec (with isolated destroy hook); `integrations/terraform/README.md` |
| `keeper-terraform.v1` provider | `keeper_manifest.providers.terraform_provider.TerraformProvider` | Non-Commander delivery; renders generated HCL and delegates to `terraform plan/apply` |
| `keeper-k8s-eso.v1` provider | `keeper_manifest.providers.k8s_eso_provider.K8sEsoProvider` | Non-Commander delivery; renders ESO YAML and delegates to `kubectl apply` |
| MCP server | `python -m keeper-manifest-mcp-server.server`, CLI `keeper-manifest-mcp` | Optional extra `[mcp]`; `docs/mcp/MCP_SERVER.md` |
| LangChain tools | `keeper_manifest.integrations.langchain.get_keeper_manifest_tools` | Requires `langchain` installed in environment |
| ESO webhook bridge | `keeper_manifest.integrations.eso_bridge` | Design: `integrations/kubernetes/README.md` |
| Kubernetes operator (prototype) | `keeper_manifest.integrations.k8s/` | Design: `integrations/kubernetes/README.md` |
| OPA policy gate | MCP `policy_check` with `KEEPER_MANIFEST_POLICY_PATH`, or `keeper_manifest.policy` | `docs/security/POLICY_AS_CODE.md` |
| Drift daemon (preview) | `keeper-manifest drift-watch`, `KEEPER_MANIFEST_PREVIEW=drift-watch` | `docs/families/DRIFT_WATCH.md` |

---

## 10. Raw CLI coverage report (auto-generated)

The table below is extracted by `scripts/coverage/commander_coverage.py` from
the maintainer capability snapshot and `commander_cli.py`. It tracks **subprocess
CLI calls only** - in-process API paths (`pam project import/extend`,
`MSPAddCommand`, `KSMCommand`, `RecordAddCommand`, `record_management.*`,
`api.query_enterprise`) are not counted in these numbers.

Current pinned Commander version: `18.2.1` (see `pyproject.toml` and `docs/capabilities/COMMANDER.md`).

**24.5% subprocess CLI coverage (13 of 53 registered Commander commands).**
The "not covered" denominator is large because the capability snapshot includes
mirrored surface (automator, scim, trash, enterprise-node/role/team/user,
etc.) that Keeper Manifest deliberately does not route through. In-process paths cover
the remaining operational surface; see sections 1-4 above for the full picture.

| Command | Covered by Keeper Manifest | Keeper Manifest verb | Notes |
|---|---|---|---|
| `get` | yes | validate --online / plan / apply | Subprocess |
| `ls` | yes | validate --online / plan / apply | Subprocess |
| `mkdir` | yes | apply | Subprocess |
| `pam config list` | yes | validate --online / plan | Subprocess |
| `pam connection edit` | yes | apply | In-process |
| `pam gateway list` | yes | validate --online / plan | Subprocess |
| `pam project extend` | yes | apply | In-process |
| `pam project import` | yes | apply | In-process |
| `pam rbi edit` | yes | apply | In-process |
| `record-add` | yes | apply | In-process |
| `rm` | yes | apply --allow-delete | Subprocess |
| `secrets-manager share add` | yes | apply | Subprocess |
| `enterprise-info` | yes | validate --online / plan | Subprocess |
| `msp-add` | yes (in-process) | apply | Generator marks no - uses in-process `MSPAddCommand` |
| `msp-update` | yes (in-process) | apply | Generator marks no - uses in-process `MSPUpdateCommand` |
| `msp-remove` | yes (in-process) | apply | Generator marks no - uses in-process `MSPRemoveCommand` |
| `mv` | yes (in-process) | apply | Not in generator `COMMAND_ROOTS` |
| `rmdir` | yes (in-process) | apply | Not in generator `COMMAND_ROOTS` |
| `share-record` | yes (in-process) | apply | Not in generator `COMMAND_ROOTS` |
| `share-folder` | yes (in-process) | apply | Not in generator `COMMAND_ROOTS` |
| `record-update` | no (by design) | - | In-process `RecordEditCommand` used instead |
| `pam project export` | yes when probed | `keeper-manifest export` | Native on Keeper Commander; Keeper Manifest synthesizes via `ls` + `get` on older installs |
| `automator *` | yes (in-process) | apply / discover | Generator marks no - `keeper-automator.v1` uses `Automator*Command` in-process |
| `scim *` | partial (in-process) | apply / discover | Generator marks no - `keeper-scim.v1` uses `ScimPushCommand` / `ScimEditCommand` |
| `trash *` | partial (in-process) | apply | `keeper-drive.v1` handles NSF `owner-trash` / `folder-trash`; classic vault trash remains manual |

To refresh the raw report:

```bash
python3 scripts/coverage/commander_coverage.py > docs/capabilities/COMMANDER_COVERAGE.md
```

Note: that command **overwrites** this document. To regenerate the raw section
only without losing sections 1-9, re-run the generator and append from `## Raw`
or use a dedicated output flag when one is added to the script.
