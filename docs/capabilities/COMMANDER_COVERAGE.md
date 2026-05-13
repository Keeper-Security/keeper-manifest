# Commander Feature Coverage

This document explains a Keeper Manifest capability, workflow, or maintenance boundary for first-time readers.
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
| `keeper-enterprise.v1` | `enterprise-info -n -v --format json` (nodes), `enterprise-info -u -v --format json` (users), `enterprise-info -r -v --format json` (roles), `enterprise-info -t -v --format json` (teams) | Subprocess | validate, plan, diff, validate --online |
| `msp-environment.v1` | In-process `api.query_enterprise(params)` for discover; in-process `MSPAddCommand`, `MSPUpdateCommand`, `MSPRemoveCommand` for apply | In-process only | validate, plan, diff, apply (MC create/update/delete with tenant permit) |
| `keeper-workflow.v1` | In-process `WorkflowCreateCommand`, `WorkflowDeleteCommand` | In-process only | validate, plan, apply |
| `keeper-privileged-access.v1` | Commander release surface verified (`pam access`) | Not wired yet | validate (schema/model scaffold) |
| `keeper-tunnel.v1` | Commander release surface verified (`pam tunnel`) | Not wired yet | validate (schema/model scaffold) |
| `keeper-saas-rotation.v1` | In-process `PAMActionSaasConfigCommand`, `PAMActionSaasRemoveCommand` | In-process only | validate, plan, apply |
| `epm-policy.v1` | In-process `PedmPolicyAddCommand`, `PedmPolicyDeleteCommand` | In-process only | validate, plan, apply |
| `keeper-k8s-eso.v1` | None — `K8sEsoProvider` renders ESO YAML and calls `kubectl apply` | Non-Commander delivery | validate, plan, apply |
| `keeper-terraform.v1` | None — `TerraformProvider` renders `keeper_pam_generated.tf` and calls `terraform plan/apply` | Non-Commander delivery | validate, plan, apply |

> **Note:** on Commander `18.0.0`, `keeper-manifest export` synthesises export by iterating
> `ls` + `get` over the project folder. Commander v18 adds native
> `pam project export`; Keeper Manifest feature-gates that path at runtime.
>
> Delivery providers (`keeper-k8s-eso.v1`, `keeper-terraform.v1`) are listed for
> routing visibility. They do not use Keeper Commander verbs.

---

## 2. Keeper Manifest operations × Commander verb class matrix

| Keeper Manifest operation | Commander verb class | Mutation? | Notes |
|---|---|---|---|
| `keeper-manifest validate` (offline) | None — schema only | No | Safe; no network |
| `keeper-manifest validate --online` | `list` / `get` (read-only) | No | Discovers live tenant for reference checks |
| `keeper-manifest plan` | `list` / `get` (read-only) | No | Computes delta; no writes |
| `keeper-manifest diff` | `list` / `get` (read-only) | No | Field-level diff; no writes |
| `keeper-manifest apply` (create) | `pam project import`, `pam gateway new`, `RecordAddCommand`, `mkdir`, `MSPAddCommand`, `KSMCommand.add_new_v5_app`, `WorkflowCreateCommand`, `PAMActionSaasConfigCommand`, `PedmPolicyAddCommand`, `PamExtendedScheduleSetCommand`, `PamExtendedRuleAddCommand` | **Yes** | Creates new resources |
| `keeper-manifest apply` (update) | `pam project extend`, `pam gateway edit`, `pam connection edit`, `pam rbi edit`, `pam rotation edit`, `record_management.update_record`, `MSPUpdateCommand`, `KSMCommand.update_app_share`, `PAMActionSaasConfigCommand` | **Yes** | Modifies existing resources |
| `keeper-manifest apply` (delete) | `rm --force <uid>`, `pam gateway remove`, `rmdir -f`, `MSPRemoveCommand`, `KSMCommand.remove_v5_app`, `WorkflowDeleteCommand`, `PAMActionSaasRemoveCommand`, `PedmPolicyDeleteCommand` | **Yes** | Requires `--allow-delete` for PAM/vault/KSM deletes |
| `keeper-manifest import` | `list` / `get` + marker write via `record_management.update_record` | **Yes** (marker write only) | Adopts existing records; no structural change |
| `keeper-manifest export` | `pam project export --project-uid <uid> --format json` (Commander v18), else `ls --format json` + `get --format json` | No | Native when v18-gated; synthesised on 17.x |
| `keeper-manifest report password-report` | `security-audit-report` Commander command | No | Read-only; output redacted |
| `keeper-manifest report compliance-report` | `compliance-report` Commander command | No | Read-only; output redacted |
| `keeper-manifest report security-audit-report` | `security-audit-report` Commander command | No | Read-only; output redacted |

---

## 3. Commander service mode vs CLI mode

Keeper Manifest supports two invocation modes for the `commander` provider:

### CLI mode (subprocess — default)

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
  `WorkflowDeleteCommand`, `PAMActionSaasConfigCommand` /
  `PAMActionSaasRemoveCommand`, `PedmPolicyAddCommand` /
  `PedmPolicyDeleteCommand`, PAM Extended schedule/rule command classes,
  and `pam gateway new/edit/remove`.
- Requires `keepercommander>=18.0.0,<19` installed as a Python module.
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

Most PAM resource CRUD routes through `pam project import` (create) or
`pam project extend` (update). Gateway lifecycle is the exception and uses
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

**Post-import field tuning (connection / RBI) — P3.1 readback buckets:**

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
| `resources[].users[].rotation_settings` | experimental — `KEEPER_MANIFEST_EXPERIMENTAL_ROTATION_APPLY=1` | `pam rotation edit` |

**Rotation scheduling** is gated behind `KEEPER_MANIFEST_EXPERIMENTAL_ROTATION_APPLY=1`.
`pam rotation info --format=json` does not exist in Commander `18.0.0` — but
**[PR #2003](https://github.com/Keeper-Security/Commander/pull/2003)** is merged
into the Commander `release` branch and ships in the next Commander tag. Keeper Manifest
will silently lift the rotation-script readback warning once that release lands.
Until then, readback uses the human-readable form and is partial.

---

### 4.2 keeper-vault.v1

Operate on `login`-type records in a scoped shared folder. Other record types
are partially supported via the same path (read works; typed-field write for
non-login types may lose precision).

| Operation | `login` records | Other record types |
|---|---|---|
| Create | yes In-process `RecordAddCommand` | warning Partial — same path, typed-field fidelity varies |
| Read / plan | yes `ls` + `get` | yes |
| Update (field drift) | yes In-process `record_management.update_record` | warning Partial |
| Marker write | yes Custom field via `record_management.update_record` | yes |
| Delete | yes `rm --force` (requires `--allow-delete`) | yes |

`keeper_fill` resource type (schema-honesty slice): routed through
dedicated `_vault_add_login_record` / keeper_fill helpers — not the generic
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
| App create | yes Supported | In-process `KSMCommand.add_new_v5_app(params, name)` | Requires `18.0.0+` |
| App rename / metadata update (`update_app`) | yes Supported (Keeper Manifest 2.3.0) | In-process `KSMCommand.update_app` (stable Commander **18.0.0**+) | Wired in `CommanderCliProvider.apply_ksm_plan` for `ChangeKind.UPDATE` |
| App delete | yes Supported | In-process `KSMCommand.remove_v5_app(params, app_name_or_uid, purge, force)` | Requires delete row from owned live state |
| Token add | ⏳ Coming in next Commander release | `secrets-manager token add <app-uid>` ([PR #2004](https://github.com/Keeper-Security/Commander/pull/2004) merged to `release`) | Not yet wired into Keeper Manifest; lifts to scriptable on next Commander tag |
| Existing share editable update | yes Supported | In-process `KSMCommand.update_app_share(params, secret_uids, app_uid, editable)` | Existing shares only |
| New record share | no Upstream-gap | No committed Keeper Manifest create/readback contract in this family | Use Secrets Manager console or sharing family where applicable |
| Config output | no Upstream-gap | None | Use Secrets Manager console |

---

### 4.5 keeper-enterprise.v1

Read-only. No mutations are implemented for enterprise data.

| Resource | Read (discover) | Create | Update | Delete |
|---|---|---|---|---|
| nodes | yes `enterprise-info -n -v --format json` | no | no | no |
| users | yes `enterprise-info -u -v --format json` | no | no | no |
| roles | yes `enterprise-info -r -v --format json` | no | no | no |
| teams | yes `enterprise-info -t -v --format json` | no | no | no |
| enforcements | Schema only — no Commander surface wired | no | no | no |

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
| Import marker write | `managed_company` | no Not implemented | No stable marker path |
| Non-MC resource types | any | no | Raises `CapabilityError` |

### 4.7 PAM workflow, SaaS rotation, PAM extended, EPM, tunnel, and access

Reference-only status for Commander groups adjacent to `pam-environment.v1`; these
are not necessarily wired through the standard import/extend table above.

| Commander surface | Commander availability | Keeper Manifest status |
|---|---|---|
| `pam workflow` | **17.2.14+** (full stack from **18.0.0**) plus fork hooks | `keeper-workflow.v1` apply uses `WorkflowCreateCommand` / `WorkflowDeleteCommand` in the Commander fork. |
| `pam action saas` | **18.0.0** plus fork hooks | `keeper-saas-rotation.v1` apply uses `PAMActionSaasConfigCommand` / `PAMActionSaasRemoveCommand`. |
| PEDM policy commands | Commander fork / PEDM admin surface | `epm-policy.v1` apply uses `PedmPolicyAddCommand` / `PedmPolicyDeleteCommand`. |
| `pam tunnel` | **18.0.0** | Operation-only; not declarative — explicitly out of scope for Keeper Manifest plan/apply. |
| `pam access` | **18.0.0** | Operation-only (IdP provisioning flows); out of scope for declarative management. |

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

### 6.1 Commander v18 capabilities (four PRs merged)

Four upstream Commander pull requests (**#2003–#2006**) merged on **2026-04-30** into
`Keeper-Security/Commander` `release` and ship in **Commander 18.x** tags.

Keeper Manifest behaviour:

- **Version detection** — `keeper_manifest.providers.commander_version.get_commander_version()` reads the installed `keepercommander` wheel via `importlib.metadata` and strips pre-release suffixes (`rc`, `dev`, `a`, `b`) before parsing so `18.0.0rc1` gates as v18.
- **Dependency ceiling** — `pyproject.toml` permits `keepercommander>=18.0.0,<19` (Commander 18 in range); predicates in `commander_version.py` (`v18_rotation_info_json`, `v18_sm_token_add`, `v18_project_import_server_dedup`, `v18_project_export_native`) unlock when the runtime version is **≥18** or when `KEEPER_MANIFEST_COMMANDER_V18=1` is set for preview testing on pre-release wheels.

| Capability | Commander PR | Keeper Manifest behaviour |
|---|---|---|
| `pam rotation info --format=json` | [#2003](https://github.com/Keeper-Security/Commander/pull/2003) | Plan-time rotation warning suppressed when v18 gate is open |
| `secrets-manager token add <app-uid>` | [#2004](https://github.com/Keeper-Security/Commander/pull/2004) | Wired behind v18 / `KEEPER_MANIFEST_COMMANDER_V18=1` |
| `pam project import` duplicate-uid guard | [#2005](https://github.com/Keeper-Security/Commander/pull/2005) | Predicate exposes server-side duplicate-uid guard availability |
| `pam project export` (deterministic JSON) | [#2006](https://github.com/Keeper-Security/Commander/pull/2006) | `keeper-manifest export` prefers native export when v18 gate is open; 17.2.x keeps synthesised `ls`+`get` |

### 6.2 Gaps still present on Commander `18.0.0`

| Gap | Root cause | Workaround | Tracking |
|---|---|---|---|
| `pam rotation info --format=json` (on `18.0.0`) | Not available in any released `17.x` tag yet — merged for next release (PR #2003) | `keeper pam rotation info` (human-readable); rotation scheduling via admin console. Set `KEEPER_MANIFEST_COMMANDER_V18=1` to enable (requires Commander release branch wheel). | Next Commander release |
| Rotation scheduling apply | `KEEPER_MANIFEST_EXPERIMENTAL_ROTATION_APPLY` must be set; readback partial | Do not use in production without live proof | Experimental gate |
| KSM token / new share / config-output management | Not a stable programmatic Commander surface in the `keeper-ksm.v1` family on `18.0.0` (PR #2004 lands token add in next release) | Keeper Secrets Manager console; `keeper sm token add` interactively. Set `KEEPER_MANIFEST_COMMANDER_V18=1` to enable token add (requires Commander release branch wheel). | Next Commander release |
| KSM app rename / metadata update (`update_app`) | Classification `missing_apply`: `KSMCommand.update_app` is stable on Commander **18.0.0**; model + Commander API exist | — | Implemented in Keeper Manifest 2.3.0 |
| MSP apply without tenant permit | `msp_permits.allowed_mc_products` required on tenant | Request MSP permit from Keeper; validate-only with `keeper-manifest plan` | Upstream tenant-capability |
| MSP import marker write | No stable marker anchor for managed-company records | Use mock provider for full lifecycle testing | Design pending |
| Enterprise write operations | Commander enterprise API is read-only via Keeper Manifest | Use Keeper admin console for node/user/role/team mutations | By design (read-only family) |
| `pam project export` (on `18.0.0`) | Does not exist in `18.0.0` (PR #2006 lands in next release) | `keeper-manifest export <project.json>` synthesises export from `ls` + `get`. Set `KEEPER_MANIFEST_COMMANDER_V18=1` to enable (requires Commander release branch wheel). | Keeper Manifest workaround ships; native command in next Commander release |
| `record-update` (subprocess) | Version-fragile typed-field syntax | In-process `record_management.update_record` API used instead | N/A — Keeper Manifest workaround ships |
| Standalone JIT edit | No dedicated `pam jit edit` Commander surface separate from import/extend | Use manifest import/extend lifecycle for supported PAM resources | Future Commander surface |
| RBI audio controls | Commander exposes flags; no typed manifest field | — | Schema extension candidate |
| `pam rbi edit` autofill-targets (list-native) | Scalar model vs Commander repeated flags | Single-target autofill works; list readback dirty | Schema extension candidate |

---

## 7. Commander version compatibility

| Commander version | Keeper Manifest behavior |
|---|---|
| `<17.1.14` (binary) | Not supported — JSON output not wired |
| `<18.0.0` (Python module) | `apply_plan()` raises `CapabilityError` before any mutation; `validate` / `plan` / `diff` work |
| `18.0.0` (floor — fully tested) | All supported operations green; reference pin for CI |
| `17.2.x` (>16) | Expected compatible — re-run smoke on each patch bump |
| `17.3.x` | Untested — run `scripts/smoke/smoke.py` and report |
| `18.x` | Supported dependency window: `pyproject.toml` allows `keepercommander>=18.0.0,<19`. Runtime `keeper_manifest.providers.commander_version` detects the installed wheel (including pre-release tags stripped for gating) and opens v18 feature predicates when `major >= 18`. |

Two version concepts apply:

1. **`keeper` binary** (`≥17.1.14`) — used for subprocess calls (`ls`, `get`,
   `rm`, `pam gateway list`, etc.).
2. **`keepercommander` Python module** (`≥18.0.0,<19`) — used for in-process
   calls. `apply_plan()` reads `importlib.metadata.version("keepercommander")`
   and fails fast if the wheel is below the floor, even when the binary is newer.

See [COMMANDER.md](COMMANDER.md) for the exact pin SHA and delta table between
`17.1.14` and `18.0.0`.

---

## 8. Commands Keeper Manifest explicitly does not use

| Command | Reason |
|---|---|
| `pam project export` | Feature-gated to Commander v18; on `18.0.0`, Keeper Manifest synthesises via `ls` + `get` |
| `pam project remove` / `destroy` | Does not exist; destroy is per-record `rm --force` |
| `record-update` (subprocess) | Version-fragile; in-process API used instead |
| Interactive `keeper login` / `keeper sync-down` | Subprocess prompts interactively; `deploy_watcher.keeper_login()` handles both |
| `msp-down` (subprocess) | In-process `api.query_enterprise` used; operators may run `keeper msp-down` manually to refresh cache |
| `pam rotation info --format=json` | Not available in `18.0.0` (lands in next release via PR #2003); human-readable fallback only |
| `secrets-manager token add` | Not a stable programmatic surface in `18.0.0` (lands in next release via PR #2004) |

---

## 9. Product integrations (separate from Commander verbs)

Keeper Manifest ships GitOps, agent, and cluster adapters that do **not** map 1:1 to a single Commander subprocess. They orchestrate the same `validate` / `plan` / `apply` / `export-hcl` / `drift-watch` CLI and libraries.

| Integration | Location / entry | Notes |
|---|---|---|
| GitHub Actions — plan/validate/apply | `.github/actions/keeper-manifest/` | Composite action; see `docs/integrations/GITHUB_ACTIONS.md` |
| GitHub Actions — scheduled drift issues | `.github/actions/keeper-manifest-drift/` | Wraps `keeper-manifest plan --json`; opens/updates issues |
| Terraform module | `terraform/modules/keeper_pam_environment/` | External data + `null_resource` local-exec; `terraform/README.md` |
| `keeper-terraform.v1` provider | `keeper_manifest.providers.terraform_provider.TerraformProvider` | Non-Commander delivery; renders generated HCL and delegates to `terraform plan/apply` |
| `keeper-k8s-eso.v1` provider | `keeper_manifest.providers.k8s_eso_provider.K8sEsoProvider` | Non-Commander delivery; renders ESO YAML and delegates to `kubectl apply` |
| MCP server | `python -m keeper-manifest-mcp-server.server`, CLI `keeper-manifest-mcp` | Optional extra `[mcp]`; `docs/mcp/MCP_SERVER.md` |
| LangChain tools | `keeper_manifest.integrations.langchain.get_keeper_manifest_tools` | Requires `langchain` installed in environment |
| ESO webhook bridge | `keeper_manifest.integrations.eso_bridge` | Design: `docs/integrations/ESO_BACKEND_DESIGN.md` |
| Kubernetes operator (prototype) | `keeper_manifest.integrations.k8s/` | Design: `docs/integrations/K8S_OPERATOR_DESIGN.md` |
| OPA policy gate | `keeper-manifest validate --policy` | `docs/security/POLICY_AS_CODE.md` |
| Drift daemon (preview) | `keeper-manifest drift-watch`, `KEEPER_MANIFEST_PREVIEW=drift-watch` | `docs/families/DRIFT_WATCH.md` |
| HCL round-trip | `keeper-manifest validate --as-hcl`, `keeper-manifest export-hcl` | Extra `[hcl]` (`python-hcl2`) |

---

## 10. Raw CLI coverage report (auto-generated)

The table below is extracted by `scripts/coverage/commander_coverage.py` from
`.internal/capability-snapshot.json` and `commander_cli.py`. It tracks **subprocess
CLI calls only** — in-process API paths (`pam project import/extend`,
`MSPAddCommand`, `KSMCommand`, `RecordAddCommand`, `record_management.*`,
`api.query_enterprise`) are not counted in these numbers.

**24.5% subprocess CLI coverage (13 of 53 registered Commander commands).**
The "not covered" denominator is large because the capability snapshot includes
mirrored surface (automator, scim, trash, enterprise-node/role/team/user,
etc.) that Keeper Manifest deliberately does not route through. In-process paths cover
the remaining operational surface; see sections 1–4 above for the full picture.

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
| `msp-add` | yes (in-process) | apply | Generator marks no — uses in-process `MSPAddCommand` |
| `msp-update` | yes (in-process) | apply | Generator marks no — uses in-process `MSPUpdateCommand` |
| `msp-remove` | yes (in-process) | apply | Generator marks no — uses in-process `MSPRemoveCommand` |
| `mv` | yes (in-process) | apply | Not in generator `COMMAND_ROOTS` |
| `rmdir` | yes (in-process) | apply | Not in generator `COMMAND_ROOTS` |
| `share-record` | yes (in-process) | apply | Not in generator `COMMAND_ROOTS` |
| `share-folder` | yes (in-process) | apply | Not in generator `COMMAND_ROOTS` |
| `record-update` | no (by design) | — | In-process `RecordEditCommand` used instead |
| `pam project export` | v18-gated | `keeper-manifest export` | Keeper Manifest synthesises via `ls` + `get` on 17.x |
| `automator *`, `scim *`, `trash *` | no | — | Mirrored surface; no Keeper Manifest lifecycle coverage |

To refresh the raw report:

```bash
python3 scripts/coverage/commander_coverage.py > docs/capabilities/COMMANDER_COVERAGE.md
```

Note: that command **overwrites** this document. To regenerate the raw section
only without losing sections 1–9, re-run the generator and append from `## Raw`
or use a dedicated output flag when one is added to the script.
