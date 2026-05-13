# Upstream Gaps Analysis and Commander Release Wiring Plans

Date: 2026-05-16

Scope note: the local Commander worktree is not checked out to `release`, so all Commander evidence below references the git object `origin/release:<path>:<line>`. Keeper Manifest references are from `/Users/martin/Downloads/Cursor tests/keeper-manifest-staging`.

## Executive Summary

| Area | Can close now? | Decision |
| --- | --- | --- |
| `keeper-pam-extended.v1.rotation_schedules` | Partial only | Commander has per-record schedule args, not named schedule CRUD. Keep gap unless semantics change to per-record fanout. |
| Discovery rule UPDATE/DELETE | Yes, with schema field | Add optional `discovery_rules[].rule_id`; require it for UPDATE/DELETE; call Commander update/remove by `rule_id`. |
| `pamRemoteBrowser.url` post-create mutation | No | Release has readback normalization paths but no new RBI edit command for URL mutation. |
| `keeper-drive.v1` readback | No | `origin/release` has no Keeper Drive module/list API; current provider remains create-only/offline diff. |
| `keeper-enterprise.v1` enforcement readback | Yes-ish | Commander can expose role enforcements via `enterprise-info`; Keeper Manifest normalizer currently discards them. Close by lifting role-level enforcements into top-level manifest rows. |
| `keeper-epm.v1` plan guard | Guard is correct but misplaced for final design | Current CLI guard prevents live writes. It should eventually move into provider capability checks and allow proven `epm_policy` subsets. |
| `keeper-enterprise-api-key.v1` | Yes | New family can be wired with CREATE(generate), DELETE(revoke), and readback(list), with no secret token persistence. |
| Biometric auth | Post-v0.1.0 | Workstation login UX, not declarative/headless IaC auth. |
| KSM app-sharing hardening | Affects apply semantics | Existing Keeper Manifest calls hit hardened Commander paths. Update claims/tests so permission propagation is not over-promised. |

## Part 1: Existing Capability Gaps

### 1. `rotation_schedules` in `keeper-pam-extended.v1`

Evidence:

- Keeper Manifest declares named schedules as `name`, `uid_ref`, `cron_expr`, `resource_uid_refs`, and `notify_emails`: `keeper_manifest/core/models_pam_extended.py:50`, `keeper_manifest/core/models_pam_extended.py:53`, `keeper_manifest/core/models_pam_extended.py:56`, `keeper_manifest/core/models_pam_extended.py:57`.
- The JSON schema describes `rotation_schedules` as an upstream gap and says named schedule API is absent: `keeper_manifest/core/schemas/pam-extended/keeper-pam-extended.v1.schema.json:5`, `keeper_manifest/core/schemas/pam-extended/keeper-pam-extended.v1.schema.json:10`.
- Apply fail-fast is explicit before any live state is touched: `keeper_manifest/providers/_commander_mixins/rotation.py:167`, `keeper_manifest/providers/_commander_mixins/rotation.py:175`, `keeper_manifest/providers/_commander_mixins/rotation.py:184`.
- The helper still has a cron extractor, but `_pam_extended_command_spec` raises for rotation schedule rows: `keeper_manifest/providers/_commander/pam_extended.py:126`, `keeper_manifest/providers/_commander/pam_extended.py:235`, `keeper_manifest/providers/_commander/pam_extended.py:242`.
- Commander release `PAMCreateRecordRotationCommand` supports per-record/per-folder schedule inputs: `origin/release:keepercommander/commands/discoveryrotation.py:269`, `origin/release:keepercommander/commands/discoveryrotation.py:272`, `origin/release:keepercommander/commands/discoveryrotation.py:274`, `origin/release:keepercommander/commands/discoveryrotation.py:283`, `origin/release:keepercommander/commands/discoveryrotation.py:287`, `origin/release:keepercommander/commands/discoveryrotation.py:290`, `origin/release:keepercommander/commands/discoveryrotation.py:292`.
- Commander serializes the chosen per-record schedule into `RouterRecordRotationRequest.schedule`: `origin/release:keepercommander/commands/discoveryrotation.py:545`, `origin/release:keepercommander/commands/discoveryrotation.py:623`, `origin/release:keepercommander/commands/discoveryrotation.py:630`.

Analysis:

Commander release has a schedule parameter: `schedule_json_data`, `schedule_cron_data`, `on_demand`, and `schedule_config`. That is enough for `rotation-policy.v1` style per-record wiring, and Keeper Manifest already routes that through `apply_rotation_plan`: `keeper_manifest/providers/_commander_mixins/rotation.py:43`, `keeper_manifest/providers/_commander_mixins/rotation.py:76`, `keeper_manifest/providers/_commander_mixins/rotation.py:91`, `keeper_manifest/providers/_commander_mixins/rotation.py:123`.

It is not enough to faithfully implement `keeper-pam-extended.v1.rotation_schedules` as currently modeled. The manifest object is named, has its own `uid_ref`, targets multiple resources, and carries `notify_emails`; Commander release only edits rotation on records/folders. There is no list/create/update/delete API for a named schedule object.

Verdict: do not close the gap under the current schema. A partial close is possible only by changing semantics:

```yaml
rotation_schedules:
  - uid_ref: nightly-linux
    name: Nightly Linux
    cron_expr: "0 2 * * *"
    resource_uid_refs:
      - pam:resources:linux-root
```

would fan out to:

```python
PAMCreateRecordRotationCommand().execute(
    params,
    record_name="<resolved-record-uid>",
    schedule_cron_data=["0 2 * * *"],
    config="<resolved-config-uid>",
    resource="<resolved-resource-uid>",
    enable=True,
    force=True,
)
```

But then `name`, schedule `uid_ref`, and `notify_emails` become metadata only, DELETE has no clean meaning, and multi-resource setup needs config/resource/admin disambiguation currently absent from `PamExtendedRotationSchedule`.

### 2. Discovery Rule UPDATE Gap

Evidence:

- Current Keeper Manifest discovery rule model has no `rule_id`: `keeper_manifest/core/models_pam_extended.py:60`, `keeper_manifest/core/models_pam_extended.py:77`, `keeper_manifest/core/models_pam_extended.py:86`.
- The JSON schema also has no `rule_id` field: `keeper_manifest/core/schemas/pam-extended/keeper-pam-extended.v1.schema.json:176`, `keeper_manifest/core/schemas/pam-extended/keeper-pam-extended.v1.schema.json:187`, `keeper_manifest/core/schemas/pam-extended/keeper-pam-extended.v1.schema.json:218`, `keeper_manifest/core/schemas/pam-extended/keeper-pam-extended.v1.schema.json:232`.
- Current Keeper Manifest command spec incorrectly treats DELETE as `--name` and maps CREATE/UPDATE to add: `keeper_manifest/providers/_commander/pam_extended.py:264`, `keeper_manifest/providers/_commander/pam_extended.py:269`, `keeper_manifest/providers/_commander/pam_extended.py:274`, `keeper_manifest/providers/_commander/pam_extended.py:284`, `keeper_manifest/providers/_commander/pam_extended.py:297`.
- Commander release update requires `--rule-id`: `origin/release:keepercommander/commands/discover/rule_update.py:10`, `origin/release:keepercommander/commands/discover/rule_update.py:14`, `origin/release:keepercommander/commands/discover/rule_update.py:43`, `origin/release:keepercommander/commands/discover/rule_update.py:46`.
- Commander release remove also requires `--rule-id`: `origin/release:keepercommander/commands/discover/rule_remove.py:9`, `origin/release:keepercommander/commands/discover/rule_remove.py:13`, `origin/release:keepercommander/commands/discover/rule_remove.py:31`, `origin/release:keepercommander/commands/discover/rule_remove.py:36`.
- Commander release list prints rule IDs but returns a table, not structured JSON: `origin/release:keepercommander/commands/discover/rule_list.py:14`, `origin/release:keepercommander/commands/discover/rule_list.py:28`, `origin/release:keepercommander/commands/discover/rule_list.py:54`, `origin/release:keepercommander/commands/discover/rule_list.py:81`.

Analysis:

This can be closed now if Keeper Manifest treats Commander `rule_id` as an adoption field. It should not replace `uid_ref`; it should be an optional live identifier used only when mutating an existing Commander rule.

Schema change:

```json
{
  "$defs": {
    "discovery_rule": {
      "type": "object",
      "required": [
        "name",
        "uid_ref",
        "scan_network",
        "target_cidr",
        "protocol",
        "credential_uid_ref"
      ],
      "additionalProperties": false,
      "properties": {
        "name": { "$ref": "#/$defs/non_empty_string" },
        "uid_ref": { "$ref": "#/$defs/uid_ref" },
        "rule_id": {
          "$ref": "#/$defs/non_empty_string",
          "description": "Commander discovery rule identifier. Required for UPDATE/DELETE; copy from `pam action discover rule list --gateway <gateway>`."
        },
        "scan_network": {
          "oneOf": [{ "type": "boolean" }, { "$ref": "#/$defs/non_empty_string" }]
        },
        "target_cidr": { "$ref": "#/$defs/non_empty_string" },
        "protocol": { "type": "string", "enum": ["ssh", "rdp", "database"] },
        "credential_uid_ref": { "$ref": "#/$defs/uid_ref" },
        "gateway_uid_ref": { "$ref": "#/$defs/uid_ref" },
        "config_uid_ref": { "$ref": "#/$defs/uid_ref" },
        "rule_action": { "type": "string", "enum": ["add", "ignore", "prompt"], "default": "add" },
        "priority": { "type": "integer", "minimum": 0, "default": 1 }
      }
    }
  }
}
```

Pydantic change:

```python
class PamExtendedDiscoveryRule(_PamExtendedModel):
    name: NonEmptyString
    uid_ref: UidRef
    rule_id: NonEmptyString | None = None
    scan_network: NonEmptyString | bool
    target_cidr: NonEmptyString
    protocol: Literal["ssh", "rdp", "database"]
    credential_uid_ref: UidRef
    gateway_uid_ref: UidRef | None = None
    config_uid_ref: UidRef | None = None
    rule_action: Literal["add", "ignore", "prompt"] = "add"
    priority: Annotated[int, Field(ge=0)] = 1
```

Apply outline:

```python
if change.resource_type == _PAM_EXTENDED_DISCOVERY_RULE:
    rule_id = _pam_extended_payload_value(change, "rule_id")

    if change.kind is ChangeKind.CREATE:
        return (_DR_MODULE, "PAMGatewayActionDiscoverRuleAddCommand", add_kwargs, add_argv)

    if change.kind in {ChangeKind.UPDATE, ChangeKind.DELETE} and not rule_id:
        raise CapabilityError(
            reason="Discovery rule UPDATE/DELETE requires discovery_rules[].rule_id",
            next_action=(
                "run `pam action discover rule list --gateway <gateway>` and copy "
                "the Rule ID into the manifest"
            ),
        )

    if change.kind is ChangeKind.UPDATE:
        return (
            _DR_MODULE,
            "PAMGatewayActionDiscoverRuleUpdateCommand",
            {
                "gateway": gateway,
                "rule_id": str(rule_id),
                "rule_action": rule_action,
                "priority": priority,
                "statement": statement,
                "ignore_case": False,
                "shared_folder_uid": None,
            },
            ["pam", "action", "discover", "rule", "update", "--gateway", gateway, "--rule-id", str(rule_id)],
        )

    if change.kind is ChangeKind.DELETE:
        return (
            _DR_MODULE,
            "PAMGatewayActionDiscoverRuleRemoveCommand",
            {"gateway": gateway, "rule_id": str(rule_id)},
            ["pam", "action", "discover", "rule", "remove", "--gateway", gateway, "--rule-id", str(rule_id)],
        )
```

Important release constraint: Commander release update has no `--name` parameter. `name` remains Keeper Manifest metadata; rename is not supported through this Commander surface.

### 3. `pamRemoteBrowser.url` Post-Create Mutation

Evidence:

- Requested release check found no changed Commander files matching `rbi`: `git show origin/release -- keepercommander/ --name-only | grep rbi` returned no matches.
- Keeper Manifest has readback normalization for Commander `rbiUrl` into manifest `url`: `keeper_manifest/providers/_commander_cli_helpers.py:321`, `keeper_manifest/providers/_commander_cli_helpers.py:332`, `keeper_manifest/providers/_commander_cli_helpers.py:412`.
- Keeper Manifest also maps Commander typed RBI settings and DAG `allowedSettings` back into manifest `pam_settings`: `keeper_manifest/providers/_commander_cli_helpers.py:339`, `keeper_manifest/providers/_commander_cli_helpers.py:373`, `keeper_manifest/providers/_commander_mixins/pam_core.py:475`, `keeper_manifest/providers/_commander_mixins/pam_core.py:522`.
- The provider comments identify `pam rbi edit --remote-browser-isolation` as a toggle path, not URL mutation: `keeper_manifest/providers/_commander_mixins/pam_core.py:478`.

Analysis:

The release branch gives no new RBI URL mutation surface. Existing Keeper Manifest code can normalize `url` after `keeper get` exposes `rbiUrl`, and it can enrich DAG-based toggles, but it cannot mutate a remote browser target URL after creation through a new Commander release command.

Verdict: do not mark closed. Keep post-create URL mutation as a gap unless Commander exposes a structured edit command for the `rbiUrl` typed field or a documented `pam rbi edit --url` equivalent.

### 4. `keeper-drive.v1` Readback

Evidence:

- `origin/release` has no `keepercommander/keeper_drive` files: `git ls-tree -r --name-only origin/release keepercommander | grep -i "keeper_drive\\|drive"` returned no matches.
- The broad release grep for folder/drive list surfaces only generic vault folder/report/import helpers, not a Keeper Drive live-state API.
- Keeper Manifest diff is explicitly offline and rejects live snapshots: `keeper_manifest/core/keeper_drive_diff.py:1`, `keeper_manifest/core/keeper_drive_diff.py:12`, `keeper_manifest/core/keeper_drive_diff.py:20`, `keeper_manifest/core/keeper_drive_diff.py:21`.
- Provider scope is documented as folder CREATE only, file placeholder only, share not wired, and no UPDATE/DELETE because live readback is absent: `keeper_manifest/providers/_commander_mixins/keeper_drive.py:6`, `keeper_manifest/providers/_commander_mixins/keeper_drive.py:7`, `keeper_manifest/providers/_commander_mixins/keeper_drive.py:8`, `keeper_manifest/providers/_commander_mixins/keeper_drive.py:11`, `keeper_manifest/providers/_commander_mixins/keeper_drive.py:13`.
- The provider attempts to import `keepercommander.keeper_drive`, which is not present on `origin/release`: `keeper_manifest/providers/_commander_mixins/keeper_drive.py:55`.

Analysis:

There is no release-branch folder listing API that can close `keeper-drive.v1` readback. Generic vault folder listing is not sufficient because Keeper Drive needs Drive-specific folders/files/shares and stable UID mapping.

Verdict: leave as offline/create-only. Before closing, Commander needs a read/list surface equivalent to:

```python
list_drive_folders(params) -> list[{"uid": "...", "name": "...", "parent_uid": "..."}]
list_drive_files(params) -> list[{"uid": "...", "name": "...", "folder_uid": "...", "content_hash": "..."}]
list_drive_shares(params) -> list[{"object_uid": "...", "principal": "...", "permissions": {...}}]
```

### 5. `keeper-enterprise.v1` Enforcement Readback

Evidence:

- Commander release role command accepts enforcement writes: `origin/release:keepercommander/commands/enterprise.py:201`, `origin/release:keepercommander/commands/enterprise.py:2154`, `origin/release:keepercommander/commands/enterprise.py:2391`, `origin/release:keepercommander/commands/enterprise.py:2398`, `origin/release:keepercommander/commands/enterprise.py:2412`.
- Commander release copies role enforcements when cloning roles: `origin/release:keepercommander/commands/enterprise.py:2606`, `origin/release:keepercommander/commands/enterprise.py:2615`, `origin/release:keepercommander/commands/enterprise.py:2617`.
- Commander release includes `ret["enforcements"]` in role detail output when `params.enterprise["role_enforcements"]` is present: `origin/release:keepercommander/commands/enterprise.py:2817`, `origin/release:keepercommander/commands/enterprise.py:2820`, `origin/release:keepercommander/commands/enterprise.py:2821`.
- Keeper Manifest normalizes enterprise rows but always returns top-level `enforcements: []`: `keeper_manifest/providers/_commander/enterprise.py:24`, `keeper_manifest/providers/_commander/enterprise.py:164`, `keeper_manifest/providers/_commander/enterprise.py:170`.
- Keeper Manifest applies role enforcements with `EnterpriseRoleCommand(..., enforcements=...)`: `keeper_manifest/providers/_commander_mixins/enterprise.py:1194`, `keeper_manifest/providers/_commander_mixins/enterprise.py:1201`, `keeper_manifest/providers/_commander_mixins/enterprise.py:1221`, `keeper_manifest/providers/_commander_mixins/enterprise.py:1223`, `keeper_manifest/providers/_commander_mixins/enterprise.py:1227`.
- Shared enforcement helper uses the same Commander command: `keeper_manifest/providers/_commander_mixins/enterprise.py:1527`, `keeper_manifest/providers/_commander_mixins/enterprise.py:1533`, `keeper_manifest/providers/_commander_mixins/enterprise.py:1546`, `keeper_manifest/providers/_commander_mixins/enterprise.py:1549`.

Analysis:

This gap can likely be closed now. Commander release already has role enforcement data in memory and can emit it from role detail paths. Keeper Manifest's current normalizer throws that information away by returning `enforcements: []`.

Recommended design:

- Extend the Commander enterprise discovery path to request role details or consume role rows that contain `enforcements`.
- Normalize each role enforcement into Keeper Manifest's existing top-level `enforcements` block, keyed by role ref plus enforcement key.
- Preserve Commander normalization rules for boolean/long/json/record_types instead of stringifying everything.

Sketch:

```python
def _enterprise_manifest_from_commander_rows(..., roles: list[dict[str, Any]], ...):
    role_uid_by_id = {}
    out_enforcements = []

    for row in roles:
        uid_ref = _enterprise_uid_ref("role", row.get("role_id") or row.get("id") or row.get("uid"))
        role_uid_by_id[str(row.get("role_id") or row.get("id") or "")] = uid_ref

        enf = row.get("enforcements") or {}
        if isinstance(enf, Mapping):
            for key, value in enf.items():
                out_enforcements.append(
                    {
                        "uid_ref": _enterprise_uid_ref("enforcement", f"{uid_ref}.{key}"),
                        "role_uid_ref": _enterprise_ref("roles", uid_ref),
                        "key": str(key),
                        "value": value,
                    }
                )

    return {
        "schema": "keeper-enterprise.v1",
        "nodes": out_nodes,
        "users": out_users,
        "roles": out_roles,
        "teams": out_teams,
        "enforcements": out_enforcements,
        "aliases": [],
    }
```

Risk: `enterprise-info` list rows may not include role details by default. If so, discovery must call the role detail helper per role or use `params.enterprise["role_enforcements"]` directly after `api.query_enterprise`.

### 6. `keeper-epm.v1` Plan Guard

Evidence:

- CLI plan computes offline EPM diff, then blocks non-mock provider: `keeper_manifest/cli/main.py:958`, `keeper_manifest/cli/main.py:965`, `keeper_manifest/cli/main.py:966`, `keeper_manifest/cli/main.py:971`.
- CLI apply order blocks `keeper-epm.v1` unconditionally before provider dispatch: `keeper_manifest/cli/main.py:1792`, `keeper_manifest/cli/main.py:1793`, `keeper_manifest/cli/main.py:1798`.
- Public apply dispatch contains `epm_policy`, not `epm`: `keeper_manifest/cli/main.py:724`, `keeper_manifest/cli/main.py:738`, `keeper_manifest/cli/main.py:768`, `keeper_manifest/cli/main.py:782`.
- Provider-level `apply_plan` can route either `keeper-epm.v1` or `epm-policy.v1` to `apply_epm_policy_plan`, but CLI blocks `keeper-epm.v1` earlier: `keeper_manifest/providers/_commander_mixins/pam_core.py:942`, `keeper_manifest/providers/_commander_mixins/pam_core.py:945`.
- `apply_epm_policy_plan` only executes `epm_policy` and `epm_policy_rule`; all other EPM resource types are noops: `keeper_manifest/providers/_commander_mixins/workflow_epm.py:817`, `keeper_manifest/providers/_commander_mixins/workflow_epm.py:830`, `keeper_manifest/providers/_commander_mixins/workflow_epm.py:840`, `keeper_manifest/providers/_commander_mixins/workflow_epm.py:858`, `keeper_manifest/providers/_commander_mixins/workflow_epm.py:876`.

Analysis:

The guard checks manifest family plus provider mode. It does not inspect tenant/PEDM capability or split supported versus unsupported resource types.

The guard is in the right place for v0.1.0 safety: public CLI cannot accidentally write unproven PEDM tenant state. It is not the right final place because the provider already has a narrower `epm_policy` apply surface. Once live proof exists, move the decision into provider capability checks and let `keeper-epm.v1` produce mixed outcomes:

- `epm_policy` / `epm_policy_rule`: apply if Commander `PedmPolicyAddCommand`, `PedmPolicyEditCommand`, and `PedmPolicyDeleteCommand` are present.
- `watchlists`, `approvers`, `audit_config`, and other unproven resources: emit `CONFLICT` with next action.
- Plan should not block the entire family just because one block is unsupported.

## Part 2: Commander Release New Features - Wiring Plans

### `keeper-enterprise-api-key.v1`

Commander facts:

- Command group is `public-api-key`, with `list`, `generate`, and `revoke`: `origin/release:keepercommander/commands/enterprise_api_keys.py:125`, `origin/release:keepercommander/commands/enterprise_api_keys.py:133`, `origin/release:keepercommander/commands/enterprise_api_keys.py:136`.
- Generate requires `--name` and `--roles`; `--expires` supports `24h`, `7d`, `30d`, `1y`, and `never`: `origin/release:keepercommander/commands/enterprise_api_keys.py:65`, `origin/release:keepercommander/commands/enterprise_api_keys.py:67`, `origin/release:keepercommander/commands/enterprise_api_keys.py:77`.
- List calls `public_api/list_token` and returns token id, enterprise id, name, status, dates, and roles: `origin/release:keepercommander/commands/enterprise_api_keys.py:180`, `origin/release:keepercommander/commands/enterprise_api_keys.py:187`, `origin/release:keepercommander/commands/enterprise_api_keys.py:191`, `origin/release:keepercommander/commands/enterprise_api_keys.py:217`.
- Generate allows only SIEM, CSPM, and BILLING despite parser help suggesting arbitrary role names/IDs: `origin/release:keepercommander/commands/enterprise_api_keys.py:281`, `origin/release:keepercommander/commands/enterprise_api_keys.py:283`, `origin/release:keepercommander/commands/enterprise_api_keys.py:285`.
- Generate maps action type `1` to READ and `2` to READ_WRITE: `origin/release:keepercommander/commands/enterprise_api_keys.py:297`, `origin/release:keepercommander/commands/enterprise_api_keys.py:300`, `origin/release:keepercommander/commands/enterprise_api_keys.py:302`.
- Generate calls `public_api/generate_token` and returns the secret `token` only at create time: `origin/release:keepercommander/commands/enterprise_api_keys.py:317`, `origin/release:keepercommander/commands/enterprise_api_keys.py:319`, `origin/release:keepercommander/commands/enterprise_api_keys.py:326`, `origin/release:keepercommander/commands/enterprise_api_keys.py:328`.
- Revoke accepts numeric `token_id`; automation must pass `force=True`: `origin/release:keepercommander/commands/enterprise_api_keys.py:371`, `origin/release:keepercommander/commands/enterprise_api_keys.py:375`, `origin/release:keepercommander/commands/enterprise_api_keys.py:382`, `origin/release:keepercommander/commands/enterprise_api_keys.py:387`, `origin/release:keepercommander/commands/enterprise_api_keys.py:403`.

#### JSON Schema

Add a new family constant beside existing family constants in `keeper_manifest/core/schema.py:26`, and register it in `SCHEMA_RESOURCE_BY_FAMILY` near `keeper-enterprise.v1`: `keeper_manifest/core/schema.py:146`.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/Keeper-Security/keeper-manifest/schemas/keeper-enterprise-api-key/keeper-enterprise-api-key.v1.schema.json",
  "title": "keeper-enterprise-api-key.v1",
  "description": "Enterprise public API key lifecycle. CREATE generates a key; DELETE revokes it. Secret token material is never stored in desired state.",
  "type": "object",
  "required": ["schema"],
  "additionalProperties": false,
  "properties": {
    "schema": { "type": "string", "const": "keeper-enterprise-api-key.v1" },
    "api_keys": {
      "type": "array",
      "default": [],
      "items": { "$ref": "#/$defs/api_key" }
    }
  },
  "$defs": {
    "api_key": {
      "type": "object",
      "required": ["uid_ref", "name", "roles"],
      "additionalProperties": false,
      "properties": {
        "uid_ref": { "$ref": "#/$defs/uid_ref" },
        "keeper_uid": {
          "$ref": "#/$defs/non_empty_string",
          "description": "Commander enterprisePublicApiTokenId for adopted keys; used for DELETE."
        },
        "name": { "$ref": "#/$defs/non_empty_string" },
        "roles": {
          "type": "array",
          "minItems": 1,
          "items": { "$ref": "#/$defs/role" }
        },
        "expires": {
          "type": "string",
          "enum": ["24h", "7d", "30d", "1y", "never"],
          "default": "never"
        },
        "external": {
          "type": "boolean",
          "default": false,
          "description": "If true, discover/adopt only; do not revoke on allow_delete."
        }
      }
    },
    "role": {
      "type": "object",
      "required": ["name", "action"],
      "additionalProperties": false,
      "properties": {
        "name": { "type": "string", "enum": ["SIEM", "CSPM", "BILLING"] },
        "action": { "type": "string", "enum": ["read", "read_write"], "default": "read" }
      }
    },
    "uid_ref": {
      "type": "string",
      "minLength": 1,
      "pattern": "^[A-Za-z0-9_.:-]+$"
    },
    "non_empty_string": { "type": "string", "minLength": 1 }
  }
}
```

#### Pydantic Model

Register the model in the manifest loader path that currently populates `PlanLoadBundle`: `keeper_manifest/cli/main.py:544`, `keeper_manifest/cli/main.py:562`, `keeper_manifest/cli/main.py:610`, `keeper_manifest/cli/main.py:664`.

```python
ENTERPRISE_API_KEY_FAMILY = "keeper-enterprise-api-key.v1"


class EnterpriseApiKeyRole(BaseModel):
    name: Literal["SIEM", "CSPM", "BILLING"]
    action: Literal["read", "read_write"] = "read"

    def commander_spec(self) -> str:
        action_id = 1 if self.action == "read" else 2
        return f"{self.name}:{action_id}"


class EnterpriseApiKey(_EnterpriseApiKeyModel):
    uid_ref: UidRef
    keeper_uid: NonEmptyString | None = None
    name: NonEmptyString
    roles: list[EnterpriseApiKeyRole] = Field(min_length=1)
    expires: Literal["24h", "7d", "30d", "1y", "never"] = "never"
    external: bool = False


class EnterpriseApiKeyManifestV1(_EnterpriseApiKeyModel):
    enterprise_api_key_schema: Literal["keeper-enterprise-api-key.v1"] = Field(
        default=ENTERPRISE_API_KEY_FAMILY,
        alias="schema",
    )
    api_keys: list[EnterpriseApiKey] = Field(default_factory=list)

    @model_validator(mode="after")
    def _uid_refs_unique(self) -> "EnterpriseApiKeyManifestV1":
        duplicates = _duplicates(key.uid_ref for key in self.api_keys)
        if duplicates:
            raise ValueError(f"duplicate api_keys uid_ref(s): {', '.join(duplicates)}")
        return self
```

#### Diff Logic

CREATE is generate. DELETE is revoke. UPDATE should be a conflict because public API keys cannot be mutated in place by the release command; replacing a key should be modeled as DELETE plus CREATE with a new `uid_ref` or explicit replacement workflow.

```python
def compute_enterprise_api_key_diff(
    manifest: EnterpriseApiKeyManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
) -> list[Change]:
    name = manifest_name or "keeper-enterprise-api-key"
    live_rows = [dict(row) for row in (live or {}).get("api_keys", [])]
    live_by_name = {str(row.get("name") or ""): row for row in live_rows}
    desired_by_name = {str(row.name): row for row in manifest.api_keys}
    changes: list[Change] = []

    for desired in manifest.api_keys:
        row = live_by_name.get(str(desired.name))
        after = desired.model_dump(mode="python", exclude_none=True)
        if row is None:
            changes.append(Change(
                kind=ChangeKind.CREATE,
                uid_ref=desired.uid_ref,
                resource_type="enterprise_api_key",
                title=desired.name,
                before={},
                after=after,
                manifest_name=name,
            ))
            continue

        before = _live_api_key_to_manifest_shape(row)
        token_id = str(row.get("token_id") or row.get("keeper_uid") or "")
        if _role_set(before.get("roles")) != _role_set(after.get("roles")):
            changes.append(Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=desired.uid_ref,
                keeper_uid=token_id,
                resource_type="enterprise_api_key",
                title=desired.name,
                before=before,
                after=after,
                reason="enterprise API key roles are immutable; revoke and generate a replacement",
                manifest_name=name,
            ))
            continue

        # Expiry readback is absolute timestamp/date while desired is relative.
        # Use expires only for CREATE; do not churn an existing key.

    if allow_delete:
        for live_name, row in live_by_name.items():
            if live_name not in desired_by_name:
                token_id = str(row.get("token_id") or "")
                changes.append(Change(
                    kind=ChangeKind.DELETE,
                    uid_ref=f"public-api-key.{token_id}",
                    keeper_uid=token_id,
                    resource_type="enterprise_api_key",
                    title=live_name,
                    before=_live_api_key_to_manifest_shape(row),
                    after={},
                    manifest_name=name,
                ))

    return changes
```

Note on `expires`: Commander list returns absolute `expiration_date` (`Never` or formatted timestamp), while desired state uses relative values (`24h`, `7d`, `30d`, `1y`). Treat `expires` as create-only unless the generated token metadata is recorded separately. Do not re-generate keys just because the relative option cannot be reconstructed.

#### Apply Method

Wire a provider mixin and add it to CLI apply dispatch next to enterprise. Existing apply dispatch pattern is in `keeper_manifest/cli/main.py:724`, `keeper_manifest/cli/main.py:768`.

Commander class names are `ApiKeyListCommand`, `ApiKeyGenerateCommand`, and `ApiKeyRevokeCommand` in `enterprise_api_keys.py`, despite the task shorthand naming them `EnterpriseApiKey*Command`.

```python
class _EnterpriseApiKeyMixin:
    def discover_enterprise_api_keys(self) -> dict[str, Any]:
        try:
            from keepercommander.commands.enterprise_api_keys import ApiKeyListCommand
        except (ImportError, AttributeError) as exc:
            raise CapabilityError(
                reason=f"Commander enterprise API key list is unavailable: {exc}",
                next_action="upgrade keepercommander to origin/release or newer",
            ) from exc

        params = self._get_keeper_params()
        raw = ApiKeyListCommand().execute(params, format="json")
        rows = json.loads(raw) if isinstance(raw, str) and raw.strip() else raw
        return {"api_keys": _normalize_api_key_rows(rows)}

    def apply_enterprise_api_key_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        from keepercommander.commands.enterprise_api_keys import (
            ApiKeyGenerateCommand,
            ApiKeyRevokeCommand,
        )

        outcomes: list[ApplyOutcome] = []
        for change in plan.ordered():
            payload = change.after or {}

            if change.kind is ChangeKind.CREATE:
                roles = ",".join(
                    _role_to_commander_spec(role)
                    for role in payload.get("roles", [])
                )
                kwargs = {
                    "name": payload["name"],
                    "roles": roles,
                    "expires": payload.get("expires") or "never",
                    "format": "json",
                }
                if dry_run:
                    outcomes.append(_dry_run(change, "create", kwargs))
                    continue

                raw = ApiKeyGenerateCommand().execute(self._get_keeper_params(), **kwargs)
                result = json.loads(raw) if isinstance(raw, str) else {}
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=str(result.get("token_id") or ""),
                    action="create",
                    details={
                        "name": payload["name"],
                        "token_id": result.get("token_id"),
                        "token": "***REDACTED***",
                        "token_generated": bool(result.get("token")),
                    },
                ))
                continue

            if change.kind is ChangeKind.DELETE:
                token_id = change.keeper_uid or (change.before or {}).get("keeper_uid")
                if not token_id:
                    raise CapabilityError(
                        reason="enterprise API key delete requires keeper_uid/token_id",
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action="run discover/import and store keeper_uid before deleting",
                    )
                if dry_run:
                    outcomes.append(_dry_run(change, "delete", {"token_id": token_id}))
                    continue

                ApiKeyRevokeCommand().execute(
                    self._get_keeper_params(),
                    token_id=str(token_id),
                    force=True,
                )
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=str(token_id),
                    action="delete",
                    details={"token_id": str(token_id)},
                ))
                continue

            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="conflict",
                    details={"reason": change.reason or "blocked"},
                ))

        return outcomes
```

Security rule: never write the generated raw `token` into manifest state, audit logs, or `ApplyOutcome.details` except as a redacted marker. The Commander command prints/returns token material at creation: `origin/release:keepercommander/commands/enterprise_api_keys.py:328`, `origin/release:keepercommander/commands/enterprise_api_keys.py:352`.

#### Tests Needed

- Schema accepts valid SIEM/CSPM/BILLING roles and rejects invalid role names/actions.
- Pydantic rejects duplicate `api_keys[].uid_ref`.
- Diff emits CREATE when desired name is absent from list output.
- Diff emits no change when desired name/role set matches live row.
- Diff emits CONFLICT when live row exists but role set differs.
- Diff emits DELETE only with `allow_delete=True` and skips/blocks `external: true`.
- Diff does not churn on `expires` because list output is absolute.
- Apply CREATE calls `ApiKeyGenerateCommand.execute(..., format="json")` with roles like `SIEM:1,CSPM:2`.
- Apply CREATE redacts raw token from outcomes and audit serialization.
- Apply DELETE calls `ApiKeyRevokeCommand.execute(..., force=True)`.
- Discover/list parser handles both JSON string and Python row return shapes from `dump_report_data`.
- Capability tests cover Commander versions without `keepercommander.commands.enterprise_api_keys`.

### Biometric Authentication

Evidence:

- Commander biometric auth targets Windows Hello and Touch ID via FIDO2/WebAuthn: `origin/release:keepercommander/biometric/README.md:5`, `origin/release:keepercommander/biometric/README.md:9`, `origin/release:keepercommander/biometric/README.md:10`.
- It requires OS-level setup and platform dependencies: `origin/release:keepercommander/biometric/README.md:20`, `origin/release:keepercommander/biometric/README.md:25`, `origin/release:keepercommander/biometric/README.md:35`, `origin/release:keepercommander/biometric/README.md:42`.
- Registration requires an initial Commander login and device registration: `origin/release:keepercommander/biometric/README.md:56`, `origin/release:keepercommander/biometric/README.md:58`, `origin/release:keepercommander/biometric/README.md:78`, `origin/release:keepercommander/biometric/README.md:80`.
- Login integration auto-detects prior biometric use and falls back to password on failure: `origin/release:keepercommander/loginv3.py:55`, `origin/release:keepercommander/loginv3.py:58`, `origin/release:keepercommander/loginv3.py:80`, `origin/release:keepercommander/loginv3.py:119`, `origin/release:keepercommander/loginv3.py:130`.

Assessment:

This is not appropriate as a `keeper-manifest` v0.1.0 authentication primitive. Keeper Manifest is a deterministic IaC/CI tool; biometric auth is workstation-local, interactive, and depends on OS hardware, prior registration, and trusted-device state. It does not replace KSM-backed headless auth.

Post-v0.1.0 option:

- Document that Keeper Manifest can reuse a Commander session that was established with biometric auth.
- Do not add biometric fields to manifests.
- Do not make CI or `KsmLoginHelper` depend on biometric auth.

### KSM App-Sharing Permission Hardening

Evidence:

- Keeper Manifest creates KSM record shares via `ksm_app_share_add`: `keeper_manifest/providers/_commander_mixins/ksm.py:600`, `keeper_manifest/providers/_commander_mixins/ksm.py:611`, `keeper_manifest/providers/_commander_mixins/ksm.py:1132`, `keeper_manifest/providers/_commander_mixins/ksm.py:1163`.
- It updates and deletes shares via Commander KSM helpers when present: `keeper_manifest/providers/_commander_mixins/ksm.py:256`, `keeper_manifest/providers/_commander_mixins/ksm.py:300`, `keeper_manifest/providers/_commander_mixins/ksm.py:1039`, `keeper_manifest/providers/_commander_mixins/ksm.py:1084`.
- It also calls `KSMCommand.share_app` for best-effort owner delegation after app create: `keeper_manifest/providers/_commander_mixins/ksm.py:876`, `keeper_manifest/providers/_commander_mixins/ksm.py:910`, `keeper_manifest/providers/_commander_mixins/ksm.py:928`, `keeper_manifest/providers/_commander_mixins/ksm.py:930`.
- Commander release dispatches app share and secret share through `KSMCommand.share_app` and `KSMCommand.add_app_share`: `origin/release:keepercommander/commands/ksm.py:223`, `origin/release:keepercommander/commands/ksm.py:241`, `origin/release:keepercommander/commands/ksm.py:251`, `origin/release:keepercommander/commands/ksm.py:265`.
- Commander release hardening filters shared records/folders to those the current user can share/admin before propagating app-user permissions: `origin/release:keepercommander/commands/ksm.py:367`, `origin/release:keepercommander/commands/ksm.py:373`, `origin/release:keepercommander/commands/ksm.py:382`, `origin/release:keepercommander/commands/ksm.py:384`, `origin/release:keepercommander/commands/ksm.py:385`.
- Actual app secret attach still calls `vault/app_share_add`: `origin/release:keepercommander/commands/ksm.py:653`, `origin/release:keepercommander/commands/ksm.py:683`, `origin/release:keepercommander/commands/ksm.py:694`, `origin/release:keepercommander/commands/ksm.py:699`.

Assessment:

Yes, this affects `keeper_manifest/providers/_commander_mixins/ksm.py`, but it does not require a manifest schema change. Keeper Manifest already calls the Commander helper surfaces that now contain the permission hardening.

The behavioral nuance is important: app secret attachment can still succeed, while Commander may skip downstream propagation of app-user access to secrets the current user cannot share/admin. Keeper Manifest outcomes should not claim that all app users gained access to every app secret unless readback proves it.

Recommended Keeper Manifest changes:

- Keep using `KSMCommand.add_app_share` and `KSMCommand.share_app`.
- Adjust outcome detail text for KSM app owner/share operations to say "Commander-managed propagation attempted".
- Add regression tests around the helper call boundary so a successful `add_app_share` does not imply propagated record/share permissions.
- Consider a post-apply verify mode that checks the intended app share exists and separately reports user-propagation gaps.

### Other Commander Release Features

Enterprise node empty name validation is Commander-side hardening. Release skips empty node names before adding nodes: `origin/release:keepercommander/commands/enterprise.py:1025`, `origin/release:keepercommander/commands/enterprise.py:1026`, `origin/release:keepercommander/commands/enterprise.py:1027`. Keeper Manifest already requires non-empty node names through its own model/schema, so no wiring is needed beyond keeping tests aligned.

Enterprise user report is read-only reporting, not declarative state wiring. Commander release defines `user-report` options: `origin/release:keepercommander/commands/enterprise.py:274`, `origin/release:keepercommander/commands/enterprise.py:275`, `origin/release:keepercommander/commands/enterprise.py:277`, and returns tabular/JSON report data: `origin/release:keepercommander/commands/enterprise.py:806`, `origin/release:keepercommander/commands/enterprise.py:810`. It could inform a future `report enterprise-users` command, but it should not become part of `plan/apply`.

Rust PAM WebRTC binding was not present in the `origin/release` git tree scanned here: `git ls-tree -r --name-only origin/release | grep -i "webrtc\\|pam_webrtc\\|rust"` returned no matches. No Keeper Manifest wiring should be planned until the release artifact has importable Python bindings or a documented Commander command surface.
