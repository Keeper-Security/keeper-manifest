# Commander 18.1.9 delta — Keeper Manifest recheck

Date: 2026-11-05. Base tag: `v18.1.6` (`a2c9ef649cbf18566069990a693a2ab259ac02b7`) -> Target tag: `v18.1.9` (commit `ba6c3a944ba359bbd3d8b3b261a30839f926f8ea`). Published pin: `keepercommander==18.1.9`.

This file inventories Keeper Commander 18.1.7 through 18.1.9 release surfaces against Keeper Manifest. It documents concrete schema, model, diff, provider, readback, and runtime probe wiring across the `v18.1.7` (`317e7dc2` / `54b15914`), `v18.1.8` (`5be2743f`), and `v18.1.9` (`ba6c3a94`) releases.

## Summary

| Surface | Commander symbols / verbs | Keeper Manifest owner | Verdict | Action |
|---|---|---|---|---|
| KC-1517 RBI credential supply & clipboard buffer size | `pam rbi edit --allow-supply-user`, `--clipboard-buffer-size`; `PAMRbiEditCommand`; `RBI_CLIPBOARD_BUFFER_SIZES` (`256kb`, `1mb`, `10mb`, `50mb`, `default`) | `pam-environment.v1` (`pamRemoteBrowser`) | WIRED | Added `allow_supply_user` and `clipboard_buffer_size` to `pam-environment.v1.schema.json` and `RbiConnection`. Wired `_RBI_TUNING_CONNECTION_KEYS` and `_build_pam_rbi_edit_argv` in `commander_cli.py`, byte-to-label readback in `_merge_pam_remote_browser_from_get_payload`, diff normalization in `core/diff.py`, and runtime probes `supports_rbi_allow_supply_user()` / `supports_rbi_clipboard_buffer_size()`. |
| KC-1524 RDP drive redirection path | `ConnectionSettingsRDP.drive_redirection_path` (`"none" \| "user" \| "resource"`); `driveRedirectionPath` DAG content | `pam-environment.v1` / `pam-connection-profile.v1` | WIRED | Added `drive_redirection_path` to `connection_base` in `pam-environment.v1.schema.json`, `ConnectionBase` in `core/models.py`, and `RdpConnectionOptions` in `models_connection_profile.py`, plus runtime probe `supports_rdp_drive_redirection_path()`. |
| KC-1491 & KC-1525 PAM project extend folder overrides | `pam project extend --resources-folder`, `--users-folder`; `PAMProjectExtendCommand`; `extend_pam_project` single-subfolder fallback and multi-subfolder `pamUser` lookup | `pam-environment.v1` | WIRED | Wired `--resources-folder` and `--users-folder` across `_parse_pam_project_args`, `PamCoreHandler.apply_pam_bundle`, `CommanderLibraryProvider._apply_pam_project`, and `_run_pam_project_in_process`, gated by `supports_pam_project_extend_folders()`. |
| Universal Secrets Sync (USS) object storage bucket | `pam action uss config add/edit --object-storage-bucket` (`-osb`); `PAMUniversalSyncConfigAddCommand`, `PAMUniversalSyncConfigEditCommand`, `PAMUniversalSyncConfigListCommand`; Docker `pam action uss init` SP key auto-resolution | `keeper-secrets-sync.v1` | WIRED | Added `object_storage_bucket` to `keeper-secrets-sync.v1.schema.json`, `SecretsSyncConfig`, `secrets_sync_diff.py` (`_COMPARED_FIELDS` and `_normalize_live`), and `providers/_commander/uss.py` (`_uss_add_kwargs` and edit kwargs), gated by `supports_uss_object_storage_bucket()`. |
| KC-1489 SaaS rotation config JSON output | `pam action saas config --format json` (`-f json`); `PAMActionSaasConfigCommand` | `keeper-saas-rotation.v1` | WIRED | Wired `format="json"` in `providers/_commander/saas.py` and `workflow_epm_saas.py` (`discover_saas_rotation`) with stdout capture fallback when `PAMActionSaasConfigCommand._list_plugins` prints JSON to stdout and returns `None`, gated by `supports_saas_config_format_json()`. |
| KC-1442 Nested Shared Folder v2-to-v3 record conversion | `nsf-convert --force [--folder <uid>] <records...>`; `NestedShareConvertCommand`; `convert_records_v3` | `keeper-vault.v1` / `keeper-drive.v1` | WIRED | Added `supports_nsf_convert()` probe (gated at >= 18.1.7) and wired `convert_records_to_v3` / `nsf_convert` (always passing `--force` for Service Mode compliance) in `VaultHandler` and `KeeperDriveHandler`. |
| KC-1493 PAM rotation edit initial PAM config binding | `pam rotation edit -c/--config` accepted on initial setup without requiring `--Schedule` or `--on-demand` (`4b0b47a0`) | `rotation-policy.v1` | UNBLOCKED | Simplifies initial rotation configuration binding on newly imported PAM resources when schedule flags are omitted. |
| KC-1494 PAM gateway new token output | `pam gateway new` prints one-time initialization token cleanly after configuration summary (`79161797`) | `pam-environment.v1` / gateway bootstrap | IMPROVED | Preserves clean one-time gateway token extraction in operator and bootstrap workflows. |

## Feature & Surface Analysis

### 1. KC-1517: RBI `--allow-supply-user` & `--clipboard-buffer-size` (`133e84a3`)
- **Commander Surface:**
  - Added in Commander 18.1.9 (`keepercommander/commands/tunnel_and_connections.py`).
  - `pam rbi edit` (`PAMRbiEditCommand`) adds `--allow-supply-user` (`-asu`, choices `['on', 'off', 'default']`) and `--clipboard-buffer-size` (`-cbs`, choices `['default', '256kb', '1mb', '10mb', '50mb']`).
  - Persisted in the `pamRemoteBrowserSettings` typed field under `connection.allowSupplyUser` (boolean) and `connection.clipboardBufferSize` (integer bytes: `262144`, `1048576`, `10485760`, `52428800`), or deleted when set to `'default'`.
- **Keeper Manifest Mapping:**
  - Added `allow_supply_user` (`bool | "on" | "off" | "default"`) and `clipboard_buffer_size` (`"256kb" | "1mb" | "10mb" | "50mb" | "default"`) to `pam-environment.v1.schema.json` and `RbiConnection` in `src/keeper_manifest/core/models.py`.
  - Added both keys to `_RBI_TUNING_CONNECTION_KEYS` and wired argv generation in `_build_pam_rbi_edit_argv` (`src/keeper_manifest/providers/commander_cli.py`).
  - Extended `_merge_pam_remote_browser_from_get_payload` (`src/keeper_manifest/providers/_commander_cli_helpers.py`) to lift `allowSupplyUser` -> `allow_supply_user` and map integer byte counts (`262144` -> `"256kb"`, `1048576` -> `"1mb"`, `10485760` -> `"10mb"`, `52428800` -> `"50mb"`) back to manifest labels so post-apply `discover`/`plan` reaches `NOOP`.
  - Added runtime probes `supports_rbi_allow_supply_user()` and `supports_rbi_clipboard_buffer_size()` in `src/keeper_manifest/providers/commander_version.py`.

### 2. KC-1524: RDP `drive_redirection_path` (`a9974ca9`)
- **Commander Surface:**
  - Added in Commander 18.1.9 (`keepercommander/commands/pam_import/base.py`).
  - `ConnectionSettingsRDP` adds `drive_redirection_path: Optional[Literal["none", "user", "resource"]] = None` and emits `driveRedirectionPath` into DAG connection content.
- **Keeper Manifest Mapping:**
  - Added `drive_redirection_path` (`enum: ["none", "user", "resource"]`) to `connection_base` in `pam-environment.v1.schema.json`, `ConnectionBase` in `src/keeper_manifest/core/models.py`, and `RdpConnectionOptions` in `src/keeper_manifest/core/domains/pam/models_connection_profile.py`.
  - Added runtime probe `supports_rdp_drive_redirection_path()` in `src/keeper_manifest/providers/commander_version.py`.

### 3. KC-1491 & KC-1525: `pam project extend --resources-folder` / `--users-folder` (`569ab785`, `6ca9a570`, `38dbc0e0`, `dc6333e8`)
- **Commander Surface:**
  - `PAMProjectExtendCommand` (`keepercommander/commands/pam_import/extend.py`) adds `--resources-folder` and `--users-folder` options and forwards `resources_folder` and `users_folder` to `extend_pam_project`.
  - `KC-1525` (`keepercommander/commands/pam_import/pam_Airflow_DAG_import.py`) auto-detects a single child folder beneath the project root as `resources` when standard `resources`/`users` folders are absent and searches all subfolders for existing `pamUser` records.
- **Keeper Manifest Mapping:**
  - Extended `_parse_pam_project_args` (`src/keeper_manifest/providers/_commander_cli_helpers.py`) to parse `--resources-folder` and `--users-folder`.
  - Updated `PamCoreHandler.apply_pam_bundle` (`src/keeper_manifest/providers/_commander_handlers/pam_core.py`), `CommanderLibraryProvider._apply_pam_project` (`src/keeper_manifest/providers/commander_library_provider.py`), and `_run_pam_project_in_process` (`src/keeper_manifest/providers/_commander_mixins/transport.py`) to forward `resources_folder` and `users_folder` when supported.
  - Added runtime probe `supports_pam_project_extend_folders()` in `src/keeper_manifest/providers/commander_version.py`.

### 4. Universal Secrets Sync (USS) `--object-storage-bucket` (`406c6bf9`, `768a628a`)
- **Commander Surface:**
  - `PAMUniversalSyncConfigAddCommand` and `PAMUniversalSyncConfigEditCommand` (`keepercommander/commands/universalsecretsync.py`) add `--object-storage-bucket` (`-osb`) for external object storage bucket overflow when synced secret payloads exceed target store size limits.
  - `PAMUniversalSyncConfigListCommand` includes `object_storage_bucket` in list output (`'N/A'` when unset).
  - `768a628a` (in `v18.1.7`) also improves `pam action uss init` inside Docker containers to auto-resolve the service principal encryption key without requiring `--sp-key-password`.
- **Keeper Manifest Mapping:**
  - Added `object_storage_bucket` to `keeper-secrets-sync.v1.schema.json` and `SecretsSyncConfig` (`src/keeper_manifest/core/domains/pam/models_secrets_sync.py`).
  - Added `object_storage_bucket` to `_COMPARED_FIELDS` and normalized live `"N/A"`/`""` values in `src/keeper_manifest/core/domains/pam/secrets_sync_diff.py`.
  - Updated `_uss_add_kwargs` and edit handling in `src/keeper_manifest/providers/_commander/uss.py` and added runtime probe `supports_uss_object_storage_bucket()`.

### 5. KC-1489: `pam action saas config --format json` (`347ff71d`)
- **Commander Surface:**
  - `PAMActionSaasConfigCommand` (`keepercommander/commands/pam_saas/config.py`) adds `--format` (`-f`, choices `['text', 'json']`, default `'text'`).
  - When `do_list=True` and `format='json'`, `_list_plugins` prints a JSON array of plugin descriptors to `stdout` and returns `None`.
- **Keeper Manifest Mapping:**
  - Added `supports_saas_config_format_json()` in `src/keeper_manifest/providers/commander_version.py`.
  - Updated `src/keeper_manifest/providers/_commander/saas.py` and `discover_saas_rotation` in `src/keeper_manifest/providers/_commander_mixins/workflow_epm_saas.py` to pass `format="json"` when supported and capture `stdout` when `cmd.execute(...)` returns `None`.

### 6. KC-1442: `nsf-convert` (`71222d3e`)
- **Commander Surface:**
  - Added in Commander 18.1.7 (`keepercommander/commands/nested_share_folder/conversion_commands.py` and `conversion_api.py`).
  - `NestedShareConvertCommand` (`nsf-convert`) converts legacy v2 records to v3 records (`type='general'`) in place while preserving record UID and folder linkage, supporting `--folder` (`dest='folder_uid'`) and `-f`/`--force` (required in Commander Service Mode per `verified_command.py`).
- **Keeper Manifest Mapping:**
  - Added `supports_nsf_convert()` in `src/keeper_manifest/providers/commander_version.py` (gated at `>= 18.1.7` + parser check for `--folder` and `--force`).
  - Wired `convert_records_to_v3` / `nsf_convert` on `VaultHandler` (`src/keeper_manifest/providers/_commander_handlers/vault.py`) and `KeeperDriveHandler` (`src/keeper_manifest/providers/_commander_handlers/keeper_drive.py`), always including `--force` and optional `--folder`.

### 7. KC-1493 & KC-1494: Rotation Setup & Gateway Token Output (`4b0b47a0`, `79161797`)
- **Commander Surface:**
  - `KC-1493` (`v18.1.8`): `pam rotation edit` accepts `-c`/`--config` on initial setup without requiring `--Schedule` or `--on-demand`.
  - `KC-1494` (`v18.1.7`): `pam gateway new` prints the one-time gateway token cleanly after the configuration summary.
- **Keeper Manifest Mapping:**
  - Reduces friction when binding PAM configurations to rotation records prior to schedule activation and stabilizes gateway bootstrap token output.

## Blocker & Capability Impact

- **WIRED / RESOLVED:**
  - RBI `allow_supply_user` and `clipboard_buffer_size` post-import tuning and readback (`KC-1517`).
  - RDP `drive_redirection_path` connection setting (`KC-1524`).
  - `pam project extend` explicit `--resources-folder` and `--users-folder` targeting (`KC-1491`, `KC-1525`).
  - Universal Secrets Sync `object_storage_bucket` overflow configuration.
  - Structured JSON discovery for SaaS rotation plugins (`KC-1489`).
  - In-place v2-to-v3 record conversion via `nsf-convert --force` (`KC-1442`).
- **STILL_BLOCKED (Upstream Gap):**
  - Slack/Google Chat approval receipt lifecycle (`slack-approval-gate.v1`).
  - Full standalone JIT policy request/approve/revoke lifecycle (`jit-access.v1`).
  - Standalone NHI and AI agent lifecycle APIs (`nhi-agent.v1`, `ai-agent.v1`).
  - MCP server allowlist/binding enforcement.

## Pin Recommendation

The canonical pin is upgraded to `keepercommander==18.1.9` (`ba6c3a944ba359bbd3d8b3b261a30839f926f8ea`).
