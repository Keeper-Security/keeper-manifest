# Commander dependency pin

> Full compatibility matrix (Python / OS / tenant): [docs/capabilities/COMPATIBILITY.md](COMPATIBILITY.md)
> For the full Commander feature coverage matrix (CRUD per resource, gap table, verb inventory), see [COMMANDER_COVERAGE.md](COMMANDER_COVERAGE.md).

The SDK shells out to the **Keeper Commander** CLI (`keeper`) and imports its
Python module in-process for a handful of commands. This page documents the
exact version we target, the deltas vs older binaries operators still
have on disk, and the subset of Commander capabilities the SDK relies on.

## Target version

| artefact | source | reference |
| Python module (`keepercommander`) | the `keepercommander` pin in `pyproject.toml` | `.commander-pin` records upstream source SHA `91c88da590876f7b75fbfb390ad0cfd762eb464a` (`v18.2.2`); `keeper-manifest doctor` reports installed package version |
| Bundled macOS `keeper` binary at `/Applications/Keeper Commander.app/Contents/Resources/app.asar/node_modules/.../keeper` | local workstation install | some operator workstations still have an older binary installed via the signed DMG |
| Upstream repo | [`Keeper-Security/Commander`](https://github.com/Keeper-Security/Commander) | branch `release` is the canonical source-of-truth for this pin |

The SDK uses the `keeper` binary for subprocess read/list/delete helpers, but **requires
the Python module declared in `pyproject.toml`** for the in-process code paths
(`pam project import`/`extend`, `_write_marker`). `CommanderCliProvider.apply_plan()` reads
`importlib.metadata.version("keepercommander")` and raises `CapabilityError`
before mutating the tenant when the installed wheel is below the supported floor (see
`src/tests/test_commander_cli.py::test_apply_rejects_keepercommander_below_minimum`).
If `pip show keepercommander` reports an unsupported version, `apply` will fail with
that gate even when the `keeper` binary itself is newer.

## Lockstep policy

Keeper Manifest releases track the **Keeper Commander Python module minor line** declared in
`pyproject.toml` (`keepercommander==18.2.2`). Each tagged Keeper Manifest release
expects that Commander patch; mismatched installs risk silent argv drift on PAM
verbs (`pam rotation edit`, `pam workflow create`, project import/extend flags).
Bump procedure: upgrade Commander in a clean venv, run the verification gate plus smoke,
refresh `docs/capabilities/COMMANDER.md` + `examples/deploy/requirements-pinned.txt`, then tag Keeper Manifest.

## Why two versions matter

Three concrete deltas that the SDK has to work around:

1. `record-update` - older Commander binaries do **not** ship a
   `record-update` command. Later binaries add it but the typed-field syntax
   (`-cf label=value`) is unstable across patch releases. The SDK bypasses
   the subcommand entirely: `_write_marker` calls `record_management.
   update_record` through the in-process Python API instead.
2. **`pam project import` / `pam project extend`** - subprocess invocation
   cannot resume a persistent-login session for these two verbs (they
   re-prompt for `User(Email):` mid-run). The SDK routes them through
   `PAMProjectImportCommand.execute(params, ...)` in-process.
3. **`pam gateway list` / `pam config list --format json`** - required
   Commander command surfaces. Older binaries fall back to
   ASCII tables, which the SDK no longer parses. If a downgrade is
   required, re-add `_parse_ascii_table` from git history
   (commit `31a8014^`).

## Version notes

### Commander feature notes

Workflow command support: JSON import methods now accept stringified JSON as filename (not just local file path), enabling cleaner SDK-level integration. Relevant to `keeper-manifest export` pipeline when piping Commander JSON output directly.

2026-04-28 Commander floor note: PAM/Workflow/Rotation fixes. The release includes
gateway lifecycle verbs, KSM app delete/share-update helpers, PAM workflow,
privileged access, tunnel, SaaS rotation surfaces, and project import/extend
JIT writers used by Keeper Manifest.

2026-07-17 upstream package note; rechecked 2026-07-24: CyberArk PAM import
(`pam project cyberark-import`), CNAPP config/queue commands, native
`secrets-manager usage --format json`, GitHub PAM configuration flags
(`pamGitHubConfiguration`), NSF-aware PAM/workflow helpers, Bitwarden
collections import, Slack approval/sync helpers, and `import --no-shortcuts`.
Keeper Manifest wires the GitHub PAM config shape and native KSM usage report
now; the other surfaces remain inventoried until schema/readback design is complete.

18.1.0 (2026-08-13 recheck): tags the prior tree JSON shares, owner-share,
NSF, Azure optional-secret, and service JSON 429 surfaces; `enterprise-info
--users -v --format json` now emits verbose node/team/role objects. Keeper
Manifest pins 18.1.0, keeps support counts unchanged, and accepts both verbose
JSON shapes in enterprise discover. See
[`COMMANDER_18.1.0_DELTA.md`](./COMMANDER_18.1.0_DELTA.md).

18.1.11: pins `keepercommander==18.1.11` (`ff5baded1b53a905c0bbe4e5fcca5bde74436766`). Includes NSF ownership/collision defenses, PAM FILEDATA and Service Mode validation hardening, SSH rotation option-injection prevention, membership/self-share fixes, and federated KSM/login surfaces. See [Commander 18.1.11 Delta](COMMANDER_18.1.11_DELTA.md) for provider impact and integration boundaries.

18.1.12: pins `keepercommander==18.1.12` (`d765a1b4afeb495f3ca03a0283d354b62de22703`), upgrading runtime `protobuf` to `6.33.6` (`>=6.33.5,<7`). Includes PAM config/USS non-clobber (`PM-1096`), `configure_resource` HTTP 500 fix (`KC-1551`), Service Mode command history fix (`KC-1547`), NSF `share-record`/revoke/team refresh fixes, KSM nested shared-folder lookup, and `record-duplicate`/`service-now-app-setup` inventory. See [Commander 18.1.12 Delta](COMMANDER_18.1.12_DELTA.md) for the 26-commit breakdown.

18.2.0: pins `keepercommander==18.2.0` (`f9710f7ccfeadec8821748702b222e289b3a188f`). Includes the `register.py` team-grant `bool("off")` fix (`KC-1529`, PR #2510), `pam project delinea-import`, `pam project update` (`KC-1571`), `pamCloudResource` (`KC-1573..1576`), `--allow-copy`/`--allow-paste`, `--force-remove-share`, 50+ new `pam_settings.connection` keys, MSP cold-session hydration, JSON consistency, share-record owner cache sync, and security hardening fixes. See [Commander 18.2.0 Delta](COMMANDER_18.2.0_DELTA.md).

18.2.1: pins `keepercommander==18.2.1` (`ba269195deda13bb9b5f3eae69e631b59288eb21`). Patch release (93 commits, zero `requirements.txt` changes; vendored `keeper_dag` `1.2.1 -> 1.2.3`, `discovery_common` `1.1.25 -> 1.1.26`). Preserves SCIM token/prefix/unique-groups on `scim edit` (`#2670`), adds `KC-1596` workflow warnings (`#2666`), honors `KEEPER_SSL_CERT_FILE` on PAM graph calls (`#2671`), restricts Service Mode `pam project import/extend/update` to `FILEDATA` (`#2661`, `KC-1592`), adds NSF record history & shared-folder add permission checks (`#2685`, `KC-1397`/`KC-1490`), rejects insecure keyrings (`#2688`), fixes `share-record --dry-run` / `scim push --dry-run`, `apply-membership` duplicate folders (`#2679`), Docker OIDC (`#2678`), Delinea review fixes (`#2689`), Linux biometric warning (`#2681`), `update_schema.py` `public_pem_key`/`private_key_passphrase`, and completes a broad security/logging sweep. See [Commander 18.2.1 Delta](COMMANDER_18.2.1_DELTA.md).

18.2.2: pins `keepercommander==18.2.2` (`91c88da590876f7b75fbfb390ad0cfd762eb464a`). Patch release (26 commits; adds `tomli; python_version < "3.11"` MIT dependency upstream, unused on Python `>=3.11`). In `1.2.0`: includes the Commander `18.2.2` pin, Windows/POSIX boundary hardening, hardened USS `skipped_records` readback diagnostics (`KC-1599`, allowlisted `reason_code`, validated `record_uid` or `"unverified"`/`"invalid"`, no free-form `record_title`/`reason`), compatibility safeguards (redacting/preserving existing `propertyFile` `keyValuePairs`, tolerating `pamProfile` metadata / empty `pamSettings`, and `ssl_verify=None`), declarative `propertyFile` `property_groups` variable-group CRUD (`KC-1599`), and `pam profile` support (`KC-1593`: `--pam-profile` on first config plus UID-only `pam profile link`/`unlink` with live `revision` preconditions, structured `PLS_*` checks, and fresh `TunnelDAG` post-mutation readback). Inherits TLS verification hardening (`KC-1617`, `KC-1618`, `KC-1621`, `KC-1622`, `KC-1623`), `sync_down` revoked shared-folder key cleanup (`KC-1610`), SCIM display-name fallback hardening (`KC-1625`), `O_NOFOLLOW`/`0o600` first-run config creation (`KC-1626`), and NSF `forbid_rsa` EC-key selection (`KC-1608`). Excludes `KC-1624` (`--allow-http`), `KC-1619`/`KC-1585`, `--batch-file`/`KC-1620`/`KC-1616`, `MM-63`, and `property-file get --output`. See [Commander 18.2.2 Delta](COMMANDER_18.2.2_DELTA.md).

18.1.9 (2026-11-05 recheck): pins `keepercommander==18.1.9` (`ba6c3a944ba359bbd3d8b3b261a30839f926f8ea`), wiring KC-1517 RBI `--allow-supply-user` and `--clipboard-buffer-size`, KC-1524 RDP `drive_redirection_path`, KC-1491 `pam project extend --resources-folder` / `--users-folder`, USS `--object-storage-bucket`, KC-1489 `pam action saas config --format json`, and KC-1442 `nsf-convert`. See [`COMMANDER_18.1.9_DELTA.md`](./COMMANDER_18.1.9_DELTA.md).

## Commander Service Mode

Keeper Commander ships Service Mode as the `service-create`,
`service-start`, `service-stop`, and `service-status` commands. It does not use
a `keeper service-mode start` / `stop` command name. The running service exposes
REST API v2 with async command submission, status polling, result retrieval, and
FILEDATA support for file-backed commands such as `pam project import`.

Keeper Manifest has two Service Mode entry points:

1. `--provider service` uses `CommanderServiceProvider` directly for operators
   that standardise on an already-running HTTP Service Mode endpoint.
2. `--provider commander` plus `KEEPER_SERVICE_MODE=1` keeps the existing
   `CommanderCliProvider` semantics but routes `_run_cmd()` execution through
   Service Mode instead of spawning a fresh Commander CLI command.

For the `KEEPER_SERVICE_MODE=1` path, set:

```bash
export KEEPER_SERVICE_MODE=1
export KEEPER_SERVICE_URL='http://localhost:4020'  # default
export KEEPER_SERVICE_API_KEY='<service-api-key>'
```

On first command execution the provider checks `GET /health`. If the endpoint
is already healthy, Keeper Manifest reuses that long-running Commander session. If it is
not reachable and the local `keeper` binary is available, Keeper Manifest runs
`keeper --batch-mode service-start`, waits for `/health`, then submits the Keeper Manifest
command through `POST /api/v2/executecommand-async`. Keeper Manifest does not stop the
service after a command; use `keeper service-stop` when the operator wants to
tear it down. Set `KEEPER_SERVICE_AUTOSTART=0` to require the service to be
started out of band.

`KEEPER_SERVICE_API_KEY` is required before any command is submitted. Service
Mode does not add new Commander capability: unsupported manifest fields remain
the same plan conflicts or `CapabilityError` rows as CLI mode.
Vault record deletes (`keeper-vault.v1`) require an in-process Commander session
and are refused when `KEEPER_SERVICE_MODE=1` is set; unset
`KEEPER_SERVICE_MODE` and re-run `plan` and `apply` with `--provider commander`.

## Capabilities the SDK uses

### Subprocess (via `keeper` binary)

| command | used for | flags |
|---------|----------|-------|
| `ls <folder_uid> --format json` | `discover` listing | `--format json` |
| `get <uid> --format json` | `discover` record fetch | `--format json` |
| `mkdir -uf <path>` | scaffolding the `PAM Environments` tree | user-folder flag |
| `mkdir -sf --manage-users --manage-records --can-edit --can-share <path>` | per-project Resources/Users shared folders | shared-folder flag |
| `secrets-manager share add --app <app> --secret <sf_uid> --editable` | bind scaffolded shared folders to the gateway's KSM app | |
| `pam gateway list --format json` | resolve `mode: reference_existing` gateway UID / KSM app UID | required Commander command surface |
| `pam gateway new/edit/remove` | gateway lifecycle for `mode: create`, rename/node edits, and delete rows | in-process Commander command classes |
| `pam config list --format json` | resolve reference-existing PAM configuration UID | required Commander command surface |
| `enterprise-info -n/-u/-r/-t -v --format json` | `keeper-enterprise.v1` read-only discover plus team/role reports | list output includes nodes, users, roles, and teams; relationship columns are selected with `--columns` |
| `rm --force <uid>` | delete orphaned managed records in `apply --allow-delete` | `--force` skips the interactive confirm |

### In-process (via `keepercommander` Python module)

| class / function | used for |
|------------------|----------|
| `keepercommander.commands.pam_import.edit.PAMProjectImportCommand.execute` | create project scaffold + PAM data in one call |
| `keepercommander.commands.pam_import.extend.PAMProjectExtendCommand.execute` | add resources to an existing configuration |
| `keepercommander.commands.discoveryrotation.PAMCreateGatewayCommand.execute` | create a PAM gateway bound to an existing KSM app |
| `keepercommander.commands.discoveryrotation.PAMEditGatewayCommand.execute` | edit supported gateway metadata |
| `keepercommander.commands.discoveryrotation.PAMGatewayRemoveCommand.execute` | remove a gateway |
| `keepercommander.commands.ksm.KSMCommand.add_new_v5_app` | create a KSM application |
| `keepercommander.commands.ksm.KSMCommand.remove_v5_app` | delete a KSM application |
| `keepercommander.commands.ksm.KSMCommand.update_app_share` | update editable permission for secrets already shared with a KSM app |
| `keepercommander.api.login` (via `deploy_watcher.py` helper) | bootstrap a `KeeperParams` for the provider |
| `keepercommander.record_management.update_record` | write the `keeper_declarative_manager` custom field |
| `keepercommander.vault.KeeperRecord.load` | hydrate typed record for the marker write |
| `keepercommander.vault.TypedField.new_field` | build the custom-field entry |
| `keepercommander.api.query_enterprise` | MSP slice: refresh `params.enterprise` (including `managed_companies[]`) for `CommanderCliProvider.discover_managed_companies()` |

### MSP managed companies (`msp-environment.v1`)

The SDK **does not** shell out to `keeper msp-down` for MSP discover. The
Commander provider calls `api.query_enterprise(params)` in-process (same
data the `msp-info` table is built from) and maps each `managed_companies[]`
row to the manifest diff shape (`name`, `plan`, `seats`, `file_plan`, `addons`,
`mc_enterprise_id`). Operators can still run `keeper msp-down` manually
before `keeper-manifest` if their local `KeeperParams` cache is stale.

| Area | Commander surface | SDK status |
|------|-------------------|------------|
| Discover / `validate --online` | `api.query_enterprise` → enterprise payload | **Supported** on `commander` provider (requires MSP admin login). |
| Plan / diff (live rows) | same discover path | **Supported** when discover succeeds. |
| `apply` (MC create/update/delete) | `msp-add`, `msp-update`, `msp-remove` via `keepercommander.commands.msp.MSPAddCommand` / `MSPUpdateCommand` / `MSPRemoveCommand` | **Supported** in `CommanderCliProvider` - `apply_msp_plan` calls `MSPAddCommand.execute(params, name, plan, seats, file_plan, addon, node)` and returns `mc_enterprise_id`. Requires MSP admin login and tenant `msp_permits`. MSP `import` (marker write) is deferred - see [`MSP_FAMILY_DESIGN.md`](../msp/target-admin-provisioning.md). |

### Post-import connection / RBI tuning field map

This is the Issue #5 / Job D field map. It maps manifest fields to Commander
import support vs. post-import edit hooks. It does **not** claim live support:
`apply_plan()` now has offline-tested wiring that imports or extends the
project, rediscovers records, resolves live Keeper UIDs, and runs mapped
`pam connection edit` / `pam rbi edit` argv via `_run_cmd()`. The committed smoke
harness (`scripts/smoke/`) and [docs/capabilities/LIVE_TEST_RESULTS.md](LIVE_TEST_RESULTS.md) show **pamMachine /
pamDatabase / pamDirectory / pamRemoteBrowser** E2E in sandbox smoke; *per
field* readback still depends on whether Commander returns the value on `get`
or only on the DAG (see P3.1 buckets in the `pamRemoteBrowser` subsection
below). Treat rows without a clean bucket as wiring-only until a focused proof
or unit test names them.

### CAPABILITY_STATUS.md readback buckets (design vocabulary)

Map each manifest field to one bucket (see [`docs/capabilities/CAPABILITY_STATUS.md`](CAPABILITY_STATUS.md) §P3.1):

| Bucket | Meaning |
|--------|---------|
| **import-supported** | `pam project import` / `extend` owns the value; `discover()` returns manifest-shaped fields for diff. |
| **edit-supported-clean** | Post-import `pam connection edit` / `pam rbi edit` persists it **and** `discover()` round-trips into the same manifest path used in `compute_diff` (live proof still required before any gate lift). |
| **edit-supported-dirty** | Edit persists on tenant/DAG surfaces Commander uses, but current `get`/`discover()` does **not** populate the manifest field the planner compares - clean re-plan stays red until readback is extended (RBI isolation/recording rows below, Issue #5). |
| **upstream-gap** | No safe Commander writer in the pinned matrix, or no typed manifest path - schema exists where noted; apply stays preview-gated or conflicted. |

Rows in the table below mix **offline apply-wired** (argv exists) with readback
truth: treat "tuning-supported (offline apply-wired)" **without** a P3.1
bucket assignment as **at best** `edit-supported-dirty` until a proof or
`test_rbi_readback` / smoke names them.

**Issue #5 (2026-04-28):** `scripts/smoke/smoke.py --scenario pamRemoteBrowser`
in sandbox smoke (create -> clean post-apply re-plan ->
destroy). Readback fixes on `main` include: (1) typed field `rbiUrl` coalesced
to manifest `url` in `discover()`; (2) in-process `TunnelDAG` merge in
`CommanderCliProvider._enrich_pam_remote_browser_dag_options()` maps
`allowedSettings.connections` / `sessionRecording` to
`pam_settings.options.remote_browser_isolation` / `graphical_session_recording`
when a `KeeperParams` session and a DAG with `has_graph` are available. If
TunnelDAG is missing or empty, those option fields can still be **dirty** in
`plan` - see P3.1 table below.

Status vocabulary:

- **Import-supported** means the field is rendered into `pam_data` for
  `pam project import` / `pam project extend`, and the generated capability
  mirror shows Commander import surface for that record family.
- **Tuning-supported (offline apply-wired)** means Commander exposes an edit
  flag and the SDK maps the manifest field to argv, resolves live Keeper UIDs
  after rediscovery, and unit-tests `_run_cmd()` execution. Live proof remains
  pending.
- **Unsupported / unknown** means the SDK has no model field, no
  confirmed import key, no edit hook, or no verification path yet.

**`pamRemoteBrowser` - P3.1 bucket (2026-04-28)**

| Manifest path | P3.1 bucket | Readback / notes |
|---------------|-------------|------------------|
| `url` | **import-supported** | Commander `get` exposes `rbiUrl`; `discover()` coalesces to `url` (`_coalesce_pam_remote_browser_url`). No `pam rbi edit` flag for URL changes. |
| `pam_settings.options.remote_browser_isolation` | **edit-supported-clean** when in-process `KeeperParams` + PAM config DAG `has_graph`; else **edit-supported-dirty** | Merged from `TunnelDAG` `allowedSettings.connections` in `_enrich_pam_remote_browser_dag_options` (not from raw `get` tri-state alone). |
| `pam_settings.options.graphical_session_recording` | same split | Merged from `allowedSettings.sessionRecording` in the same hook. |
| `pam_settings.connection.*` (typed `pamRemoteBrowserSettings`) | per-row below | Lifted in `_merge_pam_remote_browser_from_get_payload` where Commander returns the typed object. Live smoke covers `protocol`, URL navigation, copy/paste, and cert-ignore false values; list-shaped Commander flags stay **edit-supported-dirty** until the manifest model is list-native. |

| Field | Manifest path | P3.1 bucket | Current status | Commander command / hook | Caveat |
|-------|---------------|-------------|----------------|---------------------------|--------|
| PAM config binding | `resources[].pam_configuration_uid_ref` | `edit-supported-clean` | Tuning-supported (offline apply-wired) | `pam connection edit --configuration`; `pam rbi edit --configuration` | Provider resolves live Keeper UID after rediscovery; live proof pending. |
| Connections toggle | `resources[].pam_settings.options.connections` | `edit-supported-clean` | Import-supported + tuning-supported (offline apply-wired) | `pam project import/extend`; `pam connection edit --connections` | Offline apply wiring only; live proof pending. |
| Graphical recording | `resources[].pam_settings.options.graphical_session_recording` | `edit-supported-clean` | Import-supported + tuning-supported (offline apply-wired) | `pam project import/extend`; `pam connection edit --connections-recording` | Commander flag name says connection recording; manifest name says graphical recording. |
| Text/key recording | `resources[].pam_settings.options.text_session_recording` | `edit-supported-clean` | Import-supported + tuning-supported (offline apply-wired) | `pam project import/extend`; `pam connection edit --typescript-recording` | Commander flag spelling is `--typescript-recording`; live proof pending. |
| Connection protocol | `resources[].pam_settings.connection.protocol` | `edit-supported-clean` | Import-supported + tuning-supported (offline apply-wired) | `pam project import/extend`; `pam connection edit --protocol` | Applies to resource connection settings, not `pamRemoteBrowser` URL creation. |
| Connection override port | `resources[].pam_settings.connection.port` | `edit-supported-clean` | Import-supported + tuning-supported (offline apply-wired) | `pam project import/extend`; `pam connection edit --connections-override-port` | SDK stringifies ints before argv execution. |
| Admin credential | `resources[].pam_settings.connection.administrative_credentials_uid_ref` | `edit-supported-clean` | Import-supported + tuning-supported (offline apply-wired) | `pam project import/extend`; `pam connection edit --admin-user` | Provider fails loudly if the referenced credential cannot be resolved after rediscovery. |
| Launch credential | `resources[].pam_settings.connection.launch_credentials_uid_ref` | `edit-supported-clean` | Import-supported + tuning-supported (offline apply-wired) | `pam project import/extend`; `pam connection edit --launch-user` | Provider fails loudly if the referenced credential cannot be resolved after rediscovery. |
| Key-event recording | `resources[].pam_settings.connection.recording_include_keys` | `edit-supported-clean` | Import-supported + tuning-supported (offline apply-wired) | `pam project import/extend`; `pam connection edit --key-events` | Boolean maps to `on` / `off`. |
| Supply user | `resources[].pam_settings.connection.allow_supply_user` | `upstream-gap` | Import-supported only | `pam project import/extend` | No `pam connection edit` flag in the pinned Commander matrix. |
| Copy / paste controls | `resources[].pam_settings.connection.disable_copy`, `disable_paste` | `edit-supported-clean` | Import-supported + tuning-supported (offline apply-wired) | `pam project import/extend`; `pam connection edit --allow-copy`, `--allow-paste` (Commander `18.2.0`+) | Polarity is inverted: `disable_copy: true` -> `--allow-copy off`. Live proof pending. RBI uses its own flags below. |
| SFTP block | `resources[].pam_settings.connection.sftp.*` | `import-supported` | Import-supported; `enable_sftp` is also tuning-supported (offline apply-wired) | `pam project import/extend`; `pam connection edit --sftp` (Commander `18.2.0`+) | Only the `enable_sftp` toggle has a post-import edit flag; other SFTP fields stay import-only. Live proof pending. |
| Port forward | `resources[].pam_settings.port_forward.port`, `reuse_port` | `import-supported` | Import-supported only | `pam project import/extend` | No post-import edit flag in the pinned Commander matrix. |
| RBI URL | `resources[type=pamRemoteBrowser].url` | `import-supported` | P3.1: **import-supported** | `pam project import/extend` (typed `rbiUrl` read); `pam rbi edit --url` (`-u`) added in Commander `18.2.0` | Post-import edits are offline apply-wired through `pam rbi edit --url` on Commander `18.2.0`+; live proof pending. |
| RBI enablement | `resources[type=pamRemoteBrowser].pam_settings.options.remote_browser_isolation` | `edit-supported-clean` | P3.1: **edit-supported-clean** (DAG) or **edit-supported-dirty** | `pam rbi edit --remote-browser-isolation` | When TunnelDAG is available, merged in `discover()`. If DAG has no graph, re-plan can stay dirty. |
| RBI recording | `resources[type=pamRemoteBrowser].pam_settings.options.graphical_session_recording` | `edit-supported-clean` | P3.1: **edit-supported-clean** (DAG) or **edit-supported-dirty** | `pam rbi edit --connections-recording` | Same as isolation row. |
| RBI autofill credential | `resources[type=pamRemoteBrowser].pam_settings.connection.autofill_credentials_uid_ref` | `edit-supported-clean` | P3.1: **edit-supported-clean** when Commander `get` returns typed `httpCredentialsUid`; offline apply-wired | `pam rbi edit --autofill-credentials` | Provider fails loudly if the referenced credential cannot be resolved after rediscovery. Focused live proof still pending. |
| RBI autofill targets | `resources[type=pamRemoteBrowser].pam_settings.connection.autofill_targets` | `edit-supported-clean` | P3.1: **edit-supported-clean (list-native)** | `pam rbi edit --autofill-targets` | Repeated flags per element; list-typed manifest + readback merge when Commander returns typed arrays. |
| RBI URL navigation | `resources[type=pamRemoteBrowser].pam_settings.connection.allow_url_manipulation` | `edit-supported-clean` | P3.1: **edit-supported-clean** for typed `pamRemoteBrowserSettings`; smoke-covered false value | `pam rbi edit --allow-url-navigation` | Boolean maps to `on` / `off`. |
| RBI allowed URLs | `resources[type=pamRemoteBrowser].pam_settings.connection.allowed_url_patterns` | `edit-supported-clean` | P3.1: **edit-supported-clean (list-native)** | `pam rbi edit --allowed-urls` | Repeated flags per element; list-typed manifest + readback merge. |
| RBI allowed resource URLs | `resources[type=pamRemoteBrowser].pam_settings.connection.allowed_resource_url_patterns` | `edit-supported-clean` | P3.1: **edit-supported-clean (list-native)** | `pam rbi edit --allowed-resource-urls` | Repeated flags per element; list-typed manifest + readback merge. |
| RBI key-event recording | `resources[type=pamRemoteBrowser].pam_settings.connection.recording_include_keys` | `edit-supported-clean` | P3.1: **edit-supported-clean** when Commander `get` returns typed `recordingIncludeKeys`; offline apply-wired | `pam rbi edit --key-events` | Boolean maps to `on` / `off`. Focused live proof still pending. |
| RBI copy control | `resources[type=pamRemoteBrowser].pam_settings.connection.disable_copy` | `edit-supported-clean` | P3.1: **edit-supported-clean** for typed `pamRemoteBrowserSettings`; smoke-covered false value | `pam rbi edit --allow-copy` | Polarity is inverted: `disable_copy: true` -> `--allow-copy off`. |
| RBI paste control | `resources[type=pamRemoteBrowser].pam_settings.connection.disable_paste` | `edit-supported-clean` | P3.1: **edit-supported-clean** for typed `pamRemoteBrowserSettings`; smoke-covered false value | `pam rbi edit --allow-paste` | Polarity is inverted: `disable_paste: true` -> `--allow-paste off`. |
| RBI certificate ignore | `resources[type=pamRemoteBrowser].pam_settings.connection.ignore_server_cert` | `edit-supported-clean` | P3.1: **edit-supported-clean** for typed `pamRemoteBrowserSettings`; smoke-covered false value | `pam rbi edit --ignore-server-cert` | Boolean maps to `on` / `off`. |
| RBI protocol | `resources[type=pamRemoteBrowser].pam_settings.connection.protocol` | `upstream-gap` | P3.1: **upstream-gap** for tunability; fixed `http` import/readback only | None in pinned `pam rbi edit` flags | Model fixes this to `http`; do not claim post-import tunability. |
| RBI audio controls | `resources[type=pamRemoteBrowser].pam_settings.connection.disable_audio`, `audio_bit_depth`, `audio_channels`, `audio_sample_rate` | `edit-supported-dirty` | P3.1: **edit-supported-dirty** | `pam rbi edit --disable-audio`, `--audio-bit-depth`, `--audio-channels`, `--audio-sample-rate` | Typed manifest + argv wiring; readback keys unproven - do not claim clean. |

### Capabilities we explicitly DO NOT use

| command | reason |
|---------|--------|
| `pam project export` | Native in Keeper Commander; Keeper Manifest probes for it and synthesizes with `get` + `ls` on older installs. |
| `pam project remove` / `destroy` | **does not exist**. Destroy is per-record via `rm --force`. |
| `record-update` via subprocess | version-fragile (see above); in-process API used instead. |
| Interactive `keeper login` / `keeper sync-down` | subprocess would prompt; `deploy_watcher.keeper_login()` handles both via `KeeperParams`. |

## Verification on a fresh workstation

```bash
# 1. The binary must be on PATH and respond to --version
keeper --version  # verify the installed binary; `keeper-manifest doctor` reports runtime versions

# 2. The Python module must match (install with pipx so CLI still works)
python3 -m keepercommander --version  # expect 18.2.2 for this repo pin (verify with `keeper-manifest doctor`)

# 3. JSON output must be wired for PAM listings
keeper pam gateway list --format json | jq .gateways | head
keeper pam config list --format json | jq .configurations | head

# 4. The in-process login helper must resolve
echo "KEEPER_MANIFEST_LOGIN_HELPER=$KEEPER_MANIFEST_LOGIN_HELPER"
# must point at a Python file exposing load_keeper_creds() + keeper_login()
```

If any of these fail, `keeper-sdk apply --provider commander` will raise a
`CapabilityError` with a pointer back to this doc.

## Pin churn policy

- **Patch bumps**: re-run the smoke test; no code change
  unless Commander returns an error.
- **Minor bumps**: re-read this page; diff
  `keepercommander/commands/pam_import/` and `commands/discoveryrotation.py`
  against the last-pinned HEAD; update capability table.
- **Major bumps**: full review sweep - expect renames of the
  in-process classes we import by qualified path.

## Known Commander gaps affecting Keeper Manifest

These are upstream Commander limitations that affect Keeper Manifest capabilities. They are
not Keeper Manifest bugs - the SDK detects them and exits with code 5 plus a `next_action`
string on stderr.

| Gap | Commander surface | Impact | Workaround |
|-----|------------------|--------|------------|
| PAM rotation readback JSON | `PAMCreateRecordRotationCommand` plus `pam rotation info --format=json` | **Resolved when runtime probes pass** - discovery/readback diff active. Older Commander installs keep the exit-5 path. | Apply schedules with `keeper-manifest --provider commander apply <rotation-policy.yaml>`; use `keeper pam rotation info` for operator inspection when JSON probing fails |
| MSP apply (MC create/update/delete) | `msp-add`, `msp-update`, `msp-remove` | **Resolved** - `apply_msp_plan` is fully wired. Requires MSP admin session and tenant `msp_permits`. Use `--provider commander`. |
| Declarative JIT lifecycle | `pam connection jit` runtime/session primitives exist, but no complete policy lifecycle/readback contract | Keeper Manifest supports JIT through `pam project import` / `pam project extend`; standalone policy ownership waits on a Commander writer | Use the manifest import/extend lifecycle for supported PAM resources |
| KSM config-output redemption | Token add, record share, app create/update/delete are wired when Commander exposes those surfaces; config-output redemption is not a steady-state API | Unsupported rows exit 5 with `next_action` | Use Secrets Manager console for config-output redemption |
| `pam project export` | Native in Keeper Commander | Keeper Manifest uses native export when the runtime probe passes and synthesizes export on older installs | `keeper-manifest export <project.json>` covers the use case |
| CyberArk migration import | `pam project cyberark-import` mutates Keeper directly after PVWA fetch/map phases | Keeper Manifest has a probe and inventory entry only; no manifest adoption bridge is claimed without a reviewable skeleton/readback contract | Run Commander directly for CyberArk import, then use Keeper Manifest `discover` / `import` for manifest adoption where supported |
| CNAPP remediation queue | `pam cnapp config` and `pam cnapp queue` | Candidate bridge for `cspm-remediation.v1`; no Keeper Manifest apply ownership until queue item schema/readback is designed | Use Commander CNAPP commands directly or external CSPM webhooks |

## Automated capability mirror

The legacy `keeper-pam-declarative` sibling repo was the
forward-looking Design of Record. Current status: it is a
**capability mirror** - its contents track what Commander actually ships,
and the authoritative extract lives here in this repo:

- [`docs/capabilities/CAPABILITY_MATRIX.md`](./CAPABILITY_MATRIX.md) - human-readable
  surface (registered commands, argparse flags, enforcements, record-type
  field sets).

Maintainers regenerate this snapshot plus the machine-readable JSON companion maintained alongside it via `scripts/sync_upstream.py` from a local Commander
checkout. The SHA that was used for the current check-in is pinned in
`.commander-pin` at the repo root; CI clones
`Keeper-Security/Commander` at that SHA and runs
`sync_upstream.py --check` - any drift fails the build. To bump:

```bash
cd path/to/Commander && git fetch && git checkout <new-sha>
cd path/to/keeper-manifest
echo <new-sha> > .commander-pin
uv run uv run python scripts/sync_upstream.py
git add .commander-pin docs/capabilities/CAPABILITY_MATRIX.md
git commit -m "chore(upstream): bump Commander pin to <new-sha>"
```

See [`docs/capabilities/CAPABILITY_STATUS.md`](CAPABILITY_STATUS.md)
for the policy governing when and how this pin is moved (replaces the
legacy drift-policy notes).
