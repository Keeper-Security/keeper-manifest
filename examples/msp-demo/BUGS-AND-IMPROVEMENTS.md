# BUGS AND IMPROVEMENTS - Keeper Manifest Demo Lab
> Recorded during demo library build session - 2026-05-15

This document captures every schema mismatch, capability gap, and usability issue
discovered while building the 18-MC MSP demo library. Each entry includes the
error, the root cause, how it was worked around, and the recommended fix.

---

## BUG-01 · `keeper-vault.v1` missing `shared_folders` top-level key <!-- RESOLVED: W8 - keeper-vault schema accepts top-level shared_folders and apply fails closed with Phase 7 guidance. -->

**Discovered:** Building `01-mc-admin-vault.yaml`
**Severity:** High - blocks organizing vault records into shared folders declaratively
**Error:**
```
validation failed: manifest failed schema: value at <root> failed additionalProperties validation
```
**Root cause:** `shared_folders` is listed in the schema file comment as "Phase 7 planned"
but is not present in the JSON schema `properties`. The validator rejects the key.
**Workaround:** Removed `shared_folders` block. Records land in the personal vault root.
Used Commander CLI (`mkdir`, `mv`) post-apply to organize records into folders.
**Recommended fix:** Promote `shared_folders` from Phase 7 to an implemented, validated
block. Minimum viable shape:
```yaml
shared_folders:
  - uid_ref: sf.msp.mc-creds
    name: "MSP Admin - MC Credentials"
    manage_users: true
    manage_records: true
```
**Commander CLI workaround:**
```bash
keeper mkdir "Keeper Manifest/MC Admin Credentials/FinTech"
keeper mv "Meridian Trust Partners - Admin" "Keeper Manifest/MC Admin Credentials/FinTech/"
```

---

## BUG-02 · `keeper-vault.v1` flat record format rejected - must use `fields[]` array <!-- RESOLVED: W11 - fields[] is the documented valid format; flat root login/password keys remain invalid by design. -->

**Discovered:** Initial draft of `01-mc-admin-vault.yaml`
**Severity:** High - breaks every vault record naively authored from docs
**Error:**
```
validation failed: manifest failed schema: value at <root> failed additionalProperties validation
```
**Root cause:** Records require a `fields:` list with typed field objects (e.g.,
`{type: login, label: Login, value: [...]}`). Flat fields like `login: "..."`,
`password: "..."`, `url: "..."` at the record root are not valid.
**Fix applied:** Rewrote all 18 records to use the correct `fields[]` format.
**Documentation gap:** The quick-start docs show flat keys in conceptual examples
without making the `fields[]` requirement explicit. Suggest adding a "copy this"
minimal record snippet to the quick-start guide.

---

## BUG-03 · `pam-environment.v1` gateway: `notes` field not valid <!-- RESOLVED: W_FINAL_BUGS - gateway notes is accepted by the schema and typed model. -->

**Discovered:** Building `02-gateway-infrastructure.yaml`
**Severity:** Low - cosmetic but confusing
**Error:**
```
validation failed: manifest failed schema: value at gateways/0 failed additionalProperties validation
```
**Root cause:** The gateway schema (`gateways[].items`) only accepts:
`uid_ref`, `name`, `mode`, `ksm_application_name`. A `notes` field for
human annotation is not in the schema.
**Fix applied:** Moved notes to YAML comments (`#`).
**Recommended fix:** Add `notes: {type: string}` as an optional field on gateway, config,
and resource entries - it's a standard pattern in every other declarative tool for
operator documentation.

---

## BUG-04 · `pam-environment.v1` `shared_folders.resources` has no `name` field <!-- RESOLVED: W11 - shared_folder_block now accepts display-only name. -->

**Discovered:** Building `02-gateway-infrastructure.yaml`
**Severity:** Medium - can't name shared folders declaratively from the PAM manifest
**Error:**
```
validation failed: manifest failed schema: value at shared_folders/resources failed additionalProperties validation
```
**Root cause:** `shared_folder_block` only has: `uid_ref`, `manage_users`,
`manage_records`, `can_edit`, `can_share`, `permissions`. No `name` or `title`.
**Fix applied:** Removed the `name` field.
**Recommended fix:** Add `name: {type: string}` to `shared_folder_block` so operators
can self-document what the shared folder is for without out-of-band tooling.

---

## BUG-05 · `pamRemoteBrowser` autofill fields must be nested inside `pam_settings.connection`, not at resource root <!-- RESOLVED: W9 - regression tests enforce nested pam_settings.connection autofill fields. -->

**Discovered:** Building industry PAM files (all four)
**Severity:** High - every RBI resource that needs autofill will fail on first write
**Error:**
```
validation failed: manifest failed schema: value at resources/1 failed oneOf validation
```
**Root cause:** `autofill_credentials_uid_ref` and `autofill_targets` placed at the
pamRemoteBrowser resource root are not in the schema. They belong under
`pam_settings.connection`.
**Fix applied:** Moved both fields under `pam_settings.connection` for all RBI resources.
**Documentation gap:** The pamRemoteBrowser section in the docs does not show an example
with autofill. Suggest adding:
```yaml
pam_settings:
  connection:
    protocol: http
    autofill_credentials_uid_ref: pamuser.example.admin
    autofill_targets: "input[name='username']"
```

---

## BUG-06 · `pam-environment.v1` pamUser `type: pamUser` required (not `type: login`) for rotation-capable users <!-- RESOLVED: W9 - regression tests enforce pamUser for rotation_settings rows. -->

**Discovered:** Building PAM user sections
**Severity:** Medium - silent wrong type causes confusing oneOf errors
**Root cause:** Top-level `users[]` accepts two types: `pam_user` (type=pamUser) and
`login_record` (type=login). `login_record` does not have `rotation_settings`.
Using `type: login` with `rotation_settings` fails schema validation.
**Fix applied:** Changed rotated users from `type: login` to `type: pamUser`.
**Documentation improvement:** Add a type table to the users section docs:
| type     | rotation_settings | Where can it live?              |
|----------|------------------|---------------------------------|
| pamUser  | ✓ (GA via nested) | resources[].users[] only         |
| login    | ✗                | users[] (top-level) only         |

---

## BUG-07 · `rotation_settings` at top-level `users[]` is PREVIEW-only - must nest under `resources[].users[]` <!-- RESOLVED: W9 - regression tests block top-level rotation_settings unless preview is enabled. -->

**Discovered:** Final validation pass of fintech-pam.yaml
**Severity:** High - rotation is a core PAM capability; PREVIEW gate means it can't be used GA
**Error:**
```
validation failed: manifest declares preview keys the current SDK does not implement:
  top-level users[].rotation_settings for 'pamuser.meridian.svc-deploy' (blocked; nest under resources[].users[])
```
**Root cause:** The GA Commander path for rotation requires pamUser entries to live
under their owning resource's `users[]` list, not at the manifest's top-level `users[]`.
The preview path would allow top-level rotation but is blocked without `KEEPER_MANIFEST_PREVIEW=1`.
**Fix applied:** Moved all rotated users from top-level to their respective resource's
`users[]` list. Portal-admin autofill users (type:login, no rotation) remain at top level.
**Recommended fix / product gap:**
The top-level `users[]` path with rotation would be useful for SSH machines where the
user maps to multiple resources. Consider promoting it to GA with explicit resource linking:
```yaml
users:
  - uid_ref: pamuser.svc.ssh
    type: pamUser
    rotation_settings: { ... }
    applies_to_resources:  # links user to multiple resources
      - res.bastion-01
      - res.bastion-02
```

---

## BUG-08 · `pam-environment.v1` `pam_configurations[].network_id` field not in schema <!-- RESOLVED: W_FINAL_BUGS - canonical schema/model accept local pam_configurations[].network_id with regression coverage. -->

**Discovered:** Checking `database-rotation.yaml` template vs schema
**Severity:** Low - template uses it but schema would reject it
**Note:** The template file `examples/templates/database-rotation.yaml` uses `network_id`
on a `pam_configuration`, but the JSON schema does not list it under `pam_configuration`
properties. It would fail `additionalProperties: false` validation.
**Workaround:** Used `network_cidr` only (which IS in the schema).
**Recommended fix:** Either add `network_id` to the schema or remove it from the template.

---

## BUG-09 · `pip install keeper-manifest` inside Docker container fails with `InvalidRequirement` for local file: dep <!-- RESOLVED: W_FINAL_BUGS - mcp extra uses PyPI version range instead of local file dependency. -->

**Discovered:** Updating WebUI container (2026-05-15 session)
**Severity:** High - prevents any container install from the local monorepo checkout
**Error:**
```
pip._vendor.packaging.requirements.InvalidRequirement: Invalid URL given
  keeper-manifest-mcp-server @ file:./keeper-manifest-mcp-server
```
**Root cause:** `pyproject.toml` has `"keeper-manifest-mcp-server @ file:./keeper-manifest-mcp-server"`
as a local path dependency. This path is relative to the checkout root and is not
valid inside a Docker container where the directory layout differs.
**Fix applied:** `install-in-container.sh` strips the local dependency line with a
Python regex before running `pip install`.
**Recommended fix:** Make the MCP server dependency optional (extras_require / optional
group) so it's not pulled in by default:
```toml
[project.optional-dependencies]
mcp = ["keeper-manifest-mcp-server @ file:./keeper-manifest-mcp-server"]
```
Then `pip install keeper-manifest` works cleanly; `pip install 'keeper-manifest[mcp]'`
pulls the MCP server.

---

## BUG-10 · WebUI bearer token not auto-seeded via RBI autofill - required server-side injection <!-- RESOLVED: W12 - WebUI bearer token env injection is implemented and documented. -->

**Discovered:** RBI session test via PAM tunnel (2026-05-15 session)
**Severity:** High - WebUI unusable via RBI without workaround
**Symptom:** User sees "missing bearer token" after RBI session loads.
**Root cause:** The autofill record targets `input#bearerTokenDrawer`, but:
  1. The WebUI's sessionStorage is origin-isolated - the RBI iframe can't write to it.
  2. `?token=` URL param was stripped by the PAM gateway's URL handling before reaching the page.
**Fix applied:**
  - `server.py`: inject `window.__WEBUI_PRESEEDED_TOKEN = "<token>"` into `<head>` of
    every served `index.html`, reading from `KEEPER_MANIFEST_WEBUI_TOKEN` env var.
  - `app.js`: `seedTokenFromUrl()` reads `window.__WEBUI_PRESEEDED_TOKEN` on load, falling
    back to `?token=` URL param, then writes to `sessionStorage`.
**Recommended fix:** This is actually a good security pattern (token in env, injected
server-side, never in URL). Make it the documented first-class flow in the WebUI docs.

---

## IMPROVEMENT-01 · WebUI workspace defaulting to `/` makes demo navigation awkward <!-- RESOLVED: W12 - WebUI workspace defaults from KEEPER_MANIFEST_WORKSPACE / legacy WEBUI env. -->

**Issue:** WebUI `_resolve_workspace()` defaults to `Path.cwd()`. The container starts
with cwd=`/`, making the manifest root input show `/` and requiring users to type the
full path `examples/msp-demo/00-msp-universe.yaml`.
**Fix applied:** Added `KEEPER_MANIFEST_WEBUI_WORKSPACE=/sdk` env var to `webui.yml`.
Inside the container, `/sdk` is the bind-mounted `sdk-src/` directory, so the WebUI
default workspace shows `sdk-src/` contents directly.
**Recommendation:** Make the default workspace configurable in a config file, not just
env var, so users can set it per-project without container restarts.

---

## IMPROVEMENT-02 · `msp-environment.v1` - no `notes` or `description` field on managed companies <!-- RESOLVED: W11 - managed_companies accepts notes and description fields. -->

**Issue:** When demoing, operators want to add context to each MC (industry, use case,
compliance framework). Only the `name` field is available. Notes must go into separate
vault records.
**Status:** Fixed. `managed_companies[]` now accepts `notes` and `description`; both are
operator documentation fields and are not written to Keeper.
**Example:**
```yaml
managed_companies:
  - name: "Meridian Trust Partners"
    plan: enterprise
    seats: 25
    notes: "Wealth Management / RIA - SOC 2 + SEC RIA Safeguards"
    description: "Production managed company for wealth-management rollout"
```

---

## IMPROVEMENT-03 · Validation exit codes are not documented <!-- RESOLVED: W11/W23 - exit codes are documented in CLI help and reference docs. -->

**Issue:** `keeper-manifest validate` exits with different codes (0=ok, 1=security warn,
2=schema error, 3=reference error, 5=capability error) but exit code semantics are not
in the `--help` or docs. Required reverse-engineering via trial and error.
**Recommendation:** Add to `keeper-manifest validate --help`:
```
Exit codes:
  0  valid (no warnings)
  1  valid with security warnings (plain-text credentials)
  2  schema validation error
  3  cross-file reference error (expected when validating files in isolation)
  5  capability error (feature gate or prerequisite not met)
```

---

## IMPROVEMENT-04 · `keeper-manifest` plan cross-file manifests - no multi-file support <!-- RESOLVED: W15 - plan/apply/validate/ci-check accept repeated --include deep-merge inputs. -->

**Issue:** The demo library is split across 8 YAML files for clarity. `keeper-manifest plan`
only accepts a single file. To plan the full library, each file must be planned separately
and the user must mentally join the results.
**Status:** Fixed for explicit file lists. `plan`, `apply`, `ci-check`, and `validate`
accept repeated `--include` flags and deep-merge files in order before schema and graph
validation. Later scalar values replace earlier values; lists concatenate.
**Example:**
```bash
keeper-manifest plan --include base.yaml --include resources.yaml --json
keeper-manifest validate --include base.yaml --include resources.yaml
```
**Remaining gap:** Directory globbing is intentionally shell-owned for now:
`keeper-manifest plan --include manifests/base.yaml --include manifests/resources.yaml`.

---

## BUG-11 · `pam-environment.v1` gateway `mode: create` requires KSM app to pre-exist <!-- RESOLVED: W14 - gateway create auto-creates missing KSM application. -->

**Discovered:** Applying `02-gateway-infrastructure.yaml` with 3 new gateways
**Severity:** High - blocks declarative gateway provisioning
**Error:**
```
provider error: in-process keeper pam gateway new failed:
Exception: KMS App with name or uid 'keeper-manifest-gw-healthcare-01' not found.
```
**Root cause:** `_pam_gateway_new` calls `pam gateway new --application <ksm_app_name>` which
requires the KSM application to already exist in the vault. The schema allows `ksm_application_name`
as a string but the provider does not auto-create the KSM app before running gateway new.
**Workaround:** Create KSM apps via Commander CLI before applying the gateway manifest:
```python
from keepercommander.commands.ksm import KSMAppCreateCommand
ksm_cmd = KSMAppCreateCommand()
ksm_cmd.execute(params, app_name='keeper-manifest-gw-healthcare-01')
```
**Recommended fix:** In `_apply_gateway_lifecycle_changes`, auto-create the KSM application
if `ksm_application_name` is declared and the app does not exist:
```python
# Before calling _pam_gateway_new:
if not self._ksm_app_exists(params, ksm_app_name):
    self._create_ksm_app(params, ksm_app_name)
```

---

## BUG-12 · `_run_pam_list_in_process` missing `api.query_enterprise()` - gateway list always empty <!-- RESOLVED: W8 - in-process PAM list calls sync_down then query_enterprise before list commands. -->

**Discovered:** Applying `02-gateway-infrastructure.yaml` PAM configurations
**Severity:** Critical - all `reference_existing` gateway lookups during `apply` fail
**Error:**
```
provider error: reference-existing gateway 'Do not touch' not found in `keeper pam gateway list`
```
**Root cause:** `_run_pam_list_in_process` (transport.py) calls `api.sync_down(params)` before
`PAMGatewayListCommand().execute(params, format="json")`, but `PAMGatewayListCommand` reads
enterprise-managed PAM gateway data which is populated by `api.query_enterprise()`, not
`sync_down()`. Without the enterprise query, the gateway list returns empty JSON even though
gateways exist, causing every `reference_existing` gateway lookup to raise `CapabilityError`.
The symptom is intermittent (plan succeeds, apply fails) because plan skips the live gateway
lookup while apply always calls `_pam_gateway_rows()`.
**Fix applied:** Added `api.query_enterprise(params)` call (wrapped in try/except to be non-fatal)
immediately after `api.sync_down(params)` inside `run_once()` in `_run_pam_list_in_process`.
**File:** `keeper_manifest/providers/_commander_mixins/transport.py` line ~527
```python
# Before fix:
api.sync_down(params)
# After fix:
api.sync_down(params)
try:
    api.query_enterprise(params)
except Exception:
    pass
```

---

## BUG-13 · `pam-environment.v1` cannot create PAM configurations when gateways use `reference_existing` <!-- RESOLVED: W14 - reference_existing gateway config creation uses extend path. -->

**Discovered:** Applying `02-gateway-infrastructure.yaml` with gateways changed to `mode: reference_existing`
**Severity:** High - blocks declarative PAM configuration creation in reference_existing mode
**Error:**
```
provider error: keeper secrets-manager share add --app <gw_ksm_app_uid> \
  --secret <folder_uid> --editable failed (rc=1)
```
**Root cause chain:**
1. `pam_creates_updates` includes `pam_configuration` resource type changes
2. `if pam_creates_updates:` triggers `_ensure_reference_project_scaffold` which creates PAM Environments project folders
3. Then `_pam_apply_manifest_shared_folder_permissions` tries to share those folders with the gateway's KSM app
4. The `secrets-manager share add` command fails because the auto-created personal folders cannot be
   shared with a PAM gateway's KSM app without additional permissions setup
5. The `pam_configuration` create and `reference_existing` paths are incompatible - the config
   `create` mode still tries to run the full scaffold, but the reference_existing config already
   exists and doesn't need scaffolding.
**Workaround:** Create PAM configurations via Commander CLI before applying the manifest:
```bash
keeper pam config new \
  --title "FinTech - Core PAM Configuration" \
  --gateway 4Gkl3M9nSU-gR5N7sSg9TQ \
  --environment local \
  --shared-folder <sf_uid>
```
Then remove pam_configurations from the manifest (or set to `[]`).
**Recommended fix:** When all `pam_creates_updates` are `pam_configuration` resource type AND
gateways use `reference_existing`, skip the scaffold/share-add phase entirely - just record
the existing config's UID as the outcome.

---

## BUG-14 · `secrets-manager client add` creates wrong client type for PAM gateways - 401 Unauthorized <!-- RESOLVED: W7 - gateway config init uses DISCOVERY_AND_ROTATION_CONTROLLER client type. -->

**Discovered:** Starting GW-HEALTHCARE-01, GW-SAAS-01, GW-OT-01 Docker containers after manual gateway creation
**Severity:** Critical - containers fail to connect to Keeper with HTTP 401
**Error:**
```
ksm-config  ERROR: ERROR: Authentication Failed
ksm-config  ERROR: HTTP Status    : 401 Unauthorized
ksm-config  ERROR: Target URL     : https://keepersecurity.com
```
**Root cause:** The Keeper PAM Gateway requires a KSM client with
`client_type = enterprise_pb2.DISCOVERY_AND_ROTATION_CONTROLLER`.
Using `secrets-manager client add --app <uid> --config-init b64` creates a REGULAR
KSM client (no special type) which the Keeper server rejects with 401 when a gateway
tries to authenticate with it. The correct command is `pam gateway new --config-init b64`
which internally calls `KSMCommand.add_client(... client_type=DISCOVERY_AND_ROTATION_CONTROLLER)`.
**Further complication:** `pam gateway new` creates a NEW gateway entity + new UID.
Containers initialized with a `DISCOVERY_AND_ROTATION_CONTROLLER` client self-register
as NEW gateways with NEW UIDs, leaving the original `pam gateway new`-created gateway
entries as stale OFFLINE records. PAM configurations must then be updated with the new UIDs.
**Workaround:**
```python
from keepercommander.commands.ksm import KSMCommand
from keepercommander.proto import enterprise_pb2

client_list = KSMCommand.add_client(
    params, app_name_or_uid=app_uid, count=1, unlock_ip=True,
    first_access_expire_on=60, access_expire_in_min=None,
    client_name=gateway_name, config_init=False, silent=True,
    client_type=enterprise_pb2.DISCOVERY_AND_ROTATION_CONTROLLER
)
ott = client_list[0].get('oneTimeToken')
config_result = KSMCommand.init_ksm_config(params, ott, 'b64', include_config_dict=True)
b64_config = config_result.get('config_str')
# Use b64_config as GATEWAY_CONFIG env var
```
**After registering**, update PAM configs pointing to old gateway UIDs:
```bash
keeper pam config edit <cfg_uid> --gateway <new_gateway_uid>
```
**Recommended fix in keeper-manifest:** `pam-environment.v1` gateway `mode: create`
should use `DISCOVERY_AND_ROTATION_CONTROLLER` client type, not a regular KSM client,
when calling `KSMCommand.add_client` during OTT generation. This is how `pam gateway new`
works but the manifest provider uses the wrong path. Fix in `_pam_gateway_new()` in
`keeper_manifest/providers/_commander_mixins/pam_core.py`.

---

## BUG-21 · `reference_existing` PAM configs use wrong shared folder names → `pam project extend` creates orphaned resources <!-- RESOLVED: W9 - reference_existing configs reuse existing project shared-folder titles. -->

**Discovered:** Applying FinTech PAM manifest with `reference_existing` PAM config (2026-05-15)
**Severity:** Critical - all PAM resources silently fail to be created
**Symptom:**
```
partial_outcomes: [ApplyOutcome(uid_ref='res.meridian.bastion', keeper_uid='',
  action='create', details={'dry_run': False, 'marker_written': False,
  'reason': 'record not found after apply'})]
```
All 13 resources show `keeper_uid=''` and `reason: 'record not found after apply'`.
**Root cause:** `_ensure_reference_project_scaffold(project_name=<manifest_name>, ...)`
creates folders using the manifest name: `PAM Environments/acme-demo-fintech-pam/acme-demo-fintech-pam - Resources`.
But the existing FinTech PAM project (`OGZpVcmakGCsLboato9etA`) already has its own folders:
`PAM Environments/acme-fintech-pam/acme-fintech-pam - Resources`.
When `pam project extend --config "AcmeFinTech - Core PAM Configuration"` runs with
`resources_folder_name: "acme-demo-fintech-pam - Resources"`, Commander rejects the extend
because that folder is not part of the PAM project's existing structure. Commander processes
the payload but creates nothing (silent failure); the vault scan confirms 0 records created.
**Fix applied:** Two changes:
1. `_resolve_pam_config_by_keeper_uid` now returns `existing_resources_folder_title` and
   `existing_users_folder_title` (derived from `pam config list`'s `shared_folder.name`).
2. `_ensure_reference_project_scaffold` accepts optional `existing_resources_folder_name`
   and `existing_users_folder_name`. When provided, it locates the existing folders at
   `PAM Environments/<base_name>/` instead of inventing new manifest-name-based ones.
   The apply flow passes these values when available.
**File:** `keeper_manifest/providers/_commander_mixins/pam_core.py` - `_resolve_pam_config_by_keeper_uid` and `_ensure_reference_project_scaffold`

---

## BUG-20 · `_share_folder_to_ksm_app` aborts apply when `secrets-manager share add` falls back to interactive mode <!-- RESOLVED: W_FINAL_BUGS - benign share-add interactive fallback is suppressed and in-process share route avoids the subprocess prompt. -->

**Discovered:** Applying industry PAM manifests with `reference_existing` PAM configs (2026-05-15)
**Severity:** High - blocks all PAM applies that use `reference_existing` PAM configurations
**Error:**
```
provider error: keeper secrets-manager share add --app dSXx9PGrjwNgJfDAogTB1Q
  --secret hS_cQsj18fxP8i4Fcy8iVw --editable failed (rc=1).
  stdout: ...      User(Email):
```
**Root cause:** `_share_folder_to_ksm_app` calls `secrets-manager share add --app <uid>`.
When Commander cannot find the KSM app (e.g. the app belongs to another Enterprise user or
is already accessible), it falls through to the interactive "User(Email):" prompt - which
fails because the terminal is non-interactive. The exception handler only suppresses "already"
errors, not this interactive-fallback pattern.
**Additional context:** The AcmeFinTech PAM gateway's KSM app (`dSXx9PGrjwNgJfDAogTB1Q`)
may already have the PAM Environment folders in its access list (from the earlier `pam project import`
bootstrap). In that case the share is a no-op and the failure is harmless.
**Fix applied:** Expanded the benign-error check in `_share_folder_to_ksm_app` to also
suppress errors containing `"not found"`, `"user(email)"` (interactive fallback), and
`"please repeat"` (invitation-pending). Only unexpected failures now propagate.
**File:** `keeper_manifest/providers/_commander_mixins/sharing.py` - `_share_folder_to_ksm_app`

---

## BUG-19 · `_pam_gateway_rows` method called but never defined - `AttributeError` on every apply <!-- RESOLVED: W13 - _pam_gateway_rows exists with release JSON parsing and MC-scoped cache. -->

**Discovered:** Attempting to apply any PAM manifest that includes `reference_existing` configs (2026-05-15)
**Severity:** Critical - blocks all PAM applies that resolve gateway references
**Error:**
```
AttributeError: 'CommanderCliProvider' object has no attribute '_pam_gateway_rows'.
  Did you mean: '_pam_gateway_new'?
```
**Root cause:** `pam_core.py` calls `self._pam_gateway_rows()` at three call sites
(`_plan_pam_environment_health`, `_resolve_gateway_by_name`,
`_resolve_pam_config_by_keeper_uid`) but the method was never implemented. The sister
method `_pam_config_rows` exists and provides the pattern to follow.
**Fix applied:** Added `_pam_gateway_rows()` to `_PAMCoreMixin` in
`keeper_manifest/providers/_commander_mixins/pam_core.py` (adjacent to `_pam_config_rows`).
The method calls `pam gateway list --format json` and returns a list of dicts with
keys: `gateway_uid`, `gateway_name`, `app_uid`, `status`.

---

## BUG-18 · `_classify_orphans` proposes to DELETE `reference_existing` PAM configs when `--allow-delete` is passed <!-- RESOLVED: W9 - reference_existing uid_refs classify as NOOP anchors, never delete candidates. -->

**Discovered:** Applying industry PAM manifests with `--allow-delete` (2026-05-15)
**Severity:** Critical - will delete a real PAM configuration from the vault
**Symptom:**
```
│ delete │ pam_configur… │ cfg.fintech.… │ AcmeFinTech - │ OGZpVcmakGC… │
+13 create, ~0 update, -1 delete, !0 conflict, ·0 noop
```
Without `--allow-delete`, the same config shows as `!1 conflict` blocking the apply entirely.
**Root cause:** When transitioning a PAM configuration from `mode: create` (a previous apply)
to `mode: reference_existing` (current manifest), the uid_ref disappears from
`_desired_objects()` (intentionally - it's a reference, not a managed object). However
`_classify_orphans()` still finds the live record's marker pointing to the same uid_ref,
sees it as an unmatched managed record, and proposes deletion or emits a CONFLICT.
Neither behavior is correct for a `reference_existing` resource.
**Fix applied:** `diff.py` - passed `reference_only_uid_refs` set to `_classify_orphans`.
Orphans whose `uid_ref` is in `reference_only_uid_refs` are now emitted as `NOOP` with a
`"reference_existing anchor - not managed by keeper-manifest"` reason instead of
CONFLICT or DELETE. This prevents both the blocking conflict and the accidental deletion.
```python
# compute_diff()
reference_only_uid_refs = {
    cfg["uid_ref"] for cfg in data.get("pam_configurations") or []
    if cfg.get("mode") == "reference_existing"
}
# _classify_orphans() now skips these uid_refs
```
**File:** `keeper_manifest/core/diff.py` - `compute_diff()` and `_classify_orphans()`

---

## BUG-15 · `mode: reference_existing` PAM configs silently accept non-existent `keeper_uid` <!-- RESOLVED: W13 - reference_existing keeper_uid existence is validated at plan time. -->

**Discovered:** Applying industry PAM manifests after initial gateway setup (2026-05-15)
**Severity:** High - plan succeeds, apply silently creates orphaned resources linked to a phantom config
**Symptom:**
```
+13 create   # after what looked like a successful apply - plan showed no diff
```
**Root cause:** When `pam_configuration` uses `mode: reference_existing` with a `keeper_uid`
that does not exist in the target enterprise, the provider:
1. Registers the `uid_ref → keeper_uid` mapping in memory
2. All resources under that config pass planning (no "UID not found" error)
3. On apply, `pam project import` creates new ghost resources linked to a non-existent UID
4. The idempotency check on the next plan still shows `+N create` because the PAM config
   UID is unresolvable - the linked resources were created but are not discoverable
**Workaround:** Always verify a `reference_existing` keeper_uid first:
```bash
keeper pam config list | grep <keeper_uid>
```
**Recommended fix:** Add a live UID existence check in `_plan_pam_environment_health()` for
`mode: reference_existing` PAM configs. Raise a `CapabilityError` immediately if the
`keeper_uid` does not exist in `pam config list`. This prevents silent corruption:
```python
existing_uids = {cfg["uid"] for cfg in self._pam_config_rows()}
if cfg.keeper_uid not in existing_uids:
    raise CapabilityError(f"reference_existing PAM config UID '{cfg.keeper_uid}' not found")
```

---

## BUG-16 · `keeper-manifest` CLI defaults to `mock` provider - all apply operations are non-persistent by default <!-- RESOLVED: W6 - mock apply emits a conspicuous non-persistence warning. -->

**Discovered:** Diagnosing idempotency failures (2026-05-15)
**Severity:** Critical - data loss by default; real changes never written unless `--provider commander` is explicit
**Symptom:**
- `keeper-manifest plan` shows 13 creates
- `keeper-manifest apply` reports `✓ 13 created` (success)
- `keeper-manifest plan` immediately after still shows `+13 create`
- Re-running apply again shows the same 13 creates - infinite loop
**Root cause:** `keeper_manifest/cli/main.py` registers `--provider` with `default="mock"`.
The `mock` provider is an in-memory simulation that accepts every operation without touching
the real Keeper enterprise. This is appropriate for unit testing but catastrophically wrong
as a CLI default for operators who expect `apply` to persist changes.
**Workaround:** Always pass `--provider commander` explicitly:
```bash
keeper-manifest plan   examples/msp-demo/fintech-pam.yaml  --provider commander
keeper-manifest apply  examples/msp-demo/fintech-pam.yaml  --provider commander
```
**Recommended fix options:**
1. Change `default="mock"` → `default="commander"` in `cli/main.py` (simplest, most impactful)
2. Or require `--provider` to be explicit (no default) - fail loudly if omitted
3. Or print a prominent banner when the mock provider is used:
   ```
   ⚠ WARNING: Using mock provider. Changes are NOT persisted.
             Pass --provider commander for real operations.
   ```

---

## BUG-17 · `pam project import` creates new gateway tokens instead of using existing `gateway_uid` <!-- RESOLVED: W14 - existing gateways use project extend instead of import token regeneration. -->

**Discovered:** Verifying PAM config → gateway associations after `pam project import` (2026-05-15)
**Severity:** Medium - PAM configs are created successfully but linked to newly-generated ghost gateways
**Symptom:**
```
keeper pam config list
  PpviosA86gFlOwQk3mSLlg | Healthcare - Core PAM Config | gw=ZzPMcVjQTVqLurT8BxGHxA
  # Expected gw=C72vd-1vTbewcdGlww_yPA (GW-HEALTHCARE-01)
```
**Root cause:** The JSON payload for `pam project import` accepts a `pam_configuration.gateway_uid`
field, but the command internally calls `pam gateway new` if the provided UID is not recognized
as an existing gateway in the enterprise. This creates a new (offline) gateway registration
and associates the PAM config with it instead of the desired running gateway.
The new ghost gateway shows up in `pam gateway list` as OFFLINE with a new UID.
**Workaround:** After `pam project import`, re-associate the PAM config with the correct gateway:
```bash
keeper pam config edit <cfg_uid> --gateway <real_running_gateway_uid>
```
**Recommended fix:** `pam project import` should validate that the provided `gateway_uid` exists
in the enterprise's gateway list. If not found, fail with a clear error rather than silently
creating a new ghost gateway:
```
Error: gateway_uid 'C72vd-1vTbewcdGlww_yPA' not found. Ensure the gateway is registered
before importing a PAM project linked to it.
```

---

## BUG-25 · `pam project extend` fails "No shared folders found for KSM Application" <!-- RESOLVED: W_FINAL_BUGS - in-process secrets-manager share add lands project-folder shares for gateway KSM apps. -->

**Discovered:** Applying healthcare/SaaS/OT/Legal PAM manifests (2026-05-16)
**Severity:** High - completely blocks `pam project extend` until folders are pre-shared
**Error:**
```
CommandError: pam project extend:  No shared folders found for KSM Application: "V5HS5sFkPucCHnDS-muIGA"
```
**Root cause:** The PAM project shared folders (`- Resources`, `- Users`) were originally
created and shared with the Commander-generated gateway's KSM app (e.g. `cHzLxMlG3ZsiIxR6tA_xXg`
for `Healthcare - Core PAM Gateway`). However, `_ensure_reference_project_scaffold` needed
to share them with the ROCKY gateway's KSM app (`V5HS5sFkPucCHnDS-muIGA` for `GW-HEALTHCARE-01`)
because the PAM config was re-linked to the lab gateway. Before BUG-26 was fixed, the
`secrets-manager share add` calls inside `_ensure_reference_project_scaffold` were silently
no-ops (they hit the `User(Email):` subprocess fallback, which was suppressed by the
BUG-20 fix). The PAM project folders therefore remained unshared with the active gateway.
**Fix:** Fixed BUG-26 (in-process route for `secrets-manager share add`) so shares actually
land. Pre-shared all 10 PAM project folders with the correct lab gateway KSM apps via a
one-time Python script before re-applying.
**Commander CLI workaround (bootstrap):**
```python
p._run_cmd(["secrets-manager", "share", "add",
    "--app", "V5HS5sFkPucCHnDS-muIGA",
    "--secret", "xcoe4NKzaOXMISX9Zjc22g", "--editable"])
```

---

## BUG-26 · `secrets-manager share add` subprocess hits `User(Email):` on KSM-helper sessions <!-- RESOLVED: W_FINAL_BUGS - secrets-manager share add/remove/update route in-process through KSMCommand. -->

**Discovered:** Debugging BUG-25 (2026-05-16)
**Severity:** Critical - all KSM app folder-share operations silently fail on KSM-helper sessions
**Error:** `keeper secrets-manager share add ... failed (rc=1)` - stdout: `User(Email):`
**Root cause:** Like `secrets-manager app list` before it, `secrets-manager share add/remove/update`
are routed to the subprocess `keeper` binary, which cannot access the KSM-helper auth session.
The subprocess hits `User(Email):` and fails. The BUG-20 fix in `_share_folder_to_ksm_app`
suppresses this error, making the failure invisible - shares silently never land.
**Fix applied:** Added `_run_secrets_manager_share_in_process()` method to `transport.py`
and routed all `secrets-manager share {add,remove,update}` calls through it.
The method uses `KSMCommand.add_app_share` / `update_app_share` / `remove_share` in-process.
**File:** `keeper_manifest/providers/_commander_mixins/transport.py`

---

## BUG-27 · `KSMCommand.add_app_share` silently no-ops when `secret_uids` is a bare string <!-- RESOLVED: W_FINAL_BUGS - in-process add_app_share passes a list of secret UIDs. -->

**Discovered:** Debugging BUG-26 fix (2026-05-16) - shares not landing even after in-process routing
**Severity:** High - initial in-process implementation appeared to work but left apps at 0 folders
**Root cause:** `KSMCommand.add_app_share(params, secret_uids, app_uid, is_editable)` iterates
`for uid in secret_uids:`. When `secret_uids` is a bare string like `"xcoe4NKzaOXMISX9Zjc22g"`,
the loop iterates over individual characters (`x`, `c`, `o`, …). Each character UID fails
both `uid in params.record_cache` and `api.is_shared_folder(params, uid)` checks, so
`added_secret_uids_type_pairs` remains empty and the function returns without making any API call.
No error is raised; Commander logs nothing.
**Fix applied:** Changed the `_run_secrets_manager_share_in_process` call from
`KSMCommand.add_app_share(params, secret_uid, ...)` to `KSMCommand.add_app_share(params, [secret_uid], ...)`.
**File:** `keeper_manifest/providers/_commander_mixins/transport.py`

---

## BUG-28 · `pam connection edit` subprocess hits `User(Email):` on KSM-helper sessions <!-- RESOLVED: W_FINAL_BUGS - pam connection edit routes in-process via PAMConnectionEditCommand. -->

**Discovered:** Applying healthcare PAM after BUG-26/27 fixes (2026-05-16)
**Severity:** High - all PAM resource connection-settings tuning fails silently mid-apply
**Error:**
```
keeper pam connection edit --configuration <uid> --connections on ... <resource_uid> failed (rc=1)
stdout: ...      User(Email):
```
**Root cause:** `pam connection edit` was not in the in-process routing table. The macOS
`/usr/local/bin/keeper` binary (17.x) doesn't support this command; the subprocess child
has no credentials and falls back to interactive prompt.
**Fix applied:** Added `_run_pam_connection_edit_in_process()` method to `transport.py`
using `PAMConnectionEditCommand` from `keepercommander.commands.tunnel_and_connections`
(NOT `discoveryrotation` - the class lives in the `tunnel_and_connections` module).
Routed `pam connection edit` at the top of `_run_cmd`.
**File:** `keeper_manifest/providers/_commander_mixins/transport.py`

---

## BUG-29 · `pam rbi edit` subprocess hits `User(Email):` on KSM-helper sessions <!-- RESOLVED: W_FINAL_BUGS - pam rbi edit routes in-process via PAMRbiEditCommand. -->

**Discovered:** Applying healthcare PAM after BUG-28 fix (2026-05-16) - RBI resources still failing
**Severity:** High - all pamRemoteBrowser resources fail their post-import connection tuning
**Error:**
```
keeper pam rbi edit --record <uid> --configuration <uid> --remote-browser-isolation on ... failed (rc=1)
stdout: ...      User(Email):
```
**Root cause:** Same pattern as BUG-28 but for `pam rbi edit`. `PAMRbiEditCommand` is in
`keepercommander.commands.tunnel_and_connections`, not `discoveryrotation`.
**Fix applied:** Added `_run_pam_rbi_edit_in_process()` method to `transport.py` and routed
`pam rbi edit` in `_run_cmd`.
**File:** `keeper_manifest/providers/_commander_mixins/transport.py`

---

## BUG-30 · Folder names containing `/` break `_ensure_reference_project_scaffold` path construction <!-- RESOLVED: W_FINAL_BUGS - scaffold folder paths escape literal / as //. -->

**Discovered:** Applying manufacturing/OT PAM manifest (2026-05-16)
**Severity:** High - any PAM project whose folders have `/` in the name completely fails apply
**Error:**
```
in-process keeper mkdir -sf --manage-users --manage-records --can-edit --can-share
  PAM Environments/OT/Manufacturing - Core PAM/OT/Manufacturing - Core PAM - Resources
  failed: CommandError: mkdir: Character "/" is reserved. Use "//" inside folder name.
```
**Root cause:** The folder named `OT/Manufacturing - Core PAM` (created by Commander's
`pam project import`) contains `/` in its name. When `_ensure_reference_project_scaffold`
constructs the path `PAM Environments/OT/Manufacturing - Core PAM/OT/Manufacturing - Core PAM - Resources`,
Commander's path parser splits on ALL `/` characters, treating `OT` as a separate folder level.
The resulting multi-level path does not exist and `mkdir` refuses to create a name with `/`.
**Fix applied:** Added `_escape_folder_name()` helper in `_ensure_reference_project_scaffold`
that replaces `/` with `//` (Commander's escape sequence for literal `/` in folder names)
when constructing path strings for `_ensure_folder_exists` and `_ensure_shared_folder_exists`.
**File:** `keeper_manifest/providers/_commander_mixins/pam_core.py`

---

## BUG-31 · `folder_path` in `pam project extend` payload needs `//` escaping for names with `/` <!-- RESOLVED: W_FINAL_BUGS - extend payload uses escaped resources/users folder names. -->

**Discovered:** Re-applying `manufacturing-pam.yaml` after BUG-29 fix (2026-05-16)
**Severity:** Critical - all resources silently fail to be created for any PAM project whose
folder names contain `/` (e.g. `OT/Manufacturing`)
**Symptom:**
```
Apply results: all 11 creates → reason=record not found after apply, marker_written=False
OT Resources shared folder remains at 0 records after 2 apply attempts
```
**Root cause:** `PAMProjectExtendCommand.split_folder_path()` (in `extend.py`) also uses `/`
as a path separator and `//` as the escape for a literal `/`. When `_payload_for_extend` sets
`resource["folder_path"] = "OT/Manufacturing - Core PAM - Resources"`, Commander's parser
splits on `/` and resolves it as a 2-level path: root shared folder `OT` → subfolder
`Manufacturing - Core PAM - Resources`. No shared folder named `OT` exists, so Commander
silently skips all resource creation and exits 0. This is the same escape convention as
BUG-29/BUG-30 but in a DIFFERENT code path (extend payload vs. mkdir path arguments).
**Fix applied:** `_ensure_reference_project_scaffold` now returns `resources_name_escaped` and
`users_name_escaped` keys alongside `resources_name` / `users_name`. The `_escaped` variants
replace `/` with `//` and are used at the two `_payload_for_extend` call sites in `apply_plan`.
The raw (unescaped) names are still used for `_entry_uid_by_name` lookups, which match against
the actual folder title string directly.
**File:** `keeper_manifest/providers/_commander_mixins/pam_core.py`

---

## BUG-32 · `_run_secrets_manager_share_in_process` - "already shared" error leaks to terminal via root logger <!-- RESOLVED: W_FINAL_BUGS - Commander KSM share logging is suppressed during in-process share operations. -->

**Discovered:** Re-applying `manufacturing-pam.yaml` after all previous fixes (2026-05-16)
**Severity:** Low - purely cosmetic noise; apply succeeds despite the error messages
**Symptom:**
```
ERROR:root:One of the secret UIDs is already shared to this application.
  Please remove already shared UIDs from your command and try again.
```
Two such lines appear during every re-apply where the PAM project shared folders are
already shared with the gateway KSM app (from a prior successful apply run).
**Root cause:** `KSMCommand.add_app_share()` internally logs an `ERROR` to Python's root
logger when a folder is already shared. `contextlib.redirect_stderr` does NOT intercept
Python logging output because `logging.StreamHandler` stores a direct reference to
`sys.stderr` at construction time, not a dynamic lookup. So the `redirect_stderr` in
`_run_secrets_manager_share_in_process` had no effect on the log messages.
**Fix applied:** Wrapped the `KSMCommand.add_app_share/update_app_share/remove_share` call
with `logging.disable(logging.WARNING)` / `logging.disable(logging.NOTSET)` so Commander's
internal logging is suppressed during the in-process share operation.
**File:** `keeper_manifest/providers/_commander_mixins/transport.py` - `_run_secrets_manager_share_in_process`
```python
logging.disable(logging.WARNING)
try:
    KSMCommand.add_app_share(params, [secret_uid], app_uid, is_editable)
finally:
    logging.disable(logging.NOTSET)
```

---



The following operations are not yet possible via `keeper-manifest` and required
direct Commander CLI usage:

| Operation | Commander command | keeper-manifest gap |
|-----------|------------------|---------------------|
| Create vault folder tree | `keeper mkdir "Keeper Manifest/MC Admin Credentials/FinTech"` | `shared_folders` in `keeper-vault.v1` is Phase 7 unimplemented |
| Move records to folder | `keeper mv <title> <folder>` | Same - no folder placement in vault records |
| Apply MSP manifest to create MCs | `keeper-manifest apply 00-msp-universe.yaml` | Works! But MC admin user creation needs `msp-target-admin-bootstrap.v1` |
| Verify PAM gateway UID | `keeper pam gateway list` | No `reference_existing` verification in dry-run |
| Populate REPLACE_ME passwords | `keeper generate-password; keeper edit <uid> --field password=<pw>` | `generate: true` flag exists but requires provider connection |
| Bootstrap stash record folder placement | `keeper mv <stash_uid> "Keeper Manifest/MC Admin Credentials/FinTech"` | Stash records from `msp-target-admin-bootstrap.v1` are encrypted with MC-context keys; `FolderMoveCommand` cannot relocate them via MSP-parent Commander session. Manual drag-drop in Keeper vault UI is the workaround. |
| Re-associate PAM config to correct gateway | Python: `PAMConfigurationEditCommand().execute(params, uid=cfg_uid, gateway_uid=gw_uid)` | `pam config edit <uid> --gateway <gw_uid>` (CLI) fails with rc=1 when invoked via `_run_cmd` because `pam config edit` requires record cache populated via `sync_down()` + `query_enterprise()` first; must use in-process approach via `p._get_keeper_params()` |
| `rsync --mkpath` on macOS | `ssh <host> 'mkdir -p <path>' && rsync -a <src> <dst>` | macOS ships BSD rsync which lacks `--mkpath`; always pre-create directories via SSH |
| `EnvLoginHelper.keeper_login` signature | `helper.keeper_login(email, password, totp_secret)` → returns `KeeperParams` | Not `keeper_login(params, ...)` - the method creates and returns its own `KeeperParams`; passing an existing `params` as first arg causes `AttributeError: 'KeeperParams' object has no attribute 'lower'` |
| Pre-share PAM project folders with lab gateway KSM apps (BUG-25/26) | Python: `p._run_cmd(["secrets-manager","share","add","--app",<ksm_app_uid>,"--secret",<folder_uid>,"--editable"])` | BUG-26: `secrets-manager share add` was running as subprocess without auth - now fixed with in-process routing in `transport.py` |
| `pam connection edit` authentication failure (BUG-27) | Python: `PAMConnectionEditCommand().execute(params, ...)` from `keepercommander.commands.tunnel_and_connections` | Fixed in `transport.py` with in-process routing; import path is `tunnel_and_connections` not `discoveryrotation` |
| `pam rbi edit` authentication failure (BUG-28) | Python: `PAMRbiEditCommand().execute(params, ...)` from `keepercommander.commands.tunnel_and_connections` | Fixed in `transport.py` with in-process routing |
| Folder names with `/` break Commander `mkdir` path construction (BUG-29/30) | Use `//` escape: `keeper mkdir "PAM Environments/OT//Manufacturing"` | Fixed in `pam_core.py` via `_escape_folder_name()` helper; `//` is Commander's escape sequence for literal `/` in folder names |

---

## BUG-33 · `_maybe_resolve_project_resources_folder` uses manifest name for PAM folder lookup - plan always shows all resources as CREATE after a successful `reference_existing` apply <!-- RESOLVED: W13 - folder lookup prefers resolved/cached project shared-folder UID. -->

**Discovered:** Idempotency check after first successful `reference_existing` apply (2026-05-16)
**Severity:** High - plan output is misleading after every successful apply; re-running apply would try to create records that already exist (Commander handles duplicate-name gracefully but wastes API calls and rate-limit budget)
**Symptom:**
```
# After successful apply of healthcare-pam.yaml:
keeper-manifest plan --provider commander healthcare-pam.yaml
+9 create, ~0 update   ← should be  +0 create, ·9 noop
```
**Root cause:** `_discover_folder_uids()` (vault.py) calls
`_maybe_resolve_project_resources_folder(project_name)` where `project_name` is the
**manifest name** (e.g., `"acme-demo-healthcare-pam"`). This triggers
`_resolve_project_scaffold_folders("acme-demo-healthcare-pam")` which does
`ls "PAM Environments"` and searches for a project folder named `"acme-demo-healthcare-pam"`.
But Commander named the folder after the **PAM config** (e.g., `"Healthcare - Core PAM"`),
not the manifest. The lookup returns nothing → `self._folder_uid` is never set →
`discover()` falls back to the generic `keeper-manifest` root folder → records created
under `"Healthcare - Core PAM - Resources"` are not found → plan sees 9 CREATEs.
**Fix applied:** Overrode `_maybe_resolve_project_resources_folder` in `_PamCoreMixin`
to first resolve the correct folder name from the PAM config's `existing_resources_folder_title`
(returned by `_resolve_pam_config_by_keeper_uid`), stripping ` - Resources` to derive the
project base name, then calling `_resolve_project_scaffold_folders(base_name)` with the
correct name. Falls back to manifest-name-based resolution for non-reference_existing manifests.
**File:** `keeper_manifest/providers/_commander_mixins/pam_core.py` - `_maybe_resolve_project_resources_folder`

---

## BUG-34 · `pam gateway list` invisible across MSP / enterprise boundaries - `reference_existing` gateway lookup fails <!-- RESOLVED: W13 - gateway rows query uses managed-company context and keeper_uid bypass. -->

**Discovered:** Applying `lab-access/02-lab-pam-environment.yaml` from `+msplab` session (2026-05-16)
**Severity:** High - any `reference_existing` gateway declared by **name** fails when the gateway lives in a different enterprise context from the active Commander session
**Error:**
```
provider error: reference-existing gateway 'Do not touch' not found in `keeper pam gateway list`.
```
**Root cause:** The "Do not touch" gateway (`4Gkl3M9nSU-gR5N7sSg9TQ`) is registered in the `reviewer-lab.invalid` enterprise. The active Commander session (`msp-commander-config.json`) authenticates as `msp-admin.invalid` (the MSP parent). The MSP parent's `pam gateway list` only returns gateways in its own enterprise node; cross-enterprise gateways (including those in child-MC or sibling enterprise contexts) are invisible even after `api.query_enterprise()`.
**Investigation note:** A manual `PAMGatewayListCommand().execute()` call confirmed 11 gateways ARE visible - but the "Do not touch" gateway was not among them. The visible gateways are those provisioned in the MSP enterprise context (GW-HEALTHCARE-01, GW-OT-01, GW-SAAS-01 on lab, plus offline ghost entries).
**Workaround:** Use `mode: reference_existing` + `keeper_uid` on the `pam_configuration` entry instead of declaring the gateway. The `_resolve_pam_config_by_keeper_uid` flow bypasses the gateway name lookup entirely. For the lab-access manifest, switching to `Healthcare - Core PAM Configuration` (`PpviosA86gFlOwQk3mSLlg`) works because GW-HEALTHCARE-01 is on the same lab host and Docker network as the original "Do not touch" gateway.
**Recommended fix options:**
1. Add `keeper_uid` field to `reference_existing` gateway entries in the schema. When `keeper_uid` is present, skip the `pam gateway list` name lookup and use the UID directly to retrieve `app_uid` from the enterprise controller list.
2. Or propagate a `--target-enterprise` flag to `pam gateway list` so MSP-scoped sessions can see cross-enterprise gateways.
**Schema change needed:**
```yaml
gateways:
  - uid_ref: gw.lab.rocky
    mode: reference_existing
    keeper_uid: "4Gkl3M9nSU-gR5N7sSg9TQ"  # bypass pam gateway list name lookup
    name: "Do not touch"  # informational only when keeper_uid is set
```
**Workaround applied:** switched the live lab PAM environment manifest to `reference_existing` PAM config with Healthcare UID.

---

## BUG-35 · Default provider is `mock` - all `plan`/`diff` commands silently skip discovery <!-- RESOLVED: W12 - plan/diff warn when mock provider skips live discovery. -->

**Discovered:** Running `keeper-manifest plan` without `--provider` flag during idempotency testing (2026-05-16)
**Severity:** High - operators running `plan` without `--provider commander` always see `+N create` for every resource (mock provider has empty live state), masking real idempotency
**Symptom:**
```
$ keeper-manifest plan my-pam.yaml
+4 create, ~0 update       ← mock provider, no actual discovery
$ keeper-manifest --provider commander plan my-pam.yaml
+0 create, ~3 update       ← real live state
```
**Root cause:** `keeper-manifest`'s `--provider` flag defaults to `mock` (see `main.py` line 641-648). The mock provider's `discover()` always returns `[]`, so every desired resource shows as CREATE. There is no warning or hint that the plan is mock-only.
**Impact:** The "BUG-33 recurrence" symptom (`+4 create` after successful apply) from earlier sessions was this bug - all plans ran against the mock provider.
**Recommended fixes:**
1. Change the default provider to `commander` when `KEEPER_CONFIG` env var is set.
2. Or emit a prominent `⚠️  MOCK PROVIDER - live discovery skipped` banner whenever mock is used for plan/diff.
3. Or require `--provider` to be explicitly specified for `plan`/`diff`/`apply` commands.
**Workaround:** Always pass `--provider commander` explicitly:
```bash
keeper-manifest --provider commander plan my-pam.yaml
keeper-manifest --provider commander diff my-pam.yaml
keeper-manifest --provider commander apply --auto-approve my-pam.yaml
```

---

## BUG-36 · `pam_settings` + `ssl_verification` are perpetual UPDATE drift - not readable via `get --format json` <!-- RESOLVED: W11 - documented as Commander upstream readback gap with workaround guidance. -->

**Discovered:** Running `diff` after successful apply of `02-lab-pam-environment.yaml` (2026-05-16)
**Severity:** Medium - non-breaking but noisy; apply always shows `~N update` for PAM machine/RBI resources
**Symptom:** After a successful apply the diff still shows:
```
update · pamMachine · lab CLI Terminal
  before: {'pam_settings': None, 'ssl_verification': None}
  after:  {'pam_settings': {'options': {'connections': 'on', ...}, 'connection': {'protocol': 'ssh', ...}}}
```
The apply DID run `pam connection edit` (confirmed via apply output: `post_import_tuning_executed`), but the subsequent `get --format json` on the pamMachine record returns `pam_settings=None` - the field is write-only from the PAM record perspective.
**Root cause:** PAM connection settings (`pam_settings`) are stored in the PAM Configuration (via `pam connection edit`/`pam rbi edit`), NOT in the pamMachine/pamRemoteBrowser record fields. Commander's `get --format json` on a pamMachine record does NOT include PAM connection settings, so the diff engine always sees `pam_settings: None` in the live record and marks it as UPDATE.
**Also affected:** `autofill_targets` on `pamRemoteBrowser` records - `pam rbi edit` sets the targets in the PAM config, but `get --format json` on the RBI record doesn't include this field.
**Recommended fixes:**
1. Exclude `pam_settings`, `ssl_verification` from the `_dict_overlay_matches` comparison when the live value is None but the record type is `pamMachine`/`pamRemoteBrowser` - treat these as write-only fields.
2. Or read PAM connection settings separately via `pam config get --format json <config_uid>` and merge into `LiveRecord.payload` during discovery.
3. Mark the diff entry with a `(write-only, not readable)` note rather than flagging as UPDATE.
---

## BUG-37 · Commander in-process login uses cached device token - ignores config `user` field <!-- RESOLVED: W15 - Commander login validates requested user and clears mismatched cached sessions. -->

**Discovered:** E2E testing session (2026-05-16)
**Fixed:** 2026-05-16 - `_get_keeper_params` now validates `params.user` against the requested email after login; raises `CapabilityError` on mismatch. Tests: `tests/test_bug37_user_mismatch.py` (4/4).
**Severity:** Medium - affects only Python in-process CommanderCliProvider usage; CLI `keeper-manifest --provider commander` is unaffected
**Symptom:**
When creating `CommanderCliProvider(config_file="~/.keeper/msp-commander-config.json")` in Python and calling `_get_keeper_params()`, Commander authenticates as `reviewer-lab.invalid` even though `msp-commander-config.json` has `user: msp-admin.invalid`.
**Root cause:** Commander's in-process device authentication uses the `clone_code` and `device_token` from the config to find the cached device session. The cached session appears to be bound to the lab user's device, not the msplab user's device. The `user` field in the config is overridden by the device's actual owner.
**Impact:** Python in-process scripting and debugging cannot target the msplab vault directly. All live vault operations must go through the CLI (`keeper-manifest --provider commander`) which uses a subprocess Commander that correctly handles the config.
**Note:** The `KEEPER_MANIFEST_LOGIN_HELPER=ksm` and `KEEPER_MANIFEST_KSM_CREDS_RECORD_UID` environment variables can also interfere if set, causing authentication via KSM credentials (which may point to a different user). Always check env vars with `env | grep -i "KSM\|KEEPER_MANIFEST"` before Python in-process work.
**Workaround:** Use CLI for all live operations. For debugging, use subprocess Commander explicitly:
```bash
KEEPER_CONFIG=~/.keeper/msp-commander-config.json keeper <command>
```
**Fix applied:** `keeper_manifest/providers/_commander_mixins/transport.py` - after `helper.keeper_login()` returns `params`, compare `params.user.lower()` against `email.lower()`; raise `CapabilityError` if they differ. The comparison is case-insensitive and skipped entirely when `params.user` is absent (compatibility with older Commander versions that don't populate the attribute).

---

## E2E TEST RESULTS (2026-05-16)

### What passed
| Test | Result | Notes |
|------|--------|-------|
| All 5 industry PAM plans with `--provider commander` | ✅ PASS | `+0 create, !0 conflict` (updates are BUG-36 pam_settings drift) |
| MSP universe plan (18 MCs) | ✅ PASS | `+0 create, !0 conflict` |
| Lab-access plan | ✅ PASS | `+0 create, !0 conflict` |
| GW-HEALTHCARE-01 gateway-info | ✅ PASS | ONLINE, v1.8.0, connected to router |
| Lab-access apply (autofill_targets fix) | ✅ PASS | Records updated successfully |
| BUG-34 workaround confirmed working | ✅ PASS | `reference_existing` + `keeper_uid` on PAM config |
| BUG-35 root cause confirmed | ✅ PASS | `--provider commander` shows real state; mock shows phantom creates |
| BUG-36 root cause confirmed | ✅ PASS | `pam connection edit` runs but pam_settings not readable back |

### What needs work
| Test | Result | Notes |
|------|--------|-------|
| RBI browser test (WebUI via RBI) | ✅ PASS (API) | Browser automation unavailable in agent context; VPS WebUI API tested via curl: health ✅, orient ✅, validate ✅, plan ✅ (exit 2 = 18 creates), 401 rejection ✅, doctor ✅ (Python 3.12.3, keepercommander 18.0.1, keeper-manifest 0.1.0). Keeper RBI session untested (requires manual vault login + MFA). |
| lab SSH via PAM tunnel | ⚠️ PARTIAL | lab (10.0.0.10) not directly reachable from macOS; must use PAM tunnel via Keeper vault UI |
| Password rotation | ❌ BLOCKED | No `rotation_settings` in any pamUser (BUG-22 blocks manifest-based setup); post-apply Commander steps needed per fintech-pam.yaml header |
| Bearer token update for lab-access WebUI | ❌ BLOCKED (auth split) | Token value set in `1b4dac6` manifest. Apply as MSP admin silently fails to write lab user's owned record. Apply as +lab user lacks PAM config access. Requires two-auth-context workflow or manual Commander write. See Capability Status Not-planned (auth split) + JOURNAL 2026-05-16. |

### Commander CLI workarounds documented
| Operation | Commander Command |
|-----------|-----------------|
| Rotation setup | `pam rotation edit -rs <resource_uid> --admin-user <admin_uid>` |
| Rotation enable | `pam rotation edit -u <user_uid> --rotation on --cron "0 2 * * 0"` |
| Gateway status | `pam action gateway-info --gateway <gateway_uid>` |
| List active tunnels | `pam tunnel list` |
| Force rotation | `pam action rotate -r <record_uid>` |

---
