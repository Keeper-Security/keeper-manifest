# Commander 18.2.2 delta — Keeper Manifest lockstep

Base tag: `v18.2.1` (`ba269195deda13bb9b5f3eae69e631b59288eb21`, `keepercommander==18.2.1`) -> target tag:
`v18.2.2` (`91c88da590876f7b75fbfb390ad0cfd762eb464a`). Published pin:
`keepercommander==18.2.2`.

> **Security warning — `property-file get --output`:** Commander's `property-file get --output FILE` follows symlinks without `O_NOFOLLOW`. Keeper Manifest **never** invokes `property-file get --output`.

## Release scope (`1.2.0` vs `1.2.1`)

- **Included in `1.2.0`:**
  1. **Commander `18.2.2` pin (`91c88da5`):** inherits upstream TLS verification hardening, `sync_down` revoked shared-folder key cleanup, SCIM display-name fallback hardening, `O_NOFOLLOW`/`0o600` first-run config creation, and NSF `forbid_rsa` EC-key selection.
  2. **Windows & POSIX boundary hardening:** hardened NTFS/non-`dirfd` boundary checks and apply lock handling.
  3. **Universal Secret Sync `skipped_records` readback (`KC-1599`):** reports `skipped_count`, validated `record_uid` (filtered against `known_record_uids` when supplied, else `"unverified"`; malformed UIDs become `"invalid"` when `known_record_uids` is `None`, or `"unverified"` otherwise), and strictly allowlisted machine `reason_code` (`gateway_kdnrm_uss_invalid_property_file_json`, else `"unknown"`) from `pam universal-sync-config list` and `pam universal-sync-run` (supporting both top-level lists and JSON-encoded `"data"` strings), omitting free-form `record_title` and `reason` text. Warning logs emit only `skipped_count` and allowlisted reason-code counts.
  4. **Compatibility safeguards:** treats existing Vault `propertyFile` `keyValuePairs` fields as secret-bearing across redaction/plan/JSON/diff outputs, preserves untouched live `keyValuePairs` on unrelated updates without triggering spurious drift, tolerates existing PAM records carrying router-side `pamProfile` metadata or empty `pamSettings`, and remains compatible with Commander `18.2.2` `params.ssl_verify=None` and `TrashObservation`.
- **Implemented in `1.2.1`:**
  1. **`propertyFile` variable-group CRUD (`KC-1599`):** declarative schema/model CRUD for `propertyFile` `property_groups` (`keyValuePairs` variable groups) with immutable group ID reconciliation and SHA-256 digest comparison/redaction (`<redacted>`, `<redacted:changed>`, `<redacted:set>`). Keeper Manifest still **never** invokes `property-file get --output`.
  2. **`pam profile` linking (`KC-1593`):** opt-in `--pam-profile` on first configuration (`pam_profile: true` in `pam-connection-profile.v1` / `pam-environment.v1` / `rotation-policy`) and UID-only `pam profile link`/`unlink` (`pam_profile_uid_ref`) with canonical 22-char UID enforcement, live `revision` preconditions, structured `PLS_OK` / `PLS_*` status checks, and fresh `TunnelDAG` post-mutation readback.

## Dependency & license delta

Exact diff across upstream `requirements.txt` and `setup.cfg`:

```diff
+tomli; python_version < "3.11"
```

- **Package:** `tomli` (MIT license; lazily imported in `keepercommander/property_file.py` on Python `< 3.11`; Python 3.11+ uses stdlib `tomllib`).
- **Impact on Keeper Manifest:** `pyproject.toml` sets `requires-python = ">=3.11"`, so `tomli` is not installed directly as a `keepercommander` requirement on supported runtimes (`uv.lock` already resolves `tomli` transitively for other packages). No `NOTICE` or `deptry` change is required.

## Capability snapshot delta (`scripts/sync_upstream.py`)

- `commander_sha`: `ba269195` -> `91c88da5`
- New flag detected on `PAMConnectionEditCommand` (`pam connection edit`):
  - `--pam-profile` (`dest: "pam_profile"`, `type: "flag"`, `required: false`)

Note: `scripts/sync_upstream.py` inspects the curated set of 16 commands and 5 groups, so `property-file`, `pam profile`, `pam rotation edit`, `pam universal-sync-*`, `audit-log`, `mysql`/`postgresql`, and `--batch-file` are inventoried below.

## Upstream commits (`v18.2.1..v18.2.2` — 26 commits)

| Commit | Upstream Subject | Keeper Manifest Disposition |
|---|---|---|
| `df0d4a5b7c` | `KC-1599 Property File records: variable groups CRUD matching Vault 18.7.0, USS skipped records` | **Implemented (`1.2.0` + `1.2.1`)** (USS `skipped_records` readback + `keyValuePairs` redaction/preservation safeguards in `1.2.0`; `propertyFile` `property_groups` variable-group CRUD implemented in `1.2.1`; never invokes `property-file get --output`) |
| `b70472d064` | `KC-1599 Support only the Vault group format; trim exactly like JavaScript` | **Implemented in `1.2.1`** (`propertyFile` `property_groups` variable-group CRUD) |
| `0e3c53c31e` | `Merge pull request #2674 from Keeper-Security/KC-1599` | **Merge commit** for `KC-1599` |
| `de5cd7b583` | `Fix nsf-share-folder to a user on a tenant that forbids RSA` | **Inherited via pin** (EC key selection when `forbid_rsa` is enabled) |
| `a53de483a2` | `Merge pull request #2698 from Keeper-Security/KC-1608` | **Merge commit** for `KC-1608` |
| `109048b770` | `KC-1585: Show complete scripts in approval prompts (#2656)` | **Excluded** (interactive TTY `connect`/`ssh` prompt formatting only; never invoked by Manifest) |
| `9a1d871464` | `Merge pull request #2703 from Keeper-Security/connect-command-comment-fix` | **Merge commit** for `KC-1585` |
| `c213bd56cc` | `KC-1593: Implement PAM profile linking functionality and update related data structures` | **Implemented in `1.2.1`** (existing `pamProfile` metadata / empty `pamSettings` tolerated safely in `1.2.0`; `--pam-profile` + UID-only `pam profile link`/`unlink` with live `revision` preconditions, structured `PLS_*` checks, and post-mutation readback implemented in `1.2.1`) |
| `28516f49ae` | `Merge pull request #2705 from Keeper-Security/KC-1593-pam-profile-link-release` | **Merge commit** for `KC-1593` |
| `606e89d136` | `Warn user about using legacy commands. KC-1616` | **Excluded** (CLI `do_command()` wrapper for `rotate`/`connect`/`ssh`/`ssh-agent`/`rdp`/`rsync`/`mysql`/`postgresql`; not invoked by in-process Manifest) |
| `ab28558510` | `Limit --insecure and other TLS-disabling settings to Keeper servers only. KC-1617` | **Inherited via pin** (`params.ssl_verify` / `certificate_check` return `False \| str \| None` where `None` means verify-on; Manifest has zero truthiness checks on either attribute) |
| `09a40b2993` | `Enforce SSL certificate validation for MySQL rotation plugin. KC-1618` | **Inherited via pin** (default `'required'` TLS verification) |
| `aa5a548581` | `Support TLS connection verification for 'mysql' and 'postgresql' commands. KC-1619` | **Excluded** (interactive DB shell commands; never invoked by Manifest) |
| `f2c5906fe8` | `Require confirmation when loading config.json file from custom location. KC-1620` | **Excluded** (lives strictly in `__main__.py:get_params_from_config()`; Manifest instantiates `KeeperParams` + `load_config_properties()` directly) |
| `b61f665704` | `Require encrypted connection and verify server certificate for MSSQL rotation plugin. KC-1621` | **Inherited via pin** (`encryption='require'` + `FREETDSCONF` cert verification) |
| `5f424415f3` | `Require encrypted connection and verify server certificate for PostreSQL rotation plugin. KC-1622` | **Inherited via pin** (`sslmode='verify-full'` + `sslrootcert` by default) |
| `8777b7245f` | `Require TLS connection and verify server certificate for Oracle rotation plugin. KC-1623` | **Inherited via pin** (forces `protocol='tcps'` and verifies cert/DN by default) |
| `5de99f2062` | `sync_down keeps a shared folder after user loses acceess to it. KC-1610` | **Inherited via pin** (clears unencrypted keys and revoked team shared-folder keys) |
| `230a67f5bf` | `Splunk HEC setup falls back to plaintext HTTP. KC-1624` | **Excluded** (`audit-log --allow-http` plaintext opt-in not exposed; Manifest remains HTTPS-only for SIEM/Splunk HEC) |
| `ad383b7ab6` | `SCIM display-name fallback can rebind a replacement group to a privileged team. KC-1625` | **Inherited via pin** (restricts display-name fallback matching to groups without `external_id`) |
| `d8f71516cb` | `First-run config creation exposes device credentials before permissions are restricted. KC-1626` | **Inherited via pin** (`O_NOFOLLOW` + `0o600` in `store_config_properties()`) |
| `a9b7a353f9` | `Prevent same-named  file from hijacking Commander sync-down and other commands (#2676) (#2708)` | **Excluded** (CLI `__main__.py` invocation wrapper; not invoked by in-process Manifest) |
| `84393fecd4` | `MM-63 Delinea Daybreak review fixes: MM-65, MM-73, MM-85 & MM-86 (#2709)` | **Excluded** (one-shot Thycotic/Delinea migration importer; outside declarative Manifest surface) |
| `526d244da8` | `Add --batch-file option to run commands from a file explicitly.` | **Excluded** (CLI `__main__.py` wrapper; not invoked by in-process Manifest) |
| `9c03cdca56` | `Release 18.2.2` | **Release bump commit** |
| `91c88da590` | `Merge pull request #2711 from Keeper-Security/release` | **Pinned target commit** |

## Explicitly excluded `v18.2.2` items

- **`KC-1624` (`audit-log --allow-http`):** Keeper Manifest enforces HTTPS-only endpoints for SIEM/Splunk HEC; plaintext HTTP opt-in is intentionally not exposed.
- **`KC-1619` (`mysql` / `postgresql --tls-verify`) & `KC-1585` (full-script approval prompts):** Interactive TTY shell/connect surfaces never invoked by Keeper Manifest.
- **`--batch-file` / `#2676` (`#2708`), `KC-1620` (`is_trusted_cwd_config`), & `KC-1616` (`DESTRUCTIVE_LEGACY_COMMANDS`):** CLI `__main__.py` and `cli.do_command()` wrappers not invoked by Keeper Manifest's in-process `KeeperParams` / `load_config_properties()` / `Command.execute()` paths.
- **`MM-63` (`#2709` Delinea Daybreak fixes):** One-shot Thycotic/Delinea migration importer outside the declarative Manifest surface.
- **`property-file get --output`:** Follows symlinks without `O_NOFOLLOW`; Keeper Manifest never invokes it.

## TLS scope verification (`KC-1617`)

In Commander `18.2.2`, `params.ssl_verify` and `RestApiContext.certificate_check` return `False | str | None` where `None` means verify using the default trust store (only `is False` disables verification). Case-insensitive search across `src/keeper_manifest/` confirmed zero references to `ssl_verify`, `certificate_check`, or `VERIFY_SSL` (the only similar parameters are unrelated boolean defaults `verify_ssl: bool = True` in `migrate/from_cyberark.py` and `verify_ssl_certs: bool = True` in `secrets/_ksm_oidc_shim.py`).

## Atomic cutover checklist

1. Bump `keepercommander==18.2.2` in `pyproject.toml`, lock `uv.lock`, sync `.venv`, and export `examples/deploy/requirements-pinned.txt`.
2. Update `.commander-pin` to `91c88da590876f7b75fbfb390ad0cfd762eb464a` and re-run `scripts/sync_upstream.py`.
3. Register `COMMANDER_18.2.2_DELTA.md` in `mkdocs.yml` and `docs/documentation-index.md`, link it from `docs/capabilities/COMMANDER.md`, and update active `18.2.2` references while preserving historical `18.2.1`/`18.2.0`/`18.1.x` delta docs.
4. Update exact-pin contract tests (`test_commander_sdk_contract.py`, `test_e2e_r1_r4_acceptance.py`, `test_doctor.py`, `test_release_artifacts.py`, `test_install_matrix_resolver.py`, `test_untrusted_checkout_followup.py`).
