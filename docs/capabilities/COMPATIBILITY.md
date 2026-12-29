# Compatibility matrix

This page is the authoritative reference for which Python versions, Keeper Commander
releases, operating systems, and tenant configurations work with `keeper-manifest`.

**Package version covered:** see `pyproject.toml`. Commander pin: `keepercommander==18.2.2` (upstream SHA in `.commander-pin` = `91c88da590876f7b75fbfb390ad0cfd762eb464a`); run `keeper-manifest doctor` for installed runtime versions.

---

## 1. Python version compatibility

| Python | Supported | Notes |
|--------|-----------|-------|
| 3.14 | yes Tested | CI green (ubuntu-latest) |
| 3.13 | yes Tested | CI green (ubuntu-latest) |
| 3.12 | yes Tested | CI green (ubuntu-latest) |
| 3.11 | yes Tested | CI green (ubuntu-latest); minimum supported |
| 3.10 | no Not supported | `requires-python = ">=3.11"` hard gate in `pyproject.toml`; f-string syntax used in SDK requires 3.11+ |
| <3.10 | no Not supported | - |

`pyproject.toml` enforces the floor at install time; attempting `uv pip install` on
Python 3.10 or older will raise a resolver error before any SDK code runs.

---

## 2. Keeper Commander compatibility

| Commander version | Supported | Notes |
|------------------|-----------|-------|
| 18.2.2 (pinned) | yes Tested | Exact pin in `pyproject.toml` + `.commander-pin` (= public tag `v18.2.2`); offline audit and runtime probes |
| 18.2.1 | yes Tested | Prior pin (`ba269195deda13bb9b5f3eae69e631b59288eb21`); superseded by `18.2.2` pin (TLS/SCIM/sync_down hardening, hardened USS `skipped_records` readback, and compatibility safeguards in `1.2.0`; `KC-1599` `property_groups` variable-group CRUD & `KC-1593` `pam profile` implemented in `1.2.1`) |
| 18.2.0 | yes Tested | Prior pin (`f9710f7ccfeadec8821748702b222e289b3a188f`); superseded by `18.2.1` and `18.2.2` security and bugfix patch releases |
| Commander installs exposing the required probed surfaces | yes Expected | The required feature-floor gate passes; rotation-info JSON, token add, and native project export are probe-detected |
| older Commander installs | warning Degraded | Runtime probes disable rotation-info JSON readback, `secrets-manager token add`, native `pam project export` |
| Commander installs missing required PAM JSON/import surfaces | no Not supported | Missing `pam gateway list --format json`, `pam config list --format json`, in-process `PAMProjectImportCommand` signatures |
| 19.x | no Blocked | `<19` ceiling per lockstep policy in COMMANDER.md; expect in-process class renames on major bump |

### Commander features required by Keeper Manifest

The SDK calls the following Commander surfaces. See `docs/capabilities/COMMANDER.md` for the
full capability breakdown and `P3.1` readback bucket definitions.

**Subprocess (`keeper` binary with JSON-capable PAM commands recommended):**

| Command | Used for |
|---------|---------|
| `keeper ls <folder_uid> --format json` | `discover` folder listing |
| `keeper get <uid> --format json` | Record fetch for discover + export |
| `keeper mkdir -uf/-sf ...` | Scaffolding PAM Environments folder tree |
| `keeper rm --force <uid>` | Delete orphaned managed records (`apply --allow-delete`) |
| `keeper pam gateway list --format json` | Resolve `mode: reference_existing` gateway UID (requires the named Commander command/API) |
| `keeper pam config list --format json` | Resolve reference-existing PAM configuration UID (requires the named Commander command/API) |
| `keeper enterprise-info -n/-u/-r/-t -v --format json` | `keeper-enterprise.v1` discover; teams/roles/nodes |
| `keeper secrets-manager share add ...` | Bind scaffolded shared folders to gateway KSM app |

**In-process (`keepercommander` Python module):**

| Class / function | Used for |
|-----------------|---------|
| `PAMProjectImportCommand.execute` | Create PAM project scaffold |
| `PAMProjectExtendCommand.execute` | Add resources to existing configuration |
| `api.login` (via `deploy_watcher.py`) | Bootstrap `KeeperParams` for the provider |
| `record_management.update_record` | Write `keeper_declarative_manager` ownership marker |
| `api.query_enterprise` | MSP discover (managed companies slice) |

**Known upstream gaps (exit 5 + `next_action` on stderr):**

| Gap | Status | Workaround |
|-----|--------|-----------|
| ~~pam rotation info --format=json~~ | **Resolved** - ships in Keeper Commander (PR #2003); runtime probe supports_rotation_info_json() enables JSON readback automatically | - |
| Standalone JIT edit | No dedicated `pam jit edit` in Commander | Use manifest import/extend lifecycle for supported PAM resources |
| MSP apply (MC create/update/delete) | Requires tenant `msp_permits.allowed_mc_products` | Run `keeper-manifest plan --json`; apply via Keeper admin console |
| KSM config-output redemption | Console-owned by design; token add (probe-gated, PR #2004), app create/update/delete, and share update are wired and probe-gated | Use Secrets Manager console for config-output redemption |

See `docs/capabilities/COMMANDER.md` for the complete gap table and Commander pin-churn policy.

---

## 3. Operating system compatibility

| OS | Status | Notes |
|----|--------|-------|
| macOS (Apple Silicon + Intel) | yes Tested | Primary development environment |
| Linux (Ubuntu 22.04+) | yes Tested | CI runner (ubuntu-latest) |
| Windows | warning Untested | No CI coverage; PRs welcome. Subprocess shelling to the `keeper` binary requires the binary on `PATH`; path separators and shell quoting are untested |

---

## 4. MCP server compatibility

`keeper-manifest-mcp-server` (`keeper_manifest_mcp_server.server:main`, also launched via `keeper-manifest mcp serve`) exposes the single Keeper Manifest MCP stdio server (17 read-only and propose-only tools, `APPLY_BLOCKED = True`).

| Dimension | Details |
|-----------|---------|
| Transport | `stdio` (default for `keeper-manifest-mcp-server` and `keeper-manifest mcp serve`) |
| Protocol | MCP (Model Context Protocol) |
| Safety boundary | `APPLY_BLOCKED = True`; `assert_no_apply()` blocks `keepercommander` imports in the MCP parent process |
| Compatible clients | Any MCP-compliant client: Claude Desktop, Cursor, AI assistants, custom MCP harnesses |
| Package | `keeper-manifest-mcp-server` (`mcp>=1.0`) - install alongside `keeper-manifest`; see [`MCP_SERVER.md`](../mcp/MCP_SERVER.md) |

---

## 5. Keeper tenant requirements

| Feature / manifest family | Tenant requirement |
|--------------------------|-------------------|
| `pam-environment.v1` | PAM add-on enabled on tenant |
| `msp-environment.v1` | MSP license + `msp_permits.allowed_mc_products`; MSP admin login required for `validate --online` |
| `keeper-enterprise.v1` | Enterprise license; `enterprise-info` access |
| `keeper-vault.v1` | Any tier; `login` record type |
| `keeper-ksm.v1` | KSM (Secrets Manager) add-on enabled |

---

## 6. Dependency floor summary

| Package | Minimum | Ceiling | Notes |
|---------|---------|---------|-------|
| `keepercommander` | Required feature floor | See `pyproject.toml` (pinned `==18.2.2`) | Exact pin in `pyproject.toml`; runtime gate in `CommanderCliProvider`; AI connection, HashiCorp PAM, RBI/RDP/USS/SaaS/NSF, and import/report surfaces are probe-gated |
| `click` | 8.1 | - | CLI framework |
| `pydantic` | 2.0 | - | Manifest models |
| `networkx` | 3.0 | - | DAG / graph operations |
| `pyyaml` | 6.0 | - | Manifest parsing |
| `rich` | 13.0 | - | Terminal renderer |
| `jsonschema` | 4.21 | - | Schema validation |
| `pyotp` | latest | - | TOTP auth helper |
| `keeper-secrets-manager-core` | See `pyproject.toml` | See `pyproject.toml` | Optional (`ksm` extra) |

---

## 7. Known upstream gaps (reference)

Short list; see `docs/capabilities/COMMANDER.md` § "Known Commander gaps affecting Keeper Manifest" for the
authoritative table with workarounds.

- `pam rotation info --format=json` - resolved in Keeper Commander; probe-gated (older Commander installs keep the human-readable fallback)
- MSP apply - requires tenant MSP product permit
- KSM config-output redemption - token and share operations are wired where Commander exposes native commands; config-output redemption remains console-owned
- `pam project export` - native on Keeper Commander; Keeper Manifest synthesises via `get` + `ls` on older installs

- Standalone JIT policy lifecycle - no Commander writer/readback contract
- `pam connection edit` flag for `allow_supply_user`; RBI protocol tunability - no Commander flags
- `pam config list` drops seconds from 6-part Quartz CRON (upstream bug KC-1342) - SDK normalizes before diff (see CMP-103)
- `pam cnapp` command tree is probe-detected; Keeper Manifest treats it as a candidate future CSPM/CNAPP bridge until schema/readback ownership is designed
