# Compatibility matrix

This page is the authoritative reference for which Python versions, Keeper Commander
releases, operating systems, and tenant configurations work with `keeper-manifest`.

**Package version covered:** 0.1.0 (`pyproject.toml` / PyPI). Commander pin:
`keepercommander==18.0.13` (git SHA in `.commander-pin` = tag `v18.0.13` /
`040221b0`). Lab may optionally preview untagged `upstream/release` for probes —
see [`ALIGNMENT_REGISTRY.md`](./ALIGNMENT_REGISTRY.md).

---

## 1. Python version compatibility

| Python | Keeper Manifest 0.1.0 | Notes |
|--------|-----------|-------|
| 3.13 | yes Tested | CI green (ubuntu-latest) |
| 3.12 | yes Tested | CI green (ubuntu-latest) |
| 3.11 | yes Tested | CI green (ubuntu-latest); minimum supported |
| 3.10 | no Not supported | `requires-python = ">=3.11"` hard gate in `pyproject.toml`; f-string syntax used in SDK requires 3.11+ |
| <3.10 | no Not supported | — |

`pyproject.toml` enforces the floor at install time; attempting `pip install` on
Python 3.10 or older will raise a resolver error before any SDK code runs.

---

## 2. Keeper Commander compatibility

| Commander version | Keeper Manifest 0.1.0 | Notes |
|------------------|-----------|-------|
| 18.0.13 (pinned) | yes Tested | Exact pin in `pyproject.toml` + `.commander-pin` (= public tag); offline audit + lab smoke on 18.0.13 (share-folder `-r`, vault `generate:true`) |
| 18.0.3 – 18.0.12 | yes Expected | Base floor 18.0.0 gate passes; rotation-info JSON, token add, native project export all present from 18.0.3 |
| 18.0.0 – 18.0.2 | warning Degraded | Runtime probes disable rotation-info JSON readback, `secrets-manager token add`, native `pam project export` |
| <18.0.0 (all 17.x) | no Not supported | Missing `pam gateway list --format json`, `pam config list --format json`, in-process `PAMProjectImportCommand` signatures |
| 19.x | no Blocked | `<19` ceiling per lockstep policy in COMMANDER.md; expect in-process class renames on major bump |

### Commander features required by Keeper Manifest

The SDK calls the following Commander surfaces. See `docs/COMMANDER.md` for the
full capability breakdown and `P3.1` readback bucket definitions.

**Subprocess (`keeper` binary ≥18.0.0 recommended):**

| Command | Used for |
|---------|---------|
| `keeper ls <folder_uid> --format json` | `discover` folder listing |
| `keeper get <uid> --format json` | Record fetch for discover + export |
| `keeper mkdir -uf/-sf …` | Scaffolding PAM Environments folder tree |
| `keeper rm --force <uid>` | Delete orphaned managed records (`apply --allow-delete`) |
| `keeper pam gateway list --format json` | Resolve `mode: reference_existing` gateway UID (18.0.0+) |
| `keeper pam config list --format json` | Resolve reference-existing PAM configuration UID (18.0.0+) |
| `keeper enterprise-info -n/-u/-r/-t -v --format json` | `keeper-enterprise.v1` discover; teams/roles/nodes |
| `keeper secrets-manager share add …` | Bind scaffolded shared folders to gateway KSM app |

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
| ~~pam rotation info --format=json~~ | **Resolved** — ships in Commander 18.0.3 (PR #2003); runtime probe supports_rotation_info_json() enables JSON readback automatically | — |
| Standalone JIT edit | No dedicated `pam jit edit` in Commander | Use manifest import/extend lifecycle for supported PAM resources |
| MSP apply (MC create/update/delete) | Requires tenant `msp_permits.allowed_mc_products` | Run `keeper-manifest plan --json`; apply via Keeper admin console |
| KSM config-output redemption | Console-owned by design; token add (18.0.3+, PR #2004), app create/update/delete, and share update are wired and probe-gated | Use Secrets Manager console for config-output redemption |

See `docs/COMMANDER.md` for the complete gap table and Commander pin-churn policy.

---

## 3. Operating system compatibility

| OS | Status | Notes |
|----|--------|-------|
| macOS (Apple Silicon + Intel) | yes Tested | Primary development environment |
| Linux (Ubuntu 22.04+) | yes Tested | CI runner (ubuntu-latest) |
| Windows | warning Untested | No CI coverage; PRs welcome. Subprocess shelling to the `keeper` binary requires the binary on `PATH`; path separators and shell quoting are untested |

---

## 4. MCP server compatibility

`keeper-manifest-mcp` (`keeper-manifest-mcp-server:main`) exposes a standard MCP stdio server.

| Dimension | Details |
|-----------|---------|
| Transport | `stdio` (default for `keeper-manifest-mcp`) |
| Protocol | MCP (Model Context Protocol) |
| Compatible clients | Any MCP-compliant client: Claude Desktop, AI assistant, custom MCP harnesses |
| Package | `mcp[cli]` — install separately if using the MCP server (not listed in default `pyproject.toml` dependencies); see `docs/MCP_SERVER.md` |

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
| `keepercommander` | 18.0.0 | <19 (pinned ==18.0.13) | Exact pin in pyproject.toml; runtime gate in CommanderCliProvider; 18.0.10+ required for pam connection ai; 18.0.13 adds CyberArk import, CNAPP, GitHub PAM configs, and native KSM usage surfaces |
| `click` | 8.1 | — | CLI framework |
| `pydantic` | 2.0 | — | Manifest models |
| `networkx` | 3.0 | — | DAG / graph operations |
| `pyyaml` | 6.0 | — | Manifest parsing |
| `rich` | 13.0 | — | Terminal renderer |
| `jsonschema` | 4.21 | — | Schema validation |
| `pyotp` | latest | — | TOTP auth helper |
| `keeper-secrets-manager-core` | 17.2.0 | <18 | Optional (`ksm` extra) |

---

## 7. Known upstream gaps (reference)

Short list; see `docs/COMMANDER.md` § "Known Commander gaps affecting Keeper Manifest" for the
authoritative table with workarounds.

- `pam rotation info --format=json` — resolved in Commander 18.0.3; probe-gated (17.x installs keep the human-readable fallback)
- MSP apply — requires tenant MSP product permit
- KSM config-output redemption — token and share operations are wired where Commander exposes native commands; config-output redemption remains console-owned
- `pam project export` — native on Commander 18.0.3; Keeper Manifest synthesises via `get` + `ls` on older installs

- Standalone JIT policy lifecycle — no Commander writer/readback contract (as of 18.0.13)
- `pam connection edit` flag for `allow_supply_user`; RBI protocol tunability — no flags in 18.0.13
- `pam config list` drops seconds from 6-part Quartz CRON (upstream bug KC-1342) — SDK normalizes before diff (see CMP-103)
- `pam cnapp` command tree ships in 18.0.12+; Keeper Manifest treats it as a candidate future CSPM/CNAPP bridge until schema/readback ownership is designed
