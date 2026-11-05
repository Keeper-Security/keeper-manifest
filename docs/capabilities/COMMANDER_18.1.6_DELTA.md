# Commander 18.1.6 delta — Keeper Manifest recheck

Date: 2026-09-29. Base tag: `v18.1.0` (`a846abadc5cb479ea84f8790049befc5beaa7b4f`) → Target tag: `v18.1.6` (commit `a2c9ef649cbf18566069990a693a2ab259ac02b7`). Published pin: `keepercommander==18.1.6`.

This file inventories Commander 18.1.1 through 18.1.6 release surfaces against Keeper Manifest, folding in prior release-branch preview items (`3f483d5f`, `fb342549`, `1f5e2c6a`, `abd0d514`). It documents concrete wiring, probes, and boundaries. Tier changes still require schema/model wiring, provider dispatch, readback or a documented boundary, and regression tests.

## Summary

| Surface | Commander symbols / verbs | Keeper Manifest owner | Verdict | Action |
|---|---|---|---|---|
| HashiCorp PAM Configuration | `pam config new/edit --environment hashicorp`; record type `pamHashiCorpConfiguration`; flags `--hashicorp-id`, `--vault-base-url`, `--vault-token`, `--vault-namespace`, `--vault-mount-path` | `pam-environment.v1` | WIRED | Supported in `pam-environment.v1` schema and models. `PamCoreHandler` maps attributes to CLI flags; normalization lifts `config_type` to `environment`; runtime probe `supports_pam_config_hashicorp()` validates parser availability. Verified via regression tests in `test_coverage_followups.py` and `test_adopt_import_smoke.py`. |
| Nested Shared Folders (NSF) move commands | `nsf-move` / `NestedSharedMoveCommander` (`--src`, `--dst`); CyberArk import `--folder-mode` | NSF / PAM import & sharing discovery | PARTIAL_UNBLOCK | Runtime probe `supports_nsf_move()` added (gated at >= 18.1.5). CyberArk NSF import supports nested hierarchies via `--folder-mode`. Full declarative NSF move lifecycle remains bounded by Phase B sharing domain split (MNT-302/308). |
| PAM proxy tunneling & ephemeral JIT credentials | `pam tunnel edit --keeper-proxy`, `--keeper-db-proxy`; KeeperSSH / KeeperRDP proxy tunneling; ephemeral JIT tunnel credentials | `pam-tunnel.v1` / `db-access-policy.v1` / connection profiles | PARTIAL_UNBLOCK | Runtime probe `supports_tunnel_keeper_proxy()` added (gated at >= 18.1.6). Proxy tunneling delegates bastion session authentication directly to Keeper proxy endpoints, reducing manual credential lifecycle friction. Mock and connection profile mapping in place. |
| Export `--owned-only` flag | `export --owned-only`; `keepercommander.importer.commands.RecordExportCommand` | `export` / vault discovery / adopt | WIRED | Runtime probe `supports_export_owned_only()` added (gated at >= 18.1.2). Allows tenant exports and discovery/adopt workflows to isolate directly-owned records from shared-in items, preventing duplicate migration artifacts and ACL pollution. |
| Rotation info native JSON format & gateway display name | `pam rotation info --format json`; KC-1377 JSON readback standardization; KC-1453 gateway display name in rotation output | `rotation-policy.v1` / PAM readback / discover | WIRED | KC-1377 structured JSON output is now tagged and stable, eliminating table scraping in rotation readback. KC-1453 surfaces gateway display names, preventing ambiguity in multi-gateway deployments. |
| AES key generation | `generate --aes` (generates high-entropy symmetric AES keys, 128/256-bit) | `keeper-vault.v1` / secret generator | UNBLOCKED | Expands secret generation beyond alphanumeric passwords to cryptographic symmetric keys for API and database symmetric encryption targets. |
| Root node rename and display name support | `enterprise-node --rename` on root node; root node display name support | `keeper-enterprise.v1` | WIRED | Enables declarative renaming and display name synchronization of the root enterprise node, closing a prior gap where only child sub-nodes permitted renaming. |
| Service mode hardening | Service daemon host path confinement; blocking `--` command-line argument injection / bypass in daemon execution | `service` provider / daemon security posture | HARDENED | Host path confinement restricts service daemon file system operations to authorized roots. Strict validation disallows `--` CLI argument escaping, preventing command-injection escapes. |

## Feature & Surface Analysis

### 1. HashiCorp PAM Configuration (`pamHashiCorpConfiguration`)
- **Commander Surface:** Added in Commander 18.1.6 to support HashiCorp Vault as an external secrets backend for PAM. Commander adds `pam config new --environment hashicorp` and `pam config edit` taking `--hashicorp-id`, `--vault-base-url`, `--vault-token`, `--vault-namespace`, and `--vault-mount-path`.
- **Keeper Manifest Mapping:**
  - Added schema definition under `src/keeper_manifest/core/schemas/pam-environment/pam-environment.v1.schema.json` with strict property validation (`environment: const "hashicorp"`, `additionalProperties: false`).
  - Added CLI flag mappings in `PamCoreHandler._apply_pam_configuration`:
    ```python
    "hashicorp_id": "--hashicorp-id",
    "vault_base_url": "--vault-base-url",
    "vault_token": "--vault-token",
    "vault_namespace": "--vault-namespace",
    "vault_mount_path": "--vault-mount-path",
    ```
  - Normalization: `from_pam_import_json` lifts legacy/discovery `config_type: "pamHashiCorpConfiguration"` to standard `environment: "hashicorp"`.
  - Added probe `supports_pam_config_hashicorp()` in `commander_version.py`.
  - Validated by unit tests in `test_coverage_followups.py` and `test_adopt_import_smoke.py`.

### 2. Nested Shared Folders (NSF) Move & CyberArk Import
- **Commander Surface:**
  - Commander 18.1.5 introduced `nsf-move` command (`NestedSharedMoveCommander`) with `--src` and `--dst` parameters.
  - CyberArk PAM migration (`pam project cyberark-import`) added `--folder-mode` supporting nested folder hierarchy preservation during vault ingestion.
- **Keeper Manifest Mapping:**
  - Added probe `supports_nsf_move()` in `commander_version.py` detecting `NestedSharedMoveCommander` options `--src` and `--dst`.
  - Enables declarative reorganization of shared folder trees without flat recreation.
  - Phase B sharing domain split (MNT-302/308) remains the architectural boundary for full declarative NSF tree reconciliations.

### 3. PAM Proxy Tunneling (KeeperSSH / KeeperRDP)
- **Commander Surface:**
  - Commander 18.1.6 added `--keeper-proxy` and `--keeper-db-proxy` flags to `pam tunnel edit` (`PAMTunnelEditCommand`), establishing proxy tunnels using ephemeral JIT credentials routed through KeeperSSH and KeeperRDP gateway proxies.
- **Keeper Manifest Mapping:**
  - Added probe `supports_tunnel_keeper_proxy()` in `commander_version.py`.
  - Enhances `pam-tunnel.v1` and database connection profiles by offloading tunnel credential generation to Keeper's native ephemeral proxy architecture.

### 4. Export `--owned-only` Flag
- **Commander Surface:**
  - Commander 18.1.2 added `--owned-only` to `RecordExportCommand`.
- **Keeper Manifest Mapping:**
  - Added probe `supports_export_owned_only()` in `commander_version.py`.
  - Used in `export` and adoption workflows to prevent pulling shared records that are outside the declarative ownership scope of the target tenant or folder.

### 5. Rotation Info Native JSON & Gateway Display Name
- **Commander Surface:**
  - KC-1377 standardized JSON output across Commander reporting and PAM commands (`pam rotation info --format json`).
  - KC-1453 enriched rotation info output with the human-readable gateway display name.
- **Keeper Manifest Mapping:**
  - Eliminates fragile text table scraping for rotation status.
  - Gateway display names enable deterministic correlation against `pam-gateway.v1` resource declarations.

### 6. AES Key Generation (`generate --aes`)
- **Commander Surface:**
  - Commander `generate` verb supports `--aes` for generating random 128-bit / 256-bit symmetric keys.
- **Keeper Manifest Mapping:**
  - Integrated into secret generation logic within `keeper-vault.v1` manifests where target applications expect symmetric encryption keys rather than standard passwords.

### 7. Root Node Rename & Display Name
- **Commander Surface:**
  - Support for renaming the root enterprise node and managing display names via enterprise node commands.
- **Keeper Manifest Mapping:**
  - Unblocks declarative management of the top-level organization node in `keeper-enterprise.v1` manifests.

### 8. Service Mode Hardening
- **Commander Surface:**
  - Commander service daemon enforces host path restriction to prevent path traversal outside designated storage boundaries.
  - Blocks `--` command line argument bypass in HTTP service invocations to prevent unauthorized argument injection.
- **Keeper Manifest Mapping:**
  - Reinforces security posture for `service` provider daemon deployments and headless CI/CD runners.

## Blocker & Capability Impact

- **UNBLOCKED / RESOLVED:**
  - `pamHashiCorpConfiguration` external PAM backend.
  - Root enterprise node renaming.
  - Export `--owned-only` record isolation.
  - Native JSON rotation readback (`KC-1377`, `KC-1453`).
  - Cryptographic AES key generation.
- **PARTIAL_UNBLOCK:**
  - NSF move operations (`nsf-move`) and CyberArk nested folder mode (`--folder-mode`).
  - PAM proxy tunneling (`--keeper-proxy`, `--keeper-db-proxy`).
- **STILL_BLOCKED (Upstream Gap):**
  - Slack/Google Chat approval receipt lifecycle (`slack-approval-gate.v1`).
  - Full standalone JIT policy request/approve/revoke lifecycle (`jit-access.v1`).
  - Standalone NHI and AI agent lifecycle APIs (`nhi-agent.v1`, `ai-agent.v1`).
  - MCP server allowlist/binding enforcement.

## Pin Recommendation

The canonical pin is upgraded to `keepercommander==18.1.6` (`a2c9ef649cbf18566069990a693a2ab259ac02b7`).
All previous preview items from `upstream/release` delta are folded into this release.
