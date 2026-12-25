# Commander 18.1.11 delta — Keeper Manifest recheck

Base tag: `v18.1.9` (`ba6c3a944ba359bbd3d8b3b261a30839f926f8ea`) -> intermediate tag:
`v18.1.10` (`b92a3706eaa802903d43abd64385d5077def1944`) -> target tag:
`v18.1.11` (`ff5baded1b53a905c0bbe4e5fcca5bde74436766`). Published pin:
`keepercommander==18.1.11`.

This inventory covers 26 upstream commits: 15 through `v18.1.10` and 11 through
`v18.1.11`, including release/version commits. It records upstream behavior and
Keeper Manifest impact; a pin upgrade alone does not add manifest fields,
provider operations, or new live-tenant proof. The historical
[18.1.9 delta](COMMANDER_18.1.9_DELTA.md) remains the record of earlier wiring.

## Summary

| Surface | Commander symbols / verbs | Keeper Manifest owner | Verdict | Action |
|---|---|---|---|---|
| NSF ownership and folder-name collision defenses | `mkdir`, `mv`, `ln`, `record-add --folder` | `keeper-vault.v1`, `keeper-drive.v1`, `keeper-sharing.v1` | HARDENED UPSTREAM | Retain ownership/refusal gates; use exact pinned source contracts. |
| PAM project extension and membership | `pam project extend`, `apply-membership --pam-project`, `--safes`, `--list-safes` | `pam-environment.v1`, `keeper-sharing.v1` | FIXED / NEW UPSTREAM | Existing extend calls inherit corrected status; new membership switches need separate manifest design. |
| PAM execution and Service Mode validation | `FILEDATA`, `request_validation.py` | `pam-environment.v1`, `CommanderServiceProvider` | HARDENED UPSTREAM | Preserve fail-closed provider behavior and verify service error contracts before live use. |
| Rotation configuration and SSH arguments | `pam action rotate`, SSH key rotation plugin | `rotation-policy.v1` | FIXED / HARDENED UPSTREAM | Existing rotation calls inherit upstream corrections; no new schedule fields. |
| Classic-to-NSF folder conversion | `nsf-convert-folder` | `keeper-vault.v1`, `keeper-drive.v1` | NEW UPSTREAM | Distinct from existing record `nsf-convert`; not automatically exposed as a new manifest operation. |
| Federated KSM clients and Service Mode login | `commands/ksm.py`, `federated_login.py` | `keeper-ksm.v1`, service transport | NEW UPSTREAM | Federated client lifecycle and authentication remain subject to documented provider support. |
| Export batching, empty folders, memberships | `import`, `export`, `download-membership` | `keeper-vault.v1`, `keeper-drive.v1`, `keeper-sharing.v1` | IMPROVED UPSTREAM | Review round-trip behavior; no automatic adoption of new flags. |
| Login, self-share, migration and updater changes | `login --skip-scan`, `ShareFolder`, `ApplyMembership`, Delinea importer, `update` | Provider authentication / operator tooling | MIXED | Authentication fixes are inherited; optional operator commands remain separate. |

## Feature & Surface Analysis

### 1. Commander 18.1.10 — 15 commits

- PR [#2445](https://github.com/Keeper-Security/Commander/pull/2445), commit `132b3e9`
  (`KC-1504`, `KC-1519`, `KC-1526`): prevents NSF ownership bypass and
  attacker-shared folder-name collisions in `mkdir`, `mv`, `ln`, and
  `record-add --folder`. `keeper-vault.v1`, `keeper-drive.v1`, and
  `keeper-sharing.v1` depend on reliable folder resolution and ownership checks;
  Keeper Manifest's own ownership markers and destructive-operation gates remain required.
- PR [#2496](https://github.com/Keeper-Security/Commander/pull/2496), commit `40562f9`
  (`KC-1492`): corrects the successful `pam project extend` return status.
  Existing `pam-environment.v1` extend dispatch benefits without changing schema or plan semantics.
- PR [#2501](https://github.com/Keeper-Security/Commander/pull/2501), commit `77ba109`:
  adds PAM project shared-folder membership selection via `apply-membership --pam-project`,
  `--safes`, and `--list-safes`. Keeper Manifest probes these options via
  `supports_apply_membership_pam_project()` (`apply_membership_pam_project`);
  declarative `keeper-sharing.v1` / `migrate from-cyberark` field wiring remains a
  separate design step.
- Commit `8864f12`: `pam action rotate` uses the rotation settings' configuration.
  This corrects config selection for `rotation-policy.v1` workflows that reach that upstream path.
- Commit `12ca592`: `TunnelGraph` reads its meta edge by path so JIT/AI settings
  cannot shadow it. PAM environment and tunnel graph consumers inherit the lookup fix.
- PR [#2517](https://github.com/Keeper-Security/Commander/pull/2517), commit `c40df9d`:
  batches export operations. PR [#2476](https://github.com/Keeper-Security/Commander/pull/2476),
  commit `2ed725d`: adds `import`/`export --include-empty-folders` (probed via
  `supports_export_include_empty_folders()`). Vault, drive, and sharing round trips can
  benefit where those Commander paths are used; additional flags require explicit provider mapping.
- PR [#2478](https://github.com/Keeper-Security/Commander/pull/2478), commit `f5ffdf5`
  (`MM-5`): Delinea Secret Server migration phase 1, including `import --add-users`,
  `import --add-teams`, and `download-membership --workers`. This operator migration
  path does not establish a Keeper Manifest adoption/readback contract.
- Commit `69f5978`: `loginv3` preserves alternate login type after device approval.
  Commit `cb07cef`: resets the enterprise loader on login. Both affect provider
  session initialization without changing manifest schemas.
- Commit `b193cb1`: suppresses `ksm` invalid-argument errors. Keeper Manifest still
  validates inputs and treats provider failures through its existing error envelope.
- Commit `6de1d92`: preserves the full subcommand name in usage output.
  Commits `4f85730` and `b92a370`: add the `update` command and installer.
  Commit `476e83a` records release `18.1.10`. Package-managed exact pins remain authoritative.

### 2. Commander 18.1.11 — 11 commits

- PRs [#2514](https://github.com/Keeper-Security/Commander/pull/2514) /
  [#2533](https://github.com/Keeper-Security/Commander/pull/2533), commit `02a02cf`
  (`KC-1532`, `KC-1533`, `KC-1535`, `KC-1543`): prevents PAM `FILEDATA` host path
  bypass (`attachments`/`scripts`), returns JSON `{"error": ...}` for failed
  `pam action saas config --format json` lookups, and hardens `request_validation.py`.
  Keeper Manifest aligns fail-closed behavior in two places:
  1. `discover_saas_rotation()` explicitly raises `CapabilityError` on `{"error": ...}`
     JSON payloads rather than treating them as an empty config list.
  2. `_service_mode_command_payload()` rejects local `attachments`/`scripts` host paths
     in Service Mode PAM `FILEDATA` payloads before HTTP submission.
  Local source checks do not prove a hosted daemon was upgraded.
- PR [#2541](https://github.com/Keeper-Security/Commander/pull/2541), commit `b2b3b1b`:
  prevents SSH option injection in the SSH key rotation plugin. Rotation operations
  inherit this security fix when executed by the upgraded Commander runtime.
- PR [#2540](https://github.com/Keeper-Security/Commander/pull/2540), commit `995e245`
  (`KC-1530`): adds `nsf-convert-folder` (`NestedShareFolderConvertCommand`) for
  classic-to-NSF folder conversion, registers `nsf-convert-record` as the canonical
  record conversion verb (keeping `nsf-convert` as a deprecated alias), moves
  `conversion_commands` under `nested_share_folder/conversion/`, and **blocks all
  permanent NSF conversions (`nsf-convert`, `nsf-convert-record`, `nsf-convert-folder`)
  through Commander Service Mode** (`Verifycommand.validate_nsf_convert_command`).
  Keeper Manifest updates `commander_version.py` (`supports_nsf_convert_folder()`),
  `keeper_drive.py` / `vault.py` (`convert_folder_to_nsf()` / `nsf_convert_folder()`),
  and `_service_mode_command_payload()` (fail-closed pre-flight block on Service Mode
  NSF conversions). Declarative `keeper-vault.v1` / `keeper-drive.v1` schemas do not
  gain a folder-conversion field merely from the pin.
- PR [#2536](https://github.com/Keeper-Security/Commander/pull/2536), commit `5d31927`:
  adds federated OIDC KSM clients in `commands/ksm.py` (`add_federated_client` and
  `AppClient.authType` / `oauthBinding` / `allowedAccessType` protobuf readback fields).
  Commit `3ecf927` adds Service Mode federated login in `keepercommander.federated_login`.
  Keeper Manifest probes both surfaces via `supports_ksm_federated_clients()` and
  `supports_service_mode_federated_login()`. `keeper-ksm.v1` and `spiffe-binding.v1`
  retain their documented tiers until declarative OIDC client schema, lifecycle, and
  live-tenant proof are designed and verified.
- Commits `655531a` and `319684a`: add self-share support in `ShareFolder` and
  `ApplyMembership`. Existing `keeper-sharing.v1` calls inherit the fix cleanly with no
  stale self-share workaround to remove; desired-state ownership and readback still apply.
- PR [#2413](https://github.com/Keeper-Security/Commander/pull/2413), commit `dbd8e90`
  (`KC-1480`): adds `login --skip-scan` (probed via `supports_login_skip_scan()`).
  Commit `8876114`: automatically activates existing account passkeys on login.
  Keeper Manifest does not silently opt into `--skip-scan`.
- Commits `376e2c8` and `ff5baded` record release `18.1.11` and PR
  [#2547](https://github.com/Keeper-Security/Commander/pull/2547).

## Provider & Capability Impact

- `CommanderCliProvider`: subprocess calls execute the pinned package's command
  behavior; source/parser contracts catch renamed or removed flags. New commands
  require explicit dispatch and readback integration before being advertised.
- `CommanderLibraryProvider`: in-process imports inherit folder, rotation,
  membership, graph, and login fixes. Existing schema/model/diff contracts stay intact.
- `CommanderServiceProvider`: hosted Service Mode must run the upgraded source to
  receive validation and federated-login changes; upgrading the local wheel does
  not upgrade a remote daemon.
- `pam-environment.v1`, `keeper-vault.v1`, `keeper-drive.v1`, `keeper-sharing.v1`,
  `keeper-ksm.v1`, and `rotation-policy.v1` retain their documented Supported/Preview
  tiers. New upstream flags, folder conversion, and federated clients are not promotions.
- Existing upstream gaps remain governed by [Capability Status](CAPABILITY_STATUS.md)
  and the [compatibility matrix](COMPATIBILITY.md). This inventory claims no new live proof.

## Verification & Pin Recommendation

Use `keepercommander==18.1.11` and exact source
`ff5baded1b53a905c0bbe4e5fcca5bde74436766`. Regenerate the capability snapshot/matrix
with `scripts/sync_upstream.py --commander <pinned-checkout>`, run canonical offline
gates and installed-wheel smoke, and review provider-specific behavior before live
rollout. Pin ownership and the five-business-day review SLA are documented in
[MAINTAINERS.md](https://github.com/Keeper-Security/keeper-manifest/blob/main/MAINTAINERS.md).
