# Commander 18.2.0 delta — Keeper Manifest recheck

Base tag: `v18.1.12` (`d765a1b4afeb495f3ca03a0283d354b62de22703`, `keepercommander==18.1.12`) -> target tag:
`v18.2.0` (`f9710f7ccfeadec8821748702b222e289b3a188f`). Published pin:
`keepercommander==18.2.0`.

## Upstream commits (`v18.1.12..v18.2.0` — 126 commits)

| Surface / PR | Commit | Summary & Keeper Manifest Impact |
|---|---|---|
| Shared-folder team grant `bool("off")` fix | `4c0bde46` (`KC-1529`, `#2510`) | Fixes `commands/register.py` initial team grant (`manageRecords` / `manageUsers` now compare `mr == 'on'` / `mu == 'on'` instead of truthy `bool("off")`). Eliminates the `18.1.12` privilege-escalation bug; once PR #45 merges into `main`, remove the `_sharing_apply.py:878-884` double-apply workaround when rebasing this branch. |
| KSM app sharing & read-only team auto-share | `7b574404`, `4c0bde46` (`KC-1529`, `#2510`) | Adds KSM application sharing support and fixes app member updates in Commander. |
| Share-record owner cache sync | `951a21b0` (`#2506`) | Syncs owner cache after share updates and adds `--revoke-previous-owner`. |
| Delinea Secret Server PAM import | `0b42efed` (`MM-5`, `#2625`) | Adds `pam project delinea-import` (`DelineaPAMImportCommand`) plus enhanced Delinea migration, PAM, NSF, RPC, Gateway, and launcher support. |
| Batched PAM project update & schedule fixes | `47ad7ffa`, `a8b87418` (`KC-1571`, `#2607`), `51968747` (`#2628`) | Adds `pam project update` (`PAMProjectUpdateCommand`), batch import engine, and rotation schedule handling fixes in `pam project update`, preflight, and cron conversion. |
| `pamCloudResource` & workflow durations | `bd6e8c26` (`KC-1523`/`KC-1522`, `#2576`), `dc2a102a` (`KC-1573..1576`, `#2621`) | Supports `pamCloudResource` records in `pam connection edit`, preserves PAM rotation config UID, and preserves PAM workflow durations. |
| PAM connection & RBI options | `8cd8d80f`, `fe0371b1` (`KC-1559`), `18cc7b3a` (`KC-1568`) | Adds `--url` on `pam rbi edit`, `--allow-copy`/`--allow-paste`/clipboard/SFTP options on `pam connection edit`, 50+ new `pam_settings.connection` keys, `allow_keeper_rdp_proxy`/`allow_keeper_ssh_proxy` on `port_forward`, and JIT elevation expiry support. |
| Enterprise & team safety flags | `a0b6d611`, `34fc81ac`, `28d0ab04` | Adds `--force-remove-share` to `enterprise-team`/`enterprise-user`, improved role enforcement help text, role/JSON options on `create-user`, cold-session MSP hydration, and JSON output consistency across `pam gateway list`, `email-config`, `ksm`, `enterprise-info`, and `whoami`. |
| Security & hardening fixes | `dedb55a3` (`#2608`), `6d8dfc67` (`#2635`), `036a2c45`, `f9710f7c` (`#2653`) | Service Mode path validation, NSF shared-folder key decryption, team/record/folder crypto fixes, plaintext password/debug leak fixes, tunnel PID hijack fix, partial SCIM read guard, symlink/file-permission hardening, KCM prefix cleanup fix, and NSF explicit viewer role fix. |

## Atomic cutover checklist

1. Bump `keepercommander==18.2.0` in `pyproject.toml`, `examples/deploy/requirements-pinned.txt`, and lock `uv.lock`.
2. Update `.commander-pin` to `f9710f7ccfeadec8821748702b222e289b3a188f` and re-run `scripts/sync_upstream.py`.
3. Register `COMMANDER_18.2.0_DELTA.md` in `mkdocs.yml`, link it from `docs/capabilities/COMMANDER.md`, and update active `18.2.0` references in `docs/DEMO_BUNDLE.md`.
4. Update active pin contract tests (`test_commander_sdk_contract.py`, `test_doctor.py`, `test_e2e_r1_r4_acceptance.py`, `test_release_artifacts.py`) and remove obsolete `test_pyproject_and_pin_cutover_to_18_1_12` from `test_commander_18_1_12_prep.py` while preserving historical `18.1.9`/`18.1.11`/`18.1.12` delta checks.
5. After PR #45 merges into `main`, rebase this branch and drop `_sharing_apply.py:878-884` (the `18.1.12` team-grant workaround).
