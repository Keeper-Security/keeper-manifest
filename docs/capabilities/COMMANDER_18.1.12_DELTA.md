# Commander 18.1.12 delta — Keeper Manifest recheck

Base tag: `v18.1.11` (`ff5baded1b53a905c0bbe4e5fcca5bde74436766`, `keepercommander==18.1.11`) -> target tag:
`v18.1.12` (`d765a1b4afeb495f3ca03a0283d354b62de22703`). Published pin:
`keepercommander==18.1.12` (`protobuf>=6.33.5,<7`).

## Protobuf & capability extraction notes

1. **Protobuf runtime alignment (`6.33.4` gencode / `protobuf==6.33.6`):** Upstream `v18.1.12` regenerated protobuf bindings (`keepercommander/proto/APIRequest_pb2.py`) with Protobuf Python `6.33.4` (`ValidateProtobufRuntimeVersion(..., 6, 33, 4)`) and bumped `requirements.txt` to `protobuf>=6.33.5,<7`. Bumping `pyproject.toml` to `keepercommander==18.1.12` alongside PyPI publication upgrades `uv.lock` from `protobuf==5.29.6` to `6.33.6` within our `"protobuf>=4.25,<7"` constraint.
2. **Empirically verified under `protobuf>=6.33.5,<7`:** Extracting the capability snapshot from `v18.1.12` (`d765a1b4`) completed with `WARNINGS: []` and exact snapshot parity on tracked surfaces (`5` command groups, `16` tracked commands, `6` account enforcements, and identical `record_types` shapes).

## Upstream commits (`v18.1.11..v18.1.12` — 26 commits)

| Surface / PR | Commit | Summary & Keeper Manifest Impact |
|---|---|---|
| Protobuf / Python floor | `bc092c93`, `fc06be6f` | Advances minimal Python version to 3.9 (Manifest already requires `>=3.11`) and regenerates protos with `6.33.4` (`requirements.txt`: `protobuf>=6.33.5,<7`). Matches Manifest `pyproject.toml` (`protobuf>=4.25,<7`) once `keepercommander==18.1.12` wheel is on PyPI. |
| Record duplication | `2fb92813` (`#2585`) | Adds `record-duplicate` CLI command. Inventory-only; declarative duplication continues via explicit manifest record definitions. |
| ServiceNow MID Server setup | `9dcda144` (`KC-1537`, `#2532`) | Adds `service-now-app-setup` command. Inventory-only until explicit manifest schema design if needed. |
| PAM rotation / USS non-clobber & 500 fix | `147fd88c` (`PM-1096`, `#2548`), `85404483` (`KC-1551`, `#2557`) | Prevents PAM config settings and User Secret Storage from clobbering each other and fixes `configure_resource` HTTP 500 during PAM rotation. Inherited automatically by `pam-environment.v1` and `rotation-policy.v1`. |
| Gateway permissions enforcement | `68e758ea` (`#2571`/`#2583`) | Enforces gateway KSM Application access (`ensure_gateway_application_access`) on `pam gateway edit` and `set-max-instances`. `GatewayHaHandler` hydrates `params.record_cache` via `_ensure_vault_synced` when empty and surfaces denials fail-closed as `CapabilityError`. |
| Service Mode command history disclosure fix | `12824b98` (`KC-1547`, `#2554`/`#2575`) | Prevents Commander Service Mode command history disclosure. Security fix inherited by `CommanderServiceProvider` when running upgraded Service Mode. |
| NSF share record & team sync fixes | `5a5f7aa7`, `a821b9ec` (`#2537`/`#2551`), `2f7fbc1e` (`#2556`) | Skips already-owned records in multi-record `nsf-share-record`, denies inherited record access on revoke, and forces fresh fetch on `list-team` for non-admins. Inherited by `keeper-sharing.v1` / NSF workflows. |
| KSM & crypto lookup hardening | `3ad0c97d`, `99f4c765`, `851567be` (`KC-1527`) | Restores nested shared-folder resolution in KSM secret lookup and simplifies PBKDF2 validation at the crypto layer. |
| Delinea importer & `download-membership` | `7ceb4c3c`, `5ad2266a` (`MM-49`), `be9aad0b` (`MM-47`), `bca81fbe` (`MM-41`) | Delinea v2 `/secrets/{id}` API upgrade, checkout comment flag, auto-checkout fix, and `download-membership` API update avoiding secret reads. |
| Logging, pagination & AI agent help | `3515d26b` (`#2568`), `456fee34` / `7ca52d80` (`#2553`), `d765a1b4` (`#2587`) | Pagination logging improvements, missing `--help` descriptions across commands, and `v18.1.12` release merge. |

## Atomic cutover checklist

1. Bump `keepercommander==18.1.12` in `pyproject.toml`, `examples/deploy/requirements-pinned.txt`, and lock `uv.lock` (upgrading `protobuf` to `6.33.6`, satisfying `>=6.33.5,<7`).
2. Update `.commander-pin` to `d765a1b4afeb495f3ca03a0283d354b62de22703` and re-run `scripts/sync_upstream.py`.
3. Update pin constants and assertions in `src/tests/test_commander_sdk_contract.py`, `src/tests/test_doctor.py`, `src/tests/test_e2e_r1_r4_acceptance.py`, `src/tests/test_release_artifacts.py`, `docs/capabilities/COMMANDER.md`, `docs/capabilities/COMPATIBILITY.md`, `docs/DEMO_BUNDLE.md`, and `mkdocs.yml`.
4. Run `bash scripts/local_gates/run_local_gates.sh` cleanly before tagging.
