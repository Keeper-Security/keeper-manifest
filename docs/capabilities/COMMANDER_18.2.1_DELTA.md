# Commander 18.2.1 delta — Keeper Manifest recheck

Base tag: `v18.2.0` (`f9710f7ccfeadec8821748702b222e289b3a188f`, `keepercommander==18.2.0`) -> target tag:
`v18.2.1` (`ba269195deda13bb9b5f3eae69e631b59288eb21`). Published pin:
`keepercommander==18.2.1`.

Dependency delta: zero `requirements.txt`, `setup.cfg`, or `extra_dependencies.txt` changes. Vendored packages bumped in-tree: `keeper_dag` `1.2.1 -> 1.2.3`, `discovery_common` `1.1.25 -> 1.1.26`.

Capability snapshot delta (`scripts/sync_upstream.py`): zero command, group, flag, or enforcement changes (only `commander_sha` `f9710f7c -> ba269195` and `generated_at`).

## Upstream commits (`v18.2.0..v18.2.1` — 93 commits)

| Surface / PR | Commit | Summary & Keeper Manifest Impact |
|---|---|---|
| SCIM edit preservation & dry-run | `8fe09e526`, `89ce4d23d` (`#2670`), `3cbb74ea7`, `c2ee85057` (`#2693`) | `scim edit` preserves existing provisioning token, role prefix, and unique-groups setting unless changed explicitly; adds `--regenerate-token` and `--prefix=""` to clear role prefix. `scim push --dry-run` no longer applies changes, and `scim push` stops reusing unrelated SCIM-managed teams for new groups. |
| PAM workflow validation warning | `c4eb12cee` (`KC-1596`, `#2666`) | `pam project import` warns when a workflow sets only `require_reason`/`require_ticket` without approvals (silently ignored server-side). |
| PAM graph TLS (`KEEPER_SSL_CERT_FILE`) & GovCloud router | `3b7c69398` (`#2671`), `0721cadd7` (`#2659`) | PAM graph calls (`keeper_dag.connection`) now honor `KEEPER_SSL_CERT_FILE` (fixes `pam tunnel edit` behind private CAs) and fix GovCloud router host resolution (`govcloud.keepersecurity.us` -> `connect.keepersecurity.us`). |
| Service Mode `FILEDATA` restriction & hardening | `22f8bb9ec` (`KC-1592`, `#2661`), `ec70732a2`, `ad177fe4c`, `8ca63b52b`, `8faac46dc`, `28a4749e8`, `c2ee85057` (`#2693`) | `pam project import/extend/update` call `require_service_input_file(...)` in Service Mode so only the request's `FILEDATA` file is accepted (no host paths). Enforces command lists on onboarding routes, refuses `ksm` passthrough at request time, moves Cloudflare/ngrok tokens to env vars, redacts Service Mode debug logs, and warns on missing TLS cert/key files at startup. |
| NSF record history & shared-folder add checks | `25f2ce44e` (`KC-1397`, `KC-1490`, `#2685`, `#2649`) | Adds NSF record history lookup/view/diff/restore (`nsf-record-history` alias for `record-history`) and enforces shared-folder add permissions in `nsf-record-add`/`record-add`. |
| Insecure keyring backend rejection | `e00867e80` (`#2688`, `#2687`) | Rejects insecure keyring backends. |
| Delinea review fixes | `cc40f4916` (`MM-63`, `#2689`) | Addresses `MM-67`, `MM-68`, `MM-69`, `MM-71`, and `MM-72` in the Delinea/Thycotic importer (including role-inheritance warning and crosswalk CSV formula escaping). |
| Docker setup federated OIDC & K8s manifests | `049b99984` (`KC-1431`, `#2678`, `#2578`) | Adds `--oidc-*` federated login options and Kubernetes manifest generation (`KubernetesManifestBuilder`, `--kubernetes-namespace`/`--kubernetes-service-account`) to Docker setup commands. |
| `apply-membership` duplicate folder names | `bec92773e` (`MM-43`, `#2679`, `#2650`) | Grants access to the correct shared folder when multiple folders share the same path. |
| Biometric Linux startup warning | `1956e31d4` (`#2681`) | Skips biometric handler initialization on unsupported platforms (removes spurious Linux login warning). |
| `share-record --dry-run` fix | `86fdb4a7c` | `share-record --dry-run` no longer applies share changes (`share-record -a cancel` refuses `--dry-run`). |
| PAM project export & `update_schema.py` | `db3e55751` (`#2647`, `#2657`), `a504fc23e` (`MM-44`, `#2655`) | Adds `public_pem_key` and `private_key_passphrase` mappings to `commands/pam_import/update_schema.py`; `pam project export` includes launch/admin credentials, public keys, passphrases, and SSH/JIT/AI/workflow settings; JSON `export`/`download-membership` add a `shares` object. |
| Broad security & reliability sweep | `458574f1a` (`#2659`), `1c62dabf7` (`#2658`), `c42a43ae5` (`#2664`), `12af57de3` (`#2665`), `ee3f40592` (`#2667`), `d1450e256` (`#2668`), `c2ee85057` (`#2693`) | Redacts passwords/tokens/keys/typed input from debug and console logs (`pam launch`, `connect`, discovery, CyberArk import, `proxy`, SSO `logout`, batch mode, `pam action saas`, `get`, Supershell). Enforces owner-only file permissions (`generate --output`, `record-history view --output`, logs, AWS rotation, examples). Fixes symlink writes (`download-attachment --preserve-dir`, `secrets-manager client add`, `update`), `pam gateway remove` app access check (`18acd10dd`), `credential-provision` share permission checks, JIT domain link admin check (`KC-1591`), tunnel lease-expiry timer keying (`KC-1594`), `pam launch` clipboard cap (`KC-1595`), digest-pinned playground images (`KC-1597`), `totp list`/trash cross-account cache isolation, compliance empty filter handling, syslog escaping, `transform-folder` source retention, `domain reserve --action delete` confirmation, account transfer RSA-only folder keys, `convert` by UID checks, `device-rename` sanitization, and `ssh-agent` constrained identity rejection. |

## Atomic cutover checklist

1. Bump `keepercommander==18.2.1` in `pyproject.toml`, `examples/deploy/requirements-pinned.txt`, and lock `uv.lock`.
2. Update `.commander-pin` to `ba269195deda13bb9b5f3eae69e631b59288eb21` and re-run `scripts/sync_upstream.py`.
3. Register `COMMANDER_18.2.1_DELTA.md` in `mkdocs.yml` and `docs/documentation-index.md`, link it from `docs/capabilities/COMMANDER.md`, and update active `18.2.1` references in `docs/capabilities/COMPATIBILITY.md` and `docs/DEMO_BUNDLE.md` (preserving historical `18.2.0` references).
4. Update active pin contract tests (`test_commander_sdk_contract.py`, `test_commander_capability_probes.py`, `test_doctor.py`, `test_e2e_r1_r4_acceptance.py`, `test_release_artifacts.py`) while preserving historical `18.1.9`/`18.1.11`/`18.1.12`/`18.2.0` delta checks.
