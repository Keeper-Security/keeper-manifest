# Changelog

All notable changes for Keeper Manifest are recorded here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0](https://github.com/Keeper-Security/keeper-manifest/compare/keeper-manifest-v1.1.3...keeper-manifest-v1.2.0) (2026-12-29)


### Features

* 1.2.0 hardening and whole-tenant adoption ([#91](https://github.com/Keeper-Security/keeper-manifest/issues/91)) ([2bb7801](https://github.com/Keeper-Security/keeper-manifest/commit/2bb7801220ef13553ed1d1c061c0049649491d1c))


### Bug Fixes

* 1.2.0 Windows CLI UX, Commander 18.2.2 compatibility, enterprise ownership hardening, and multi-family docs ([#92](https://github.com/Keeper-Security/keeper-manifest/issues/92)) ([924e5bf](https://github.com/Keeper-Security/keeper-manifest/commit/924e5bf19c913e30da99ac12b31517aa75cb2b4b))

## [1.1.3](https://github.com/Keeper-Security/keeper-manifest/compare/keeper-manifest-v1.1.2...keeper-manifest-v1.1.3) (2026-12-24)


### Bug Fixes

* **pam:** update existing records in place and generate passwords ([#88](https://github.com/Keeper-Security/keeper-manifest/issues/88)) ([c6ed08e](https://github.com/Keeper-Security/keeper-manifest/commit/c6ed08e788f70dce0f160aca2fd762b19a2b44dd))

## [1.1.2](https://github.com/Keeper-Security/keeper-manifest/compare/keeper-manifest-v1.1.1...keeper-manifest-v1.1.2) (2026-12-24)


### Bug Fixes

* **security:** harden vault updates, exports, manifest review, and process boundaries ([#85](https://github.com/Keeper-Security/keeper-manifest/issues/85)) ([3189652](https://github.com/Keeper-Security/keeper-manifest/commit/3189652f44e5042c9236fbe892d762afefbf2cb4))
* **vault:** keep live credentials the manifest does not declare ([#86](https://github.com/Keeper-Security/keeper-manifest/issues/86)) ([3cf40d3](https://github.com/Keeper-Security/keeper-manifest/commit/3cf40d3a4e4984502ee4df02beeb18e583fe2d03))

## [1.1.1](https://github.com/Keeper-Security/keeper-manifest/compare/keeper-manifest-v1.1.0...keeper-manifest-v1.1.1) (2026-12-23)


### Bug Fixes

* **security:** follow-up hardening for checkout, subprocess, policy, git, and ESO boundaries ([#79](https://github.com/Keeper-Security/keeper-manifest/issues/79)) ([1a3ef95](https://github.com/Keeper-Security/keeper-manifest/commit/1a3ef95959cc0cb00a6657a554bcd6ad94c5da63))
* **security:** isolate execution from untrusted checkouts ([#78](https://github.com/Keeper-Security/keeper-manifest/issues/78)) ([9211c64](https://github.com/Keeper-Security/keeper-manifest/commit/9211c645981433bcf04f777b62cc41362a165f7b))

## [Unreleased]

### Breaking Changes (since 1.1.3)

* **Fail-closed ownership verification on enterprise and MSP `UPDATE`/`DELETE` (`1.2.1`):** `keeper-enterprise.v1` and `msp-environment.v1` diff and apply now require valid current-manifest ownership markers (or explicit `--adopt` / `external: true` for reference-only objects) before updating or deleting live objects.

* **Live `--auto-approve` requires an approved plan fingerprint:** non-mock `keeper-manifest apply --auto-approve` now refuses bare invocations and requires `--plan <file> --expected-plan-sha256 <64-hex>` (using the canonical `plan_sha256` emitted by `plan --json --out <file>`, not a raw-file hash) or an in-process verified `PreparedPlan`. `scripts/smoke/_runner.py`, `scripts/smoke/live_two_account_adversarial.py`, `scripts/gitops/sync.sh`, ArgoCD sync hook, and live tests are updated to this flow.
* **Non-dry-run `migrate apply` requires external approval digest:** `migrate apply --no-dry-run` requires `--expected-plan-sha256` matching the reviewed rewrite plan (never an embedded self-hash) and refuses empty/incomplete UID maps in `notation` mode.
* **`panic-revoke` disabled:** always exits `1` without editing manifests because YAML comments do not revoke live credentials. Use `keeper pam action rotate -r <UID>` or `keeper enterprise-user --lock <email>`.
* **`secret_scanner_bridge` `auto_rotate` fails closed:** both live and dry-run `auto_rotate` return `rotation_unsupported` because the bridge does not execute immediate rotations. Use `keeper pam action rotate -r <UID>`.
* **Strict 22-char Keeper UIDs & staging drafts:** migration no longer invents native Keeper record UIDs from Kubernetes Secrets and emits validated staging drafts for unresolved aliases.
* **Structural SCIM converges via content-verified enterprise sidecar:** `scim_node`, `scim_role`, `scim_team`, and `scim_user` replans now converge cleanly to `NOOP` via content-verified enterprise sidecar binding rather than failing closed as create-once (`CONFLICT`). Unbound pre-existing live objects still refuse silent adoption.
* **Terraform workspace binding:** `TerraformProvider` hashes workspace HCL recursively, `.terraform/environment`, and effective `TF_*`/cloud environment variables and applies a saved plan file instead of bare `-auto-approve`; any drift or symlink fails closed.
* **Single-resource K8s ESO apply, 96-bit (24-hex) names, & duplicate-target conflict check:** `ClusterSecretStore` and `ExternalSecret` resources apply singly with live store verification, and generated `ExternalSecret` names use 24-hex (96-bit) SHA-256 suffixes with `allow_retarget=False`. Nothing is auto-deleted or silently renamed on upgrade; `plan`, `_verify_pre_apply_state`, and immediate pre-`kubectl create` checks scan all live `ExternalSecret`s in the target namespace for the same effective `spec.target.name` (defaulting empty to `metadata.name`) and fail closed with the conflicting native UID/name even when the target `Secret` is absent. Existing `1.1.3` users upgrading cleanly should pin legacy `external_secrets[].name` in their manifest (note: the post-precheck Kubernetes multi-writer race still requires cluster RBAC/admission policy):
  * `app.db`: `1.1.3` `app-db-ksm` → `8-hex` `app-db-e8574e2e-ksm` → `24-hex` `app-db-e8574e2e580bdf6458d46c94-ksm`
  * `app-db`: `1.1.3` `app-db-ksm` (collision) → `8-hex` `app-db-5b424a2d-ksm` → `24-hex` `app-db-5b424a2d48e8e9043ea203b8-ksm`
  * `my-secret`: `1.1.3` `my-secret-ksm` → `8-hex` `my-secret-186ef76e-ksm` → `24-hex` `my-secret-186ef76e9d6a723ecb570d4d-ksm`
  * `"a"*70`: `1.1.3` `a*59-ksm` (63) → `8-hex` `a*48-6bd5e503-ksm` (61) → `24-hex` `a*34-6bd5e5034855a11241f0dee8-ksm` (63)
* **Sealed write-verification gateway & shared vault argv schema:** migrated vault, folder, record, sharing, KSM, Keeper Drive v3, MSP bootstrap, AI token, manifest-spec, bootstrap, and cloud-bridge mutation paths onto `execute_sealed_operation` (**15** non-gateway production modules, **45** AST call sites); only **3** deferred legacy modules (`_commander/pam_fast_batch.py`, `_commander_handlers/enterprise.py`, and `k8s_eso_provider.py`, **4** call sites) remain on `execute_verified_write`. Unified builder and gateway argv flag lists for all 10 `ALLOWED_VAULT_MUTATION_VERBS` into `src/keeper_manifest/providers/_gateway/vault_argv_schema.py`. Switched `cli/_report/personal_shared.py` to `markup=False` and made `emit_rich_table` render cells via `Text(terminal_line(...))`.
* **Windows executable DACL check:** Windows enforces a fail-closed `icacls.exe` DACL trust check; verification on real Windows Server normal installs is still pending.
* **Windows private NTFS DACL enforcement on sensitive outputs (1.2.0 / unreleased):** newly created private directories (`OperatorOutputRoot`, `PrivateTempRoot`, `open_private_state_root`, `open_audit_sink_root`) and private atomic file writes (`mode` with no group/other bits, including pulled manifests, tenant exports, prepared plans, and apply state) now apply a protected DACL (`D:P`, inheritance disabled) granting Full Control only to the current user, `SYSTEM`, and `BUILTIN\Administrators` via `OBJECT_ATTRIBUTES.SecurityDescriptor` at creation time. Pre-existing private directories inside shared folders that grant access to other principals (such as `BUILTIN\Users` or `Everyone`) now fail closed without modifying their ACLs; choose a private directory or tighten its ACL before rerunning.

### Features

* **Commander `18.2.2` lockstep (`91c88da5`, unreleased / `1.2.0` + `1.2.1`):** bumped pinned `keepercommander` from `18.2.1` (`ba269195`) to `18.2.2` (`91c88da5`; adds `tomli; python_version < "3.11"` MIT dependency upstream, unused on Python `>=3.11`), inheriting TLS verification hardening (`KC-1617`, `KC-1618`, `KC-1621`, `KC-1622`, `KC-1623`), `sync_down` revoked shared-folder key cleanup (`KC-1610`), SCIM display-name fallback hardening (`KC-1625`), `O_NOFOLLOW`/`0o600` first-run config creation (`KC-1626`), and NSF `forbid_rsa` EC-key selection (`KC-1608`). Includes Windows/POSIX boundary hardening, hardened USS `skipped_records` readback diagnostics (`KC-1599`: allowlisted `reason_code`, validated `record_uid` or `"unverified"`/`"invalid"`, no free-form `record_title`/`reason`), and `1.2.0` compatibility safeguards (redacting `keyValuePairs` as secret-bearing and preserving untouched `keyValuePairs` on unrelated updates, while safely tolerating `pamProfile` metadata / empty `pamSettings` and `ssl_verify=None`). Implemented in `1.2.1`: declarative `propertyFile` `property_groups` variable-group CRUD (`KC-1599`) and `pam profile` support (`KC-1593`: `--pam-profile` on first config plus UID-only `pam profile link`/`unlink` with live `revision` preconditions, structured `PLS_*` checks, and post-mutation readback). Keeper Manifest never invokes `property-file get --output`. See `docs/capabilities/COMMANDER_18.2.2_DELTA.md` for excluded CLI-only and plaintext-opt-in surfaces.
* **CLI `--provider`/`--folder-uid` parity & Windows `KEEPER_CONFIG` UX (`1.2.1`):** added `--provider` override to `validate`, `diff`, `audit` / `audit nhi` (with a stderr note in table mode explaining default `mock` is an empty in-memory tenant), and `report` (group + subcommands), plus `--folder-uid` on `validate` and `diff` (accepted before and after `plan`, `apply`, `validate`, and `diff`; `--provider commander` still precedes `keeper-run`, and `drift-watch` runs live without `--provider`). Added `normalize_commander_config_path` (strips surrounding whitespace and one matching pair of outer quotes), Windows `shlex.split(..., posix=False)` handling and `--provider` placement hint for `keeper-run`, and missing-config-path hint on non-zero login prompts in passthrough commands. Added `docs/guides/COMBINING_FAMILIES.md`.
* **Whole-tenant export & 6-family ownership-only import:** added `export --tenant` (read-only tenant YAML export with `holds_secret()` secret scrubbing and root-folder/sidecar helpers) and ownership-only `import` across vault, PAM, sharing, KSM, enterprise, and MSP families (Python-only in this release; not yet in Rust `v0.2.0`).
* **Pinned Unicode 17.0.0 field-label policy:** enforces consistent case-folding and field-label normalization across supported Python runtimes.

### Security

* **Fail-closed Keeper Trash observation before `CREATE`:** added explicit `TrashObservation` (`verified_records` / `unavailable`) wired across `plan`/`apply`/`diff`/`ci-check`, `validate --online`, and `family_import`; parses Commander `18.2.1` Title-Case `trash list` rows and converts candidate `CREATE` actions to `CONFLICT` (`EXIT_CONFLICT=4`, `create_count=0`) when Trash state cannot be verified, without blocking zero-`CREATE` active-record plans.
* **Lifecycle, blast-radius, & CLI input guards:** enforced Trash conflicts on managed records, blast-radius deletion guards, unnamed-record isolation, conflicting auth env detection, clean fail-closed refusal on non-manifest inputs, `KEEPER_BIN` refusal handling, and macOS `/tmp` path handling.
* **Schema, redaction, & confinement hardening:** rejected Unicode confusables and cross-engine marker aliases, enforced unified reserved-marker equivalence, masked Keeper share-link fragments, aligned secret redaction and MCP ANSI/BiDi sanitization, enforced `dir_fd` path confinement and single-read manifest loading, made `CanonicalRefIndex` atomic, narrowed 64 broad exception handlers in provider mutation paths, eliminated ambient `PATH` trust across subprocess helpers (sourcing Windows system `PATH` dirs from Win32 OS APIs), scrubbed script subprocess envs, and enforced atomic writes and bounded YAML loads.
* **Workflow & input validation:** added `pam workflow read` verification for inline approvers, timezone validation, root-pinned `dir_fd`/`O_NOFOLLOW` migration reads, plan intent binding on retry, and primary ID vs display alias namespace separation in the declarative diff kernel.
* **Gateway lease & batch verification:** bound write/create gateway leases to payload, argv, session, `target_mc`, folder pinning, and immutable marker state, and required exact 1:1 `RS_SUCCESS` entries for batch marker updates and `pam_fast_batch` `records_add`.
* **K8s ESO pre-existing Secret:** mitigated at provider precheck level only; full protection against concurrent multi-writer races requires cluster RBAC and admission policies.
* **Install & resolver parity:** added macOS Homebrew (`/opt/homebrew`, `/usr/local`) and `/Library/Frameworks/Python.framework` (`0775` `wheel`/`admin`) support, `uv tool` / `pipx` / `.venv` compatibility, explicit `KEEPER_BIN` pin handling, and off-`PATH` active-venv sibling resolution for `drift-watch`.
* Isolate Commander subprocesses from untrusted checkout files and prevent Python module execution from importing shadow modules in the current directory.
* Anchor relative `KEEPER_CONFIG_FILE`, `KEEPER_CONFIG`, and `KEEPER_COMMANDER_CONFIG` environment paths before entering a private child working directory.
* Isolate webhook-triggered rotation subprocesses from checkout imports and local Commander files.
* Add a CI-checked execution-sink inventory, Python safe-path launch guard, and explicit Kubernetes/Terraform executable-input trust guidance.
* Isolate `bundle` report subprocesses and MCP CLI subprocesses (`validate`, `plan`, `apply --dry-run`) in private temporary working directories and strip empty, `.`, and relative entries from `PYTHONPATH` in shared child-environment sanitization (MCP also strips `PYTHONPATH` entirely by allowlist).
* Require custom Commander login helpers to be absolute paths outside the current Git worktree.
* Require `--allow-terraform-execution` for CLI `plan`, `apply`, `diff`, and `ci-check`, keyword-only `allow_terraform_execution=True` for `shim.plan()`, `shim.apply()`, and `shim.diff()`, and `allow_execution=True` for the Terraform provider API before running workspace code.
* Update documented module-based CLI invocations, shipped MCP server templates, bootstrap examples, and smoke harness commands to use Python's safe-path mode (`-P`).
* Sandbox OPA and Cedar policy subprocesses with a minimal allowlisted environment (no `KEEPER_*`, `KSM_*`, or other caller variables) and a private temporary working directory.
* **Breaking change (no opt-out):** derive OPA's `--capabilities` profile from `opa capabilities --current` with `http.send`, `opa.runtime`, and `net.lookup_ip_addr` removed and `allow_net` set to `[]`. Fail closed with `decision="error"` if capability restriction fails; existing Rego policies that call those builtins will stop working.
* Extract scrubbed JSON error details from OPA `stdout` when `stderr` is empty on non-zero exits (falling back to the exit code if both streams are blank).

### Bug Fixes

* **gateway,service,auth,mcp:** tolerate empty Commander `fileRef` fields in record-add readback; accept manifest schema headers and escape multiline notes in Service Mode; load Commander protected `config_storage` login in memory; pass empty argv to `mcp_main` from `mcp serve`.
* **migrate,ci,docs:** include `--provider commander` in `vault-import` hints; wire routes-and-contracts gate and workflow hardening checks in CI; align deploy examples and CLI/documentation references with current flags and lifecycle policies.
* **drift-watch:** disable repository Git hooks and `core.fsmonitor` via an empty `0700` `core.hooksPath` directory, add `--no-verify` on `git commit` and `git push`, and scope `GITHUB_TOKEN`/`GH_TOKEN` strictly to `git push` and `gh pr create`.
* **k8s-eso:** require matching Keeper Manifest ownership labels/annotations on live `ClusterSecretStore` and `ExternalSecret` objects during `plan` and `apply`, bind `UPDATE` applies to reviewed `metadata.uid` / `metadata.resourceVersion`, re-verify live state immediately before non-dry-run applies, and apply only approved `CREATE`/`UPDATE` changes instead of reapplying `NOOP` resources.
* **pre-commit:** run `git diff` with deterministic flags (`--no-pager`, `-c core.fsmonitor=false`, `--no-ext-diff`, `--no-textconv`, `--text`, `--no-color`, explicit `a/`/`b/` prefixes, `--` terminator) and reject leading-`-` `--from`/`--to` ref values.
* **enterprise (`1.2.1`):** always call `query_enterprise` before verifying enterprise user targets during update apply and fail closed if enterprise node readback contains malformed non-mapping entries before `UPDATE`.

## [1.1.0](https://github.com/Keeper-Security/keeper-manifest/compare/keeper-manifest-v1.0.2...keeper-manifest-v1.1.0) (2026-12-22)


### Features

* **ksm:** add temporary OIDC shim and local detect-secrets gate ([#56](https://github.com/Keeper-Security/keeper-manifest/issues/56)) ([950d299](https://github.com/Keeper-Security/keeper-manifest/commit/950d2998fca8df19f266d5eefaa388e5809381f1))
* **pam:** wire Commander 18.2.0 connection/RBI flags and capability probes ([#60](https://github.com/Keeper-Security/keeper-manifest/issues/60)) ([fcb26b4](https://github.com/Keeper-Security/keeper-manifest/commit/fcb26b45c015e8f0f262a7e46d1d62a349183084))
* **policy:** add AI Agent Access, ip_gold_list, country_list, and 2FA audit exclusions ([#61](https://github.com/Keeper-Security/keeper-manifest/issues/61)) ([b1eabda](https://github.com/Keeper-Security/keeper-manifest/commit/b1eabda688a38de19eebbac8f72a2d5688d6a501))
* **vault:** check planned record revision before delete ([#55](https://github.com/Keeper-Security/keeper-manifest/issues/55)) ([bc1f73c](https://github.com/Keeper-Security/keeper-manifest/commit/bc1f73c0136e877e4ddafd02fde04a5211d6410e))


### Bug Fixes

* **scim,vault:** clear SCIM prefix on 18.2.1, block pamCloudResource in vault manifests, and update Service Mode docs ([#75](https://github.com/Keeper-Security/keeper-manifest/issues/75)) ([24e024b](https://github.com/Keeper-Security/keeper-manifest/commit/24e024bd9dc561f06608dc915fdeb5a51a980b0b))
* **upstream:** bump Keeper Commander to 18.2.1 ([#74](https://github.com/Keeper-Security/keeper-manifest/issues/74)) ([f44eef0](https://github.com/Keeper-Security/keeper-manifest/commit/f44eef0206a542cdbd3e483f990c9f533c567989))


### Documentation

* sync capability docs for 1.1.0 ([#77](https://github.com/Keeper-Security/keeper-manifest/issues/77)) ([9d446e4](https://github.com/Keeper-Security/keeper-manifest/commit/9d446e4b3d5a054a49458f9fc83d780f8e918b1b))

## [1.0.2](https://github.com/Keeper-Security/keeper-manifest/compare/keeper-manifest-v1.0.1...keeper-manifest-v1.0.2) (2026-12-22)


### Bug Fixes

* **cli:** resolve credential refs strictly in memory during apply ([#67](https://github.com/Keeper-Security/keeper-manifest/issues/67)) ([259b09d](https://github.com/Keeper-Security/keeper-manifest/commit/259b09d20b8c4f8f176f0f477a59266ac4b32699))
* **cli:** skip TerraformProvider and kubectl on dry-run and mock paths ([#66](https://github.com/Keeper-Security/keeper-manifest/issues/66)) ([b0d4b56](https://github.com/Keeper-Security/keeper-manifest/commit/b0d4b5654a6e7b58f33c71928100deac94c936ea))
* **delete:** guard MSP, SCIM, Automator, and SSO deletes ([#64](https://github.com/Keeper-Security/keeper-manifest/issues/64)) ([fe4ba17](https://github.com/Keeper-Security/keeper-manifest/commit/fe4ba17c60e8ab7f38813665e074fc76a2bc70bd))
* **gateway-ha:** handle proto3 default maxInstanceCount=0 and report readback mismatch values ([#70](https://github.com/Keeper-Security/keeper-manifest/issues/70)) ([76992dd](https://github.com/Keeper-Security/keeper-manifest/commit/76992dd0df9469bde9f076cf6a85ee9c9989d9ed))
* **pam:** auto-share explicit extend folders and deduplicate synthetic config on discover ([#71](https://github.com/Keeper-Security/keeper-manifest/issues/71)) ([f9e221f](https://github.com/Keeper-Security/keeper-manifest/commit/f9e221f5572f705cc0c3a8fd43d7088f2788142d))
* **sidecar:** reject shared enterprise and sharing sidecar records ([#65](https://github.com/Keeper-Security/keeper-manifest/issues/65)) ([e1c0e60](https://github.com/Keeper-Security/keeper-manifest/commit/e1c0e609472c28f80bfe4072225528ba9986f921))
* **smoke:** fix Commander 18.2.0 calls in live adversarial harness ([#68](https://github.com/Keeper-Security/keeper-manifest/issues/68)) ([30e1b99](https://github.com/Keeper-Security/keeper-manifest/commit/30e1b99e01fdd15c7c9276922c30c750a4cc2656))
* warn on reason/ticket workflows without approvals and pin KEEPER_SSL_CERT_FILE env ([#59](https://github.com/Keeper-Security/keeper-manifest/issues/59)) ([91f8e49](https://github.com/Keeper-Security/keeper-manifest/commit/91f8e490896810d6e83f23be3a91993d3ae03a76))


### Documentation

* reconcile Commander 18.2.0 capability drift and ecosystem links ([#58](https://github.com/Keeper-Security/keeper-manifest/issues/58)) ([dc6352a](https://github.com/Keeper-Security/keeper-manifest/commit/dc6352aaf5e629913e5b9a1d1bbe4f6e9a56eea2))
* update apply credential-ref resolution and add 18.2.0 delta index link ([#72](https://github.com/Keeper-Security/keeper-manifest/issues/72)) ([c7dfaeb](https://github.com/Keeper-Security/keeper-manifest/commit/c7dfaeb5ab5ce8f69f8986307eae71d567fa7ee7))

## [1.0.1](https://github.com/Keeper-Security/keeper-manifest/compare/keeper-manifest-v1.0.0...keeper-manifest-v1.0.1) (2026-12-21)


### Bug Fixes

* **deps:** replace orjson with meteorjson to address CVE-2026-120506 ([#47](https://github.com/Keeper-Security/keeper-manifest/issues/47)) ([edc5686](https://github.com/Keeper-Security/keeper-manifest/commit/edc56862412a6cc291c97a705f13de98c1406184))
* **security:** fail closed on ambiguous resource targets ([#44](https://github.com/Keeper-Security/keeper-manifest/issues/44)) ([b816ddf](https://github.com/Keeper-Security/keeper-manifest/commit/b816ddf0e25fe5b0b0b327caf14cf4579da41e50))
* **security:** harden core, providers, CI/workflows, and smoke env isolation ([#48](https://github.com/Keeper-Security/keeper-manifest/issues/48)) ([f686478](https://github.com/Keeper-Security/keeper-manifest/commit/f6864784ec1fa09336dbf68228fd2dc56063453a))
* **security:** resolve PR [#41](https://github.com/Keeper-Security/keeper-manifest/issues/41)/[#42](https://github.com/Keeper-Security/keeper-manifest/issues/42) regressions, remaining P1/P2 logic bugs, and 2-user adversarial gates ([#45](https://github.com/Keeper-Security/keeper-manifest/issues/45)) ([10d9e73](https://github.com/Keeper-Security/keeper-manifest/commit/10d9e737c77ef4b9246e72aa6c345e37cb81a413))
* **vault:** fail closed on folder defaults and record ownership ([#42](https://github.com/Keeper-Security/keeper-manifest/issues/42)) ([fc98720](https://github.com/Keeper-Security/keeper-manifest/commit/fc98720b98bf294df1520f2464992fc1cc1dc3b5))
* **vault:** generate a password for generate: true login records ([#41](https://github.com/Keeper-Security/keeper-manifest/issues/41)) ([d34c4e4](https://github.com/Keeper-Security/keeper-manifest/commit/d34c4e457c8c98e11fcd19c0efe5fc707db5551f))
* **windows:** make core state, path, and process code work on native Windows ([#40](https://github.com/Keeper-Security/keeper-manifest/issues/40)) ([2d9d2dc](https://github.com/Keeper-Security/keeper-manifest/commit/2d9d2dce577beed1a08a0413cf769eb6e9cb7438))

## [1.0.0](https://github.com/Keeper-Security/keeper-manifest/compare/keeper-manifest-v1.0.0-rc3...keeper-manifest-v1.0.0) (2026-12-18)


### Bug Fixes

* **deps:** bump orjson to 3.13.0 to address CVE-2026-120506, CVE-2026-111182, CVE-2026-111189 ([356e939](https://github.com/Keeper-Security/keeper-manifest/commit/356e939715ffc34bfec800e28cfc1ca93380a55e))
* **epm:** support KEPM 2.5.1.60 policy types, watchlist updates, and plaintext 1000..1999 collections ([#31](https://github.com/Keeper-Security/keeper-manifest/issues/31)) ([0dcf640](https://github.com/Keeper-Security/keeper-manifest/commit/0dcf640c46760a2f38687c19921e7594b9474084))

## [1.0.0-rc3](https://github.com/Keeper-Security/keeper-manifest/compare/keeper-manifest-v0.4.2...keeper-manifest-v1.0.0-rc3) (2026-11-29)


### Bug Fixes

* **ci:** compare installed wheel versions using PEP 440 ([58255f3](https://github.com/Keeper-Security/keeper-manifest/commit/58255f3fa272b1fcc624f44a4ffbe78b20c40f64))
* **ci:** publish release-only SBOMs with RC and stable tracks ([977297e](https://github.com/Keeper-Security/keeper-manifest/commit/977297edb6b2b9c57dc548ee0e10410344cca5d2))
* **ci:** retry transient Manifest SBOM lookup failures ([eb7a324](https://github.com/Keeper-Security/keeper-manifest/commit/eb7a32465570d96960def6a2b0dbcee8b1d22af4))
* **ci:** use organization Manifest token for SBOM pipeline ([#29](https://github.com/Keeper-Security/keeper-manifest/issues/29)) ([c58a0fe](https://github.com/Keeper-Security/keeper-manifest/commit/c58a0fe2041a3fcffd2024118b67069e8280f926))
* **release:** prepare release-please RC3 prerelease ([51b4fed](https://github.com/Keeper-Security/keeper-manifest/commit/51b4fedd5992ac53f565b9f23634c4bf7ea370d6))
* **release:** skip production publication for prereleases ([f1a3df1](https://github.com/Keeper-Security/keeper-manifest/commit/f1a3df1f04f07f19da5c3d8fe37adea8a53f7d35))

## [Unreleased]

### Security

- Fail closed on ambiguous name-based targets across spec, PAM, vault, SIEM,
  integrations, KSM bootstrap, and adoption paths. Require native ownership
  where Commander exposes authoritative proof; bind SIEM alert writes to the
  planned native numeric ID (Commander does not expose per-alert owner proof).
- Keep discovery and Terraform dry-runs non-mutating; refuse generated-file
  symlinks and duplicate Kubernetes ExternalSecret keys.
- Stop live-smoke secret checks from echoing matching evidence and redact SIEM
  endpoint URLs in apply output. Run live-smoke only from the scheduled default
  branch with scoped KSM login rather than a stored Commander config; the
  credentialed drift example likewise avoids manual refs and password secrets.
- Require a unique exact title and dry-run for KSM auto-match suggestions;
  generated drift workflows now require an explicit manifest, scoped KSM
  credentials, a pinned folder UID, and a hash-locked dependency file on the
  protected branch. Reject CLI-option-shaped manifest paths and pin generated
  GitHub Actions by commit.
- Bind Kubernetes operator credentials to both the PamEnvironment and its
  specific ConfigMap UID before plan or apply. Select Commander explicitly
  for live reconciliation; require a native UID in generated ExternalSecrets
  and verify the bridge's UID readback before exposing values.
- Refuse live PAM import/extend with nested `subfolder_path`: the pinned
  Commander route cannot bind those destinations to a verified folder UID.
  Reject later raw-sync ownership resets instead of trusting stale proof.
- Make the reusable GitHub composite offline-only: no password/TOTP inputs,
  live apply, unpinned install, or raw plan output in CI logs and summaries.
- Restrict the PR-plan composite to uncredentialed mock planning and the drift
  composite to protected scheduled refs with scoped KSM pins; install reviewed
  dependencies and publish numeric-only reports keyed by a path fingerprint.
- Keep the repository's PR example read-only by default and stop printing the
  raw mock plan in its CI logs; validate bounded numeric summary output.
- Reject duplicate or foreign email configuration names and all explicit
  email folder destinations until native ownership can be proven; recheck
  exact record ownership before secret resolution and mutation.
- Refuse duplicate KSM application names and native IDs in discovery rather
  than attaching client rows to whichever same-named application appeared last.
- Verify exact SCIM endpoint identity, capture SDK logging and diagnostics
  before they can expose provisioning tokens, and recheck alert identity and
  ownership within every mutation attempt.
- Require a uniquely owned enterprise ownership sidecar and exact native
  enterprise UIDs; never transfer a marker by matching entity name.
- Refuse enterprise team updates and membership writes without an exact native
  team UID; reject Commander UID/name and member-ID/name lookup collisions
  before mutation.
- Revalidate sharing folder ownership within UID-bound create, update, delete,
  and supported ACL attempts. Expiring ACL changes and expiration clears now
  refuse until Commander exposes a safe same-session route.
- Require native-owned exact KSM app IDs for app, client, and share mutations;
  refuse token creation, client editing, and owner-sharing routes without
  same-session identity proof.
- Scope privileged-access identity to its PAM configuration, reject duplicate
  name matches, and require native IDs for membership writes. Live user
  provision/deprovision now refuses pending authoritative SDK inventory.
- Enforce `plan.allow_delete` and real removal/disable behavior across
  `ai-token.v1` (`KSMCommand.remove_client`, failing closed when unavailable),
  `keeper-tunnel.v1` (`disable_tunneling=True` / `connections="off"`), and
  `nhi-agent.v1`/`ai-agent.v1` live apply (reject missing target app UID).
- Stop coercing explicitly empty KEPM policy `collections: []` /
  `target_groups: []` to wildcard `["*"]` on create while preserving the
  omitted-key default.
- Validate ServiceNow `ticket_id` syntax and exact single-record `number`
  match in `ticket_gate` to block query injection.
- Harden `secret_scanner_bridge`: lock replay cache access, hash raw payload
  bytes unconditionally so varying `X-GitHub-Delivery` cannot bypass replay
  protection, reject whitespace-only webhook secrets, deep-copy and narrow
  `applies_to` in scoped rotation manifests, and redact subprocess stderr.
- Harden `slack_gate`: evaluate rejection before approval quorum, fail closed
  on non-`ok` `reactions.get` responses (with bounded `Retry-After` backoff on
  `ratelimited`), and validate `SLACK_APPROVER_IDS` / `SLACK_APPROVAL_QUORUM`
  before posting approval requests.
- Add optional `allowed_namespaces` to `keeper-k8s-eso.v1` `EsoStore` to emit
  `ClusterSecretStore.spec.conditions` namespace scoping, and fail closed with
  `CapabilityError` on `kubectl get` timeout or non-zero exit in live reads.

### Changed

- Support release-please RC prereleases, including RC version ordering, workspace
  dependency constraints, and SBOM-only release dispatch to NEXT.
- Run SBOM publication only for releases or explicit release-tag dispatches;
  use package version plus release commit, routing RCs to NEXT and stable releases to PROD.
- Restore the shared-action SBOM pipeline with separate generation, publication,
  and NEXT/PROD product-linking jobs; retain newer security and release fixes.
- Ignore journal and lock sidecars created by manifest apply runs.
- Limit supported distributions to the core CLI, MCP server, and drift-watch daemon.
- Add bot-only release automation with explicitly dispatched validation and
  publication, release-only change guards, and head-pinned squash merging.
- Restore the audited secret-scanning baseline and its pre-commit configuration.

### Fixed

- Disable shared caches in tag-selected publication builds and PR constraint
  synchronization to prevent default-branch cache poisoning.
- Dispatch publication on the release tag and require its workflow ref and
  commit to match the authorized tag before executing source.
- Key `_pam_config_rows_cache` by active MC context (`current_mc_id`,
  `target_mc`, and provider context identity), read `mc_enterprise_name` before
  `name` when resolving managed companies, and clear `mc_params_dict`,
  `current_mc_id`, and PAM config row caches on session invalidation and
  failed-switch retry.
- Trigger Commander `RecordAddCommand(generate=True)` for field-level
  `fields[].generate: true` (stripping the manifest-only key from serialized
  data), and allow shared users/teams on explicitly UID-pinned,
  server-owner-verified PAM shared folders while keeping name-based scaffold
  checks strict.

## [0.4.2](https://github.com/Keeper-Security/keeper-manifest/compare/keeper-manifest-v0.4.1...keeper-manifest-v0.4.2) (2026-11-24)


### Bug Fixes

* **dogfood:** resolve Nov 22-23 PY/MSP/KSM/EPM/PAM/TF regressions and handler decomposition ([#26](https://github.com/Keeper-Security/keeper-manifest/issues/26)) ([1cbd84f](https://github.com/Keeper-Security/keeper-manifest/commit/1cbd84fd0a9166b804e80af2ebcfdaca39d7a8d5))
* **packaging:** restore &gt;=0.4.0,&lt;0.5.0 sibling constraint floor ([#24](https://github.com/Keeper-Security/keeper-manifest/issues/24)) ([fe19b28](https://github.com/Keeper-Security/keeper-manifest/commit/fe19b280eb9eeb024f6e3f3bc07773c537024e0d))

## [0.4.1](https://github.com/Keeper-Security/keeper-manifest/compare/keeper-manifest-v0.4.0...keeper-manifest-v0.4.1) (2026-11-22)


### Bug Fixes

* **dogfood:** PAM batch speedup, live MSP target_mc/enterprise/vault/sharing/KSM/TF fixes, and 62-schema parity ([#21](https://github.com/Keeper-Security/keeper-manifest/issues/21)) ([38ca92e](https://github.com/Keeper-Security/keeper-manifest/commit/38ca92eb52094a6a0591c973fe30f2ef5343c5fa))

## [0.4.0](https://github.com/Keeper-Security/keeper-manifest/compare/keeper-manifest-v0.3.0...keeper-manifest-v0.4.0) (2026-11-21)


### Features

* **release:** v1.0.0 public readiness, Commander 18.1.11 unlock, security remediations, and signed-commit CI ([#19](https://github.com/Keeper-Security/keeper-manifest/issues/19)) ([0d0483c](https://github.com/Keeper-Security/keeper-manifest/commit/0d0483c58871417c689e2148a3e7b01be78460c2))

## [Unreleased]

### Changed
- Upgrade Commander to `keepercommander==18.1.11` (`ff5baded1b53a905c0bbe4e5fcca5bde74436766`); inventory the 26 upstream commits in `docs/capabilities/COMMANDER_18.1.11_DELTA.md`.
- Prepare v1.0.0 public readiness: governance and Community OSS support, packaging/license metadata, release lockstep automation, clean-wheel SBOM and Manifest Cyber tracks, PyPI attestations, and TestPyPI dry-run routing.

### Added
- Commander 18.1.9 upgrade and delta inventory in `docs/capabilities/COMMANDER_18.1.9_DELTA.md` bumping pin from `18.1.6` to `18.1.9` (`ba6c3a944ba359bbd3d8b3b261a30839f926f8ea`).
- Remote Browser Isolation (RBI) credential prompt and clipboard buffer tuning (KC-1517): added `allow_supply_user` (`--allow-supply-user`) and `clipboard_buffer_size` (`--clipboard-buffer-size`, `256kb`/`1mb`/`10mb`/`50mb`/`default`) with byte-to-label readback in `_merge_pam_remote_browser_from_get_payload` and runtime probes `supports_rbi_allow_supply_user()` / `supports_rbi_clipboard_buffer_size()`.
- RDP drive redirection path (KC-1524): added `drive_redirection_path` (`"none"` | `"user"` | `"resource"`) on `ConnectionBase` and `RdpConnectionOptions` with runtime probe `supports_rdp_drive_redirection_path()`.
- PAM project extend target folder overrides (KC-1491 / KC-1525): wired `--resources-folder` and `--users-folder` across `_parse_pam_project_args`, `PamCoreHandler.apply_pam_bundle`, `CommanderLibraryProvider._apply_pam_project`, and `_run_pam_project_in_process`, gated by `supports_pam_project_extend_folders()`.
- Universal Secrets Sync (USS) object storage overflow bucket: wired `object_storage_bucket` (`--object-storage-bucket`) across `keeper-secrets-sync.v1`, `SecretsSyncConfig`, `secrets_sync_diff`, and `_uss_add_kwargs`, gated by `supports_uss_object_storage_bucket()`.
- SaaS rotation plugin discovery JSON format (KC-1489): wired `pam action saas config --format json` with stdout capture fallback in `discover_saas_rotation` and `supports_saas_config_format_json()` probe.
- Nested Shared Folder record v2-to-v3 conversion (KC-1442): wired `nsf-convert --force` (`convert_records_to_v3` / `nsf_convert`) in `VaultHandler` and `KeeperDriveHandler`, gated by `supports_nsf_convert()`.
- Commander 18.1.6 upgrade and delta inventory in `docs/capabilities/COMMANDER_18.1.6_DELTA.md` bumping pin from `18.1.0` to `18.1.6` (`a2c9ef649cbf18566069990a693a2ab259ac02b7`).
- HashiCorp PAM Configuration (`pamHashiCorpConfiguration` / `environment: "hashicorp"`): added schema support, CLI flag mapping (`--hashicorp-id`, `--vault-base-url`, `--vault-token`, `--vault-namespace`, `--vault-mount-path`), `supports_pam_config_hashicorp()` probe, and normalization lifting.
- Nested Shared Folders (NSF) move & CyberArk import: added `supports_nsf_move()` probe for `nsf-move` command (`NestedSharedMoveCommander`) and CyberArk import `--folder-mode` for preserving nested folder hierarchies.
- PAM proxy tunneling: added `supports_tunnel_keeper_proxy()` probe for `pam tunnel edit --keeper-proxy` / `--keeper-db-proxy` with ephemeral JIT credentials routed through KeeperSSH / KeeperRDP proxies.
- Export owned-only isolation: added `supports_export_owned_only()` probe for `export --owned-only` isolating directly-owned records from shared items.
- Rotation info native JSON format & gateway display name: standardized KC-1377 JSON readback and KC-1453 gateway display name in PAM rotation workflows.
- AES key generation: `generate --aes` support for high-entropy symmetric cryptographic keys in vault manifests.
- Root node rename & display name support in `keeper-enterprise.v1`.
- Service mode hardening: host path confinement and blocking `--` CLI argument bypass in service daemon mode.
- Commander 18.1.0 delta inventory in `docs/capabilities/COMMANDER_18.1.0_DELTA.md`.
- Dogfood `scripts/dogfood/`, KC-1361 sharing CONFLICT, tree JSON probe, 429 next_action, `propertyFile` type, wave-3 docs.
- Alignment registry + Commander `upstream/release` delta docs; MCP/Terraform positioning; keepersdk spike stub; CNAPP design note.
- Sharing ACL fast-path via `tree -v -s -ns --format json` (`tree_share_discovery.py`) when Commander help/probe detects the release-tip surface; NSF team UID/name helpers.

### Fixed
- **Audit 2 security remediation:** bounded manifest/archive/subprocess parsing, cycle- and
  symlink-safe file handling, detached-signature enforcement for adoption, redacted audit
  explanations, safe service-mode redirects, pinned CI/demo dependencies, and hardened
  example/live-proof credentials and transport settings.
- Security hardening across SSRF/file boundaries, adoption integrity, secret scanning,
  bounded subprocess/input handling, MFA bootstrap fail-closed behavior, and CI/example
  supply-chain pins. Source-store migration bridges now require explicit plaintext-output
  opt-in and write approved artifacts with owner-only permissions.
- Commander pin update: `keepercommander==18.1.9` is the published pin across `pyproject.toml`, `examples/deploy/requirements-pinned.txt`, and `.commander-pin`.
- Enterprise discover accepts both Commander 18.0.13 verbose strings and Commander 18.1.0 verbose node/team/role objects.
- Commander claim hygiene: 18.1.9 is the published pin (PyPI + GitHub Latest); obsolete "pin 18.0.8" / "not on PyPI" guidance removed from review + CMP.
- Service-mode HTTP 429 `next_action` prefers JSON `error` / `result_code` (Commander #2226).
- **Safer recreate + blast radius:** plan/apply emit UID continuity warnings when
  the same `uid_ref` is deleted and recreated; `blast_radius` can attach optional
  live consumer hints and a recreate note. Customer docs:
  `docs/about/WHATS_NEXT.md`, `docs/operations/safer-change-and-migrations.md`.
- **Alias readback:** identity discover loads reserved domains + domain aliases;
  enterprise discover lifts `user_aliases` into `aliases[]` / `users[].aliases`
  when present on the Commander session.
- **Commander 18.0.13 gap wiring:** `pam-environment.v1` domain configs map
  `dom_user_match` → `--domain-user-match`; `keeper-integrations-identity.v1`
  verified `domains[].aliases` apply via Commander domain-alias create/delete;
  `keeper-enterprise.v1` `aliases[]` and `users[].aliases` apply via
  `EnterpriseUserCommand --add-alias/--delete-alias`.
- **Commander 18.0.13 delta probes:** runtime probes now detect
  `pam project cyberark-import`, the `pam cnapp` command tree, and native
  `secrets-manager usage --format json`; the 18.0.13 surface inventory is
  captured in `docs/capabilities/COMMANDER_18.0.13_DELTA.md`.
- **`pamGitHubConfiguration` support:** `pam-environment.v1` now accepts GitHub
  PAM configurations and Commander apply maps `github_id`,
  `personal_access_token`, and `github_base_url` to the new Commander flags.

### Fixed
- **Plan/diff `generate: true`:** write-only vault password fields no longer surface as update drift when the tenant value is present but redacted; live smoke uses Commander 18 `folder -r @existing` for sandbox share folders and vault manifests with `generate: true`.
- **EPM/PEDM discovery and apply (Commander 18.0.11 lab):** hydrate
  `params.enterprise` via `api.query_enterprise` before PEDM admin commands so
  `keeper-manifest plan` / apply work on password sessions without relying on
  the live-pytest conftest warmup. Fixes `Not an enterprise admin` on
  `discover_epm_policies` while `keeper pedm policy list` succeeded. Live
  proof: `2026-07-08-commander-18.0.11-pedm-lab-smoke` (internal lab evidence).
- **USS discovery + policy readback (Commander 18.0.11 lab):** parse Commander's
  empty USS list human message (ANSI-colored) as `{}`, accept list return values
  from `PAMUniversalSyncConfigListCommand`, and hydrate enterprise before
  `discover_policies`. Live proof:
  `2026-07-08-commander-18.0.11-uss-lab-smoke` (internal lab evidence).

### Changed
- Commander runtime pin bumped 18.0.13 -> 18.1.0 (`.commander-pin`, `pyproject.toml`, deploy pins, and compatibility docs).
- **KSM usage reports:** `keeper-manifest report ksm-usage` now prefers
  Commander's native `secrets-manager usage --format json` report and falls
  back to the prior `secrets-manager app list --format json` inventory path
  when the native report is unavailable.
- **Capability tier promotions (Commander 18.0.11 lab):** `keeper-epm.v1` policy rows
  promoted from Preview → **Supported** (Commander-backed count 20→21). Schema
  `x-keeper-live-proof` set to `live-proven` for `epm-policy.v1` and
  `keeper-epm.v1`. `keeper-secrets-sync.v1` discovery+plan ungated with
  `partial-live` schema proof; **Supported** tier still blocked until live apply
  on a PAM cloud network + Gateway.

### Added
- **Docs fix pass (Craig feedback):** landing page restructured around PAM-as-code,
  safe adoption, and AI-safe planning; family maturity tiers (Supported / Preview /
  Schema-only) replace "50+" marketing; Terraform provider row corrected; Quick Start
  PyPI draft note removed; MCP docs genericized (no vendor-specific assistant links);
  support vs GitHub issue routing clarified on the home page.
- **Docs aligned with GitBook CR #2404:** Customer-facing mkdocs pages (home,
  concepts, use cases, ongoing operations, integrations, CLI reference, quick
  start, vault sharing) synced from the public GitBook change request; extended
  persona and maintainer pages retained under separate nav groups.
- **`keeper-vault-sharing.v1` share expiration follow-up (CMP-107):** UPDATE rows
  without `expires_at` emit `--expire-at never` (Commander clear path); argv
  uses offset-aware ISO (`+00:00`) so UTC is not misread as local time; record
  share apply uses the same normalization path as share-folder ACL rows.
- **`keeper-vault-sharing.v1` share expiration (CMP-107):** `expires_at` now
  applies on shared-folder grantee and record-member ACL rows via
  `share-folder --expire-at`, lifts Commander `expiration` epoch-ms on ACL
  discover readback, and normalizes ISO vs epoch in `sharing_diff.py`.
  Record-level `share-record --expire-at` behaviour is unchanged.
- **`keeper-secrets-sync.v1` (Universal Secrets Sync):** New manifest family that
  declaratively manages Keeper Commander's Universal Secrets Sync configs. Maps to
  `pam universal-sync-config` (alias `usc`) `add`/`edit`/`remove` plus optional
  `pam universal-sync-run`, attaching a `universal_sync` config to a PAM cloud
  configuration record (`pamAws/Azure/Gcp`). Schema/model, plan/diff, mock provider,
  and the Commander provider mapping ship together; the family count rises 55 → 56.
  The Commander live path is capability-guarded and requires `keepercommander` 18.0.6+
  (`pam universal-sync-config`); the repo e2e venv now pins 18.0.13, so live apply/readback
  remains pending live smoke while mock + plan are offline-complete. See
  `docs/capabilities/UNIVERSAL_SECRETS_SYNC_FINDINGS.md`.
- **`keeper-manifest-apply-envelope.v1`:** Multi-context apply envelope that
  sequences MSP + vault manifests in a single run. Adds schema/model, CLI
  `--context` overrides for Commander auth split, mock plan/apply coverage, and
  context-aware output; family count rises 56 → 57.
- **`gateway-ha.v1`:** `max_instances` per cluster now applies live via
  `pam gateway set-max-instances`. Schema formalised (`clusters[].max_instances`);
  example `examples/gateway-ha/acme-gw-max-instances.yaml`.
- **`keeper-siem.v1`:** webhook-type `siem_sink` rows now apply live via
  `audit-alert` (AuditAlertAdd + webhook recipient). Non-webhook sink types
  (splunk/datadog/elk/s3) remain declaration-only catalogue rows. Example
  `examples/siem/acme-siem-webhook-sink.yaml`.
- **`rotation-policy.v1`:** tenant-wide rotation schedule discovery via
  `discover_rotation_schedules` (router helper). Capability-guarded; mock returns
  an empty map.
- **`keeper-email.v1`:** outbound email provider configs (SMTP / AWS SES /
  SendGrid / Gmail-OAuth / Microsoft-OAuth) mapped to Commander
  `email-config create/list/delete`. Secrets are vault record refs resolved at
  apply. Family count rises 57 → 58.
- **`keeper-integrations-identity.v1` SSO providers:** `sso_providers` now map to Commander `sso-cloud` (SAML only) including metadata upload and `sso_idp_entity_id` configuration; `default_role_uid_ref` remains declaration-only.
- **Cedar policy engine:** local `cedar authorize` evaluator runs when the Cedar CLI is present; missing binary returns `evaluated=false` without crashing validation.

### Changed
- Commander runtime pin bumped 18.0.10 -> 18.0.13 (`.commander-pin` + `pyproject.toml`); capability docs synced and offline capability audit remains clean.
- **`keeper-drive.v1` wiring:** Commander integration now uses `nested_share_folder` helpers (`create_folder_v3`, `create_record_v3`, `share_record_v3`) to match the 18.0.7 command surface.

## [0.3.0](https://github.com/Keeper-Security/keeper-manifest/compare/keeper-manifest-v0.2.0...keeper-manifest-v0.3.0) (2026-11-16)


### Features

* **capabilities,ci:** promote 7 Commander-wired bridge families to Supported, wire cloud secrets import & PAMCloudGenerateCredentialsCommand, fix uv.lock and detect-secrets CI ([f9df786](https://github.com/Keeper-Security/keeper-manifest/commit/f9df7867aeb50b8290f9f495009b60498f56263e))
* **capabilities,mcp,deps:** promote CNAPP/NHI/MCP/skill schemas, add MCP proposal helpers, bump lockfiles, and add live smoke test ([6173d30](https://github.com/Keeper-Security/keeper-manifest/commit/6173d30f84dfc5c125129d733208e88f81b71886))
* **capabilities:** close Drive/PAM-extended CRUD gaps and promote 24 Preview families to Supported (37 Commander-backed) ([0c66110](https://github.com/Keeper-Security/keeper-manifest/commit/0c66110a2ff40889dfefd0a0f1c87b6e500d8228))
* **commander:** upgrade pin to 18.1.9 (ba6c3a94) and wire 18.1.7-18.1.9 capabilities ([bd48dab](https://github.com/Keeper-Security/keeper-manifest/commit/bd48dabe240f4743e6b711366f7b0f0c7637ace6))
* **m4:** complete F20 repo/docs hygiene, resolve Issue [#14](https://github.com/Keeper-Security/keeper-manifest/issues/14) symbolic node_uid_ref, and add Tier 1-5 E2E acceptance suite ([3af6742](https://github.com/Keeper-Security/keeper-manifest/commit/3af674225743f33d22a6c2e342d0490ba66474f1))
* **manifest:** unblock live diff, discovery, and apply for all live-env-gated families ([52dffa7](https://github.com/Keeper-Security/keeper-manifest/commit/52dffa74aae8a4c3b4227b115309fa4217fd53ba))
* **nhi,cli,mcp:** add NHI tier audit & optimization, import --from-cyberark, doctor 18.1.9 probes, and +msplab live tests ([0364e35](https://github.com/Keeper-Security/keeper-manifest/commit/0364e35d1ca3bf04d4a684d01745165b2b625748))
* **provider,migrate,schemas:** wire pam cnapp, keeper-ss, notification center, cyberark-import, NHI/AI schemas, and apply-state optimizations ([be7b18e](https://github.com/Keeper-Security/keeper-manifest/commit/be7b18ea9e0c16f83988b72cf2d764c746be3ab4))
* **providers:** unblock partial and roadmap families via direct Commander SDK/protobuf/DAG APIs ([5c7bca0](https://github.com/Keeper-Security/keeper-manifest/commit/5c7bca0c89c6e3f00eea8ce140abe2a6bf981d4f))
* **security:** harden outbound URLs, bridges, temp file permissions, and MCP input validation (F10-F13) ([b15a88c](https://github.com/Keeper-Security/keeper-manifest/commit/b15a88c156c1ba2f15b907517d847ffdca41ee17))


### Bug Fixes

* align tests, capability audit, and mkdocs nav with public release layout ([cf97ea4](https://github.com/Keeper-Security/keeper-manifest/commit/cf97ea4e2616db65094a782fac1810bb04a304c1))
* **capabilities:** support secrets-sync configs alias, saas probe stub fallback, and dict marker readback ([c296fc5](https://github.com/Keeper-Security/keeper-manifest/commit/c296fc5226591161c127ceed0cbc15328ca6996f))
* **ci:** normalize argparse positional required flag across Python 3.12/3.14 in sync_upstream and annotate 3 bandit false positives ([c661cd1](https://github.com/Keeper-Security/keeper-manifest/commit/c661cd1cf02637100f106df0530f0a47f4252f6e))
* **ci:** unblock the release-please -&gt; publish/sbom cascade ([#7](https://github.com/Keeper-Security/keeper-manifest/issues/7)) ([2ba23a3](https://github.com/Keeper-Security/keeper-manifest/commit/2ba23a391abde191b11564b88beb099113af5d15))
* **cli:** support online provider seam in _pam_stage4_gateway_check and default label in vault_health ([5876e8c](https://github.com/Keeper-Security/keeper-manifest/commit/5876e8c2cc6e6b6a02d5146d7fc213f93063fbc5))
* **cnapp,migrate,audit:** close second-pass review gaps on CNAPP diff, keeper-ss apply, and discover audit ([252d458](https://github.com/Keeper-Security/keeper-manifest/commit/252d4587873d7a2e6a5ea2cb1dc67356a948c8a6))
* **epm:** pass force=True to PedmPolicyDeleteCommand for non-interactive apply ([1eeff73](https://github.com/Keeper-Security/keeper-manifest/commit/1eeff730ec44ffc7c7c548c46261dc331d475912))
* **providers,cli:** align transport_helpers, privileged_access, and plan_context shims ([b464dd5](https://github.com/Keeper-Security/keeper-manifest/commit/b464dd5ae70496d5e1c89138d2fd72d941b8c62b))
* **security:** patch all 17 code-scanning alerts ([#9](https://github.com/Keeper-Security/keeper-manifest/issues/9)) ([efc7392](https://github.com/Keeper-Security/keeper-manifest/commit/efc7392e5d769c19592e9bb9aaf4ed3c87a6885f))
* **security:** resolve 2 remaining code-scanning alerts ([#10](https://github.com/Keeper-Security/keeper-manifest/issues/10)) ([7bedd55](https://github.com/Keeper-Security/keeper-manifest/commit/7bedd55f105012ba105c01b09940da2dfb030230))
* **security:** resolve CodeQL alert [#25](https://github.com/Keeper-Security/keeper-manifest/issues/25) (py/clear-text-logging-sensitive-data) in cmd_migrate ([6c69916](https://github.com/Keeper-Security/keeper-manifest/commit/6c69916a2527df0ee5092014d8a92c19761ec14d))
* **security:** unwrap IPv4-mapped IPv6 IMDS in url_guard and fix MCP repo root paths ([4c5d1b3](https://github.com/Keeper-Security/keeper-manifest/commit/4c5d1b395d676fed611d8518c907b098ffc54e2b))
* **uss:** unwrap nested configs/sync_configs mapping in compute_secrets_sync_diff ([4024ee9](https://github.com/Keeper-Security/keeper-manifest/commit/4024ee9fea709c101273405cbe2d261db1dfcefe))


### Documentation

* **ksm:** update secrets-ksm-owner and companion KSM/migrate/run docs ([e59931b](https://github.com/Keeper-Security/keeper-manifest/commit/e59931b4a5216755174a4f248bc77ae0238fd396))
* sync 44/14/0 family maturity counts in index and family-maturity ([18e4682](https://github.com/Keeper-Security/keeper-manifest/commit/18e4682b979d5fde2a96ab6535c3c3c045bb8669))

## [0.2.0](https://github.com/Keeper-Security/keeper-manifest/compare/keeper-manifest-v0.1.0...keeper-manifest-v0.2.0) (2026-08-14)


### Features

* Enhance security audits and address findings from Codex ([#3](https://github.com/Keeper-Security/keeper-manifest/issues/3)) ([0e117bc](https://github.com/Keeper-Security/keeper-manifest/commit/0e117bce9cf68c10edc9aa9fecfaf2c602318b94))

## [0.1.0] - 2026-06-03

### Added
- **Core CLI:** Introduces the `keeper-manifest` CLI and Python package for `validate`, `plan`, `apply`, `diff`, `import`, `adopt`, `export`, `report`, `run`, `pre-commit`, `live-smoke`, `audit`, `verify`, `mcp serve`, `drift-watch`, `integrations`, `spiffe-verify`, `orient`, `doctor`, and related operator workflows.
- **Manifest families:** Covers 58 manifest families across PAM, vault, sharing, MSP, KSM, enterprise, SCIM, NHI, AI-token, GitOps, Kubernetes, compliance, database access, rotation policy, and manifest-in-vault scenarios.
- **Ecosystem distributions:** Ships optional sibling distributions for the MCP server and drift-watch daemon; all three distributions are versioned together at `0.1.0`.
- **Developer workflow tooling (W17):**
  - `keeper-manifest init` - interactive scaffold wizard generating a starter manifest in 5 questions
  - `keeper-manifest fmt` - YAML normaliser with `--check` mode for CI enforcement
  - `keeper-manifest lint` - semantic rule engine with 5 built-in rules beyond JSON Schema validation
  - `keeper-manifest run --` - process wrapper injecting live KSM env vars (Doppler/Chamber pattern)
  - `keeper-manifest hooks install` - pre-commit secret scanning hook integration
- **CI/CD native integration (W18):**
  - `keeper-manifest ci-check` - exits 2 on drift, 0 on clean; purpose-built for CI status gates
  - `keeper-manifest generate-workflow` - GitHub Actions and GitLab CI manifest validation templates
  - `migrate scan --format sarif` - GitHub Code Scanning SARIF output for automated PR annotations
  - `plan --format atlantis` / `--format github-comment` - PR comment formats for Atlantis and GitHub
- **Secret lifecycle management (W19):**
  - `keeper-manifest staleness-report` - rotation age report sourced from Commander audit log
  - `keeper-manifest orphan-detect` - finds live Keeper resources absent from every manifest
  - `keeper-manifest audit-refs` - validates all `ksm://` refs resolve to live records
  - `keeper-manifest rotation-coverage` - PAM rotation coverage with `--min-coverage` CI threshold
  - `keeper-manifest env` - inspects KSM env mappings for a manifest without running apply
  - Manifest family **`keeper-manifest-spec.v1`** - store Keeper Manifest YAMLs as clear-text records in the Keeper Vault so operators can author once on disk and edit in place via the Web Vault UI. Ships with a packaged JSON Schema, typed Pydantic model, diff function, standalone `KeeperManifestSpecProvider` (plus an in-memory backend for tests / mock flow and a Commander-wired backend for live use), `keeper-manifest pull` CLI command, customer-facing brief at `docs/families/keeper-manifest-spec.v1.md`, a worked example under `examples/use-cases/manifests-in-vault/`, and 26 new regression tests. Composes cleanly with the lock pre-loader; provider-side live verification is operator-gated through `keeper-manifest live-smoke`.
- **External migration bridges (W20):**
  - `migrate from-aws` - AWS SSM Parameter Store + Secrets Manager → `keeper-vault.v1`
  - `migrate from-vault` - HashiCorp Vault KV v1/v2 → `keeper-vault.v1`
  - `migrate from-1password` - 1Password `.1pux` export → `keeper-vault.v1`
  - `generate-compose` - `docker-compose.override.yml` + `inject-secrets.sh` sidecar
  - `generate-k8s-externalsecret` - ExternalSecret CRD for Keeper ESO provider
- **Observability and reporting (W21):**
  - `keeper-manifest history` - audit log timeline for all keeper-manifest operations
  - `keeper-manifest snapshot --format spdx` / `--format cyclonedx` - SBOM export
  - `keeper-manifest plan --explain` - human-readable per-row diff explanation
- **Commander-backed release coverage:** `keeper-vault-sharing.v1` can now place records into shared folders declaratively via `share_folders[].kind=record`; `keeper-manifest-spec.v1` plan/diff now route through `KeeperManifestSpecProvider`; the rehearse report pipeline and Commander service-provider path are wired and covered by regression tests.
- **Live-proof documentation:** Phase G evidence includes sanitized lab proof, enterprise online validate, workflow create/readback/delete, KSM helper lifecycle/usage proof, EPM policy add/list/delete proof, and MSP `msp-environment.v1` create -> verify -> surgical teardown proof. `msp-target-admin-bootstrap.v1` remains labelled as plan-level/idempotent-replan evidence.
- **Documentation (W22):**
  - Lurey-style audit of all 166 `docs/` markdown files: removed session vocabulary, apologetic framing, passive constructions, and hedging verbs.
- **Code review enhancements:**
  - `capability_audit.py --emit-doc-fragment` - single computed source for family counts
  - CI provider warning when `--provider` is unset in CI environments
  - `keeper_manifest.api` - stable module alias for the Tier-1 `shim.*` surface
  - `require_explicit_approval_opt_in: true` required for `on_timeout: auto_approve`
  - `detect-secrets` CI gate + `.secrets.baseline`
  - README: delivery-class badges per family (✅ live / ⚡ partial / 📋 schema-only)
  - YAML alias-bomb cap: pre-parse alias count check (max 100) before `yaml.safe_load`
  - `.github/ISSUE_TEMPLATE/` - bug, family-coverage request, and security templates
  - `migrate/scanner.py` path-traversal guard verified

### Changed
- **CLI/core structure:** Split CLI command registration/output/plan context and manifest loading/validation modules into cohesive files without changing behavior; characterization tests pin the public dispatch and loader surfaces.
- **Release packaging:** Builds all three distributions with typed package markers, twine checks, an honest coverage floor, and a dedicated release checklist.
- **Capability documentation:** `docs/capabilities/GAP_ANALYSIS.md`, `CAPABILITY_STATUS.md`, and `KEEPER_MANIFEST_CAPABILITY_MATRIX.md` now agree on 58 canonical families, 20 Commander-backed rows, 18 partial Commander rows, 2 REST/env rows, 2 external CLI rows, and 16 upstream gaps as of 2026-06-10.

### Fixed
- **fix(msp):** `msp-environment.v1` managed-company delete planning is marker-gated. Under `--allow-delete`, unmarked or foreign-managed live managed companies are no longer deletion candidates; no marker means no edit.
- **fix(siem/apply):** `keeper-siem.v1` Commander apply now preserves provider error semantics and exit-code handling across the multi-auth apply path.
- **fix(pam-rotation):** `pam rotation info` runtime-state enums (`RRS_NO_ROTATION`, `RRS_ONLINE`, etc.) now map to human-readable `"off"` / `"on"` values in rotation readback and diff output instead of leaking opaque enum strings into plan drift.
- **fix(ksm):** `_ksm_app_detail` now catches Commander 18.0.0 plain-text table output for `secrets-manager app get ... --format json` and degrades through existing share/client fallbacks instead of aborting discovery.
- **BUG-04** `pam-environment.v1 shared_folders.resources` now accepts `name` field.
- **BUG-11** Gateway `mode: create` auto-creates KSM app when absent.
- **BUG-13** PAM configs with `reference_existing` gateways use `extend` path correctly.
- **BUG-15** `reference_existing` validates UID existence at plan time.
- **BUG-16** Mock provider emits conspicuous warning to stderr when used without explicit `--provider`.
- **BUG-17** `pam project import` uses `extend` when gateway already exists.
- **BUG-33** Shared folder lookup uses cached UID after apply.
- **BUG-34** Gateway listing uses managed company context.
- **BUG-35** `plan`/`diff` with mock provider warns when discovery is unavailable.
- **BUG-37** Commander login clears cached session on user mismatch.
- **SEC CRITICAL:** LangChain ApplyTool no longer defaults to `--auto-approve` unconditionally.
- **SEC HIGH:** `MIN_SECRET_LENGTH` no longer allows short OTP tokens to leak.
- **SEC HIGH:** URL validators reject IMDS-style metadata endpoints such as `169.254.169.254`.
- **SEC HIGH:** OPA `policy_path` validates extension and existence before use.
- **SEC MEDIUM:** `_consteq` avoids a timing oracle caused by early exit on length mismatch.

### Known gaps / limitations at v0.1.0
- Live manifest-driven MSP managed-company deletion is intentionally disabled against real tenants until a persisted per-MC ownership marker exists. The delete-safety footgun is resolved through marker-gated planning, but live MSP managed-company removal remains an explicit surgical `msp-remove` operation until Commander exposes durable marker/readback.
- `jit-access.v1.rotation_on_release` apply emits a `CONFLICT` row outside `KEEPER_MANIFEST_PREVIEW=1` because the Commander runtime hook for rotation-on-release confirmation is pending.
- Audit-policy enforcement rows (`keeper-policy.v1`) are schema-only; Commander has no verb to set the policy server-side. Non-audit role enforcements use the Preview `enterprise-role --enforcement` path.
- `keeper-saas-rotation.v1` live rotation proof remains blocked on a provisioned PAM user UID in the lab registry. SaaS config/set/update/remove paths are wired, but no live rotation apply proof is claimed.
- Some families' declarative live-readback returns `CapabilityError` or empty state by design until the upstream Commander/product API ships. The v0.1.0 support audit tracks 16 upstream-gap families in `docs/capabilities/GAP_ANALYSIS.md`.
- `keeper-manifest run` cannot mint truly scoped KSM credentials yet because the public KSM scoped-client API is not available. The broker fails closed by default; explicit credential passthrough remains opt-in and documented.
