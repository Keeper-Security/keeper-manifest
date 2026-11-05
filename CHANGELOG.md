# Changelog

All notable changes for Keeper Manifest are recorded here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0](https://github.com/Keeper-Security/keeper-manifest/compare/keeper-manifest-v0.1.0...keeper-manifest-v0.2.0) (2026-08-14)


### Features

* Enhance security audits and address findings from Codex ([#3](https://github.com/Keeper-Security/keeper-manifest/issues/3)) ([0e117bc](https://github.com/Keeper-Security/keeper-manifest/commit/0e117bce9cf68c10edc9aa9fecfaf2c602318b94))

## [Unreleased]

### Removed
- Removed the `keeper-manifest-webui` distribution ahead of the public release.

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
- **WebUI P2 platform pack:** family×capability dashboard
  (`/api/capability-dashboard`), Vault Spec browse/inspect/pull
  (`keeper-manifest-spec.v1`), opt-in in-process CLI via
  `KEEPER_MANIFEST_WEBUI_INPROCESS=1` (Click CliRunner; streaming stays
  subprocess).
- **WebUI manage/visualize pack:** in-browser manifest editor (gated writes),
  structured Diff from `plan --json` with field tables + drill-down drawer,
  Graph / Blast / Ops (discover,export,adopt dry-run,orient) / Coverage /
  History views; Interactive CLI blocks `apply`/`import`/`run`. New routes:
  `/api/blast-radius`, `/api/graph`, `/api/families`, `/api/discover`,
  `/api/export`, `/api/adopt`, `/api/capability-matrix`.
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

## [0.1.0] - 2026-06-03

### Added
- **Core CLI:** Introduces the `keeper-manifest` CLI and Python package for `validate`, `plan`, `apply`, `diff`, `import`, `adopt`, `export`, `report`, `run`, `pre-commit`, `live-smoke`, `audit`, `verify`, `webui`, `mcp serve`, `drift-watch`, `integrations`, `spiffe-verify`, `orient`, `doctor`, and related operator workflows.
- **Manifest families:** Covers 58 manifest families across PAM, vault, sharing, MSP, KSM, enterprise, SCIM, NHI, AI-token, GitOps, Kubernetes, compliance, database access, rotation policy, and manifest-in-vault scenarios.
- **Ecosystem distributions:** Ships optional sibling distributions for the MCP server, local WebUI, and drift-watch daemon; all four distributions are versioned together at `0.1.0`.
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
  - WebUI Timeline tab - visual history of apply operations
- **Commander-backed release coverage:** `keeper-vault-sharing.v1` can now place records into shared folders declaratively via `share_folders[].kind=record`; `keeper-manifest-spec.v1` plan/diff now route through `KeeperManifestSpecProvider`; the rehearse report pipeline and Commander service-provider path are wired and covered by regression tests.
- **Live-proof documentation:** Phase G evidence includes sanitized lab proof, enterprise online validate, workflow create/readback/delete, KSM helper lifecycle/usage proof, EPM policy add/list/delete proof, and MSP `msp-environment.v1` create -> verify -> surgical teardown proof. `msp-target-admin-bootstrap.v1` remains labelled as plan-level/idempotent-replan evidence.
- **Documentation (W22):**
  - Lurey-style audit of all 166 `docs/` markdown files: removed session vocabulary, apologetic framing, passive constructions, and hedging verbs.
- **Code review enhancements:**
  - `capability_audit.py --emit-doc-fragment` - single computed source for family counts
  - WebUI: in-memory IP rate limiter (20 req/60s pre-auth, 120 req/60s post-auth)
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
- **WebUI/provider structure:** Split WebUI `create_app` routes and mock-provider apply capabilities by family, reducing router/provider churn while preserving the existing CLI-backed UX.
- **Release packaging:** Builds all four distributions with typed package markers, twine checks, an honest coverage floor, and a dedicated release checklist.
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
- **SEC MEDIUM:** WebUI now sends security response headers.

### Known gaps / limitations at v0.1.0
- Live manifest-driven MSP managed-company deletion is intentionally disabled against real tenants until a persisted per-MC ownership marker exists. The delete-safety footgun is resolved through marker-gated planning, but live MSP managed-company removal remains an explicit surgical `msp-remove` operation until Commander exposes durable marker/readback.
- `jit-access.v1.rotation_on_release` apply emits a `CONFLICT` row outside `KEEPER_MANIFEST_PREVIEW=1` because the Commander runtime hook for rotation-on-release confirmation is pending.
- Audit-policy enforcement rows (`keeper-policy.v1`) are schema-only; Commander has no verb to set the policy server-side. Non-audit role enforcements use the Preview `enterprise-role --enforcement` path.
- `keeper-saas-rotation.v1` live rotation proof remains blocked on a provisioned PAM user UID in the lab registry. SaaS config/set/update/remove paths are wired, but no live rotation apply proof is claimed.
- Some families' declarative live-readback returns `CapabilityError` or empty state by design until the upstream Commander/product API ships. The v0.1.0 support audit tracks 16 upstream-gap families in `docs/capabilities/GAP_ANALYSIS.md`.
- `keeper-manifest run` cannot mint truly scoped KSM credentials yet because the public KSM scoped-client API is not available. The broker fails closed by default; explicit credential passthrough remains opt-in and documented.
