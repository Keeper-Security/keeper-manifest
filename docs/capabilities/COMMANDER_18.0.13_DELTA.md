# Commander 18.0.13 delta — Keeper Manifest recheck

Date: 2026-07-24. Local evidence: `.venv-e2e` imports `keepercommander==18.0.13`;
repo pin SHA is `040221b06d900aa8274f8b9f94ed02a7ed356951`.

This file inventories new Commander 18.0.12/18.0.13 surfaces and records the
Keeper Manifest action taken. It is not a support claim by itself; tier changes
still require schema/model wiring, provider dispatch, readback or a documented
boundary, and regression tests.

## Summary

| Surface | Commander symbols / verbs | Keeper Manifest owner | Verdict | Action |
|---|---|---|---|---|
| GitHub PAM config | `pam config new/edit --environment github`; `keepercommander.commands.discoveryrotation.PAMConfigurationNewCommand`; record type `pamGitHubConfiguration`; flags `--github-id`, `--personal-access-token`, `--github-base-url` | `pam-environment.v1` | UNBLOCKED | Wire now: model/schema/normalize/discovery and Commander argv support are covered by regression tests. No family-count change because this is a PAM config subtype. |
| Native KSM usage report | `secrets-manager usage --format json`; `keepercommander.commands.ksm.KSMCommand.execute_usage`; `keepercommander.commands.ksm.ksm_usage_parser` | `report ksm-usage` / `keeper-ksm.v1` reporting lane | UNBLOCKED | Wire now: runtime probe added; report prefers native usage JSON and falls back to `secrets-manager app list --format json`. |
| CyberArk PAM migration | `pam project cyberark-import`; `keepercommander.commands.pam_import.cyberark_import.CyberArkPAMImportCommand`; `CyberArkPAMCleanupCommand`; `CyberArkImportOrchestrator`; `CyberArkPVWAClient`; `build_import_json` | PAM import/adoption workflows | PARTIAL_UNBLOCK | Docs-only/pass-through for now. The Commander command fetches PVWA and mutates Keeper directly; safe KM path remains Commander import followed by Keeper Manifest discover/import adoption. |
| CNAPP config/queue | `pam cnapp config {set,test,test-encrypter,read,delete}`; `pam cnapp queue {list,associate,remediate,set-status,delete}`; `keepercommander.commands.pam.cnapp_commands.PAMCnapp*Command` | Candidate for `cspm-remediation.v1` / future CNAPP family | PARTIAL_UNBLOCK | Schema-first. Existing CSPM rows stay mock/external because queue ownership, remediator semantics, and readback mapping need manifest design. |
| NSF support in PAM/workflow | `keepercommander.commands.nested_share_folder.folder_commands.NestedShareFolder*Command`; KSM helpers `resolve_nested_share_folder_uid` / `is_nested_share_folder` | PAM shared-folder/workflow paths | PARTIAL_UNBLOCK | Schema/test harness first. Audit found no immediate Keeper Manifest crash path in the touched allowlists; full NSF adoption/readback needs NSF-shaped live/cache fixtures. |
| Slack approvals and sync-down | `keepercommander.service.commands.integrations.slack_app_setup.SlackAppSetupCommand`; service approval sync helpers under `keepercommander.service.commands.integrations` | `slack-approval-gate.v1`, `lock.unlock: workflow_approval` | STILL_BLOCKED | Still blocked. Product integration exists, but Keeper Manifest lacks an approval receipt API that can issue/verify/consume a plan/apply unlock. Keep external bridge path. |
| Bitwarden collections import | `keepercommander.importer.bitwarden.bitwarden.BitwardenImporter`; generic `import` maps collection paths to Keeper folders | `migrate` / vault import bridges | PARTIAL_UNBLOCK | Docs-only. Keeper Manifest has no direct Bitwarden bridge in this pass; use Commander import then Keeper Manifest discover/import for ownership. |
| `import --no-shortcuts` | `keepercommander.importer.commands` flag `--no-shortcuts` | Migration/import guidance | PARTIAL_UNBLOCK | No code change; useful operator flag when importing external exports before Keeper Manifest adoption. |
| `record-add --format=json` UID return | Commander `record-add` JSON UID behavior | `keeper-vault.v1` apply internals | PARTIAL_UNBLOCK | Candidate cleanup only. Current Keeper Manifest vault apply path already obtains UIDs through Commander/vault APIs and marker write flow. |
| Trial `whoami` fix | Commander `whoami` fix for trial enterprise accounts | service-mode diagnostics | PARTIAL_UNBLOCK | Reduces one prior diagnostic false failure. It does not add service-mode per-MC scoping or broaden mutation capability. |

## Blocker Recheck

Counts for 18.0.13 release-surface review:

| Verdict | Count | Rows |
|---|---:|---|
| UNBLOCKED | 2 | GitHub PAM config, native KSM usage report |
| PARTIAL_UNBLOCK | 6 | CyberArk import, CNAPP, NSF, Bitwarden import, `import --no-shortcuts`, trial `whoami` diagnostic fix |
| STILL_BLOCKED | 2 | Slack approval receipt lifecycle, full service-mode/per-MC scoping |

Canonical support counts remain unchanged: 58 families, 21 Commander-backed,
17 partial Commander, 2 REST/env, 2 CLI-shim, 16 upstream-gap.

## Gap resolve pass (same pin)

| Gap | Verdict | Action |
|---|---|---|
| PAM `--domain-user-match` | RESOLVED | `PamConfigurationDomain.dom_user_match` + schema + argv flag |
| Identity domain aliases | RESOLVED | `domains[].aliases` → `CreateDomainAliasCommand` / `DeleteDomainAliasCommand` when verified |
| Enterprise email aliases | RESOLVED | `aliases[]` + `users[].aliases` → `EnterpriseUserCommand --add-alias/--delete-alias` |
| Identity `outbound_email` | DOCUMENTED | Stay declaration-only in identity family; SMTP apply via `keeper-email.v1` |
| CyberArk / CNAPP / NSF / Slack receipts | STILL PARTIAL/BLOCKED | Unchanged — need design or upstream APIs |

## Follow-Up PRs

1. CyberArk adoption bridge: add a dry-run/skeleton path only if Commander can emit
   mapped project JSON without mutating Keeper, or document the Commander-first import
   and Keeper Manifest adoption loop as the supported migration flow.
2. CNAPP schema design: decide whether CNAPP belongs under `cspm-remediation.v1` or
   a dedicated family before wiring `pam cnapp queue remediate`.
3. NSF regression harness: add offline fixtures that mimic NSF UID/path rows for PAM
   import, KSM sharing, and workflow sharing before claiming NSF support.
4. Slack approval receipts: keep `slack-approval-gate.v1` mock-only until Keeper or
   Commander exposes a verifiable receipt lifecycle suitable for plan/apply unlocks.
