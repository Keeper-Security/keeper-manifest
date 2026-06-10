# Keeper Manifest — Improvement Plan

Date: 2026-06-10 · Scope: full repo review (code, tests, packaging, docs, secondary surfaces) plus carry-over from prior review sessions (naming/strategy review, docs rework, Service-Mode integration analysis, Craig pitch prep).

## Execution update — 2026-06-10

| Area | Status |
|---|---|
| P0 packaging | **Done** — added `MANIFEST.in`, `scripts/coverage/release_artifact_audit.py`, CI artifact audit, tests, and verified rebuilt sdist/wheel exclude author-only paths. |
| P0 Commander pin | **Done** — aligned deploy pin/docs/install text to `keepercommander==18.0.7` and added a pin-sync test. |
| P0 product naming | **Done** — renamed `keeper-integrations-events.v1` event sub-surface from `automator_rules` / `EventsAutomatorRule` to `automation_rules` / `EventsAutomationRule`; updated schema, model, diff, providers, examples, and docs. |
| P0 Keeper-native mapping | **Done** — remapped PAM rows in `keeper-alignment/capability-matrix.md` away from KCM to Keeper Privileged Access Manager / Gateway and added a docs hygiene tripwire. |
| P0 external claims | **Done** — softened the unsourced FedRAMP date/level claim. |
| P0 hygiene | **Done** — `.DS_Store` files were untracked and removed locally; release artifact audit now rejects `.DS_Store`. |
| P1 Service Mode smoke | **Runtime blocker documented** — `keeper service-start` fails with `Failed to decrypt configuration file` even when using the approved-device Commander config. A prior `service-create` run also printed a live API key to stdout; key rotation is recommended. Treat this as a concrete runtime blocker, not merely “no daemon running.” |
| P1 coverage banner/audit | **Done** — added support snapshot banners, updated 58-family counts, extended `capability_audit.py` to validate keeper-alignment count drift, and filled missing alignment family rows. |
| P1 which-tool-when + ADR | **Done** — added `docs/integrations/WHICH_TOOL_WHEN.md` and ADR-0008 for the Service Mode transport seam. |
| P1 upstream split mapping | **Done** — upstream backlog split is now explicit in `docs/capabilities/KM_DIRECT_VS_UPSTREAM_PLAN.md` (`needs Commander PR` vs `needs Keeper backend/server change`, no client-side bypass). |
| P3 dispatch coverage matrix | **Done** — `capability_audit.py --fail-on-drift` now fails if any registered family lacks diff dispatch, apply dispatch (unless explicit upstream-gap), or CLI-style e2e test coverage; keeper-manifest-spec/apply-envelope short-circuits are explicit rows. |
| P3 Terraform bridge | **Done** — added subprocess-level bridge smoke coverage, Keeper Manifest exit-code-2 handling, and strict string validation for Terraform external-data query fields. |
| P3 typing boundary / Commander facade | **Done** — added `providers/_commander_facade.py`, moved the SDK/library + keeper-manifest-spec Commander touchpoints onto it, added local Commander `.pyi` stubs under `typings/`, and replaced blanket mypy missing-import suppression with per-module overrides. |
| P3 CI/WebUI/preview | **Done** — added Python 3.14 test matrix, a WebUI security-smoke CI job, preview/Kubernetes "reference implementation - not production" labels, and GA artifact exclusion for `preview/`. |
| P2 architecture refactors | **Partially done** — Commander facade (#12) is in; `cli/main.py` is now a 482-line compatibility shim, `providers/mock.py` is now a 169-line shell split across MSP/enterprise, family-apply, discovery/email, and state-algorithm helpers, and the first four Commander handler objects are in for `keeper-email.v1`, `gateway-ha.v1`, `keeper-enterprise-api-key.v1`, and `keeper-automator.v1`. Remaining Commander handler conversions, shared apply strategies, error standardization, and domain-package refactors (#10, #14-#16) are larger than this merge-sized pass. |

## Status of prior-review findings

| Finding (prior sessions) | Status today |
|---|---|
| PEDM codename in user-facing CLI strings | **Fixed** — no matches in `keeper_manifest/cli/` |
| Docs: mkdocs strict build, heading/link/style cleanup | **Done** — strict build green, `docs/STYLE.md` added |
| `EventsAutomatorRule` collides with the real Automator product | **Fixed** — renamed to `EventsAutomationRule`; manifest key is now `automation_rules` |
| capability-matrix maps Gateway-based PAM rows to KCM | **Fixed** — PAM rows now map to Keeper Privileged Access Manager / Gateway |
| "FedRAMP High authorization (Feb 2026)" needs a Keeper-published source | **Fixed** — claim softened to require Keeper-published verification before naming level/date |
| Family-count drift across docs | **Fixed** — docs now use 58-family count; keeper-alignment drift is part of `capability_audit.py --fail-on-drift` |
| Live Service Mode smoke pending | **Open** — `--provider service` still untested live; flagged as the single most strategically valuable task |
| Code debt: `cli/main.py`, mixin god class, mock provider bloat | **Partially closed** — `cli/main.py` and `providers/mock.py` are now shell modules; the `keeper-email.v1`, `gateway-ha.v1`, `keeper-enterprise-api-key.v1`, and `keeper-automator.v1` Commander mixins are now compatibility wrappers over handler objects; broader Commander handler conversion and apply-strategy duplication remain open |

## P0 — Pre-GA blockers (days)

1. **Verify sdist/wheel contents.** No `MANIFEST.in` exists; `packages.find` excludes only `tests*`. Run `python -m build` and confirm the sdist excludes `SCAFFOLD.md` (148 tracked), `LLM_SCAFFOLD*` (3 root files), `demo/`, `keeper-alignment/`, and `.internal/` (untracked and gitignored — keep it that way; add a release-gate check so it can never land in an artifact).
2. **Fix the keepercommander pin mismatch.** `pyproject.toml` pins `18.0.7`; `deploy/requirements-pinned.txt` pins `18.0.0`. Align both (recommend 18.0.7) — `install.sh` users currently get a different Commander than the package declares.
3. **Product-naming corrections** (matter immediately if anything ships Keeper-branded):
   - Rename `EventsAutomatorRule` → `EventsAutomationRule` and `automator_rules:` → `automation_rules:` (model, schema, exports, tests).
   - Re-map the seven `keeper-alignment/capability-matrix.md` PAM rows from KCM to Privileged Access Manager / Gateway; KCM is the legacy self-hosted Guacamole product.
4. **Source or soften external claims.** FedRAMP Feb-2026 line, Terraform provider version, rate-limit numbers — cite a Keeper-published source or mark as unverified.
5. **Repo hygiene.** `git rm --cached .DS_Store` (tracked at root, 8 KB); confirm second copy removed; caches and `dist/` are already untracked.

## P1 — Strategic / positioning (1–2 weeks)

6. **Get one live Service Mode smoke green.** The integration-seam decision (standalone over Commander Service Mode REST, not a CLI fold) rests on `--provider service` working against a real daemon. Today the only live-proven backend is `--provider commander`. This is the highest-leverage single task before any adoption conversation.
7. **Make proven-vs-registered coverage unmissable.** ~13–16 families have live Commander-backed apply; ~55 are registered. Add a one-line "X live / Y preview / Z upstream-gap" banner to README and the top of both capability matrices, and extend `capability_audit.py` to also validate `keeper-alignment/capability-matrix.md` so counts can't drift again.
8. **Write the "which tool when" answer.** One page: Manifest vs official Terraform provider vs Commander CLI vs Service Mode, with the overlap families (`keeper-enterprise.v1`, `msp-environment.v1`, SCIM) explicitly addressed. This is the first question any Keeper PM or customer will ask.
9. **Record the integration-seam decision as an ADR** (`docs/adr/`): standalone package over Service Mode REST; Commander-CLI surface is discoverability sugar only.

## P2 — Architecture debt (quarter; no public-API change required)

10. **Break up the Commander provider god class.** **Started:** `keeper-email.v1` is now implemented by `providers/_commander_handlers/email_config.py` (`EmailConfigHandler`) with constructor-injected `run_cmd` / `get_keeper_params`; `_commander_mixins/email_config.py` is a 50-line compatibility wrapper that preserves the public mixin surface and re-exported helper names. `gateway-ha.v1` is now implemented by `providers/_commander_handlers/gateway_ha.py` (`GatewayHaHandler`) with injected `get_keeper_params`, optional session refresh, and injected version gate; `_commander_mixins/gateway_ha.py` is now a 68-line compatibility wrapper. `keeper-enterprise-api-key.v1` is now implemented by `providers/_commander_handlers/enterprise_api_key.py` (`EnterpriseApiKeyHandler`) with injected Keeper params/session refresh/version gate; `_commander_mixins/enterprise_api_key.py` is now a 93-line compatibility wrapper that preserves private helper entry points used by integrations dispatch. `keeper-automator.v1` is now implemented by `providers/_commander_handlers/automator.py` (`AutomatorHandler`) with injected Keeper params/session refresh/version gate; `_commander_mixins/automator.py` is now a 106-line compatibility wrapper that preserves private helper entry points. `CommanderCliProvider` itself still remains 2,013 lines and still inherits the larger mixin set (largest: `pam_core.py` 2,403, `ksm.py` 2,156, `enterprise.py` 1,811, `vault.py` 1,638). Continue one family per PR with characterization tests first.
11. **Shrink `cli/main.py`.** **Done:** 1,658 → 482 lines. The entry point now keeps Click root wiring and legacy compatibility names while `_build_plan` / `_dispatch_plan` / `_dispatch_diff` live in `cli/_plan/`, apply flow lives in `cli/_apply/`, manifest-source and credential safety live in focused helpers, and the large runtime import surface is isolated in `cli/_main_runtime.py`.
12. **Add a Commander facade.** 27 files import `keepercommander` internals directly (`RecordAddCommand`, `KeeperParams`, `KSMCommand`, …). A thin `providers/_commander_facade.py` makes every Commander upgrade a one-file event instead of a 27-file audit. This directly mitigates the known maintenance-coupling risk.
13. **Split `providers/mock.py`.** **Done:** 1,490 → 169 lines. `MockProvider` now owns core in-memory record state and inherits focused helper surfaces: `mock_enterprise_msp.py` for MSP/enterprise/governance state algorithms + methods, `mock_family_methods.py` for family apply methods, and `mock_discovery.py` for offline discovery/email helpers. Structural tests pin the split.
14. **Deduplicate apply paths.** 56 `apply_*` methods are implemented twice (Commander + mock). Extract per-family ApplyStrategy objects shared across providers; expect ~50% reduction.
15. **Standardize `CapabilityError`.** 582 raise sites with inconsistent context. Introduce a factory carrying family, action, failing Commander command, and min version; enrich opportunistically as files are touched in #10.
16. **Group `core/` models by domain.** 58 `models_*.py` files plus 55+ parallel `*_diff.py` files in a flat namespace → `core/domains/<domain>/` packages with co-located diff/normalize.

## P3 — Quality and surface hardening (ongoing)

17. **CI:** add Python 3.14 to the test matrix (classifiers already claim it).
18. **Dispatch coverage matrix:** CI check asserting every registered family has diff + apply (or explicit upstream-gap) + at least one e2e test; only ~15 of 419 test modules exercise plan/apply CLI paths end-to-end.
19. **Typing boundary:** replace blanket `ignore_missing_imports` with per-module mypy overrides plus a minimal `.pyi` stub for the Commander classes the facade (#12) exposes.
20. **Terraform bridge:** add integration tests for `keeper_manifest_tf_bridge.py` (none exist) and keep the preview label until they pass.
21. **kubernetes/ and preview/:** mark operator/ESO/Pulumi/Crossplane assets "reference implementation — not production" in their READMEs; exclude `preview/` from any GA artifact.
22. **WebUI:** add a CI test asserting non-loopback bind without `--insecure-bind` + token is rejected (the gate exists; pin it with a test).

## What's already strong (don't churn)

Packaging/CI is near release-ready: 11 workflows, 80% coverage gate, OIDC trusted publishing, twine checks, consistent 0.1.0 across all four distributions, honest SEMVER/CHANGELOG. The MCP server's apply-block + subprocess isolation and the WebUI's loopback-default posture are well designed. Docs are accurate to implementation post-rework. Examples/demo data are clean of real credentials.

## Suggested sequencing

Week 1: P0 items 1–5. Weeks 2–3: live Service Mode smoke (#6), coverage banner + audit extension (#7), which-tool-when page (#8), ADR (#9). Then P2 as a steady refactor stream (one family per PR, starting with the facade #12 since it de-risks every later Commander bump), with P3 items attached to whatever code is being touched.
