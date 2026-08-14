# Why not a `commander --declarative` flag?

This is the first question a CTO asks. The answer is honest, not defensive.

---

## The short answer

Commander solves a different job: interactive administration by a single operator over an active session. A declarative manifest engine solves a different job: convergence of desired state across a Git-based change-management workflow, with structured plans, ownership markers, and stable CI exit codes. Those jobs differ in enough dimensions - audience, invocation model, contributor surface, change velocity, and trust posture - that merging them creates a worse product for both users.

---

## The long answer

### 1. Audience and invocation model

| Commander | Keeper Manifest |
|-----------|----------------|
| Single operator, active session | Automation, CI/CD, Git triggers |
| Interactive REPL (`commander> ...`) | `keeper-manifest plan --json` → pipe → CI artifact |
| Session-bound auth (MFA pop-up on demand) | Headless auth via KSM service account |
| Best-effort exit codes | Stable exit codes 0-5 for pipeline gating |

Adding a `--declarative` flag to Commander would require solving headless auth, stable exit codes, structured JSON plan output, and redacted credential handling inside a codebase optimised for the interactive case. Those changes are not additive; they affect the interactive path's assumptions.

### 2. Contributor surface and change velocity

Keeper Manifest's manifest schema for a single family (`keeper-ksm.v1`) spans typed Python models, a JSON schema, a planner, a mock provider, a live provider mixin, and 60-90 unit tests. Fifty-five families at that depth sum to ~89k LOC and ~4,600 tests. Adding and breaking that inside Commander's release cadence - which is optimised for rapid Commander-CLI feature delivery - creates friction in both directions: Keeper Manifest changes blocked on Commander releases, Commander releases gated on Keeper Manifest schema compatibility.

Decoupled packages allow each to version, test, and release independently. The Tier-1 shim (`keeper_manifest.api`) re-exports the five most-called functions for any consumer who wants a single-import entry point.

### 3. The case for merging (the good counter-argument)

The strongest version of "just make it `commander --declarative`" is: *fold the Tier-1 shim (`keeper_manifest.api`) into `keepercommander.declarative`, keep the schema and planner as separate packages, and let Commander own the session.*

That's a reasonable engineering outcome. It resolves the version-pin problem permanently, gives Commander a `declarative` subpackage with a clear owner, and removes one distribution. The merge surface is `keeper_manifest/providers/commander_cli.py` and the session refresh logic in `transport.py`. The schema and test layers stay independent.

If the Commander team is willing to own `keepercommander.declarative` and pin its schema against Keeper Manifest's schema registry, outcome B (fold into Commander) is architecturally cleaner than outcome A (independent product). Either is better than outcome C (community fork).

### 4. What this project asks from Commander

Nothing new for v0.1.0. The 16 upstream-gap families use the schema and mock provider only - no new Commander verbs required. The v0.2.0 milestone depends on specific Commander or product surfaces, not a blanket version number:

| Commander capability needed | Keeper Manifest family enabled |
|-----------------------------|-------------------------------|
| `pam discover rule update --rule-id` / `rule remove --rule-id` | Discovery rule UPDATE/DELETE in `keeper-pam-extended.v1` |
| Stable KSM app record-share inventory | Re-plan suppression for `keeper-ksm.v1` record shares |
| `enterprise-info` enforcement exposure | Enforcement readback in `keeper-enterprise.v1` |
| Keeper Drive folder/file list API | `keeper-drive.v1` live diff |

See `docs/capabilities/COMMANDER_ROADMAP.md` for the full upstream-gap table with priority and customer impact.

### 5. The version-pin contract

`keepercommander>=18.0,<19` is the current pin. The policy is:

- Keeper Manifest CI runs `pip install keepercommander --upgrade` on each major Commander release and fails loudly if the test suite breaks
- Keeper Manifest bumps to `>=18.x,<19` within two weeks of a Commander minor that adds APIs used by this project
- Breaking Commander changes cause Keeper Manifest CI to report regression within 24h via the Commander-candidate CI workflow (planned for v0.2.0)

---

## Summary

`commander --declarative` is a valid architectural destination if Commander takes ownership of the declarative subpackage. As a `--flag` bolted on to the interactive CLI without ownership, it creates a worse product for both operator users and automation users. The current structure - Keeper Manifest as a separate package wrapping Commander's session and APIs - is the pragmatic starting point, not the end state. The end state depends on where Keeper wants to draw the ownership line.
