# Folder-UID and discovery blockers — run 2026-05-14T23:08Z

The interleaved apply chain hit three discovery-precondition blockers and
one cascade failure rooted in those skips. Per orchestrator instructions
(don't invent folder UIDs), the chain stopped at the first apply
non-zero (05-rotation-and-workflow) after the documented skips.

## 1. 04-keeper-vault-and-records.yaml — folder_uid required

**Plan exit**: 5
**Dry-run apply exit**: 5
**Stderr**:
```
discovery failed: CommanderCliProvider has no folder_uid for discover();
pass an explicit folder_uid or run apply_plan() first so the provider
can resolve the project Resources folder. Next: pass --folder-uid (or
KEEPER_DECLARATIVE_FOLDER), or call apply_plan() first
```

**Provider source**: `keeper_manifest/providers/_commander_mixins/vault.py:125`,
flows through `CommanderCliProvider.__init__` accepting `folder_uid` or
`KEEPER_DECLARATIVE_FOLDER` env var
(`keeper_manifest/providers/commander_cli.py:1962`).

**Schema review** (`keeper-vault.v1`): the manifest's `records[]` items
don't declare a parent folder; the provider expects an externally
established "project Resources folder" UID to anchor record placement.
The schema is not augmentable to declare a folder (would be a schema
change, out of scope per orchestrator guidance).

**Manifest CLI**: neither `plan` nor `apply` exposes a `--folder-uid`
flag (verified with `--help`); only `KEEPER_DECLARATIVE_FOLDER` env var.

**Unblock requirement**: operator pre-creates a vault folder for
`craig-review` (e.g. via Commander `make-folder` or Web Vault UI),
captures its UID, then exports
`KEEPER_DECLARATIVE_FOLDER=<that-uid>` before re-running the chain
from 04. Alternatively, extend the provider to auto-create a default
project folder on first apply (out of scope here).

**Decision**: SKIP 04 per orchestrator instruction; do not invent.

## 2. 03-keeper-ksm.yaml — secrets-manager app list rc=1

**Plan exit**: 5
**Dry-run apply exit**: 5
**Stderr**:
```
discovery failed: keeper secrets-manager app list --format json failed
(rc=1). Next: inspect the Commander output above and retry
```

**Provider source**: `keeper_manifest/providers/_commander_mixins/ksm.py:865`
calls `self._run_cmd(["secrets-manager", "app", "list", "--format", "json"])`
inside the configured Commander context. The discover step caches the
JSON; if rc != 0 the provider raises CapabilityError up the call stack.

**Likely root cause**: the freshly-created `craig-review` MC has zero
KSM applications; Commander's `secrets-manager app list --format json`
returns non-zero when the list is empty (or when the caller doesn't
yet have KSM scope on the MC). This is a provider-side discover edge
that needs either a graceful-empty handler or a tenant-side
precondition (at least one app present).

**Unblock requirement**: either patch the provider's `_ksm_app_rows()`
to treat rc=1 + empty output as an empty inventory (clean discover),
or pre-create one KSM app via Commander before running 03.

**Decision**: SKIP 03 per orchestrator instruction; do not invent.

## 3. 02-pam-environment.yaml — folder_uid required

**Plan exit**: 5
**Stderr**: same as (1) — same provider, same env-var precondition.

**Provider source**:
`keeper_manifest/providers/_commander_mixins/pam_core.py:195`.

**Unblock requirement**: same as (1).

**Decision**: SKIP 02 per orchestrator instruction; do not invent.

## 4. 05-rotation-and-workflow.yaml — cascade failure (apply exit 5)

**Plan exit**: 2 (`create=0 update=1 delete=0`); plan guard PASSES
because the update is on a `craig-review`-scoped logical uid_ref and
delete=0.

**Apply exit**: 5
**Apply error**:
```
provider error: [rotation_policy
  uid_ref=keeper-vault:records:rec.craig.demo-rotation-target]
rotation-policy.v1 apply failed:
AttributeError: 'NoneType' object has no attribute 'subfolders'.
Next: verify the PAM record UID/path, optional resource/config UIDs,
schedule payload, and Commander session permissions
```

**Root cause**: the rotation policy attaches to vault record
`rec.craig.demo-rotation-target` which 04 was supposed to create.
Since 04 was skipped (blocker 1 above), no live record exists, and
the rotation-policy.v1 provider hits `None.subfolders` when trying
to walk the record's folder context.

**Rollback evidence**: re-plan after the failed apply still shows
`update=1` on the same uid_ref — confirms no partial rotation policy
was written. The failure was atomic before any Commander write.

**Stop decision**: orchestrator stop condition "Any apply exits
non-zero" → ABORT chain.

## Not attempted

- `05-keeper-workflow.yaml` — would cascade-fail identically (also
  references `rec.craig.demo-rotation-target`, the same missing record).
- `06-ai-token-broker.yaml` — declares ai-token identities that reference
  PAM resources from 02 and vault records from 04; both skipped.
  Probable folder_uid + dependent-resource blockers; not attempted per
  stop condition.

## Summary

| Manifest | Blocker class | Skip / Stop |
| --- | --- | --- |
| 04 | folder_uid required (no project folder) | SKIP |
| 03 | ksm app list rc=1 on empty inventory | SKIP |
| 02 | folder_uid required (no project folder) | SKIP |
| 05-rotation | cascade: missing rec from 04 | STOP (apply exit 5) |
| 05-workflow | not attempted (chain stopped) | — |
| 06 | not attempted (chain stopped) | — |

## Operator unblock options (presented for orchestrator decision)

(A) Pre-create the operator-side project vault folder (e.g. "craig-review"
    or "craig-review-vault") via Commander or the Web Vault UI, capture
    its UID, and export `KEEPER_DECLARATIVE_FOLDER=<uid>` before
    re-running from 04. Unblocks 04 / 02 / 06.

(B) Patch the keeper-ksm.v1 provider to treat `secrets-manager app list`
    rc=1 + empty stdout as a clean empty inventory. Unblocks 03 even
    when the MC has zero apps. (Code change.)

(C) Extend the keeper-vault.v1 provider to auto-create a default
    project folder on first apply when none is provided. Unblocks 04 /
    02 / 06 without an operator pre-step. (Code change.)

(D) After (A) clears 04, re-run 05-rotation-and-workflow — the
    AttributeError cascade should self-resolve once the target record
    exists. Same for 05-keeper-workflow and 06.
