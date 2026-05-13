# Locked manifests — design memo

**Author:** Martin Sawczyn (operator). **Date:** 2026-05-15. **Provenance:** The idea surfaced after the Craig-review live-apply session while reconciling strictly additive applies and orphaned live resources against the manifests in-repo; repository HEAD at time of capture was `642b8d3`. **Status:** draft for review — no implementation work is implied by this document. **Relationship to operational guardrails:** During that session the operator enforced a manual *strict additive* rule (every plan’s `summary.delete` needed to remain zero unless explicitly waived). Locked manifests would move that invariant from conversational discipline into a declarative schema field enforced by the engine.

---

## Why now

The live-apply rehearsal exposed three recurring failure modes where declarative locking would have reduced cognitive load:

1. The strict additive guard was enforced *per apply* by the operator plus subagents watching `summary.delete` on every manifest. Automation could have refused destructive plans before they reached the provider.
2. Manifest `00` drifted from live state (tenant auto-injected storage plus add-ons). Reconciliation meant hand-editing YAML to mirror reality. There was no supported middle ground declaring “baseline + allow additive extensions only, never subtractive deltas.”
3. Atomic apply failures around manifests `03` and `06` left **orphan KSM applications** (`D2c_kTXw4ml3e7LFbtkp8Q`, `YHDMNU4vcf2qzMNLjIJ-MA` — see `.internal/craig-review/evidence/post-patch-blockers.md`). Cleanup required scripted purge. If those entities had carried a declarative “locked: refuse removal unless explicitly unlocked”, the tooling could have surfaced **refusal** instead of dangling inventory.

Upstream customer motivation is unsurprising: compliance scopes (PCI, SOC2), MSP tenant-manager designations after onboarding, sealed rotation posture on audited production records — all want declarative immutability with an auditable override path rather than trusting human discipline every run.

---

## Option A — Soft lock (in-manifest field)

Declarative locks stay *inside operator-controlled YAML*. The planner (or adjacent plan-validation step) rejects destructive operations unless an explicit unlock criterion is satisfied. No Commander-side marker writes are strictly required.

### Manifest-level lock (`lock: enforce` at top of file)

```yaml
schema: keeper-vault.v1
lock:
  mode: enforce
  unlock: gitops
  reason: "PCI scope — quarterly audit seal"
  sealed_at: 2026-05-15T00:00:00Z # auto-populated on first successful apply supporting seals
records:
  - uid_ref: rec.prod.db-master
    title: "Prod DB credentials"
```

### Per-resource lock (`lock:` block inside a `records[]` entry)

```yaml
records:
  - uid_ref: rec.prod.db-master
    title: "Prod DB credentials"
    lock:
      mode: enforce
      unlock: env_flag
      reason: "Sealed SOC2 credential — removals require ticketing"
```

### Combinations (manifest default + overrides)

Top-level establishes `mode: warn` for exploratory tenants; privileged entries tighten to `enforce`.

```yaml
schema: keeper-vault.v1
lock:
  mode: warn
  unlock: gitops
  reason: "Org default — escalate before deletes"
records:
  - uid_ref: rec.prod.api-public
    title: "Marketing API token"
    # inherits warn
  - uid_ref: rec.prod.signing-key
    title: "Code signing hardware token"
    lock:
      mode: enforce
      unlock: workflow_approval
      reason: "Break-glass only via CAB"
```

### Lock field vocabulary

```yaml
lock:
  mode: enforce                   # enforce | warn | off
  unlock: gitops                  # gitops | env_flag | workflow_approval
  reason: "PCI scope — quarterly audit seal"
  sealed_at: 2026-05-15T00:00:00Z # auto-populated on first apply supporting seals
```

**Planner semantics:**

- `mode: enforce`: any staged **UPDATE** or **DELETE** on a locked logical resource ⇒ hard failure (`LockedResourceError`, non-zero exit). **CREATE** remains permitted (additive-only posture).
- `mode: warn`: identical detection path but downgrade to WARN logs while allowing apply to proceed.
- `mode: off`: declarative bookkeeping only — no behavioral change.

**Unlock semantics:**

| `unlock`           | Requirement |
| ------------------ | ----------- |
| `gitops`           | Only honors removal of enforcement when `lock.mode` transitions from `enforce` → `off` *in the same commit* accepted for apply. Engines must compare incoming manifest snapshots with the last persisted apply snapshot — if both still show `enforce` and a destructive op is queued, refuse. |
| `env_flag`         | Requires `KEEPER_MANIFEST_UNLOCK=<manifest-path>` (exact path normalization TBD) in the apply process environment. |
| `workflow_approval`| Waits on `keeper-workflow.v1` graph completion — **blocked** until Option B prerequisites (workflow graph + resolver work) stabilize. |

**Implementation surface:**

- JSON Schema fragment `keeper_manifest/core/schemas/_common/lock.v1.schema.json`, merged through `$ref` from each family manifest root and repeatable resource/array item shapes once those shapes are enumerated per family (some families expose `resources`, others `records`, etc.—validation must hug real AST nodes).
- Gate immediately after destructive changes exist in the assembled `Plan` (see `keeper_manifest/core/planner.py`, especially the `Plan.deletes` / `Plan.updates` partitions) or in a sibling validator invoked prior to provider execution — today CLI summary maps `delete` ⇔ `len(plan_obj.deletes)` in `keeper_manifest/cli/main.py`, which is helpful instrumentation for regression tests even if enforcement centralizes differently.
- New error subclass `LockedResourceError` under `CapabilityError` in `keeper_manifest/core/errors.py`.

**Sizing (order-of-magnitude):** roughly 150–200 LOC touching schema packaging + planner/interstitial validation + regression tests numbering **12–15** scenarios such as lock-honors-create, lock-blocks-update, lock-blocks-delete, gitops-unlock-through-mode-change, env-flag-unlock, manifest-default + per-record override interplay, warn-mode logging, orphan edge case “delete queued for absent tenant record”.

**Strengths:** ships quickly, demos well, aligns with MSP GitOps workflows, codifies manual additive guardrails.

**Weaknesses:** anyone with merge rights on the manifest repo can revert `mode: off` unless reviews or `env_flag` guard merges; no tenant-side authenticity beyond Git history.

---

## Option B — Hard lock (tenant-side marker)

Second line of defense persists lock state beside the workloads via marker records observable in Commander audits.

### Example manifest family declaration

```yaml
schema: manifest-lock.v1
target:
  manifest: keeper-vault.v1
  resources:
    - uid_ref: rec.prod.db-master
    - uid_ref: rec.prod.api-key
seal:
  manifest_sha256: "<auto>"
  sealed_by: msawczyn+msplab@acme-demo.com
  sealed_at: 2026-05-15T00:00:00Z
  marker_record_uid: "<auto>"
unlock_via:
  - workflow_approval:
      approvers: [admin1@example.com, admin2@example.com]
      min_approvals: 2
  - emergency_break_glass:
      ksm_record_uid: "<uid>"
```

**Provider commitments:**

1. **First seal apply:** materialize marker record containing SHA-256 fingerprints of guarded resource payloads (canonical serialization rules TBD) inside operator-managed vault space (MSP vs MC partitioning still open — see questions).
2. **Subsequent applies:** hydrate marker prior to destructive sections; mismatch without satisfied `unlock_via` ⇒ refuse.
3. **Tampering:** marker record mutations inherit existing Commander / vault audit pipelines; deletes should be modeled as guarded operations needing their own escalation path.

Natural pairing with **`keeper-workflow.v1`** (explicitly enumerated among the Craig-session product gaps alongside uid_ref resolution deficits). Unlock-via-approval becomes realistic once workflows can dereference manifest-local `uid_ref` identities against in-flight state — the same blocker described for rotation + workflow manifests in `.internal/craig-review/evidence/post-patch-blockers.md`.

**Implementation surface:**

- Dedicated family manifest `manifest-lock.v1` (~400 LOC including provider + CLI wiring).
- Cross-cutting mixin invoked from existing apply paths (~200 LOC amortized versus naive per-family duplication).

**Regression strategy:** broaden `MockProvider` coverage (~30 tests) plus a narrow `CommanderCliProvider` smoke matrix (~10 teardown-safe labs).

**Strengths:** defensible posture for auditors, survives dishonest edits to `/manifests/` alone, reinforces MSP/MC separation narratives.

**Weaknesses:** long pole on resolver reliability; nuanced multi-MC stories (what if MSP lock must survive delegated MC ownership?), heavier operational onboarding.

---

## Option C — Cryptographic seal

Operator-facing or org-owned KMS material signs a deterministic serialization of manifest bytes (typically `manifest.yaml` alone, but multi-document bundles need an explicit concat order). Applies re-hash and verify signatures before invoking the planner pipeline; rejects on mismatch without consulting tenant APIs.

Operational costs pile up quickly: provisioning break-glass keys, rotation without invalidating archives, pinning which signature algorithm versions the CLI trusts, replay protection when manifests are templated CI-side, and teaching MSPs why `kubectl edit`-style hacks no longer fly. Git already provides tamper-evident history for cooperative teams — cryptographic seals shine when auditors demand proof independent of SCM permissions.

Recommendation: defer until a stakeholder demands mathematically attestable manifests and funds the supporting ceremonies. Neither Option A nor B is blocked absent this layer.

---

## Prior art

| System | Mechanism | What it locks | Override path |
| ------ | --------- | ------------- | ------------- |
| Terraform | `lifecycle { prevent_destroy = true }` | single resource destroys | Remove block → re-plan apply |
| AWS CloudFormation | Stack policies | Deny updates/deletes touching named logical IDs | Update stack policy / IAM |
| Kubernetes | Finalizers + admission webhooks | Deletes until controllers release | Elevated SCC / webhook bypass |
| Git LFS | `git lfs lock` paths | Writable exclusivity on blobs | Owner runs `git lfs unlock` |
| OpenZFS | `zfs hold <tag>` on snapshots | Destroy while hold active | Matching `zfs release` |
| HashiCorp Vault | Least-privilege ACLs + audit exclusions | Sensitive mount writes | Tokens with higher policy (often break-glass) |

---

## Open questions

1. **Granularity:** lock envelopes per resource (`uid_ref`), per manifest, or wrap entire schema families? Recommendation leans manifest-level defaults with per-record overrides mirroring IAM patterns.
2. **Unlock ergonomics:** prefer git-history proof via YAML edits, CLI `keeper-manifest unlock <path>`, or explicit `--unlock` requiring interactive MFA? Goal is minimizing silent footguns in CI/CD.
3. **Drift + noop interplay:** locked resources presently show `noop` replans when drift exists (often mapping to benign `update=1` detection). Does lock convert drift into actionable errors (`LockedResourceDrift`), or silently ignore harmless metadata churn?
4. **Cross-MC scope:** must MSP-declared locks automatically propagate projections into delegated MC workspaces, while MC-declared locks never bind actions executed solely from MSP root contexts?
5. **Observability:** should blocked applies increment “failed apply” KPIs or a distinct `policy_blocked` counter for SRE dashboards?
6. **Schema churn:** can the shared `$ref` fragment avoid minor-version bumps across the **51** families registered in `SCHEMA_RESOURCE_BY_FAMILY` (backed by ~24 unique on-disk JSON schemas — multiple families share schemas), or do certain consumers require explicit semver signaling?
7. **Marker storage:** Option B must choose between operator vault records vs KSM secure attachments vs dedicated compliance folder — who owns backup/restore?
8. **Emergency break-glass:** should every seal define both workflow approval AND a physical break-glass record, or are mutual exclusives acceptable per tenant policy packs?

---

## Recommended phased rollout

1. **Phase 0 — memo review (≈60 minutes operator sync):** choose defaults for unresolved questions above; freeze Option A scope for spike.
2. **Phase 1 — Option A spike (1–2 engineering days):** JSON Schema `$ref`, planner-side gate (`LockedResourceError`), gitops + `env_flag` unlock only. Aim for reproducible demos from CI using dry-run manifests.
3. **Phase 2 — workflow unlock wiring:** unblock once uid_ref resolution fixes land (dependency called out below). Expect ~1 day once prerequisites merge.
4. **Phase 3 — Option B (1–2 weeks calendar time):** `manifest-lock.v1`, marker persistence, MSP/MC test rig, commander smoke tests behind feature flags.
5. **Phase 4 — Option C:** revisit only upon explicit stakeholder demand with security architecture sign-off.

---

## Relationship to the 5 product gaps from the Craig session

Session evidence aggregates five blocker themes in `.internal/craig-review/evidence/post-patch-blockers.md` (KSM marker writer, RBI field lag, rotation uid_ref misuse, mirrored workflow defect, ai-token cascade). Translating those into rollout dependencies:

1. **Gap #1 — KSM marker-writer correctness** parallels Option B (“who writes authoritative marker blobs?”).
2. **Gap #2 — uid_ref resolver / Commander naming** blocks both Option A (`workflow_approval` unlock paths) **and all of Option B** until manifests can confidently map logical ids → live Keeper ids before mutation.
3. **Strict additive discipline** exercised manually this session collapses cleanly into Option A `mode: enforce`.

**Suggested sequencing:**

1. Land Gap #1 + Gap #2 fixes (foundational correctness).
2. Execute Option A spike (Phase 1).
3. Wire workflow-mediated unlock once resolver graph is stable (Phase 2).
4. Re-evaluate Option B after observing real compliance stakeholder pull.

---

## Where to land code

- Fragment: `keeper_manifest/core/schemas/_common/lock.v1.schema.json`
- Exceptions: extend `keeper_manifest/core/errors.py` with `LockedResourceError(CapabilityError)`
- Enforcement: augment plan validation alongside `keeper_manifest/core/planner.py::Plan.{updates,deletes}` consumers (likely invoked from planner assembly or CLI preflight where `keeper_manifest/cli/main.py` currently counts delete operations)
- Schemas: include the `$ref` fragment in every family-bearing schema file under `keeper_manifest/core/schemas/` (**~24** unique on-disk files today, mapped to **51** family entries in `SCHEMA_RESOURCE_BY_FAMILY`; the fragment is added once per file, not 51 times)
- Tests: introduce `tests/test_lock_planner_gate.py` (~12 focused cases); mirror summary expectations used in existing CLI tests
- Optional ergonomics CLI: `keeper_manifest/cli/cmd_lock.py` if unlock UX mandates first-class UX instead of YAML-only rituals
