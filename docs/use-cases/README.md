### Use Cases by Persona

Keeper Manifest is built for teams that already run Keeper Commander sessions. Each walkthrough below shows how to start from **observed tenant artefacts** — export Commander-shaped JSON, adopt it into YAML manifests, tighten intent, then run the `validate → plan → apply` loop honestly scoped to today's capability matrix (`docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`).

New here? Start with the **[Capability Tour](../capabilities/TOUR.md)** for a guided walk through what's possible, then return to pick a persona below.

### Common entry point: snapshot your tenant

1. Persist Commander-shaped **PAM project JSON** locally (`pam-project.json`). Keeper Manifest lifts that JSON deterministically (`keeper_manifest export`). When Commander lacks a native `pam project export`, expect synthesized `ls` + `get` passes as described in [`docs/capabilities/COMMANDER_COVERAGE.md`](../capabilities/COMMANDER_COVERAGE.md)).
2. Convert JSON to annotated YAML:

```
python3 -m keeper_manifest.cli export pam-project.json -o current-state.yaml
```

3. Isolate unmanaged rows for adoption staging:

```
python3 -m keeper_manifest.cli discover --input pam-project.json -o unmanaged-stubs.yaml
```

`keeper-manifest --provider commander discover` is **not supported** — the CLI routes you back through JSON ingestion by design (`keeper_manifest/cli/discover.py` CapabilityError guard).

Enterprise, vault-only, MSP registry, AI, or compliance artefacts follow the persona docs where JSON export differs.

### Try it yourself (ACME examples)

Offline-ready manifests plus captured `validate` / `plan` / `apply --dry-run` transcripts live under [`examples/use-cases/README.md`](../../examples/use-cases/README.md). Use them when you want neutral **`acme.com`** samples before substituting a real tenant export.

### Walkthroughs by role

- [PAM Administrator](./pam-administrator.md) — gateways, machines, directories, SaaS rotations, JIT, workflows.
- [MSP Administrator](./msp-administrator.md) — managed companies, per-customer onboarding, delegated admins.
- [KSM Owner / DevSecOps](./ksm-owner.md) — KSM bootstrap CLI, guarded `keeper-ksm.v1`, CI interception, MCP bindings.
- [Identity / Compliance Officer](./identity-compliance.md) — teams/roles/policy, SCIM pushes, refusal + drift signalling.
- [Vault / Records Admin](./vault-records-admin.md) — records, folders, promotion candidates, MSP role visibility.
- [AI Platform Lead](./ai-agent-platform.md) — NHI + AI scaffold families, MCP + `keeper-manifest run`, honest apply gaps.
- [Security Architect / CISO](./security-architect.md) — refusal packs, drift watch, MCP governance verbs, emergency annotations.
- [Compliance Engineer](./compliance-engineer.md) — bundles, streaming contracts, mocked compliance profiles awaiting GA hooks.

### Manifests in the Vault (browser-edit workflow)

`keeper-manifest-spec.v1` stores Keeper Manifest YAMLs as clear-text
records in the Keeper Vault so operators can author once on disk and
edit in place via the Web Vault UI. The
[`examples/use-cases/manifests-in-vault/specs.yaml`](../../examples/use-cases/manifests-in-vault/specs.yaml)
sample walks through `apply → edit-in-vault → pull` for a two-record
bundle (AI token policy + rotation policy). Family brief:
[`docs/families/keeper-manifest-spec.v1.md`](../families/keeper-manifest-spec.v1.md).
Use it when the human who needs to tweak the YAML is more comfortable
in the Keeper Web UI than in a git editor — compliance leads,
delegated administrators, service-desk admins.

### Combining families

Families compose vertically (multiple YAML files tracked together) **and** logically through shared `uid_ref` anchors — for example reuse `gw.prod`, `cfg.prod`, `res.db-prod-mysql`, or MSP handles such as `mc.acme-corp` across manifests so planners understand dependencies. Adjacent manifests can mix **supported** Commander applies with **upstream-gap rehearsal** payloads; Capability Status tells you which side of that boundary each stanza occupies.

Detailed combination recipes live inside each persona file.

### Reconciliation with stale design scaffolding

Older memos occasionally disagree with Capability Status (`docs/families/KSM_INTEGRATION.md` still carries historical “schema-only” language while Capability Status declares Commander-backed `keeper-ksm.v1` applies). **`CAPABILITY_STATUS.md` plus `KEEPER_MANIFEST_CAPABILITY_MATRIX.md` win whenever a customer-facing contradiction appears.** Raise doc bugs when memos contradict the matrix so maintainers can resync headings.

MSP family design drafts likewise retain release-cycle gate language even after live MSP lab evidence lands; treat Capability Status summaries as the externally safe statement of record.

### Customer evidence expectations

- **MSP / managed-company** scenarios should cite sanitized Commander transcripts under [`docs/live-proof/`](../live-proof/README.md) when auditors ask how manifests map to executions.
- **AI / Compliance** scenarios should articulate “mock now / Commander later” to avoid implying GA surfaces that Capability Status marks upstream-gap.
- **Vault** scenarios should cite personal-data minimization switches (`--quiet`, `--sanitize-uids`) for any envelopes leaving the regulated boundary.

When in doubt, run `keeper-manifest orient` for a condensed operator briefing and revisit [`docs/reference/VALIDATION_STAGES.md`](../reference/VALIDATION_STAGES.md).

Supplementary entry points beyond persona files:

- [Hands-on Demo](../start/DEMO.md) — scripted CLI exercises that converge on the same Capability Status truths.
- [Examples index](../reference/EXAMPLES.md) — manifests grouped beyond `examples/templates/` (enterprise, MSP, MCP, JIT, keeperCMD fixtures).

### Where to read next

- [Capability Status](../capabilities/CAPABILITY_STATUS.md) — narrative support contract keyed to Keeper Commander **18.0.0**.
- [Capability Matrix](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) — per-family `validate` / `plan` / `apply` posture.
- [Family designs](../families/) — memo-level depth beyond customer walkthroughs.
- [Integrations](../integrations/) — Git hooks, IaC bridges, ticketing gates.
- [Snapshot walkthrough](../start/snapshot-existing-tenant.md) — repeatable export/discover/import loop.
