### EPM policy — endpoint privilege rules as data

**Family schema:** `epm-policy.v1`  
**Support classification:** upstream-gap for Commander `plan`/`apply` — see [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) (`keeper-epm.v1`, `epm-policy.v1` — PEDM / EPM manifests: CLI `plan`/`apply` with `--provider commander` raises `CapabilityError` until PEDM tenant write + readback is proven). Matrix row shows **`apply(commander)` warning** and notes Commander `plan` raises for `keeper-epm.v1` subset.

### What this gives you

Model grouped allow/deny/elevate style policies and optional built-in Admin Console category selections as structured YAML. Today this is primarily a **schema and rehearsal** surface: you can validate intent and run mock plans to teach reviewers what “endpoint control as code” should look like before live hooks clear status.

### When you'd reach for it

Reach for this when endpoint teams already phrase controls as rule bundles and want those bundles in Git next to PAM and vault manifests—even though live Commander convergence remains blocked by the upstream gap in status.

If you need actionable apply today, keep policies in the Admin Console and link manifests only as future placeholders until **`CAPABILITY_STATUS.md`** lifts the EPM/PEDM guard.

Because [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) still lists **`plan` yes** with Commander **`warning`**, rehearsals can produce rich JSON for program managers while engineers parallelize lab proofs for `PedmPolicy*` argv—the two activities must stay labeled separately in slide decks.

### Shape

```yaml
schema: epm-policy.v1
version: "1"
name: acme-epm-policy
manager: keeper-manifest

default_policies:
  - block_unsigned_executables
  - audit_all_executions

policies:
  - name: acme-dev-workstations
    rules:
      - effect: allow
        path_pattern: "C:\\Dev\\**"
```

### What's supported today

[`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) lists **`epm-policy.v1`**: `validate` **yes**, `plan` **yes**, `apply(mock)` **yes**, `apply(commander)` **warning** (mock rehearsal; Commander path upstream-gap). [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) **Not planned (upstream gap)** names **`keeper-epm.v1` / `epm-policy.v1`** with the **`CapabilityError`** story for **`--provider commander`** until lab proof exists.

### What's still upstream

All Commander-backed enforcement for this family until status changes. Pedigree commands may exist on provider classes, but public CLI posture is the **`CapabilityError`** guard described in status—quote that line before claiming apply.

### How it combines

- Composes with **`identity-compliance`** and **security-architect** walkthroughs as documentation-only until support lifts.
- Shares validation tooling with other policy families (`keeper-policy.v1`) only at the CLI “manifest loads” layer; enforcement stacks differ.
- Example scaffold: [`examples/epm/acme-epm-policies.yaml`](../../examples/epm/acme-epm-policies.yaml).

### Try it

```
keeper-manifest validate examples/epm/acme-epm-policies.yaml
keeper-manifest --provider mock plan examples/epm/acme-epm-policies.yaml --json
keeper-manifest --provider mock apply examples/epm/acme-epm-policies.yaml --dry-run
```

### Where to go next

- **Persona walkthrough:** [`docs/use-cases/identity-compliance.md`](../use-cases/identity-compliance.md) or [`docs/use-cases/security-architect.md`](../use-cases/security-architect.md)
- **Example folder:** [`examples/epm/`](../../examples/epm/)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#not-planned-upstream-gap)

### Design notes

`default_policies` strings map to built-in Admin Console bundles (see schema comments in-repo). Typed loading uses `keeper_manifest.core.models_epm.load_epm_policy_manifest`. Unknown category strings fail JSON Schema validation—keep enumerations aligned with packaged schema, not with informal memos.

When extending rules, keep blast-radius small: prefer additive allow lists in manifests that still validate offline, and rely on policy engines in Admin Console for enforcement until CLI guards drop. Cross-reference [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) before naming this family in RFP responses—customers rightfully treat EPM as sensitive.

Pedigree command wiring may exist, but CLI guards intentionally stop apply—treat any divergence between code comments and status as a docs bug to be fixed in status first.

Reserve [`examples/epm/`](../../examples/epm/) for customer-shareable shapes; never paste internal tenant IDs into those files during development.

When product reopens EPM apply, expect a flurry of schema tweaks—pin exact Commander argv in tests before updating customer-facing prose.

Until then, route production changes through Admin Console exports attached to tickets so auditors retain a non-declarative paper trail without pretending manifests applied.

Track Commander version explicitly in EPM tickets—policy verbs drift quickly across minors.

If customers must export policies for audits, prefer JSON from Admin Console over YAML in this repo until apply is real—evidence should match the enforcement path.
