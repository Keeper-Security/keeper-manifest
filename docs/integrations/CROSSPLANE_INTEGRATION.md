### Crossplane — manifest-first composites (preview stubs)

**Integration target:** [Crossplane](https://www.crossplane.io) composite resources (`KeeperRecord`, `KeeperSharedFolder` shapes) invoking future composition functions  
**Support classification:** **preview / scaffolding** — packaged XRD/Composition stubs + Python `CrossplaneProvider` façade raise **`CapabilityError`** on lifecycle methods until function/controller packages ship. [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) does **not** list Crossplane machinery as supported apply paths yet.

### What this gives you

A checked-in roadmap for projecting **`keeper-vault.v1`** and **`keeper-vault-sharing.v1`** snippets from cluster-scoped composites. Operators can study expected parameter mapping while Keeper Manifest retains single-source manifest semantics awaiting a Crossplane **`Function`** that shells out to the CLI/Python core.

No live reconcile loop executes from this scaffold alone—expect explicit preview gates removed only after artefacts below land.

### When you'd reach for it

Explore when platform teams standardized on Crossplane and want Keeper tenant intent represented as **`CompositeResource`** objects instead of standalone Git directories—**after** Keeper publishes the controller/function package referenced in stubs.

Continue using **`keeper-manifest`** CLI/GitOps workflows until readiness criteria close.

### Shape

Architectural skeleton:

```yaml
schema: keeper-vault.v1
version: "1"
records:
  - uid_ref: vault.rec.acme.api
    type: login
    title: acme-public-api-write
```

Crossplane XRD stubs map similar parameters under [`crossplane/xrds/`](../../crossplane/xrds/); Composition pipelines declare placeholder **`function-keeper-manifest-cli`** resources in [`crossplane/compositions/`](../../crossplane/compositions/).

### What's supported today

- Repository artefacts (XRD + Composition YAML skeletons).
- **`CrossplaneProvider`** module importing with descriptive **`CapabilityError`** + `next_action` references (fail closed).
- Offline documentation aligning parameter fields with Keeper Manifest schemas.

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) mentions no Crossplane apply path—assume **research-only**.

### What's still upstream

Packaged **`Function`/controller container**, stable input contract replacing provisional **`KeeperManifestCliReconcile`**, credential ergonomics eliminating secret echoes in etcd events/logs, deterministic delete semantics honoring Keeper Manifest markers, sanitized live smoke proofs under **`docs/live-proof/`**.

Comparison with Upjet (<https://github.com/crossplane/upjet>) generators remains conceptual—planned approach favors manifest wrapper rather than Terraform-schema regen due to Keeper-first lifecycle commitments.

### How it combines

- Eventually pairs with **`K8S_ESO_INTEGRATION.md`** for secret-focused clusters and **`GITOPS_INTEGRATION.md`** for Git-stored composites mirroring manifests.
- Reuse **`TERRAFORM_INTEGRATION.md`** mental model separating infra ownership from Keeper manifests until Crossplane bridging matures.

### Try it

```bash
kubectl apply --dry-run=client -k crossplane/xrds/   # illustrative — requires Crossplane CRDs installed
python3 -c "from keeper_manifest.crossplane import CrossplaneProvider"
# Lifecycle calls raise CapabilityError until integration lifts gate.
```

### Where to go next

- **Persona walkthrough:** [`docs/use-cases/ksm-owner.md`](../use-cases/ksm-owner.md), [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md)
- **Upstream code:** [`crossplane/`](../../crossplane/), Python provider facade under `keeper_manifest.crossplane`
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)
- **Matrix:** [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)

### Design notes

XRD and Composition YAML under [`crossplane/`](../../crossplane/) are explicitly **`preview-gated`** in their `metadata.annotations`; pipeline steps name **`function-keeper-manifest-cli`** as the placeholder reconciler until a packaged function exists. See Crossplane Composition documentation at <https://docs.crossplane.io/latest/composition/compositions/).

Observe → plan JSON mapping envisioned: clean plan ⇒ Ready condition True; drift ⇒ Pending with structured reasons referencing manifest diff IDs. Deletes must funnel through Keeper Manifest guarded delete semantics (`--allow-delete`) mirrored in Composition policies. Maintain offline regression tests validating manifest renderings before exposing live clusters (`pytest` stubs described in backlog issues).

