# Crossplane - manifest-first composites

**Integration target:** [Crossplane](https://www.crossplane.io) composite resources (`KeeperRecord`, `KeeperSharedFolder` shapes) invoking composition functions
**Support classification:** **preview / scaffolding** - packaged XRD/Composition manifests + Python `CrossplaneProvider` façade raise `CapabilityError` on lifecycle methods until function/controller packages ship. [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) does not list Crossplane machinery as supported apply paths.

## What this gives you

A checked-in roadmap for projecting `keeper-vault.v1` and `keeper-vault-sharing.v1` snippets from cluster-scoped composites. Operators study expected parameter mapping while Keeper Manifest retains single-source manifest semantics for the Crossplane `Function` that shells out to the CLI/Python core.

This scaffold does not run a live reconcile loop. Explicit preview gates remain until the artefacts below ship.

## When you'd reach for it

Use it when platform teams standardized on Crossplane and want Keeper tenant intent represented as `CompositeResource` objects instead of standalone Git directories, after Keeper publishes the controller/function package referenced in these manifests.

Continue using `keeper-manifest` CLI/GitOps workflows until readiness criteria close.

## Shape

Architectural skeleton:

```yaml
schema: keeper-vault.v1
version: "1"
records:
  - uid_ref: vault.rec.acme.api
    type: login
    title: acme-public-api-write
```

Crossplane XRD manifests map similar parameters under [`crossplane/xrds/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/preview/crossplane/xrds/); Composition pipelines declare `function-keeper-manifest-cli` resources in [`crossplane/compositions/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/preview/crossplane/compositions/).

## Current surface

- Repository artefacts (XRD + Composition YAML skeletons).
- `CrossplaneProvider` module importing with descriptive `CapabilityError` + `next_action` references (fail closed).
- Offline documentation aligning parameter fields with Keeper Manifest schemas.

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) names no Crossplane apply path; treat this as **research-only**.

## Upstream surface

Packaged **`Function`/controller container**, stable input contract replacing provisional `KeeperManifestCliReconcile`, credential ergonomics eliminating secret echoes in etcd events/logs, deterministic delete semantics honoring Keeper Manifest markers, sanitized live smoke proofs in [docs/capabilities/LIVE_TEST_RESULTS.md](../capabilities/LIVE_TEST_RESULTS.md).

Comparison with Upjet (<https://github.com/crossplane/upjet>) generators remains conceptual. The planned approach favors a manifest wrapper over Terraform-schema regeneration because Keeper-first lifecycle commitments drive the ownership model.

## How it combines

- Pairs with `K8S_ESO_INTEGRATION.md` for secret-focused clusters and `GITOPS_INTEGRATION.md` for Git-stored composites mirroring manifests.
- Reuse `TERRAFORM_INTEGRATION.md` mental model separating infra ownership from Keeper manifests until Crossplane bridging matures.

## Try it

```bash
kubectl apply --dry-run=client -k crossplane/xrds/   # illustrative - requires Crossplane CRDs installed
python3 -c "from keeper_manifest.crossplane import CrossplaneProvider"
# Lifecycle calls raise CapabilityError until integration lifts gate.
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/ksm-owner.md`](../use-cases/ksm-owner.md), [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md)
- **Upstream code:** [`crossplane/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/preview/crossplane/), Python provider facade under `keeper_manifest.crossplane`
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)
- **Matrix:** [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)

## Design notes

XRD and Composition YAML under [`crossplane/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/preview/crossplane/) are explicitly `preview-gated` in their `metadata.annotations`; pipeline steps name `function-keeper-manifest-cli` as the reconciler until a packaged function exists. See Crossplane Composition documentation at <https://docs.crossplane.io/latest/composition/compositions/).

Observe → plan JSON mapping: clean plan ⇒ Ready condition True; drift ⇒ Pending with structured reasons referencing manifest diff IDs. Deletes must funnel through Keeper Manifest guarded delete semantics (`--allow-delete`) mirrored in Composition policies. Maintain offline manifest-rendering checks before exposing live clusters.
