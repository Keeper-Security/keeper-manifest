# Kubernetes External Secrets Operator - manifest to ClusterSecretStore and ExternalSecret

**Integration target:** Kubernetes with [External Secrets Operator](https://external-secrets.io) and Keeper's **`keepersecurity` provider**  
**Support classification:** **upstream-gap for Commander pinning** - `keeper-k8s-eso.v1` uses `kubectl` via `K8sEsoProvider`; not a Commander-delivered verb. See [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) and matrix row (**partial** mock apply because external CLI participates).

## What this gives you

Model Keeper-backed secret sync into the cluster using typed YAML: Keeper Manifest validates `keeper-k8s-eso.v1`, renders ESO-aligned Kubernetes objects, `plan` observes live `ExternalSecret` JSON via `kubectl get`, and `apply` runs `kubectl apply`. Operational reconciliation from record to `Secret` remains ESO's loop; Keeper Manifest fronts intent, diff scaffolding, and non-interactive applies.

Compose with `keeper-ksm.v1` manifests that describe Secrets Manager apps, shares, and credentials ESO consumes.

## When you'd reach for it

Reach for this path when Kubernetes workloads must consume Keeper-managed material through ESO's controller model and you already treat cluster-side YAML as declarative artifact space.

Assume clusters run a supported ESO release with the Keeper provider enabled; manifests do not substitute for cluster RBAC around `kubectl` service accounts tied to CI or operators.

## Shape

```yaml
schema: keeper-k8s-eso.v1
version: "1"
name: acme-prod-eso
manager: keeper-manifest

eso_stores:
  - name: keeper-prod
    ks_uid: acme-ksm-config-secret
    namespace: external-secrets-system

external_secrets:
  - name: acme-database
    store_ref: keeper-prod
    target_k8s_secret: acme-database-credentials
    data:
      - keeper_uid_ref: rec.acme.database.login
        remote_key: username
        property: login
      - keeper_uid_ref: rec.acme.database.login
        remote_key: password
        property: password
```

`ks_uid` names the Kubernetes **Secret** containing base64 KSM configuration the generated `ClusterSecretStore` references (`ksm_config` key by convention).

## What's supported today

- **`keeper-manifest validate` / `plan` / `apply`** for `keeper-k8s-eso.v1` with external `kubectl` as documented in [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) (`apply` is not purely in-memory mock).
- Planner read-back tries live `ExternalSecret` objects; absent `kubectl`, manifests fall back to create-only semantics (document honestly to operators).
- Dry-run `apply` uses `kubectl apply --dry-run=client`.

## Bridge naming & upgrade guidance

Generated `ExternalSecret` bridge names (`k8s_eso_bridge_name` in Rust, matching Python) use a deterministic **24-hex (96-bit) SHA-256 suffix** with the sanitized source prefix truncated to **`<=34` characters** (`<prefix>-<24-hex>-ksm`, or `secret-<24-hex>-ksm` if the sanitized prefix is empty), keeping total length **`<=63` DNS label characters**. This prevents truncation collisions, punctuation collisions (such as `app.db` vs `app-db`), and 32-bit birthday collisions, with `allow_retarget=False` blocking silent retargeting of already-managed `ExternalSecret` objects.

> **Upgrade note (from 1.1.3 / 8-hex bridge names):** Nothing is auto-deleted or silently renamed during upgrade. Before regenerating manifests that target existing 1.1.3 / 8-hex `ExternalSecret` objects, pin each legacy `external_secrets[].name` explicitly in your manifest to avoid duplicate resources or target-Secret conflicts.

> **Security caveat:** Forged-label protection in the Rust/KPR build is mitigated at precheck only. Cluster RBAC and admission policies are still required for full TOCTOU race closure against concurrent `Secret` mutations. No live Kubernetes applies have been executed against the Rust build yet.

## What's still upstream

Commander **`plan`/`apply` parity does not apply** - delivery is **`kubectl`/ESO**, not Keeper Commander session verbs. Operator-level guarantees (automatic drift reversal inside Keeper Manifest after ESO mutates `Secret` data) remain ESO/out-of-band tooling.

## How it combines

- `keeper-ksm.v1` for app/token lifecycle tying into the `ClusterSecretStore` auth secret (`msp-administrator` / `ksm-owner` walkthroughs share patterns).
- **GitOps** flows that commit rendered YAML alongside application manifests (`GITOPS_INTEGRATION.md`).
- **Webhook bridge** alternative (`ESO_BACKEND_DESIGN.md`) when you must hydrate secrets through ESO `webhook` provider instead of `keepersecurity`.

## Try it

```bash
keeper-manifest validate examples/pam/acme-k8s-eso.yaml
keeper-manifest --provider mock plan examples/pam/acme-k8s-eso.yaml --json
KEEPER_MANIFEST_KUBECONFIG=$HOME/.kube/acme-nonprod-config \
  keeper-manifest apply examples/pam/acme-k8s-eso.yaml --dry-run
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/ksm-owner.md`](../use-cases/ksm-owner.md)
- **Related family briefs:** [`keeper-ksm`](../families/) patterns as referenced in capability matrix appendices
- **Capability tour:** [`TOUR.md`](../capabilities/TOUR.md#plug-keeper-into-your-existing-toolchain)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)

## Design notes

End-to-end data path: Keeper vault record → KSM/App configuration surfaced to ESO's **`keepersecurity` provider → `ExternalSecret`** spec → reconciled `Secret`. `EsoStore.ks_uid` maps to `spec.provider.keepersecurity.authRef` pairing namespace + secret/key. Maintain tight RBAC separating CI `kubectl` identity from namespaces hosting unrelated workloads. Prefer short-lived kubeconfigs in automation. When introducing new record fields, reconcile property names Commander stores vs `ExternalSecret` `remoteRef.property` literals to avoid silently empty keys.

Upstream references: External Secrets Keeper provider docs (<https://external-secrets.io/latest/provider/keeper-security>) and Keeper's product documentation for Secrets Manager integrations.

