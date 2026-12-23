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
    allowed_namespaces:
      - external-secrets-system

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

Every `eso_store` must declare a non-empty `allowed_namespaces` allowlist (emitting `spec.conditions[].namespaces` on the generated `ClusterSecretStore`). Set `allow_cluster_wide: true` (and omit `allowed_namespaces`) only when cluster-wide access from every namespace is intentionally required.

`KEEPER_MANIFEST_KUBECONFIG` is honored by live `K8sEsoProvider` `kubectl get`/`kubectl apply` calls: when set, it must point to an existing file (empty or missing paths fail closed) and overrides ambient `KUBECONFIG` via both `--kubeconfig` and `KUBECONFIG` in the subprocess environment. When unset, `kubectl` uses standard `KUBECONFIG` / default kubeconfig resolution.

Treat the selected kubeconfig as executable code: its `users[].user.exec` authentication plugin can run local commands during `kubectl get`, including a live plan. Keep kubeconfigs and plugin executables outside pull-request-writable paths. The mock provider does not invoke `kubectl`; do not use a live provider to validate an untrusted pull request.

## Ownership verification and scoped apply

Every `ClusterSecretStore` and `ExternalSecret` rendered by `K8sEsoProvider` carries ownership metadata:

- Label: `app.kubernetes.io/managed-by: keeper-manifest`
- Annotations:
  - `keeper-manifest.keepersecurity.com/managed-by: keeper-manifest`
  - `keeper-manifest.keepersecurity.com/manifest-identity: sha256:<prefix>` (deterministic digest derived from `schema` and sorted `eso_stores` `(name, namespace)` pairs so spec updates keep the same identity while distinct store sets remain separate)
  - `keeper-manifest.keepersecurity.com/uid-ref: <kind>:[<namespace>/]<name>`

During `plan`, live metadata (`uid`, `resourceVersion`, `labels`, `annotations`) is retained for verification while server-managed fields (`uid`, `resourceVersion`, `creationTimestamp`, `generation`, `managedFields`, and `kubectl.kubernetes.io/last-applied-configuration`) are excluded from drift comparison. Existing resources missing matching ownership metadata fail closed with `CapabilityError`.

During `apply`, only approved `CREATE` and `UPDATE` changes are submitted to `kubectl apply` (`NOOP` resources are skipped; all-`NOOP` plans return `[]` without invoking `kubectl`). Each `UPDATE` document carries the reviewed `metadata.resourceVersion` for Kubernetes optimistic concurrency. For non-dry-run applies, live state is re-read immediately before calling `kubectl apply` to verify that `CREATE` targets still do not exist and `UPDATE` targets still exist with matching ownership markers, `uid`, and `resourceVersion`.

## What's supported today

- **`keeper-manifest validate` / `plan` / `apply`** for `keeper-k8s-eso.v1` with external `kubectl` as documented in [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) (`apply` is not purely in-memory mock).
- Planner read-back tries live `ExternalSecret` objects; absent `kubectl`, manifests fall back to create-only semantics (document honestly to operators).
- Dry-run `apply` uses `kubectl apply --dry-run=client`.

## What's still upstream

Commander **`plan`/`apply` parity does not apply** - delivery is **`kubectl`/ESO**, not Keeper Commander session verbs. Operator-level guarantees (automatic drift reversal inside Keeper Manifest after ESO mutates `Secret` data) remain ESO/out-of-band tooling.

## How it combines

- `keeper-ksm.v1` for app/token lifecycle tying into the `ClusterSecretStore` auth secret (`msp-administrator` / `ksm-owner` walkthroughs share patterns).
- **GitOps** flows that commit rendered YAML alongside application manifests (`GITOPS_INTEGRATION.md`).
- **Webhook bridge** alternative (`ESO_BACKEND_DESIGN.md` and `keeper_manifest.integrations.eso_bridge`) when you must hydrate secrets through ESO's `webhook` provider instead of the native `keepersecurity` controller.
- **Official Keeper Kubernetes tooling** (separate from `keeper-k8s-eso.v1`): [`Keeper-Security/keeper-k8s-injector`](https://github.com/Keeper-Security/keeper-k8s-injector) for sidecar/init-container secret injection and [`Keeper-Security/helm-charts`](https://github.com/Keeper-Security/helm-charts) for deploying the KeeperPAM Gateway.

## Bounded webhook bridge alternative

When a cluster uses ESO's `webhook` provider rather than the native `keepersecurity` controller (`keeper-k8s-eso.v1` rendered to `ClusterSecretStore` and `ExternalSecret` via `kubectl`), run `python3 -P -m keeper_manifest.integrations.eso_bridge` as a loopback sidecar (`127.0.0.1:8080` by default). Unlike `keeper-k8s-eso.v1` manifest rendering, the webhook bridge serves live secret values over HTTP `GET /secrets/<uid_ref>`, `GET /secrets/<uid_ref>/<field>`, and `GET /secrets/<uid_ref>?field=<field>` with `Cache-Control: no-store` on every response (non-`GET` methods return `405`).

### Authentication, client scopes, and missing-field safety

- `ESO_BRIDGE_TOKEN` (required, minimum 32 characters): constant-time Bearer token check runs before any configuration, KSM client, or Commander subprocess access (`401` on missing or invalid token).
- `ESO_BRIDGE_CLIENT_SCOPES` (optional, default disabled; alias `KEEPER_ESO_CLIENT_SCOPES`): JSON object mapping per-client Bearer tokens (`>= 32` characters) to `{ "<uid_ref>": ["<field>", ...] }` allowlists. Validated `uid_ref` and `field` segments (`400` on traversal, leading `-`, or malformed `?field=`) are checked against the caller's allowlist (`403` on unauthorized UID or field) before any backend fetch.
- Explicit field requests (`/<field>` or `?field=<field>`) return `404` when the requested field is absent; the bridge never falls back to returning `password` for a missing explicit field.

### Bounded concurrency and request deadlines

- `ESO_BRIDGE_MAX_CONCURRENT_REQUESTS` (alias `KEEPER_ESO_MAX_CONCURRENT_REQUESTS`, default `8`): maximum simultaneous backend secret resolutions.
- `ESO_BRIDGE_REQUEST_QUEUE_SIZE` (alias `KEEPER_ESO_REQUEST_QUEUE_SIZE`, default `16`): bounded wait queue when all fetch slots are occupied; excess burst traffic fails fast with HTTP `503`.
- `ESO_BRIDGE_SOCKET_TIMEOUT_SECONDS` (alias `KEEPER_ESO_SOCKET_TIMEOUT_SECONDS`, default `5.0`): per-connection header/read/write socket timeout so stalled clients cannot hold listeners open.
- `ESO_BRIDGE_REQUEST_TIMEOUT_SECONDS` (alias `KEEPER_ESO_REQUEST_TIMEOUT_SECONDS`, default `15.0`): single monotonic request deadline shared across KSM resolution (executed in an owned `stdin`-piped worker subprocess with zero credentials in `argv`) and opted-in `ESO_BRIDGE_ALLOW_COMMANDER_FALLBACK=1` (`keeper get`), returning `504` after terminating and reaping timed-out child work.
- Non-timeout upstream KSM backend failures (for example unreadable KSM configuration, SDK/transport exceptions, or malformed record JSON) without `ESO_BRIDGE_ALLOW_COMMANDER_FALLBACK=1` fail closed with HTTP `502` (`Cache-Control: no-store`) and zero ambient Commander fallback, whereas empty KSM lookups or missing fields return `404`.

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

