# Kubernetes PamEnvironment operator - reconcile manifests from CRDs

**Integration target:** In-repo [`kubernetes/operator/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/kubernetes/operator/) Python prototype invoking `keeper-manifest apply` alongside CRD `PamEnvironment`
**Support classification:** **preview / prototyping** - not declared Supported in `CAPABILITY_STATUS.md`; treat as exploratory until the packaged controller ships with smoke transcripts.

## What this gives you

Pattern where cluster operators store YAML manifests inside `ConfigMaps`, stash Commander/KSM secrets in `Secrets`, and let a `PamEnvironment` custom resource trigger `keeper-manifest apply` reconciles on interval - mirroring how other infra domains converge via operators.

Keeps Keeper PAM intent visible to platform teams `kubectl`-centric workflows while Keeper Manifest semantics remain authoritative for diff/plan fidelity.

## When you'd reach for it

Evaluate once cluster teams insist on `kubectl` CRDs owning convergence loops but Keeper Manifest schemas remain the tenancy contract.

Maintain disposable clusters for spike work. The current prototype uses Python/kopf; the hardened controller-runtime implementation is the production target.

## Shape

Representative `PamEnvironment` (field names approximate checked-in scaffolding - consult CRD):

```yaml
apiVersion: keeper.io/v1
kind: PamEnvironment
metadata:
  name: acme-pam-nonprod
  namespace: keeper-system
spec:
  manifestRef:
    configMapName: acme-pam-nonprod-manifest
  credentialsRef:
    secretName: acme-commander-session
  reconcileInterval: 5m
  dryRun: true
  allowDelete: false
status:
  lastReconciled: "2026-05-14T12:15:44Z"
  planSummary:
    create: 0
    update: 2
    delete: 0
    conflict: 0
    noop: 11
```

## What's supported today

- CRD scaffolding + kopf-era operator code illustrating mount → CLI → status update sequencing.
- Mirrors External Secrets precedent (watch resource → converge → status) albeit for PAM via Keeper Manifest (**no GA contract**).

## What's still upstream

Production-grade controller binaries, webhook admission, deterministic upgrade story, sanitized live transcripts, Helm packaging, downgrade guarantees, concurrency controls when multiple `PamEnvironment` rows overlap namespaces.

Formal alignment with Capability Status declaring operator apply **Supported**.

## How it combines

- `K8S_ESO_INTEGRATION.md` for secret-plane automation vs `PamEnvironment` for tenant-plane converge.
- `GITOPS_INTEGRATION.md` for Git-monitored manifests feeding `ConfigMaps` via templating pipelines.
- `GITHUB_ACTIONS.md` for validating manifests before syncing into cluster-visible `ConfigMaps`.

## Try it

```bash
kubectl --context acme-lab-nonprod apply -k kubernetes/operator/ --dry-run=client  # illustrative
keeper-manifest --provider mock plan examples/use-cases/pam-administrator/acme-pam-baseline.yaml --json | jq '.summary'
```

Adapt paths once operator packaging stabilizes.

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md), [`docs/use-cases/security-architect.md`](../use-cases/security-architect.md)
- **Operator sources:** [`kubernetes/operator/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/kubernetes/operator/)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)

## Design notes

Reconciler must sanitize logs - Secret mounts expose Commander passwords if operators misconfigure watchers. Respect `dryRun` and `allowDelete` flags as safety interlocks analogous to CLI defaults. Maintain separate service accounts bridging cluster automation vs workstation applies to avoid collisions on ownership markers. Document upgrade path bridging kopf prototypes to statically linked controllers for security supply-chain reviews.
