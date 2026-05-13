### External Secrets webhook backend — Keeper-sourced payloads for ESO

**Integration target:** [External Secrets Operator](https://external-secrets.io) **`webhook` provider + HTTP bridge** packaged as `keeper_manifest.integrations.eso_bridge`  
**Support classification:** **preview / prototyping** — not listed in **`CAPABILITY_STATUS.md` Supported** posture; complements **upstream `keepersecurity` integration** (**`keeper-k8s-eso.v1`**) documented in **`K8S_ESO_INTEGRATION.md`** when tenants need Keeper/PAM-visible records without waiting for upstream provider parity.

### What this gives you

Route ESO datastore reads through Keeper Manifest–maintained HTTPS handlers that hydrate Secret fields from Keeper records (KSM SDK preferred; Commander **`keeper get`** fallback when configured).

This complements first-class Keeper provider manifests: clusters keep ESO primitives while Keeper Manifest resolves record payloads at fetch time (**fire-and-fetch** semantics—no Keeper Manifest **`plan`** diff inside the bridge path).

### When you'd reach for it

Prefer the **`keepersecurity` ESO provider + `keeper-k8s-eso.v1`** when possible for cleaner RBAC splits.

Explore the webhook bridge when you must unify PAM-visible records Secret delivery through ESO’s generic webhook machinery or need bespoke filtering before **`Secret`** material reaches pods.

### Shape

Declarative webhook store + **`ExternalSecret`** pairing (API versions follow your cluster’s ESO install):

```yaml
apiVersion: external-secrets.io/v1beta1
kind: ClusterSecretStore
metadata:
  name: acme-manifest-webhook
spec:
  provider:
    webhook:
      url: "http://manifest-eso-bridge.acme-keeper-system.svc.cluster.local:8080/secrets/{{ .remoteRef.key }}"
      result:
        jsonPath: "$.value"
---
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: acme-sample-db
  namespace: acme-apps
spec:
  refreshInterval: 1h
  secretStoreRef:
    kind: ClusterSecretStore
    name: acme-manifest-webhook
  target:
    name: acme-sample-db-credentials
  data:
    - secretKey: password
      remoteRef:
        key: rec.acme.ops.database.credentials
```

`remoteRef.key` maps to Keeper record **`title` or UID** depending on resolver configuration—not manifest **`uid_ref`**.

### What's supported today

- Python **`eso_bridge`** module implementing **`GET /secrets/{lookup}`** semantics with KSM/Commander fetch modes outlined in repo sources.
- Local operator testing recipes (see sanitized **`ESO_LIVE_TEST.md`** companion).

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) deliberately omits bridging support claims pending packaging + hardened distribution guidance.

### What's still upstream

Hardened container packaging, Helm charts, egress policies, SOC2-aligned logging posture, deterministic contract tests pinning ESO major versions.

First-class Keeper provider (`K8S_ESO_INTEGRATION.md`) preferred for standardized auth (`ksm_config` secret shape).

### How it combines

- Pair with **`K8S_ESO_INTEGRATION.md`** workflows when clusters mix **`keepersecurity` provider `ClusterSecretStore`** with webhook overlays.
- Compose with **`keeper-ksm.v1`** manifests governing app/token material feeding KSM-backed fetch mode.
- Use **`GITOPS_INTEGRATION.md`** to version bridge deployment manifests beside application stacks.

### Try it

```bash
export KSM_CONFIG_FILE=$HOME/.config/acme/eso-bridge-ksm.json
export ESO_BRIDGE_PORT=${ESO_BRIDGE_PORT:-8080}
python3 -m keeper_manifest.integrations.eso_bridge
curl -sf "http://127.0.0.1:${ESO_BRIDGE_PORT}/secrets/rec.acme.ops.demo" | jq
```

### Where to go next

- **Persona walkthrough:** [`docs/use-cases/ksm-owner.md`](../use-cases/ksm-owner.md)
- **Adjacent brief:** [`K8S_ESO_INTEGRATION.md`](./K8S_ESO_INTEGRATION.md)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)

### Design notes

KSM-first mode minimizes Commander session concurrency on hot paths (`keeper_secrets_manager_core` retrieval). Commander fallback invokes subprocess **`keeper`** with plaintext env hazards—isolate bridge pods behind network policies restricting lateral movement. Bridges intentionally skip **`keeper-manifest plan`**—they only serve ephemeral secret payloads. Document refresh intervals thoughtfully: aggressive polling amplifies KMS traffic and Keeper audit noise.

