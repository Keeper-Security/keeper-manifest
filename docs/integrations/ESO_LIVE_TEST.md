### ESO webhook bridge — lab rehearsal checklist

**Integration target:** Local or sandbox **`python3 -m keeper_manifest.integrations.eso_bridge`** HTTP server paired with **`curl`/ESO** clients  
**Support classification:** **preview / laboratory** — same honesty posture as **`ESO_BACKEND_DESIGN.md`**; **`CAPABILITY_STATUS.md` Supported** bullets do **not** cover distributed bridge uptime.

### What this gives you

A minimal loop proving KSM-backed fetches satisfy ESO webhook JSON contracts (`{"value": "..."}`) before you helm-package the bridge. Operators validate latency, credential rotation semantics, and field extraction rules without impacting production clusters.

Treat this document as reproducible QA notes—not a GA operations guide.

### When you'd reach for it

Exercise after changing bridge fetch logic (`record.raw_json` parsing, Commander fallback behaviours) or when onboarding a new Keeper app whose token policy restricts which records hydrate cluster-bound secrets.

Prefer disposable vault records labelled **`acme-lab`** (no regulated data).

### Shape

```bash
export KSM_CONFIG_FILE=$HOME/.config/acme/bridge-ksm.json
export ESO_BRIDGE_PORT=${ESO_BRIDGE_PORT:-8080}
python3 -m keeper_manifest.integrations.eso_bridge
```

Expect listener **`0.0.0.0:$ESO_BRIDGE_PORT`** exposing **`GET /secrets/<keeper_record_uid_or_title>`**.

### What's supported today

- Bridge module import + manual **`curl`** checks against lab records (**`KEEPER_MANIFEST_PROVIDER` semantics irrelevant** — bridge bypasses manifest planner lifecycle).
- Optional Commander fallback exercising **`KEEPER_EMAIL` / `KEEPER_PASSWORD` / `KEEPER_TOTP_SECRET`** when KSM unreachable (dev-only posture).

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) excludes this path from supported operations.

### What's still upstream

Signed release artefacts, distroless containers, Helm integration tests, sanitized CI fixtures referencing public-safe record fixtures.

Operational guidance aligning with Keeper product support statements for **`keepersecurity` ESO provider vs webhook**.

### How it combines

- Cross-read **`ESO_BACKEND_DESIGN.md`** for webhook YAML references.
- After success, converge on **`keeper-k8s-eso.v1`** manifests rendered through **`kubectl apply`** (**`K8S_ESO_INTEGRATION.md`**) whenever native provider suffices.

### Try it

```bash
RECORD_UID=REPLACE_WITH_ACME_LAB_LOGIN_UID
curl -sf "http://127.0.0.1:${ESO_BRIDGE_PORT:-8080}/secrets/${RECORD_UID}" | jq .
```

### Where to go next

- **Persona walkthrough:** [`docs/use-cases/ksm-owner.md`](../use-cases/ksm-owner.md)
- **Design brief:** [`ESO_BACKEND_DESIGN.md`](./ESO_BACKEND_DESIGN.md)
- **Production path:** [`K8S_ESO_INTEGRATION.md`](./K8S_ESO_INTEGRATION.md)

### Design notes

KSM SDK major lines differ in **`record.fields`** availability—historical **`raw_json`** parsing stays compatible but double-check parity when bumping **`keeper-secrets-manager-core`** pins. Rotate lab app tokens on the same cadence as CI harness secrets. Commander fallback emits subprocess logs containing sensitive argv—never enable in multitenant jump hosts. Maintain separate cluster service accounts bridging vs interactive operator roles.

