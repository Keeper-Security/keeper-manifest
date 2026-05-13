### Backstage — plan summaries on the portal

**Integration target:** [Backstage](https://backstage.io) (custom backend + frontend plugin packages vendored beside this repo)  
**Support classification:** **partial / scaffolding** — read-only **`keeper-manifest plan --json`** over HTTP via local CLI subprocess; **no mutation** hooks and no hosted distribution package guarantee outside your build pipeline.

### What this gives you

Surfaces Keeper Manifest planning output where platform engineers already browse service catalog pages: manifests stay on disk (or parameterized paths); Backstage retrieves parsed JSON summaries for display cards.

Backstage invokes the CLI (**Commander/mock/service** semantics match whatever executable + env you provision for the pods); Keeper Manifest semantics remain authoritative.

### When you'd reach for it

Reach for this when stakeholder review happens in Backstage dashboards and summarizing **`create/update/delete/conflict`** counts there reduces context switching—even though merges and applies still originate from Git pipelines.

Do not rely on portal reads for enforcement; approvals remain with PR + deployment controls.

### Shape

Backend `app-config.yaml` excerpt:

```yaml
keeper_manifest:
  binaryPath: keeper-manifest
  manifestPath: /srv/backstage/keeper-manifest/acme-pam-baseline.yaml
  timeoutMs: 30000
  maxBufferBytes: 1048576
```

Register backend plugin:

```ts
// packages/backend/src/index.ts
backend.add(import('@internal/plugin-keeper-manifest-backend'));
```

Planner card:

```tsx
import { KeeperManifestPlanCard } from '@internal/plugin-keeper-manifest';

<KeeperManifestPlanCard title="Keeper plan (acme-prod)"
  manifestPath="/srv/backstage/keeper-manifest/acme-prod.yaml" />;
```

Packages live under [`backstage-plugin-keeper-manifest`](../../backstage-plugin-keeper-manifest/) and [`backstage-plugin-keeper-manifest-backend`](../../backstage-plugin-keeper-manifest-backend/).

### What's supported today

- HTTP **`GET /api/keeper-manifest/plan`** resolves configured manifest paths and captures CLI exit codes (treat **`0`** clean plan, **`2`** changes-present, **`4`** conflicts—all surfaced with JSON payloads).
- Health endpoint **`GET /api/keeper-manifest/health`** probes binary presence.
- Optional override query parameter **`manifestPath`** for multi-team boards.

### What's still upstream

No built-in SSO-to-manifest RBAC bridging; operators must constrain manifest paths reachable from backstage pods. Rendering remains JSON-table oriented—`**--format backstage**` CLI alias intentionally errors until integration contract freezes.

### How it combines

- Pair with **`GITHUB_ACTIONS.md`** summaries for PR deltas and backstage for longitudinal visibility.
- Link entity metadata to manifests committed near service repos (`pam-administrator` patterns).
- Use **`GITOPS_INTEGRATION.md`** for actual convergence pathways.

### Try it

```bash
keeper-manifest --provider mock plan /srv/backstage/keeper-manifest/acme-demo.yaml --json | jq '.summary'
```

Expose the same command through the backstage backend once binary + manifest paths align.

### Where to go next

- **Persona walkthrough:** [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md), [`docs/use-cases/security-architect.md`](../use-cases/security-architect.md)
- **Related integrations:** [`GITHUB_ACTIONS.md`](./GITHUB_ACTIONS.md), [`GITOPS_INTEGRATION.md`](./GITOPS_INTEGRATION.md)
- **Capability tour:** [`TOUR.md`](../capabilities/TOUR.md#plug-keeper-into-your-existing-toolchain)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)

### Design notes

The backend executes shell-out with bounded buffers/timeouts—large plans may truncate unless **`maxBufferBytes`** adjusted; handle partial JSON gracefully in UI overlays. Frontend components poll on entity load; backoff policies belong to backstage deployment standards. Maintain separate kube/Commander identities for engineering vs portal read-only watchers when secrets could leak through verbose logging—disable debug flags in production backstage pods.

