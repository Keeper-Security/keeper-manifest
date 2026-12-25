# GitOps convergence - Argo CD, Flux, and scripted sync

**Integration target:** [Argo CD](https://argo-cd.readthedocs.io/) **`PreSync` hooks**, [Flux](https://fluxcd.io/) `CronJobs`, and repository [`scripts/gitops/sync.sh`](https://github.com/Keeper-Security/keeper-manifest/blob/main/scripts/gitops/sync.sh) wrappers
**Support classification:** **tooling overlay** - GitOps artefacts ship in-repo (`integrations/kubernetes/argocd/`, `integrations/kubernetes/flux/`) while families applied remain subject to `CAPABILITY_STATUS.md`.

## What this gives you

Commit Keeper Manifest YAML beside cluster/app repos and converge tenant intent when Git changes land - matching how infrastructure teams review Kubernetes manifests today.

Orchestration options include Argo **`PreSync` hooks** invoking `keeper-manifest apply`, Flux CronJobs pulling manifests on cadence, or CI scripts bundling ticketing gates (`--ticket-gate`, Slack/ITSM families).

## When you'd reach for it

Operationalize Git-reviewed PAM/KSM manifests when auditors expect PR authorship tying back to infra changes - not only workstation CLI sessions.

Pair with `GITHUB_ACTIONS.md` for deterministic PR `plan` output before merges; GitOps executes post-merge `apply` with privileged credentials segregated into deploy roles.

## Shape

Flux-style rhythm (inspect checked-in manifests for authoritative names):

```yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: acme-keeper-manifest-sync
spec:
  schedule: "*/15 * * * *"
  jobTemplate:
    spec:
      template:
        spec:
          serviceAccountName: acme-manifest-syncer
          containers:
            - name: sync
              image: ghcr.io/acme-gitops/org-tooling:latest
              command:
                - bash
                - /mnt/scripts/sync.sh
                - /config/manifests/
              volumeMounts:
                - name: manifest-config
                  mountPath: /config
```

Argo equivalents live under `integrations/kubernetes/argocd/` referencing hook pods with secrets mounted for Commander/KSM.

## What's supported today

- Reference YAML + shell glue under `integrations/kubernetes/` and `scripts/gitops/sync.sh` (supports dry-run previews, ticketing gate flags mirrored in ticketing integration docs [`TICKET_GATE.md`](./TICKET_GATE.md)).
- **Drift awareness:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) documents `keeper-manifest drift-watch` as **preview** (`KEEPER_MANIFEST_PREVIEW` substring gate in env) - complementary with scheduled `plan` issues from `GITHUB_ACTIONS.md` when you adopt repository automation.

Families actually applied continue to obey Commander capability contracts per manifest selection.

## What's still upstream

GitOps wrappers do not add Commander verbs - anything `CAPABILITY_STATUS.md` marks **upstream-gap** still fails `apply` even if CronJobs fire.

Cluster credential bootstrap (injecting `KSM_CONFIG`) remains your infra security problem.

## How it combines

- **`SLACK_APPROVAL_GATE.md` / `ITSM_APPROVAL_GATE.md`** before unattended applies.
- `TERRAFORM_INTEGRATION.md` sequencing when infra outputs gate manifest hydration.
- `PRE_COMMIT_INTERCEPT.md` pre-push secret hygiene complementing repo automation.

## Try it

```bash
bash scripts/gitops/sync.sh examples/use-cases/pam-administrator/ --dry-run
keeper-manifest --provider mock plan examples/use-cases/pam-administrator/acme-pam-baseline.yaml --json
```

Adapt paths to manifests you track in Git.

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md), [`docs/use-cases/msp-administrator.md`](../use-cases/msp-administrator.md)
- **CI analogue:** [`GITHUB_ACTIONS.md`](./GITHUB_ACTIONS.md)
- **Capability tour:** [`TOUR.md`](../capabilities/TOUR.md#plug-keeper-into-your-existing-toolchain)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)

## Design notes

Hooks must mount minimal secrets (KSM JSON or Commander session material) via Kubernetes Secrets with tight RBAC. `PreSync` fails closed when manifests are invalid; bubble hook logs into Argo UI for remediation. Maintain separate service accounts per environment (`nonprod` vs `prod`). Document rollback via `git revert` plus targeted `keeper-manifest apply` with reviewed manifests, not raw cluster Secret edits.
