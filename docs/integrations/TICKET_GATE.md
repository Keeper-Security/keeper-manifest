# Ticket-gated GitOps applies - Jira and ServiceNow checks in `sync.sh`

**Integration target:** [`scripts/gitops/sync.sh`](https://github.com/Keeper-Security/keeper-manifest/blob/main/scripts/gitops/sync.sh) `--ticket-gate` flag verifying external tickets before `keeper-manifest apply`
**Support classification:** **scripting integration / partial** - depends on env config + external HTTP APIs; not a standalone schema family. Ticket truth still follows vendor APIs; Keeper Manifest only orchestrates apply ordering once gates pass.

## What this gives you

Block manifest convergence until a referenced change ticket reaches an approved state - mirroring enterprise change-control without abandoning GitOps velocity.

After the gate passes, the script continues with the same `keeper-manifest apply` semantics as ungated runs (family support per `CAPABILITY_STATUS.md`).

## When you'd reach for it

Regulated industries requiring Jira `PROJ-123` or ServiceNow `CHG` identifiers map to approved workflow states before automation mutates tenants.

Pair with Slack/ITSM manifest gates when dual-control (chat + ITSM) is required instead of flag-only checks.

## Shape

```bash
bash scripts/gitops/sync.sh manifests/acme/ \
  --ticket-gate=CHG0001234 \
  --ticket-system=servicenow \
  --ticket-status=Approved
```

Jira Cloud flavour:

```bash
bash scripts/gitops/sync.sh manifests/acme/ \
  --ticket-gate=ACME-2048 \
  --ticket-system=jira \
  --ticket-status=Approved
```

Required environment variables mirror [`src/keeper_manifest/integrations/ticket_gate.py`](https://github.com/Keeper-Security/keeper-manifest/blob/main/src/keeper_manifest/integrations/ticket_gate.py):

- **Jira:** `JIRA_BASE_URL`, `JIRA_TOKEN`
- **ServiceNow:** `SNOW_INSTANCE`, `SNOW_TOKEN`

## What's supported today

- Shell-level integration tested in-repo with exit code **3** signalling gate failure (safe for CI wiring).
- Composable with `GITOPS_INTEGRATION.md`, `SLACK_APPROVAL_GATE.md`, `ITSM_APPROVAL_GATE.md`.

## What's still upstream

Formal inclusion in `CAPABILITY_STATUS.md Supported` once product+script evidence published; hardened secret rotation for long-lived API tokens; multi-ticket AND semantics; automatic revalidation mid-apply if ticket state regresses (today's script assumes pre-check snapshot).

## How it combines

- `ITSM_APPROVAL_GATE.md` for declarative ServiceNow/Jira manifests vs this imperative flag path.
- `GITHUB_ACTIONS.md` optionally runs `plan` first; ticket gate applies closer to privileged deploy stages.

## Try it

```bash
bash scripts/gitops/sync.sh examples/use-cases/pam-administrator/ \
  --ticket-gate=ACME-DEMO-1 \
  --ticket-system=jira \
  --ticket-status=Approved \
  --dry-run
```

Populate credentials via CI secret stores before relying on exits.

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md), [`docs/use-cases/identity-compliance.md`](../use-cases/identity-compliance.md)
- **Declarative analogue:** [`ITSM_APPROVAL_GATE.md`](./ITSM_APPROVAL_GATE.md)
- **GitOps framing:** [`GITOPS_INTEGRATION.md`](./GITOPS_INTEGRATION.md)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)

## Design notes

Tokens must be least-privilege read-only scopes sufficient for `GET` ticket state transitions; never echo tokens in **`set -x` logging**. Harmonize casing between CLI flags and vendor APIs (`Approved` vs `approved`). Maintain circuit breakers if vendor APIs degrade - prefer failing closed (exit **3**) over blind applies.
