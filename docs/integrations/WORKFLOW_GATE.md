# PAM workflow gate (`workflow-gate.v1`) vs `keeper-workflow.v1`

**Integration target:** Native Keeper PAM approval workflow configuration (`workflow-gate.v1` manifests) adjacent to `keeper-workflow.v1` resource embeddings
**Support classification:**

- `keeper-workflow.v1`: `supported` for Commander `pam workflow create / update` on colocated `workflow_settings:` (`CAPABILITY_STATUS.md`).
- `workflow-gate.v1`: `supported` for Commander create/update/delete and manifest-scoped readback via `WorkflowCreateCommand`, `WorkflowUpdateCommand`, `WorkflowDeleteCommand`, and `WorkflowReadCommand` (`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`).

Keep the two schemas distinct: `keeper-workflow.v1` mutates tenant workflow settings referenced by `pam-environment` resources while `workflow-gate.v1` owns declarative Keeper-native approval gate configs directly.

## What this gives you

Model Keeper-first approval graphs (SMTP/push pairing, escalation timers) as YAML beside PAM `cfg` references so Git reviews cover workflow intent - not only console tweaks.

Flows validate offline and apply through Commander. Manifest-scoped readback lets plan converge cleanly after apply when Commander can return the workflow record.

## When you'd reach for it

Choose `keeper-workflow.v1` stanzas when you need deterministic apply coverage for `workflow_settings` on existing PAM configs (see [`pam-administrator.md`](../use-cases/pam-administrator.md)).

Use `workflow-gate.v1` when the approval gate itself is the owned resource and needs create/update/delete/readback in the manifest lifecycle.

## Shape

Sketch (fields must match packaged schema revisions):

```yaml
schema: workflow-gate.v1
version: "1"
name: acme-pam-workflow-gates
manager: keeper-manifest

workflows:
  - name: prod-db-access
    trigger:
      pam_config_uid_ref: cfg.acme.aws.prod.database
      require_justification: true
    steps:
      - name: engineering-lead-approval
        approvers:
          - email: engineeringlead@acme.com
            notify: both
        approval_type: majority
        timeout_minutes: 30
        auto_deny_on_timeout: false
```

For `workflow_settings` embedded on PAM resources, use `keeper-workflow.v1` fragments colocated on `pam-environment` nodes (supported Commander path per `CAPABILITY_STATUS.md`).

## What's supported today

- **`workflow-gate.v1` offline validation** + mocks (matrix `yes` `validate/plan/mock apply` columns).
- **`workflow-gate.v1` Commander apply/readback** via `WorkflowCreateCommand` / `WorkflowUpdateCommand` / `WorkflowDeleteCommand` / `WorkflowReadCommand` (a Commander release that exposes the required command surface).
- **`keeper-workflow.v1` Commander apply** (`CAPABILITY_STATUS.md` supported bullet - a Commander release that exposes `pam workflow create/update`).

## What's still upstream

Audited reconciliation when workflows mutate outside manifests; interplay tests combining Slack/ITSM gates + Keeper-native approvals without double-blocking operators unintentionally.

## How it combines

- Pair **`workflow-gate` experiments** with `SLACK_APPROVAL_GATE.md` / `ITSM_APPROVAL_GATE.md` when enterprises stack chat + CAB + Keeper approvals.
- Use `pam-environment` manifests tying `pam_config_uid_ref` references to audited resources (`uid_ref` graph discipline).

## Try it

```bash
keeper-manifest --provider mock validate manifests/acme-workflow-gate-sketch.yaml
keeper-manifest --provider mock plan manifests/acme-workflow-gate-sketch.yaml --json | jq '.summary'
```

Contrast with Commander-backed `keeper-workflow` settings embedded on `pam-environment` resources by validating manifests you already ship under `examples/use-cases/pam-administrator/`, then exercising live planner output when approvals exist.

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md), [`docs/use-cases/identity-compliance.md`](../use-cases/identity-compliance.md)
- **Family deep dive:** companion workflow docs under [`docs/families/`](../families/) + matrix notes
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#supported)
- **Capability matrix:** [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)

## Design notes

`approval_type` enumerations (`any_approver`, `all_approvers`, `majority`, `auto`) behave per field definitions documented in pydantic modules - do not assume identical semantics to `slack-approval-gate` reaction counting. Persist justification text references (ticketing URLs) externally when regulatory bodies require immutable evidence chains outside Keeper audit alone.
