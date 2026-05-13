### Pipeline ephemeral environments — lifecycle-bound CI credentials (`pipeline-ephemeral-environment.v1`)

**Integration target:** CI platforms (`GitHub Actions`, GitLab CI, Buildkite, etc.) emitting short-lived Keeper-aware resources  
**Support classification:** **preview / upstream-gap** — matrix row (**`pipeline-ephemeral-environment.v1`**) shows **`warning`** **`apply(commander)`** absent live automation evidence; **`CAPABILITY_STATUS.md` Supported** excludes this scaffold.

### What this gives you

Model ephemeral PAM footprints per pipeline run (`max_lifetime_minutes`, teardown hooks, rotations on destroy). Manifests articulate desired posture for PR-isolated infra while offline planners evaluate JSON today.

Expect manual glue (runners injecting env, CI secrets wiring) until automated controllers land.

### When you'd reach for it

Architectural alignment when credential blast-radius reduction demands per-pipeline ephemeral identities—even before Commander exposes full ephemeral lifecycle primitives.

Maintain staging manifests only; auditors should read Capability Status truth before implying GA ephemeral automation.

### Shape

Conceptual scaffold:

```yaml
schema: pipeline-ephemeral-environment.v1
version: "1"
name: acme-ci-ephemeral
manager: keeper-manifest

environments:
  - name: acme-db-pr-matrix
    trigger_on:
      - pull_request
    max_lifetime_minutes: 60
    destroy_on_completion: true
    resources:
      - uid_ref: res.acme.ci.database
        rotate_on_destroy: true
        inject_as_env: ACME_CI_DATABASE_URL
```

### What's supported today

- Schema-backed modeling + deterministic validation tests for CI simulation fixtures (matrix **`yes`** for validate/plan mock path).

### What's still upstream

Commander primitives proving automatic rotation fences, ephemeral resource GC when pipelines abort abruptly, audited correlation IDs tying CI jobs to Keeper sessions (**`CapabilityStatus`** gate).

Hosted integrations with proprietary CI secret stores.

### How it combines

- Pair with **`PRE_COMMIT_INTERCEPT.md`** + **`GITHUB_ACTIONS.md`** guarding manifest repos feeding ephemeral definitions.
- Use **`pam-environment`** + **`jit-access`** baselines anchoring approvals when ephemeral resources touch prod-adjacent systems ([`pam-administrator.md`](../use-cases/pam-administrator.md)).

### Try it

```bash
keeper-manifest --provider mock validate manifests/acme-ci-ephemeral.yaml   # substitute your scaffold file
keeper-manifest --provider mock plan manifests/acme-ci-ephemeral.yaml --json | jq '.summary[:6]'
```

### Where to go next

- **Persona walkthrough:** [`docs/use-cases/ksm-owner.md`](../use-cases/ksm-owner.md), [`docs/use-cases/compliance-engineer.md`](../use-cases/compliance-engineer.md)
- **Capability matrix:** [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)

### Design notes

Design calls for tying **`destroy_on_completion`** semantics to authoritative CI webhook signals—not only job exit statuses (timeouts, orphaned runners). Document rotation responsibilities when **`rotate_on_destroy` fails midway (sessions still active). Maintain separate credential scopes for ephemeral vs baseline **`pam-environment`** stanzas.

