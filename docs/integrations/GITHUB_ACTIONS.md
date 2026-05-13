### GitHub Actions — validate and plan in pull requests

**Integration target:** GitHub Actions (composite workflows in this repository)  
**Support classification:** fully supported tooling — composites install and invoke the Keeper Manifest CLI; live `plan`/`apply` follow [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) per family/provider you select.

### What this gives you

Reuse the same `validate` / `plan` loop you run locally inside GitOps: pull-request checks compute a structured plan (`keeper-manifest plan --json`) without mutating the tenant, while scheduled jobs can summarize drift against a live Commander session by opening or updating tracked issues.

The manifest stays in Git; Actions only executes the CLI with the credentials and provider you attach to the workflow.

### When you'd reach for it

Use this when you want every manifest change reviewed with machine-readable deltas before merge, and optionally when you want time-based reconciliation checks that alert when live state no longer matches the committed manifest.

Keep `apply` in a separate, tightly controlled deployment job with explicit approval. The stock plan composite is a gate, not an apply automation.

### Shape

```yaml
name: acme-keeper-manifest-plan

on:
  pull_request:

permissions:
  contents: read
  issues: write
  pull-requests: write

jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: keeper-manifest-plan
        uses: ./.github/actions/keeper-manifest-plan
        with:
          manifest_path: examples/use-cases/pam-administrator/acme-pam-baseline.yaml
          provider: mock
          allow_delete: "false"
          post_comment: "true"
```

Point `uses:` at your fork or pinned SHA instead of `@main` when you need deterministic CI.

### What's supported today

- Composite **plan** Action: validates, runs `keeper-manifest plan --json`, exposes outputs such as plan cleanliness and change counts, optional PR comment. Exit code **2** (changes present) is treated as success for the gate; failures surface conflicts and CLI errors (`CAPABILITY_STATUS` families still govern what the plan can legally describe).
- Composite **drift** Action: scheduled `keeper-manifest plan` against a configured live provider (`commander`, `service`, or other supported provider), opens one GitHub Issue per manifest with a marker to avoid duplicates.
- Example workflow `.github/workflows/keeper-manifest-example.yml` shows scheduling behind a repo variable so copied repos do not open issues until wired.
- Service provider path: configure `KEEPER_SERVICE_URL` and `KEEPER_SERVICE_API_KEY`. Commander paths: either KSM (`KSM_CONFIG`, `KEEPER_DECLARATIVE_FOLDER`, `KEEPER_MANIFEST_LOGIN_HELPER=ksm`) or interactive-style env vars (`KEEPER_EMAIL`, `KEEPER_PASSWORD`, `KEEPER_TOTP_SECRET`).

### What's still upstream

All declared composite paths ship in-repo; gaps are whichever **families** in your manifests remain upstream-gap or preview per [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md). The Actions layer does not add Commander verbs beyond what the CLI already exposes.

### How it combines

- Pair with **`keeper-vault`** / **`pam-environment`** manifests reviewed under the same repo policy as application code (`docs/use-cases/pam-administrator.md`).
- After merge, sync via GitOps hooks or **`GITOPS_INTEGRATION.md`** patterns if you converge from cluster-side automation.
- For secret hygiene before commits, add **`PRE_COMMIT_INTERCEPT.md`** locally; Actions can run `keeper-manifest pre-commit scan` where hooks are unavailable.

### Try it

```yaml
- uses: actions/checkout@v4
- uses: ./.github/actions/keeper-manifest-plan
  with:
    manifest_path: manifests/acme-baseline.yaml
    provider: mock
```

Offline: `provider: mock`. Live drift: mirror `.github/workflows/keeper-manifest-example.yml` and supply Commander or service credentials via secrets.

### Where to go next

- **Persona walkthrough:** [`docs/use-cases/ksm-owner.md`](../use-cases/ksm-owner.md), [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md)
- **Related family briefs:** [`docs/families/`](../families/) (scoped to families in your manifest)
- **Capability tour:** [`TOUR.md`](../capabilities/TOUR.md#plug-keeper-into-your-existing-toolchain)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)

### Design notes

`plan_clean` reflects a clean planner summary; `conflict_count` and `change_count` come from parsed plan JSON (`summary.conflict`, aggregate creates/updates/deletes). Hosted drift requires issue write permission and sane rate limits—treat noisy schedules as operational cost. Credential handling follows the same posture as workstation CLI sessions; rotate pipeline secrets independently from vault records surfaced in manifests.

