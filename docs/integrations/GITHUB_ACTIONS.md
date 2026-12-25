# GitHub Actions - validate and plan in pull requests

**Integration target:** GitHub Actions (composite workflows in this repository)  
**Support classification:** fully supported tooling - composites install and invoke the Keeper Manifest CLI; live `plan`/`apply` follow [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) per family/provider you select.

## What this gives you

Reuse the same `validate` / `plan` loop you run locally inside GitOps: pull-request checks compute a structured plan (`keeper-manifest plan --json`) without mutating the tenant, while scheduled jobs can summarize drift against a live Commander session by opening or updating tracked issues.

The manifest stays in Git; Actions only executes the CLI with the credentials and provider you attach to the workflow.

## When you'd reach for it

Use this when you want every manifest change reviewed with machine-readable deltas before merge, and optionally when you want time-based reconciliation checks that alert when live state no longer matches the committed manifest.

Keep `apply` in a separate, tightly controlled deployment job with explicit approval. The stock plan composite is a gate, not an apply automation.

## Shape

```yaml
name: acme-keeper-manifest-plan

on:
  pull_request:

permissions:
  contents: read

jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - id: keeper-manifest-plan
        uses: ./.github/actions/keeper-manifest-plan
        with:
          manifest_path: examples/use-cases/pam-administrator/acme-pam-baseline.yaml
          provider: mock
          allow_delete: "false"
          post_comment: "false"
```

`./.github/actions/...` only works inside this repository. From your own repository, use `Keeper-Security/keeper-manifest/.github/actions/keeper-manifest-plan@<commit SHA>`.

## What's supported today

- Composite **plan** Action: runs mock `keeper-manifest plan --json`, exposes safe counts, and refuses in-job PR commenting (`post_comment` must remain `"false"`) so an untrusted PR job holds only `contents: read` and never receives GitHub write tokens. When `upload_plan_artifact: "true"` is set, it uploads validated numeric counts JSON for a separate trusted commenting job (`.github/actions/keeper-manifest-plan-comment`) that never checks out or executes PR code. Exit code **2** (changes present) is treated as success for the gate; failures surface conflicts and CLI errors (`CAPABILITY_STATUS` families still govern what the plan can legally describe).
- Composite **drift** Action: protected-default-branch schedule only, scoped KSM Commander plan, one GitHub Issue per manifest keyed by a path fingerprint; posts numeric counts, not raw plan fields or diagnostics.
- Example workflow `.github/workflows/keeper-manifest-example.yml` shows scheduling behind a repo variable so copied repos do not open issues until wired.
- The reusable PR-plan composite is mock-only and rejects inherited Keeper credentials. The credentialed Commander drift example uses only scoped KSM (`KSM_CONFIG`, `KEEPER_MANIFEST_KSM_CREDS_RECORD_UID`, `KEEPER_DECLARATIVE_FOLDER`, `KEEPER_MANIFEST_LOGIN_HELPER=ksm`) and a reviewed hash-locked requirements file on a protected scheduled default-branch run. Do not pass long-lived `KEEPER_PASSWORD`/TOTP secrets to PR or manually selectable workflows.

## Reading the pull request result

- The mock provider starts empty, so its create/update/delete counts describe the whole manifest. The line "Compared with the base branch" shows what the pull request adds, removes, or changes. It is a count only; open the manifest diff to see which rows.
- Manifests with plain-text credentials fail the check. Set `allow_plaintext_credentials: "true"` only for a reviewed exception.
- Counts are produced by the pull request's own job. The comment warns when the pull request also changes CI or package code, but a workflow edit can remove that warning. Protect `.github/` and the requirements lock with `CODEOWNERS` and required reviews.
- Scheduled drift needs a protected `main` branch. When drift is enabled on an unprotected branch, a job fails instead of being skipped.

## OIDC authentication (GitHub Actions)

Two passwordless patterns work with GitHub Actions (`permissions: id-token: write`, audience `https://<keeper host>`, and a federated KSM client created with `secrets-manager client add --federated --oidc-issuer https://token.actions.githubusercontent.com --oidc-subject repo:<org>/<repo>:environment:<env>`):

1. `Keeper-Security/ksm-action@v2` (no local KSM SDK changes needed): pass `KSM_OIDC_CONFIG` (`authType: oauth`) and fetch Commander credentials and/or selected manifests stored in a shared Keeper folder (`<uid>/custom_field/manifest_yaml > file:$RUNNER_TEMP/...`) for the job.
2. **Direct `KsmLoginHelper` / `KsmSecretStore` federated config**: set `KSM_CONFIG` (or `KEEPER_MANIFEST_KSM_CONFIG`) to a federated `"authType": "oauth"` JSON file and set `KSM_OIDC_TOKEN_FILE` (preferred, re-read on every request) or `KSM_OIDC_TOKEN`. Until `keeper-secrets-manager-core` ships native `oidc_token` support, Keeper Manifest uses a temporary internal shim (`keeper_manifest.secrets._ksm_oidc_shim`) that sends `Authorization: EncryptedBearer` encrypted with the request transmission key and automatically delegates to the native SDK once `SecretsManager.__init__` accepts `oidc_token`.

## What's still upstream

All declared composite paths ship in-repo; gaps are whichever **families** in your manifests remain upstream-gap or preview per [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md). The Actions layer does not add Commander verbs beyond what the CLI already exposes.

## How it combines

- Pair with `keeper-vault` / `pam-environment` manifests reviewed under the same repo policy as application code (`docs/use-cases/pam-administrator.md`).
- After merge, sync via GitOps hooks or `GITOPS_INTEGRATION.md` patterns if you converge from cluster-side automation.
- For secret hygiene before commits, add `PRE_COMMIT_INTERCEPT.md` locally; Actions can run `keeper-manifest pre-commit scan` where hooks are unavailable.

## Try it

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
- uses: ./.github/actions/keeper-manifest-plan
  with:
    manifest_path: manifests/acme-baseline.yaml
    provider: mock
```

Offline: `provider: mock`. Live drift: mirror `.github/workflows/keeper-manifest-example.yml` with scoped KSM and a protected scheduled default branch.

## Where to go next

For a generated live drift workflow, use
`keeper-manifest generate-workflow --platform github --manifest manifests/vault.yaml`.
The generated job runs only when `main` has branch protection or a ruleset
(`github.ref_protected`), never on PR code. Configure the repository secrets
`KSM_CONFIG` (a least-privilege KSM client config),
`KEEPER_MANIFEST_KSM_CREDS_RECORD_UID` (the explicit Commander credentials
record UID), and `KEEPER_DECLARATIVE_FOLDER` (the verified folder UID). The job
fails if any is unset. Keep live credentials out of PR-triggered jobs; run
PR validation with the mock provider instead.
Before enabling the credentialed job, commit a reviewed
`keeper-manifest-requirements.lock` with an exact Keeper Manifest release and
hashes for every transitive dependency (for example, compile a
`keeper-manifest==X.Y.Z` input with `uv pip compile --python-version 3.11
--generate-hashes`). The generated workflow installs with `pip
--require-hashes`, failing closed if the lock is missing or incomplete.
The older reusable `.github/actions/keeper-manifest` composite is now
offline-only (`validate`, `plan`, `diff` with `--provider mock`); it does not
accept Commander passwords or run live applies.

- **Persona walkthrough:** [`docs/use-cases/ksm-owner.md`](../use-cases/ksm-owner.md), [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md)
- **Related family briefs:** [`docs/families/`](../families/) (scoped to families in your manifest)
- **Capability tour:** [`TOUR.md`](../capabilities/TOUR.md#plug-keeper-into-your-existing-toolchain)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)

## Design notes

`plan_clean` reflects a clean planner summary; `conflict_count` and `change_count` come from parsed plan JSON (`summary.conflict`, aggregate creates/updates/deletes). Hosted drift requires issue write permission and sane rate limits - treat noisy schedules as operational cost. Credential handling follows the same posture as workstation CLI sessions; rotate pipeline secrets independently from vault records surfaced in manifests.

