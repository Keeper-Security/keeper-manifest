---
description: Provision KSM apps, migrate hardcoded or cloud secrets, and audit NHI usage.
---

# Secrets / KSM Owner

## Secrets / KSM owner - apps, references, and killing hardcoded secrets

**Who this is for:** the person who owns Keeper Secrets Manager (KSM) and non-human secret delivery.

**What you get:** KSM apps as code, secrets referenced instead of copied, assisted migration from codebases and external secret stores, and NHI tier compliance auditing.

Start at [Credential Handling](../security/credential-handling.md) for the three-tier credential security model.

### 1. Declare KSM apps as code

Bootstrap your first automation credential once with `bootstrap-ksm`, then manage KSM applications, client devices, and record shares declaratively with `keeper-ksm.v1`:

```bash
keeper-manifest bootstrap-ksm \
  --app-name acme-keeper-manifest-admin \
  --admin-record-uid <ADMIN_RECORD_UID> \
  --config-out ~/.keeper/ksm-config.json
```

```yaml
schema: keeper-ksm.v1
apps:
  - uid_ref: ksm.ci-pipeline
    name: "CI Pipeline"
    scopes: [RECORD, CONFIGURATION]
clients:
  - uid_ref: ksm.client.ci
    app_uid_ref: keeper-ksm:apps:ksm.ci-pipeline
    name: github-actions-runner
record_shares:
  - record_uid_ref: keeper-vault:records:rec.aws-deploy-key
    app_uid_ref: keeper-ksm:apps:ksm.ci-pipeline
    editable: false
```

```bash
keeper-manifest validate acme-ksm.yaml
keeper-manifest plan acme-ksm.yaml --provider mock
keeper-manifest apply acme-ksm.yaml --provider commander --auto-approve
```

You get app create and delete, client device provisioning, one-time token generation, record/folder share reconciliation, config output, and `ksm-usage` reporting.

### 2. Reference secrets, do not copy them

Instead of embedding a secret value in a manifest, point at a KSM record UID and field:

```yaml
fields:
  - type: login
    value: ["app_user"]
  - type: password
    value_ksm_ref: "RECORD_UID:password"
```

PAM user and login records support `password_ksm_ref` and `otp_ksm_ref`; Vault typed fields support `value_ksm_ref`. `validate`, `plan`, `diff`, and `export` preserve the reference string unchanged; `apply` resolves it in memory immediately before calling Commander.

List available KSM records, inspect field notations, and inject references across a manifest:

```bash
keeper-manifest ksm-ref list
keeper-manifest ksm-ref show <RECORD_UID>
keeper-manifest ksm-ref scan acme-pam.yaml
keeper-manifest ksm-ref inject acme-pam.yaml --interactive
```

### 3. Migrate hardcoded secrets and external stores to KSM

Scan a codebase, generate a `keeper-vault.v1` import manifest and rewrite plan in `./ksm-migration/`, apply the records to Keeper, rewrite the source files, and generate a startup check.

> The new records hold **random passwords, not your existing values**. Put the real values in Keeper before you rewrite any files. [Migration](../start/MIGRATION.md) has the full steps.


```bash
keeper-manifest migrate scan ./my-app
keeper-manifest migrate plan ./my-app --output ./ksm-migration/ --app-name my-app
keeper-manifest apply ./ksm-migration/vault-import.yaml --provider commander --auto-approve
keeper-manifest migrate apply ./ksm-migration/ --uid-map ./ksm-migration/uid-map.yaml --no-dry-run
keeper-manifest migrate inject-sdk ./my-app --language python --plan ./ksm-migration/
```

`migrate apply` runs in `--dry-run` mode by default; pass `--no-dry-run` to write changes (with `.ksm-backup` files) and choose `--mode env`, `--mode notation`, or `--mode keeper-uri`.

To ingest verified findings directly from the Keeper Secrets Scanner (`ss`) CLI:

```bash
ss scan --output sarif > findings.sarif
keeper-manifest migrate plan ./my-app \
  --from-keeper-ss findings.sarif \
  --require-liveness-verified \
  --output ./ksm-migration/
keeper-manifest migrate apply ./ksm-migration/ \
  --from-keeper-ss findings.sarif \
  --project-root ./my-app \
  --mode keeper-uri \
  --no-dry-run
```

Pull secrets directly from external stores into `keeper-vault.v1` manifests with `migrate from-*` or `import`:

```bash
keeper-manifest migrate from-aws --region us-east-1 --path-prefix /prod/app --output ./ksm-migration --allow-plaintext-output
keeper-manifest migrate from-azure --vault-url https://myvault.vault.azure.net/ --output ./ksm-migration --allow-plaintext-output
keeper-manifest migrate from-gcp --project acme-prod --output ./ksm-migration --allow-plaintext-output
keeper-manifest migrate from-vault --address https://vault.example.com --path secret/app --output ./ksm-migration --allow-plaintext-output
keeper-manifest migrate from-1password --input ./export.1pux --output ./ksm-migration --allow-plaintext-output
keeper-manifest migrate from-kubernetes ./clusters/prod --namespace production --output ./ksm-migration --allow-plaintext-output
keeper-manifest import --cyberark-json ./cyberark-accounts.json --output ./cyberark-vault.yaml --allow-plaintext-output
keeper-manifest migrate from-env ./.env --output ./ksm-migration --allow-plaintext-output
```

### 4. Inject secrets into a running process

For CI jobs, scripts, or AI agents, use a KSM SDK, the `ksm` CLI, or your platform's KSM integration.

`keeper-manifest run` is a preview that starts a command under a declared identity (`ai-token.v1`). It cannot mint credentials scoped to one run yet, so rehearse it with `--dry-run`:

```bash
keeper-manifest run \
  --identity ci-deployer \
  --manifest acme-ai-tokens.yaml \
  --max-seconds 300 \
  --dry-run \
  -- ./deploy.sh
```

`keeper-run` passes arguments directly to Commander; it does not map Keeper notations into a child environment.

### 5. Audit KSM usage and NHI tier compliance

Inspect KSM application shares and audit Non-Human Identity (NHI) counts, secret age, rotation coverage, and license tier utilization:

```bash
keeper-manifest report ksm-usage --sanitize-uids
keeper-manifest report nhi-audit --tier-limit 50 --format table
keeper-manifest audit nhi --manifest acme-ksm.yaml --tier-limit 50
```

### Gotchas

* Declarative `ApplicationRecord` marker re-plan on `keeper-ksm.v1` is a documented Commander readback limitation.
* `migrate apply` defaults to `--dry-run`; pass `--no-dry-run` to modify source files.
* Generated client token material is redacted from stdout/logs and never stored in desired state.
* Keep the pre-commit hook (`keeper-manifest pre-commit install`) enabled so hardcoded secrets do not return.

### See also

* [Migration](../start/MIGRATION.md)
* [Migrate and ksm-ref command reference](../reference/MIGRATE.md)
* [Bootstrap KSM](../families/KSM_BOOTSTRAP.md)
* [KSM integration](../families/KSM_INTEGRATION.md)
* [Credential Handling](../security/credential-handling.md)
