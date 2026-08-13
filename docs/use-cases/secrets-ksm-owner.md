---
description: Provision KSM apps and replace hardcoded secrets with references.
---

# Secrets / KSM Owner

## Secrets / KSM owner - apps, references, and killing hardcoded secrets

**Who this is for:** the person who owns Keeper Secrets Manager.

**What you get:** KSM apps as code, secrets referenced instead of copied, and tooling to migrate hardcoded secrets.

Start at [Security](../security) for the overview.

### 1. Declare KSM apps as code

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
keeper-manifest plan  acme-ksm.yaml --provider mock
keeper-manifest apply acme-ksm.yaml --provider commander --auto-approve
```

You get app create and delete, one-time token generation, share readback, config output, and `ksm-usage` reporting.

### 2. Reference secrets, do not copy them

Instead of a value, point at a KSM record:

```yaml
fields:
  - type: login
    value: ["app_user"]
  - type: password
    value_ksm_ref: "RECORD_UID:password"
```

Use `ksm://` only with `run --token`.

Scan and inject these references across a repo:

```bash
keeper-manifest ksm-ref --help
```

### 3. Migrate hardcoded secrets out of code

```bash
keeper-manifest migrate scan ./my-app
keeper-manifest migrate plan ./my-app
keeper-manifest migrate apply ./my-app
keeper-manifest migrate inject-sdk ./my-app
```

There are also `from-*` bridges for pulling from other stores on the way in.

### 4. Inject secrets into a running process

For CI jobs or agents, use the agent broker to put `ksm://` values into a child process environment:

```bash
keeper-manifest run --token ksm://acme-ksm/ci -- ./deploy.sh
```

### Gotchas

* Clean re-plan of a KSM app is a documented limitation.
* Generated token material is redacted and never stored in desired state.
* Keep the pre-commit hook enabled so hardcoded secrets do not come back.

### See also

* [Migrate to Keeper](../migrate-to-keeper)
* [Credential Handling](../security/credential-handling)
