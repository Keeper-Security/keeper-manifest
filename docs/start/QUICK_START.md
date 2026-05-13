# Quick start

Goal: go from zero to a **mock** `validate → plan → apply` loop in about five minutes, then know how to switch to **live** Commander.

---

## 1. Install

```bash
pip install -e ".[dev]"  # from git clone
```

Not yet published on PyPI. Install from source until v0.1.0 release.

See [`INSTALLATION.md`](INSTALLATION.md) for Python pins and extras.

---

## 2. Write a minimal PAM manifest

Save as `pam-minimal.yaml`:

```yaml
schema: pam-environment.v1
version: "1"
name: acme-quickstart
gateways:
  - uid_ref: gw.lab
    name: Quickstart Gateway
    mode: reference_existing
pam_configurations:
  - uid_ref: cfg.lab
    environment: local
    title: Quickstart Config
    gateway_uid_ref: gw.lab
resources:
  - uid_ref: res.lab
    type: pamMachine
    title: quickstart-host
    pam_configuration_uid_ref: cfg.lab
    host: 10.0.0.10
```

---

## 3. Validate (offline)

```bash
keeper-manifest --provider mock validate pam-minimal.yaml
```

Expect exit **0** when schema and references are sound.

---

## 4. Plan (offline)

```bash
keeper-manifest --provider mock plan pam-minimal.yaml --json
```

Against an empty mock tenant this typically reports **creates** (exit **2** means “changes present,” which is normal for `plan` — see [`VALIDATION_STAGES.md`](../reference/VALIDATION_STAGES.md)).

---

## 5. Apply (mock)

```bash
keeper-manifest --provider mock apply pam-minimal.yaml --auto-approve
```

Mock apply mutates only the in-process provider state—no Keeper tenant calls.

---

## Example output (redacted)

```text
$ keeper-manifest --provider mock validate pam-minimal.yaml
ok: acme-quickstart (3 uid_refs)

$ keeper-manifest --provider mock plan pam-minimal.yaml
summary  create=3 update=0 delete=0 conflict=0 noop=0
...

$ keeper-manifest --provider mock apply pam-minimal.yaml --auto-approve
 outcomes ...
 uid_ref      action   keeper_uid
 gw.lab       create   MOCK…RED…ACTED
 cfg.lab      create   MOCK…RED…ACTED
 res.lab      create   MOCK…RED…ACTED
```

Exact summaries depend on manifest shape and Commander/mock version.

---

## Advancing to live (Commander)

1. Install matching **keepercommander** (`pip show keepercommander`).
2. Export credentials (never commit these):

   ```bash
   export KEEPER_EMAIL='you@example.com'
   export KEEPER_PASSWORD='…'
   export KEEPER_TOTP_SECRET='BASE32SECRET'   # not the 6-digit code
   ```

3. Run the same commands **without** `--provider mock` (or pass `--provider commander` if you set a different default):

   ```bash
   keeper-manifest validate pam-minimal.yaml --online   # optional binding checks
   keeper-manifest plan pam-minimal.yaml
   keeper-manifest apply pam-minimal.yaml --auto-approve
   ```

Full login options (KSM helper, config file paths): [`LOGIN.md`](LOGIN.md). Live harness and cleanup rules: [`LIVE_TEST_RUNBOOK.md`](../operations/LIVE_TEST_RUNBOOK.md).

---

## Already have a codebase with hardcoded secrets?

`keeper-manifest migrate` automates the move to KSM. Four commands, dry-run by default, `.ksm-backup` on every rewrite:

```bash
keeper-manifest migrate scan ./my-app/                      # find credentials (4-char previews only)
keeper-manifest migrate plan ./my-app/ --output ./ksm-migration/
keeper-manifest apply ./ksm-migration/vault-import.yaml     # create KSM records (Tier 0 generate: true)
keeper-manifest migrate apply ./ksm-migration/ --no-dry-run # rewrite source files
```

Full walkthrough: [`MIGRATION.md`](MIGRATION.md). Reference: [`MIGRATE.md`](../reference/MIGRATE.md).

---

## Next steps

| Next | Link |
|------|------|
| Exit codes & validation stages | [`VALIDATION_STAGES.md`](../reference/VALIDATION_STAGES.md) |
| Commander verbs & gaps | [`COMMANDER_COVERAGE.md`](../capabilities/COMMANDER_COVERAGE.md) |
| Supported vs preview vs upstream-gap | [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) |
| CI / GitHub Actions | [`GITHUB_ACTIONS.md`](../integrations/GITHUB_ACTIONS.md) |
| Agents & JSON plan shape | [`AGENT_RUNBOOK.md`](AGENT_RUNBOOK.md) |
| Credential model (3 tiers) | [`credential-handling.md`](../security/credential-handling.md) |
| Migrate legacy codebase to KSM | [`MIGRATION.md`](MIGRATION.md) |
