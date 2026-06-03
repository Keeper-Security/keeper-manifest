# Quick start

No Keeper login, no shared folder UID, no surprises.

In five minutes you'll run the same three commands CI uses — `validate`, `plan`, `apply --dry-run` — against a fake tenant that behaves like production semantics. Everything below is real CLI; no mocks in the docs, only the `--provider mock` flag at runtime.

---

## 1. Install

```bash
pip install -e ".[dev]"  # from git clone
```

Install from source before the v0.1.0 GA release. PyPI publication is part of that release step.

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

> **Vault record fields format**
>
> Vault records use `fields[]` entries. Each field declares `type` and a list
> `value`. Root-level shortcuts such as `login: admin` or `password: secret`
> are **invalid**.
>
> ```yaml
> records:
>   - uid_ref: my-record
>     title: "My Server Login"
>     type: login
>     fields:
>       - type: login
>         value: ["admin"]
>       - type: password
>         value: ["s3cr3t"]
>       - type: url
>         value: ["https://server.example.com"]
> ```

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

3. Run the same commands with `--provider commander` for live tenant writes:

   ```bash
   keeper-manifest --provider commander validate pam-minimal.yaml --online   # optional binding checks
   keeper-manifest --provider commander plan pam-minimal.yaml
   keeper-manifest --provider commander apply pam-minimal.yaml --auto-approve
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

**Next:** open the [WebUI](https://github.com/Keeper-Security/keeper-manifest/blob/main/keeper-manifest-webui/README.md#what-you-see-right-after-boot) to run the same loop in a browser, or jump to [DEMO_BUNDLE.md](https://github.com/Keeper-Security/keeper-manifest/blob/main/DEMO_BUNDLE.md) for the reviewer-grade walkthrough.
