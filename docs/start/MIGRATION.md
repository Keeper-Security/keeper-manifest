# Migrating an existing codebase to KSM

Goal: take a project that has hardcoded secrets in `.env`, shell scripts, `docker-compose.yml`, or similar, and move those credentials into Keeper Secrets Manager (KSM).

This walkthrough uses three example credentials. Most steps are one command. One step is manual: you put the real values into Keeper yourself.

> **Read this first.** `migrate plan` does not copy your existing secret values. The records it creates get **new random passwords**. If you skip [step 4](#step-4-put-the-real-values-in-keeper), your app will read passwords that no other system recognizes.

---

## Before you start

You need:

- `keeper-manifest` installed (see [`INSTALLATION.md`](INSTALLATION.md)).
- An existing project with hardcoded credentials. The example below uses a `.env` file with three values, but the same loop works on a tree of mixed file types.
- For the live steps, a Keeper account with KSM enabled and a working login (see [`LOGIN.md`](LOGIN.md)). The offline steps need no account.
- For the last step, a KSM application that can read the new records, and its client configuration.

The migration tool is **dry-run by default** and writes `.ksm-backup` files on every mutation. Until step 3, nothing outside the output folder changes.

---

## The example project

```bash
mkdir my-legacy-app && cd my-legacy-app
cat > .env <<'EOF'
DATABASE_PASSWORD=hunter2-this-is-fake-do-not-use
STRIPE_SECRET_KEY=sk_test_abcdefghijklmnopqrstuvwxyz123456
JWT_SECRET=top-secret-jwt-signing-key-do-not-share
HOST=localhost
PORT=8080
EOF
```

Five lines: three credentials, two benign config keys. The tool detects exactly the three credentials.

---

## Step 1: Scan

```bash
keeper-manifest migrate scan .
```

Output:

```text
Credential scan: .

──────── .env (3 credential(s)) ────────
  Line   1: HIGH      DATABASE_PASSWORD = hunt***  (env_var)
           → uid_ref: vault.migrated.database-password
  Line   2: CRITICAL  STRIPE_SECRET_KEY = sk_t***  (stripe_key)
           → uid_ref: vault.migrated.stripe-secret-key
  Line   3: HIGH      JWT_SECRET = top-***  (env_var)
           → uid_ref: vault.migrated.jwt-secret

Summary: 3 credential(s) in 1 file(s) - 1 CRITICAL  2 HIGH

Next step: keeper-manifest migrate plan . --output ./ksm-migration/
```

The `--json` mode is available for CI. `migrate scan` exits `2` when it finds anything CRITICAL, as it does here, and `0` otherwise.

The value preview is always `value[:4] + "***"`. The scanner never reads, logs, or transmits a full value.

---

## Step 2: Plan

```bash
keeper-manifest migrate plan . --output ./ksm-migration/ --app-name acme
```

Output:

```text
Migration plan written to: /Users/.../my-legacy-app/ksm-migration

  3 credential(s) across 1 file(s)
  3 unique KSM records to create

  ┌─────────────┬────────┬─────────────┬───────────────┐
  │ File        │ Type   │ Credentials │ Manual steps  │
  ├─────────────┼────────┼─────────────┼───────────────┤
  │ .env        │ dotenv │ 3           │ 4             │
  └─────────────┴────────┴─────────────┴───────────────┘
```

The command also prints next steps. Follow this page instead: the printed `apply` commands leave out `--provider commander`, so on their own they only change the offline mock.

The output directory now contains:

| File | What it is |
|---|---|
| `vault-import.yaml` | A commit-safe `keeper-vault.v1` manifest. Each record uses `generate: true` so no values appear in YAML. |
| `rewrite-plan.json` | Machine-readable plan: per-file line rewrites with uid_ref and env-var mappings. |
| `uid-map.yaml` | Starts with `PASTE_UID_HERE` markers. You fill in the real record UIDs after step 3. |
| `MIGRATION-GUIDE.md` | Step-by-step guide tailored to this project's findings. |
| `vault-folders.yaml` | Optional. Creates a folder and places the new records in it. |
| `ksm-env.sh` | Reads the records from KSM and prints them as shell exports. Used in step 6. |
| `migration-receipt.json` | Counts and file hashes for this run. No secret values. |

Open `vault-import.yaml` and confirm this structure:

```yaml
schema: keeper-vault.v1
records:
  - uid_ref: vault.migrated.database-password
    type: login
    title: "Migrated / Database Password"
    fields:
      - type: password
        generate: true
  - uid_ref: vault.migrated.stripe-secret-key
    type: login
    title: "Migrated / Stripe Secret Key"
    fields:
      - type: password
        generate: true
  - uid_ref: vault.migrated.jwt-secret
    type: login
    title: "Migrated / Jwt Secret"
    fields:
      - type: password
        generate: true
```

No real values. Safe to commit.

---

## Step 3: Create the Keeper records

Rehearse offline first. This needs no Keeper login and changes nothing:

```bash
keeper-manifest --provider mock apply ./ksm-migration/vault-import.yaml --auto-approve
```

Then create the records for real. **Include `--provider commander`.** Without it, `apply` uses the mock provider and reports success without creating anything.

```bash
keeper-manifest --provider commander plan ./ksm-migration/vault-import.yaml
keeper-manifest --provider commander apply ./ksm-migration/vault-import.yaml
```

The apply output lists the UID of each new record. Copy them into `./ksm-migration/uid-map.yaml`:

```yaml
vault.migrated.database-password: AbCdEf1234567890123456
vault.migrated.stripe-secret-key: XyZaBc9876543210987654
vault.migrated.jwt-secret:        QrSt12345678901234567890
```

Once the records are shared with your KSM application, `keeper-manifest ksm-ref list` also shows the UIDs.

---

## Step 4: Put the real values in Keeper

Each new record holds a random password that nothing else knows yet. For each one, choose:

- **Rotate (recommended).** Change the credential at its source, such as the database or Stripe, and save the new value in the Keeper record. The old value was in a file, and perhaps in Git history, so treat it as exposed.
- **Keep the old value for now.** Paste the existing value into the Keeper record, then rotate it later.

Share the records with the KSM application your app will use.

Do not go on until every record holds a value that works. The next step removes the originals from your files.

---

## Step 5: Rewrite the source files

Preview the change. Dry-run is the default:

```bash
keeper-manifest migrate apply ./ksm-migration/
```

When it looks right, apply it:

```bash
keeper-manifest migrate apply ./ksm-migration/ --no-dry-run
```

The values are gone from `.env`, and a comment names each record:

```text
DATABASE_PASSWORD=  # KSM-managed: vault.migrated.database-password
STRIPE_SECRET_KEY=  # KSM-managed: vault.migrated.stripe-secret-key
JWT_SECRET=  # KSM-managed: vault.migrated.jwt-secret
HOST=localhost
PORT=8080
```

The originals are in `.env.ksm-backup`. Keep that file out of Git, and delete it once the app works.

If your app loads `.env` itself, remove these three lines. Some loaders let an empty value in `.env` override the environment.

To write `keeper://` references instead, pass `--mode notation --uid-map ./ksm-migration/uid-map.yaml --no-dry-run`. Your app must know how to resolve them.

---

## Step 6: Run the app with secrets from KSM

`ksm-env.sh` reads the records and exports them. Run it from the environment where `keeper-manifest[ksm]` is installed:

```bash
export KSM_CONFIG=/path/to/ksm-config.json
export KEEPER_MANIFEST_UID_MAP="$PWD/ksm-migration/uid-map.yaml"
exports="$(./ksm-env.sh)" && eval "$exports"
python app.py
```

If it reports `KSM credential loading failed`, check that the UID map is complete and that the KSM application can read the records.

In CI or production, use the KSM integration for your platform instead. See [Which Tool When](../integrations/WHICH_TOOL_WHEN.md).

`keeper-manifest migrate inject-sdk . --language python` can also write a small startup check that reports missing variables. It does not fetch secrets.

> `keeper-manifest run` is not a substitute yet. It needs an `ai-token.v1` manifest, and it stops because KSM cannot mint credentials scoped to a single run. See [`keeper-manifest run`](../families/KEEPER_MANIFEST_RUN.md).

---

## Step 7: Clean up

1. Check the app works with the values from KSM.
2. Rotate any credential you did not rotate in step 4.
3. Delete the `.ksm-backup` files.
4. Search Git history for the old values: `git log --all -S "OLD_VALUE" -- .` Rewriting files does not remove them from history.

---

## Supported file types

The scanner and transformers cover:

| File type | Detection | Transformer |
|---|---|---|
| `.env`, `.env.*`, `.envrc` | name pattern | remove the value and name the record in a comment, or write a `keeper://` reference |
| `*.sh`, `*.bash`, `*.zsh`, `*.fish` | extension | rewrite `export KEY="value"` |
| `*.py` | extension | add comment + generate companion `ksm_init.py` (no AST rewrite) |
| `*.js`, `*.ts`, `*.mjs`, `*.cjs` | extension | comment-and-guide + companion bootstrap |
| `docker-compose.{yml,yaml}` | name pattern | move to `environment:` block with `${VAR}` references |
| `.github/workflows/*.{yml,yaml}` | path pattern | rewrite to `${{ secrets.NAME }}` + emit manual GitHub Secrets step |
| `*.tf`, `*.tfvars` | extension | rewrite to `var.<name>` + recommend the `Keeper-Security/secretsmanager` provider |
| `*.yaml`, `*.yml` (generic) | extension | rewrite scalar to `${VAR}` |
| `*.json`, `*.toml`, `*.ini`, `*.cfg`, `*.conf`, `*.properties` | extension | scanner only, manual rewrite |
| Kubernetes `Secret` manifests | first-512-byte heuristic | replace inline `data:` / `stringData:` |
| PEM private keys, AWS / Stripe / GitHub / Slack / SendGrid / npm / JWT tokens | high-confidence value patterns | severity CRITICAL regardless of key name |

Files in `node_modules`, `.git`, `__pycache__`, `dist`, `build`, virtualenvs, lockfiles, binaries, and most archive/asset types are skipped by default. Add patterns with `--ignore "<glob>"` (repeatable). The `tests/` and `test_*` ignore rules only apply *under* the scan root - they will not skip a project whose top-level directory happens to be named `tests/`.

---

## What `migrate` does not do

- **It does not call out to KSM.** All KSM interaction happens through the normal `keeper-manifest apply` of the generated `vault-import.yaml`. This keeps `migrate` itself purely a code-transformation tool.
- **It does not rewrite Python / TypeScript / Go AST.** Those languages get a comment and a companion bootstrap file. Python literals stay in place until you replace them with environment reads.
- **It does not commit anything.** All git operations are yours. Recommended workflow: `migrate apply`, review with `git diff`, run tests, `git add`, commit, then delete `.ksm-backup` files.

---

## Troubleshooting

| Problem | Resolution |
|---|---|
| Scanner reports example values | Add `--min-confidence 0.8`. Benign examples matching `${ENV_VAR}`, `ksm://`, `vault.migrated.*`, and known safe strings are already filtered. |
| Scanner missed something | Values shorter than eight characters and known-safe key names are skipped. Move those by hand. |
| `apply` rewrote a line I didn't want | Restore from `<file>.ksm-backup`. Re-run plan with a narrower `--type` filter. |
| `apply` says "uid-map is empty" | Finish step 3, then paste the real UIDs into `uid-map.yaml`. |
| Apply reported success but the records are not in Keeper | You ran it without `--provider commander`. |
| The app rejects a password after the migration | The Keeper record still holds the generated value. Finish step 4. |
| I want to skip a directory entirely | `keeper-manifest migrate scan . --ignore "legacy/**" --ignore "vendor/**"`. |

---

## See also

- [`docs/security/credential-handling.md`](../security/credential-handling.md) - the three-tier model that `migrate` participates in.
- [`docs/reference/MIGRATE.md`](../reference/MIGRATE.md) - full command reference for `migrate` and `ksm-ref`.
- [`docs/families/KSM_INTEGRATION.md`](../families/KSM_INTEGRATION.md) - how `password_ksm_ref` / `value_ksm_ref` are resolved at apply time.
