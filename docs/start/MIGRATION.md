# Migrating an existing codebase to KSM

Goal: take a project that has hardcoded secrets in `.env`, `*.sh`, `*.py`, `docker-compose.yml`, or similar - and move every credential into Keeper Secrets Manager with one command per step, no manual editing.

This walkthrough takes a 3-credential example from "secrets live in git" to "secrets live in KSM, source files are commit-safe, app still runs". Expect five to ten minutes end-to-end.

---

## Before you start

You need:

- `keeper-manifest` installed (see [`INSTALLATION.md`](INSTALLATION.md)).
- An existing project with hardcoded credentials. The example below uses a `.env` file with three values, but the same loop works on a tree of mixed file types.
- A Keeper account with KSM enabled (live apply) - or any account at all for the offline mock provider.

The migration tool is **dry-run by default** and writes `.ksm-backup` files on every mutation. You can throw away every step and re-run.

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

## Step 1 - Scan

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

The `--json` mode is available for CI. `migrate scan` exits 2 when any CRITICAL findings are present, 0 otherwise.

The value preview is always `value[:4] + "***"`. The scanner never reads, logs, or transmits a full value.

---

## Step 2 - Plan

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
  │ .env        │ dotenv │ 3           │ 0             │
  └─────────────┴────────┴─────────────┴───────────────┘

Next steps:
  1. Review ./ksm-migration/vault-import.yaml
  2. keeper-manifest --provider commander --folder-uid <UID> plan --json --out plan.json ./ksm-migration/vault-import.yaml
     keeper-manifest --provider commander --folder-uid <UID> apply --plan plan.json --expected-plan-sha256 <plan_sha256> ./ksm-migration/vault-import.yaml
  2b. keeper-manifest --provider commander apply ./ksm-migration/vault-folders.yaml  (optional: create folder, see MIGRATION-GUIDE.md)
  3. keeper-manifest migrate apply ./ksm-migration/ --uid-map ./ksm-migration/uid-map.yaml
  4. See ./ksm-migration/MIGRATION-GUIDE.md for the full walkthrough
```

The output directory now contains:

| File | What it is |
|---|---|
| `vault-import.yaml` | A commit-safe `keeper-vault.v1` manifest. Each record uses `generate: true` so no values appear in YAML. |
| `rewrite-plan.json` | Machine-readable plan: per-file line rewrites with uid_ref and env-var mappings. |
| `uid-map.yaml` | Starts with `PASTE_UID_HERE` markers. After step 3 you'll paste the real KSM UIDs in here; this same file is what `migrate apply --uid-map` consumes. |
| `MIGRATION-GUIDE.md` | Step-by-step guide tailored to this project's findings. |
| `ksm-env.sh`, `ksm_init.py` | Universal SDK bootstraps for the developer to wire up later. |

Open `vault-import.yaml` and confirm this structure:

```yaml
schema: keeper-vault.v1
folder: ksm-migrated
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

## Step 3 - Create the KSM records

This is a regular `keeper-manifest apply` against the generated vault import. Use the mock provider to rehearse, then the Commander provider to land it for real.

**Rehearse offline (no Keeper credentials needed):**

```bash
keeper-manifest --provider mock apply ./ksm-migration/vault-import.yaml --auto-approve
```

**Apply for real:**

```bash
keeper-manifest --provider commander plan --json --out plan.json ./ksm-migration/vault-import.yaml
keeper-manifest --provider commander apply --plan plan.json --expected-plan-sha256 <plan_sha256> --auto-approve ./ksm-migration/vault-import.yaml
```

The apply step produces the actual KSM record UIDs. Paste them into `./ksm-migration/uid-map.yaml`:

```yaml
vault.migrated.database-password: AbCdEf1234567890123456
vault.migrated.stripe-secret-key: XyZaBc9876543210987654
vault.migrated.jwt-secret:        QrSt12345678901234567890
```

Auto-resolve the UID map with `keeper-manifest ksm-ref list --json | jq` - see `docs/reference/MIGRATE.md`.

---

## Step 4 - Rewrite the source files

```bash
keeper-manifest migrate apply ./ksm-migration/
```

Output (dry-run, the default):

```text
DRY-RUN mode - no files will be modified.
Add --no-dry-run to apply changes.

[DRY] .env:1  DATABASE_PASSWORD=hunt*** → DATABASE_PASSWORD=${DATABASE_PASSWORD}
[DRY] .env:2  STRIPE_SECRET_KEY=sk_t*** → STRIPE_SECRET_KEY=${STRIPE_SECRET_KEY}
[DRY] .env:3  JWT_SECRET=top-***       → JWT_SECRET=${JWT_SECRET}
```

When the diff looks right, apply:

```bash
keeper-manifest migrate apply ./ksm-migration/ --no-dry-run
```

Output:

```text
[DONE] .env:1  DATABASE_PASSWORD → ${DATABASE_PASSWORD}
[DONE] .env:2  STRIPE_SECRET_KEY → ${STRIPE_SECRET_KEY}
[DONE] .env:3  JWT_SECRET        → ${JWT_SECRET}

Rewrites applied. Original files backed up as <file>.ksm-backup
Run your app via: keeper-manifest run -- <your-command> to inject KSM credentials.
```

Now `.env` is commit-safe:

```text
DATABASE_PASSWORD=${DATABASE_PASSWORD}
STRIPE_SECRET_KEY=${STRIPE_SECRET_KEY}
JWT_SECRET=${JWT_SECRET}
HOST=localhost
PORT=8080
```

`.env.ksm-backup` holds the originals. Audit, then delete (or move out of the working tree).

To rewrite with KSM notation strings instead of env-var references, pass `--mode notation --uid-map ./ksm-migration/uid-map.yaml --no-dry-run`. The `mode=env` form is the recommended default - it works with any secret manager, not just KSM, and is interchangeable with CI secret-store injection.

---

## Step 5 - Inject the KSM SDK bootstrap

```bash
keeper-manifest migrate inject-sdk . --language python
```

Writes `ksm_init.py` next to the source. For other languages: `--language node` / `java` / `go` / `shell` / `ruby` / `dotnet`.

The generated bootstrap only **detects** missing env vars at startup and points the developer at `keeper-manifest run --`. It does **not** embed a live KSM SDK call or any credentials - the operator decides which injection method to wire up (CI secret store, `keeper-manifest run`, KSM agent, etc.).

Run the app via the broker:

```bash
keeper-manifest run --identity my-app -- python app.py
```

The broker resolves the KSM records by uid_ref, injects them as env vars, audits the access, then `exec()`s your command.

---

## Supported file types

The scanner and transformers cover:

| File type | Detection | Transformer |
|---|---|---|
| `.env`, `.env.*`, `.envrc` | name pattern | rewrite values to `${VAR}` or `ksm://uid:field` |
| `*.sh`, `*.bash`, `*.zsh`, `*.fish` | extension | rewrite `export KEY="value"` |
| `*.py` | extension | add comment + generate companion `ksm_init.py` (no AST rewrite) |
| `*.js`, `*.ts`, `*.mjs`, `*.cjs` | extension | comment-and-guide + companion bootstrap |
| `docker-compose.{yml,yaml}` | name pattern | move to `environment:` block with `${VAR}` references |
| `.github/workflows/*.{yml,yaml}` | path pattern | rewrite to `${{ secrets.NAME }}` + emit manual GitHub Secrets step |
| `*.tf`, `*.tfvars` | extension | rewrite to `var.<name>` + recommend Keeper Terraform provider |
| `*.yaml`, `*.yml` (generic) | extension | rewrite scalar to `${VAR}` |
| `*.json`, `*.toml`, `*.ini`, `*.cfg`, `*.conf`, `*.properties` | extension | scanner only, manual rewrite |
| Kubernetes `Secret` manifests | first-512-byte heuristic | replace inline `data:` / `stringData:` |
| PEM private keys, AWS / Stripe / GitHub / Slack / SendGrid / npm / JWT tokens | high-confidence value patterns | severity CRITICAL regardless of key name |

Files in `node_modules`, `.git`, `__pycache__`, `dist`, `build`, virtualenvs, lockfiles, binaries, and most archive/asset types are skipped by default. Add patterns with `--ignore "<glob>"` (repeatable). The `tests/` and `test_*` ignore rules only apply *under* the scan root - they will not skip a project whose top-level directory happens to be named `tests/`.

---

## What `migrate` does not do

- **It does not call out to KSM.** All KSM interaction happens through the normal `keeper-manifest apply` of the generated `vault-import.yaml`. This keeps `migrate` itself purely a code-transformation tool.
- **It does not rewrite Python / TypeScript / Go AST.** Those languages get a comment + a companion `ksm_init.*` bootstrap. The operator removes the follow-up item when the migration is verified.
- **It does not commit anything.** All git operations are yours. Recommended workflow: `migrate apply`, review with `git diff`, run tests, `git add`, commit, then delete `.ksm-backup` files.

---

## Troubleshooting

| Problem | Resolution |
|---|---|
| Scanner reports example values | Add `--min-confidence 0.8`. Benign examples matching `${ENV_VAR}`, `ksm://`, `vault.migrated.*`, and known safe strings are already filtered. |
| Scanner missed something | Either the value is below `_MIN_VALUE_LENGTH=8` (raise it in `scanner.py`), or the key name is on the safe-keys list (extend `SENSITIVE_KEY_RE`). |
| `apply` rewrote a line I didn't want | Restore from `<file>.ksm-backup`. Re-run plan with a narrower `--type` filter. |
| `apply` says "uid-map is empty" | Step 3 hasn't happened yet - apply `vault-import.yaml` first, then paste the real UIDs into `uid-map.yaml`. |
| I want to skip a directory entirely | `keeper-manifest migrate scan . --ignore "legacy/**" --ignore "vendor/**"`. |

---

## See also

- [`docs/security/credential-handling.md`](../security/credential-handling.md) - the three-tier model that `migrate` participates in.
- [`docs/reference/MIGRATE.md`](../reference/MIGRATE.md) - full command reference for `migrate` and `ksm-ref`.
- [`docs/families/KSM_INTEGRATION.md`](../families/KSM_INTEGRATION.md) - how `password_ksm_ref` / `value_ksm_ref` are resolved at apply time.
- Migration implementation maps live in contributor-only scaffold files and are intentionally excluded from public documentation.
