# Pre-commit intercept - block plaintext secrets before push

**Integration target:** Local Git (`pre-commit` hook via Keeper Manifest CLI)  
**Support classification:** fully supported CLI subcommands (`keeper-manifest pre-commit`) - orthogonal to Commander family posture; invokes scanner and manifest scaffold helpers shipped with the CLI.

## What this gives you

Scans staged diffs for high-risk secret patterns before they enter Git history, fails the commit when findings exist, and can emit `keeper-vault.v1` skeleton manifests so vault-backed references replace pasted credentials.

Keeper Manifest orchestrates detection and remediation scaffolding; `apply` against the vault still flows through normal `keeper-manifest apply` semantics for `keeper-vault.v1`.

## When you'd reach for it

Reach for this on developer workstations and in CI jobs that mimic "what would have been staged" scans when teams cannot mandate local hooks uniformly.

Assume any secret that reached a remote repository needs rotation - not deletion from history alone.

## Shape

```bash
keeper-manifest pre-commit install
# After a blocked commit listing file:line locations:
keeper-manifest pre-commit emit-manifest src/acme-api.env:42 --out manifests/acme-vault-secret.yaml
keeper-manifest validate manifests/acme-vault-secret.yaml
```

Hooks live under `.git/hooks/pre-commit`; the installer refuses to overwrite non-Keeper Manifest hooks without operator merge instructions.

## What's supported today

- `keeper-manifest pre-commit scan`: staged changes (or `--from`/`--to` ref range); JSON export of redacted snippets and suggested vault stanzas; exit **1** when secrets detected.
- **`keeper-manifest pre-commit install` / `--remove`:** idempotent shim management.
- `keeper-manifest pre-commit emit-manifest`: emits typed YAML scaffold for comma-separated `file:line` locations; offline YAML round-trip before emission.
- Pattern families cover common token shapes (JWT, AWS keys, GitHub PATs, Slack tokens, bearer headers, PEM material, Keeper env references, generic `api_key`/`password`, and related regexes consolidated in CLI sources).

## What's still upstream

Scanners are heuristic; novel secret formats slip through unless you extend pattern tables in code. Emitter output still requires human review (`title`, `uid_ref`, field completion) before `apply` to a shared vault.

## How it combines

- Pair emitted manifests with `keeper-vault.v1` walkthroughs in [`pam-administrator.md`](../use-cases/pam-administrator.md) and `ksm-owner.md` for credential bootstrap workflows.
- In CI without hooks, invoke `keeper-manifest pre-commit scan --from origin/main --to HEAD --json` and fail builds on non-empty arrays (`GITHUB_ACTIONS.md` complements PR plan gates).
- After vault writes, reconcile ownership markers via standard import/apply loops described in `migration-from-raw-migrate.md`.

## Try it

```bash
keeper-manifest pre-commit install
echo 'API_KEY=acme-integration-test-plaintext-demo' >> .env.local
git add .env.local
git commit -m "test intercept" || true   # expect block + remediation hints
keeper-manifest pre-commit scan --json
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/ksm-owner.md`](../use-cases/ksm-owner.md)
- **Related family briefs:** [`docs/families/`](../families/) (vault and KSM onboarding)
- **Capability tour:** [`TOUR.md`](../capabilities/TOUR.md#plug-keeper-into-your-existing-toolchain)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)

## Design notes

Pattern tables live beside the CLI under `src/keeper_manifest/cli/_precommit/`. `scan` calls `git diff` with deterministic flags (`--no-pager`, `-c core.fsmonitor=false`, `--no-ext-diff`, `--no-textconv`, `--text`, `--no-color`, `--src-prefix=a/`, `--dst-prefix=b/`, and `--`), rejects `--from`/`--to` values starting with `-`, and enforces a 10 MiB diff size limit (failing closed with exit **1** above the limit; typical binary images expand at roughly 1.00× and stay under it below ~9.96 MiB). The hook shim is POSIX shell forwarding to `keeper-manifest`. `emit-manifest` performs offline YAML sanity checks - follow with `keeper-manifest validate` for full schema conformance. The prevention posture is summarized in [`audit-chain.md`](../architecture/audit-chain.md).
