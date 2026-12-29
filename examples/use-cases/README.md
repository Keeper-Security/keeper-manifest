# Use-case examples (ACME lab verification)

Sanitized, customer-facing manifests aligned with [`docs/use-cases/`](../../docs/use-cases/README.md).
Every handle uses **acme.com** naming (`admin@acme.com`, `gw.acme-prod`, `mc` codes such as **ACME West** in narrative only).

## Families in *this* source tree

Only JSON Schemas present under `keeper_manifest/core/schemas/` validate offline. Examples for
families **not** packaged here (for example `compliance-bundle.v1`, `continuous-evidence-stream.v1`,
`ai-token.v1`) ship in upstream wheels; this folder stays honest about that gap - see the
Compliance Engineer and AI Platform notes below.

## Index

| Persona folder | Manifests | Supported / upstream-gap highlights |
| --- | --- | --- |
| [`pam-administrator/`](./pam-administrator/) | PAM + JIT + rotation | `pam-environment`, `jit-access`, `rotation-policy` - Commander **`apply(commander)` = yes** per matrix |
| [`msp-administrator/`](./msp-administrator/) | MSP topology + admin bootstrap | `msp-environment`, `msp-target-admin-bootstrap` - Commander **`apply(commander)` = yes** |
| [`ksm-owner/`](./ksm-owner/) | KSM app graph | `keeper-ksm.v1` - Commander **`apply(commander)` = yes** |
| [`identity-compliance/`](./identity-compliance/) | Enterprise + SCIM | `keeper-enterprise`, `keeper-scim` - **`apply(commander)` = yes** (with matrix caveats on enterprise UPDATE proofs) |
| [`vault-records-admin/`](./vault-records-admin/) | Vault + sharing | `keeper-vault`, `keeper-vault-sharing` - **`apply(commander)` = yes** |
| [`ai-agent-platform/`](./ai-agent-platform/) | NHI + MCP allowlist | `nhi-agent`, `mcp-server-allowlist` - **`apply(commander)` = warning** (mock rehearsal today) |
| [`security-architect/`](./security-architect/) | PAM refusal pack | Offline **`refusal`** on `pam-environment` + standard `validate` / `plan` / `apply --dry-run` |
| [`compliance-engineer/`](./compliance-engineer/) | Policy + Keeper Drive stub | `keeper-policy` Commander-backed for non-audit rows; `keeper-drive` preview / upstream on apply |

## Reproduce the lab verification loop

From the repository root (paths shown for bash):

```bash
EX=examples/use-cases/pam-administrator/acme-pam-baseline.yaml
python3 -P -m keeper_manifest.cli validate "$EX"
python3 -P -m keeper_manifest.cli plan "$EX" --provider mock --json
python3 -P -m keeper_manifest.cli apply "$EX" --provider mock --dry-run
```

> **Running against a live Keeper tenant (`--provider commander`):**
>
> - Pin your 22-char owned folder UID via `KEEPER_DECLARATIVE_FOLDER` (or `--folder-uid`, accepted before or after `validate`, `plan`, `diff`, and `apply`).
> - By default, Commander autodiscovers `~/.keeper/config.json`. Override with `KEEPER_CONFIG` if stored elsewhere:
>   - POSIX: `export KEEPER_CONFIG="/abs/path/to/config.json"`
>   - Windows `cmd.exe`: `set "KEEPER_CONFIG=D:\path\to\config.json"`
>   - Windows PowerShell: `$env:KEEPER_CONFIG = "D:\path\to\config.json"`
> - Live non-mock `apply` requires a saved plan and its canonical SHA-256 digest:
>
> ```bash
> export KEEPER_DECLARATIVE_FOLDER="<22-char-folder-uid>"
> python3 -P -m keeper_manifest.cli plan "$EX" --provider commander --json --out plan.json
> python3 -P -m keeper_manifest.cli apply "$EX" --provider commander \
>   --plan plan.json --expected-plan-sha256 "<plan_sha256-from-plan>"
> ```
>
> Note: for `keeper-run`, `--provider commander` must precede `keeper-run`. For live NHI audits, run `keeper-manifest audit nhi --provider commander` (default `mock` returns 0 NHIs).

Exit codes follow [`docs/reference/VALIDATION_STAGES.md`](../../docs/reference/VALIDATION_STAGES.md): `validate` → `0` on success;
`plan` / `apply --dry-run` → `2` when the mock provider still has pending mutations (normal for greenfield examples);
`5` surfaces capability skips with `next_action`. Evidence transcripts under each `evidence/` folder record the actual codes.

## Evidence hygiene

Transcripts replace `/full/path/to/clone` with **`<repo>/`** so they are safe to commit. Regenerate them with the
script you used in CI or rerun the three commands above after editing YAML.
