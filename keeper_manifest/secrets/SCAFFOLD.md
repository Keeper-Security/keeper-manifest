# `keeper_manifest/secrets/` — KSM integration

Optional extra: `pip install 'keeper-manifest[ksm]'` (`keeper_secrets_manager_core`). Importing without extras raises `CapabilityError` on first use with `next_action` to install.

## Modules

| File | Role |
|------|------|
| `bootstrap.py` | `bootstrap_ksm_application` — Commander-driven KSM app on-ramp for `keeper-manifest bootstrap-ksm`. |
| `ksm.py` | `KsmSecretStore`, `KsmLoginCreds`, `load_keeper_login_from_ksm` — used by `KsmLoginHelper` in `keeper_manifest/auth/helper.py`. |
| `bus.py` | Inter-agent KSM bus — preview-gated / sealed; see [`docs/capabilities/CAPABILITY_STATUS.md`](../../docs/capabilities/CAPABILITY_STATUS.md) Phase B. |

## Docs

- [`docs/families/KSM_BOOTSTRAP.md`](../../docs/families/KSM_BOOTSTRAP.md) — operator flow for bootstrap command.
- [`docs/families/KSM_INTEGRATION.md`](../../docs/families/KSM_INTEGRATION.md) — `KsmLoginHelper` + config probes.

## Rules

- Never log field values; callers own redaction (`keeper_manifest.core.redact` for known patterns).
- `core/` does not import this package; one-way: `auth` and CLI may import `secrets`.
