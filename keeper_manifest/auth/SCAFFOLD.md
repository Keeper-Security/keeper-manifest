# `keeper_manifest/auth/` — login helper contract

Pluggable login. Default is `EnvLoginHelper` (env-var driven). KSM login opts
in via `KEEPER_MANIFEST_LOGIN_HELPER=ksm`; other custom helpers opt in via
`KEEPER_MANIFEST_LOGIN_HELPER=/abs/path/helper.py`.

## Modules

| File | LOC | Role |
|---|---:|---|
| `__init__.py` | ~45 | Exports `EnvLoginHelper`, `KsmLoginHelper`, helper-loader, helper-protocol. |
| `helper.py` | ~350 | `EnvLoginHelper` reads `KEEPER_EMAIL`/`KEEPER_PASSWORD`/`KEEPER_TOTP_SECRET`; `KsmLoginHelper` reads the same logical credentials from KSM. Shared Commander `LoginUi` contract: TOTP from base32 secret, device-approval prompts handled. Also: helper loader (`load_helper_from_path`) that imports a user-supplied helper file and wires its callable into `KeeperParams`. |

## Helper contract

A custom helper file at `KEEPER_MANIFEST_LOGIN_HELPER` MUST expose:

```python
def get_keeper_params(*, server: str | None = None, config_path: str | None = None) -> KeeperParams: ...
```

Receives optional overrides; returns an authenticated `keepercommander.params.KeeperParams`.
30-line skeleton in `docs/LOGIN.md`.

## Where to land new work

| Change | File |
|---|---|
| New env-var fallback | `helper.py` `EnvLoginHelper.__init__` |
| New helper-loader behaviour | `helper.py::load_login_helper` |
| New auth backend (KSM) | available: `KsmLoginHelper` in `helper.py` |
| New auth backend (other, e.g. OIDC) | new helper file referenced by `KEEPER_MANIFEST_LOGIN_HELPER=/abs/path` |

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| Never log password / TOTP secret / config path contents. | available | helper code avoids logging values |
| `KEEPER_TOTP_SECRET` is the **base32 secret**, NOT a 6-digit code. | available | `EnvLoginHelper` docstring |
| Helper protocol: pure function returning `KeeperParams`. No side effects on import. | available | `LoginHelper` protocol |
| Tests use mocks; never network. | available | `tests/test_auth_helper.py`, `tests/test_auth_ksm.py` |
| `KsmLoginHelper` works without `keeper_secrets_manager_core` import (lazy) | available | `tests/test_secrets_ksm.py::test_lazy_import_does_not_crash` |
| Bootstrap path: `keeper-manifest bootstrap-ksm` provisions app + share + client token + config | available | `keeper_manifest/secrets/bootstrap.py`, `tests/test_bootstrap_ksm.py` |

## Reconciliation vs design

| Requirement | Status | Evidence |
|---|---|---|
| `EnvLoginHelper` available as in-tree reference | available | `helper.py`, `tests/test_auth_helper.py` |
| `KEEPER_MANIFEST_LOGIN_HELPER` optional (env-var fallback) | available | `helper.py::load_login_helper` |
| Live smoke proved login contract via `--login-helper env` | available | `scripts/smoke/smoke.py` |
| End-to-end apply session refresh | DEFERRED | separate Commander-CLI gap |
