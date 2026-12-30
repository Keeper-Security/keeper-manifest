# Login helper contract

`keeper-manifest` needs a logged-in Commander `KeeperParams` for the two
subcommands that refuse to run cleanly in a subprocess: `pam project
import` and `pam project extend`. Everything else routes through
`keeper --batch-mode`.

## Two options

### 1. Built-in `EnvLoginHelper` (recommended for quickstarts + CI)

No code required. Set:

| Env var                  | Required | Notes                                          |
|--------------------------|----------|------------------------------------------------|
| `KEEPER_EMAIL`           | yes      |                                                |
| `KEEPER_PASSWORD`        | yes      |                                                |
| `KEEPER_TOTP_SECRET`     | yes      | base32 (the `secret=...` from the `otpauth://` URI), **not** a 6-digit code |
| `KEEPER_SERVER`          | no       | defaults to `keepersecurity.com`               |
| `KEEPER_CONFIG`          | no       | path to a Commander config JSON to warm; defaults to `~/.keeper/config.json` when unset |

By default, Keeper Manifest autodiscovers `~/.keeper/config.json` when
`KEEPER_CONFIG` (and `KEEPER_COMMANDER_CONFIG`) are unset. Set `KEEPER_CONFIG`
explicitly when your config lives elsewhere:

```bash
# POSIX (bash / zsh)
export KEEPER_CONFIG="/abs/path/to/config.json"
```

```bat
:: Windows cmd.exe (quotes protect spaces; outer quotes and trailing spaces are normalized)
set "KEEPER_CONFIG=D:\path\to\config.json"
```

```powershell
# Windows PowerShell
$env:KEEPER_CONFIG = "D:\path\to\config.json"
```

`normalize_commander_config_path` strips surrounding whitespace and one matching
pair of outer quotes (covering common `cmd.exe` quoting such as
`set KEEPER_CONFIG="D:\path\config.json"`). If a configured `KEEPER_CONFIG`
path does not exist and Commander exits non-zero with a login prompt,
passthrough commands append an explicit missing-path hint to `stderr`.

> **Windows PowerShell 5.1:** PowerShell 5.1 strips inner `"` inside
> single-quoted arguments passed to native executables such as `keeper-run`,
> so pass Commander tokens as separate arguments or escape `\"`. When checking
> exit code `2` (changes or drift detected), inspect `$LASTEXITCODE` directly
> because `powershell.exe -Command` converts non-zero native exit codes into
> process exit `1`.
>
> **RHEL / Rocky / Fedora Linux:** Default `umask 0002` creates `.venv/bin` or
> `~/.keeper` with `0775` (group-writable), which executable-trust and
> `drift-watch` state checks refuse. Run `chmod go-w .venv/bin` and
> `chmod 0700 ~/.keeper` (or set `umask 0022`), and `cd` into a project
> directory instead of running from `$HOME` when `KEEPER_BIN` is under
> `~/.local/bin`.

An existing authorized Commander config can also supply the account when
`KEEPER_EMAIL` is unset. When `KEEPER_EMAIL` is set, it must match that config's
account (case-insensitively); a mismatch fails before login. Select a matching
config with `KEEPER_CONFIG` when switching accounts. Matching cached sessions
remain reusable without registering a new device.

```bash
export KEEPER_EMAIL='you@example.com'
export KEEPER_PASSWORD='...'
export KEEPER_TOTP_SECRET='JBSWY3DPEHPK3PXP'
keeper-manifest --provider commander validate env.yaml --online
keeper-manifest --provider commander plan env.yaml
```

The built-in helper is release-candidate proven for validate, plan, and
sandbox provisioning. Apply has a bounded in-process retry for Commander
`session_token_expired`: the provider discards cached `KeeperParams`,
logs in once, then retries the current `pam project import` / `extend`
or marker write. GA support tracks tenant proof for full live apply.

Under the hood `EnvLoginHelper`:

- imports `keepercommander` + `pyotp` lazily (so `keeper-manifest` still
  imports cleanly on machines without them),
- loads `KEEPER_CONFIG` with Commander's own config loader when present,
  so persistent-login state such as `device_token` and `clone_code` is
  reused instead of forcing a fresh device-registration flow,
- handles the TOTP edge-of-window race (sleeps into the next window
  when within 5 s of the boundary - see unit tests for `EnvLoginHelper`),
- implements Commander's step-based `LoginUi` protocol
  (`on_password`, `on_two_factor`, `on_device_approval`,
  `on_sso_redirect`, `on_sso_data_key`) and answers two-factor /
  device-approval challenges via TOTP.

If any of those behaviours are wrong for your environment, move to
option 2.

### 2. Custom helper via `KEEPER_MANIFEST_LOGIN_HELPER`

Point the env var at **one Python file** that exposes either:

- module-level `load_keeper_creds()` and `keeper_login(...)`, **or**
- an instance named `helper` with the same two attributes.

Use an absolute path outside the current Git worktree. Helper files execute
Python code inside the Keeper Manifest process and must not be supplied by a
checkout under review.

#### Minimal skeleton (~30 lines)

```python
# /opt/keeper-manifest/my_login.py
from __future__ import annotations
from typing import Any

def load_keeper_creds() -> dict[str, str]:
    # Pull from wherever you trust: KSM, Vault, HSM, Boundary, etc.
    # Return the three required keys + any extras your keeper_login()
    # knows how to consume (the SDK passes the dict through as kwargs).
    return {
        "email": "...",
        "password": "...",
        "totp_secret": "...",
        # optional extras you want keeper_login() to see:
        "server": "keepersecurity.com",
        "config_path": "/etc/keeper-manifest/keeper.json",
    }

def keeper_login(email: str, password: str, totp_secret: str, **kwargs: Any) -> Any:
    from keepercommander import api
    from keepercommander.auth.login_steps import (
        DeviceApprovalChannel,
        LoginUi,
        TwoFactorDuration,
    )
    from keepercommander.config_storage.loader import load_config_properties
    from keepercommander.params import KeeperParams
    import pyotp

    params = KeeperParams(
        config_filename=kwargs.get("config_path", ""),
    )
    if params.config_filename:
        load_config_properties(params)
    params.user = email
    params.password = password
    params.server = kwargs.get("server") or getattr(params, "server", None) or "keepersecurity.com"

    class Ui(LoginUi):
        def on_password(self, step):
            step.verify_password(password)

        def on_two_factor(self, step):
            channels = step.get_channels()
            if channels:
                step.duration = TwoFactorDuration.Forever
                step.send_code(channels[0].channel_uid, pyotp.TOTP(totp_secret).now())

        def on_device_approval(self, step):
            step.send_code(DeviceApprovalChannel.TwoFactor, pyotp.TOTP(totp_secret).now())

        def on_sso_redirect(self, step):
            step.login_with_password()

        def on_sso_data_key(self, step):
            step.cancel()

    api.login(params, login_ui=Ui())
    if not getattr(params, "session_token", None):
        from keeper_manifest.core.errors import CapabilityError
        raise CapabilityError(
            reason="login returned no session token",
            next_action="retry; inspect ~/.keeper/ for stale tokens",
        )
    return params
```

```bash
export KEEPER_MANIFEST_LOGIN_HELPER=/opt/keeper-manifest/my_login.py
keeper-manifest --provider commander apply env.yaml
```

## Error handling contract

Every failure mode **must** raise `keeper_manifest.core.errors.CapabilityError`
with:

- `reason` - one-sentence human description. Include the exception
  type + message if you wrap one.
- `next_action` - a copy-pasteable fix. The CLI prints this on `stderr`
  and exits 5. Agents consume this string verbatim, so keep it
  actionable.

Silent returns from `keeper_login` that produce an unusable
`KeeperParams` are the worst failure mode - the SDK will then proceed
to call `pam project import` which will hang waiting for stdin. Always
assert `params.session_token` before returning.

## Security posture

- `EnvLoginHelper` reads env vars once per provider instance and never
  persists them to disk.
- Custom helpers follow the same rule. If you must cache, cache in a
  memory-only structure and clear on process exit.
- The `keeper-commander` client itself caches a device token under
  `~/.keeper/`. That is outside the SDK blast radius - treat the
  home directory of any service account running `keeper-manifest` as
  privileged.

## Testing your helper

```bash
python -c "
import os
os.environ['KEEPER_MANIFEST_LOGIN_HELPER'] = '/opt/keeper-manifest/my_login.py'
from keeper_manifest.auth import load_helper_from_path
h = load_helper_from_path(os.environ['KEEPER_MANIFEST_LOGIN_HELPER'])
print('loaded:', type(h).__name__)
print('creds keys:', list(h.load_keeper_creds().keys()))
"
```

If the last line prints `['email', 'password', 'totp_secret', ...]`, the
import surface is good. Actual login is only exercised at
`keeper-manifest apply` time against the `commander` provider.
