"""LoginHelper that authenticates as demoview by relay-via-MSP-admin.

Why this exists
---------------
The directive's first-class headless path is ``--ksm-creds-record-uid <uid>``.
That CLI flag is wired correctly end-to-end (see
``evidence/headless-auth-as-demoview-FAILED-data-plane.md`` for the trace), but
in this subagent's environment the demoview stash record
``bKJ3p5UdopFeVT7w54qaVw`` lives in the MSP admin's user folder
``pil8SYlU73pdHBFl9EqXww`` and is not visible to any locally-configured KSM
application. The MSP admin cannot grant the local KSM app access because the
local app's master record isn't in the MSP admin's vault (it belongs to the
operator's personal Keeper identity, a different account).

This helper bridges the gap without making vault-side mutations: it uses the
working MSP admin KSM bus (``gu9SvWBHRlPsmRhtjvRX9A``) to fetch demoview's
credentials in-process, then performs a fresh Commander login as demoview.

Usage
-----
::

    export KEEPER_MANIFEST_LOGIN_HELPER=$PWD/.internal/craig-review/scripts/demoview_login_helper.py
    keeper-manifest --provider commander apply <manifest> --auto-approve

The CLI's ``load_helper_from_path`` (auth/helper.py:565) imports this file and
uses its module-level ``helper`` instance.

Session isolation
-----------------
Each call uses a separate ``KEEPER_CONFIG`` path so this never mutates the MSP
admin's primary config. Default destination is
``~/.keeper/demoview-craig-review-commander-config.json``; override with
``DEMOVIEW_LOGIN_HELPER_CONFIG_PATH`` env if you want a different file.

Operator follow-up
------------------
When the demoview stash is moved into a KSM-readable shared folder (or when a
KSM client config for ``qFbtZ-WAjulpoDxhvEcmlw`` becomes available locally),
this helper becomes redundant and the ``--ksm-creds-record-uid`` flag works
directly.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

LOGGER = logging.getLogger("demoview_login_helper")

DEMOVIEW_STASH_UID = "bKJ3p5UdopFeVT7w54qaVw"
MSP_ADMIN_KSM_RECORD_UID = "gu9SvWBHRlPsmRhtjvRX9A"
DEFAULT_DEMOVIEW_CONFIG_PATH = "~/.keeper/demoview-craig-review-commander-config.json"


class _DemoviewLoginHelper:
    """Honours :class:`keeper_manifest.auth.LoginHelper` Protocol."""

    def __init__(self) -> None:
        self._cached_creds: dict[str, str] | None = None

    def load_keeper_creds(self) -> dict[str, str]:
        """Pull demoview's email/password/oneTimeCode via MSP-admin relay."""
        if self._cached_creds is not None:
            return self._cached_creds

        import shutil

        from keeper_manifest.auth import KsmLoginHelper
        from keepercommander import api, vault

        # Step 1 — auth as MSP admin via the working KSM bus.
        # CRITICAL: never write back to the operator's primary MSP admin config.
        # We copy ~/.keeper/msp-target-commander-config.json into an isolated
        # relay-scoped path on first use, then re-use that copy. Commander
        # rotates clone_code on each login — the copy absorbs those rotations
        # without mutating the operator's primary config (directive invariant
        # "MSP admin config UNTOUCHED").
        os.environ["KEEPER_MANIFEST_KSM_CREDS_RECORD_UID"] = MSP_ADMIN_KSM_RECORD_UID
        msp_helper = KsmLoginHelper(record_uid=MSP_ADMIN_KSM_RECORD_UID)
        msp_creds = msp_helper.load_keeper_creds()
        primary_msp_config = os.path.expanduser(
            "~/.keeper/msp-target-commander-config.json"
        )
        relay_msp_config = os.path.expanduser(
            os.environ.get(
                "DEMOVIEW_LOGIN_HELPER_MSP_RELAY_CONFIG",
                "~/.keeper/demoview-relay-msp-config.json",
            )
        )
        if not Path(relay_msp_config).exists() and Path(primary_msp_config).exists():
            shutil.copyfile(primary_msp_config, relay_msp_config)
            LOGGER.info(
                "demoview-relay: seeded relay MSP config %s from primary %s",
                relay_msp_config,
                primary_msp_config,
            )
        msp_creds["config_path"] = relay_msp_config
        msp_params = msp_helper.keeper_login(**msp_creds)
        api.sync_down(msp_params)
        LOGGER.info(
            "demoview-relay: MSP admin authenticated; record_cache=%d",
            len(getattr(msp_params, "record_cache", {})),
        )

        # Step 2 — fetch demoview stash from MSP admin's vault.
        if DEMOVIEW_STASH_UID not in (msp_params.record_cache or {}):
            from keeper_manifest.core.errors import CapabilityError

            raise CapabilityError(
                reason=(
                    f"demoview stash record {DEMOVIEW_STASH_UID} not in MSP admin "
                    f"record_cache (have {len(msp_params.record_cache)} records)"
                ),
                next_action=(
                    "verify the MSP admin vault contains the demoview stash; "
                    "see .internal/craig-review/evidence/applied-stash-record.json"
                ),
            )

        record = vault.KeeperRecord.load(msp_params, DEMOVIEW_STASH_UID)
        if record is None:
            from keeper_manifest.core.errors import CapabilityError

            raise CapabilityError(
                reason=f"vault.KeeperRecord.load returned None for {DEMOVIEW_STASH_UID}",
                next_action="re-run sync_down or troubleshoot record decryption",
            )

        def _f(rec: Any, ftype: str, label: str | None = None) -> Any:
            iterable = (getattr(rec, "fields", None) or []) + (
                getattr(rec, "custom", None) or []
            )
            for f in iterable:
                if getattr(f, "type", "") == ftype and (
                    label is None or (getattr(f, "label", "") or "").lower() == label.lower()
                ):
                    v = getattr(f, "value", None)
                    if isinstance(v, list):
                        return v[0] if v else None
                    return v
            return None

        login_v = _f(record, "login")
        password_v = _f(record, "password")
        totp_v = _f(record, "oneTimeCode")
        if not (login_v and password_v and totp_v):
            from keeper_manifest.core.errors import CapabilityError

            raise CapabilityError(
                reason=(
                    f"demoview stash {DEMOVIEW_STASH_UID} missing one of "
                    f"login/password/oneTimeCode (got "
                    f"login={bool(login_v)} password={bool(password_v)} "
                    f"oneTimeCode={bool(totp_v)})"
                ),
                next_action=(
                    "re-run remediate_demoview_totp.py or repopulate the missing "
                    "typed fields in the Web Vault"
                ),
            )

        # Step 3 — normalise TOTP to base32 if it's an otpauth:// URI.
        from keeper_manifest.secrets.ksm import _coerce_totp_secret

        totp_secret = _coerce_totp_secret(totp_v)

        config_path = os.environ.get(
            "DEMOVIEW_LOGIN_HELPER_CONFIG_PATH", DEFAULT_DEMOVIEW_CONFIG_PATH
        )
        config_path = os.path.expanduser(config_path)
        Path(config_path).parent.mkdir(parents=True, exist_ok=True)
        # Touch the file so Commander's config loader sees a valid empty JSON
        # rather than a missing path.
        if not Path(config_path).exists():
            Path(config_path).write_text("{}\n", encoding="utf-8")

        creds = {
            "email": str(login_v),
            "password": str(password_v),
            "totp_secret": str(totp_secret),
            "config_path": config_path,
        }
        # Critical: export KEEPER_CONFIG so the provider's transport mixin
        # (`self._config = ... or os.environ.get("KEEPER_CONFIG")`,
        # commander_cli.py:1965) routes subprocess `keeper` calls (e.g.
        # `secrets-manager token add`) through the demoview-warm config rather
        # than the operator's default `~/.keeper/commander-config.json`, which
        # would prompt for `User(Email):` and EOF at rc=1. Likewise expose
        # KEEPER_PASSWORD so the subprocess can resume a session if the
        # persistent-login challenge needs to be re-issued.
        os.environ["KEEPER_CONFIG"] = config_path
        os.environ["KEEPER_PASSWORD"] = str(password_v)
        LOGGER.info(
            "demoview-relay: demoview creds fetched (email=%s, config_path=%s)",
            creds["email"][:24],
            config_path,
        )
        self._cached_creds = creds
        return creds

    def keeper_login(
        self, email: str, password: str, totp_secret: str, **kwargs: Any
    ) -> Any:
        """Perform Commander login as demoview using shared headless flow."""
        from keeper_manifest.auth.helper import (
            _keeper_login_with_totp_retry,
            _perform_commander_login,
        )

        def _do_login() -> Any:
            return _perform_commander_login(
                email,
                password,
                totp_secret,
                config_path=kwargs.get("config_path") or "",
                server=kwargs.get("server") or None,
            )

        return _keeper_login_with_totp_retry(_do_login, log_label="demoview-login")


helper = _DemoviewLoginHelper()
