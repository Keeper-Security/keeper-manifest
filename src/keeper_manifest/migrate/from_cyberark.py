"""CyberArk PAM resource hydration bridge delegating to Commander ``pam project cyberark-import`` (KC-1246 / MM-18).

Instead of maintaining separate CyberArk mapping logic in ``keeper-manifest``,
this module delegates PAM resource and user hydration directly to Commander
18.1.9's native :class:`keepercommander.commands.pam_import.cyberark_import.CyberArkPAMImportCommand`.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib
import json
import logging
import os
import tempfile
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlsplit

import click
import yaml

from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.boundaries.net import _is_localhost, require_safe_url
from keeper_manifest.core.boundaries.output import emit_terminal
from keeper_manifest.core.errors import CapabilityError, ManifestError
from keeper_manifest.core.path_guard import atomic_write_text
from keeper_manifest.core.redact import redact_command_output
from keeper_manifest.core.schema import validate_manifest
from keeper_manifest.migrate.output import (
    reject_symlink_path,
    scrub_migration_payload,
    scrub_migration_text,
)

_CYBERARK_CMD_MODULE = "keepercommander.commands.pam_import.cyberark_import"
_CYBERARK_CMD_CLASS = "CyberArkPAMImportCommand"


def supports_pam_project_cyberark_import() -> bool:
    """Lazily query Commander CyberArk import capability without eager provider load."""
    from keeper_manifest.providers.commander_version import (
        supports_pam_project_cyberark_import as _supports_pam_project_cyberark_import,
    )

    return _supports_pam_project_cyberark_import()


def build_cyberark_import_kwargs(
    *,
    server: str,
    username: str | None = None,
    password: str | None = None,
    api_key: str | None = None,
    auth_method: str | None = None,
    config: str | None = None,
    gateway: str | None = None,
    folder_mode: str = "safe",
    shared_folder: str | None = None,
    safe_filter: str | None = None,
    platform_filter: str | None = None,
    resources_only: bool = False,
    users_only: bool = False,
    skip_machines: bool = False,
    skip_databases: bool = False,
    skip_directories: bool = False,
    include_disabled: bool = False,
    dry_run: bool = False,
    verbose: bool = False,
    verify_ssl: bool = True,
    timeout: int = 30,
    concurrency: int | None = None,
) -> dict[str, Any]:
    """Construct exact keyword arguments for ``CyberArkPAMImportCommand.execute``."""
    url_to_check = server if "://" in server else "https://" + server
    parsed_cyb = urlparse(url_to_check)
    is_loopback_cyb = _is_localhost(parsed_cyb.hostname or "")
    validated = require_safe_url(
        url_to_check,
        context="CyberArk server",
        allow_http=is_loopback_cyb,
        allow_localhost=True,
        allow_private_targets=True,
    )
    parsed = urlsplit(validated)
    if parsed.scheme != "https" or parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError("CyberArk server requires a bare host or HTTPS origin URL")
    aliases = {"single": "flat", "per_safe": "safe"}
    mode = aliases.get(folder_mode, folder_mode)
    unsupported = []
    for name, selected in (
        ("shared_folder", shared_folder),
        ("users_only", users_only),
        ("skip_machines", skip_machines),
        ("skip_databases", skip_databases),
        ("skip_directories", skip_directories),
        ("platform_filter", platform_filter),
        ("api_key", api_key),
        ("include_disabled", include_disabled),
        ("verbose", verbose),
    ):
        if selected:
            unsupported.append(name)
    if mode not in {"safe", "ksm", "exact", "flat"}:
        unsupported.append("folder_mode")
    if concurrency is not None:
        unsupported.append("concurrency")
    if unsupported:
        raise ValueError(
            "pinned native CyberArk importer does not support: " + ", ".join(unsupported)
        )
    if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
        raise ValueError("CyberArk timeout must be a positive integer")
    if auth_method and auth_method.casefold() not in {
        "cyberark",
        "ldap",
        "radius",
        "windows",
        "service",
        "interactive",
    }:
        raise ValueError("unsupported CyberArk authentication method")
    kwargs: dict[str, Any] = {
        "server": parsed.netloc,
        "folder_mode": mode,
        "dry_run": dry_run,
        "no_verify_ssl": not verify_ssl,
        "yes": True,
    }
    if resources_only:
        kwargs["skip_users"] = True
    for key, value in (
        ("config", config),
        ("gateway", gateway),
        ("safes", safe_filter),
        ("username", username),
        ("password", password),
        ("auth_method", auth_method),
    ):
        if value is not None:
            kwargs[key] = value
    kwargs["timeout"] = timeout
    return kwargs


@contextlib.contextmanager
def protected_native_execution(environment: Mapping[str, str] | None = None) -> Iterator[None]:
    """Suppress native diagnostics and restore all transient credential state."""
    prefixes = ("KEEPER_CYBERARK_", "_CYBERARK_", "CYBERARK_")
    before = {key: value for key, value in os.environ.items() if key.startswith(prefixes)}
    previous_disable = logging.root.manager.disable
    try:
        with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as sink:
            with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                logging.disable(logging.CRITICAL)
                os.environ.update(environment or {})
                yield
    except CapabilityError:
        raise
    except (Exception, SystemExit) as exc:
        live_env = {k: v for k, v in os.environ.items() if k.startswith(prefixes)}
        env_secrets = [
            str(val)
            for key, val in {**before, **(environment or {}), **live_env}.items()
            if val
            and any(
                tok in key.lower() for tok in ("password", "secret", "token", "key", "passphrase")
            )
        ]
        clean_msg = redact_command_output(None, str(exc), extra_secrets=env_secrets).strip()
        if clean_msg:
            reason = (
                f"native importer failed ({type(exc).__name__}): "
                f"{clean_msg}; no secret diagnostics retained"
            )
        else:
            reason = (
                f"native importer failed ({type(exc).__name__}); no secret diagnostics retained"
            )
        raise CapabilityError(reason=reason) from exc
    finally:
        logging.disable(previous_disable)
        for key in list(os.environ):
            if key.startswith(prefixes) and key not in before:
                os.environ.pop(key, None)
        os.environ.update(before)


def _credential_environment(kwargs: dict[str, Any]) -> dict[str, str]:
    username = kwargs.pop("username", None)
    password = kwargs.pop("password", None)
    method = kwargs.pop("auth_method", None)
    timeout = kwargs.pop("timeout", 30)
    if kwargs.pop("api_key", None):
        raise ValueError("unsupported CyberArk API-key authentication in pinned native importer")
    canonical_pair = (
        os.environ.get("KEEPER_CYBERARK_USERNAME"),
        os.environ.get("KEEPER_CYBERARK_PASSWORD"),
    )
    legacy_pair = (os.environ.get("_CYBERARK_USERNAME"), os.environ.get("_CYBERARK_PASSWORD"))
    if username is None and password is None:
        pair = canonical_pair if any(canonical_pair) else legacy_pair
        if not all(pair):
            raise ValueError(
                "native CyberArk credentials require one complete account pair; refusing partial ambient sources"
            )
        username, password = pair
    elif username is not None and password is None:
        matching_pair = next(
            (pair for pair in (canonical_pair, legacy_pair) if pair[0] == username and all(pair)),
            None,
        )
        if matching_pair is None:
            raise ValueError(
                "explicit CyberArk username requires its own password; refusing another account's ambient credential"
            )
        username, password = matching_pair
    elif username is None:
        raise ValueError(
            "explicit CyberArk password requires its own username; refusing ambient username"
        )
    if not username or not password:
        raise ValueError(
            "native CyberArk execution requires an explicit complete username/password account pair"
        )
    environment = {
        "KEEPER_CYBERARK_USERNAME": str(username),
        "KEEPER_CYBERARK_PASSWORD": str(password),
        "KEEPER_CYBERARK_TIMEOUT": str(timeout),
    }
    method = str(method or "").casefold()
    if method in {"cyberark", "ldap", "radius", "windows"}:
        environment["KEEPER_CYBERARK_LOGON_TYPE"] = {
            "cyberark": "Cyberark",
            "ldap": "LDAP",
            "radius": "RADIUS",
            "windows": "Windows",
        }[method]
    elif method:
        environment["KEEPER_CYBERARK_AUTH_METHOD"] = method
    elif not (
        os.environ.get("KEEPER_CYBERARK_LOGON_TYPE") or os.environ.get("_CYBERARK_LOGON_TYPE")
    ):
        environment["KEEPER_CYBERARK_LOGON_TYPE"] = "Cyberark"
    if not kwargs.get("no_verify_ssl") and not (
        os.environ.get("KEEPER_CYBERARK_CA_BUNDLE") or os.environ.get("_CYBERARK_CA_BUNDLE")
    ):
        import certifi

        # Commander otherwise silently disables verification for on-prem PVWA.
        environment["KEEPER_CYBERARK_CA_BUNDLE"] = certifi.where()
    return environment


def _validate_config_target(params: Any, uid: str) -> None:
    from keeper_manifest.providers._commander_facade import commander_attr, keeper_vault_module

    vault = keeper_vault_module()
    PamConfigurationEditMixin = commander_attr(
        "keepercommander.commands.discoveryrotation", "PamConfigurationEditMixin"
    )

    record = vault.KeeperRecord.load(params, uid)
    if (
        record is None
        or record.record_uid != uid
        or record.version != 6
        or record.record_type not in PamConfigurationEditMixin.PAM_CONFIG_RECORD_TYPES
    ):
        raise ValueError("CyberArk execution requires an accessible existing PAM configuration UID")


def delegate_cyberark_pam_import(params: Any, **kwargs: Any) -> dict[str, Any]:
    """Execute only genuine pinned-native options; never retain native output."""
    native_kwargs = dict(kwargs)
    environment = _credential_environment(native_kwargs)
    allowed = {
        "server",
        "folder_mode",
        "dry_run",
        "no_verify_ssl",
        "yes",
        "skip_users",
        "config",
        "gateway",
        "safes",
    }
    if set(native_kwargs) - allowed:
        raise ValueError("unsupported pinned native CyberArk options")
    config = str(native_kwargs.get("config") or "")
    if not native_kwargs.get("dry_run") and not config:
        raise ValueError("live CyberArk import requires an explicit existing --config UID")
    from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
        _ensure_vault_session_synced,
        _is_live_commander_params,
    )

    with protected_native_execution(environment):
        if _is_live_commander_params(params) and not bool(getattr(params, "record_cache", None)):
            _ensure_vault_session_synced(params)
        if config:
            _validate_config_target(params, config)
        mod = importlib.import_module(_CYBERARK_CMD_MODULE)
        getattr(mod, _CYBERARK_CMD_CLASS)().execute(params, **native_kwargs)
        if config:
            _validate_config_target(params, config)
    return {
        "delegated_to": f"{_CYBERARK_CMD_MODULE}.{_CYBERARK_CMD_CLASS}",
        "supported": supports_pam_project_cyberark_import(),
        "server": native_kwargs.get("server"),
        "config": config or None,
        "gateway": native_kwargs.get("gateway"),
        "folder_mode": native_kwargs.get("folder_mode"),
        "dry_run": bool(native_kwargs.get("dry_run")),
        "executed": True,
        "result": None,
        "target_identity_validated": bool(config),
        "imported_count_verified": False,
    }


def convert_cyberark_export(payload: Any, *, name: str) -> dict[str, Any]:
    """Convert exported account data losslessly into typed vault records."""
    from keeper_manifest.core.schema import validate_manifest

    rows = payload.get("value", payload.get("accounts")) if isinstance(payload, dict) else payload
    if not isinstance(rows, list) or not rows:
        raise click.ClickException("CyberArk export must contain a nonempty accounts/value list")
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            raise click.ClickException("CyberArk export contains a malformed account")
        if any(row.get(key) for key in ("attachments", "files", "documents")):
            raise click.ClickException(
                "CyberArk attachments require a separate supported file migration"
            )
        identity = str(row.get("id") or "")
        if not identity or identity in seen:
            raise click.ClickException("CyberArk account IDs must be present and unique")
        seen.add(identity)
        fields: list[dict[str, Any]] = [
            {"type": "login", "value": [str(row.get("userName") or "")]}
        ]
        if row.get("address"):
            fields.append({"type": "host", "value": [{"hostName": str(row["address"])}]})
        if "password" in row:
            if not isinstance(row["password"], str):
                raise click.ClickException("CyberArk account password must be text")
            fields.append({"type": "password", "value": [row["password"]]})
        records.append(
            {
                "uid_ref": "cyberark." + hashlib.sha256(identity.encode()).hexdigest()[:24],
                "type": "login",
                "title": str(row.get("name") or identity),
                "fields": fields,
                "custom": [
                    {
                        "type": "multiline",
                        "label": "cyberark_export_metadata",
                        "value": [json.dumps(row, sort_keys=True)],
                    }
                ],
            }
        )
    document = {"schema": "keeper-vault.v1", "records": records}
    validate_manifest(document)
    return document


def build_cyberark_pam_manifest_stub(
    *,
    name: str,
    server: str,
    config_uid: str | None = None,
    gateway_uid: str | None = None,
    shared_folder_uid: str | None = None,
) -> dict[str, Any]:
    """Emit a companion ``pam-environment.v1`` manifest referencing the CyberArk import target."""
    pam_cfg: dict[str, Any] = {
        "uid_ref": f"pam.cfg.{name}",
        "title": f"CyberArk Imported PAM Configuration ({server})",
        "environment": "local",
    }
    if config_uid:
        pam_cfg["mode"] = "reference_existing"
        pam_cfg["keeper_uid"] = config_uid
    elif gateway_uid:
        pam_cfg["gateway_uid_ref"] = gateway_uid

    stub: dict[str, Any] = {
        "schema": "pam-environment.v1",
        "version": "1",
        "name": name,
        "pam_configurations": [pam_cfg],
    }
    if gateway_uid and config_uid:
        stub["gateways"] = [
            {
                "uid_ref": gateway_uid,
                "name": gateway_uid,
                "mode": "reference_existing",
            }
        ]
    if shared_folder_uid:
        stub["shared_folders"] = {
            "resources": {
                "uid_ref": shared_folder_uid,
            }
        }
    return stub


@click.command("from-cyberark")
@click.option(
    "--server",
    required=True,
    help="CyberArk PVWA hostname or URL (delegated to `pam project cyberark-import`).",
)
@click.option("--username", "-u", default=None, help="CyberArk PVWA username.")
@click.option(
    "--password-env",
    default="CYBERARK_PASSWORD",
    show_default=True,
    help="Environment variable containing CyberArk password.",
)
@click.option(
    "--api-key-env",
    default="CYBERARK_API_KEY",
    show_default=True,
    help="Environment variable containing CyberArk API key.",
)
@click.option(
    "--auth-method",
    type=click.Choice(["cyberark", "ldap", "radius", "windows", "service", "interactive"]),
    default=None,
)
@click.option(
    "--config",
    "config_uid",
    default=None,
    help="Existing PAM Configuration UID; required for live execution.",
)
@click.option("--gateway", "gateway_uid", default=None, help="PAM Gateway UID or name.")
@click.option(
    "--folder-mode",
    type=click.Choice(["safe", "ksm", "exact", "flat", "single", "per_safe"]),
    default="safe",
    show_default=True,
)
@click.option("--shared-folder", default=None, help="Target Shared Folder UID or name.")
@click.option("--safe-filter", default=None, help="Wildcard filter for CyberArk Safes.")
@click.option("--platform-filter", default=None, help="Wildcard filter for CyberArk Platforms.")
@click.option("--resources-only", is_flag=True, default=False)
@click.option("--users-only", is_flag=True, default=False)
@click.option("--skip-machines", is_flag=True, default=False)
@click.option("--skip-databases", is_flag=True, default=False)
@click.option("--skip-directories", is_flag=True, default=False)
@click.option("--include-disabled", is_flag=True, default=False)
@click.option(
    "--dry-run", is_flag=True, default=False, help="Preview CyberArk import without writing."
)
@click.option(
    "--execute-live",
    is_flag=True,
    default=False,
    help="Execute `pam project cyberark-import` immediately via active Commander session.",
)
@click.option(
    "--output",
    "-o",
    "output_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Optional path to write companion pam-environment.v1 YAML.",
)
@click.option("--json", "emit_json", is_flag=True, default=False)
def from_cyberark_cmd(
    server: str,
    username: str | None,
    password_env: str,
    api_key_env: str,
    auth_method: str | None,
    config_uid: str | None,
    gateway_uid: str | None,
    folder_mode: str,
    shared_folder: str | None,
    safe_filter: str | None,
    platform_filter: str | None,
    resources_only: bool,
    users_only: bool,
    skip_machines: bool,
    skip_databases: bool,
    skip_directories: bool,
    include_disabled: bool,
    dry_run: bool,
    execute_live: bool,
    output_path: Path | None,
    emit_json: bool,
) -> None:
    """Delegate CyberArk PAM import to Commander's native ``pam project cyberark-import`` (MM-18)."""
    if execute_live and not dry_run and not config_uid:
        raise click.UsageError(
            "live CyberArk import requires --config with an existing PAM configuration UID"
        )
    from keeper_manifest.core.credential_refs import read_allowed_env_var  # noqa: PLC0415

    try:
        password = (
            read_allowed_env_var(password_env, label="password_env") if execute_live else None
        )
        api_key = read_allowed_env_var(api_key_env, label="api_key_env") if execute_live else None
    except CapabilityError as exc:
        raise click.UsageError(scrub_migration_text(exc.reason)) from None
    try:
        kwargs = build_cyberark_import_kwargs(
            server=server,
            username=username,
            password=password,
            api_key=api_key,
            auth_method=auth_method,
            config=config_uid,
            gateway=gateway_uid,
            folder_mode=folder_mode,
            shared_folder=shared_folder,
            safe_filter=safe_filter,
            platform_filter=platform_filter,
            resources_only=resources_only,
            users_only=users_only,
            skip_machines=skip_machines,
            skip_databases=skip_databases,
            skip_directories=skip_directories,
            include_disabled=include_disabled,
            dry_run=dry_run,
        )
    except ValueError as exc:
        raise click.UsageError(
            scrub_migration_text(str(exc), extra_secrets=[password, api_key])
        ) from None
    stub = build_cyberark_pam_manifest_stub(
        name="cyberark-pam-import",
        server=server,
        config_uid=config_uid,
        gateway_uid=gateway_uid,
        shared_folder_uid=shared_folder,
    )
    try:
        validate_manifest(stub)
    except (ManifestError, ValueError) as exc:
        raise click.ClickException(
            scrub_migration_text(str(exc), extra_secrets=[password, api_key])
        ) from None

    delegated_summary: dict[str, Any] = {
        "delegated_command": "pam project cyberark-import",
        "commander_supported": supports_pam_project_cyberark_import(),
        "server": server,
        "folder_mode": folder_mode,
        "dry_run": dry_run,
        "executed": execute_live,
        "mode": "native_execution" if execute_live else "metadata_only_preview",
        "manifest_stub": stub,
    }
    if execute_live:
        from keeper_manifest.providers.commander_cli import CommanderCliProvider  # noqa: PLC0415

        try:
            with protected_native_execution():
                provider = CommanderCliProvider()
                params = provider._get_keeper_params()
                delegated_summary["execution"] = delegate_cyberark_pam_import(params, **kwargs)
        except (CapabilityError, ValueError) as exc:
            clean_msg = scrub_migration_text(
                redact_command_output(
                    None,
                    str(exc),
                    extra_secrets=[password, api_key],
                ),
                extra_secrets=[password, api_key],
            )
            raise click.ClickException(clean_msg) from None

    if output_path is not None:
        try:
            reject_symlink_path(output_path)
            atomic_write_text(
                output_path,
                yaml.safe_dump(stub, sort_keys=False),
                mode=0o600,
            )
        except (ManifestError, ValueError, OSError) as exc:
            raise click.ClickException(
                scrub_migration_text(str(exc), extra_secrets=[password, api_key])
            ) from None

    if emit_json:
        scrubbed_summary = scrub_migration_payload(
            delegated_summary,
            extra_secrets=[password, api_key],
        )
        km_output.emit_json(
            scrubbed_summary,
            default=str,
            extra_secrets=[password, api_key],
        )
        return

    emit_terminal(
        f"{'Invoked' if execute_live else 'Prepared preview for'} CyberArk PAM import for {server} via Commander `pam project cyberark-import` "
        f"(supported={delegated_summary['commander_supported']}, dry_run={dry_run})."
    )


__all__ = [
    "build_cyberark_import_kwargs",
    "build_cyberark_pam_manifest_stub",
    "delegate_cyberark_pam_import",
    "from_cyberark_cmd",
]
