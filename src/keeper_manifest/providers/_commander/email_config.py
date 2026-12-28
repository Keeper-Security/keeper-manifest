"""Commander client-side mapping for ``keeper-email.v1`` outbound email configs.

Wraps ``keepercommander.commands.email_commands`` (Commander 18.0.7):

* CREATE -> ``EmailConfigCreateCommand`` (``email-config create``)
* UPDATE -> verified native typed-record update preserving record UID
* DELETE -> ``EmailConfigDeleteCommand`` (``email-config delete --force``)

Secrets are supplied as vault record refs in the manifest and resolved here via
an injected ``resolve_secret`` callable, so plaintext credentials never live in
the manifest. The live readback path (``email-config list``) prints to stdout
rather than returning data, so it is honestly capability-guarded below.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.redact import extract_structured_secrets, redact_command_output
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_vault_session_synced,
    _is_live_commander_params,
)

if TYPE_CHECKING:
    from keeper_manifest.core.diff import Change

# Maps a manifest provider to the create-command kwarg carrying its primary
# secret (resolved from ``secret_ref``).
_SECRET_KWARG_BY_PROVIDER: dict[str, str] = {
    "smtp": "smtp_password",
    "ses": "aws_secret_key",
    "sendgrid": "sendgrid_api_key",
    "gmail-oauth": "oauth_client_secret",
    "microsoft-oauth": "oauth_client_secret",
}

# Manifest payload keys passed through verbatim to ``email-config create``.
_PASSTHROUGH_KEYS: tuple[str, ...] = (
    "name",
    "provider",
    "from_address",
    "from_name",
    "folder",
    "smtp_host",
    "smtp_port",
    "smtp_username",
    "smtp_use_tls",
    "smtp_use_ssl",
    "aws_region",
    "aws_access_key",
    "oauth_client_id",
    "oauth_tenant_id",
)

ResolveSecret = Callable[[str], str]


def build_create_kwargs(
    payload: dict[str, Any],
    *,
    resolve_secret: ResolveSecret | None,
    dry_run: bool,
) -> dict[str, Any]:
    """Translate a desired email-config payload into create-command kwargs.

    In ``dry_run`` mode the ``secret_ref`` is left unresolved and surfaced as a
    redacted placeholder so the planned argv can be inspected without touching
    the vault.
    """
    kwargs: dict[str, Any] = {key: payload[key] for key in _PASSTHROUGH_KEYS if key in payload}
    provider = str(payload.get("provider") or "")
    secret_ref = payload.get("secret_ref")
    if secret_ref:
        secret_kwarg = _SECRET_KWARG_BY_PROVIDER.get(provider)
        if secret_kwarg is None:
            raise CapabilityError(
                reason=f"unknown email provider {provider!r}; cannot map secret_ref",
                resource_type="email_config",
                next_action="use one of smtp/ses/sendgrid/gmail-oauth/microsoft-oauth",
            )
        if dry_run:
            kwargs[secret_kwarg] = "***secret_ref***"
        else:
            if resolve_secret is None:
                raise CapabilityError(
                    reason="secret_ref present but no resolve_secret callable supplied",
                    resource_type="email_config",
                    next_action="pass resolve_secret to apply_email_config_changes",
                )
            kwargs[secret_kwarg] = resolve_secret(str(secret_ref))
    return kwargs


def apply_email_config_changes(
    params: Any,
    changes: list[Change],
    *,
    create_command: Any,
    delete_command: Any,
    resolve_secret: ResolveSecret | None = None,
    dry_run: bool = False,
    update_config: Callable[[Any, Any, dict[str, Any]], str] | None = None,
    record_created: Callable[[Any, Any, dict[str, Any]], str] | None = None,
    delete_config: Callable[[Any, Any], str] | None = None,
) -> list[ApplyOutcome]:
    """Apply email-config changes via Commander command instances.

    ``create_command`` / ``delete_command`` are instantiated Commander command
    objects (``EmailConfigCreateCommand`` / ``EmailConfigDeleteCommand``);
    injecting them keeps this mappable under mock + unit tests.
    """
    from keeper_manifest.core.diff import ChangeKind

    if (
        not dry_run
        and _is_live_commander_params(params)
        and not bool(getattr(params, "record_cache", None))
    ):
        _ensure_vault_session_synced(params)

    outcomes: list[ApplyOutcome] = []
    for change in changes:
        if change.kind in (ChangeKind.NOOP, ChangeKind.SKIP):
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid="",
                    action="noop",
                    details={"reason": change.reason or "no drift"},
                )
            )
            continue

        if change.kind is ChangeKind.DELETE:
            outcomes.append(
                _delete(
                    params, delete_command, change, dry_run=dry_run, delete_config=delete_config
                ),
            )
            continue

        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            outcomes.append(
                _create_or_replace(
                    params,
                    create_command,
                    delete_command,
                    change,
                    resolve_secret=resolve_secret,
                    dry_run=dry_run,
                    update_config=update_config,
                    record_created=record_created,
                )
            )
            continue

        outcomes.append(
            ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid="",
                action="noop",
                details={"reason": change.reason or "unhandled change kind"},
            )
        )
    return outcomes


def _create_or_replace(
    params: Any,
    create_command: Any,
    delete_command: Any,
    change: Change,
    *,
    resolve_secret: ResolveSecret | None,
    dry_run: bool,
    update_config: Callable[[Any, Any, dict[str, Any]], str] | None = None,
    record_created: Callable[[Any, Any, dict[str, Any]], str] | None = None,
) -> ApplyOutcome:
    from keeper_manifest.core.diff import ChangeKind

    name = change.title or ""
    payload = {**(change.before or {}), **(change.after or {}), "name": name}
    from pydantic import ValidationError

    from keeper_manifest.core.domains.integrations.models_email import OutboundEmailConfig

    try:
        OutboundEmailConfig.model_validate(
            {
                "uid_ref": change.uid_ref or name,
                **{
                    key: value
                    for key, value in payload.items()
                    if key in OutboundEmailConfig.model_fields
                },
            }
        )
    except ValidationError as exc:
        raise CapabilityError(
            reason="email replacement configuration is incomplete or invalid",
            resource_type="email_config",
            next_action="supply the complete provider configuration before replacement",
        ) from exc
    if change.kind is ChangeKind.UPDATE and not dry_run and update_config is None:
        raise CapabilityError(
            reason="verified in-place email update is unavailable",
            resource_type="email_config",
            next_action="use a provider with native typed-record update and readback",
        )
    create_kwargs = build_create_kwargs(
        payload,
        resolve_secret=resolve_secret,
        dry_run=dry_run,
    )
    action = "update" if change.kind is ChangeKind.UPDATE else "create"
    details: dict[str, Any] = {
        "commander_create_kwargs": build_create_kwargs(payload, resolve_secret=None, dry_run=True)
    }
    if change.kind is ChangeKind.UPDATE:
        details["update"] = "in-place typed record"
    if dry_run:
        details["dry_run"] = True
        return ApplyOutcome(
            uid_ref=change.uid_ref or "", keeper_uid="", action=action, details=details
        )
    keeper_uid = ""
    known_secrets = extract_structured_secrets((payload, create_kwargs))
    try:
        if change.kind is ChangeKind.UPDATE:
            assert update_config is not None
            keeper_uid = update_config(params, change, create_kwargs)
        else:
            create_command.execute(params, **create_kwargs)
            if record_created is not None:
                keeper_uid = record_created(params, change, create_kwargs)
    except CapabilityError:
        raise
    except Exception as exc:  # noqa: BLE001
        clean_exc = redact_command_output(None, str(exc), extra_secrets=known_secrets)
        raise CapabilityError(
            reason=f"email-config {action} failed: {type(exc).__name__}: {clean_exc}",
            uid_ref=change.uid_ref,
            resource_type="email_config",
            next_action="verify Commander email-config permissions and configuration",
        ) from exc
    return ApplyOutcome(
        uid_ref=change.uid_ref or "", keeper_uid=keeper_uid, action=action, details=details
    )


def _delete(
    params: Any,
    delete_command: Any,
    change: Change,
    *,
    dry_run: bool,
    delete_config: Callable[[Any, Any], str] | None = None,
) -> ApplyOutcome:
    if not change.keeper_uid or (not dry_run and delete_config is None):
        raise CapabilityError(
            reason="email deletion requires a verified UID-bound native writer",
            resource_type="email_config",
            next_action="rediscover current-manifest ownership before deleting",
        )
    if dry_run:
        return ApplyOutcome(
            uid_ref=change.uid_ref or "",
            keeper_uid=change.keeper_uid,
            action="delete",
            details={"dry_run": True},
        )
    assert delete_config is not None
    try:
        uid = delete_config(params, change)
    except CapabilityError:
        raise
    except Exception as exc:  # noqa: BLE001
        clean_exc = redact_command_output(
            None,
            str(exc),
            extra_secrets=extract_structured_secrets((change.before, change.after)),
        )
        raise CapabilityError(
            reason=f"email-config delete failed: {type(exc).__name__}: {clean_exc}",
            uid_ref=change.uid_ref,
            resource_type="email_config",
            next_action="verify Commander email-config permissions and record ownership",
        ) from exc
    return ApplyOutcome(uid_ref=change.uid_ref or "", keeper_uid=uid, action="delete", details={})


__all__ = ["apply_email_config_changes", "build_create_kwargs"]
