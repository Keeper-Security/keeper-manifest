"""Commander client-side mapping for ``keeper-email.v1`` outbound email configs.

Wraps ``keepercommander.commands.email_commands`` (Commander 18.0.7):

* CREATE -> ``EmailConfigCreateCommand`` (``email-config create``)
* UPDATE -> delete-then-create (Commander exposes no in-place update verb)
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
) -> list[ApplyOutcome]:
    """Apply email-config changes via Commander command instances.

    ``create_command`` / ``delete_command`` are instantiated Commander command
    objects (``EmailConfigCreateCommand`` / ``EmailConfigDeleteCommand``);
    injecting them keeps this mappable under mock + unit tests.
    """
    from keeper_manifest.core.diff import ChangeKind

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
                _delete(params, delete_command, change, dry_run=dry_run),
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
) -> ApplyOutcome:
    from keeper_manifest.core.diff import ChangeKind

    name = change.title or ""
    create_kwargs = build_create_kwargs(
        {"name": name, **change.after},
        resolve_secret=resolve_secret,
        dry_run=dry_run,
    )
    action = "update" if change.kind is ChangeKind.UPDATE else "create"
    details: dict[str, Any] = {"commander_create_kwargs": create_kwargs}
    if change.kind is ChangeKind.UPDATE:
        details["replace"] = "delete-then-create (no in-place update verb)"
    if dry_run:
        details["dry_run"] = True
        return ApplyOutcome(
            uid_ref=change.uid_ref or "", keeper_uid="", action=action, details=details
        )
    if change.kind is ChangeKind.UPDATE:
        delete_command.execute(params, name=name, force=True)
    create_command.execute(params, **create_kwargs)
    return ApplyOutcome(uid_ref=change.uid_ref or "", keeper_uid="", action=action, details=details)


def _delete(
    params: Any,
    delete_command: Any,
    change: Change,
    *,
    dry_run: bool,
) -> ApplyOutcome:
    name = change.title or change.uid_ref or ""
    details: dict[str, Any] = {"commander_delete_name": name}
    if dry_run:
        details["dry_run"] = True
        return ApplyOutcome(
            uid_ref=change.uid_ref or "", keeper_uid="", action="delete", details=details
        )
    delete_command.execute(params, name=name, force=True)
    return ApplyOutcome(
        uid_ref=change.uid_ref or "", keeper_uid="", action="delete", details=details
    )


__all__ = ["apply_email_config_changes", "build_create_kwargs"]
