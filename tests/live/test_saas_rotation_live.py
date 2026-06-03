"""Live smoke for keeper-saas-rotation.v1 Commander apply wiring."""

from __future__ import annotations

import os
import re
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind

from .helpers import (
    capture_stdout,
    commander_provider,
    live_plan,
    remove_record_silent,
    unique_name,
)

_LIVE_REQUIRES = ("KEEPER_MANIFEST_SMOKE_PAM_CONFIG_UID", "KEEPER_MANIFEST_SMOKE_PAM_USER_UID")


def _gateway_context(params: Any, pam_config_uid: str) -> Any:
    from keepercommander.commands.discover import GatewayContext

    context = GatewayContext.from_configuration_uid(params, pam_config_uid)
    if context is None:
        pytest.skip("lab PAM config UID does not resolve to a gateway context")
    return context


def _shared_folder_uid(params: Any, context: Any) -> str:
    shared_folders = context.get_shared_folders(params)
    allowed = {row.get("uid") for row in shared_folders}
    requested = os.environ.get("KEEPER_MANIFEST_SMOKE_SHARED_FOLDER_UID")
    if requested:
        if requested not in allowed:
            pytest.skip(
                "KEEPER_MANIFEST_SMOKE_SHARED_FOLDER_UID is not shared with the lab gateway app"
            )
        return requested

    default_uid = getattr(context, "default_shared_folder_uid", None)
    if default_uid in allowed:
        return str(default_uid)
    if len(shared_folders) == 1 and shared_folders[0].get("uid"):
        return str(shared_folders[0]["uid"])
    pytest.skip("lab gateway has no unambiguous shared folder for SaaS config creation")


def _assert_user_is_safe_target(params: Any, context: Any, user_uid: str) -> None:
    from keepercommander.discovery_common.record_link import RecordLink

    record_link = RecordLink(record=context.configuration, params=params, fail_on_corrupt=False)
    acl = record_link.get_acl(user_uid, context.configuration_uid)
    if acl is None:
        pytest.skip("KEEPER_MANIFEST_SMOKE_PAM_USER_UID is not linked to the lab PAM config")
    rotation = getattr(acl, "rotation_settings", None)
    existing = getattr(rotation, "saas_record_uid_list", None)
    if existing:
        pytest.skip("KEEPER_MANIFEST_SMOKE_PAM_USER_UID already has a SaaS rotation target")


def _select_plugin(params: Any, context: Any) -> Any:
    from keepercommander.commands.pam_saas import get_plugins_map

    plugins = get_plugins_map(params, context)
    if not plugins:
        pytest.skip("lab gateway returned no SaaS plugins")

    requested = os.environ.get("KEEPER_MANIFEST_SMOKE_SAAS_PLUGIN")
    if requested:
        plugin = plugins.get(requested)
        if plugin is None:
            pytest.skip("KEEPER_MANIFEST_SMOKE_SAAS_PLUGIN is not available on the lab gateway")
        return plugin

    def rank(plugin: Any) -> tuple[bool, int, str]:
        required_without_defaults = sum(
            1
            for field in plugin.fields
            if field.required and getattr(field, "default_value", None) is None
        )
        return (not plugin.installed, required_without_defaults, plugin.name.casefold())

    return sorted(plugins.values(), key=rank)[0]


def _field_value(field: Any) -> str:
    if getattr(field, "default_value", None) is not None:
        return ""
    enum_values = getattr(field, "enum_values", None) or []
    if enum_values:
        return str(enum_values[0].value)
    field_type = str(getattr(field, "type", "") or "").lower()
    if field_type in {"int", "number"}:
        return "1"
    if field_type == "bool":
        return "false"
    return "keeper-manifest-smoke"


def _input_answers(plugin: Any, title: str) -> list[str]:
    answers: list[str] = []
    for required in (True, False):
        for field in plugin.fields:
            if bool(field.required) != required:
                continue
            answers.append(_field_value(field) if required else "")
    answers.append(title)
    return answers


def _created_config_uid(stdout: str) -> str:
    match = re.search(r"Created SaaS configuration record with UID of ([A-Za-z0-9_-]+)", stdout)
    assert match is not None
    return match.group(1)


def _remove_saas_target(provider: Any, user_uid: str) -> str:
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="saas.binding.lab",
        resource_type="saas_rotation_binding",
        title="keeper-manifest-live-saas-binding",
        before={"record_uid_ref": f"keeper-vault:records:{user_uid}"},
    )
    stdout, _ = capture_stdout(
        lambda: provider.apply_saas_rotation_plan(live_plan("saas-live-remove", change))
    )
    return stdout


@pytest.mark.live(requires=_LIVE_REQUIRES)
def test_saas_config_and_remove(
    keeper_manifest_params: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Configure a SaaS rotation target, verify, remove."""

    from keepercommander import api

    pam_config_uid = os.environ["KEEPER_MANIFEST_SMOKE_PAM_CONFIG_UID"]
    user_uid = os.environ["KEEPER_MANIFEST_SMOKE_PAM_USER_UID"]
    api.sync_down(keeper_manifest_params)
    context = _gateway_context(keeper_manifest_params, pam_config_uid)
    _assert_user_is_safe_target(keeper_manifest_params, context, user_uid)
    shared_folder_uid = _shared_folder_uid(keeper_manifest_params, context)
    plugin = _select_plugin(keeper_manifest_params, context)
    title = unique_name("keeper-manifest-live-saas-config")

    answers = iter(_input_answers(plugin, title))
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers, ""))

    provider = commander_provider(
        keeper_manifest_params,
        {"schema": "keeper-saas-rotation.v1", "rotations": [], "bindings": []},
    )
    config_uid: str | None = None
    configured = False
    try:
        create_config = Change(
            kind=ChangeKind.CREATE,
            uid_ref="saas.rotation.lab",
            resource_type="saas_rotation_config",
            title=title,
            after={
                "gateway": context.gateway_name,
                "configuration_uid": pam_config_uid,
                "shared_folder_uid": shared_folder_uid,
                "provider": plugin.name,
            },
        )
        config_stdout, outcomes = capture_stdout(
            lambda: provider.apply_saas_rotation_plan(live_plan("saas-live-config", create_config))
        )
        assert [outcome.action for outcome in outcomes] == ["create"]
        config_uid = _created_config_uid(config_stdout)
        api.sync_down(keeper_manifest_params)

        set_binding = Change(
            kind=ChangeKind.CREATE,
            uid_ref="saas.binding.lab",
            resource_type="saas_rotation_binding",
            title="keeper-manifest-live-saas-binding",
            after={
                "record_uid_ref": f"keeper-vault:records:{user_uid}",
                "config_record_uid": config_uid,
            },
        )
        set_stdout, outcomes = capture_stdout(
            lambda: provider.apply_saas_rotation_plan(live_plan("saas-live-set", set_binding))
        )
        assert [outcome.action for outcome in outcomes] == ["create"]
        assert "rotation for the user record" in set_stdout
        configured = True

        remove_stdout = _remove_saas_target(provider, user_uid)
        configured = False
        assert "Removing SaaS service rotation" in remove_stdout
    finally:
        if configured:
            _remove_saas_target(provider, user_uid)
        remove_record_silent(keeper_manifest_params, config_uid)
