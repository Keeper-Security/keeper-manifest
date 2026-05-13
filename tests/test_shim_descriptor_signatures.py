"""Verify shim descriptor command parameters match actual Click commands."""

from __future__ import annotations

import importlib

import click
import pytest

from keeper_manifest.shim._descriptor import VERB_DESCRIPTORS


def _get_click_command(verb_name: str) -> click.Command:
    verb_to_module_attr = {
        "adopt": ("keeper_manifest.cli.cmd_import_from_keepercmd", "import_from_keepercmd_cmd"),
        "plan": ("keeper_manifest.cli.main", "plan"),
        "apply": ("keeper_manifest.cli.main", "apply"),
        "diff": ("keeper_manifest.cli.main", "diff"),
        "report": ("keeper_manifest.cli.main", "report_cli"),
        "verify": ("keeper_manifest.cli.cmd_verify", "verify_cmd"),
        "audit_explain": ("keeper_manifest.cli.cmd_audit", "audit_explain_cmd"),
    }
    module_name, attr = verb_to_module_attr[verb_name]
    command = getattr(importlib.import_module(module_name), attr)
    assert isinstance(command, click.Command)
    return command


@pytest.mark.parametrize("verb", sorted(VERB_DESCRIPTORS))
def test_descriptor_click_params_match_command(verb: str) -> None:
    descriptor_params = VERB_DESCRIPTORS[verb]["click_params"]
    click_params = [param.name for param in _get_click_command(verb).params]

    assert descriptor_params == click_params
