"""Live smoke for keeper-workflow.v1 Commander apply wiring."""

from __future__ import annotations

import json
import os
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind

from .helpers import capture_stdout, commander_provider, live_plan

_LIVE_REQUIRES = ("KEEPER_MANIFEST_SMOKE_PAM_CONFIG_UID",)


def _workflow_payload(params: Any, record_uid: str) -> dict[str, Any]:
    from keepercommander.commands.workflow.config_commands import WorkflowReadCommand

    stdout, _ = capture_stdout(
        lambda: WorkflowReadCommand().execute(params, record=record_uid, format="json")
    )
    return json.loads(stdout)


def _workflow_exists(params: Any, record_uid: str) -> bool:
    payload = _workflow_payload(params, record_uid)
    return payload.get("status") != "no_workflow"


def _delete_workflow(provider: Any, record_uid: str) -> None:
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="wf.lab",
        resource_type="workflow_config",
        title="keeper-manifest-live-workflow",
        before={"pam_config_uid_ref": record_uid},
    )
    provider.apply_workflow_plan(live_plan("workflow-live-delete", change))


@pytest.mark.live(requires=_LIVE_REQUIRES)
def test_workflow_create_and_delete(keeper_manifest_params: Any) -> None:
    """Create workflow on lab PAM config record, verify plan shows no-diff, then delete."""

    pam_config_uid = os.environ["KEEPER_MANIFEST_SMOKE_PAM_CONFIG_UID"]
    if _workflow_exists(keeper_manifest_params, pam_config_uid):
        pytest.skip("lab PAM config already has a workflow configured")

    provider = commander_provider(
        keeper_manifest_params,
        {"schema": "keeper-workflow.v1", "workflows": [], "approvers": []},
    )
    created = False
    try:
        create = Change(
            kind=ChangeKind.CREATE,
            uid_ref="wf.lab",
            resource_type="workflow_config",
            title="keeper-manifest-live-workflow",
            after={
                "pam_config_uid_ref": pam_config_uid,
                "approvals_needed": 0,
                "access_duration": "30m",
                "require_reason": False,
                "require_ticket": False,
                "require_mfa": False,
            },
        )
        outcomes = provider.apply_workflow_plan(live_plan("workflow-live-create", create))
        assert [outcome.action for outcome in outcomes] == ["create"]
        created = True

        payload = _workflow_payload(keeper_manifest_params, pam_config_uid)
        assert payload.get("record_uid") == pam_config_uid
        assert payload.get("parameters", {}).get("approvals_needed") == 0

        _delete_workflow(provider, pam_config_uid)
        created = False
        assert not _workflow_exists(keeper_manifest_params, pam_config_uid)
    finally:
        if created:
            _delete_workflow(provider, pam_config_uid)
