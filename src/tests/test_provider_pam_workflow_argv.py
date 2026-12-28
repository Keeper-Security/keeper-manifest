"""Targeted tests for PAM workflow Commander argv construction."""

from __future__ import annotations

import pytest

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.providers.pam_workflow_argv import build_pam_workflow_apply_argvs


def test_pam_workflow_create_builds_full_argv_and_resolves_approvers() -> None:
    manifest = {
        "resources": [
            {
                "uid_ref": "machine.1",
                "type": "pamMachine",
                "users": [
                    {
                        "uid_ref": "user.nested",
                        "type": "pamUser",
                        "login": "nested@example.com",
                    }
                ],
            }
        ],
        "users": [
            {
                "uid_ref": "user.top",
                "type": "pamUser",
                "title": "top@example.com",
            }
        ],
    }
    resource = {
        "type": "pamMachine",
        "workflow_settings": {
            "approvals_needed": 2,
            "checkout_needed": True,
            "start_access_on_approval": True,
            "require_reason": True,
            "require_ticket": True,
            "require_mfa": True,
            "access_length": 45,
            "allowed_days": ["Mon", "Wed", "Bad"],
            "allowed_from_time": "09:00",
            "allowed_to_time": "17:30",
            "approver_uid_refs": ["user.nested", "user.top"],
        },
    }

    argvs = build_pam_workflow_apply_argvs(
        "REC_UID",
        resource,
        change_kind=ChangeKind.CREATE,
        manifest=manifest,
    )

    assert argvs == [
        [
            "pam",
            "workflow",
            "create",
            "REC_UID",
            "-n",
            "2",
            "-co",
            "-sa",
            "-rr",
            "-rt",
            "-rm",
            "-d",
            "45m",
            "--allowed-days",
            "mon,wed",
            "--time-range",
            "09:00-17:30",
            "-u",
            "nested@example.com",
            "-u",
            "top@example.com",
        ]
    ]
    with pytest.raises(ValueError, match="allowed_timezone"):
        build_pam_workflow_apply_argvs(
            "REC_UID",
            {
                **resource,
                "workflow_settings": {**resource["workflow_settings"], "allowed_timezone": "UTC"},
            },
            change_kind=ChangeKind.CREATE,
            manifest=manifest,
        )


def test_pam_workflow_update_builds_bool_and_schedule_flags() -> None:
    resource = {
        "type": "pamDatabase",
        "workflow_settings": {
            "approvals_needed": "3",
            "checkout_needed": "no",
            "start_access_on_approval": "yes",
            "require_reason": "off",
            "require_ticket": "on",
            "require_mfa": "0",
            "access_length": "30",
            "allowed_days": ["Fri", None, "Bogus", "Sun"],
            "allowed_from_time": " 08:15 ",
            "allowed_to_time": " 18:45 ",
        },
    }

    argvs = build_pam_workflow_apply_argvs(
        "REC_UID",
        resource,
        change_kind=ChangeKind.UPDATE,
    )

    assert argvs == [
        [
            "pam",
            "workflow",
            "update",
            "REC_UID",
            "-n",
            "3",
            "-co",
            "false",
            "-sa",
            "true",
            "-rr",
            "false",
            "-rt",
            "true",
            "-rm",
            "false",
            "-d",
            "30m",
            "--allowed-days",
            "fri,sun",
            "--time-range",
            "08:15-18:45",
        ]
    ]
    with pytest.raises(ValueError, match="allowed_timezone"):
        build_pam_workflow_apply_argvs(
            "REC_UID",
            {
                **resource,
                "workflow_settings": {
                    **resource["workflow_settings"],
                    "allowed_timezone": " Europe/London ",
                },
            },
            change_kind=ChangeKind.UPDATE,
        )


@pytest.mark.parametrize(
    ("resource", "kind"),
    [
        ({}, ChangeKind.CREATE),
        ({"type": "pamUser", "workflow_settings": {"require_mfa": True}}, ChangeKind.CREATE),
        ({"type": "pamMachine", "workflow_settings": {}}, ChangeKind.CREATE),
        (
            {"type": "pamMachine", "workflow_settings": {"access_length": 0}},
            ChangeKind.UPDATE,
        ),
        (
            {"type": "pamMachine", "workflow_settings": {"require_mfa": True}},
            ChangeKind.DELETE,
        ),
    ],
)
def test_pam_workflow_returns_empty_when_no_commander_work(
    resource: dict[str, object],
    kind: ChangeKind,
) -> None:
    assert build_pam_workflow_apply_argvs("REC_UID", resource, change_kind=kind) == []


def test_pam_workflow_approver_resolution_errors() -> None:
    resource = {
        "type": "pamMachine",
        "workflow_settings": {"approver_uid_refs": ["user.missing"]},
    }

    with pytest.raises(ValueError, match="manifest required"):
        build_pam_workflow_apply_argvs("REC_UID", resource, change_kind=ChangeKind.CREATE)

    with pytest.raises(ValueError, match="has no pamUser login/title"):
        build_pam_workflow_apply_argvs(
            "REC_UID",
            resource,
            change_kind=ChangeKind.CREATE,
            manifest={"users": [{"uid_ref": "user.missing", "type": "pamUser"}]},
        )


@pytest.mark.parametrize("kind", [ChangeKind.CREATE, ChangeKind.UPDATE])
@pytest.mark.parametrize("flag", ["require_reason", "require_ticket"])
def test_pam_workflow_warns_when_reason_or_ticket_without_approvals(
    caplog: pytest.LogCaptureFixture,
    kind: ChangeKind,
    flag: str,
) -> None:
    resource = {
        "type": "pamMachine",
        "workflow_settings": {"approvals_needed": 0, flag: True},
    }
    with caplog.at_level("WARNING"):
        argvs = build_pam_workflow_apply_argvs("REC_UID", resource, change_kind=kind)
    assert argvs
    assert any("KC-1596" in rec.message for rec in caplog.records)


def test_pam_workflow_does_not_warn_when_approvals_needed_positive(
    caplog: pytest.LogCaptureFixture,
) -> None:
    resource = {
        "type": "pamMachine",
        "workflow_settings": {"approvals_needed": 1, "require_reason": True},
    }
    with caplog.at_level("WARNING"):
        build_pam_workflow_apply_argvs("REC_UID", resource, change_kind=ChangeKind.CREATE)
    assert not any("KC-1596" in rec.message for rec in caplog.records)


def test_pam_workflow_update_rejects_approver_uid_refs() -> None:
    resource = {
        "type": "pamDirectory",
        "workflow_settings": {"approver_uid_refs": ["user.approver"]},
    }
    manifest = {
        "users": [
            {
                "uid_ref": "user.approver",
                "type": "pamUser",
                "login": "approver@example.com",
            }
        ]
    }

    with pytest.raises(ValueError, match="approver_uid_refs on UPDATE is unsupported"):
        build_pam_workflow_apply_argvs(
            "REC_UID",
            resource,
            change_kind=ChangeKind.UPDATE,
            manifest=manifest,
        )
