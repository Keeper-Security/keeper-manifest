"""Table-driven contract tests for the shared builder <-> gateway vault argv schema (043 #4)."""

from __future__ import annotations

import pytest

from keeper_manifest.providers._commander_cli_builders import _build_pam_rotation_edit_args
from keeper_manifest.providers._gateway.vault_argv_schema import (
    ALLOWED_VAULT_MUTATION_VERBS,
    VAULT_VERB_SPECS,
    build_vault_verb_argv,
)
from keeper_manifest.providers._gateway.vault_effects import (
    ALLOWED_VAULT_MUTATION_VERBS as GATEWAY_VERBS,
)
from keeper_manifest.providers._gateway.vault_effects import (
    _parse_vault_argv_targets,
)

EXPECTED_ELEVEN_VERBS = frozenset(
    {
        "mkdir",
        "rmdir",
        "rndir",
        "mv",
        "nsf-move",
        "nsf-convert",
        "nsf-convert-folder",
        "upload-attachment",
        "pam-rotation-script-add",
        "pam-rotation-script-delete",
        "pam-rotation-edit",
    }
)


def test_schema_covers_all_eleven_allowlisted_verbs_identically() -> None:
    assert set(VAULT_VERB_SPECS) == EXPECTED_ELEVEN_VERBS
    assert ALLOWED_VAULT_MUTATION_VERBS == EXPECTED_ELEVEN_VERBS
    assert GATEWAY_VERBS == EXPECTED_ELEVEN_VERBS


@pytest.mark.parametrize(
    ("verb", "argv", "expected_targets"),
    [
        ("mkdir", ["mkdir", "-uf", "--color", "blue", "/Customers/Acme"], ["/Customers/Acme"]),
        (
            "mkdir",
            [
                "mkdir",
                "-sf",
                "--manage-records",
                "--manage-users",
                "--can-edit",
                "--can-share",
                "/Customers/Shared",
            ],
            ["/Customers/Shared"],
        ),
        ("rmdir", ["rmdir", "-f", "-q", "FLD_UID_1"], ["FLD_UID_1"]),
        ("rndir", ["rndir", "-n", "Renamed", "FLD_UID_2"], ["FLD_UID_2"]),
        ("rndir", ["rndir", "--name=Renamed", "--", "-DASH_UID"], ["-DASH_UID"]),
        ("mv", ["mv", "--shared-folder", "--", "SRC_UID", "DST_PATH"], ["SRC_UID"]),
        ("mv", ["mv", "-uf", "-f", "SRC_UID_2", "DST_PATH_2"], ["SRC_UID_2"]),
        ("nsf-move", ["nsf-move", "--src", "SRC_NSF", "--dst", "DST_NSF"], ["SRC_NSF"]),
        ("nsf-move", ["nsf-move", "--src=SRC_NSF_EQ", "--dst=DST_NSF"], ["SRC_NSF_EQ"]),
        ("nsf-convert", ["nsf-convert", "--force", "--folder", "F1", "U1", "U2"], ["U1", "U2"]),
        (
            "nsf-convert-folder",
            ["nsf-convert-folder", "--dry-run", "--folder", "F1", "FLD_1"],
            ["FLD_1"],
        ),
        ("upload-attachment", ["upload-attachment", "REC_1", "--file", "a.txt"], ["REC_1"]),
        (
            "upload-attachment",
            ["upload-attachment", "--file=/tmp/-weird.bin", "--", "-DASH_REC"],
            ["-DASH_REC"],
        ),
        (
            "pam-rotation-script-add",
            [
                "pam",
                "rotation",
                "script",
                "add",
                "USR_1",
                "--script",
                "rotate.sh",
                "--script-command",
                "run",
                "--add-credential",
                "CRED_1",
            ],
            ["USR_1"],
        ),
        (
            "pam-rotation-script-add",
            [
                "pam",
                "rotation",
                "script",
                "add",
                "--script=-weird.sh",
                "--add-credential=-cred1",
                "--script-command=-cmd arg",
                "--",
                "-USR_1",
            ],
            ["-USR_1"],
        ),
        (
            "pam-rotation-script-delete",
            ["pam", "rotation", "script", "delete", "--script", "SCR_1", "USR_1"],
            ["USR_1"],
        ),
        (
            "pam-rotation-script-delete",
            ["pam", "rotation", "script", "delete", "--script=-SCR_1", "--", "-USR_1"],
            ["-USR_1"],
        ),
        (
            "pam-rotation-edit",
            [
                "pam",
                "rotation",
                "edit",
                "--record",
                "USR_1",
                "--config",
                "CFG_1",
                "--resource",
                "RES_1",
                "--admin-user",
                "ADM_1",
                "--rotation-profile",
                "linux",
                "--schedulecron",
                "0 0 * * *",
                "--complexity",
                "16,4,4,4,4",
                "--enable",
                "--schedule-only",
                "--force",
            ],
            ["USR_1"],
        ),
        (
            "pam-rotation-edit",
            [
                "pam",
                "rotation",
                "edit",
                "-r",
                "USR_2",
                "--schedulejson",
                '{"type":"manual"}',
                "--disable",
            ],
            ["USR_2"],
        ),
    ],
)
def test_schema_parses_all_covered_verb_variants(
    verb: str, argv: list[str], expected_targets: list[str]
) -> None:
    assert _parse_vault_argv_targets(verb, argv) == expected_targets


@pytest.mark.parametrize(
    ("settings", "schedule_only", "force"),
    [
        ({}, False, False),
        ({"enabled": "on", "rotation": "linux"}, False, True),
        ({"enabled": "off", "password_complexity": "20,4,4,4,4"}, True, True),
        ({"schedule_json": {"type": "manual"}}, False, True),
        ({"schedule_json": [{"type": "interval"}]}, True, False),
        ({"schedule": {"type": "on_demand"}}, False, True),
        ({"schedule": {"type": "cron", "value": "0 3 * * *"}}, False, True),
    ],
)
def test_pam_rotation_edit_builder_emits_only_schema_accepted_flags(
    settings: dict[str, object], schedule_only: bool, force: bool
) -> None:
    argv = _build_pam_rotation_edit_args(
        record_uid="USR_REC_UID_1234567890",
        settings=settings,
        resource_uid="RES_UID_12345678901234",
        config_uid="CFG_UID_12345678901234",
        admin_uid="ADM_UID_12345678901234",
        schedule_only=schedule_only,
        force=force,
    )
    assert _parse_vault_argv_targets("pam-rotation-edit", argv) == ["USR_REC_UID_1234567890"]


@pytest.mark.parametrize(
    ("verb", "bad_argv", "match"),
    [
        ("mkdir", ["mkdir", "--unknown-flag", "/foo"], "unexpected option"),
        ("rmdir", ["rmdir", "--force"], "exactly one target UID"),
        ("rndir", ["rndir", "-n"], "missing its value"),
        ("mv", ["mv", "ONLY_ONE"], "source UID and one destination"),
        ("nsf-move", ["nsf-move", "--src", "A", "--src", "B", "--dst", "C"], "unambiguous"),
        ("nsf-move", ["nsf-move", "--src", "A", "EXTRA_POS"], "unambiguous"),
        ("nsf-convert", ["nsf-convert", "--force"], "one or more"),
        ("nsf-convert-folder", ["nsf-convert-folder", "A", "B"], "exactly one"),
        ("upload-attachment", ["upload-attachment", "REC_1", "--bogus", "x"], "unexpected option"),
        ("upload-attachment", ["upload-attachment", "REC_1", "-f", "a.txt"], "unexpected option"),
        (
            "pam-rotation-script-add",
            ["pam", "rotation", "script", "add", "USR_1", "--script-uid", "SCR_1"],
            "unexpected option",
        ),
        (
            "pam-rotation-script-add",
            ["pam", "rotation", "script", "add", "USR_1", "--order", "1"],
            "unexpected option",
        ),
        (
            "pam-rotation-script-add",
            ["pam", "rotation", "edit", "USR_1"],
            "does not match allowlisted verb",
        ),
        (
            "pam-rotation-script-delete",
            ["pam", "rotation", "script", "delete", "--script-uid", "SCR_1", "USR_1"],
            "unexpected option",
        ),
        (
            "pam-rotation-script-delete",
            ["pam", "rotation", "script", "remove", "--script", "SCR_1", "USR_1"],
            "does not match allowlisted verb",
        ),
        (
            "pam-rotation-script-delete",
            ["pam", "rotation", "script", "delete", "--script", "SCR_1"],
            "exactly one target UID",
        ),
        (
            "pam-rotation-edit",
            ["pam", "rotation", "edit", "--record", "A", "--pwd-complexity", "20,4,4,4,4"],
            "unexpected option",
        ),
        (
            "pam-rotation-edit",
            ["pam", "rotation", "edit", "--record", "A", "--rotation-type", "general"],
            "unexpected option",
        ),
        (
            "pam-rotation-edit",
            ["pam", "rotation", "edit", "--record", "A", "--noop"],
            "unexpected option",
        ),
        (
            "pam-rotation-edit",
            ["pam", "rotation", "edit", "--record", "A", "--reset-config"],
            "unexpected option",
        ),
        (
            "pam-rotation-edit",
            ["pam", "rotation", "edit", "--record", "A", "-r", "B"],
            "unambiguous",
        ),
        (
            "pam-rotation-edit",
            ["pam", "rotation", "edit", "--record", "A", "--evil-flag"],
            "unexpected option",
        ),
        ("nonexistent", ["nonexistent", "A"], "unsupported"),
    ],
)
def test_schema_fails_closed_on_drift_and_mismatch(
    verb: str, bad_argv: list[str], match: str
) -> None:
    with pytest.raises(PermissionError, match=match):
        _parse_vault_argv_targets(verb, bad_argv)


def test_build_vault_verb_argv_rejects_disallowed_flags() -> None:
    assert build_vault_verb_argv(
        "mkdir",
        flags=[("--color", "green")],
        bool_flags=["-sf", "--manage-records"],
        positionals=["/Shared"],
    ) == ["mkdir", "--color", "green", "-sf", "--manage-records", "/Shared"]

    with pytest.raises(PermissionError, match="disallowed value flag"):
        build_vault_verb_argv("mkdir", flags=[("--bogus", "1")], positionals=["/Shared"])

    with pytest.raises(PermissionError, match="disallowed bool flag"):
        build_vault_verb_argv("rmdir", bool_flags=["--recursive"], positionals=["F1"])

    with pytest.raises(PermissionError, match="not allowlisted"):
        build_vault_verb_argv("rm", positionals=["X"])
