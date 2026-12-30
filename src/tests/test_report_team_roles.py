"""Offline coverage for ``keeper-manifest report team-roles`` (matrix + redaction + leak check)."""

from __future__ import annotations

import json
from typing import Any

import pytest
from click.testing import CliRunner

from keeper_manifest.cli import main
from keeper_manifest.cli.main import EXIT_GENERIC, EXIT_OK


def _run(args: list[str]):
    runner = CliRunner()
    return runner.invoke(main, args, catch_exceptions=False)


def _install_enterprise_info_queue(
    monkeypatch: pytest.MonkeyPatch,
    responses: list[list[dict[str, object]]],
    calls: list[list[str]] | None = None,
) -> None:
    queue = [json.dumps(response) for response in responses]

    def fake_run_keeper_batch(argv: list[str], **_kwargs: object) -> str:
        if calls is not None:
            calls.append(argv)
        if not queue:
            raise AssertionError("no fake enterprise-info response queued")
        return queue.pop(0)

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch",
        fake_run_keeper_batch,
    )


def test_team_roles_empty_enterprise_has_zero_teams_and_roles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    _install_enterprise_info_queue(monkeypatch, [[], []], calls)

    result = _run(["report", "team-roles", "--json"])

    assert result.exit_code == EXIT_OK, result.output
    payload = json.loads(result.stdout)
    assert payload["command"] == "team-roles"
    assert payload["meta"]["team_count"] == 0
    assert payload["meta"]["role_count"] == 0
    assert payload["meta"]["binding_count"] == 0
    assert payload["rows"] == []
    assert len(calls) == 2


def test_team_roles_matrix_three_teams_two_roles_cross_bindings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    perm_a: list[dict[str, Any]] = [
        {"node_name": "Root", "node_id": 1, "cascade": False, "privileges": ["run_reports"]}
    ]
    perm_b: list[dict[str, Any]] = [
        {"node_name": "Child", "node_id": 2, "cascade": True, "privileges": ["manage_users"]}
    ]
    teams_json = [
        {
            "team_uid": "TeamUidAlphaBetaGammaDelta01",
            "name": "T1",
            "restricts": "   ",
            "node": "Root",
            "role_count": 1,
            "roles": ["R1"],
        },
        {
            "team_uid": "TeamUidAlphaBetaGammaDelta02",
            "name": "T2",
            "restricts": "   ",
            "node": "Root",
            "role_count": 2,
            "roles": ["R1", "R2"],
        },
        {
            "team_uid": "TeamUidAlphaBetaGammaDelta03",
            "name": "T3",
            "restricts": "   ",
            "node": "Root",
            "role_count": 1,
            "roles": ["R2"],
        },
    ]
    roles_json = [
        {"role_id": 101, "name": "R1", "managed_nodes_permissions": perm_a},
        {"role_id": 202, "name": "R2", "managed_nodes_permissions": perm_b},
    ]
    _install_enterprise_info_queue(monkeypatch, [teams_json, roles_json], calls)

    result = _run(["report", "team-roles"])

    assert result.exit_code == EXIT_OK, result.output
    payload = json.loads(result.stdout)
    assert payload["meta"]["team_count"] == 3
    assert payload["meta"]["role_count"] == 2
    assert payload["meta"]["binding_count"] == 4
    rows = payload["rows"]
    assert len(rows) == 3
    by_name = {t["team_name"]: t for t in rows}
    assert [r["role_name"] for r in by_name["T1"]["roles"]] == ["R1"]
    assert by_name["T1"]["roles"][0]["permissions"] == perm_a
    assert sorted(r["role_name"] for r in by_name["T2"]["roles"]) == ["R1", "R2"]
    assert [r["role_name"] for r in by_name["T3"]["roles"]] == ["R2"]
    assert calls[0][-2:] == ["--columns", "restricts,node,role_count,roles"]
    assert calls[1][-2:] == ["--columns", "managed_nodes_permissions"]


def test_team_roles_passes_node_filter_to_both_enterprise_info_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    _install_enterprise_info_queue(
        monkeypatch,
        [
            [
                {
                    "team_uid": "TeamUidAlphaBetaGammaDelta01",
                    "name": "Scoped",
                    "node": "East",
                    "role_count": 0,
                    "roles": [],
                }
            ],
            [],
        ],
        calls,
    )

    result = _run(["report", "team-roles", "--node", "east-node-uid"])

    assert result.exit_code == EXIT_OK, result.output
    assert (
        calls[0].count("--node") == 1 and calls[0][calls[0].index("--node") + 1] == "east-node-uid"
    )
    assert (
        calls[1].count("--node") == 1 and calls[1][calls[1].index("--node") + 1] == "east-node-uid"
    )


def test_team_roles_quiet_fingerprints_team_uid_and_role_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    team_uid = "ZzYyXxWwVvUuTtSsRrQqPp"
    role_key = 555
    _install_enterprise_info_queue(
        monkeypatch,
        [
            [
                {
                    "team_uid": team_uid,
                    "name": "OnlyTeam",
                    "node": "Root",
                    "role_count": 1,
                    "roles": ["SoloRole"],
                }
            ],
            [
                {
                    "role_id": role_key,
                    "name": "SoloRole",
                    "managed_nodes_permissions": [],
                }
            ],
        ],
    )

    result = _run(["report", "team-roles", "--quiet"])

    assert result.exit_code == EXIT_OK, result.output
    assert team_uid not in result.stdout
    assert str(role_key) not in result.stdout
    payload = json.loads(result.stdout)
    assert payload["rows"][0]["team_uid"].startswith("<uid:")
    assert payload["rows"][0]["roles"][0]["role_id"].startswith("<uid:")


def test_team_roles_leak_check_exit_one_when_env_password_echoed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "live-leak-password-value-min-eight"
    monkeypatch.setenv("KEEPER_PASSWORD", secret)
    _install_enterprise_info_queue(
        monkeypatch,
        [
            [
                {
                    "team_uid": "TeamUidAlphaBetaGammaDelta01",
                    "name": "Bad",
                    "node": "Root",
                    "role_count": 1,
                    "roles": ["Leaky"],
                }
            ],
            [
                {
                    "role_id": 1,
                    "name": "Leaky",
                    "managed_nodes_permissions": [
                        {"node_name": secret, "node_id": 9, "cascade": False, "privileges": []}
                    ],
                }
            ],
        ],
    )

    result = _run(["report", "team-roles"])

    assert result.exit_code == EXIT_GENERIC
    assert "report refused" in result.stderr
    assert secret not in result.stdout


def test_team_roles_prefers_native_role_id_join_over_duplicate_display_name() -> None:
    from keeper_manifest.cli._report.team_roles import _binding_rows_from_team_role_lists

    perm_low: list[dict[str, Any]] = [
        {"node_name": "Root", "node_id": 1, "cascade": False, "privileges": ["run_reports"]}
    ]
    perm_admin: list[dict[str, Any]] = [
        {"node_name": "Root", "node_id": 1, "cascade": True, "privileges": ["manage_nodes"]}
    ]
    role_rows = [
        {"role_id": 101, "name": "SharedName", "managed_nodes_permissions": perm_low},
        {"role_id": 202, "name": "SharedName", "managed_nodes_permissions": perm_admin},
    ]
    team_rows = [
        {
            "team_uid": "T1",
            "name": "TeamOne",
            "node": "Root",
            "restricts": "",
            "role_ids": [202],
            "roles": ["SharedName"],
        },
        {
            "team_uid": "T2",
            "name": "TeamTwo",
            "node": "Root",
            "restricts": "",
            "roles": [{"role_id": 202, "name": "SharedName"}],
        },
    ]
    bindings, _shells = _binding_rows_from_team_role_lists(team_rows, role_rows)
    assert len(bindings) == 2
    assert all(b["role_id"] == "202" and b["permissions"] == perm_admin for b in bindings)


def test_team_roles_ignores_boolean_entries_in_roles_and_role_ids() -> None:
    from keeper_manifest.cli._report.team_roles import _binding_rows_from_team_role_lists

    role_rows = [
        {"role_id": "True", "name": "TrueRole", "managed_nodes_permissions": []},
        {"role_id": "False", "name": "FalseRole", "managed_nodes_permissions": []},
        {"role_id": 101, "name": "RealRole", "managed_nodes_permissions": []},
    ]
    team_rows = [
        {
            "team_uid": "T1",
            "name": "TeamRolesList",
            "node": "Root",
            "restricts": "",
            "roles": [True, False, 101],
        },
        {
            "team_uid": "T2",
            "name": "TeamRoleIdsList",
            "node": "Root",
            "restricts": "",
            "role_ids": [True, False],
            "roles": [],
        },
    ]
    bindings, _shells = _binding_rows_from_team_role_lists(team_rows, role_rows)
    assert len(bindings) == 1
    assert bindings[0]["team_uid"] == "T1"
    assert bindings[0]["role_id"] == "101"


def test_team_roles_in_process_uses_enterprise_role_teams_for_duplicate_role_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import types

    from keeper_manifest.cli._report import runner as runner_mod
    from keeper_manifest.cli._report.team_roles import run_team_roles_report

    perm_ro = [{"node_name": "Root", "node_id": 1, "cascade": False, "privileges": ["run_reports"]}]
    perm_admin = [
        {"node_name": "Root", "node_id": 1, "cascade": True, "privileges": ["manage_nodes"]}
    ]
    fake_params = types.SimpleNamespace(
        enterprise={
            "role_teams": [{"team_uid": "TeamDup1", "role_id": 202}],
            "roles": [
                {"role_id": 101, "data": {"displayname": "DuplicateRole"}},
                {"role_id": 202, "data": {"displayname": "DuplicateRole"}},
            ],
        }
    )

    monkeypatch.setattr(
        "keeper_manifest.cli._report.team_roles._team_rows",
        lambda *_a, **_kw: [
            {
                "team_uid": "TeamDup1",
                "name": "SecOps",
                "node": "Root",
                "restricts": "",
                "roles": ["DuplicateRole"],
            }
        ],
    )
    monkeypatch.setattr(
        "keeper_manifest.cli._report.team_roles._role_rows",
        lambda *_a, **_kw: [
            {"role_id": 101, "name": "DuplicateRole", "managed_nodes_permissions": perm_ro},
            {"role_id": 202, "name": "DuplicateRole", "managed_nodes_permissions": perm_admin},
        ],
    )

    with runner_mod.keeper_report_session(fake_params):
        report = run_team_roles_report(node=None, quiet=False, sanitize_uids=False)

    assert len(report["rows"]) == 1
    roles = report["rows"][0]["roles"]
    assert len(roles) == 1
    assert roles[0]["role_id"] == "202"
    assert roles[0]["permissions"] == perm_admin


def test_team_roles_subprocess_fallback_rejects_duplicate_display_name_and_id_collision() -> None:
    from keeper_manifest.cli._report.team_roles import _binding_rows_from_team_role_lists
    from keeper_manifest.core.errors import CapabilityError

    # Duplicate role display names without role_id fail closed instead of first-write-wins.
    with pytest.raises(CapabilityError, match="ambiguous enterprise role display name"):
        _binding_rows_from_team_role_lists(
            [{"team_uid": "T1", "name": "TeamOne", "roles": ["DupName"]}],
            [
                {"role_id": 101, "name": "DupName", "managed_nodes_permissions": []},
                {"role_id": 202, "name": "DupName", "managed_nodes_permissions": []},
            ],
        )

    # A display name string matching another role's numeric role_id does NOT cross-bind.
    bindings, _ = _binding_rows_from_team_role_lists(
        [{"team_uid": "T1", "name": "TeamOne", "roles": ["101"]}],
        [
            {"role_id": 101, "name": "AdminRole", "managed_nodes_permissions": [{"admin": True}]},
            {"role_id": 202, "name": "101", "managed_nodes_permissions": [{"ro": True}]},
        ],
    )
    assert len(bindings) == 1
    assert bindings[0]["role_id"] == "202"
    assert bindings[0]["permissions"] == [{"ro": True}]
