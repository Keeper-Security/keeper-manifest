"""Offline coverage for ``keeper-manifest report role-report`` (G1d)."""

from __future__ import annotations

import json
from collections import deque
from typing import Any

import pytest
from click.testing import CliRunner

from keeper_manifest.cli import main
from keeper_manifest.cli.main import EXIT_GENERIC


def _run(args: list[str]):
    runner = CliRunner()
    return runner.invoke(main, args, catch_exceptions=False)


def _install_role_report_queue(
    monkeypatch: pytest.MonkeyPatch,
    responses: deque[str],
    calls: list[list[str]] | None = None,
) -> None:
    def fake_run_keeper_batch(argv: list[str], **_kwargs: object) -> str:
        if calls is not None:
            calls.append(list(argv))
        if not responses:
            raise AssertionError("no fake keeper response queued")
        return responses.popleft()

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch",
        fake_run_keeper_batch,
    )


def _role_json(
    *,
    role_id: int,
    name: str,
    enforcements: dict[str, Any],
    users: list[dict[str, Any]] | None = None,
    teams: list[dict[str, Any]] | None = None,
    managed: list[dict[str, Any]] | None = None,
) -> str:
    payload = {
        "role_id": role_id,
        "name": name,
        "node_id": 100,
        "node_name": "Root",
        "default_role": False,
        "users": users or [],
        "teams": teams or [],
        "managed_nodes": managed or [],
        "enforcements": enforcements,
    }
    return json.dumps(payload)


def test_role_report_empty_enterprise_zero_roles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    _install_role_report_queue(monkeypatch, deque([json.dumps([])]), calls)

    result = _run(["report", "role-report"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["command"] == "role-report"
    assert payload["rows"] == []
    assert payload["meta"]["role_count"] == 0
    assert len(calls) == 1
    assert calls[0][0:4] == ["enterprise-info", "-r", "-v", "--format"]


def test_role_report_three_roles_enforcement_counts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    q = deque(
        [
            json.dumps(
                [
                    {"role_id": 1, "name": "Alpha", "node": "Root"},
                    {"role_id": 2, "name": "Beta", "node": "Root"},
                    {"role_id": 3, "name": "Gamma", "node": "Root"},
                ]
            ),
            _role_json(role_id=1, name="Alpha", enforcements={}),
            _role_json(
                role_id=2,
                name="Beta",
                enforcements={"master_password_minimum_length": 12},
            ),
            _role_json(
                role_id=3,
                name="Gamma",
                enforcements={
                    "master_password_minimum_length": 14,
                    "require_two_factor": True,
                },
            ),
        ]
    )
    _install_role_report_queue(monkeypatch, q, calls)

    result = _run(["report", "role-report", "--json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert len(payload["rows"]) == 3
    counts = {row["role_id"]: row["enforcement_policy_count"] for row in payload["rows"]}
    assert counts == {1: 0, 2: 1, 3: 2}
    assert payload["meta"]["role_count"] == 3
    assert payload["meta"]["enforcement_catalog_count"] >= 50
    assert "master_password_minimum_length" in payload["meta"]["enforcement_catalog_keys"]
    assert len(calls) == 4
    assert calls[0][0] == "enterprise-info"
    assert [(c[0], c[1]) for c in calls[1:]] == [
        ("enterprise-role", "1"),
        ("enterprise-role", "2"),
        ("enterprise-role", "3"),
    ]


def test_role_report_role_filter_single_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    q = deque(
        [
            json.dumps(
                [
                    {"role_id": 1, "name": "Skip", "node": "Root"},
                    {"role_id": 2, "name": "Pick", "node": "Root"},
                ]
            ),
            _role_json(
                role_id=2,
                name="Pick",
                enforcements={"master_password_minimum_length": 10},
            ),
        ]
    )
    _install_role_report_queue(monkeypatch, q, calls)

    result = _run(["report", "role-report", "--role", "2"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert len(payload["rows"]) == 1
    assert payload["rows"][0]["role_id"] == 2
    assert payload["rows"][0]["name"] == "Pick"
    assert len(calls) == 2


def test_role_report_member_users_and_teams_from_role_info(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    q = deque(
        [
            json.dumps([{"role_id": 42, "name": "Developers", "node": "Root"}]),
            json.dumps(
                {
                    "role_id": 42,
                    "name": "Developers",
                    "node_id": 1,
                    "node_name": "Root",
                    "default_role": False,
                    "users": [
                        {"user_id": 1, "username": "alice@example.com"},
                        {"user_id": 2, "username": "bob@example.com"},
                    ],
                    "teams": [
                        {"team_id": "t1", "team_name": "Platform"},
                        {"team_id": "t2", "team_name": "Data"},
                    ],
                    "managed_nodes": [],
                    "enforcements": {},
                }
            ),
        ]
    )
    _install_role_report_queue(monkeypatch, q, calls)

    result = _run(["report", "role-report"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    row = payload["rows"][0]
    assert [u["username"] for u in row["member_users"]] == [
        "alice@example.com",
        "bob@example.com",
    ]
    assert [t["team_name"] for t in row["member_teams"]] == ["Platform", "Data"]


def test_role_report_node_flag_passed_to_enterprise_info(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    q = deque(
        [
            json.dumps([{"role_id": 9, "name": "Scoped", "node": "Leaf"}]),
            _role_json(role_id=9, name="Scoped", enforcements={}),
        ]
    )
    _install_role_report_queue(monkeypatch, q, calls)

    result = _run(["report", "role-report", "--node", "node-42"])

    assert result.exit_code == 0, result.output
    assert "--node" in calls[0]
    assert calls[0][calls[0].index("--node") + 1] == "node-42"


def test_role_report_sanitize_uids_and_quiet_redact_nested_ids(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    uid_like = "AbCdEfGhIjKlMnOpQrStUv"
    calls: list[list[str]] = []
    q = deque(
        [
            json.dumps([{"role_id": 7, "name": "Ops", "node": "Root"}]),
            _role_json(
                role_id=7,
                name="Ops",
                enforcements={},
                users=[{"user_id": 9001, "username": "u@example.com"}],
                teams=[{"team_id": uid_like, "team_name": "T1"}],
            ),
        ]
    )
    _install_role_report_queue(monkeypatch, q, calls)

    result = _run(["report", "role-report", "--sanitize-uids", "--quiet"])

    assert result.exit_code == 0, result.output
    assert uid_like not in result.stdout
    payload = json.loads(result.stdout)
    team = payload["rows"][0]["member_teams"][0]
    assert team["team_id"].startswith("<uid:")


def test_role_report_leak_check_exits_generic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "plain-secret-token"
    monkeypatch.setenv("KEEPER_PASSWORD", secret)
    calls: list[list[str]] = []
    q = deque(
        [
            json.dumps([{"role_id": 1, "name": "X", "node": "Root"}]),
            json.dumps(
                {
                    "role_id": 1,
                    "name": f"x-{secret}-y",
                    "node_id": 1,
                    "node_name": "Root",
                    "default_role": False,
                    "users": [],
                    "teams": [],
                    "managed_nodes": [],
                    "enforcements": {},
                }
            ),
        ]
    )
    _install_role_report_queue(monkeypatch, q, calls)

    result = _run(["report", "role-report"])

    assert result.exit_code == EXIT_GENERIC
    assert secret not in result.stdout
    assert "report refused" in result.stderr
    assert len(calls) == 2


# ---------------------------------------------------------------------------
# Slice 3D (KM-21 / KM-22): Batched multi-role enrichment & bound session
# ---------------------------------------------------------------------------


def _extract_requested_role_ids(argv: list[str]) -> list[str]:
    """Extract positional role arguments from ``['enterprise-role', ..., '--format', 'json']``."""
    requested: list[str] = []
    idx = 1
    after_double_dash = False
    while idx < len(argv):
        tok = argv[idx]
        if not after_double_dash and tok == "--":
            after_double_dash = True
            idx += 1
            continue
        if not after_double_dash and tok in {"--format", "--output"}:
            idx += 2
            continue
        if not after_double_dash and tok.startswith("--"):
            idx += 1
            continue
        requested.append(tok)
        idx += 1
    return requested


def test_km22_role_report_batches_25_roles_in_two_invocations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    role_ids = list(range(1, 26))
    list_payload = [{"role_id": rid, "name": f"Role-{rid:02d}", "node": "Root"} for rid in role_ids]
    details_by_id = {
        str(rid): {
            "role_id": rid,
            "name": f"Role-{rid:02d}",
            "node_id": 100 + (rid % 2),
            "node_name": "Root" if rid % 2 == 0 else "Root\\Leaf",
            "default_role": rid == 1,
            "users": [{"user_id": 1000 + rid, "username": f"user{rid}@acme.example"}],
            "teams": [{"team_id": f"team-{rid}", "team_name": f"Team-{rid}"}],
            "managed_nodes": [{"node_id": 100, "node_name": "Root", "cascade": True}],
            "enforcements": (
                {"master_password_minimum_length": 12 + (rid % 5)} if rid % 3 != 0 else {}
            ),
        }
        for rid in role_ids
    }

    def fake_batch_runner(argv: list[str], **_kwargs: object) -> str:
        calls.append(list(argv))
        if argv[0] == "enterprise-info":
            return json.dumps(list_payload)
        if argv[0] == "enterprise-role":
            req_ids = _extract_requested_role_ids(argv)
            matched = [details_by_id[rid] for rid in req_ids]
            if len(matched) == 1:
                return json.dumps(matched[0])
            return json.dumps(matched)
        raise AssertionError(f"unexpected command: {argv}")

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch",
        fake_batch_runner,
    )

    result = _run(["report", "role-report", "--json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["meta"]["role_count"] == 25
    assert len(payload["rows"]) == 25
    assert [row["role_id"] for row in payload["rows"]] == role_ids
    assert payload["rows"][0]["default_role"] is True
    assert payload["rows"][0]["member_users"] == [
        {"user_id": 1001, "username": "user1@acme.example"}
    ]

    # 1 enterprise-info list + 1 batched enterprise-role call = 2 calls (down from 26).
    assert len(calls) == 2
    assert calls[0][0] == "enterprise-info"
    assert calls[1][0] == "enterprise-role"
    assert _extract_requested_role_ids(calls[1]) == [str(rid) for rid in role_ids]


def test_km22_role_report_bound_in_process_session_hydrates_once_and_preserves_filters(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace

    from keepercommander import api as kc_api

    import keeper_manifest._obs as obs
    from keeper_manifest.cli._report import runner as runner_mod

    session_cm = getattr(runner_mod, "keeper_report_session", None)
    assert callable(session_cm), "runner must expose reusable keeper_report_session(...) seam"
    telemetry_scope = getattr(obs, "telemetry_scope")

    enterprise_data = {
        "enterprise_name": "Acme Corp",
        "user_managed_nodes": [100, 200],
        "user_root_nodes": [100],
        "nodes": [
            {"node_id": 100, "parent_id": 0, "data": {"displayname": "Root"}},
            {"node_id": 200, "parent_id": 100, "data": {"displayname": "Leaf"}},
        ],
        "users": [
            {
                "enterprise_user_id": 501,
                "node_id": 100,
                "username": "ops@acme.example",
                "data": {"displayname": "Ops"},
                "status": "active",
                "lock": 0,
                "tfa_enabled": True,
                "transfer_acceptance_status": 0,
            }
        ],
        "roles": [
            {
                "role_id": 11 + idx,
                "node_id": 100 if idx < 3 else 200,
                "data": {"displayname": f"Role-{idx + 1}"},
                "visible_below": True,
                "new_user_inherit": idx == 0,
            }
            for idx in range(5)
        ],
        "teams": [
            {
                "team_uid": "AbCdEfGhIjKlMnOpQrStUv",
                "node_id": 200,
                "name": "LeafTeam",
                "restrict_sharing": False,
                "restrict_edit": False,
                "restrict_view": False,
            }
        ],
        "role_users": [{"role_id": 11, "enterprise_user_id": 501}],
        "role_teams": [{"role_id": 14, "team_uid": "AbCdEfGhIjKlMnOpQrStUv"}],
        "managed_nodes": [{"role_id": 11, "managed_node_id": 100, "cascade_node_management": True}],
        "role_privileges": [{"role_id": 11, "managed_node_id": 100, "privilege": "MANAGE_NODES"}],
        "role_enforcements": [
            {"role_id": 11, "enforcements": {"master_password_minimum_length": 16}},
            {"role_id": 14, "enforcements": {"require_two_factor": True}},
        ],
    }

    query_count = [0]

    def fake_query_enterprise(params: Any, *_a: object, **_kw: object) -> None:
        query_count[0] += 1
        params.enterprise = enterprise_data

    monkeypatch.setattr(kc_api, "query_enterprise", fake_query_enterprise)
    monkeypatch.setattr(
        runner_mod,
        "resolve_safe_keeper_executable",
        lambda _b: (_ for _ in ()).throw(FileNotFoundError("not found")),
    )
    monkeypatch.setattr(
        runner_mod.subprocess,
        "run",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            AssertionError("bound in-process role-report must not spawn subprocess")
        ),
    )

    params = SimpleNamespace(
        user="ops@acme.example",
        session_token="tok-role-report-3d",
        enforcements={},
        record_type_cache={},
        enterprise=None,
    )

    with telemetry_scope() as tel, session_cm(params):
        leaf_res = _run(["report", "role-report", "--node", "Leaf"])
        quiet_res = _run(["report", "role-report", "--quiet", "--sanitize-uids"])
        snap = tel.snapshot()

    assert leaf_res.exit_code == 0, leaf_res.output
    leaf_payload = json.loads(leaf_res.stdout)
    assert [row["name"] for row in leaf_payload["rows"]] == ["Role-4", "Role-5"]

    assert quiet_res.exit_code == 0, quiet_res.output
    quiet_payload = json.loads(quiet_res.stdout)
    assert len(quiet_payload["rows"]) == 5
    first_row = quiet_payload["rows"][0]
    assert isinstance(first_row["role_id"], str) and first_row["role_id"].startswith("<uid:")
    assert isinstance(first_row["node_id"], str) and first_row["node_id"].startswith("<uid:")
    assert isinstance(first_row["default_role"], bool)
    assert first_row["member_users"][0]["user_id"].startswith("<uid:")
    assert "AbCdEfGhIjKlMnOpQrStUv" not in quiet_res.stdout

    assert query_count[0] == 1
    assert snap["counters"]["enterprise_queries_executed"] == 1


def test_km22_role_report_unmatched_filter_auth_error_and_corrupt_batch_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.cli.main import EXIT_CAPABILITY
    from keeper_manifest.core.errors import CapabilityError

    # 1. Unmatched --role filter makes 0 enterprise-role calls and returns empty rows.
    unmatched_calls: list[list[str]] = []
    _install_role_report_queue(
        monkeypatch,
        deque([json.dumps([{"role_id": 1, "name": "Alpha", "node": "Root"}])]),
        unmatched_calls,
    )
    unmatched_res = _run(["report", "role-report", "--role", "nonexistent"])
    assert unmatched_res.exit_code == 0, unmatched_res.output
    assert json.loads(unmatched_res.stdout)["rows"] == []
    assert len(unmatched_calls) == 1

    # 2. Auth failure with secret canary exits EXIT_CAPABILITY (5) with redacted stderr.
    auth_secret = "RoleReportAuthCanarySecret55!"  # pragma: allowlist secret

    def failing_auth_runner(_argv: list[str], **_kwargs: object) -> str:
        raise CapabilityError(
            reason=f"session failed for password={auth_secret}",
            next_action="re-authenticate Commander session",
        )

    monkeypatch.setattr("keeper_manifest.cli._report.runner.run_keeper_batch", failing_auth_runner)
    auth_res = _run(["report", "role-report"])
    assert auth_res.exit_code == EXIT_CAPABILITY
    assert auth_secret not in auth_res.stdout
    assert auth_secret not in auth_res.stderr

    # 3. Incomplete multi-role JSON array response fails closed instead of silently dropping roles.
    corrupt_calls: list[list[str]] = []

    def incomplete_batch_runner(argv: list[str], **_kwargs: object) -> str:
        corrupt_calls.append(list(argv))
        if argv[0] == "enterprise-info":
            return json.dumps(
                [
                    {"role_id": 1, "name": "Alpha", "node": "Root"},
                    {"role_id": 2, "name": "Beta", "node": "Root"},
                    {"role_id": 3, "name": "Gamma", "node": "Root"},
                ]
            )
        # Return a 2-element list when 3 roles were requested (neither single-dict stub nor complete batch).
        return json.dumps(
            [
                json.loads(_role_json(role_id=1, name="Alpha", enforcements={})),
                json.loads(_role_json(role_id=2, name="Beta", enforcements={})),
            ]
        )

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch",
        incomplete_batch_runner,
    )
    corrupt_res = _run(["report", "role-report"])
    assert corrupt_res.exit_code == EXIT_CAPABILITY
    assert len(corrupt_calls) == 2
    assert _extract_requested_role_ids(corrupt_calls[1]) == ["1", "2", "3"]


def test_km22_role_report_missing_role_in_chunk_fails_closed_on_real_sdk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing chunk[0], chunk[1], or middle role in real EnterpriseRoleCommand raises CapabilityError."""
    from types import SimpleNamespace

    from keepercommander import api as kc_api

    from keeper_manifest.cli._report import role_report as role_report_mod
    from keeper_manifest.cli._report import runner as runner_mod
    from keeper_manifest.cli.main import EXIT_CAPABILITY
    from keeper_manifest.core.errors import CapabilityError

    monkeypatch.setattr(kc_api, "query_enterprise", lambda _p, *_a, **_kw: None)
    monkeypatch.setattr(
        runner_mod,
        "resolve_safe_keeper_executable",
        lambda _b: (_ for _ in ()).throw(FileNotFoundError("not found")),
    )

    def _make_role_entry(rid: int, name: str) -> dict[str, Any]:
        return {
            "role_id": rid,
            "node_id": 100,
            "data": {"displayname": name},
            "visible_below": True,
            "new_user_inherit": False,
        }

    # Case 1: chunk[0] (101) disappears before enrichment; real SDK unwraps single dict for 102.
    params_missing_first = SimpleNamespace(
        user="admin@acme.example",
        server="keepersecurity.com",
        session_token="tok-c1-first",
        enforcements={},
        record_type_cache={},
        enterprise={
            "enterprise_name": "Acme",
            "nodes": [{"node_id": 100, "parent_id": 0, "data": {"displayname": "Root"}}],
            "users": [],
            "teams": [],
            "role_users": [],
            "role_teams": [],
            "managed_nodes": [],
            "role_privileges": [],
            "role_enforcements": [],
            "roles": [_make_role_entry(102, "SecOps")],
        },
    )

    orig_run_batch = runner_mod.run_keeper_batch

    def _stale_list_runner_two(argv: list[str], **kwargs: Any) -> str:
        if argv[0] == "enterprise-info":
            return json.dumps(
                [
                    {"role_id": 101, "name": "NetOps", "node": "Root"},
                    {"role_id": 102, "name": "SecOps", "node": "Root"},
                ]
            )
        return orig_run_batch(argv, **kwargs)

    monkeypatch.setattr(runner_mod, "run_keeper_batch", _stale_list_runner_two)

    with runner_mod.keeper_report_session(params_missing_first):
        with pytest.raises(CapabilityError):
            role_report_mod.run_role_report(quiet=False, sanitize_uids=False)
        res_first = _run(["report", "role-report"])
        assert res_first.exit_code == EXIT_CAPABILITY

    # Case 2: chunk[1] (102) disappears before enrichment; real SDK unwraps single dict for 101.
    params_missing_second = SimpleNamespace(
        user="admin@acme.example",
        server="keepersecurity.com",
        session_token="tok-c1-second",
        enforcements={},
        record_type_cache={},
        enterprise={
            **params_missing_first.enterprise,
            "roles": [_make_role_entry(101, "NetOps")],
        },
    )
    with runner_mod.keeper_report_session(params_missing_second):
        with pytest.raises(CapabilityError):
            role_report_mod.run_role_report(quiet=False, sanitize_uids=False)

    # Case 3: middle role (102) disappears in [101, 102, 103]; real SDK returns 2-element list.
    def _stale_list_runner_three(argv: list[str], **kwargs: Any) -> str:
        if argv[0] == "enterprise-info":
            return json.dumps(
                [
                    {"role_id": 101, "name": "NetOps", "node": "Root"},
                    {"role_id": 102, "name": "SecOps", "node": "Root"},
                    {"role_id": 103, "name": "AuditOps", "node": "Root"},
                ]
            )
        return orig_run_batch(argv, **kwargs)

    monkeypatch.setattr(runner_mod, "run_keeper_batch", _stale_list_runner_three)
    params_missing_mid = SimpleNamespace(
        user="admin@acme.example",
        server="keepersecurity.com",
        session_token="tok-c1-mid",
        enforcements={},
        record_type_cache={},
        enterprise={
            **params_missing_first.enterprise,
            "roles": [_make_role_entry(101, "NetOps"), _make_role_entry(103, "AuditOps")],
        },
    )
    with runner_mod.keeper_report_session(params_missing_mid):
        with pytest.raises(CapabilityError):
            role_report_mod.run_role_report(quiet=False, sanitize_uids=False)
