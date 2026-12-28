"""Tests for Kubernetes PAM operator (offline - no kopf/k8s required)."""

from __future__ import annotations

import importlib.util
import pathlib
import subprocess
from unittest.mock import MagicMock, patch

import pytest

_OPERATOR_PATH = pathlib.Path("integrations/kubernetes/operator/operator.py")


def _load_operator():  # type: ignore[return]
    if not _OPERATOR_PATH.exists():
        return None
    spec = importlib.util.spec_from_file_location("operator_mod", _OPERATOR_PATH)
    if not (spec and spec.loader):
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def test_operator_module_importable_without_kopf() -> None:
    """Module must not crash on import even if kopf is not installed."""
    mod = _load_operator()
    if mod is None:
        return
    assert hasattr(mod, "_run_keeper_manifest_apply")


_FAKE_PLAN_SHA = "a" * 64


def _materialize_fake_plan_out(
    cmd: list[str],
    stdout_json: str,
    *,
    mode: int = 0o600,
    include_sha: bool = True,
    plan_sha256: str = _FAKE_PLAN_SHA,
) -> str:
    import json
    import os

    if "--out" not in cmd:
        return stdout_json
    out_path = cmd[cmd.index("--out") + 1]
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("{}\n")
    os.chmod(out_path, mode)
    if not include_sha:
        return stdout_json
    payload = json.loads(stdout_json)
    payload["plan_sha256"] = plan_sha256
    return json.dumps(payload)


def _plan_json(
    *,
    create: int = 0,
    update: int = 0,
    delete: int = 0,
    conflict: int = 0,
    noop: int = 0,
    manifest_name: str = "acme-lab",
    changes: list[dict[str, object]] | None = None,
) -> str:
    import json

    return json.dumps(
        {
            "manifest_name": manifest_name,
            "summary": {
                "create": create,
                "update": update,
                "delete": delete,
                "conflict": conflict,
                "noop": noop,
            },
            "warnings": [],
            "order": [],
            "changes": changes if changes is not None else [],
        }
    )


def test_run_keeper_manifest_apply_plan_called(tmp_path: object) -> None:
    """_run_keeper_manifest_apply should call keeper-manifest plan with the manifest."""
    mod = _load_operator()
    if mod is None:
        return

    fake_result = MagicMock(returncode=0, stdout=_plan_json(noop=3), stderr="")
    with patch("subprocess.run", return_value=fake_result) as run:
        result = mod._run_keeper_manifest_apply("family: pam-environment.v1\n", {}, dry_run=True)
    assert result["exit_code"] == 0
    assert result["summary"].get("noop") == 3
    assert run.call_args.kwargs["timeout"] == mod.DEFAULT_OPERATOR_COMMAND_TIMEOUT_SECONDS


def test_run_keeper_manifest_apply_non_json_stdout_returns_empty_summary() -> None:
    """_run_keeper_manifest_apply should not crash when keeper-manifest stdout is not valid JSON."""
    mod = _load_operator()
    if mod is None:
        return

    fake_result = MagicMock(returncode=1, stdout="error: connection refused\n", stderr="")
    with patch("subprocess.run", return_value=fake_result):
        result = mod._run_keeper_manifest_apply(
            "schema: keeper-vault.v1\nrecords: []\n", {}, dry_run=True
        )
    assert result["exit_code"] == 1
    assert result["summary"] == {}


def test_run_keeper_manifest_apply_oversized_stdout_returns_empty_summary(
    monkeypatch,
) -> None:  # type: ignore[no-untyped-def]
    mod = _load_operator()
    if mod is None:
        return

    monkeypatch.setenv("KEEPER_MANIFEST_OPERATOR_MAX_STDOUT_BYTES", "2")
    fake_result = MagicMock(returncode=0, stdout='{"summary": {}}', stderr="")
    with patch("subprocess.run", return_value=fake_result):
        result = mod._run_keeper_manifest_apply(
            "schema: keeper-vault.v1\nrecords: []\n", {}, dry_run=True
        )
    assert result["exit_code"] == 0
    assert result["summary"] == {}


def test_run_keeper_manifest_apply_timeout_returns_124() -> None:
    mod = _load_operator()
    if mod is None:
        return

    with patch(
        "subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="keeper-manifest", timeout=1)
    ):
        result = mod._run_keeper_manifest_apply(
            "schema: keeper-vault.v1\nrecords: []\n", {}, dry_run=True
        )
    assert result["exit_code"] == 124


def test_run_keeper_manifest_apply_dry_run_skips_apply_command() -> None:
    """When dry_run=True, keeper-manifest apply must NOT be called."""
    mod = _load_operator()
    if mod is None:
        return

    calls: list[list[str]] = []

    def fake_run(cmd, **_kwargs):  # type: ignore[no-untyped-def]
        calls.append(cmd)
        return MagicMock(returncode=2, stdout=_plan_json(create=1), stderr="")

    with patch("subprocess.run", side_effect=fake_run):
        mod._run_keeper_manifest_apply("schema: keeper-vault.v1\nrecords: []\n", {}, dry_run=True)

    apply_calls = [c for c in calls if "apply" in c]
    assert apply_calls == [], f"apply must not be called in dry_run, got: {apply_calls}"


def test_operator_exposes_require_kopf_guard() -> None:
    """_require_kopf must raise ImportError when kopf is unavailable."""
    mod = _load_operator()
    if mod is None:
        return

    original = mod._KOPF_AVAILABLE
    mod._KOPF_AVAILABLE = False
    try:
        try:
            mod._require_kopf()
            assert False, "Expected ImportError"
        except ImportError as exc:
            assert "kopf" in str(exc).lower()
    finally:
        mod._KOPF_AVAILABLE = original


def _load_operator_with_fake_kopf(monkeypatch):  # type: ignore[no-untyped-def]
    import base64
    import sys
    import types

    fake_kopf = types.ModuleType("kopf")

    class _On:
        @staticmethod
        def create(*_a, **_kw):  # type: ignore[no-untyped-def]
            return lambda fn: fn

        @staticmethod
        def update(*_a, **_kw):  # type: ignore[no-untyped-def]
            return lambda fn: fn

    fake_kopf.on = _On()  # type: ignore[attr-defined]
    fake_kopf.timer = lambda *_a, **_kw: lambda fn: fn  # type: ignore[attr-defined]

    fake_k8s = types.ModuleType("kubernetes")
    fake_k8s_cfg = types.ModuleType("kubernetes.config")
    fake_k8s_cfg.load_incluster_config = lambda: None  # type: ignore[attr-defined]
    fake_k8s_client = types.ModuleType("kubernetes.client")

    class FakeCoreV1Api:
        def read_namespaced_config_map(self, _name: str, _ns: str) -> object:
            return types.SimpleNamespace(
                data={"manifest.yaml": "schema: keeper-vault.v1\nrecords: []\n"},
                metadata=types.SimpleNamespace(
                    uid="CM-UID",
                    annotations={"keeper.io/pamenvironment-uid": "CR-UID"},
                ),
            )

        def read_namespaced_secret(self, _name: str, _ns: str) -> object:
            return types.SimpleNamespace(
                data={
                    "email": base64.b64encode(b"ops@example.com").decode(),
                    "password": base64.b64encode(b"K8sSuperSecretPass789").decode(),
                    "totpSecret": base64.b64encode(b"JBSWY3DPEHPK3PXP").decode(),
                },
                metadata=types.SimpleNamespace(
                    annotations={
                        "keeper.io/pamenvironment-uid": "CR-UID",
                        "keeper.io/manifest-configmap-uid": "CM-UID",
                    }
                ),
            )

    fake_k8s_client.CoreV1Api = FakeCoreV1Api  # type: ignore[attr-defined]
    fake_k8s.config = fake_k8s_cfg  # type: ignore[attr-defined]
    fake_k8s.client = fake_k8s_client  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "kopf", fake_kopf)
    monkeypatch.setitem(sys.modules, "kubernetes", fake_k8s)
    monkeypatch.setitem(sys.modules, "kubernetes.config", fake_k8s_cfg)
    monkeypatch.setitem(sys.modules, "kubernetes.client", fake_k8s_client)
    return _load_operator()


def test_operator_rejects_cr_borrowing_unbound_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_operator_with_fake_kopf(monkeypatch)
    assert mod is not None
    spec = {
        "manifestRef": {"configMapName": "cm"},
        "credentialsRef": {"secretName": "sec"},  # pragma: allowlist secret
        "dryRun": False,
    }
    with patch("subprocess.run") as run:
        with pytest.raises(RuntimeError, match="bound"):
            mod.reconcile(spec, "keeper-system", "attacker-pam", uid="ATTACKER-CR")
        run.assert_not_called()


def test_operator_rejects_secret_without_matching_cr_binding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace

    mod = _load_operator_with_fake_kopf(monkeypatch)
    assert mod is not None
    spec = {
        "manifestRef": {"configMapName": "cm"},
        "credentialsRef": {"secretName": "sec"},  # pragma: allowlist secret
        "dryRun": False,
    }
    api = SimpleNamespace(
        read_namespaced_config_map=lambda _name, _ns: SimpleNamespace(
            data={"manifest.yaml": "schema: keeper-vault.v1\nrecords: []\n"},
            metadata=SimpleNamespace(
                uid="CM-UID", annotations={"keeper.io/pamenvironment-uid": "CR-UID"}
            ),
        ),
        read_namespaced_secret=lambda _name, _ns: SimpleNamespace(
            data={"password": "c2VjcmV0"},  # pragma: allowlist secret
            metadata=SimpleNamespace(annotations={"keeper.io/pamenvironment-uid": "OTHER-CR"}),
        ),
    )
    monkeypatch.setattr(mod.kubernetes.client, "CoreV1Api", lambda: api)
    with patch("subprocess.run") as run:
        with pytest.raises(RuntimeError, match="bound"):
            mod.reconcile(spec, "keeper-system", "acme-pam", uid="CR-UID")
        run.assert_not_called()


def test_operator_rejects_attacker_configmap_with_same_cr_binding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace

    mod = _load_operator_with_fake_kopf(monkeypatch)
    assert mod is not None
    api = SimpleNamespace(
        read_namespaced_config_map=lambda _name, _ns: SimpleNamespace(
            data={"manifest.yaml": "schema: keeper-vault.v1\nrecords: []\n"},
            metadata=SimpleNamespace(
                uid="ATTACKER-CM", annotations={"keeper.io/pamenvironment-uid": "CR-UID"}
            ),
        ),
        read_namespaced_secret=lambda _name, _ns: SimpleNamespace(
            data={"password": "c2VjcmV0"},  # pragma: allowlist secret
            metadata=SimpleNamespace(
                annotations={
                    "keeper.io/pamenvironment-uid": "CR-UID",
                    "keeper.io/manifest-configmap-uid": "CM-UID",
                }
            ),
        ),
    )
    monkeypatch.setattr(mod.kubernetes.client, "CoreV1Api", lambda: api)
    spec = {
        "manifestRef": {"configMapName": "attacker-cm"},
        "credentialsRef": {"secretName": "sec"},  # pragma: allowlist secret
        "dryRun": False,
    }
    with patch("subprocess.run") as run:
        with pytest.raises(RuntimeError, match="ConfigMap UID"):
            mod.reconcile(spec, "keeper-system", "acme-pam", uid="CR-UID")
        run.assert_not_called()


def test_km26_k8s_operator_converged_lifecycle_and_fail_closed_redacted_errors(
    monkeypatch,
    caplog,
) -> None:  # type: ignore[no-untyped-def]
    """KM-26 / PLAN2A-KM26-01 / 041: K8s operator & reconcile enforce real _plan_to_dict envelope + post-apply convergence and scrub secrets before slicing."""
    import json
    import logging

    import pytest

    mod = _load_operator_with_fake_kopf(monkeypatch)
    assert mod is not None and mod._KOPF_AVAILABLE is True and hasattr(mod, "reconcile")

    canary_pw = "K8sSuperSecretPass789"  # pragma: allowlist secret
    canary_tok = "eyJK8sBearerCanaryToken654321"  # pragma: allowlist secret
    canary_url_pw = "K8sUrlPass321"  # pragma: allowlist secret
    creds = {
        "email": "ops@example.com",
        "password": canary_pw,
        "totpSecret": "JBSWY3DPEHPK3PXP",  # pragma: allowlist secret
    }
    spec_dry = {
        "manifestRef": {"configMapName": "cm"},
        "credentialsRef": {"secretName": "sec"},  # pragma: allowlist secret
        "dryRun": True,
    }
    spec_live = {
        "manifestRef": {"configMapName": "cm"},
        "credentialsRef": {"secretName": "sec"},  # pragma: allowlist secret
        "dryRun": False,
    }

    # 1. Positive dry_run=True preview: plan --json rc=0 and rc=2 both succeed in reconcile with real _plan_to_dict payloads.
    for plan_rc, create_cnt in ((0, 0), (2, 1)):
        with patch(
            "subprocess.run",
            return_value=MagicMock(
                returncode=plan_rc,
                stdout=_plan_json(create=create_cnt, noop=2),
                stderr="",
            ),
        ):
            rec_out = mod.reconcile(spec_dry, "keeper-system", "acme-pam", uid="CR-UID")
            assert rec_out["planSummary"]["create"] == create_cnt
            assert rec_out["planSummary"]["conflict"] == 0

    # 2. Positive converged dry_run=False: pre-plan rc=2 JSON + apply rc=0 human text + post-plan rc=0 JSON -> reconcile succeeds!
    observed_plan_paths: list[str] = []

    def converged_live_side_effect(cmd, **_kw):  # type: ignore[no-untyped-def]
        if cmd[1] == "apply":
            assert "--plan" in cmd
            assert "--expected-plan-sha256" in cmd
            assert cmd[cmd.index("--expected-plan-sha256") + 1] == _FAKE_PLAN_SHA
            assert "--auto-approve" in cmd
            observed_plan_paths.append(cmd[cmd.index("--plan") + 1])
            return MagicMock(returncode=0, stdout="Applied 1 change.\n", stderr="")
        if not hasattr(converged_live_side_effect, "plan_calls"):
            converged_live_side_effect.plan_calls = 0  # type: ignore[attr-defined]
        converged_live_side_effect.plan_calls += 1  # type: ignore[attr-defined]
        if converged_live_side_effect.plan_calls == 1:  # type: ignore[attr-defined]
            return MagicMock(
                returncode=2,
                stdout=_materialize_fake_plan_out(cmd, _plan_json(create=1, noop=1)),
                stderr="",
            )
        return MagicMock(
            returncode=0,
            stdout=_plan_json(
                noop=2,
                changes=[
                    {
                        "kind": "noop",
                        "uid_ref": "pam.a",
                        "resource_type": "pamMachine",
                        "title": "A",
                    },
                    {
                        "kind": "noop",
                        "uid_ref": "pam.b",
                        "resource_type": "pamMachine",
                        "title": "B",
                    },
                ],
            ),
            stderr="",
        )

    with patch("subprocess.run", side_effect=converged_live_side_effect):
        live_out = mod.reconcile(spec_live, "keeper-system", "acme-pam", uid="CR-UID")
        assert live_out["planSummary"] == {
            "create": 0,
            "update": 0,
            "delete": 0,
            "conflict": 0,
            "noop": 2,
        }
    assert observed_plan_paths and not pathlib.Path(observed_plan_paths[0]).exists()

    # Also verify already-clean dry_run=False (pre-plan rc=0 with 0 pending changes) succeeds without invoking apply.
    clean_live_calls: list[list[str]] = []

    def already_clean_live(cmd, **_kw):  # type: ignore[no-untyped-def]
        clean_live_calls.append(cmd)
        return MagicMock(returncode=0, stdout=_plan_json(noop=2), stderr="")

    with patch("subprocess.run", side_effect=already_clean_live):
        clean_out = mod.reconcile(spec_live, "keeper-system", "acme-pam", uid="CR-UID")
        assert clean_out["planSummary"]["noop"] == 2
        assert [c for c in clean_live_calls if "apply" in c] == []

    # 3. Apply timeout MUST NOT return prior plan rc=0 or rc=2 as success!
    def plan_ok_apply_timeout(cmd, **_kw):  # type: ignore[no-untyped-def]
        if cmd[1] == "plan":
            return MagicMock(
                returncode=2,
                stdout=_materialize_fake_plan_out(cmd, _plan_json(create=1)),
                stderr="",
            )
        raise subprocess.TimeoutExpired(cmd="keeper-manifest apply", timeout=1)

    with patch("subprocess.run", side_effect=plan_ok_apply_timeout):
        res_timeout = mod._run_keeper_manifest_apply(
            "schema: keeper-vault.v1\nrecords: []\n", creds, dry_run=False
        )
        assert res_timeout["exit_code"] == 124
        assert "error" in res_timeout["summary"]
        with pytest.raises(RuntimeError):
            mod.reconcile(spec_live, "keeper-system", "acme-pam", uid="CR-UID")

    # 4. Apply rc=2 (usage/schema error), rc=5 (partial/capability error), rc=1 -> NEVER treated as success!
    long_prefix = "y" * 600
    secret_stderr = (
        f"{long_prefix} https://admin:{canary_url_pw}@keeper.local "
        f"Bearer {canary_tok} pw={canary_pw} ksm:// secret=ksmRaw999"
    )
    caplog.set_level(logging.INFO)
    for bad_apply_rc in (2, 5, 1):

        def _plan_ok_apply_bad(cmd, _rc=bad_apply_rc, **_kw):  # type: ignore[no-untyped-def]
            if cmd[1] == "plan":
                return MagicMock(
                    returncode=2,
                    stdout=_materialize_fake_plan_out(cmd, _plan_json(create=1)),
                    stderr="",
                )
            return MagicMock(returncode=_rc, stdout="partial text\n", stderr=secret_stderr)

        with patch("subprocess.run", side_effect=_plan_ok_apply_bad):
            res_bad = mod._run_keeper_manifest_apply(
                "schema: keeper-vault.v1\nrecords: []\n", creds, dry_run=False
            )
            assert res_bad["exit_code"] == bad_apply_rc
            err_str = json.dumps(res_bad)
            assert canary_pw not in err_str
            assert canary_tok not in err_str
            assert canary_url_pw not in err_str
            with pytest.raises(RuntimeError) as rec_err:
                mod.reconcile(spec_live, "keeper-system", "acme-pam", uid="CR-UID")
            assert canary_pw not in str(rec_err.value)
            assert canary_tok not in str(rec_err.value)
            assert canary_url_pw not in str(rec_err.value)

    assert canary_pw not in caplog.text
    assert canary_tok not in caplog.text
    assert canary_url_pw not in caplog.text

    # 5. Click usage rc=2 non-JSON, empty stdout, malformed JSON, missing summary keys, bool/negative counts,
    # summary.conflict > 0, and exit-code/summary inconsistency -> fail closed in reconcile!
    for bad_plan in (
        MagicMock(returncode=2, stdout="", stderr=f"Usage: keeper-manifest plan {secret_stderr}"),
        MagicMock(returncode=0, stdout="", stderr=secret_stderr),
        MagicMock(returncode=0, stdout="not-json", stderr=secret_stderr),
        MagicMock(returncode=3, stdout=_plan_json(conflict=1), stderr=secret_stderr),
        MagicMock(returncode=5, stdout="", stderr=secret_stderr),
        # Missing summary keys (partial summary dict)
        MagicMock(returncode=0, stdout=json.dumps({"summary": {"noop": 2}}), stderr=secret_stderr),
        # Bool disguised as int
        MagicMock(
            returncode=2,
            stdout=json.dumps(
                {"summary": {"create": True, "update": 0, "delete": 0, "conflict": 0, "noop": 0}}
            ),
            stderr=secret_stderr,
        ),
        # summary.conflict > 0 even if returncode is 0 or 2
        MagicMock(returncode=0, stdout=_plan_json(conflict=1), stderr=secret_stderr),
        MagicMock(returncode=2, stdout=_plan_json(create=1, conflict=1), stderr=secret_stderr),
        # Exit-code / summary inconsistency: rc=0 with pending create=1, or rc=2 with 0 pending mutations
        MagicMock(returncode=0, stdout=_plan_json(create=1), stderr=secret_stderr),
        MagicMock(returncode=2, stdout=_plan_json(noop=2), stderr=secret_stderr),
        # Exit 0 with non-noop entry in changes list
        MagicMock(
            returncode=0,
            stdout=_plan_json(noop=1, changes=[{"kind": "delete", "uid_ref": "pam.a"}]),
            stderr=secret_stderr,
        ),
    ):
        with patch("subprocess.run", return_value=bad_plan):
            with pytest.raises(RuntimeError) as plan_err:
                mod.reconcile(spec_dry, "keeper-system", "acme-pam", uid="CR-UID")
            assert canary_pw not in str(plan_err.value)

    # 6. Partial / unconverged / malformed post-apply plan -> fail closed in reconcile!
    for bad_post in (
        MagicMock(returncode=2, stdout=_plan_json(update=1, noop=1), stderr=secret_stderr),
        MagicMock(returncode=0, stdout=_plan_json(conflict=1, noop=1), stderr=secret_stderr),
        MagicMock(returncode=0, stdout=json.dumps({"summary": {"noop": 1}}), stderr=secret_stderr),
    ):
        call_idx = [0]

        def _unconverged_post_plan(cmd, _bp=bad_post, _idx=call_idx, **_kw):  # type: ignore[no-untyped-def]
            if cmd[1] == "apply":
                return MagicMock(returncode=0, stdout="Applied partially\n", stderr="")
            _idx[0] += 1
            if _idx[0] == 1:
                return MagicMock(
                    returncode=2,
                    stdout=_materialize_fake_plan_out(cmd, _plan_json(update=1, noop=1)),
                    stderr="",
                )
            return _bp

        with patch("subprocess.run", side_effect=_unconverged_post_plan):
            with pytest.raises(RuntimeError) as unconv_err:
                mod.reconcile(spec_live, "keeper-system", "acme-pam", uid="CR-UID")
            assert canary_pw not in str(unconv_err.value)

    monkeypatch.setenv("KEEPER_MANIFEST_OPERATOR_MAX_MANIFEST_BYTES", "4")
    with pytest.raises(RuntimeError):
        mod.reconcile(spec_dry, "keeper-system", "acme-pam", uid="CR-UID")
    monkeypatch.delenv("KEEPER_MANIFEST_OPERATOR_MAX_MANIFEST_BYTES", raising=False)


def test_km26_r2_k8s_operator_accepts_real_skip_only_plan_envelopes(
    monkeypatch,
) -> None:  # type: ignore[no-untyped-def]
    """C2A-R1-ADAPTER-02: K8s operator accepts real _plan_to_dict skip-only exit-0 envelopes in preview and post-apply convergence."""
    import json

    from keeper_manifest.cli.plan_output import _plan_to_dict
    from keeper_manifest.core.planner import Change, ChangeKind, Plan

    mod = _load_operator_with_fake_kopf(monkeypatch)
    assert mod is not None and mod._KOPF_AVAILABLE is True and hasattr(mod, "reconcile")

    create_plan_json = json.dumps(
        _plan_to_dict(Plan("acme", [Change(ChangeKind.CREATE, "pam.a", "pamMachine", "A")]))
    )
    skip_plan_json = json.dumps(
        _plan_to_dict(Plan("acme", [Change(ChangeKind.SKIP, "pam.s", "pamMachine", "S")]))
    )
    spec_dry = {
        "manifestRef": {"configMapName": "cm"},
        "credentialsRef": {"secretName": "sec"},  # pragma: allowlist secret
        "dryRun": True,
    }
    spec_live = {
        "manifestRef": {"configMapName": "cm"},
        "credentialsRef": {"secretName": "sec"},  # pragma: allowlist secret
        "dryRun": False,
    }

    # 1. Preview reconcile with skip-only exit-0 plan succeeds!
    with patch(
        "subprocess.run",
        return_value=MagicMock(returncode=0, stdout=skip_plan_json, stderr=""),
    ):
        dry_res = mod.reconcile(spec_dry, "keeper-system", "acme-pam", uid="CR-UID")
        assert dry_res["planSummary"] == {
            "create": 0,
            "update": 0,
            "delete": 0,
            "conflict": 0,
            "noop": 0,
        }

    # 2. Live reconcile: pre-plan rc=2 create -> apply rc=0 -> post-plan rc=0 skip-only succeeds!
    calls: list[str] = []

    def live_skip_post(cmd, **_kw):  # type: ignore[no-untyped-def]
        calls.append(cmd[1])
        if cmd[1] == "apply":
            return MagicMock(returncode=0, stdout="Applied 1 change\n", stderr="")
        if len([c for c in calls if c == "plan"]) == 1:
            return MagicMock(
                returncode=2,
                stdout=_materialize_fake_plan_out(cmd, create_plan_json),
                stderr="",
            )
        return MagicMock(returncode=0, stdout=skip_plan_json, stderr="")

    with patch("subprocess.run", side_effect=live_skip_post):
        live_res = mod.reconcile(spec_live, "keeper-system", "acme-pam", uid="CR-UID")
        assert calls == ["plan", "apply", "plan"]
        assert live_res["planSummary"]["conflict"] == 0


@pytest.mark.parametrize("dry_run", [True, False])
def test_operator_explicit_commander_for_every_phase(dry_run: bool) -> None:
    mod = _load_operator()
    assert mod is not None
    phase_idx = [0]

    def _run(cmd, **_kw):  # type: ignore[no-untyped-def]
        phase_idx[0] += 1
        if phase_idx[0] == 1:
            return MagicMock(
                returncode=2,
                stdout=_materialize_fake_plan_out(cmd, _plan_json(create=1)),
                stderr="",
            )
        if phase_idx[0] == 2:
            assert cmd[cmd.index("--expected-plan-sha256") + 1] == _FAKE_PLAN_SHA
            assert "--plan" in cmd
            assert "--auto-approve" in cmd
            return MagicMock(returncode=0, stdout="", stderr="")
        return MagicMock(returncode=0, stdout=_plan_json(noop=1), stderr="")

    with patch("subprocess.run", side_effect=_run) as run:
        result = mod._run_keeper_manifest_apply(
            "schema: keeper-vault.v1\nrecords: []\n", {}, dry_run
        )
    assert result["ok"] is True
    assert [call.args[0][1] for call in run.call_args_list] == (
        ["plan"] if dry_run else ["plan", "apply", "plan"]
    )
    for call in run.call_args_list:
        cmd = call.args[0]
        assert cmd[cmd.index("--provider") + 1] == "commander"


@pytest.mark.parametrize(
    ("include_sha", "mode"),
    [(False, 0o600), (True, 0o644)],
)
def test_operator_refuses_live_apply_without_private_plan_and_sha(
    include_sha: bool, mode: int
) -> None:
    mod = _load_operator()
    assert mod is not None
    calls: list[list[str]] = []

    def _run(cmd, **_kw):  # type: ignore[no-untyped-def]
        calls.append(cmd)
        return MagicMock(
            returncode=2,
            stdout=_materialize_fake_plan_out(
                cmd, _plan_json(create=1), mode=mode, include_sha=include_sha
            ),
            stderr="",
        )

    with patch("subprocess.run", side_effect=_run):
        res = mod._run_keeper_manifest_apply("schema: keeper-vault.v1\nrecords: []\n", {}, False)
    assert res["ok"] is False
    assert all(c[1] != "apply" for c in calls)
