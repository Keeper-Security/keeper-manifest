"""Self-tests for ``scripts/security/check_routes_and_contracts.py``."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import MappingProxyType, SimpleNamespace

import pytest

from keeper_manifest.providers._gateway import (
    SEALED_OPERATION_CONTRACTS,
    FolderScopeMode,
)
from keeper_manifest.providers._gateway._deferred_routes import (
    DEFERRED_LEGACY_WRITE_ROUTES,
)
from scripts.security import check_routes_and_contracts as gate

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT_PATH = REPO_ROOT / "scripts" / "security" / "check_routes_and_contracts.py"


def _copy_src_tree(tmp_path: Path) -> Path:
    dest = tmp_path / "src" / "keeper_manifest"
    shutil.copytree(
        REPO_ROOT / "src" / "keeper_manifest",
        dest,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    return dest


@pytest.fixture(scope="module")
def synthetic_src_root(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """Minimal 3-file source tree matching the 4 closed deferred write sites."""
    repo_root = tmp_path_factory.mktemp("synthetic_repo")
    src_root = repo_root / "src" / "keeper_manifest"
    files = {
        "providers/_commander/pam_fast_batch.py": (
            "def _flush_records_add():\n    execute_verified_write()\n"
        ),
        "providers/_commander_handlers/enterprise.py": (
            "class EnterpriseHandler:\n"
            "    def _run_verified_scim_create(self):\n"
            "        self.execute_verified_write()\n"
        ),
        "providers/k8s_eso_provider.py": (
            "class K8sEsoProvider:\n"
            "    def apply(self):\n"
            "        self.execute_verified_write()\n"
            "        self.execute_verified_write()\n"
        ),
    }
    for rel, source in files.items():
        target = src_root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source, encoding="utf-8")
    return src_root, repo_root


def test_real_sealed_registry_passes_and_uses_mapping_proxy() -> None:
    assert isinstance(DEFERRED_LEGACY_WRITE_ROUTES, MappingProxyType)
    assert isinstance(SEALED_OPERATION_CONTRACTS, MappingProxyType)

    summary, errors = gate.check_routes_and_contracts()
    assert errors == []
    assert summary["ROUTES_AND_CONTRACTS"] == "OK"
    assert summary["SEALED_CONTRACTS_TYPE"] == "mappingproxy"
    assert summary["DEFERRED_ROUTES_TYPE"] == "mappingproxy"
    assert summary["DEFERRED_LEN"] == 4
    assert summary["QUEUED_STEP4"] == 0
    assert summary["LEGACY_VERIFIED"] == 4
    assert summary["CONTRACTS_LEN"] == 20
    assert summary["NON_FOLDER_SCOPED_LEN"] == 3
    assert summary["NON_FOLDER_SCOPED_INTENTS"] == [
        "KsmAppCreateIntent",
        "KsmAppDeleteIntent",
        "KsmClientMutateIntent",
    ]
    assert summary["NON_FOLDER_SCOPED_OPS"] == [
        "ksm.app.lifecycle",
        "ksm.app.lifecycle",
        "ksm.client.mutate",
    ]
    assert summary["AST_RUN_VERIFIED_WRITE_OUTSIDE_GW"] == 0
    assert summary["AST_EXEC_VERIFIED_WRITE_OUTSIDE_GW"] == 4


def test_cli_standalone_text_and_json_pass() -> None:
    rc_text = gate.main([])
    assert rc_text == 0

    proc_text = subprocess.run(
        [sys.executable, str(SCRIPT_PATH)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_text.returncode == 0, proc_text.stderr
    assert "DEFERRED_LEN=4" in proc_text.stdout
    assert "QUEUED_STEP4=0" in proc_text.stdout
    assert "LEGACY_VERIFIED=4" in proc_text.stdout
    assert "CONTRACTS_LEN=20" in proc_text.stdout
    assert "NON_FOLDER_SCOPED_LEN=3" in proc_text.stdout
    assert "AST_RUN_VERIFIED_WRITE_OUTSIDE_GW=0" in proc_text.stdout
    assert "AST_EXEC_VERIFIED_WRITE_OUTSIDE_GW=4" in proc_text.stdout
    assert "ROUTES_AND_CONTRACTS=OK" in proc_text.stdout

    proc_json = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--json"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_json.returncode == 0, proc_json.stderr
    payload = json.loads(proc_json.stdout)
    assert payload["ROUTES_AND_CONTRACTS"] == "OK"
    assert payload["DEFERRED_LEN"] == 4
    assert payload["CONTRACTS_LEN"] == 20
    assert payload["NON_FOLDER_SCOPED_LEN"] == 3
    assert payload["AST_EXEC_VERIFIED_WRITE_OUTSIDE_GW"] == 4
    assert payload["AST_RUN_VERIFIED_WRITE_OUTSIDE_GW"] == 0
    assert payload["ERRORS"] == []


@pytest.mark.parametrize(
    "bad_contracts",
    [
        None,
        list(SEALED_OPERATION_CONTRACTS.items()),
        tuple(SEALED_OPERATION_CONTRACTS.values()),
    ],
)
def test_rejects_non_mapping_sealed_contracts(
    bad_contracts: object, synthetic_src_root: tuple[Path, Path]
) -> None:
    src_root, repo_root = synthetic_src_root
    summary, errors = gate.check_routes_and_contracts(
        sealed_contracts=bad_contracts, src_root=src_root, repo_root=repo_root
    )
    assert summary["ROUTES_AND_CONTRACTS"] == "FAIL"
    assert summary["NON_FOLDER_SCOPED_LEN"] is None
    assert any("collections.abc.Mapping" in err for err in errors)


def test_rejects_non_mapping_deferred_routes(synthetic_src_root: tuple[Path, Path]) -> None:
    src_root, repo_root = synthetic_src_root
    summary, errors = gate.check_routes_and_contracts(
        deferred_routes=list(DEFERRED_LEGACY_WRITE_ROUTES.items()),
        src_root=src_root,
        repo_root=repo_root,
    )
    assert summary["ROUTES_AND_CONTRACTS"] == "FAIL"
    assert any("DEFERRED_LEGACY_WRITE_ROUTES" in err and "Mapping" in err for err in errors)


def test_rejects_tampered_non_folder_scoped_contract(
    synthetic_src_root: tuple[Path, Path],
) -> None:
    src_root, repo_root = synthetic_src_root

    class _FakeIntent:
        pass

    tampered = dict(SEALED_OPERATION_CONTRACTS)
    first_key = next(iter(tampered))
    orig = tampered[first_key]
    tampered[first_key] = SimpleNamespace(
        intent_type=orig.intent_type,
        operation_name=orig.operation_name,
        folder_scope_mode=FolderScopeMode.NON_FOLDER_SCOPED,
        non_folder_scope_reason="tampered",
    )
    summary, errors = gate.check_routes_and_contracts(
        sealed_contracts=MappingProxyType(tampered), src_root=src_root, repo_root=repo_root
    )
    assert summary["ROUTES_AND_CONTRACTS"] == "FAIL"
    assert any("NON_FOLDER_SCOPED_LEN mismatch" in err for err in errors)
    assert any("NON_FOLDER_SCOPED_INTENTS mismatch" in err for err in errors)

    # Also catch an unexpected extra key mismatch.
    extra = dict(SEALED_OPERATION_CONTRACTS)
    extra[_FakeIntent] = SimpleNamespace(
        intent_type=_FakeIntent,
        operation_name="fake.op",
        folder_scope_mode=FolderScopeMode.TARGET_IN_PIN,
        non_folder_scope_reason=None,
    )
    summary2, errors2 = gate.check_routes_and_contracts(
        sealed_contracts=MappingProxyType(extra), src_root=src_root, repo_root=repo_root
    )
    assert summary2["ROUTES_AND_CONTRACTS"] == "FAIL"
    assert any("CONTRACTS_LEN mismatch" in err for err in errors2)


def test_rejects_unexpected_deferred_route_or_disposition(
    synthetic_src_root: tuple[Path, Path],
) -> None:
    src_root, repo_root = synthetic_src_root
    tampered_routes = dict(DEFERRED_LEGACY_WRITE_ROUTES)
    tampered_routes[("src/keeper_manifest/providers/fake.py", "fake_fn", 1)] = (
        "legacy_verified:unexpected"
    )
    summary, errors = gate.check_routes_and_contracts(
        deferred_routes=MappingProxyType(tampered_routes),
        src_root=src_root,
        repo_root=repo_root,
    )
    assert summary["ROUTES_AND_CONTRACTS"] == "FAIL"
    assert any("DEFERRED_LEN mismatch" in err for err in errors)
    assert any("route drift" in err for err in errors)

    sealed_label = dict(DEFERRED_LEGACY_WRITE_ROUTES)
    first_key = next(iter(sealed_label))
    sealed_label[first_key] = "sealed:mislabelled"
    summary2, errors2 = gate.check_routes_and_contracts(
        deferred_routes=MappingProxyType(sealed_label),
        src_root=src_root,
        repo_root=repo_root,
    )
    assert summary2["ROUTES_AND_CONTRACTS"] == "FAIL"
    assert any("mislabeled as sealed" in err for err in errors2)

    queued_route = dict(DEFERRED_LEGACY_WRITE_ROUTES)
    queued_route[first_key] = "queued_step4"
    summary3, errors3 = gate.check_routes_and_contracts(
        deferred_routes=MappingProxyType(queued_route),
        src_root=src_root,
        repo_root=repo_root,
    )
    assert summary3["ROUTES_AND_CONTRACTS"] == "FAIL"
    assert any("QUEUED_STEP4 mismatch" in err for err in errors3)


def test_rejects_unexpected_execute_and_run_verified_write_ast_calls(tmp_path: Path) -> None:
    src_root = _copy_src_tree(tmp_path)
    planted = src_root / "providers" / "planted_unapproved_write.py"
    planted.write_text(
        "def sneak(fn):\n    fn.execute_verified_write()\n    run_verified_write()\n",
        encoding="utf-8",
    )
    summary, errors = gate.check_routes_and_contracts(src_root=src_root, repo_root=tmp_path)
    assert summary["ROUTES_AND_CONTRACTS"] == "FAIL"
    assert summary["AST_EXEC_VERIFIED_WRITE_OUTSIDE_GW"] == 5
    assert summary["AST_RUN_VERIFIED_WRITE_OUTSIDE_GW"] == 1
    assert any("AST_RUN_VERIFIED_WRITE_OUTSIDE_GW mismatch" in err for err in errors)
    assert any("AST_EXEC_VERIFIED_WRITE_OUTSIDE_GW mismatch" in err for err in errors)
    assert any("planted_unapproved_write.py" in err for err in errors)


def test_main_exits_one_on_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_fail() -> tuple[dict[str, object], list[str]]:
        return (
            {
                "DEFERRED_LEN": 4,
                "QUEUED_STEP4": 0,
                "LEGACY_VERIFIED": 4,
                "CONTRACTS_LEN": 19,
                "NON_FOLDER_SCOPED_LEN": 3,
                "NON_FOLDER_SCOPED_INTENTS": [],
                "NON_FOLDER_SCOPED_OPS": [],
                "AST_RUN_VERIFIED_WRITE_OUTSIDE_GW": 0,
                "AST_EXEC_VERIFIED_WRITE_OUTSIDE_GW": 4,
                "ROUTES_AND_CONTRACTS": "FAIL",
                "ERRORS": ["synthetic mismatch"],
            },
            ["synthetic mismatch"],
        )

    monkeypatch.setattr(gate, "check_routes_and_contracts", _fake_fail)
    assert gate.main([]) == 1
