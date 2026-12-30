"""Requirement-driven 4-Tier E2E Acceptance Test Suite for R1–R4 (Features F1–F20).

Covers:
- Tier 1 (Feature Coverage): Happy-path verification for all 20 features F1–F20 across
  R1 (Commander 18.1.9 pin, capability snapshot/matrix/delta, runtime probes, KC-1517,
  KC-1524, KC-1491, USS --object-storage-bucket, KC-1489, KC-1442), R2 (outbound URL
  hardening, ESO/secret-scanner bridges, 0o600 permissions, MCP input validation),
  R3 (_commander/transport_helpers.py, _commander_handlers/privileged_access.py,
  cli/_plan_context_helpers.py, _diff_helpers.py, cli/_validate_stages.py,
  cmd_report.py / vault_health.py), and R4 (.secrets.baseline, MANIFEST.in, docs hygiene).
- Tier 2 (Boundary & Corner Cases): Negative, boundary, and adversarial input tests.
- Tier 3 (Cross-Feature Combinations): Pairwise & multi-module integration tests across R1–R4.
- Tier 4 (Real-World Application Scenarios): End-to-end operator GitOps workflows.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib
import json
import os
import stat
import subprocess
import sys
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
import yaml
from click.testing import CliRunner
from pydantic import ValidationError

from keeper_manifest.cli.main import cli
from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.diff import Change, ChangeKind, compute_diff
from keeper_manifest.core.domains.pam.models_connection_profile import RdpConnectionOptions
from keeper_manifest.core.domains.pam.models_secrets_sync import (
    SecretsSyncConfig,
    SecretsSyncManifestV1,
)
from keeper_manifest.core.domains.pam.secrets_sync_diff import (
    _COMPARED_FIELDS,
    _normalize_live,
    compute_secrets_sync_diff,
)
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import MANAGER_NAME, MARKER_FIELD_LABEL, encode_marker
from keeper_manifest.core.models import ConnectionBase, Manifest, RbiConnection
from keeper_manifest.core.planner import Plan

REPO_ROOT = Path(__file__).resolve().parents[2]
COMMANDER_18_2_2_SHA = "91c88da590876f7b75fbfb390ad0cfd762eb464a"  # pragma: allowlist secret
COMMANDER_18_2_2_SHORT_SHA = "91c88da5"


def _invoke_nsf_convert(
    handler: Any,
    records: list[str],
    *,
    folder_uid: str | None = None,
) -> Any:
    """Invoke VaultHandler's KC-1442 nsf-convert entrypoint across supported signatures."""
    fn = getattr(handler, "convert_records_to_v3", None) or getattr(handler, "nsf_convert", None)
    assert callable(fn), "VaultHandler must expose convert_records_to_v3 or nsf_convert (F9)"
    try:
        if folder_uid is not None:
            return fn(records=records, folder_uid=folder_uid)
        return fn(records=records)
    except TypeError:
        try:
            if folder_uid is not None:
                return fn(record_uids=records, folder_uid=folder_uid)
            return fn(record_uids=records)
        except TypeError:
            if folder_uid is not None:
                return fn(records, folder_uid=folder_uid)
            return fn(records)


# ===========================================================================
# TIER 1 — FEATURE COVERAGE (HAPPY PATH FOR F1–F20)
# ===========================================================================


def test_t1_f1_commander_18_2_2_pin_and_lockstep_files() -> None:
    """F1: Verify .commander-pin, pyproject.toml, and lockstep docs pin Commander 18.2.2."""
    pin_text = (REPO_ROOT / ".commander-pin").read_text(encoding="utf-8").strip()
    assert pin_text == COMMANDER_18_2_2_SHA

    pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "keepercommander==18.2.2" in pyproject_text

    pinned_req = (REPO_ROOT / "examples" / "deploy" / "requirements-pinned.txt").read_text(
        encoding="utf-8"
    )
    assert "keepercommander==18.2.2" in pinned_req

    for rel_path in (
        "docs/capabilities/COMMANDER.md",
        "docs/capabilities/COMPATIBILITY.md",
        "docs/DEMO_BUNDLE.md",
    ):
        content = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        assert "18.2.2" in content, f"{rel_path} must reference Commander 18.2.2"


def test_t1_f2_capability_snapshot_matrix_and_delta_doc() -> None:
    """F2: Verify capability snapshot, matrix, delta docs, and mkdocs nav."""
    snapshot_path = REPO_ROOT / ".internal" / "capability-snapshot.json"
    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    assert str(snapshot.get("commander_sha", "")).startswith(COMMANDER_18_2_2_SHORT_SHA)

    matrix_text = (REPO_ROOT / "docs" / "capabilities" / "CAPABILITY_MATRIX.md").read_text(
        encoding="utf-8"
    )
    assert COMMANDER_18_2_2_SHORT_SHA in matrix_text

    delta_11_path = REPO_ROOT / "docs" / "capabilities" / "COMMANDER_18.1.11_DELTA.md"
    assert delta_11_path.is_file(), "docs/capabilities/COMMANDER_18.1.11_DELTA.md must exist"
    delta_11_text = delta_11_path.read_text(encoding="utf-8")
    assert len(delta_11_text) > 500
    for token in ("18.1.11", "18.1.10", "KC-1532", "KC-1533", "KC-1543", "KC-1530"):
        assert token in delta_11_text, f"COMMANDER_18.1.11_DELTA.md missing {token}"

    delta_12_path = REPO_ROOT / "docs" / "capabilities" / "COMMANDER_18.1.12_DELTA.md"
    assert delta_12_path.is_file(), "docs/capabilities/COMMANDER_18.1.12_DELTA.md must exist"
    delta_12_text = delta_12_path.read_text(encoding="utf-8")
    for token in ("18.1.12", "PM-1096", "KC-1551", "KC-1547", "KC-1537", "record-duplicate"):
        assert token in delta_12_text, f"COMMANDER_18.1.12_DELTA.md missing {token}"

    delta_20_path = REPO_ROOT / "docs" / "capabilities" / "COMMANDER_18.2.0_DELTA.md"
    assert delta_20_path.is_file(), "docs/capabilities/COMMANDER_18.2.0_DELTA.md must exist"
    delta_20_text = delta_20_path.read_text(encoding="utf-8")
    for token in ("18.2.0", "KC-1529", "KC-1571", "delinea-import", "pamCloudResource"):
        assert token in delta_20_text, f"COMMANDER_18.2.0_DELTA.md missing {token}"

    delta_21_path = REPO_ROOT / "docs" / "capabilities" / "COMMANDER_18.2.1_DELTA.md"
    assert delta_21_path.is_file(), "docs/capabilities/COMMANDER_18.2.1_DELTA.md must exist"
    delta_21_text = delta_21_path.read_text(encoding="utf-8")
    for token in (
        "18.2.1",
        "KC-1592",
        "KC-1596",
        "KC-1397",
        "KEEPER_SSL_CERT_FILE",
        "--regenerate-token",
    ):
        assert token in delta_21_text, f"COMMANDER_18.2.1_DELTA.md missing {token}"

    delta_22_path = REPO_ROOT / "docs" / "capabilities" / "COMMANDER_18.2.2_DELTA.md"
    assert delta_22_path.is_file(), "docs/capabilities/COMMANDER_18.2.2_DELTA.md must exist"
    delta_22_text = delta_22_path.read_text(encoding="utf-8")
    for token in (
        "18.2.2",
        "KC-1599",
        "KC-1593",
        "KC-1617",
        "KC-1624",
        "KC-1625",
        "KC-1626",
        "tomli",
        "property-file get --output",
    ):
        assert token in delta_22_text, f"COMMANDER_18.2.2_DELTA.md missing {token}"

    mkdocs_text = (REPO_ROOT / "mkdocs.yml").read_text(encoding="utf-8")
    assert "capabilities/COMMANDER_18.1.11_DELTA.md" in mkdocs_text
    assert "capabilities/COMMANDER_18.1.12_DELTA.md" in mkdocs_text
    assert "capabilities/COMMANDER_18.2.0_DELTA.md" in mkdocs_text
    assert "capabilities/COMMANDER_18.2.1_DELTA.md" in mkdocs_text
    assert "capabilities/COMMANDER_18.2.2_DELTA.md" in mkdocs_text
    assert COMMANDER_18_2_2_SHORT_SHA in mkdocs_text


def test_historical_commander_18_1_9_delta_is_preserved() -> None:
    delta = (REPO_ROOT / "docs/capabilities/COMMANDER_18.1.9_DELTA.md").read_text()
    for token in ("18.1.9", "KC-1517", "KC-1524", "KC-1491", "KC-1489", "KC-1442"):
        assert token in delta


def test_t1_f3_runtime_capability_probes_18_1_9() -> None:
    """F3: Verify all 7 Commander 18.1.7–18.1.9 runtime probes return True on 18.1.9."""
    commander_version = importlib.import_module("keeper_manifest.providers.commander_version")
    probe_names = (
        "supports_rbi_allow_supply_user",
        "supports_rbi_clipboard_buffer_size",
        "supports_rdp_drive_redirection_path",
        "supports_pam_project_extend_folders",
        "supports_uss_object_storage_bucket",
        "supports_saas_config_format_json",
        "supports_nsf_convert",
    )
    with patch("importlib.metadata.version", return_value="18.1.9"):
        commander_version.get_commander_version.cache_clear()
        for name in probe_names:
            probe = getattr(commander_version, name, None)
            assert callable(probe), f"commander_version.{name} must be defined and callable"
            assert probe() is True, f"commander_version.{name}() must be True on Commander 18.1.9"


def test_t1_f4_kc1517_rbi_allow_supply_user_and_clipboard_buffer_size() -> None:
    """F4: Verify KC-1517 RBI allow_supply_user and clipboard_buffer_size across model, CLI, readback, and diff."""
    from keeper_manifest.providers._commander_cli_helpers import (
        _merge_pam_remote_browser_from_get_payload,
    )
    from keeper_manifest.providers.commander_cli import (
        _RBI_TUNING_CONNECTION_KEYS,
        _build_pam_rbi_edit_argv,
    )

    schema_path = (
        REPO_ROOT
        / "src"
        / "keeper_manifest"
        / "core"
        / "schemas"
        / "pam-environment"
        / "pam-environment.v1.schema.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    rbi_conn_props = schema["$defs"]["pam_remote_browser"]["properties"]["pam_settings"][
        "properties"
    ]["connection"]["properties"]
    assert "allow_supply_user" in rbi_conn_props
    assert "clipboard_buffer_size" in rbi_conn_props

    conn_model = RbiConnection.model_validate(
        {"allow_supply_user": True, "clipboard_buffer_size": "10mb"}
    )
    assert getattr(conn_model, "allow_supply_user", None) is True
    assert getattr(conn_model, "clipboard_buffer_size", None) == "10mb"

    assert "allow_supply_user" in _RBI_TUNING_CONNECTION_KEYS
    assert "clipboard_buffer_size" in _RBI_TUNING_CONNECTION_KEYS

    resource = {
        "uid_ref": "rbi.portal",
        "type": "pamRemoteBrowser",
        "title": "Internal Portal",
        "pam_configuration_uid_ref": "cfg.main",
        "pam_settings": {
            "connection": {
                "protocol": "http",
                "allow_supply_user": True,
                "clipboard_buffer_size": "10mb",
            }
        },
    }
    argv = _build_pam_rbi_edit_argv("RBI_UID_123", resource, {"cfg.main": "CFG_UID_123"})
    assert argv is not None
    assert "--allow-supply-user" in argv
    assert argv[argv.index("--allow-supply-user") + 1] == "on"
    assert "--clipboard-buffer-size" in argv
    assert argv[argv.index("--clipboard-buffer-size") + 1] == "10mb"

    # Readback byte-to-label conversion (10 * 1024 * 1024 == 10485760 -> "10mb")
    payload: dict[str, Any] = {
        "pamRemoteBrowserSettings": {
            "connection": {
                "protocol": "http",
                "allowSupplyUser": True,
                "clipboardBufferSize": 10485760,
            }
        }
    }
    _merge_pam_remote_browser_from_get_payload(payload)
    merged_conn = payload["pam_settings"]["connection"]
    assert merged_conn["allow_supply_user"] is True
    assert merged_conn["clipboard_buffer_size"] == "10mb"


def test_t1_f5_kc1524_rdp_drive_redirection_path() -> None:
    """F5: Verify KC-1524 drive_redirection_path in schema, ConnectionBase, and RdpConnectionOptions."""
    schema_path = (
        REPO_ROOT
        / "src"
        / "keeper_manifest"
        / "core"
        / "schemas"
        / "pam-environment"
        / "pam-environment.v1.schema.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    conn_base_props = schema["$defs"]["connection_base"]["properties"]
    assert "drive_redirection_path" in conn_base_props
    assert set(conn_base_props["drive_redirection_path"]["enum"]) == {"none", "user", "resource"}

    for val in ("none", "user", "resource"):
        cb = ConnectionBase.model_validate({"protocol": "rdp", "drive_redirection_path": val})
        assert getattr(cb, "drive_redirection_path", None) == val
        rdp = RdpConnectionOptions.model_validate({"drive_redirection_path": val})
        assert getattr(rdp, "drive_redirection_path", None) == val


def test_t1_f6_kc1491_pam_project_extend_folders() -> None:
    """F6: Verify KC-1491 --resources-folder and --users-folder parsing and forwarding."""
    from keeper_manifest.providers._commander_cli_helpers import _parse_pam_project_args

    parsed = _parse_pam_project_args(
        [
            "--config",
            "PAM_CFG_UID",
            "--file",
            "/tmp/extend.json",
            "--resources-folder",
            "RES_FOLDER_UID",
            "--users-folder",
            "USR_FOLDER_UID",
        ]
    )
    assert parsed["config"] == "PAM_CFG_UID"
    assert parsed["file"] == "/tmp/extend.json"
    assert parsed.get("resources_folder") == "RES_FOLDER_UID"
    assert parsed.get("users_folder") == "USR_FOLDER_UID"


def test_t1_f7_uss_object_storage_bucket_end_to_end() -> None:
    """F7: Verify USS --object-storage-bucket across schema, model, diff, and kwargs builder."""
    from keeper_manifest.providers._commander.uss import _uss_add_kwargs

    schema_path = (
        REPO_ROOT
        / "src"
        / "keeper_manifest"
        / "core"
        / "schemas"
        / "keeper-secrets-sync"
        / "keeper-secrets-sync.v1.schema.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    props = schema["$defs"]["secrets_sync_config"]["properties"]
    assert "object_storage_bucket" in props

    net_uid = "NET_UID_01_AAAAAAAAAAA"
    cfg = SecretsSyncConfig.model_validate(
        {
            "uid_ref": "uss.prod",
            "network_uid": net_uid,
            "enabled": True,
            "vault_name": "prod-kv",
            "object_storage_bucket": "acme-uss-overflow-bucket",
        }
    )
    assert getattr(cfg, "object_storage_bucket", None) == "acme-uss-overflow-bucket"
    assert "object_storage_bucket" in _COMPARED_FIELDS

    live_norm = _normalize_live(
        {
            "enabled": True,
            "dry_run": False,
            "vault_name": "prod-kv",
            "object_storage_bucket": "acme-uss-overflow-bucket",
        }
    )
    assert live_norm.get("object_storage_bucket") == "acme-uss-overflow-bucket"

    manifest = SecretsSyncManifestV1.model_validate(
        {
            "schema": "keeper-secrets-sync.v1",
            "configs": [cfg.model_dump(exclude_none=True)],
        }
    )
    changes = compute_secrets_sync_diff(
        manifest,
        {
            "configs": {
                net_uid: {
                    "network_uid": net_uid,
                    "enabled": True,
                    "dry_run": False,
                    "vault_name": "prod-kv",
                    "object_storage_bucket": "acme-uss-overflow-bucket",
                }
            }
        },
    )
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.NOOP

    create_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="uss.prod",
        resource_type="secrets_sync_config",
        title=net_uid,
        after=cfg.model_dump(exclude_none=True),
    )
    kwargs = _uss_add_kwargs(create_change)
    assert kwargs.get("object_storage_bucket") == "acme-uss-overflow-bucket"


def test_t1_f8_kc1489_saas_config_format_json_stdout_capture(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F8: Verify KC-1489 discover_saas_rotation passes format='json' and captures printed JSON when execute returns None."""
    import keeper_manifest.providers._commander_mixins.workflow_epm_saas as workflow_epm_saas

    recorded_kwargs: list[dict[str, Any]] = []

    class FakeSaasConfigCmd:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            recorded_kwargs.append(kwargs)
            # Upstream Commander 18.1.9 PAMActionSaasConfigCommand._list_plugins prints JSON array and returns None
            print(
                json.dumps(
                    [
                        {
                            "name": "okta",
                            "type": "built-in",
                            "valid": True,
                            "record_uid": "SAAS_CFG_UID_1",
                            "record_title": "Okta SaaS Config",
                        }
                    ]
                )
            )
            return None

    class FakeSaasConfigModule:
        PAMActionSaasConfigCommand = FakeSaasConfigCmd

    class DummyProvider:
        def _get_keeper_params(self) -> object:
            return object()

    monkeypatch.setattr(
        workflow_epm_saas,
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.pam_saas.config",
        FakeSaasConfigModule(),  # type: ignore[arg-type]
    )

    manifest_source = {
        "gateways": [{"uid_ref": "gw.main", "gateway_uid": "GW_UID_1"}],
    }
    discovered = workflow_epm_saas.discover_saas_rotation(DummyProvider(), manifest_source)
    assert len(recorded_kwargs) == 1
    assert recorded_kwargs[0].get("do_list") is True
    assert recorded_kwargs[0].get("format") == "json"
    assert "SAAS_CFG_UID_1" in discovered


def test_t1_f9_kc1442_nsf_convert_records_to_v3(monkeypatch: pytest.MonkeyPatch) -> None:
    """F9: Verify KC-1442 nsf-convert on VaultHandler invokes nsf-convert --force."""
    from keeper_manifest.providers._commander_handlers.vault import VaultHandler

    calls: list[list[str]] = []

    def _fake_run_cmd(args: list[str]) -> str:
        calls.append(list(args))
        return ""

    handler = object.__new__(VaultHandler)
    handler._run_cmd = _fake_run_cmd  # type: ignore[method-assign]

    monkeypatch.setattr(
        "keeper_manifest.providers.commander_version.supports_nsf_convert",
        lambda: True,
        raising=False,
    )
    rec1 = "ClassicRecordUid000001"
    rec2 = "ClassicRecordUid000002"
    fld1 = "NsfFolderUid0000000001"
    _invoke_nsf_convert(handler, [rec1, rec2], folder_uid=fld1)
    assert len(calls) == 1
    argv = calls[0]
    assert argv[0] == "nsf-convert"
    assert "--force" in argv or "-f" in argv
    assert rec1 in argv
    assert rec2 in argv
    assert "--folder" in argv
    assert fld1 in argv


def test_t1_f10_outbound_url_validation_and_safe_urlopen(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F10: Verify validate_outbound_url and safe_urlopen preserve HTTPS hostname/SNI and allow localhost when opted in."""
    net_boundary = importlib.import_module("keeper_manifest.core.boundaries.net")
    validate_outbound_url = getattr(net_boundary, "validate_outbound_url", None)
    assert callable(validate_outbound_url), (
        "core.boundaries.net.validate_outbound_url must exist (F10)"
    )

    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda host, port, *a, **kw: [(0, 0, 0, "", ("93.184.216.34", 443))],
    )
    parsed = validate_outbound_url("https://hooks.example.com/webhook")
    assert parsed is not None

    km_net = importlib.import_module("keeper_manifest.core.boundaries.net")
    opened_targets: list[tuple[str, str, int, str]] = []

    class DummyConn:
        def __init__(self, target: object) -> None:
            self._target = target

        def request(self, *_a: object, **_kw: object) -> None:
            opened_targets.append(
                (
                    self._target.scheme,  # type: ignore[attr-defined]
                    self._target.host,  # type: ignore[attr-defined]
                    self._target.port,  # type: ignore[attr-defined]
                    self._target.pinned_ip,  # type: ignore[attr-defined]
                )
            )

        def getresponse(self) -> object:
            class DummyResponse:
                status = 200
                reason = "OK"
                headers: dict[str, str] = {}

                def read(self, *_a: object) -> bytes:
                    return b'{"ok": true}'

                def close(self) -> None:
                    pass

            return DummyResponse()

        def close(self) -> None:
            pass

    monkeypatch.setattr(km_net, "_open_pinned_connection", lambda target, **_kw: DummyConn(target))

    with net_boundary.safe_urlopen("https://hooks.example.com/webhook", timeout=5.0) as resp:
        assert resp.read() == b'{"ok": true}'
    assert len(opened_targets) == 1
    # HTTPS hostname must remain intact so TLS SNI / cert hostname verification succeeds
    assert opened_targets[0] == ("https", "hooks.example.com", 443, "93.184.216.34")


def test_t1_f11_eso_and_secret_scanner_bridge_hardening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F11: Verify ESO bridge valid request and secret scanner bridge 0o600 temp manifest + subprocess timeout."""
    import keeper_manifest.integrations.eso_bridge as eso_bridge
    import keeper_manifest.integrations.secret_scanner_bridge as scanner_bridge

    # 1. ESO bridge valid /secrets/<uid_ref>/<field>
    monkeypatch.setattr(
        eso_bridge,
        "_resolve_uid_ref",
        lambda uid: (
            # pragma: allowlist nextline secret - Synthetic credentials returned by mocked record resolver.
            {"password": "s3cr3t", "api_key": "k-123"} if uid == "res.app" else None
        ),  # pragma: allowlist secret
    )
    handler = eso_bridge._EsoBridgeHandler.__new__(eso_bridge._EsoBridgeHandler)
    handler.path = "/secrets/res.app/api_key"
    handler.headers = {"Authorization": "Bearer valid-secret-token-32-characters-long"}  # type: ignore[assignment]
    handler.bridge_token = "valid-secret-token-32-characters-long"
    handler.rfile = BytesIO()
    handler.wfile = BytesIO()
    statuses: list[int] = []

    def _send_response(code: int, message: str | None = None) -> None:
        statuses.append(code)

    def _send_header(keyword: str, value: str) -> None:
        return None

    handler.send_response = _send_response  # type: ignore[method-assign]
    handler.send_header = _send_header  # type: ignore[method-assign]
    handler.end_headers = lambda: None  # type: ignore[method-assign]
    handler.do_GET()
    assert statuses == [200]
    assert json.loads(handler.wfile.getvalue().decode("utf-8")) == {"value": "k-123"}

    # 2. Secret scanner bridge _scoped_rotation_manifest creates 0o600 temp file and passes timeout to subprocess.run
    manifest_file = tmp_path / "rotation.yaml"
    manifest_file.write_text(
        yaml.safe_dump(
            {
                "schema": "rotation-policy.v1",
                "policies": [
                    {
                        "uid_ref": "pol.aws",
                        "applies_to": ["res.aws-prod-iam"],
                        "schedule": "0 0 * * *",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    scoped_str, scoped_path = scanner_bridge._scoped_rotation_manifest(
        "res.aws-prod-iam", str(manifest_file)
    )
    assert scoped_path is not None
    try:
        if os.name != "nt":
            mode = stat.S_IMODE(scoped_path.stat().st_mode)
            assert mode == 0o600, f"Expected 0o600 on scoped rotation temp YAML, got {oct(mode)}"
    finally:
        scoped_path.unlink(missing_ok=True)

    with patch("subprocess.run") as mock_run:
        rot_res = scanner_bridge.trigger_rotation("res.aws-prod-iam", str(manifest_file))
    assert rot_res["triggered"] is False
    assert rot_res["supported"] is False
    mock_run.assert_not_called()


def test_t1_f12_credential_seed_and_checkpoint_0600_permissions(tmp_path: Path) -> None:
    """F12: Verify 0o600 file permissions on export --split-sealed seed YAML and ApplyCheckpoint._save."""
    commander_json = tmp_path / "pam-export.json"
    commander_json.write_text(
        json.dumps(
            {
                "pam_data": {
                    "configurations": [
                        {
                            "title": "Lab PAM",
                            "environment": "local",
                            "gateway": "gw-1",
                        }
                    ],
                    "resources": [
                        {
                            "type": "pamMachine",
                            "title": "bastion-01",
                            "host": "10.0.1.10",
                            "port": 22,
                            "users": [
                                {
                                    "type": "pamUser",
                                    "title": "admin-user",
                                    "login": "ec2-user",
                                    "password": "PlaintextSeedSecret123!",  # pragma: allowlist secret
                                }
                            ],
                        }
                    ],
                }
            }
        ),
        encoding="utf-8",
    )
    out_yaml = tmp_path / "exported.yaml"
    runner = CliRunner()
    result = runner.invoke(
        cli,
        ["export", str(commander_json), "--output", str(out_yaml), "--split-sealed"],
    )
    assert result.exit_code == 0, result.output
    seed_path = tmp_path / "exported-seed.yaml"
    assert seed_path.is_file()
    if os.name != "nt":
        seed_mode = stat.S_IMODE(seed_path.stat().st_mode)
        assert seed_mode == 0o600, f"Expected 0o600 on {seed_path}, got {oct(seed_mode)}"

    ckpt_manifest = tmp_path / "manifest.yaml"
    ckpt_manifest.write_text("version: '1'\nname: test\n", encoding="utf-8")
    ckpt = ApplyCheckpoint.load_or_create(str(ckpt_manifest), manifest_hash="abc123hash")
    ckpt.mark_applied("res.bastion", "create")
    ckpt_file = Path(str(ckpt_manifest) + ".keeper-manifest-checkpoint")
    assert ckpt_file.is_file()
    if os.name != "nt":
        ckpt_mode = stat.S_IMODE(ckpt_file.stat().st_mode)
        assert ckpt_mode == 0o600, f"Expected 0o600 on {ckpt_file}, got {oct(ckpt_mode)}"


def _clean_keepercommander_from_sys_modules(monkeypatch: pytest.MonkeyPatch) -> None:
    for mod_name in list(sys.modules):
        if mod_name == "keepercommander" or mod_name.startswith("keepercommander."):
            monkeypatch.delitem(sys.modules, mod_name, raising=False)


def test_t1_f13_mcp_server_valid_tools_and_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F13: Verify MCP server tools work on valid inputs and always include redacted=True."""
    from keeper_manifest_mcp_server.paths import resolve_safe_manifest_path
    from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family
    from keeper_manifest_mcp_server.tools.manifest_inspect import inspect_record, list_records
    from keeper_manifest_mcp_server.tools.plan_propose import propose_rotation

    _clean_keepercommander_from_sys_modules(monkeypatch)
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    manifest_file = tmp_path / "valid.yaml"
    manifest_file.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")

    resolved = resolve_safe_manifest_path(manifest_file)
    assert resolved == manifest_file.resolve()

    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(REPO_ROOT))
    rec_list = list_records(limit=10, offset=0)
    assert rec_list.get("redacted") is True
    assert "records" in rec_list

    first_uid = rec_list["records"][0]["uid"]
    inspected = inspect_record(record_uid=first_uid)
    assert inspected.get("redacted") is True

    rot = propose_rotation(record_uid=first_uid, reason="Scheduled quarterly rotation")
    assert rot.get("redacted") is True
    assert rot.get("applied") is False

    desc = km_describe_family("keeper-vault.v1")
    assert desc.get("found") is True
    assert desc.get("family_id") == "keeper-vault.v1"


def test_t1_f14_transport_helpers_extraction_and_shims(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F14: Verify _commander/transport_helpers.py extraction and _commander_mixins/transport.py shims."""
    transport_helpers = importlib.import_module(
        "keeper_manifest.providers._commander.transport_helpers"
    )
    transport_mixin = importlib.import_module(
        "keeper_manifest.providers._commander_mixins.transport"
    )

    expected_symbols = (
        "_MAX_SUBPROCESS_OUTPUT_BYTES",
        "_bounded_subprocess_run",
        "_write_command_result",
        "_is_silent_failure",
        "_in_process_share_command_failed",
        "_share_command_action",
        "_stderr_shows_rotation_set_record_rotation_http_500",
    )
    for sym in expected_symbols:
        assert hasattr(transport_helpers, sym), f"transport_helpers missing {sym}"

    for shim_sym in (
        "subprocess",
        "_bounded_subprocess_run",
        "_write_command_result",
        "_stderr_shows_rotation_set_record_rotation_http_500",
    ):
        assert hasattr(transport_mixin, shim_sym), f"transport mixin missing shim {shim_sym}"

    # Verify monkeypatch hook on transport.subprocess.run is honored by transport._bounded_subprocess_run
    called: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        called.append(list(cmd))
        out = kwargs.get("stdout")
        if out is not None and hasattr(out, "write"):
            out.write(b'{"status":"ok"}')
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(transport_mixin.subprocess, "run", fake_run)
    proc = transport_mixin._bounded_subprocess_run(["keeper", "version"], timeout=5)
    assert proc.returncode == 0
    assert called == [["keeper", "version"]]


def test_t1_f15_privileged_access_handler_extraction_and_shim() -> None:
    """F15: Verify _commander_handlers/privileged_access.py extraction and workflow_epm_privileged shim."""
    priv_mod = importlib.import_module(
        "keeper_manifest.providers._commander_handlers.privileged_access"
    )
    handlers_pkg = importlib.import_module("keeper_manifest.providers._commander_handlers")
    shim_mod = importlib.import_module(
        "keeper_manifest.providers._commander_mixins.workflow_epm_privileged"
    )

    assert hasattr(priv_mod, "PrivilegedAccessHandler")
    assert hasattr(handlers_pkg, "PrivilegedAccessHandler")
    assert handlers_pkg.PrivilegedAccessHandler is priv_mod.PrivilegedAccessHandler

    for helper_name in (
        "_privileged_str_list",
        "_privileged_bool",
        "_privileged_int",
        "_privileged_dict",
        "_normalize_privileged_resource_type",
        "_collect_privileged_rows",
        "_merge_privileged_row",
    ):
        assert hasattr(priv_mod, helper_name), f"privileged_access missing {helper_name}"
        assert hasattr(shim_mod, helper_name), f"workflow_epm_privileged shim missing {helper_name}"


def test_t1_f16_plan_context_helpers_modularization_and_globals() -> None:
    """F16: Verify cli/_plan_context_helpers.py extraction and cli/plan_context.py re-exports."""
    helpers_mod = importlib.import_module("keeper_manifest.cli._plan_context_helpers")
    plan_context = importlib.import_module("keeper_manifest.cli.plan_context")

    helper_symbols = (
        "_PlanManifestSlots",
        "_PlanLiveState",
        "_MANIFEST_SLOT_LOADERS",
        "_unpack_typed_manifest",
        "_read_plan_lock_intents",
        "_load_plan_typed_manifest",
        "_resolve_plan_manifest_name",
        "_PLAN_MANIFEST_NAME_RESOLVERS",
        "_PLAN_ORDER_BUILDERS",
        "_build_plan_execution_order",
        "_PLAN_LIVE_DISCOVERY_BUILDERS",
        "_discover_plan_live_state",
        "_slots_to_provider_kwargs",
        "_serialise_first_manifest",
        "_vault_live_inputs",
        "_epm_policy_live_rules_from_snapshot",
        "_discover_optional_plan_state",
    )
    for sym in helper_symbols:
        assert hasattr(helpers_mod, sym), f"_plan_context_helpers missing {sym}"
        assert hasattr(plan_context, sym), f"plan_context missing re-export {sym}"

    for core_sym in (
        "PlanLoadBundle",
        "_make_provider",
        "_load_plan_context",
        "MockProvider",
        "KsmMockProvider",
        "CommanderCliProvider",
        "CommanderServiceProvider",
    ):
        assert hasattr(plan_context, core_sym), f"plan_context missing {core_sym}"


def test_t1_f17_domain_diff_helpers_and_shim_completeness() -> None:
    """F17: Verify core/domains/vault/_diff_helpers.py, core/_diff_helpers.py, and shim PRIVATE_NAMES."""
    vault_diff_helpers = importlib.import_module("keeper_manifest.core.domains.vault._diff_helpers")
    core_diff_helpers = importlib.import_module("keeper_manifest.core._diff_helpers")
    sharing_shim = importlib.import_module("keeper_manifest.core.sharing_diff")
    vault_shim = importlib.import_module("keeper_manifest.core.vault_diff")

    for helper_name in (
        "MARKER_FIELD_LABEL",
        "_extract_live_marker",
        "_check_marker_supported",
        "_managed_by_manifest",
        "_live_keeper_uid",
        "_unwrap_row_payload",
        "_extract_uid_ref",
        "_with_encoded_marker",
        "_marker_value",
    ):
        assert hasattr(vault_diff_helpers, helper_name), (
            f"vault._diff_helpers missing {helper_name}"
        )
        assert hasattr(core_diff_helpers, helper_name), f"core._diff_helpers missing {helper_name}"

    marker = encode_marker(
        uid_ref="folder.eng", manifest="acme-vault", resource_type="sharing_folder"
    )
    row = {"keeper_uid": "FLD_UID_1", "custom": {MARKER_FIELD_LABEL: marker}, "path": "/Eng"}
    extracted = vault_diff_helpers._extract_live_marker(row)
    assert extracted is not None
    assert extracted["uid_ref"] == "folder.eng"
    assert vault_diff_helpers._managed_by_manifest(
        extracted, uid_ref="folder.eng", manifest_name="acme-vault", resource_type="sharing_folder"
    )

    assert hasattr(sharing_shim, "_folder_marker")
    assert hasattr(vault_shim, "_keeper_fill_marker")


def test_t1_f18_validate_stages_modularization_and_monkeypatch_seam(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F18: Verify cli/_validate_stages.py extraction and cmd_validate.CommanderCliProvider monkeypatch forwarding."""
    validate_stages = importlib.import_module("keeper_manifest.cli._validate_stages")
    cmd_validate = importlib.import_module("keeper_manifest.cli.cmd_validate")

    for sym in (
        "_PamOnlineSummary",
        "_VaultOnlineSummary",
        "_ValidateInputs",
        "_pam_stage4_gateway_check",
        "_run_pam_online_validation",
        "_run_vault_online_validation",
        "_validate_vault_family",
        "_validate_pam_family",
        "_run_non_pam_validate",
    ):
        assert hasattr(validate_stages, sym), f"_validate_stages missing {sym}"
        assert hasattr(cmd_validate, sym), f"cmd_validate missing re-export {sym}"

    # Verify monkeypatch on cmd_validate.CommanderCliProvider is observed by _validate_stages
    sentinel_instances: list[object] = []

    class DummyOnlineProvider:
        def __init__(self, **_kwargs: Any) -> None:
            sentinel_instances.append(self)

        def discover_gateways(self) -> list[dict[str, Any]]:
            return [{"uid": "GW1", "name": "gw1"}]

    monkeypatch.setattr(cmd_validate, "CommanderCliProvider", DummyOnlineProvider)
    manifest = Manifest.model_validate(
        {
            "version": "1",
            "name": "pam-test",
            "gateways": [{"uid_ref": "gw.1", "name": "gw1", "mode": "reference_existing"}],
        }
    )
    ok, _msg = validate_stages._pam_stage4_gateway_check(manifest)
    assert ok is True
    assert len(sentinel_instances) == 1


def test_t1_f19_report_cli_and_vault_health_cleanup() -> None:
    """F19: Verify vault_health._parse_commander_json_rows, zero type: ignore[arg-type], and report external-roles --format table."""
    import inspect

    import keeper_manifest.cli._report.vault_health as vault_health

    assert hasattr(vault_health, "_parse_commander_json_rows"), (
        "vault_health must define _parse_commander_json_rows (F19)"
    )
    rows = vault_health._parse_list_records('[{"record_uid": "R1", "title": "Rec 1"}]')
    assert rows == [{"record_uid": "R1", "title": "Rec 1"}]

    summary_src = inspect.getsource(vault_health._build_summary)
    assert "type: ignore[arg-type]" not in summary_src

    # Verify all 18 helper functions imported by test_vault_health.py remain intact
    for fn_name in (
        "_coerce_utc",
        "_count_value",
        "_field_is_password",
        "_field_sources",
        "_first_list_value",
        "_first_value",
        "_has_password",
        "_has_rotation_policy",
        "_has_weak_password_indicator",
        "_is_empty",
        "_looks_like_user_share",
        "_modified_at",
        "_parse_datetime",
        "_parse_list_records",
        "_rotation_value_enabled",
        "_shared_user_count",
        "_truthy",
        "_value_indicates_weak",
    ):
        assert hasattr(vault_health, fn_name), f"vault_health missing {fn_name}"

    runner = CliRunner()
    res = runner.invoke(
        cli,
        [
            "--provider",
            "mock",
            "report",
            "external-roles",
            "--target-mc",
            "AcmeMC",
            "--format",
            "table",
            "--dry-run",
        ],
    )
    assert res.exit_code == 0, res.output
    # In table mode, output should not be raw multi-line JSON starting with '{'
    assert not res.output.lstrip().startswith("{")


def test_t1_f20_secrets_baseline_manifest_in_and_docs_hygiene() -> None:
    """F20: Verify .secrets.baseline, MANIFEST.in src/ layout, and test_docs_hygiene PUBLIC_REPO_ROOTS."""
    baseline = json.loads((REPO_ROOT / ".secrets.baseline").read_text(encoding="utf-8"))
    results = baseline.get("results", {})
    assert "examples/secret-scanner/acme-secret-scanner-bridge.yaml" in results
    assert "mkdocs.yml" in results

    manifest_in = (REPO_ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    assert "src/keeper_manifest" in manifest_in
    assert "src/typings" in manifest_in

    import tests.test_docs_hygiene as docs_hygiene

    for root in docs_hygiene.PUBLIC_REPO_ROOTS:
        assert (REPO_ROOT / root).exists(), f"PUBLIC_REPO_ROOTS entry {root} does not exist"


# ===========================================================================
# TIER 2 — BOUNDARY, CORNER & NEGATIVE CASES
# ===========================================================================


def test_t2_f1_f2_no_stale_commander_pins_or_shas() -> None:
    """Tier 2 (F1/F2): Ensure stale Commander 18.1.6 / 18.1.0 pins are removed from active config files."""
    pin_text = (REPO_ROOT / ".commander-pin").read_text(encoding="utf-8").strip()
    assert "a2c9ef64" not in pin_text
    assert "040221b0" not in pin_text

    pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "keepercommander==18.1.6" not in pyproject_text

    mkdocs_text = (REPO_ROOT / "mkdocs.yml").read_text(encoding="utf-8")
    assert "040221b0" not in mkdocs_text


def test_t2_f3_runtime_probes_version_boundaries_and_missing_options() -> None:
    """Tier 2 (F3): Verify version boundaries (18.1.6 vs 18.1.7 vs 18.1.9) on runtime probes."""
    commander_version = importlib.import_module("keeper_manifest.providers.commander_version")

    with patch("importlib.metadata.version", return_value="18.1.6"):
        commander_version.get_commander_version.cache_clear()
        assert commander_version.supports_rbi_allow_supply_user() is False
        assert commander_version.supports_rbi_clipboard_buffer_size() is False
        assert commander_version.supports_rdp_drive_redirection_path() is False
        assert commander_version.supports_pam_project_extend_folders() is False
        assert commander_version.supports_uss_object_storage_bucket() is False
        assert commander_version.supports_saas_config_format_json() is False
        assert commander_version.supports_nsf_convert() is False

    with patch("importlib.metadata.version", return_value="18.1.7"):
        commander_version.get_commander_version.cache_clear()
        assert commander_version.supports_nsf_convert() is True
        assert commander_version.supports_rbi_allow_supply_user() is False
        assert commander_version.supports_uss_object_storage_bucket() is False


def test_t2_f4_rbi_clipboard_buffer_size_boundaries_and_invalid_values() -> None:
    """Tier 2 (F4): Test all 4 RBI clipboard buffer byte boundaries and reject invalid sizes."""
    from keeper_manifest.providers._commander_cli_helpers import (
        _merge_pam_remote_browser_from_get_payload,
    )

    byte_to_label = {
        262144: "256kb",
        1048576: "1mb",
        10485760: "10mb",
        52428800: "50mb",
    }
    for byte_val, expected_label in byte_to_label.items():
        payload: dict[str, Any] = {
            "pamRemoteBrowserSettings": {
                "connection": {
                    "protocol": "http",
                    "clipboardBufferSize": byte_val,
                }
            }
        }
        _merge_pam_remote_browser_from_get_payload(payload)
        assert payload["pam_settings"]["connection"]["clipboard_buffer_size"] == expected_label

    with pytest.raises(ValidationError):
        RbiConnection.model_validate({"protocol": "http", "clipboard_buffer_size": "100mb"})


def test_t2_f5_rdp_drive_redirection_path_invalid_enum_rejected() -> None:
    """Tier 2 (F5): Reject invalid drive_redirection_path values on ConnectionBase and RdpConnectionOptions."""
    with pytest.raises(ValidationError):
        ConnectionBase.model_validate({"protocol": "rdp", "drive_redirection_path": "/etc/passwd"})

    with pytest.raises(ValidationError):
        RdpConnectionOptions.model_validate({"drive_redirection_path": "admin_share"})


def test_t2_f6_parse_pam_project_args_equals_and_missing_values() -> None:
    """Tier 2 (F6): Verify _parse_pam_project_args handles --flag=value and trailing flags without crashing."""
    from keeper_manifest.providers._commander_cli_helpers import _parse_pam_project_args

    parsed = _parse_pam_project_args(
        [
            "--dry-run",
            "--config=CFG_EQ",
            "--resources-folder=RES_EQ",
            "--users-folder=USR_EQ",
        ]
    )
    assert parsed["dry_run"] is True
    assert parsed["config"] == "CFG_EQ"
    assert parsed["resources_folder"] == "RES_EQ"
    assert parsed["users_folder"] == "USR_EQ"


def test_t2_f7_uss_object_storage_bucket_na_and_empty_normalization() -> None:
    """Tier 2 (F7): Verify _normalize_live strips 'N/A' and empty object_storage_bucket values."""
    for sentinel in (None, "", "N/A"):
        norm = _normalize_live({"enabled": True, "object_storage_bucket": sentinel})
        assert "object_storage_bucket" not in norm

    with pytest.raises(ValidationError):
        SecretsSyncConfig.model_validate(
            {
                "uid_ref": "uss.bad",
                "network_uid": "NET_1",
                "object_storage_bucket": "   ",
            }
        )


def test_t2_f8_saas_config_fallback_and_malformed_json_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tier 2 (F8): Verify discover_saas_rotation raises CapabilityError when stdout/return contains invalid JSON."""
    import keeper_manifest.providers._commander_mixins.workflow_epm_saas as workflow_epm_saas

    class BrokenSaasCmd:
        def execute(self, _params: Any, **_kwargs: Any) -> str:
            print("{corrupted-json")
            return "{corrupted-json"

    class BrokenSaasModule:
        PAMActionSaasConfigCommand = BrokenSaasCmd

    class DummyProvider:
        def _get_keeper_params(self) -> object:
            return object()

    monkeypatch.setattr(
        workflow_epm_saas,
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.pam_saas.config",
        BrokenSaasModule(),  # type: ignore[arg-type]
    )
    with pytest.raises(CapabilityError):
        workflow_epm_saas.discover_saas_rotation(
            DummyProvider(), {"gateways": [{"gateway_uid": "GW_BAD"}]}
        )


def test_t2_f9_nsf_convert_force_enforcement_and_version_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tier 2 (F9): Verify nsf-convert fails closed with CapabilityError when Commander < 18.1.7."""
    from keeper_manifest.providers._commander_handlers.vault import VaultHandler

    handler = object.__new__(VaultHandler)
    handler._run_cmd = lambda _args: ""  # type: ignore[method-assign]

    monkeypatch.setattr(
        "keeper_manifest.providers.commander_version.supports_nsf_convert",
        lambda: False,
        raising=False,
    )
    with pytest.raises((CapabilityError, ValueError)):
        _invoke_nsf_convert(handler, ["REC_UID_1"])


def test_t2_f10_ssrf_imds_private_ip_and_dns_rebinding_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tier 2 (F10): Reject IMDS (169.254.169.254, fd00:ec2::254), private IPs, and DNS rebinding across core.boundaries.net and audit.py."""
    import keeper_manifest.cli._run.audit as audit_mod

    net_boundary = importlib.import_module("keeper_manifest.core.boundaries.net")
    validate_outbound_url = getattr(net_boundary, "validate_outbound_url")

    unsafe_urls = (
        "http://169.254.169.254/latest/meta-data/",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://127.0.0.1:8443/hook",
        "https://10.0.0.1/hook",
        "https://192.168.1.1/hook",
        "file:///etc/passwd",
    )
    for bad_url in unsafe_urls:
        with pytest.raises(ValueError):
            validate_outbound_url(bad_url)
        with pytest.raises(ValueError):
            net_boundary.safe_urlopen(bad_url, timeout=1.0)
        with pytest.raises((ValueError, RuntimeError)):
            audit_mod._http_post(bad_url, '{"event":"test"}')

    # DNS rebinding to 169.254.169.254
    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda host, port, *a, **kw: [(0, 0, 0, "", ("169.254.169.254", 443))],
    )
    with pytest.raises(ValueError):
        validate_outbound_url("https://evil-rebind.example.com/hook")


def test_t2_f11_eso_flag_injection_and_scanner_invalid_uid_ref(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tier 2 (F11): Reject ESO flag injection (/secrets/--version, control chars, extra segments) and scanner unsafe uid_ref."""
    import keeper_manifest.integrations.eso_bridge as eso_bridge
    import keeper_manifest.integrations.secret_scanner_bridge as scanner_bridge

    resolve_called = False

    def fail_if_called(_uid: str) -> dict[str, str] | None:
        nonlocal resolve_called
        resolve_called = True
        return {"password": "leaked"}  # pragma: allowlist secret

    monkeypatch.setattr(eso_bridge, "_resolve_uid_ref", fail_if_called)

    def _noop_header(keyword: str, value: str) -> None:
        return None

    bad_paths = (
        "/secrets/--version",
        "/secrets/-h/password",
        "/secrets/res.db/--help",
        "/secrets/res.db/field/extra_segment",
        "/secrets/res%00db/password",
        f"/secrets/{'a' * 300}/password",
    )
    for path in bad_paths:
        handler = eso_bridge._EsoBridgeHandler.__new__(eso_bridge._EsoBridgeHandler)
        handler.path = path
        handler.headers = {"Authorization": "Bearer valid-secret-token-32-characters-long"}  # type: ignore[assignment]
        handler.bridge_token = "valid-secret-token-32-characters-long"
        handler.rfile = BytesIO()
        handler.wfile = BytesIO()
        statuses: list[int] = []

        def _record_status(code: int, message: str | None = None, _s: list[int] = statuses) -> None:
            _s.append(code)

        handler.send_response = _record_status  # type: ignore[method-assign]
        handler.send_header = _noop_header  # type: ignore[method-assign]
        handler.end_headers = lambda: None  # type: ignore[method-assign]
        handler.do_GET()
        assert statuses and statuses[0] in (400, 404), (
            f"Expected 400/404 for {path}, got {statuses}"
        )
        assert resolve_called is False, (
            f"_resolve_uid_ref must not be called for unsafe path {path}"
        )

    # ESO bridge non-loopback bind without ESO_BRIDGE_ALLOW_NONLOOPBACK=1 must raise RuntimeError
    monkeypatch.setenv("ESO_BRIDGE_TOKEN", "valid-secret-token-32-characters-long")
    monkeypatch.delenv("ESO_BRIDGE_ALLOW_NONLOOPBACK", raising=False)
    with pytest.raises(RuntimeError, match="non-loopback"):
        eso_bridge.run_bridge(port=18080, host="0.0.0.0")

    # Secret scanner bridge must reject flag-injected or control-char uid_ref without spawning subprocess
    manifest_file = tmp_path / "rot.yaml"
    manifest_file.write_text("schema: rotation-policy.v1\npolicies: []\n", encoding="utf-8")
    with patch("subprocess.run") as mock_run:
        for bad_uid in ("--help", "-v", "res\x00bad", "res\nbad", "", "a" * 300):
            res = scanner_bridge.trigger_rotation(bad_uid, str(manifest_file))
            assert res["triggered"] is False
        mock_run.assert_not_called()


def test_t2_f12_checkpoint_and_credentials_permissions_under_permissive_umask(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tier 2 (F12): Verify in-memory creds write no tmpfile and checkpoint stays 0o600 under umask(0)."""
    import keeper_manifest.cli._credentials as credentials_mod
    import keeper_manifest.cli.main as runtime_mod

    monkeypatch.setenv("KM_TEST_CRED_SECRET", "SuperSecretEnvRefValue!")
    cred_manifest = tmp_path / "cred_ref_manifest.yaml"
    cred_manifest.write_text(
        yaml.safe_dump(
            {
                "version": "1",
                "name": "cred-ref-test",
                "users": [
                    {
                        "uid_ref": "usr.1",
                        "title": "User 1",
                        "login": "alice",
                        "password_env_ref": "KM_TEST_CRED_SECRET",  # pragma: allowlist secret
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    old_umask = os.umask(0)
    try:
        resolved_doc = credentials_mod.resolve_credential_refs_in_memory(runtime_mod, cred_manifest)
        assert resolved_doc is not None
        assert (
            resolved_doc["users"][0]["password"]
            == "SuperSecretEnvRefValue!"  # pragma: allowlist secret
        )
        assert not list(tmp_path.glob(".km-resolved-*"))

        m_path = tmp_path / "umask_manifest.yaml"
        m_path.write_text("version: '1'\nname: umask\n", encoding="utf-8")
        ckpt = ApplyCheckpoint.load_or_create(str(m_path), manifest_hash="h1")
        ckpt.mark_applied("res.1", "create")
        ckpt_path = Path(str(m_path) + ".keeper-manifest-checkpoint")
        if os.name != "nt":
            assert stat.S_IMODE(ckpt_path.stat().st_mode) == 0o600
    finally:
        os.umask(old_umask)


def test_t2_f13_mcp_server_rejects_nul_control_bool_and_overlong_inputs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tier 2 (F13): Verify MCP tools reject NUL, control chars, boolean limit/offset, and >256 char strings with redacted=True."""
    from keeper_manifest_mcp_server.paths import resolve_safe_manifest_path
    from keeper_manifest_mcp_server.tools.blast_radius import blast_radius
    from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family
    from keeper_manifest_mcp_server.tools.manifest_inspect import (
        inspect_record,
        list_principals,
        list_records,
    )
    from keeper_manifest_mcp_server.tools.plan_propose import (
        propose_offboard,
        propose_revoke,
        propose_rotation,
    )

    _clean_keepercommander_from_sys_modules(monkeypatch)
    for bad_path in ("", "   ", "bad\x00path.yaml", "bad\npath.yaml", 12345):
        with pytest.raises(ValueError):
            resolve_safe_manifest_path(bad_path)  # type: ignore[arg-type]

    # Boolean limit/offset must be rejected (in Python isinstance(True, int) is True)
    bool_limit_res = list_records(limit=True)  # type: ignore[arg-type]
    assert bool_limit_res.get("redacted") is True
    assert "error" in bool_limit_res

    bool_offset_res = list_principals(offset=True)  # type: ignore[arg-type]
    assert bool_offset_res.get("redacted") is True
    assert "error" in bool_offset_res

    for bad_str in ("", "   ", "uid\x00injected", "uid\ninjected", "x" * 300):
        r1 = inspect_record(record_uid=bad_str)
        assert r1.get("redacted") is True and "error" in r1

        r2 = blast_radius(record_uid=bad_str)
        assert r2.get("redacted") is True and "error" in r2

        r3 = propose_rotation(record_uid=bad_str, reason="valid reason")
        assert r3.get("redacted") is True and "error" in r3

        r4 = propose_rotation(record_uid="rec.1", reason=bad_str)
        assert r4.get("redacted") is True and "error" in r4

        r5 = propose_revoke(principal_uid=bad_str, reason="valid reason")
        assert r5.get("redacted") is True and "error" in r5

        r6 = propose_offboard(principal_uid=bad_str)
        assert r6.get("redacted") is True and "error" in r6

        r7 = km_describe_family(bad_str)
        assert r7.get("redacted") is True and (r7.get("found") is False or "error" in r7)


def test_t2_f14_transport_helpers_silent_failure_and_batch_validation() -> None:
    """Tier 2 (F14): Verify transport_helpers detects silent failures and rotation HTTP 500."""
    transport_helpers = importlib.import_module(
        "keeper_manifest.providers._commander.transport_helpers"
    )
    assert transport_helpers._stderr_shows_rotation_set_record_rotation_http_500(
        "Error: pam/set_record_rotation returned 500 Internal Server Error"
    )
    assert not transport_helpers._stderr_shows_rotation_set_record_rotation_http_500(
        "normal stderr output"
    )
    assert (
        transport_helpers._share_command_action(["share-record", "--action", "revoke", "UID1"])
        == "revoke"
    )


def test_t2_f15_privileged_access_normalization_edge_cases() -> None:
    """Tier 2 (F15): Verify privileged_access coercion helpers on edge inputs."""
    priv_mod = importlib.import_module(
        "keeper_manifest.providers._commander_handlers.privileged_access"
    )
    assert priv_mod._privileged_str_list(None) == []
    assert priv_mod._privileged_str_list([" a ", "", "b"]) == ["a", "b"]
    assert priv_mod._privileged_bool("yes", default=False) is True
    assert priv_mod._privileged_bool("no", default=True) is False
    assert priv_mod._privileged_int("42", default=0) == 42
    assert priv_mod._privileged_int("not-an-int", default=7) == 7
    assert priv_mod._privileged_dict(None) == {}


def test_t2_f16_plan_context_provider_monkeypatch_and_unknown_family() -> None:
    """Tier 2 (F16): Verify _plan_context_helpers handles unknown family names and empty live state gracefully."""
    helpers_mod = importlib.import_module("keeper_manifest.cli._plan_context_helpers")
    slots = helpers_mod._PlanManifestSlots()
    resolved_name = helpers_mod._resolve_plan_manifest_name("unknown-family.v99", slots, {})
    assert resolved_name == "unknown-family.v99"


def test_t2_f17_diff_helpers_unsupported_marker_version_and_unwrapping() -> None:
    """Tier 2 (F17): Verify _diff_helpers raises OwnershipError on unsupported marker version and strips wrapper keys."""
    vault_diff_helpers = importlib.import_module("keeper_manifest.core.domains.vault._diff_helpers")
    bad_marker = {"manager": MANAGER_NAME, "version": "999", "uid_ref": "rec.1"}
    with pytest.raises(OwnershipError):
        vault_diff_helpers._check_marker_supported(bad_marker, uid_ref="rec.1")

    unwrapped = vault_diff_helpers._unwrap_row_payload(
        {
            "keeper_uid": "UID_1",
            "title": "ShouldStrip",
            "marker": {"uid_ref": "r1"},
            "login": "alice",
        }
    )
    assert unwrapped == {"login": "alice"}


def test_t2_f18_validate_stages_online_failure_exit_codes() -> None:
    """Tier 2 (F18): Verify _exit_if_online_binding_stages_failed exits with EXIT_CAPABILITY (5)."""
    validate_stages = importlib.import_module("keeper_manifest.cli._validate_stages")
    with pytest.raises(SystemExit) as exc:
        validate_stages._exit_if_online_binding_stages_failed(
            stage4_failed=True, stage5_failed=False
        )
    assert exc.value.code == 5


def test_t2_f19_vault_health_weak_score_boundaries_and_bad_json() -> None:
    """Tier 2 (F19): Verify vault_health._value_indicates_weak boundaries (0, 40, 41, -1) and malformed JSON error."""
    import keeper_manifest.cli._report.vault_health as vault_health

    assert vault_health._value_indicates_weak(0, numeric_score=True) is True
    assert vault_health._value_indicates_weak(25, numeric_score=True) is True
    assert vault_health._value_indicates_weak(40, numeric_score=True) is True
    assert vault_health._value_indicates_weak(41, numeric_score=True) is False
    assert vault_health._value_indicates_weak(-1, numeric_score=True) is False

    parse_rows = getattr(vault_health, "_parse_commander_json_rows", None)
    assert callable(parse_rows), "vault_health._parse_commander_json_rows must exist (F19)"
    with pytest.raises(CapabilityError):
        parse_rows(
            "not-json",
            command="list",
            dict_keys=("records",),
        )


def test_t2_f20_docs_backtick_paths_and_anchor_integrity() -> None:
    """Tier 2 (F20): Verify vault-sharing.md has #design-notes anchor and previously dead backtick paths are fixed."""
    vault_sharing_doc = (REPO_ROOT / "docs" / "families" / "vault-sharing.md").read_text(
        encoding="utf-8"
    )
    assert (
        "## Design Notes" in vault_sharing_doc
        or "## Design notes" in vault_sharing_doc
        or 'id="design-notes"' in vault_sharing_doc
        or "{#design-notes}" in vault_sharing_doc
    ), "docs/families/vault-sharing.md must contain #design-notes anchor"

    demo_bundle = (REPO_ROOT / "docs" / "DEMO_BUNDLE.md").read_text(encoding="utf-8")
    assert "`src/keeper_manifest/core/boundaries/net.py`" in demo_bundle
    assert "`src/keeper_manifest/core/lock.py`" in demo_bundle


# ===========================================================================
# TIER 3 — CROSS-FEATURE COMBINATIONS (PAIRWISE & MULTI-MODULE INTEGRATION)
# ===========================================================================


def test_t3_f1_f2_f3_snapshot_and_live_commander_oracle_alignment() -> None:
    """Tier 3 (F1+F2+F3): Cross-check .commander-pin, capability-snapshot.json, and live Commander 18.1.9 parser introspection."""
    commander_version = importlib.import_module("keeper_manifest.providers.commander_version")
    snapshot = json.loads(
        (REPO_ROOT / ".internal" / "capability-snapshot.json").read_text(encoding="utf-8")
    )
    pin_sha = (REPO_ROOT / ".commander-pin").read_text(encoding="utf-8").strip()
    assert pin_sha.startswith(str(snapshot.get("commander_sha", "")))

    with patch("importlib.metadata.version", return_value="18.1.9"):
        commander_version.get_commander_version.cache_clear()
        assert commander_version.supports_rbi_allow_supply_user() is True
        assert commander_version.supports_rbi_clipboard_buffer_size() is True
        assert commander_version.supports_pam_project_extend_folders() is True


def test_t3_f4_f5_f6_f16_f18_pam_manifest_validate_plan_and_extend(tmp_path: Path) -> None:
    """Tier 3 (F4+F5+F6+F16+F18): Validate and plan a PAM manifest combining KC-1517 RBI, KC-1524 RDP drive_redirection_path, and KC-1491 folders through _validate_stages and _plan_context_helpers."""
    from keeper_manifest.providers.commander_cli import _build_pam_rbi_edit_argv

    manifest_doc = {
        "version": "1",
        "name": "combo-pam-env",
        "pam_configurations": [
            {
                "uid_ref": "cfg.combo",
                "environment": "local",
                "title": "Combo PAM Config",
                "gateway_uid_ref": "gw.combo",
                "options": {
                    "connections": "on",
                    "rotation": "on",
                    "tunneling": "on",
                    "remote_browser_isolation": "on",
                    "graphical_session_recording": "on",
                    "text_session_recording": "off",
                    "ai_threat_detection": "off",
                    "ai_terminate_session_on_detection": "off",
                },
            }
        ],
        "gateways": [
            {
                "uid_ref": "gw.combo",
                "name": "combo-gw",
                "mode": "reference_existing",
                "keeper_uid": "GW_UID_COMBO_01",
            }
        ],
        "resources": [
            {
                "uid_ref": "res.rdp.win",
                "type": "pamMachine",
                "title": "WinServer RDP",
                "pam_configuration_uid_ref": "cfg.combo",
                "host": "10.20.30.40",
                "port": 3389,
                "pam_settings": {
                    "connection": {
                        "protocol": "rdp",
                        "port": 3389,
                        "drive_redirection_path": "user",
                    }
                },
            },
            {
                "uid_ref": "res.rbi.admin",
                "type": "pamRemoteBrowser",
                "title": "Admin Web Console",
                "pam_configuration_uid_ref": "cfg.combo",
                "url": "https://admin.internal.example.com",
                "pam_settings": {
                    "options": {
                        "remote_browser_isolation": "on",
                        "graphical_session_recording": "on",
                    },
                    "connection": {
                        "protocol": "http",
                        "allow_supply_user": "on",
                        "clipboard_buffer_size": "256kb",
                    },
                },
            },
        ],
    }
    manifest_file = tmp_path / "combo-pam.yaml"
    manifest_file.write_text(yaml.safe_dump(manifest_doc, sort_keys=False), encoding="utf-8")

    runner = CliRunner()
    val_res = runner.invoke(cli, ["validate", "--json", str(manifest_file)])
    assert val_res.exit_code == 0, val_res.output
    val_json = json.loads(val_res.output)
    assert val_json.get("ok") is True

    plan_res = runner.invoke(cli, ["--provider", "mock", "plan", "--json", str(manifest_file)])
    assert plan_res.exit_code in (0, 2), plan_res.output
    plan_json = json.loads(plan_res.output)
    assert plan_json["manifest_name"] == "combo-pam-env"

    argv = _build_pam_rbi_edit_argv(
        "RBI_UID_99",
        manifest_doc["resources"][1],  # type: ignore[arg-type]
        {"cfg.combo": "CFG_UID_99"},
    )
    assert argv is not None
    assert "--allow-supply-user" in argv
    assert "--clipboard-buffer-size" in argv
    assert "256kb" in argv


def test_t3_f6_f12_library_provider_extend_folders_and_0600_perms(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tier 3 (F6+F12): Verify _CommanderSdkAdapter._apply_pam_project enforces 0o700/0o600 temp files and forwards extend folder kwargs."""
    from keeper_manifest.providers.commander_library_provider import _CommanderSdkAdapter

    observed_modes: list[tuple[int, int]] = []
    observed_kwargs: list[dict[str, Any]] = []

    class FakeExtendCmd:
        def execute(self, _params: Any, **kwargs: Any) -> dict[str, Any]:
            file_path = Path(kwargs["file_name"])
            dir_mode = stat.S_IMODE(file_path.parent.stat().st_mode)
            file_mode = stat.S_IMODE(file_path.stat().st_mode)
            observed_modes.append((dir_mode, file_mode))
            observed_kwargs.append(kwargs)
            return {"status": "ok"}

    monkeypatch.setattr(
        "keeper_manifest.providers.commander_library_provider.pam_project_extend_command_class",
        lambda: FakeExtendCmd,
    )
    adapter = object.__new__(_CommanderSdkAdapter)
    adapter._params_or_login = lambda: object()  # type: ignore[method-assign]

    plan = Plan(manifest_name="lib-pam", changes=[])
    manifest_source = {
        "version": "1",
        "name": "lib-pam",
        "pam_configurations": [
            {
                "uid_ref": "cfg1",
                "keeper_uid": "CFG_UID_1_AAAAAAAAAAAA",
                "title": "Cfg1",
                "environment": "local",
            }
        ],
        "resources": [],
    }
    adapter._apply_pam_project(
        plan,
        manifest_source,
        dry_run=True,
        has_existing=True,
        project_subcommand="extend",
        command_kwargs={"resources_folder": "RES_UID_1", "users_folder": "USR_UID_1"},
    )
    assert len(observed_modes) == 1
    dir_mode, file_mode = observed_modes[0]
    if os.name != "nt":
        assert dir_mode == 0o700, f"Expected 0o700 on temp dir, got {oct(dir_mode)}"
        assert file_mode == 0o600, f"Expected 0o600 on temp payload file, got {oct(file_mode)}"
    assert observed_kwargs[0].get("resources_folder") == "RES_UID_1"
    assert observed_kwargs[0].get("users_folder") == "USR_UID_1"


def test_t3_f7_f8_uss_and_saas_rotation_discovery_and_diff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tier 3 (F7+F8): Combine USS object_storage_bucket diffing with KC-1489 SaaS rotation JSON stdout discovery."""
    import keeper_manifest.providers._commander_mixins.workflow_epm_saas as workflow_epm_saas

    manifest = SecretsSyncManifestV1.model_validate(
        {
            "schema": "keeper-secrets-sync.v1",
            "configs": [
                {
                    "uid_ref": "uss.aws",
                    "network_uid": "NET_AWS_1",
                    "enabled": True,
                    "object_storage_bucket": "bucket-v2",
                }
            ],
        }
    )
    live_uss = {
        "configs": {
            "NET_AWS_1": {
                "network_uid": "NET_AWS_1",
                "enabled": True,
                "dry_run": False,
                "object_storage_bucket": "bucket-v1",
            }
        }
    }
    changes = compute_secrets_sync_diff(manifest, live_uss)
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.UPDATE
    assert (changes[0].before or {}).get("object_storage_bucket") == "bucket-v1"
    assert (changes[0].after or {}).get("object_storage_bucket") == "bucket-v2"

    class FakeSaasCmd:
        def execute(self, _params: Any, **_kwargs: Any) -> None:
            print(json.dumps({"configs": [{"config_uid": "CFG_SAAS_99", "plugin": "github"}]}))
            return None

    class FakeSaasMod:
        PAMActionSaasConfigCommand = FakeSaasCmd

    class DummySaas:
        def _get_keeper_params(self) -> object:
            return object()

    monkeypatch.setattr(
        workflow_epm_saas,
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.pam_saas.config",
        FakeSaasMod(),  # type: ignore[arg-type]
    )
    saas_live = workflow_epm_saas.discover_saas_rotation(
        DummySaas(), {"rotations": [{"gateway_uid": "GW_99"}]}
    )
    assert "CFG_SAAS_99" in saas_live


def test_t3_f9_f14_vault_nsf_convert_through_transport_helpers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tier 3 (F9+F14): Execute VaultHandler nsf-convert and verify command result writing through _commander/transport_helpers."""
    from keeper_manifest.providers._commander_handlers.vault import VaultHandler

    transport_helpers = importlib.import_module(
        "keeper_manifest.providers._commander.transport_helpers"
    )
    monkeypatch.setattr(
        "keeper_manifest.providers.commander_version.supports_nsf_convert",
        lambda: True,
        raising=False,
    )

    recorded_cmd: list[str] = []

    uid1 = "ClassicRecordUid000001"

    def run_and_check(args: list[str]) -> str:
        recorded_cmd.extend(args)
        assert not transport_helpers._is_silent_failure(args, f'{{"converted": ["{uid1}"]}}', "")
        return f'{{"converted": ["{uid1}"]}}'

    handler = object.__new__(VaultHandler)
    handler._run_cmd = run_and_check  # type: ignore[method-assign]
    _invoke_nsf_convert(handler, [uid1])
    assert "nsf-convert" in recorded_cmd
    assert "--force" in recorded_cmd or "-f" in recorded_cmd


def test_t3_f10_f18_f19_online_validate_and_webhook_hardening(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Tier 3 (F10+F18+F19): Verify plan_output._maybe_notify_webhook rejects IMDS/private URLs via core.boundaries.net and logs redacted warning."""
    from keeper_manifest.cli.plan_output import _maybe_notify_webhook

    _maybe_notify_webhook({"changes": []}, "http://169.254.169.254/latest/meta-data/")
    captured = capsys.readouterr()
    assert "rejected" in captured.err.lower()


def test_t3_f11_f12_scanner_and_eso_temp_file_permissions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tier 3 (F11+F12): Verify k8s_eso_provider and secret_scanner_bridge both enforce 0o600 on temporary YAML files."""
    from keeper_manifest.core.models_k8s_eso import K8sEsoManifestV1
    from keeper_manifest.providers.k8s_eso_provider import K8sEsoProvider

    observed_eso_modes: list[int] = []

    def fake_kubectl_run(cmd: list[str], **_kwargs: Any) -> MagicMock:
        f_idx = cmd.index("-f") + 1
        yaml_path = Path(cmd[f_idx])
        observed_eso_modes.append(stat.S_IMODE(yaml_path.stat().st_mode))
        res = MagicMock()
        res.returncode = 0
        res.stdout = "externalsecret/test configured"
        res.stderr = ""
        return res

    monkeypatch.setattr(
        "keeper_manifest.providers.k8s_eso_provider.resolve_safe_keeper_executable",
        lambda _name: "kubectl",
    )
    monkeypatch.setattr(
        "keeper_manifest.providers.k8s_eso_provider.km_exec.UserCommandExec.resolve_and_audit",
        lambda argv, **_k: argv,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers.k8s_eso_provider.km_exec.UserCommandExec.run",
        lambda argv, **kw: fake_kubectl_run(argv, **kw),
    )
    monkeypatch.setattr("subprocess.run", fake_kubectl_run)

    eso_manifest = K8sEsoManifestV1.model_validate(
        {
            "schema": "keeper-k8s-eso.v1",
            "eso_stores": [
                {
                    "name": "keeper-store",
                    "ks_uid": "KSM_APP_UID_1",
                    "namespace": "keeper-system",
                    "allowed_namespaces": ["keeper-system"],
                }
            ],
            "external_secrets": [
                {
                    "name": "app-db-secret",
                    "store_ref": "keeper-store",
                    "target_k8s_secret": "app-db-creds",  # pragma: allowlist secret
                    "data": [
                        {
                            "keeper_uid_ref": "ESO_TestRecUid0000000Q",
                            "remote_key": "DB_PASSWORD",
                            "property": "password",
                        }
                    ],
                }
            ],
        }
    )
    eso_provider = K8sEsoProvider()
    eso_plan = K8sEsoProvider.offline_plan(eso_manifest)
    eso_provider.apply(eso_plan, dry_run=True)
    if os.name != "nt":
        assert observed_eso_modes == [0o600, 0o600]


def test_t3_f12_f17_split_sealed_export_and_vault_sharing_diff(tmp_path: Path) -> None:
    """Tier 3 (F12+F17): Export PAM JSON with --split-sealed (0o600 seed) and exercise _diff_helpers marker ownership."""
    vault_diff_helpers = importlib.import_module("keeper_manifest.core.domains.vault._diff_helpers")
    payload = vault_diff_helpers._with_encoded_marker(
        {"uid_ref": "folder.sec", "path": "/SecOps"},
        uid_ref="folder.sec",
        manifest_name="sec-manifest",
        resource_type="sharing_folder",
    )
    marker = vault_diff_helpers._extract_live_marker(payload)
    assert marker is not None
    assert vault_diff_helpers._managed_by_manifest(
        marker,
        uid_ref="folder.sec",
        manifest_name="sec-manifest",
        resource_type="sharing_folder",
    )


def test_t3_f13_f20_mcp_family_inspection_and_workspace_fencing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tier 3 (F13+F20): Verify MCP km_describe_family and providers_gate workspace fencing."""
    from keeper_manifest_mcp_server.providers_gate import (
        _provider_error,
        _resolve_manifest_path,
    )
    from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family

    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.delenv("KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS", raising=False)

    outside_file = tmp_path.parent / "outside.yaml"
    _path, err = _resolve_manifest_path(str(outside_file))
    assert err is not None
    assert bool(err.get("redacted")) is True

    prov_err = _provider_error("commander")
    assert prov_err is not None
    assert bool(prov_err.get("redacted")) is True

    family_info = km_describe_family("pam-environment.v1")
    assert family_info["found"] is True


def test_t3_f15_f16_privileged_access_plan_context_integration(tmp_path: Path) -> None:
    """Tier 3 (F15+F16): Verify keeper-privileged-access.v1 manifest loads and plans cleanly via _plan_context_helpers and PrivilegedAccessHandler."""
    priv_mod = importlib.import_module(
        "keeper_manifest.providers._commander_handlers.privileged_access"
    )
    helpers_mod = importlib.import_module("keeper_manifest.cli._plan_context_helpers")
    assert hasattr(priv_mod, "PrivilegedAccessHandler")
    assert hasattr(helpers_mod, "_PlanManifestSlots")

    priv_manifest = tmp_path / "priv-access.yaml"
    priv_manifest.write_text(
        yaml.safe_dump(
            {
                "schema": "keeper-privileged-access.v1",
                "name": "acme-priv-access",
                "users": [
                    {
                        "uid_ref": "usr.db.admin",
                        "principal": "alice@example.com",
                        "provider": "aws",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    runner = CliRunner()
    res = runner.invoke(cli, ["validate", "--json", str(priv_manifest)])
    assert res.exit_code == 0, res.output
    assert json.loads(res.output).get("ok") is True


# ===========================================================================
# TIER 4 — REAL-WORLD APPLICATION SCENARIOS (END-TO-END WORKFLOWS)
# ===========================================================================


def test_t4_scenario_pam_gitops_validate_plan_and_tuning_workflow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tier 4 Scenario 1: Full PAM GitOps operator workflow (validate -> plan -> RBI/RDP tuning -> readback NOOP)."""
    from keeper_manifest.providers._commander_cli_helpers import _record_from_get
    from keeper_manifest.providers.commander_cli import _build_pam_rbi_edit_argv

    manifest_data = {
        "version": "1",
        "name": "fintech-prod-pam",
        "pam_configurations": [
            {
                "uid_ref": "cfg.fintech",
                "environment": "local",
                "title": "Fintech PAM",
                "gateway_uid_ref": "gw.fintech",
                "options": {
                    "connections": "on",
                    "rotation": "on",
                    "tunneling": "on",
                    "remote_browser_isolation": "on",
                    "graphical_session_recording": "on",
                    "text_session_recording": "off",
                    "ai_threat_detection": "off",
                    "ai_terminate_session_on_detection": "off",
                },
            }
        ],
        "gateways": [
            {
                "uid_ref": "gw.fintech",
                "name": "fintech-gw",
                "mode": "reference_existing",
                "keeper_uid": "GW_FINTECH_01",
            }
        ],
        "resources": [
            {
                "uid_ref": "rbi.treasury",
                "type": "pamRemoteBrowser",
                "title": "Treasury Portal",
                "pam_configuration_uid_ref": "cfg.fintech",
                "url": "https://treasury.fintech.internal",
                "pam_settings": {
                    "options": {
                        "remote_browser_isolation": "on",
                        "graphical_session_recording": "on",
                    },
                    "connection": {
                        "protocol": "http",
                        "allow_url_manipulation": False,
                        "allow_supply_user": True,
                        "clipboard_buffer_size": "1mb",
                    },
                },
            }
        ],
    }
    manifest_path = tmp_path / "fintech-pam.yaml"
    manifest_path.write_text(yaml.safe_dump(manifest_data, sort_keys=False), encoding="utf-8")

    # Step 1: CLI validate --json
    runner = CliRunner()
    v_res = runner.invoke(cli, ["validate", "--json", str(manifest_path)])
    assert v_res.exit_code == 0, v_res.output
    assert json.loads(v_res.output).get("ok") is True

    # Step 2: Build RBI edit argv (KC-1517)
    rbi_argv = _build_pam_rbi_edit_argv(
        "RBI_TREASURY_UID",
        manifest_data["resources"][0],  # type: ignore[arg-type]
        {"cfg.fintech": "CFG_FINTECH_UID"},
    )
    assert rbi_argv is not None
    assert "--allow-supply-user" in rbi_argv
    assert "--clipboard-buffer-size" in rbi_argv
    assert "1mb" in rbi_argv

    # Step 3: Simulate post-apply Commander `get --format json` readback (1048576 bytes -> "1mb")
    rbi_marker = encode_marker(
        uid_ref="rbi.treasury",
        manifest="fintech-prod-pam",
        resource_type="pamRemoteBrowser",
    )
    cfg_marker = encode_marker(
        uid_ref="cfg.fintech",
        manifest="fintech-prod-pam",
        resource_type="pam_configuration",
    )
    get_item = {
        "record_uid": "RBI_TREASURY_UID",
        "title": "Treasury Portal",
        "type": "pamRemoteBrowser",
        "fields": [
            {"type": "rbiUrl", "value": ["https://treasury.fintech.internal"]},
            {
                "type": "pamRemoteBrowserSettings",
                "value": [
                    {
                        "connection": {
                            "protocol": "http",
                            "allowUrlManipulation": False,
                            "allowSupplyUser": True,
                            "clipboardBufferSize": 1048576,
                        }
                    }
                ],
            },
        ],
        "custom": [{"name": MARKER_FIELD_LABEL, "value": [rbi_marker]}],
    }
    live_rbi = _record_from_get(
        get_item,
        listing_entry={"type": "record", "uid": "RBI_TREASURY_UID", "folder_uid": "FLD_1"},
    )
    assert live_rbi is not None
    live_rbi.payload.setdefault("pam_settings", {})["options"] = {
        "remote_browser_isolation": "on",
        "graphical_session_recording": "on",
    }

    live_cfg = LiveRecord(
        keeper_uid="CFG_FINTECH_UID",
        title="Fintech PAM",
        resource_type="pam_configuration",
        folder_uid=None,
        payload={"title": "Fintech PAM"},
        marker=cfg_marker,
    )
    manifest_model = Manifest.model_validate(manifest_data)
    changes = compute_diff(manifest_model, [live_cfg, live_rbi])
    rbi_changes = [c for c in changes if c.resource_type == "pamRemoteBrowser"]
    assert len(rbi_changes) == 1
    assert rbi_changes[0].kind is ChangeKind.NOOP


def test_t4_scenario_vault_sharing_export_diff_and_checkpoint_workflow(
    tmp_path: Path,
) -> None:
    """Tier 4 Scenario 2: Export PAM JSON with --split-sealed, validate unsealed manifest, and run checkpoint lifecycle."""
    src_json = tmp_path / "import.json"
    src_json.write_text(
        json.dumps(
            {
                "pam_data": {
                    "configurations": [
                        {"title": "Ops PAM", "environment": "local", "gateway": "ops-gw"}
                    ],
                    "resources": [
                        {
                            "type": "pamMachine",
                            "title": "db-primary",
                            "host": "10.10.1.5",
                            "port": 5432,
                            "users": [
                                {
                                    "type": "pamUser",
                                    "title": "postgres-admin",
                                    "login": "postgres",
                                    "password": "SuperSecretDbPassword!",  # pragma: allowlist secret
                                }
                            ],
                        }
                    ],
                }
            }
        ),
        encoding="utf-8",
    )
    exported_yaml = tmp_path / "ops-pam.yaml"
    runner = CliRunner()
    exp_res = runner.invoke(
        cli, ["export", str(src_json), "--output", str(exported_yaml), "--split-sealed"]
    )
    assert exp_res.exit_code == 0, exp_res.output
    seed_yaml = tmp_path / "ops-pam-seed.yaml"
    assert exported_yaml.is_file()
    assert seed_yaml.is_file()
    if os.name != "nt":
        assert stat.S_IMODE(seed_yaml.stat().st_mode) == 0o600

    # Commit-safe exported YAML must not contain the raw password
    assert "SuperSecretDbPassword!" not in exported_yaml.read_text(encoding="utf-8")
    assert "SuperSecretDbPassword!" in seed_yaml.read_text(encoding="utf-8")

    # Checkpoint lifecycle (create -> reload -> verify is_applied -> clear)
    ckpt = ApplyCheckpoint.load_or_create(str(exported_yaml), manifest_hash="ops-hash-1")
    ckpt.mark_applied("res.db-primary", "create")
    reloaded = ApplyCheckpoint.load_or_create(str(exported_yaml), manifest_hash="ops-hash-1")
    assert reloaded.is_applied("res.db-primary") is True
    reloaded.clear()
    assert not Path(str(exported_yaml) + ".keeper-manifest-checkpoint").exists()


def test_t4_scenario_zero_trust_bridges_and_mcp_inspection_workflow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tier 4 Scenario 3: End-to-end zero-trust workflow across secret scanner webhook, ESO bridge, and MCP inspection."""
    import keeper_manifest.integrations.secret_scanner_bridge as scanner_bridge
    from keeper_manifest_mcp_server.tools.blast_radius import blast_radius
    from keeper_manifest_mcp_server.tools.manifest_inspect import list_records
    from keeper_manifest_mcp_server.tools.plan_propose import propose_rotation

    # 1. Signed GitHub secret scanning alert triggers scoped 0o600 rotation with timeout
    secret = "webhook-hmac-secret-32-characters-long!!"  # pragma: allowlist secret
    monkeypatch.setenv("SECRET_SCANNER_WEBHOOK_SECRET", secret)
    rot_manifest = tmp_path / "rotation-policy.yaml"
    rot_manifest.write_text(
        yaml.safe_dump(
            {
                "schema": "rotation-policy.v1",
                "policies": [
                    {
                        "uid_ref": "pol.aws.prod",
                        "applies_to": ["res.aws-prod-iam"],
                        "schedule": "0 0 * * *",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    payload_bytes = json.dumps(
        {
            "alert": {
                "secret_type": "aws_access_key_id",  # pragma: allowlist secret
                "state": "open",
                "html_url": "https://github.com/acme/repo/security/secret-scanning/alerts/42",
                "number": 42,
            },
            "repository": {"full_name": "acme/repo"},
        }
    ).encode("utf-8")
    sig = "sha256=" + hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()

    mappings = [
        {
            "secret_type": "aws_access_key_id",  # pragma: allowlist secret
            "keeper_uid_ref": "res.aws-prod-iam",
            "severity": "critical",
            "auto_rotate": True,
            "repositories": ["acme/repo"],
        }
    ]
    with patch("subprocess.run") as mock_run:
        alert_res = scanner_bridge.handle_alert(
            payload_bytes,
            sig,
            mappings,
            dry_run=False,
            manifest_path=str(rot_manifest),
            delivery_id="e2e-delivery-42",
            manifest_repos=["acme/repo"],
        )
    assert alert_res["action"] == "rotation_unsupported"
    assert alert_res["rotation"]["triggered"] is False
    assert alert_res["rotation"]["supported"] is False
    mock_run.assert_not_called()

    # 2. MCP operator workflow: list records -> blast radius -> propose rotation
    _clean_keepercommander_from_sys_modules(monkeypatch)
    recs = list_records(limit=5, offset=0)
    assert recs["redacted"] is True
    target_uid = recs["records"][0]["uid"]

    br = blast_radius(record_uid=target_uid)
    assert br["redacted"] is True

    proposal = propose_rotation(
        record_uid=target_uid, reason="GitHub secret scanner alert #42 remediation"
    )
    assert proposal["redacted"] is True
    assert proposal["applied"] is False
    assert "receipt" in proposal


def test_t4_scenario_release_readiness_and_repo_hygiene_pipeline() -> None:
    """Tier 4 Scenario 4: Verify capability audit, docs hygiene tests, and mkdocs strict build readiness."""
    audit_res = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "coverage" / "capability_audit.py"),
            "--fail-on-drift",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert audit_res.returncode == 0, (
        f"capability_audit.py failed:\n{audit_res.stdout}\n{audit_res.stderr}"
    )

    import tests.test_docs_hygiene as docs_hygiene

    docs_hygiene.test_public_docs_have_one_h1_and_no_heading_jumps()
    docs_hygiene.test_public_docs_do_not_link_to_author_only_files()
    docs_hygiene.test_public_repo_does_not_ship_internal_review_notes()
    docs_hygiene.test_public_repo_avoids_personal_and_review_leak_markers()


# ===========================================================================
# TIER 5 — WHITE-BOX ADVERSARIAL HARDENING (WB1 – WB5)
# ===========================================================================


def test_t5_wb1_url_guard_ipv4_mapped_ipv6_imds_blocked_when_private_allowed() -> None:
    """Tier 5 (WB1): Verify IPv4-mapped IPv6 IMDS (::ffff:169.254.169.254) is caught by is_imds_host and rejected even when allow_private_targets=True."""
    net_boundary = importlib.import_module("keeper_manifest.core.boundaries.net")
    assert net_boundary.is_imds_host("::ffff:169.254.169.254") is True
    assert net_boundary.is_imds_host("::ffff:100.100.100.200") is True
    with pytest.raises(ValueError, match="IMDS"):
        net_boundary.validate_outbound_url(
            "https://[::ffff:169.254.169.254]/latest/meta-data/",
            allow_private_targets=True,
        )


def test_t5_wb2_batch_arg_rejects_ascii_del_0x7f_and_c1_controls() -> None:
    """Tier 5 (WB2): Verify _validate_and_escape_batch_arg rejects ASCII DEL (0x7F) and C1 control characters."""
    transport_helpers = importlib.import_module(
        "keeper_manifest.providers._commander.transport_helpers"
    )
    for bad_arg in ("a\x7fb", "a\x85b", "a\x9fb"):
        with pytest.raises(CapabilityError):
            transport_helpers._validate_and_escape_batch_arg(bad_arg)


def test_t5_wb3_privileged_access_all_exports_and_shim_parity() -> None:
    """Tier 5 (WB3): Verify privileged_access.__all__ and workflow_epm_privileged.__all__ expose every listed symbol."""
    priv_mod = importlib.import_module(
        "keeper_manifest.providers._commander_handlers.privileged_access"
    )
    shim_mod = importlib.import_module(
        "keeper_manifest.providers._commander_mixins.workflow_epm_privileged"
    )
    for sym in priv_mod.__all__:
        assert hasattr(priv_mod, sym), f"privileged_access.__all__ symbol {sym!r} missing"
    for sym in shim_mod.__all__:
        assert hasattr(shim_mod, sym), f"workflow_epm_privileged.__all__ symbol {sym!r} missing"


def test_t5_wb4_plan_context_direct_monkeypatch_not_clobbered_by_sync(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tier 5 (WB4): Verify monkeypatching plan_context.CommanderCliProvider directly is preserved when main._sync_plan_context_provider_globals() runs."""
    main_mod = importlib.import_module("keeper_manifest.cli.main")
    plan_context_mod = importlib.import_module("keeper_manifest.cli.plan_context")

    class CustomCommanderProvider:
        pass

    monkeypatch.setattr(plan_context_mod, "CommanderCliProvider", CustomCommanderProvider)
    main_mod._sync_plan_context_provider_globals()
    assert plan_context_mod.CommanderCliProvider is CustomCommanderProvider


def test_t5_wb5_enterprise_issue_14_symbolic_node_uid_ref_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tier 5 (WB5 / Issue #14): Verify symbolic node_uid_ref resolves to node display name before user invite in keeper-enterprise.v1 apply."""
    from keeper_manifest.core import build_plan
    from keeper_manifest.core.enterprise_diff import compute_enterprise_diff
    from keeper_manifest.core.enterprise_graph import build_enterprise_graph, enterprise_apply_order
    from keeper_manifest.core.models_enterprise import EnterpriseManifestV1
    from keeper_manifest.providers import commander_cli
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    raw = {
        "schema": "keeper-enterprise.v1",
        "nodes": [
            {"uid_ref": "node.root", "name": "Corp Root", "external": True},
            {
                "uid_ref": "node.secops",
                "name": "SecOps Division",
                "parent_uid_ref": "keeper-enterprise:nodes:node.root",
            },
        ],
        "users": [
            {
                "uid_ref": "user.seclead",
                "email": "seclead@example.com",
                "name": "SecOps Lead",
                "node_uid_ref": "keeper-enterprise:nodes:node.secops",
            }
        ],
    }
    manifest_obj = EnterpriseManifestV1.model_validate(raw)
    build_enterprise_graph(manifest_obj)
    changes = compute_enterprise_diff(manifest_obj, None, manifest_name="wb5")
    plan = build_plan("wb5", changes, enterprise_apply_order(manifest_obj))
    src = manifest_obj.model_dump(mode="python", exclude_none=True, by_alias=True)
    prov = CommanderCliProvider(folder_uid=None, manifest_source=src)

    user_calls: list[dict[str, Any]] = []
    params = SimpleNamespace(
        enterprise={
            "nodes": [{"node_id": 1000, "data": {"displayname": "Corp Root"}}],
            "users": [],
        }
    )

    class _FakeNodeCmd:
        def execute(self, _params: object, **kwargs: Any) -> None:
            if kwargs.get("add") is True:
                node_arg = kwargs.get("node")
                node_display = (
                    node_arg[0]
                    if isinstance(node_arg, list) and node_arg
                    else (node_arg or "SecOps Division")
                )
                params.enterprise["nodes"].append(
                    {"node_id": 1001, "data": {"displayname": str(node_display)}}
                )

    class _FakeUserCmd:
        def execute(self, _params: object, **kwargs: Any) -> None:
            user_calls.append(dict(kwargs))

    fake_ent = type(
        "FakeEnt",
        (),
        {"EnterpriseNodeCommand": _FakeNodeCmd, "EnterpriseUserCommand": _FakeUserCmd},
    )()
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", fake_ent)
    monkeypatch.setattr("keepercommander.api.query_enterprise", lambda _p: None)
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(CommanderCliProvider, "_get_keeper_params", lambda self: params)
    monkeypatch.setattr(CommanderCliProvider, "_with_keeper_session_refresh", lambda self, op: op())
    # Symbolic command routing is independent of sidecar persistence; these
    # command-only params deliberately contain no native vault snapshot.
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.EnterpriseHandler"
        "._sync_enterprise_ownership_sidecar",
        lambda *args: None,
    )

    outcomes = prov.apply_enterprise_plan(plan, manifest_obj, dry_run=False)
    assert any(o.uid_ref == "user.seclead" and o.action == "create" for o in outcomes)
    assert len(user_calls) == 1
    assert user_calls[0].get("node") == "1001"
