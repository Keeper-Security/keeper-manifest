"""KM-31: Pinned Commander SDK contract tests (offline, zero live/network calls)."""

from __future__ import annotations

import inspect
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from google.protobuf.descriptor import FieldDescriptor

REPO_ROOT = Path(__file__).resolve().parents[2]
EXPECTED_COMMANDER_PIN = "91c88da590876f7b75fbfb390ad0cfd762eb464a"  # pragma: allowlist secret


def _is_40_hex(val: str) -> bool:
    return len(val) == 40 and all(c in "0123456789abcdef" for c in val)


def _verify_commander_sdk_provenance(kc_file: Path, expected_pin: str) -> dict[str, str]:
    """Require affirmative exact-pin provenance for imported keepercommander; never fall back to version alone."""
    assert _is_40_hex(expected_pin), f"invalid expected_pin {expected_pin!r}"
    kc_path = Path(kc_file).resolve()
    assert kc_path.is_file(), f"keepercommander.__file__ does not exist: {kc_path}"
    assert kc_path.name == "__init__.py", (
        f"keepercommander.__file__ must be package __init__.py, got {kc_path}"
    )
    assert kc_path.parent.name == "keepercommander", (
        f"keepercommander.__file__ must reside under keepercommander/, got {kc_path}"
    )
    assert not kc_path.is_relative_to((REPO_ROOT / "src").resolve()), (
        f"keepercommander must resolve outside repo src/: {kc_path}"
    )

    source_root = kc_path.parent.parent
    verified: dict[str, str] = {}

    # 1. Snapshot provenance metadata in (source_root, source_root.parent)
    for cand_dir in (source_root, source_root.parent):
        for meta_name in ("provenance.json", "pin-metadata.json"):
            meta_path = cand_dir / meta_name
            if not meta_path.is_file():
                continue
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            assert isinstance(meta, dict), f"{meta_path} must contain a JSON object"
            sdk_path_raw = meta.get("sdk_path")
            declared_sdk = None
            if sdk_path_raw is not None:
                assert isinstance(sdk_path_raw, str) and sdk_path_raw.strip(), (
                    f"{meta_path} sdk_path must be a nonempty path string"
                )
                declared_sdk = Path(sdk_path_raw)
                if not declared_sdk.is_absolute():
                    declared_sdk = cand_dir / declared_sdk
                assert declared_sdk.resolve() == source_root, (
                    f"{meta_path} sdk_path {declared_sdk} != imported source_root {source_root}"
                )
            if cand_dir == source_root.parent:
                expected_child = (cand_dir / "source").resolve()
                has_bound_sdk = declared_sdk is not None and declared_sdk.resolve() == source_root
                assert source_root == expected_child or has_bound_sdk, (
                    f"parent {meta_path} does not bind imported source_root {source_root}"
                )
            pin_val = str(meta.get("pin") or meta.get("commit") or "").strip()
            assert _is_40_hex(pin_val), (
                f"{meta_path} missing 40-char lowercase hex pin/commit (got {pin_val!r})"
            )
            assert pin_val == expected_pin, (
                f"{meta_path} pin {pin_val} != .commander-pin {expected_pin}"
            )
            verified[f"{meta_name}:{cand_dir.name}"] = pin_val

    # 2. Direct git checkout at source_root
    if (source_root / ".git").exists():
        proc = subprocess.run(
            ["git", "-C", str(source_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        assert proc.returncode == 0, f"git rev-parse HEAD failed in {source_root}: {proc.stderr}"
        git_sha = proc.stdout.strip()
        assert _is_40_hex(git_sha) and git_sha == expected_pin, (
            f"git HEAD {git_sha!r} in {source_root} != .commander-pin {expected_pin}"
        )
        verified["git_head"] = git_sha

    # 3. Non-editable VCS direct_url.json in adjacent dist-info
    for durl_path in sorted(source_root.glob("keepercommander-*.dist-info/direct_url.json")):
        durl = json.loads(durl_path.read_text(encoding="utf-8"))
        assert isinstance(durl, dict), f"{durl_path} must contain a JSON object"
        assert not (durl.get("dir_info") or {}).get("editable"), (
            f"editable direct_url.json at {durl_path} is not immutable commit provenance"
        )
        commit_id = str((durl.get("vcs_info") or {}).get("commit_id") or "").strip()
        assert _is_40_hex(commit_id) and commit_id == expected_pin, (
            f"{durl_path} vcs_info.commit_id {commit_id!r} != .commander-pin {expected_pin}"
        )
        verified[f"direct_url:{durl_path.parent.name}"] = commit_id

    if not verified:
        raise AssertionError(
            f"keepercommander at {kc_path} lacks affirmative exact-pin provenance "
            f"({expected_pin}); version-only fallback is forbidden"
        )
    return verified


def test_km31_commander_pin_file_and_imported_sdk_provenance() -> None:
    """KM-31: .commander-pin matches exact 40-char SHA, version 18.2.2, pyproject pin, and affirmative source provenance."""
    import importlib.metadata

    import keepercommander

    pin_path = REPO_ROOT / ".commander-pin"
    assert pin_path.is_file()
    pin_sha = pin_path.read_text(encoding="utf-8").strip()
    assert pin_sha == EXPECTED_COMMANDER_PIN
    assert _is_40_hex(pin_sha)

    # Version + pyproject.toml pin alignment AND mandatory affirmative exact-pin source provenance.
    assert importlib.metadata.version("keepercommander") == "18.2.2"
    pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "keepercommander==18.2.2" in pyproject_text

    assert keepercommander.__file__ is not None
    provenance = _verify_commander_sdk_provenance(Path(keepercommander.__file__), pin_sha)
    assert provenance and all(v == pin_sha for v in provenance.values())


def test_km31_unproven_or_mismatched_sdk_origin_is_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C2B-SDK-01: External origins without affirmative pin provenance or with wrong SHA fail explicitly."""
    import keepercommander

    # Case A: Real external package layout with NO provenance metadata -> MUST fail (never pass on version 18.2.2 alone).
    unproven_init = tmp_path / "unproven" / "site-packages" / "keepercommander" / "__init__.py"
    unproven_init.parent.mkdir(parents=True)
    unproven_init.write_text("__version__ = '18.2.2'\n", encoding="utf-8")
    monkeypatch.setattr(keepercommander, "__file__", str(unproven_init))
    with pytest.raises(AssertionError, match="affirmative exact-pin provenance"):
        test_km31_commander_pin_file_and_imported_sdk_provenance()

    # Case B: Unrelated non-package external file -> MUST fail.
    unrelated = tmp_path / "unrelated.py"
    unrelated.write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(keepercommander, "__file__", str(unrelated))
    with pytest.raises(AssertionError):
        test_km31_commander_pin_file_and_imported_sdk_provenance()

    # Case C: Snapshot provenance.json with wrong 40-char SHA -> MUST fail.
    bad_prov_root = tmp_path / "badprov"
    bad_prov_init = bad_prov_root / "source" / "keepercommander" / "__init__.py"
    bad_prov_init.parent.mkdir(parents=True)
    bad_prov_init.write_text("__version__ = '18.2.2'\n", encoding="utf-8")
    (bad_prov_root / "provenance.json").write_text(
        json.dumps({"pin": "0" * 40, "sdk_path": str(bad_prov_root / "source")}),
        encoding="utf-8",
    )
    monkeypatch.setattr(keepercommander, "__file__", str(bad_prov_init))
    with pytest.raises(AssertionError):
        test_km31_commander_pin_file_and_imported_sdk_provenance()

    # Case D: pin-metadata.json with wrong commit SHA -> MUST fail.
    bad_meta_root = tmp_path / "badmeta"
    bad_meta_init = bad_meta_root / "keepercommander" / "__init__.py"
    bad_meta_init.parent.mkdir(parents=True)
    bad_meta_init.write_text("__version__ = '18.2.2'\n", encoding="utf-8")
    (bad_meta_root / "pin-metadata.json").write_text(
        json.dumps({"commit": "f" * 40}),
        encoding="utf-8",
    )
    monkeypatch.setattr(keepercommander, "__file__", str(bad_meta_init))
    with pytest.raises(AssertionError):
        test_km31_commander_pin_file_and_imported_sdk_provenance()


def test_km31_ci_test_job_wires_pinned_commander_provenance() -> None:
    """C2B-SDK-01: CI test job provides trusted exact-pin Commander provenance and preserves triggers."""
    import yaml

    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    ci_doc = yaml.safe_load(ci_path.read_text(encoding="utf-8"))
    assert isinstance(ci_doc, dict)

    on_block = ci_doc.get("on") or ci_doc.get(True)
    assert isinstance(on_block, dict)
    for trig in ("push", "pull_request"):
        ignored = on_block[trig].get("paths-ignore") or []
        assert set(ignored) <= {
            "LICENSE",
            ".github/ISSUE_TEMPLATE/**",
            ".github/PULL_REQUEST_TEMPLATE.md",
        }, f"{trig} paths-ignore may only exclude narrow non-product metadata: {ignored}"

    test_job = ci_doc["jobs"]["test"]
    steps = test_job["steps"]
    step_blobs = [json.dumps(s) for s in steps]
    joined = "\n".join(step_blobs)

    assert ".commander-pin" in joined, "CI test job must read .commander-pin"
    assert "Keeper-Security/Commander" in joined
    assert "^[0-9a-f]{40}$" in joined
    assert "provenance.json" in joined, (
        "CI test job must materialize provenance.json for exact-pin contract"
    )

    gate_steps = [
        s for s in steps if isinstance(s.get("run"), str) and "run_local_gates.sh" in s["run"]
    ]
    assert len(gate_steps) == 1
    gate_env = gate_steps[0].get("env") or {}
    assert gate_env.get("PYTHONPATH") == "${{ runner.temp }}/Commander", (
        "CI test job must pass pinned Commander checkout on PYTHONPATH to run_local_gates.sh"
    )

    clone_step = next(s for s in steps if s.get("name") == "Clone Commander at pinned SHA")
    assert clone_step["env"] == {
        "EXPECTED_PIN": "${{ steps.pin.outputs.sha }}",
        "COMMANDER_DIR": "${{ runner.temp }}/Commander",
    }
    assert (
        'fetch --depth=1 https://github.com/Keeper-Security/Commander.git "$EXPECTED_PIN"'
        in clone_step["run"]
    )
    assert "switch --detach FETCH_HEAD" in clone_step["run"]
    proof_step = next(s for s in steps if "provenance metadata" in s.get("name", ""))
    assert 'git -C "$COMMANDER_DIR" rev-parse HEAD' in proof_step["run"]
    assert '"$actual_sha" != "$EXPECTED_PIN"' in proof_step["run"]


def test_km31_ci_checkout_action_does_not_target_runner_temp() -> None:
    """actions/checkout rejects paths outside GITHUB_WORKSPACE, including runner.temp."""
    import yaml

    ci_doc = yaml.safe_load((REPO_ROOT / ".github/workflows/ci.yml").read_text())
    for step in ci_doc["jobs"]["test"]["steps"]:
        if str(step.get("uses", "")).startswith("actions/checkout@"):
            checkout_path = step.get("with", {}).get("path", ".")
            assert "runner.temp" not in checkout_path
            assert not Path(checkout_path).is_absolute()


def test_km31_snapshot_provenance_rejects_nonexistent_declared_sdk_path(tmp_path: Path) -> None:
    source_root = tmp_path / "source"
    init = source_root / "keepercommander/__init__.py"
    init.parent.mkdir(parents=True)
    init.write_text("", encoding="utf-8")
    (source_root / "provenance.json").write_text(
        json.dumps({"pin": EXPECTED_COMMANDER_PIN, "sdk_path": str(tmp_path / "missing")}),
        encoding="utf-8",
    )
    with pytest.raises(AssertionError, match="sdk_path"):
        _verify_commander_sdk_provenance(init, EXPECTED_COMMANDER_PIN)


@pytest.mark.parametrize("evidence", ["provenance.json", "pin-metadata.json", "direct_url.json"])
@pytest.mark.parametrize("wrong_pin", [False, True])
def test_km31_exact_pin_provenance_evidence_controls(
    tmp_path: Path, evidence: str, wrong_pin: bool
) -> None:
    source_root = tmp_path / "site-packages"
    init = source_root / "keepercommander/__init__.py"
    init.parent.mkdir(parents=True)
    init.write_text("", encoding="utf-8")
    pin = "0" * 40 if wrong_pin else EXPECTED_COMMANDER_PIN
    if evidence == "direct_url.json":
        meta_path = source_root / "keepercommander-18.2.2.dist-info" / evidence
        meta_path.parent.mkdir()
        payload = {"vcs_info": {"vcs": "git", "commit_id": pin}}
    else:
        meta_path = source_root / evidence
        payload = {"commit": pin}
    meta_path.write_text(json.dumps(payload), encoding="utf-8")
    if wrong_pin:
        with pytest.raises(AssertionError, match=r"!= \.commander-pin"):
            _verify_commander_sdk_provenance(init, EXPECTED_COMMANDER_PIN)
    else:
        assert _verify_commander_sdk_provenance(init, EXPECTED_COMMANDER_PIN)


def test_km31_capability_profile_matches_probed_pinned_sdk_surfaces() -> None:
    """KM-31/KM-14: Runtime CapabilityProfile agrees with real pinned Commander SDK probes."""
    from keeper_manifest.core.capabilities import KNOWN_SDK_CAPABILITIES, CapabilityProfile
    from keeper_manifest.providers import commander_version

    commander_version.get_commander_version.cache_clear()
    profile = commander_version.build_commander_capability_profile(provider="commander")
    assert isinstance(profile, CapabilityProfile)
    assert profile.schema_version == 1
    assert profile.version_tuple == (18, 2, 2)
    assert "sdk_installed" in KNOWN_SDK_CAPABILITIES
    for required_cap in (
        "sdk_installed",
        "pam_project_export",
        "rotation_info_json",
        "pam_connection_ai",
        "pam_project_kcm_commands",
        "pam_project_cyberark_import",
        "pam_config_github",
        "pam_config_hashicorp",
        "pam_cnapp",
        "notification_center",
        "nhi_report",
        "secrets_manager_token_add",
        "secrets_manager_usage_report",
        "proto_api_request",
        "proto_enterprise",
        "proto_pam",
    ):
        assert required_cap in KNOWN_SDK_CAPABILITIES
        assert profile.supports_capability(required_cap) is True, (
            f"Pinned Commander 18.2.2 must satisfy capability {required_cap!r}"
        )


@pytest.mark.parametrize(
    "module_name,class_name,expected_options,expected_dests,expected_choices",
    [
        (
            "keepercommander.commands.pam_import.cyberark_import",
            "CyberArkPAMImportCommand",
            ("--config", "--gateway", "--folder-mode", "--dry-run"),
            ("server", "config", "gateway", "folder_mode", "dry_run"),
            {},
        ),
        (
            "keepercommander.commands.discoveryrotation",
            "PAMRouterGetRotationInfo",
            ("--record-uid",),
            ("record_uid", "format"),
            {"format": "json"},
        ),
        (
            "keepercommander.commands.tunnel_and_connections",
            "PAMConnectionAiCommand",
            ("--configuration", "--enabled", "--session-terminate"),
            ("configuration",),
            {},
        ),
        (
            "keepercommander.commands.tunnel_and_connections",
            "PAMConnectionEditCommand",
            ("--configuration",),
            ("config", "record"),
            {},
        ),
        (
            "keepercommander.commands.tunnel_and_connections",
            "PAMRbiEditCommand",
            ("--allow-supply-user", "--clipboard-buffer-size"),
            ("allow_supply_user", "clipboard_buffer_size"),
            {},
        ),
        (
            "keepercommander.commands.nhi_report",
            "NhiReportCommand",
            ("--format",),
            ("format",),
            {"format": "json"},
        ),
        (
            "keepercommander.commands.enterprise_create_user",
            "CreateEnterpriseUserCommand",
            ("--name", "--node"),
            ("email",),
            {},
        ),
        (
            "keepercommander.commands.enterprise_api_keys",
            "ApiKeyGenerateCommand",
            ("--name", "--integrations"),
            ("name",),
            {},
        ),
    ],
)
def test_km31_consumed_commander_command_parsers_and_execute_signatures(
    module_name: str,
    class_name: str,
    expected_options: tuple[str, ...],
    expected_dests: tuple[str, ...],
    expected_choices: dict[str, str],
) -> None:
    """KM-31: Consumed Commander command classes expose real parser flags/dests/choices and execute kwargs."""
    import importlib

    mod = importlib.import_module(module_name)
    cmd_cls = getattr(mod, class_name)
    cmd = cmd_cls()
    parser = cmd.get_parser()
    assert parser is not None

    actions = list(getattr(parser, "_actions", ()) or ())
    option_strings = {
        opt for action in actions for opt in (getattr(action, "option_strings", ()) or ())
    }
    dests = {getattr(action, "dest", None) for action in actions}

    for opt in expected_options:
        assert opt in option_strings, (
            f"{class_name} missing option {opt!r}; got {sorted(option_strings)}"
        )
    for dest in expected_dests:
        assert dest in dests, f"{class_name} missing parser dest {dest!r}; got {sorted(dests)}"
    for dest, choice in expected_choices.items():
        matching = [a for a in actions if getattr(a, "dest", None) == dest]
        assert matching, f"{class_name} missing action for dest {dest!r}"
        choices = getattr(matching[0], "choices", None)
        assert choices is not None and choice in choices

    exec_fn = getattr(cmd_cls, "execute", None)
    assert callable(exec_fn)
    sig = inspect.signature(exec_fn)
    params = list(sig.parameters.values())
    assert len(params) >= 2, f"{class_name}.execute must accept (self, params, **kwargs)"
    assert any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params), (
        f"{class_name}.execute must accept **kwargs"
    )


def test_km31_consumed_protobuf_messages_fields_types_repetition_and_enums() -> None:
    """KM-31: Consumed Commander _pb2 descriptors preserve exact field names, types, labels, and enums."""
    from keepercommander.proto import APIRequest_pb2, enterprise_pb2, pam_pb2

    def _fields_by_name(msg_cls: Any) -> dict[str, FieldDescriptor]:
        return {f.name: f for f in msg_cls.DESCRIPTOR.fields}

    # 1. APIRequest_pb2: KSM summary + app info + 2FA bootstrap protos
    app_summary_fields = _fields_by_name(APIRequest_pb2.GetApplicationsSummaryResponse)
    assert "applicationSummary" in app_summary_fields
    assert app_summary_fields["applicationSummary"].label == FieldDescriptor.LABEL_REPEATED
    assert app_summary_fields["applicationSummary"].type == FieldDescriptor.TYPE_MESSAGE

    app_info_rq = _fields_by_name(APIRequest_pb2.GetAppInfoRequest)
    assert "appRecordUid" in app_info_rq
    assert app_info_rq["appRecordUid"].label == FieldDescriptor.LABEL_REPEATED
    assert app_info_rq["appRecordUid"].type == FieldDescriptor.TYPE_BYTES

    app_info_rs = _fields_by_name(APIRequest_pb2.GetAppInfoResponse)
    assert "appInfo" in app_info_rs
    assert app_info_rs["appInfo"].label == FieldDescriptor.LABEL_REPEATED

    tfa_add_rq = _fields_by_name(APIRequest_pb2.TwoFactorAddRequest)
    assert {"channelType", "channel_uid", "channelName"} <= set(tfa_add_rq)
    assert tfa_add_rq["channelType"].type == FieldDescriptor.TYPE_ENUM
    assert tfa_add_rq["channel_uid"].type == FieldDescriptor.TYPE_BYTES
    assert tfa_add_rq["channelName"].type == FieldDescriptor.TYPE_STRING
    assert isinstance(APIRequest_pb2.TWO_FA_CT_TOTP, int)
    assert isinstance(APIRequest_pb2.TWO_FA_CODE_TOTP, int)
    assert isinstance(APIRequest_pb2.TWO_FA_EXP_IMMEDIATELY, int)

    tfa_val_rq = _fields_by_name(APIRequest_pb2.TwoFactorValidateRequest)
    assert {"valueType", "value", "channel_uid", "expireIn"} <= set(tfa_val_rq)

    # 2. enterprise_pb2: Device approval protos
    dev_bulk_rq = _fields_by_name(enterprise_pb2.ApproveUserDevicesRequest)
    assert "deviceRequests" in dev_bulk_rq
    assert dev_bulk_rq["deviceRequests"].label == FieldDescriptor.LABEL_REPEATED

    dev_item_rq = _fields_by_name(enterprise_pb2.ApproveUserDeviceRequest)
    assert {
        "enterpriseUserId",
        "encryptedDeviceToken",
        "encryptedDeviceDataKey",
        "denyApproval",
    } <= set(dev_item_rq)
    assert dev_item_rq["enterpriseUserId"].type == FieldDescriptor.TYPE_INT64
    assert dev_item_rq["encryptedDeviceToken"].type == FieldDescriptor.TYPE_BYTES
    assert dev_item_rq["denyApproval"].type == FieldDescriptor.TYPE_BOOL

    dev_bulk_rs = _fields_by_name(enterprise_pb2.ApproveUserDevicesResponse)
    assert "deviceResponses" in dev_bulk_rs
    assert dev_bulk_rs["deviceResponses"].label == FieldDescriptor.LABEL_REPEATED

    dev_item_rs = _fields_by_name(enterprise_pb2.ApproveUserDeviceResponse)
    assert {"enterpriseUserId", "encryptedDeviceToken", "failed", "message"} <= set(dev_item_rs)

    # 3. pam_pb2: Rotation schedule protos
    pam_uids_rq = _fields_by_name(pam_pb2.PAMGenericUidsRequest)
    assert pam_uids_rq is not None
    assert hasattr(pam_pb2, "PAMRotationSchedulesResponse")
    assert hasattr(pam_pb2, "PAMRotationSchedule")


def test_km31_negative_malformed_or_missing_sdk_surface_diagnostics(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KM-31: Missing/malformed Commander commands or proto modules fail closed with CapabilityError."""
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers import commander_version
    from keeper_manifest.providers._commander_handlers import (
        msp_target_admin_bootstrap as bootstrap_mod,
    )

    # 1. Probe fails closed when command class lacks expected parser/options.
    class _BrokenCommand:
        def get_parser(self) -> None:
            return None

    monkeypatch.setattr(commander_version, "_command_class", lambda *_a: _BrokenCommand)
    assert commander_version.supports_pam_project_cyberark_import() is False
    assert commander_version.supports_rotation_info_json() is False

    # 2. Missing Commander command raises structured CapabilityError with actionable next_action.
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise_create_user", None)
    with pytest.raises(CapabilityError) as exc_info:
        bootstrap_mod._import_create_enterprise_user_command()
    assert "CreateEnterpriseUserCommand" in exc_info.value.reason
    assert exc_info.value.next_action

    # 3. Malformed _pb2 modules (messages exist, DESCRIPTOR.fields_by_name lacks required fields)
    # fail closed in supports_proto_*() and CapabilityProfile.
    import dataclasses
    import types

    from keeper_manifest.core import capabilities as cap_mod
    from keeper_manifest.core.capabilities import get_family_descriptor

    def _msg_with_fields(*names: str) -> Any:
        desc = types.SimpleNamespace(fields_by_name={n: object() for n in names})
        return types.SimpleNamespace(DESCRIPTOR=desc)

    fake_api_pb2 = types.SimpleNamespace(
        TWO_FA_CT_TOTP=1,
        GetApplicationsSummaryResponse=_msg_with_fields("applicationSummary"),
        GetAppInfoRequest=_msg_with_fields(),  # missing appRecordUid
        GetAppInfoResponse=_msg_with_fields("appInfo"),
        TwoFactorAddRequest=_msg_with_fields("channelType", "channel_uid"),
        TwoFactorValidateRequest=_msg_with_fields("channel_uid", "value"),
    )
    fake_ent_pb2 = types.SimpleNamespace(
        ApproveUserDevicesRequest=_msg_with_fields("deviceRequests"),
        ApproveUserDeviceRequest=_msg_with_fields(
            "encryptedDeviceToken"
        ),  # missing encryptedDeviceDataKey
        ApproveUserDevicesResponse=_msg_with_fields("deviceResponses"),
        ApproveUserDeviceResponse=_msg_with_fields(
            "enterpriseUserId",
            "encryptedDeviceToken",
            "failed",
            "message",
        ),
    )
    fake_pam_pb2 = types.SimpleNamespace(
        PAMGenericUidsRequest=_msg_with_fields(),  # missing uids
        PAMRotationSchedulesResponse=_msg_with_fields("schedules"),
        PAMRotationSchedule=_msg_with_fields("recordUid", "scheduleData"),
    )

    real_import = commander_version.import_commander_module

    def _fake_proto_import(name: str) -> Any:
        if name == "keepercommander.proto.APIRequest_pb2":
            return fake_api_pb2
        if name == "keepercommander.proto.enterprise_pb2":
            return fake_ent_pb2
        if name == "keepercommander.proto.pam_pb2":
            return fake_pam_pb2
        return real_import(name)

    monkeypatch.setattr(commander_version, "import_commander_module", _fake_proto_import)
    assert commander_version.supports_proto_api_request() is False
    assert commander_version.supports_proto_enterprise() is False
    assert commander_version.supports_proto_pam() is False

    malformed_profile = commander_version.build_commander_capability_profile(provider="commander")
    assert malformed_profile.supports_capability("proto_api_request") is False
    assert malformed_profile.supports_capability("proto_enterprise") is False
    assert malformed_profile.supports_capability("proto_pam") is False

    rot_desc = get_family_descriptor("rotation-policy.v1")
    assert rot_desc is not None
    strict_rot_desc = dataclasses.replace(
        rot_desc,
        required_sdk_capabilities=frozenset({"sdk_installed", "proto_pam"}),
    )
    monkeypatch.setattr(
        cap_mod,
        "get_family_descriptor",
        lambda fid: strict_rot_desc if fid == "rotation-policy.v1" else get_family_descriptor(fid),
    )
    decision = malformed_profile.evaluate_family("rotation-policy.v1", "plan")
    assert decision.supported is False
    assert decision.reason is not None and "proto_pam" in decision.reason
    assert decision.next_action


def test_km31_fresh_offline_subprocess_stripped_env_and_blocked_network(tmp_path: Path) -> None:
    """KM-31: Fresh subprocess with KEEPER_*/KSM_* stripped, autodiscovery=0, and blocked sockets passes."""
    child_code = """
import json
import os
import socket

_orig_socket = socket.socket

class _BlockedSocket(_orig_socket):
    def connect(self, *args, **kwargs):
        raise OSError("network access forbidden in KM-31 contract subprocess")

    def connect_ex(self, *args, **kwargs):
        raise OSError("network access forbidden in KM-31 contract subprocess")

def _blocked_create_connection(*args, **kwargs):
    raise OSError("network access forbidden in KM-31 contract subprocess")

socket.socket = _BlockedSocket
socket.create_connection = _blocked_create_connection

leaked_env = sorted(
    k for k in os.environ
    if (k.startswith("KEEPER_") or k.startswith("KSM_"))
    and k != "KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY"
)
assert leaked_env == [], f"unexpected KEEPER_/KSM_ env vars: {leaked_env}"
assert os.environ.get("KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY") == "0"
assert os.environ.get("PYTHONDONTWRITEBYTECODE") == "1"

from keeper_manifest.providers import commander_version
from keepercommander.proto import APIRequest_pb2, enterprise_pb2, pam_pb2

profile = commander_version.build_commander_capability_profile(provider="commander")
print(json.dumps({
    "version_tuple": list(profile.version_tuple),
    "sdk_installed": profile.supports_capability("sdk_installed"),
    "pam_cnapp": profile.supports_capability("pam_cnapp"),
    "proto_ok": bool(
        hasattr(APIRequest_pb2, "GetAppInfoRequest")
        and hasattr(enterprise_pb2, "ApproveUserDevicesRequest")
        and hasattr(pam_pb2, "PAMGenericUidsRequest")
    ),
}))
"""
    clean_env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
        "HOME": str(tmp_path),
        "TMPDIR": str(tmp_path),
        "TEMP": str(tmp_path),
        "TMP": str(tmp_path),
        "PYTHONDONTWRITEBYTECODE": "1",
        "KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY": "0",
    }
    if os.name == "nt":
        for win_key in ("SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "USERPROFILE"):
            if win_key in os.environ:
                clean_env[win_key] = os.environ[win_key]
    proc = subprocess.run(
        [sys.executable, "-B", "-c", child_code],
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    payload = json.loads(proc.stdout.strip())
    assert payload == {
        "version_tuple": [18, 2, 2],
        "sdk_installed": True,
        "pam_cnapp": True,
        "proto_ok": True,
    }
