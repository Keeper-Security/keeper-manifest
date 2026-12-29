"""Commander runtime-version feature gates."""

from __future__ import annotations

import subprocess
import sys
import types
from unittest.mock import patch

import pytest

from keeper_manifest.providers import commander_version


@pytest.fixture(autouse=True)
def _clear_version_cache(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("KEEPER_MANIFEST_COMMANDER_V18", raising=False)
    commander_version.get_commander_version.cache_clear()
    yield
    commander_version.get_commander_version.cache_clear()


def test_v17_version_tuple_and_gate_false() -> None:
    with patch("importlib.metadata.version", return_value="17.2.16"):
        assert commander_version.commander_version() == "17.2.16"
        assert commander_version.get_commander_version() == (17, 2, 16)
        assert commander_version.v18_or_later() is False


def test_v18_version_tuple_and_gate_true() -> None:
    with patch("importlib.metadata.version", return_value="18.0.0"):
        assert commander_version.get_commander_version() == (18, 0, 0)
        assert commander_version.v18_or_later() is True


def test_version_parse_failure_returns_zero_tuple_and_gate_false() -> None:
    with patch("importlib.metadata.version", side_effect=ValueError("bad version")):
        assert commander_version.get_commander_version() == (0, 0, 0)
        assert commander_version.v18_or_later() is False


def test_env_override_enables_v18_with_v17_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_COMMANDER_V18", "1")
    with patch("importlib.metadata.version", return_value="17.2.16"):
        assert commander_version.v18_or_later() is True


def test_keeper_binary_version_no_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    """When keeper is not on PATH, return None."""
    monkeypatch.setattr(
        commander_version,
        "resolve_safe_keeper_executable",
        lambda _name: (_ for _ in ()).throw(FileNotFoundError("not found")),
    )

    assert commander_version.keeper_binary_version() is None


def test_keeper_binary_version_returns_string_when_present(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When keeper is on PATH, parse a version-like string."""

    def _fake_run(*args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 0, stdout="keeper version 18.0.0\n", stderr="")

    monkeypatch.setattr(
        commander_version, "resolve_safe_keeper_executable", lambda _name: "/usr/local/bin/keeper"
    )
    monkeypatch.setattr(
        commander_version.km_exec.TrustedToolExec,
        "run",
        lambda self, argv, **_kw: _fake_run(argv, timeout=self.timeout),
    )

    assert commander_version.keeper_binary_version() == "18.0.0"


def test_keeper_binary_version_uses_five_second_probe_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pathlib import Path

    monkeypatch.setattr(
        commander_version, "resolve_safe_keeper_executable", lambda _name: "/usr/local/bin/keeper"
    )
    monkeypatch.setattr(
        commander_version.km_exec,
        "resolve_safe_keeper_executable",
        lambda _name, **_kwargs: "/usr/local/bin/keeper",
    )
    captured: dict[str, object] = {}

    def _fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured["args"] = args
        captured["timeout"] = kwargs.get("timeout")
        captured["cwd"] = kwargs.get("cwd")
        assert Path(str(kwargs["cwd"])).is_dir()
        return subprocess.CompletedProcess(args, 0, stdout="Keeper Commander 18.0.0\n", stderr="")

    monkeypatch.setattr(commander_version.subprocess, "run", _fake_run)

    assert commander_version.keeper_binary_version() == "18.0.0"
    assert captured["args"] == ["/usr/local/bin/keeper", "--version"]
    assert captured["timeout"] == 5
    child_cwd = Path(str(captured["cwd"]))
    assert child_cwd != Path.cwd()
    assert not child_cwd.exists()


def test_keeper_binary_version_timeout_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        commander_version, "resolve_safe_keeper_executable", lambda _name: "/usr/local/bin/keeper"
    )

    def _timeout(*args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=["keeper", "--version"], timeout=5)

    monkeypatch.setattr(commander_version.subprocess, "run", _timeout)

    assert commander_version.keeper_binary_version() is None


def test_keeper_binary_version_oserror_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        commander_version, "resolve_safe_keeper_executable", lambda _name: "/usr/local/bin/keeper"
    )

    def _oserror(*args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise OSError("binary disappeared")

    monkeypatch.setattr(commander_version.subprocess, "run", _oserror)

    assert commander_version.keeper_binary_version() is None


def test_keeper_binary_version_nonzero_stderr_only_parses_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        commander_version, "resolve_safe_keeper_executable", lambda _name: "/usr/local/bin/keeper"
    )

    def _fake_run(*args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 2, stdout="", stderr="Keeper Commander 18.0.1\n")

    monkeypatch.setattr(commander_version.subprocess, "run", _fake_run)

    assert commander_version.keeper_binary_version() == "18.0.1"


def test_keeper_binary_version_nonzero_empty_output_returns_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        commander_version, "resolve_safe_keeper_executable", lambda _name: "/usr/local/bin/keeper"
    )

    def _fake_run(*args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 2, stdout="", stderr="")

    monkeypatch.setattr(commander_version.subprocess, "run", _fake_run)

    assert commander_version.keeper_binary_version() is None


def test_has_version_mismatch_returns_none_when_aligned(monkeypatch: pytest.MonkeyPatch) -> None:
    """When binary and package major versions match, return None."""
    monkeypatch.setattr(commander_version, "keeper_binary_version", lambda: "18.1.0")
    monkeypatch.setattr(commander_version, "commander_version", lambda: "18.0.0")

    assert commander_version.has_version_mismatch() is None


def test_has_version_mismatch_detects_split(monkeypatch: pytest.MonkeyPatch) -> None:
    """When binary major differs from package major, return the split tuple."""
    monkeypatch.setattr(commander_version, "keeper_binary_version", lambda: "17.1.14")
    monkeypatch.setattr(commander_version, "commander_version", lambda: "18.0.0")

    assert commander_version.has_version_mismatch() == ("17.1.14", "18.0.0")


def test_has_version_mismatch_ignores_unparseable_binary_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(commander_version, "keeper_binary_version", lambda: "unknown")
    monkeypatch.setattr(commander_version, "commander_version", lambda: "18.0.0")

    assert commander_version.has_version_mismatch() is None


def test_rotation_info_json_predicate(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(commander_version, "supports_rotation_info_json", lambda: True)

    assert commander_version.v18_rotation_info_json() is True


def test_sm_token_add_predicate(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(commander_version, "supports_secrets_manager_token_add", lambda: True)

    assert commander_version.v18_sm_token_add() is True


def test_project_import_server_dedup_predicate() -> None:
    with patch("importlib.metadata.version", return_value="18.0.0"):
        assert commander_version.v18_project_import_server_dedup() is True


def test_project_export_native_predicate(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(commander_version, "supports_pam_project_export", lambda: True)

    assert commander_version.v18_project_export_native() is True


def test_prerelease_version_rc_parses_as_v18() -> None:
    """18.0.0rc1 must gate as v18, not fall back to (0,0,0)."""
    with patch("importlib.metadata.version", return_value="18.0.0rc1"):
        assert commander_version.get_commander_version() == (18, 0, 0)
        assert commander_version.v18_or_later() is True


def test_prerelease_version_dev_parses_as_v18() -> None:
    with patch("importlib.metadata.version", return_value="18.0.0.dev0"):
        assert commander_version.get_commander_version() == (18, 0, 0)
        assert commander_version.v18_or_later() is True


def test_prerelease_version_alpha_parses_correctly() -> None:
    with patch("importlib.metadata.version", return_value="17.3.0a1"):
        assert commander_version.get_commander_version() == (17, 3, 0)
        assert commander_version.v18_or_later() is False


def test_commander_version_metadata_exception_returns_zero() -> None:
    with patch("importlib.metadata.version", side_effect=RuntimeError("metadata broke")):
        assert commander_version.commander_version() == "0.0.0"


def test_command_class_rejects_non_type(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(
        sys.modules, "keeper.fake.non_type", types.SimpleNamespace(Command=object())
    )

    assert commander_version._command_class("keeper.fake.non_type", "Command") is None


def test_supports_rotation_info_json_detects_parser_options(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Action:
        def __init__(
            self, dest: str, option_strings: tuple[str, ...], choices: tuple[str, ...] = ()
        ):
            self.dest = dest
            self.option_strings = option_strings
            self.choices = choices or None

    class Parser:
        _actions = [
            Action("record_uid", ("--record-uid",)),
            Action("format", ("--format",), ("text", "json")),
        ]

    class Command:
        def get_parser(self) -> Parser:
            return Parser()

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.discoveryrotation",
        types.SimpleNamespace(PAMRouterGetRotationInfo=Command),
    )

    assert commander_version.supports_rotation_info_json() is True


def test_supports_secrets_manager_token_add_rejects_missing_token_help(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Parser:
        _actions: list[object] = []

    class KSMCommand:
        def get_parser(self) -> Parser:
            return Parser()

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.ksm",
        types.SimpleNamespace(KSMCommand=KSMCommand, available_ksm_commands="app create"),
    )

    assert commander_version.supports_secrets_manager_token_add() is False


def test_commander_18_0_13_surface_probes_detect_parser_options(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Action:
        def __init__(
            self,
            dest: str,
            option_strings: tuple[str, ...],
            choices: tuple[str, ...] = (),
        ):
            self.dest = dest
            self.option_strings = option_strings
            self.choices = choices or None

    class Parser:
        def __init__(self, actions: list[Action]):
            self._actions = actions

    class GithubConfigCommand:
        def get_parser(self) -> Parser:
            return Parser(
                [
                    Action("config_type", ("--environment",), ("local", "github")),
                    Action("github_id", ("--github-id",)),
                    Action("personal_access_token", ("--personal-access-token",)),
                    Action("github_base_url", ("--github-base-url",)),
                ]
            )

    class CyberArkImportCommand:
        def get_parser(self) -> Parser:
            return Parser(
                [
                    Action("server", ()),
                    Action("config", ("--config",)),
                    Action("gateway", ("--gateway",)),
                    Action("folder_mode", ("--folder-mode",)),
                    Action("dry_run", ("--dry-run",)),
                    Action("output", ("--output",)),
                    Action("sync_mode", ("--sync-mode",), ("upsert", "create")),
                ]
            )

    class CyberArkCleanupCommand:
        def get_parser(self) -> Parser:
            return Parser([Action("config_uid", ("--config",)), Action("dry_run", ("--dry-run",))])

    class CnappRootCommand:
        _commands = {"config": object(), "queue": object()}

    class CnappConfigCommand:
        _commands = {"set": object(), "read": object(), "delete": object()}

    class CnappQueueCommand:
        _commands = {"list": object(), "remediate": object(), "set-status": object()}

    class NsfListCommand:
        def get_parser(self) -> Parser:
            return Parser([Action("format", ("--format",), ("table", "json"))])

    class NsfMkdirCommand:
        def get_parser(self) -> Parser:
            return Parser([Action("folder", ()), Action("no_inherit", ("--no-inherit",))])

    class KsmCommand:
        def get_parser(self) -> Parser:
            return Parser([Action("command", (), ("usage",))])

        @staticmethod
        def execute_usage() -> None:
            return None

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.discoveryrotation",
        types.SimpleNamespace(
            PAMConfigurationNewCommand=GithubConfigCommand,
            PAMConfigurationEditCommand=GithubConfigCommand,
        ),
    )
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.pam_import.cyberark_import",
        types.SimpleNamespace(
            CyberArkPAMImportCommand=CyberArkImportCommand,
            CyberArkPAMCleanupCommand=CyberArkCleanupCommand,
        ),
    )
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.pam.cnapp_commands",
        types.SimpleNamespace(
            PAMCnappCommand=CnappRootCommand,
            PAMCnappConfigCommand=CnappConfigCommand,
            PAMCnappQueueCommand=CnappQueueCommand,
        ),
    )
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.nested_share_folder.folder_commands",
        types.SimpleNamespace(
            NestedShareFolderListCommand=NsfListCommand,
            NestedShareFolderMkdirCommand=NsfMkdirCommand,
        ),
    )
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.ksm",
        types.SimpleNamespace(
            KSMCommand=KsmCommand,
            ksm_usage_parser=Parser([Action("format", ("--format",), ("table", "json"))]),
            available_ksm_commands="usage",
        ),
    )

    with patch("importlib.metadata.version", return_value="18.0.13"):
        assert commander_version.supports_pam_config_github() is True
        assert commander_version.supports_pam_project_cyberark_commands() is True
        assert commander_version.supports_pam_cnapp_commands() is True
        assert commander_version.supports_nested_share_folder_commands() is True
        assert commander_version.supports_secrets_manager_usage_report() is True


def test_commander_18_1_probes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Validate Commander 18.1.x capability probes against version gates and mock parsers."""

    class Action:
        def __init__(
            self,
            dest: str,
            option_strings: tuple[str, ...],
            choices: tuple[str, ...] = (),
        ):
            self.dest = dest
            self.option_strings = option_strings
            self.choices = choices or None

    class Parser:
        def __init__(self, actions: list[Action]):
            self._actions = actions

    class HashiCorpConfigCommand:
        def get_parser(self) -> Parser:
            return Parser(
                [
                    Action("config_type", ("--environment",), ("local", "hashicorp")),
                    Action("hashicorp_id", ("--hashicorp-id",)),
                    Action("vault_base_url", ("--vault-base-url",)),
                ]
            )

    class NsfMoveCommand:
        def get_parser(self) -> Parser:
            return Parser(
                [
                    Action("src", ("--src",)),
                    Action("dst", ("--dst",)),
                ]
            )

    class ExportCommand:
        def get_parser(self) -> Parser:
            return Parser(
                [
                    Action("format", ("--format",)),
                    Action("owned_only", ("--owned-only",)),
                ]
            )

    class TunnelEditCommand:
        def get_parser(self) -> Parser:
            return Parser(
                [
                    Action("record", ()),
                    Action("keeper_proxy", ("--keeper-proxy",)),
                ]
            )

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.discoveryrotation",
        types.SimpleNamespace(
            PAMConfigurationNewCommand=HashiCorpConfigCommand,
        ),
    )
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.nested_share_folder.folder_commands",
        types.SimpleNamespace(
            NestedSharedMoveCommander=NsfMoveCommand,
        ),
    )
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.importer.commands",
        types.SimpleNamespace(
            RecordExportCommand=ExportCommand,
        ),
    )
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.tunnel_and_connections",
        types.SimpleNamespace(
            PAMTunnelEditCommand=TunnelEditCommand,
        ),
    )

    with patch("importlib.metadata.version", return_value="18.1.0"):
        commander_version.get_commander_version.cache_clear()
        assert commander_version.supports_pam_config_hashicorp() is False
        assert commander_version.supports_nsf_move() is False
        assert commander_version.supports_export_owned_only() is False
        assert commander_version.supports_tunnel_keeper_proxy() is False

    with patch("importlib.metadata.version", return_value="18.1.2"):
        commander_version.get_commander_version.cache_clear()
        assert commander_version.supports_export_owned_only() is True
        assert commander_version.supports_nsf_move() is False

    with patch("importlib.metadata.version", return_value="18.1.5"):
        commander_version.get_commander_version.cache_clear()
        assert commander_version.supports_nsf_move() is True
        assert commander_version.supports_pam_config_hashicorp() is False

    with patch("importlib.metadata.version", return_value="18.1.6"):
        commander_version.get_commander_version.cache_clear()
        assert commander_version.supports_pam_config_hashicorp() is True
        assert commander_version.supports_tunnel_keeper_proxy() is True


def test_commander_18_1_9_probes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Validate Commander 18.1.7-18.1.9 capability probes against version gates and mock parsers."""

    class Action:
        def __init__(
            self,
            dest: str,
            option_strings: tuple[str, ...],
            choices: tuple[str, ...] = (),
        ):
            self.dest = dest
            self.option_strings = option_strings
            self.choices = choices or None

    class Parser:
        def __init__(self, actions: list[Action]):
            self._actions = actions

    class RbiEditCommand:
        def get_parser(self) -> Parser:
            return Parser(
                [
                    Action(
                        "allow_supply_user",
                        ("--allow-supply-user", "-asu"),
                        ("on", "off", "default"),
                    ),
                    Action(
                        "clipboard_buffer_size",
                        ("--clipboard-buffer-size", "-cbs"),
                        ("default", "256kb", "1mb", "10mb", "50mb"),
                    ),
                ]
            )

    class RdpSettings:
        def __init__(self, driveRedirectionPath: str | None = None) -> None:
            self.driveRedirectionPath = driveRedirectionPath

    class ProjectExtendCommand:
        def get_parser(self) -> Parser:
            return Parser(
                [
                    Action("resources_folder", ("--resources-folder",)),
                    Action("users_folder", ("--users-folder",)),
                ]
            )

    class UssAddCommand:
        def get_parser(self) -> Parser:
            return Parser(
                [
                    Action("object_storage_bucket", ("--object-storage-bucket", "-osb")),
                ]
            )

    class SaasConfigCommand:
        def get_parser(self) -> Parser:
            return Parser(
                [
                    Action("format", ("--format", "-f"), ("text", "json")),
                ]
            )

    class NsfConvertCommand:
        def get_parser(self) -> Parser:
            return Parser(
                [
                    Action("records", ()),
                    Action("folder_uid", ("--folder",)),
                    Action("force", ("-f", "--force")),
                ]
            )

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.tunnel_and_connections",
        types.SimpleNamespace(PAMRbiEditCommand=RbiEditCommand),
    )
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.pam_import.base",
        types.SimpleNamespace(ConnectionSettingsRDP=RdpSettings),
    )
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.pam_import.extend",
        types.SimpleNamespace(PAMProjectExtendCommand=ProjectExtendCommand),
    )
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.universalsecretsync",
        types.SimpleNamespace(PAMUniversalSyncConfigAddCommand=UssAddCommand),
    )
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.pam_saas.config",
        types.SimpleNamespace(PAMActionSaasConfigCommand=SaasConfigCommand),
    )
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.nested_share_folder.conversion_commands",
        types.SimpleNamespace(NestedShareConvertCommand=NsfConvertCommand),
    )

    with patch("importlib.metadata.version", return_value="18.1.6"):
        commander_version.get_commander_version.cache_clear()
        assert commander_version.supports_nsf_convert() is False
        assert commander_version.supports_rbi_allow_supply_user() is False
        assert commander_version.supports_rbi_clipboard_buffer_size() is False
        assert commander_version.supports_rdp_drive_redirection_path() is False
        assert commander_version.supports_pam_project_extend_folders() is False
        assert commander_version.supports_uss_object_storage_bucket() is False
        assert commander_version.supports_saas_config_format_json() is False

    with patch("importlib.metadata.version", return_value="18.1.7"):
        commander_version.get_commander_version.cache_clear()
        assert commander_version.supports_nsf_convert() is True
        assert commander_version.supports_rbi_allow_supply_user() is False

    with patch("importlib.metadata.version", return_value="18.1.9"):
        commander_version.get_commander_version.cache_clear()
        assert commander_version.supports_nsf_convert() is True
        assert commander_version.supports_rbi_allow_supply_user() is True
        assert commander_version.supports_rbi_clipboard_buffer_size() is True
        assert commander_version.supports_rdp_drive_redirection_path() is True
        assert commander_version.supports_pam_project_extend_folders() is True
        assert commander_version.supports_uss_object_storage_bucket() is True
        assert commander_version.supports_saas_config_format_json() is True


def test_a2_03_cold_subprocess_automator_command_class_probe_succeeds() -> None:
    import os

    code = (
        "from keeper_manifest.providers.commander_version import _command_class\n"
        "for cls_name in ('AutomatorListCommand', 'AutomatorCreateCommand'):\n"
        "    resolved = _command_class('keepercommander.commands.automator', cls_name)\n"
        "    assert resolved is not None, f'failed to resolve {cls_name} on cold import'\n"
        "assert _command_class('keepercommander.commands.automator', 'DefinitelyMissingCmd') is None\n"
        "print('COLD_AUTOMATOR_OK')\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        env=dict(os.environ),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert proc.stdout.strip() == "COLD_AUTOMATOR_OK"
