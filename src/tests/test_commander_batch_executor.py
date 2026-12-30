"""Tests for the new batch-command subprocess executor."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers.commander_cli import CommanderCliProvider


@pytest.fixture
def provider() -> CommanderCliProvider:
    prov = CommanderCliProvider.__new__(CommanderCliProvider)
    prov._bin = "keeper"
    prov._bin_path = "/usr/bin/keeper"
    prov._config = "/path/to/config.json"
    prov._password = "secret_password"
    prov._service_timeout = 30
    prov._service_mode = False
    return prov


def test_run_batch_cmds_empty_is_noop(provider: CommanderCliProvider) -> None:
    assert provider._run_batch_cmds([]) == ""


def test_run_batch_cmds_happy_path(provider: CommanderCliProvider) -> None:
    mock_run = MagicMock()
    mock_run.returncode = 0
    mock_run.stdout = "Folder created successfully\nShare added successfully"
    mock_run.stderr = ""

    with patch("subprocess.run", return_value=mock_run) as mock_sub:
        res = provider._run_batch_cmds(
            [["mkdir", "My Folder"], ["share-folder", "grant", "My Folder", "user@example.com"]]
        )

        assert res == mock_run.stdout
        mock_sub.assert_called_once()
        called_args = mock_sub.call_args[0][0]
        called_kwargs = mock_sub.call_args[1]

        # Verify correct batch-mode arguments and stdin feed input
        assert called_args == [
            "/usr/bin/keeper",
            "--batch-mode",
            "--config",
            "/path/to/config.json",
        ]
        # Every argument is quoted unconditionally: conditional quoting cannot be
        # correct against Commander's whitespace-normalizing line parser.
        assert called_kwargs["input"] == (
            b'"mkdir" "My Folder"\n"share-folder" "grant" "My Folder" "user@example.com"\n'
        )
        assert called_kwargs["env"]["KEEPER_PASSWORD"] == "secret_password"


def test_run_batch_cmds_uses_a_fresh_private_working_directory(
    provider: CommanderCliProvider,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "secrets-manager").write_text("attacker-controlled command\n")
    observed: dict[str, str] = {}

    def fake_run(_args, **kwargs):  # type: ignore[no-untyped-def]
        cwd = kwargs["cwd"]
        observed["cwd"] = cwd
        assert cwd != str(tmp_path)
        assert not (Path(cwd) / "secrets-manager").exists()
        return MagicMock(returncode=0, stdout="ok", stderr="")

    with patch("subprocess.run", side_effect=fake_run):
        assert provider._run_batch_cmds([["ls"]]) == "ok"

    assert observed["cwd"]
    assert not os.path.exists(observed["cwd"])


@pytest.mark.parametrize(
    "separator",
    [
        " ",  # NO-BREAK SPACE
        "\u2028",  # LINE SEPARATOR
        "\u2029",  # PARAGRAPH SEPARATOR
        " ",  # EM SPACE
        "\u0085",  # NEXT LINE
        "\t",
        "\n",
        "\r",
    ],
)
def test_run_batch_cmds_rejects_whitespace_argument_injection(
    provider: CommanderCliProvider, separator: str
) -> None:
    """Commander collapses any `\\s` run to a single space before shlex.split.

    A manifest value carrying a non-space whitespace character would therefore be
    re-split into extra argv tokens, letting an invisible character inject flags
    such as `-s`/`-w` into a privileged share command. Reject at the boundary.
    """
    injected = f"attacker@evil.com{separator}-s{separator}-w"
    with patch("subprocess.run") as mock_sub:
        with pytest.raises(CapabilityError) as exc_info:
            provider._run_batch_cmds([["share-record", "-a", "grant", "-e", injected]])
    assert "injection" in str(exc_info.value).lower()
    mock_sub.assert_not_called()


def test_run_batch_cmds_failure_raises_capability_error(provider: CommanderCliProvider) -> None:
    mock_run = MagicMock()
    mock_run.returncode = 1
    mock_run.stdout = ""
    mock_run.stderr = "Error: invalid argument"

    with patch("subprocess.run", return_value=mock_run):
        with pytest.raises(CapabilityError) as exc_info:
            provider._run_batch_cmds([["mkdir", "My Folder"]])
        assert "keeper batch execution failed" in str(exc_info.value)


def test_run_batch_and_enterprise_info_require_verified_bin_path(
    provider: CommanderCliProvider,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider._bin_path = None
    monkeypatch.setattr(provider, "_can_attempt_in_process_login", lambda: False)

    with pytest.raises(CapabilityError, match="keeper CLI not found or refused on PATH"):
        provider._run_batch_cmds([["ls"]])

    with pytest.raises(CapabilityError, match="keeper CLI not found or refused on PATH"):
        provider._run_enterprise_info_cmd(["enterprise-info"], command="enterprise-info")


def test_b2_01_batch_and_vault_failures_scrub_unlabelled_known_secrets_preserving_uids(
    provider: CommanderCliProvider,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json

    low_entropy_secret = "a" * 32  # pragma: allowlist secret
    low_entropy_phrase = "correct-horse-battery-staple-battery-staple"  # pragma: allowlist secret
    provider._password = low_entropy_phrase
    safe_uid = "AbCdEfGhIjKlMnOpQrStUv"

    mock_run = MagicMock()
    mock_run.returncode = 1
    mock_run.stdout = f"processing {safe_uid} echoed {low_entropy_secret}"
    mock_run.stderr = f"auth failed with {low_entropy_phrase} and {low_entropy_secret}"

    with patch("subprocess.run", return_value=mock_run):
        with pytest.raises(CapabilityError) as batch_exc:
            provider._run_batch_cmds(
                [["record-add", "--title", "Svc", f"f.password={low_entropy_secret}"]]
            )

    batch_dump = json.dumps(
        {"reason": batch_exc.value.reason, "context": batch_exc.value.context},
        default=str,
    )
    assert low_entropy_secret not in batch_dump
    assert low_entropy_phrase not in batch_dump
    assert safe_uid in batch_dump

    # VaultHandler in-process failure echoing record password unlabelled must also be scrubbed.
    vault_pw = "passwordpasswordpassword"  # pragma: allowlist secret

    class FailingRecordAdd:
        def execute(self, _params: object, **_kwargs: object) -> None:
            raise RuntimeError(f"record {safe_uid} rejected value {vault_pw}")

    from types import SimpleNamespace

    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.vault.record_add_command_class",
        lambda: FailingRecordAdd,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._vault_records.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    monkeypatch.setattr(
        provider,
        "_get_keeper_params",
        lambda: SimpleNamespace(
            root_folder=SimpleNamespace(type="/", uid="", subfolders=[safe_uid]),
            folder_cache={
                safe_uid: SimpleNamespace(
                    uid=safe_uid, type="user_folder", parent_uid="", subfolders=[]
                )
            },
            shared_folder_cache={},
            subfolder_record_cache={safe_uid: []},
        ),
    )
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())
    provider._folder_uid = safe_uid

    with pytest.raises(CapabilityError) as vault_exc:
        provider._vault_add_login_record(
            {
                "type": "login",
                "title": "DB",
                "fields": [{"type": "password", "value": [vault_pw]}],
            }
        )
    vault_dump = json.dumps(
        {"reason": vault_exc.value.reason, "context": vault_exc.value.context},
        default=str,
    )
    assert vault_pw not in vault_dump
    assert safe_uid in vault_dump
