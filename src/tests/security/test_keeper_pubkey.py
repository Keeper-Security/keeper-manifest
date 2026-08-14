"""Tests for Keeper-backed minisign public-key lookup."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest

from keeper_manifest.security.keeper_pubkey import (
    KeeperPubkeyFieldNotFound,
    KeeperRecordNotFound,
    KeeperSessionRequired,
    fetch_minisign_pubkey_from_keeper,
)

_PUBKEY = "untrusted comment: legacy migration\nRWRrZXlwaWQxMjM0cHVibGljLWJ5dGVz\n"


@dataclass
class _Record:
    dict: dict[str, Any]


class _Session:
    def __init__(self, record: Any | None) -> None:
        self.record = record

    def get_record(self, uid: str) -> Any | None:  # noqa: ARG002
        return self.record


def test_fetch_minisign_pubkey_requires_keeper_session() -> None:
    with pytest.raises(KeeperSessionRequired) as exc:
        fetch_minisign_pubkey_from_keeper("REC_UID", None)

    assert "--signature-pubkey-keeper-record requires active Keeper session" in str(exc.value)
    assert "--signature-pubkey FILE" in str(exc.value)


def test_fetch_minisign_pubkey_happy_path_with_mocked_keeper_session() -> None:
    record = _Record({"custom": [{"type": "text", "label": "minisign_pubkey", "value": [_PUBKEY]}]})

    assert fetch_minisign_pubkey_from_keeper("REC_UID", _Session(record)) == _PUBKEY.strip()


def test_fetch_minisign_pubkey_record_not_found() -> None:
    with pytest.raises(KeeperRecordNotFound):
        fetch_minisign_pubkey_from_keeper("MISSING_UID", _Session(None))


def test_fetch_minisign_pubkey_field_not_found() -> None:
    record = _Record({"custom": [{"type": "text", "label": "other_field", "value": ["x"]}]})

    with pytest.raises(KeeperPubkeyFieldNotFound):
        fetch_minisign_pubkey_from_keeper("REC_UID", _Session(record))
