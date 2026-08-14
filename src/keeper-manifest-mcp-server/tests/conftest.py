"""Shared fixtures for keeper-manifest-mcp-server tests."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

os.environ.setdefault("KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY", "0")


@pytest.fixture
def sample_manifest_path() -> Path:
    return Path(__file__).resolve().parents[1] / "keeper_manifest_mcp_server" / "sample.yaml"
