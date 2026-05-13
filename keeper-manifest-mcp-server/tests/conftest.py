"""Shared fixtures for keeper-manifest-mcp-server tests."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture
def sample_manifest_path() -> Path:
    return Path(__file__).resolve().parents[1] / "keeper_manifest_mcp_server" / "sample.yaml"
