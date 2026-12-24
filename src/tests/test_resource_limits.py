"""Resource-limit tests for manifest and legacy migration import parsing."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from keeper_manifest.cli.cmd_adopt import _parse_manifest_csv
from keeper_manifest.core.errors import ManifestError
from keeper_manifest.core.manifest import read_manifest_document_string
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    json_loads_limited,
    read_bytes_limited,
    read_text_limited,
)


def _write_csv(path: Path, row_count: int) -> None:
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=["source_uid", "target_uid", "title", "type", "status", "timestamp"],
        )
        writer.writeheader()
        for index in range(row_count):
            writer.writerow(
                {
                    "source_uid": f"SRC{index}",
                    "target_uid": f"TGT{index}",
                    "title": "Title",
                    "type": "login",
                    "status": "paired",
                    "timestamp": "",
                }
            )


def test_manifest_csv_row_cap_accepts_just_under(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_MANIFEST_CSV_ROWS", "3")
    path = tmp_path / "manifest.csv"
    _write_csv(path, 2)

    assert len(_parse_manifest_csv(path)) == 2


def test_manifest_csv_row_cap_accepts_at_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_MANIFEST_CSV_ROWS", "3")
    path = tmp_path / "manifest.csv"
    _write_csv(path, 3)

    assert len(_parse_manifest_csv(path)) == 3


def test_manifest_csv_row_cap_rejects_just_over(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_MANIFEST_CSV_ROWS", "3")
    path = tmp_path / "manifest.csv"
    _write_csv(path, 4)

    with pytest.raises(ImportError, match="KEEPER_MANIFEST_MAX_MANIFEST_CSV_ROWS=3"):
        _parse_manifest_csv(path)


def test_yaml_parse_depth_accepts_just_under(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_PARSE_DEPTH", "3")

    assert read_manifest_document_string("schema: keeper-vault.v1\nrecords: []\n")["records"] == []


def test_json_parse_depth_accepts_at_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_PARSE_DEPTH", "3")
    raw = json.dumps({"schema": "keeper-vault.v1", "nested": {"value": "x"}})

    assert read_manifest_document_string(raw, suffix=".json")["nested"]["value"] == "x"


def test_json_parse_depth_rejects_just_over(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_PARSE_DEPTH", "3")
    raw = json.dumps({"schema": "keeper-vault.v1", "nested": {"child": {"leaf": {"value": "x"}}}})

    with pytest.raises(ManifestError, match="KEEPER_MANIFEST_MAX_PARSE_DEPTH=3"):
        read_manifest_document_string(raw, suffix=".json")


def test_json_loads_limited_accepts_at_byte_cap() -> None:
    raw = b'{"x":"a"}'

    assert json_loads_limited(
        raw,
        max_bytes=len(raw),
        max_depth=2,
        label="payload",
        byte_limit_name="TEST_MAX_BYTES",
        depth_limit_name="TEST_MAX_DEPTH",
    ) == {"x": "a"}


def test_json_loads_limited_rejects_just_over_byte_cap() -> None:
    raw = b'{"x":"a"}'

    with pytest.raises(ResourceLimitError, match="TEST_MAX_BYTES"):
        json_loads_limited(
            raw,
            max_bytes=len(raw) - 1,
            max_depth=2,
            label="payload",
            byte_limit_name="TEST_MAX_BYTES",
            depth_limit_name="TEST_MAX_DEPTH",
        )


def test_json_loads_limited_rejects_just_over_depth_cap() -> None:
    with pytest.raises(ResourceLimitError, match="TEST_MAX_DEPTH=2"):
        json_loads_limited(
            b'{"a":{"b":{"c":"d"}}}',
            max_bytes=128,
            max_depth=2,
            label="payload",
            byte_limit_name="TEST_MAX_BYTES",
            depth_limit_name="TEST_MAX_DEPTH",
        )


def test_read_text_limited_accepts_just_under(tmp_path: Path) -> None:
    path = tmp_path / "payload.txt"
    path.write_text("abc", encoding="utf-8")

    assert (
        read_text_limited(path, max_bytes=4, label="payload", limit_name="TEST_MAX_BYTES") == "abc"
    )


def test_read_text_limited_accepts_at_cap(tmp_path: Path) -> None:
    path = tmp_path / "payload.txt"
    path.write_text("abc", encoding="utf-8")

    assert (
        read_text_limited(path, max_bytes=3, label="payload", limit_name="TEST_MAX_BYTES") == "abc"
    )


def test_read_text_limited_rejects_just_over(tmp_path: Path) -> None:
    path = tmp_path / "payload.txt"
    path.write_text("abc", encoding="utf-8")

    with pytest.raises(ResourceLimitError, match="TEST_MAX_BYTES=2"):
        read_text_limited(path, max_bytes=2, label="payload", limit_name="TEST_MAX_BYTES")


def test_read_bytes_limited_accepts_at_cap(tmp_path: Path) -> None:
    path = tmp_path / "payload.bin"
    path.write_bytes(b"abc")

    assert (
        read_bytes_limited(path, max_bytes=3, label="payload", limit_name="TEST_MAX_BYTES")
        == b"abc"
    )


def test_read_bytes_limited_rejects_just_over(tmp_path: Path) -> None:
    path = tmp_path / "payload.bin"
    path.write_bytes(b"abcd")

    with pytest.raises(ResourceLimitError, match="TEST_MAX_BYTES=3"):
        read_bytes_limited(path, max_bytes=3, label="payload", limit_name="TEST_MAX_BYTES")


def test_read_bytes_limited_checks_actual_read_size_after_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import stat

    path = tmp_path / "payload.bin"
    path.write_bytes(b"abcd")
    monkeypatch.setattr(
        "keeper_manifest.core.resource_limits.os.fstat",
        lambda _fd: SimpleNamespace(st_size=1, st_mode=stat.S_IFREG | 0o600),
    )

    with pytest.raises(ResourceLimitError, match="TEST_MAX_BYTES=3"):
        read_bytes_limited(path, max_bytes=3, label="payload", limit_name="TEST_MAX_BYTES")


def test_km18_include_files_share_cumulative_byte_budget(tmp_path, monkeypatch) -> None:
    from keeper_manifest.core.manifest_loader import merge_manifest_documents

    monkeypatch.setenv("KEEPER_MANIFEST_MAX_MANIFEST_BYTES", "180")
    paths = [tmp_path / "first.json", tmp_path / "second.json"]
    for path in paths:
        path.write_text(json.dumps({"payload": "x" * 90}), encoding="utf-8")
        assert path.stat().st_size < 180
        assert merge_manifest_documents([path]) == {"payload": "x" * 90}
    assert sum(path.stat().st_size for path in paths) > 180

    with pytest.raises(ManifestError, match="KEEPER_MANIFEST_MAX_MANIFEST_BYTES"):
        merge_manifest_documents(paths)


@pytest.mark.parametrize("spare_bytes", [0, 1])
def test_km18_include_byte_boundary_and_fresh_operation(tmp_path, monkeypatch, spare_bytes) -> None:
    from keeper_manifest.core.manifest_loader import merge_manifest_documents

    paths = [tmp_path / "first.json", tmp_path / "second.json"]
    for index, path in enumerate(paths):
        path.write_text(
            json.dumps({"items": [f"café-{index}"]}, ensure_ascii=False), encoding="utf-8"
        )
    total = sum(path.stat().st_size for path in paths)
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_MANIFEST_BYTES", str(total + spare_bytes))

    for _ in range(2):
        assert merge_manifest_documents(paths) == {"items": ["café-0", "café-1"]}


def test_km18_repeated_include_occurrences_are_charged(tmp_path, monkeypatch) -> None:
    from keeper_manifest.core.manifest_loader import merge_manifest_documents

    path = tmp_path / "repeat.json"
    path.write_text('{"items":["one"]}', encoding="utf-8")
    size = path.stat().st_size
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_MANIFEST_BYTES", str(2 * size))
    assert merge_manifest_documents([path, path]) == {"items": ["one", "one"]}
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_MANIFEST_BYTES", str(2 * size - 1))

    with pytest.raises(ManifestError, match="KEEPER_MANIFEST_MAX_MANIFEST_BYTES"):
        merge_manifest_documents([path, path])


@pytest.mark.parametrize("aliased", [False, True], ids=["plain-nodes", "expanded-alias-nodes"])
def test_km18_include_files_share_expanded_node_budget(tmp_path, aliased) -> None:
    from keeper_manifest.core.manifest_loader import merge_manifest_documents

    raw = (
        "seed: &seed [" + ",".join(["x"] * 17_000) + "]\nitems: [*seed, *seed]\n"
        if aliased
        else "items: [" + ",".join(["x"] * 50_000) + "]\n"
    )
    paths = [tmp_path / "first.yaml", tmp_path / "second.yaml"]
    for path in paths:
        path.write_text(raw, encoding="utf-8")
        doc = merge_manifest_documents([path])
        assert len(doc["items"]) == (2 if aliased else 50_000)

    with pytest.raises(ManifestError, match="(?i)node|budget"):
        merge_manifest_documents(paths)


def test_km18_include_files_share_alias_count_budget(tmp_path, monkeypatch) -> None:
    from keeper_manifest.core.manifest_loader import merge_manifest_documents

    monkeypatch.setenv("KEEPER_MANIFEST_MAX_YAML_ALIASES", "3")
    paths = [tmp_path / "first.yaml", tmp_path / "second.yaml"]
    for path in paths:
        path.write_text("seed: &seed [x]\nitems: [*seed, *seed]\n", encoding="utf-8")
        assert merge_manifest_documents([path])["items"] == [["x"], ["x"]]

    with pytest.raises((ManifestError, ValueError), match="(?i)alias"):
        merge_manifest_documents(paths)


@pytest.mark.parametrize("suffix,raw", [(".json", '{"items":'), (".yaml", "items: [")])
def test_km18_under_budget_malformed_include_still_reports_parse_error(
    tmp_path, suffix, raw
) -> None:
    from keeper_manifest.core.manifest_loader import merge_manifest_documents

    valid = tmp_path / "valid.json"
    valid.write_text('{"items":[]}', encoding="utf-8")
    malformed = tmp_path / f"malformed{suffix}"
    malformed.write_text(raw, encoding="utf-8")

    with pytest.raises(ManifestError, match="parse failed"):
        merge_manifest_documents([valid, malformed])


def test_km18_cyclic_include_rejected_before_yaml_construction(tmp_path, monkeypatch) -> None:
    import yaml

    from keeper_manifest.core.manifest_loader import merge_manifest_documents

    path = tmp_path / "cycle.yaml"
    path.write_text("items: &loop [*loop]\n", encoding="utf-8")

    def forbid_construction(*args, **kwargs):
        pytest.fail("cyclic alias reached YAML construction")

    monkeypatch.setattr(yaml, "safe_load", forbid_construction)
    with pytest.raises(ManifestError, match="cyclic"):
        merge_manifest_documents([path])


def test_km18_missing_include_preserves_public_path_diagnostic(tmp_path) -> None:
    from keeper_manifest.core.manifest_loader import merge_manifest_documents

    missing = tmp_path / "missing.json"
    with pytest.raises(ManifestError, match="manifest not found") as error:
        merge_manifest_documents([missing])
    assert str(missing) in str(error.value)
