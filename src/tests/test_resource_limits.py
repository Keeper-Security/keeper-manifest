"""Resource-limit tests for manifest and legacy migration import parsing."""

from __future__ import annotations

import csv
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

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
    import os
    import stat

    path = tmp_path / "payload.bin"
    path.write_bytes(b"abcd")
    real_fstat = os.fstat

    def _fake_fstat(fd: int) -> Any:
        st = real_fstat(fd)
        if stat.S_ISREG(st.st_mode):
            return SimpleNamespace(
                st_size=1,
                st_mode=stat.S_IFREG | 0o600,
                st_dev=st.st_dev,
                st_ino=st.st_ino,
            )
        return st

    monkeypatch.setattr(
        "keeper_manifest.core.resource_limits.os.fstat",
        _fake_fstat,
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


def test_read_text_confined_dirfd_guards_and_no_fd_leak(tmp_path: Path, monkeypatch) -> None:
    import os

    from keeper_manifest.core.resource_limits import (
        open_confined_regular_fd,
        read_text_confined,
    )

    root = tmp_path / "root"
    nested = root / "a" / "b"
    nested.mkdir(parents=True)
    target = nested / "ok.yaml"
    target.write_text("hello: world\n", encoding="utf-8", newline="\n")
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_file = outside / "secret.yaml"
    outside_file.write_text("secret: yes\n", encoding="utf-8", newline="\n")

    # Happy path works and does not leak descriptors.
    fd_dir = Path("/dev/fd")
    before = len(list(fd_dir.iterdir())) if fd_dir.is_dir() else None
    canonical, text = read_text_confined(
        root, target, max_bytes=64, label="manifest", limit_name="LIMIT"
    )
    assert canonical == target.resolve()
    assert text == "hello: world\n"

    # Byte cap is enforced on the opened regular descriptor.
    with pytest.raises(ResourceLimitError, match="LIMIT"):
        read_text_confined(root, target, max_bytes=4, label="manifest", limit_name="LIMIT")

    # Parent symlink and leaf symlink are both refused.
    sym_parent = root / "sym"
    sym_parent.symlink_to(outside, target_is_directory=True)
    with pytest.raises(ResourceLimitError, match="symlink"):
        open_confined_regular_fd(root, sym_parent / "secret.yaml", label="manifest")

    sym_leaf = root / "leaf.yaml"
    sym_leaf.symlink_to(outside_file)
    with pytest.raises(ResourceLimitError, match="symlink"):
        open_confined_regular_fd(root, sym_leaf, label="manifest")

    # Directory and '..' segments are refused.
    with pytest.raises(
        ResourceLimitError,
        match=r"non-regular|must be a regular file|is a directory",
    ):
        open_confined_regular_fd(root, nested, label="manifest")
    with pytest.raises(ResourceLimitError, match="outside workspace root"):
        open_confined_regular_fd(root, nested / ".." / "b" / "ok.yaml", label="manifest")

    # Fail closed when platform lacks dir_fd support (on Windows _open_confined_regular_fd_win is used).
    if os.name != "nt":
        monkeypatch.setattr(os, "supports_dir_fd", set())
        with pytest.raises(ResourceLimitError, match="not supported"):
            open_confined_regular_fd(root, target, label="manifest")

    if before is not None:
        assert len(list(fd_dir.iterdir())) == before


@pytest.mark.skipif(os.name == "nt", reason="POSIX-only: dir_fd symlink swap test")
def test_open_confined_refuses_root_and_ancestor_symlink_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Swapping workspace root or ancestor during open cannot leak OUTSIDE_CANARY."""
    import os

    from keeper_manifest.core.resource_limits import read_text_confined

    parent = tmp_path / "holder"
    root = parent / "root"
    root.mkdir(parents=True)
    (root / "manifest.yaml").write_text("INSIDE\n", encoding="utf-8", newline="\n")

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "manifest.yaml").write_text("OUTSIDE_CANARY\n", encoding="utf-8", newline="\n")

    # Swap workspace root segment right before it is opened.
    real_open = os.open
    swapped = {"done": False}
    former_root = parent / "former_root"

    def _swap_root(path: Any, flags: int, mode: int = 0o600, *, dir_fd: int | None = None) -> int:
        if not swapped["done"] and os.fspath(path) == "root" and dir_fd is not None:
            swapped["done"] = True
            root.rename(former_root)
            root.symlink_to(outside, target_is_directory=True)
        if dir_fd is None:
            return real_open(path, flags, mode)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", _swap_root)
    monkeypatch.setattr(os, "supports_dir_fd", set(os.supports_dir_fd) | {_swap_root})
    with pytest.raises(ResourceLimitError, match="symlink"):
        read_text_confined(
            root, root / "manifest.yaml", max_bytes=128, label="manifest", limit_name="LIMIT"
        )
    root.unlink()
    former_root.rename(root)

    # Swap ancestor ('holder') segment right before it is opened.
    outside_parent = tmp_path / "outside_holder"
    (outside_parent / "root").mkdir(parents=True)
    (outside_parent / "root" / "manifest.yaml").write_text("OUTSIDE_CANARY\n", encoding="utf-8")
    swapped_anc = {"done": False}
    former_parent = tmp_path / "former_holder"

    def _swap_ancestor(
        path: Any, flags: int, mode: int = 0o600, *, dir_fd: int | None = None
    ) -> int:
        if not swapped_anc["done"] and os.fspath(path) == "holder" and dir_fd is not None:
            swapped_anc["done"] = True
            parent.rename(former_parent)
            parent.symlink_to(outside_parent, target_is_directory=True)
        if dir_fd is None:
            return real_open(path, flags, mode)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", _swap_ancestor)
    monkeypatch.setattr(os, "supports_dir_fd", set(os.supports_dir_fd) | {_swap_ancestor})
    with pytest.raises(ResourceLimitError, match="symlink"):
        read_text_confined(
            root, root / "manifest.yaml", max_bytes=128, label="manifest", limit_name="LIMIT"
        )
    parent.unlink()
    former_parent.rename(parent)

    # Positive in-root read works after restoring.
    monkeypatch.setattr(os, "open", real_open)
    _, text = read_text_confined(
        root, root / "manifest.yaml", max_bytes=128, label="manifest", limit_name="LIMIT"
    )
    assert text == "INSIDE\n"
