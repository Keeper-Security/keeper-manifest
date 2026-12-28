#!/usr/bin/env python3
"""Verify checkout git provenance and Python package module origins.

Stdlib-only verifier usable from the CLI, pytest, live probes, local gates,
and CI. Deliberately avoids subprocess and dynamic import execution sinks so
it stays cleanly compliant with ``execution_surface.py`` and
``boundary_guard.py``.

Clean-tree mode (``--clean``) inspects the git index (DIRC v2/v3/v4) directly
against the working tree (unmerged entries, deleted/modified tracked files via
git blob SHA-1, symlink targets, and POSIX executable bits) and compares the
index against the ``HEAD`` tree when the commit and tree objects are loose.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
import re
import stat
import struct
import sys
import zlib
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import ModuleType

DEFAULT_PACKAGES: tuple[str, ...] = (
    "keeper_manifest",
    "keeper_manifest_mcp_server",
    "keeper_manifest_drift_watch",
)

_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_HEX_PREFIX_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
_MAX_META_BYTES = 64 * 1024
_MAX_PACKED_REFS_BYTES = 8 * 1024 * 1024
_MAX_INDEX_BYTES = 64 * 1024 * 1024
_MAX_LOOSE_OBJECT_BYTES = 8 * 1024 * 1024
_HASH_CHUNK_BYTES = 64 * 1024
_MAX_REPORTED_DIRTY = 20


class OriginCheckError(RuntimeError):
    """Raised when checkout provenance or package origins fail verification."""


def _read_bounded_bytes(path: Path, max_bytes: int) -> bytes:
    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise OriginCheckError(f"file exceeds size limit ({max_bytes} bytes): {path}")
    return data


def _read_bounded_text(path: Path, max_bytes: int = _MAX_META_BYTES) -> str:
    return _read_bounded_bytes(path, max_bytes).decode("utf-8", errors="replace")


def _resolve_git_dirs(checkout: Path) -> tuple[Path, Path]:
    dot_git = checkout / ".git"
    if dot_git.is_dir():
        git_dir = dot_git.resolve()
    elif dot_git.is_file():
        content = _read_bounded_text(dot_git).strip()
        if not content.startswith("gitdir:"):
            raise OriginCheckError(f"invalid .git file format in {dot_git}")
        raw_gitdir = content.split(":", 1)[1].strip()
        candidate = Path(raw_gitdir)
        git_dir = (
            candidate.resolve() if candidate.is_absolute() else (checkout / candidate).resolve()
        )
    else:
        raise OriginCheckError(f"not a git checkout (missing .git): {checkout}")

    commondir_file = git_dir / "commondir"
    if commondir_file.is_file():
        raw_common = _read_bounded_text(commondir_file).strip()
        common_path = Path(raw_common)
        common_dir = (
            common_path.resolve()
            if common_path.is_absolute()
            else (git_dir / common_path).resolve()
        )
    else:
        common_dir = git_dir
    return git_dir, common_dir


def _lookup_packed_ref(common_dir: Path, ref_name: str) -> str | None:
    packed_refs = common_dir / "packed-refs"
    if not packed_refs.is_file():
        return None
    text = _read_bounded_text(packed_refs, _MAX_PACKED_REFS_BYTES)
    for line in text.splitlines():
        if not line or line.startswith("#") or line.startswith("^"):
            continue
        parts = line.split(" ", 1)
        if len(parts) == 2 and parts[1].strip() == ref_name:
            candidate = parts[0].strip().lower()
            if _HEX_SHA_RE.match(candidate):
                return candidate
    return None


def resolve_git_head(checkout: Path) -> str:
    """Resolve the current git HEAD commit SHA for ``checkout``."""
    git_dir, common_dir = _resolve_git_dirs(checkout)
    head_file = git_dir / "HEAD"
    if not head_file.is_file():
        raise OriginCheckError(f"missing git HEAD file: {head_file}")
    head_text = _read_bounded_text(head_file).strip()
    if head_text.startswith("ref:"):
        ref_name = head_text.split(":", 1)[1].strip()
        if not ref_name or ".." in ref_name.split("/") or ref_name.startswith("/"):
            raise OriginCheckError(f"invalid HEAD symref {ref_name!r} in {head_file}")
        for base in (git_dir, common_dir):
            ref_path = (base / ref_name).resolve()
            if not ref_path.is_relative_to(base):
                raise OriginCheckError(f"HEAD ref escapes git directory: {ref_name!r}")
            if ref_path.is_file():
                sha = _read_bounded_text(ref_path).strip().lower()
                if _HEX_SHA_RE.match(sha):
                    return sha
                raise OriginCheckError(f"invalid SHA in ref {ref_path}: {sha!r}")
        packed = _lookup_packed_ref(common_dir, ref_name)
        if packed is not None:
            return packed
        raise OriginCheckError(f"unable to resolve HEAD ref {ref_name!r} under {git_dir}")
    sha = head_text.lower()
    if _HEX_SHA_RE.match(sha):
        return sha
    raise OriginCheckError(f"invalid detached HEAD value in {head_file}: {head_text!r}")


def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    byte = data[offset]
    offset += 1
    value = byte & 0x7F
    while byte & 0x80:
        byte = data[offset]
        offset += 1
        value = ((value + 1) << 7) | (byte & 0x7F)
    return value, offset


def _parse_git_index(index_path: Path) -> list[tuple[int, int, int, int, int, bytes, int, str]]:
    """Return index entries as (mode, size, mtime_s, mtime_ns, stage, sha1, flags, path)."""
    data = _read_bounded_bytes(index_path, _MAX_INDEX_BYTES)
    if len(data) < 12 or data[:4] != b"DIRC":
        raise OriginCheckError(f"unsupported or corrupt git index: {index_path}")
    version, count = struct.unpack_from(">II", data, 4)
    if version not in (2, 3, 4):
        raise OriginCheckError(f"unsupported git index version {version}: {index_path}")
    offset = 12
    prev_path = b""
    entries: list[tuple[int, int, int, int, int, bytes, int, str]] = []
    for _ in range(count):
        if offset + 62 > len(data):
            raise OriginCheckError(f"truncated git index entry in {index_path}")
        entry_start = offset
        (
            _ctime_s,
            _ctime_ns,
            mtime_s,
            mtime_ns,
            _dev,
            _ino,
            mode,
            _uid,
            _gid,
            size,
        ) = struct.unpack_from(">IIIIIIIIII", data, offset)
        offset += 40
        sha1 = data[offset : offset + 20]
        offset += 20
        (flags,) = struct.unpack_from(">H", data, offset)
        offset += 2
        stage = (flags >> 12) & 0x3
        if version >= 3 and (flags & 0x4000):
            if offset + 2 > len(data):
                raise OriginCheckError(f"truncated extended flags in {index_path}")
            offset += 2
        if version == 4:
            strip_len, offset = _read_varint(data, offset)
            nul_pos = data.find(b"\x00", offset)
            if nul_pos == -1:
                raise OriginCheckError(f"unterminated v4 index path in {index_path}")
            prefix = prev_path[: len(prev_path) - strip_len] if strip_len else prev_path
            raw_path = prefix + data[offset:nul_pos]
            offset = nul_pos + 1
            prev_path = raw_path
        else:
            name_len = flags & 0x0FFF
            if name_len < 0x0FFF:
                raw_path = data[offset : offset + name_len]
                offset += name_len + 1
            else:
                nul_pos = data.find(b"\x00", offset)
                if nul_pos == -1:
                    raise OriginCheckError(f"unterminated index path in {index_path}")
                raw_path = data[offset:nul_pos]
                offset = nul_pos + 1
            entry_len = offset - entry_start
            pad = (8 - (entry_len % 8)) % 8
            offset += pad
        entries.append(
            (
                mode,
                size,
                mtime_s,
                mtime_ns,
                stage,
                sha1,
                flags,
                raw_path.decode("utf-8", errors="surrogateescape"),
            )
        )
    return entries


def _git_blob_sha1_file(path: Path, size: int) -> bytes:
    digest = hashlib.sha1(usedforsecurity=False)
    digest.update(f"blob {size}\x00".encode("ascii"))
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_HASH_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.digest()


def _git_blob_sha1_bytes(payload: bytes) -> bytes:
    digest = hashlib.sha1(usedforsecurity=False)
    digest.update(f"blob {len(payload)}\x00".encode("ascii"))
    digest.update(payload)
    return digest.digest()


def _read_loose_object(common_dir: Path, sha_hex: str) -> tuple[str, bytes] | None:
    obj_path = common_dir / "objects" / sha_hex[:2] / sha_hex[2:]
    if not obj_path.is_file():
        return None
    raw = _read_bounded_bytes(obj_path, _MAX_LOOSE_OBJECT_BYTES)
    decompressed = zlib.decompress(raw)
    nul_pos = decompressed.find(b"\x00")
    if nul_pos == -1:
        return None
    header = decompressed[:nul_pos].decode("ascii", errors="replace")
    obj_type = header.split(" ", 1)[0]
    return obj_type, decompressed[nul_pos + 1 :]


def _read_loose_tree_entries(
    common_dir: Path, tree_sha_hex: str, prefix: str
) -> dict[str, tuple[int, bytes]] | None:
    obj = _read_loose_object(common_dir, tree_sha_hex)
    if obj is None or obj[0] != "tree":
        return None
    body = obj[1]
    pos = 0
    result: dict[str, tuple[int, bytes]] = {}
    while pos < len(body):
        space_pos = body.find(b" ", pos)
        nul_pos = body.find(b"\x00", space_pos + 1)
        if space_pos == -1 or nul_pos == -1 or nul_pos + 21 > len(body):
            return None
        mode = int(body[pos:space_pos].decode("ascii"), 8)
        name = body[space_pos + 1 : nul_pos].decode("utf-8", errors="surrogateescape")
        sha = body[nul_pos + 1 : nul_pos + 21]
        pos = nul_pos + 21
        rel = f"{prefix}{name}" if not prefix else f"{prefix}/{name}"
        if stat.S_ISDIR(mode):
            sub = _read_loose_tree_entries(common_dir, sha.hex(), rel)
            if sub is None:
                return None
            result.update(sub)
        else:
            result[rel] = (mode, sha)
    return result


def check_git_clean(checkout: Path, head_sha: str | None = None) -> tuple[bool, str]:
    """Verify no tracked working-tree modifications, deletions, conflicts, or loose staged diffs."""
    git_dir, common_dir = _resolve_git_dirs(checkout)
    index_path = git_dir / "index"
    if not index_path.is_file():
        raise OriginCheckError(f"missing git index file: {index_path}")

    entries = _parse_git_index(index_path)
    dirty: list[str] = []
    index_map: dict[str, tuple[int, bytes]] = {}

    for mode, size, mtime_s, mtime_ns, stage, sha1, _flags, rel_path in entries:
        if stage != 0:
            dirty.append(f"unmerged:{rel_path}")
            continue
        index_map[rel_path] = (mode, sha1)
        file_path = checkout / rel_path
        try:
            st = os.lstat(file_path)
        except FileNotFoundError:
            dirty.append(f"deleted:{rel_path}")
            continue

        obj_type = mode & 0o170000
        if obj_type == 0o160000:
            continue
        if obj_type == 0o120000:
            if not stat.S_ISLNK(st.st_mode):
                dirty.append(f"typechange:{rel_path}")
                continue
            target_bytes = os.fsencode(os.readlink(file_path))
            if _git_blob_sha1_bytes(target_bytes) != sha1:
                dirty.append(f"modified:{rel_path}")
            continue

        if not stat.S_ISREG(st.st_mode):
            dirty.append(f"typechange:{rel_path}")
            continue
        if os.name == "posix" and (st.st_mode & 0o100) != (mode & 0o100):
            dirty.append(f"mode:{rel_path}")
            continue
        stat_mtime_s = int(st.st_mtime_ns // 1_000_000_000) & 0xFFFFFFFF
        stat_mtime_ns = int(st.st_mtime_ns % 1_000_000_000)
        if st.st_size != size or stat_mtime_s != mtime_s or stat_mtime_ns != mtime_ns:
            if _git_blob_sha1_file(file_path, st.st_size) != sha1:
                dirty.append(f"modified:{rel_path}")

    scope = "index"
    if head_sha is not None:
        head_obj = _read_loose_object(common_dir, head_sha)
        if head_obj is not None and head_obj[0] == "commit":
            tree_sha = None
            for line in head_obj[1].decode("utf-8", errors="replace").splitlines():
                if line.startswith("tree "):
                    tree_sha = line.split(" ", 1)[1].strip()
                    break
                if not line:
                    break
            if tree_sha is not None:
                head_tree = _read_loose_tree_entries(common_dir, tree_sha, "")
                if head_tree is not None:
                    scope = "index_and_loose_tree"
                    for rel_path in sorted(set(head_tree) | set(index_map)):
                        if head_tree.get(rel_path) != index_map.get(rel_path):
                            dirty.append(f"staged:{rel_path}")

    if dirty:
        shown = ", ".join(dirty[:_MAX_REPORTED_DIRTY])
        extra = (
            f" (+{len(dirty) - _MAX_REPORTED_DIRTY} more)"
            if len(dirty) > _MAX_REPORTED_DIRTY
            else ""
        )
        raise OriginCheckError(
            f"checkout working tree is not clean ({len(dirty)} issue(s)) under {checkout}: {shown}{extra}"
        )
    return True, scope


def _verify_loaded_module(mod_name: str, mod: ModuleType, expected_src: Path) -> str:
    mod_file = getattr(mod, "__file__", None)
    if mod_file is not None:
        origin_path = Path(mod_file).resolve()
        if not origin_path.is_relative_to(expected_src):
            raise OriginCheckError(
                f"checkout origin mismatch for module {mod_name!r}: "
                f"actual={origin_path} expected_root={expected_src}"
            )
        return str(origin_path)

    raw_paths = list(getattr(mod, "__path__", ()) or ())
    if not raw_paths:
        raise OriginCheckError(
            f"checkout origin mismatch for module {mod_name!r}: "
            f"actual=<missing __file__ and __path__> expected_root={expected_src}"
        )
    resolved_paths: list[str] = []
    for entry in raw_paths:
        entry_path = Path(entry).resolve()
        if not entry_path.is_relative_to(expected_src):
            raise OriginCheckError(
                f"checkout origin mismatch for namespace module {mod_name!r}: "
                f"actual={entry_path} expected_root={expected_src}"
            )
        resolved_paths.append(str(entry_path))
    return ",".join(resolved_paths)


def verify_checkout_origins(
    checkout: Path,
    packages: Sequence[str] = DEFAULT_PACKAGES,
    *,
    modules: Mapping[str, ModuleType] | None = None,
    use_find_spec: bool = True,
) -> dict[str, str]:
    """Verify every package and loaded submodule resolves under ``<checkout>/src``."""
    checkout_resolved = checkout.resolve()
    expected_src = (checkout_resolved / "src").resolve()
    if not expected_src.is_dir():
        raise OriginCheckError(
            f"checkout origin mismatch: expected_root={expected_src} does not exist"
        )

    target_modules: Mapping[str, ModuleType] = sys.modules if modules is None else modules
    origins: dict[str, str] = {}

    for pkg in packages:
        pkg_name = pkg.strip()
        if not pkg_name:
            raise OriginCheckError("empty package name in --packages")

        prefix = f"{pkg_name}."
        matched = [
            (name, mod)
            for name, mod in list(target_modules.items())
            if name == pkg_name or name.startswith(prefix)
        ]
        for mod_name, mod in sorted(matched, key=lambda item: item[0]):
            origin_str = _verify_loaded_module(mod_name, mod, expected_src)
            if mod_name == pkg_name:
                origins[pkg_name] = origin_str

        if use_find_spec:
            spec = importlib.util.find_spec(pkg_name)
            if spec is None:
                raise OriginCheckError(
                    f"checkout origin mismatch for module {pkg_name!r}: "
                    f"actual=<not found> expected_root={expected_src}"
                )
            spec_origin = spec.origin
            if spec_origin is not None and spec_origin != "namespace":
                if spec_origin in {"built-in", "frozen"}:
                    raise OriginCheckError(
                        f"checkout origin mismatch for module {pkg_name!r}: "
                        f"actual={spec_origin} expected_root={expected_src}"
                    )
                origin_path = Path(spec_origin).resolve()
                if not origin_path.is_relative_to(expected_src):
                    raise OriginCheckError(
                        f"checkout origin mismatch for module {pkg_name!r}: "
                        f"actual={origin_path} expected_root={expected_src}"
                    )
                origins.setdefault(pkg_name, str(origin_path))

            search_locs = list(spec.submodule_search_locations or ())
            resolved_locs: list[str] = []
            for entry in search_locs:
                entry_path = Path(entry).resolve()
                if not entry_path.is_relative_to(expected_src):
                    raise OriginCheckError(
                        f"checkout origin mismatch for namespace module {pkg_name!r}: "
                        f"actual={entry_path} expected_root={expected_src}"
                    )
                resolved_locs.append(str(entry_path))
            if pkg_name not in origins:
                if not resolved_locs:
                    raise OriginCheckError(
                        f"checkout origin mismatch for module {pkg_name!r}: "
                        f"actual=<missing origin and search locations> expected_root={expected_src}"
                    )
                origins[pkg_name] = ",".join(resolved_locs)
        elif pkg_name not in origins:
            raise OriginCheckError(
                f"checkout origin mismatch for module {pkg_name!r}: "
                f"actual=<not loaded> expected_root={expected_src}"
            )

    return origins


def _parse_packages(raw: str) -> tuple[str, ...]:
    items = tuple(part.strip() for part in raw.split(",") if part.strip())
    if not items:
        raise OriginCheckError("--packages must specify at least one package name")
    return items


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", required=True, help="Expected git checkout root directory.")
    parser.add_argument(
        "--expected-head",
        default=None,
        help="Optional expected git HEAD commit SHA (7-40 hex chars).",
    )
    parser.add_argument(
        "--clean",
        action="store_true",
        help="Fail if the tracked working tree or loose HEAD tree has uncommitted changes.",
    )
    parser.add_argument(
        "--packages",
        default=",".join(DEFAULT_PACKAGES),
        help="Comma-separated list of Python packages to verify.",
    )
    args = parser.parse_args(argv)

    try:
        checkout = Path(args.checkout).resolve()
        expected_src = (checkout / "src").resolve()
        packages = _parse_packages(args.packages)

        head_sha: str | None = None
        if args.expected_head is not None or args.clean:
            head_sha = resolve_git_head(checkout)
        if args.expected_head is not None:
            expected_head = args.expected_head.strip().lower()
            if not _HEX_PREFIX_RE.match(expected_head):
                raise OriginCheckError(f"invalid --expected-head value: {args.expected_head!r}")
            assert head_sha is not None
            matched_head = (
                head_sha == expected_head
                if len(expected_head) == 40
                else head_sha.startswith(expected_head)
            )
            if not matched_head:
                raise OriginCheckError(
                    f"checkout HEAD mismatch: actual={head_sha} expected={expected_head} checkout={checkout}"
                )

        clean_status = "skipped"
        if args.clean:
            _ok, scope = check_git_clean(checkout, head_sha=head_sha)
            clean_status = f"ok:{scope}"

        origins = verify_checkout_origins(checkout, packages)
    except OriginCheckError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    fields = [
        "status=ok",
        f"checkout={checkout}",
        f"expected_src={expected_src}",
        f"head={head_sha or 'unchecked'}",
        f"clean={clean_status}",
    ]
    fields.extend(f"{pkg}={origin}" for pkg, origin in origins.items())
    print(" ".join(fields))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
