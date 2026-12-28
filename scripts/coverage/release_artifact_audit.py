"""Audit built release artifacts, bundle completeness, and clean-venv wheel origins."""

from __future__ import annotations

import argparse
import base64
import csv
import ctypes
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from collections.abc import Mapping
from email.parser import BytesParser
from pathlib import Path
from typing import Any, NamedTuple

from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import InvalidVersion, Version

FORBIDDEN_ROOTS = {".internal", "demo", "keeper-alignment", "preview"}
FORBIDDEN_SEGMENTS = {
    ".internal",
    ".agents",
    ".cursor",
    ".git",
    ".github",
    "tests",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
}
FORBIDDEN_FILENAMES = {"SCAFFOLD.md", ".DS_Store"}
FORBIDDEN_SUFFIXES = (".pyc", ".pyo")

EXPECTED_DISTRIBUTIONS: dict[str, str] = {
    "keeper-manifest": "keeper_manifest",
    "keeper-manifest-mcp-server": "keeper_manifest_mcp_server",
    "keeper-manifest-drift-watch": "keeper_manifest_drift_watch",
}
EXPECTED_IMPORT_PACKAGES = (
    "keeper_manifest",
    "keeper_manifest_mcp_server",
    "keeper_manifest_drift_watch",
)
_SDIST_ROOT_PREFIXES = (
    "keeper_manifest-",
    "keeper_manifest_mcp_server-",
    "keeper_manifest_drift_watch-",
)
_REQUIRED_COMMON_SCHEMA_RESOURCES = ("_common/lock.v1.schema.json",)
_VERSION_PATTERN = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-?rc[0-9]+)?")


class _ParsedArtifact(NamedTuple):
    path: Path
    kind: str  # "whl" | "sdist"
    dist_name: str
    version: str
    requires_dist: tuple[str, ...]
    members: frozenset[str]


def _normalize_dist_name(raw: str) -> str:
    return re.sub(r"[-_.]+", "-", raw.strip()).lower()


def _normalize_expected_version(raw: str) -> str:
    if not isinstance(raw, str) or not raw:
        raise ValueError("expected_version must be a non-empty string")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw):
        raise ValueError(f"expected_version contains whitespace or control characters: {raw!r}")
    candidate = raw
    if candidate.startswith("keeper-manifest-v"):
        candidate = candidate[len("keeper-manifest-v") :]
    elif candidate.startswith("v"):
        candidate = candidate[1:]
    if not _VERSION_PATTERN.fullmatch(candidate):
        raise ValueError(f"invalid release version or tag: {raw!r}")
    try:
        return str(Version(candidate))
    except InvalidVersion as exc:
        raise ValueError(f"invalid PEP 440 version: {raw!r}") from exc


def _strip_sdist_root(path: str, *, is_dir: bool = False) -> str:
    norm = path.replace("\\", "/")
    if norm.startswith("/"):
        return norm
    parts = [part for part in norm.split("/") if part and part != "."]
    if not parts:
        return ""
    if parts[0].startswith(_SDIST_ROOT_PREFIXES):
        if len(parts) == 1:
            return "" if is_dir else parts[0]
        parts = parts[1:]
    return "/".join(parts)


def _normalize_wheel_member(path: str) -> str:
    norm = path.replace("\\", "/")
    if norm.startswith("/"):
        return norm
    parts = [part for part in norm.split("/") if part and part != "."]
    return "/".join(parts)


def _artifact_members(path: Path) -> list[str]:
    if path.name.endswith((".tar.gz", ".tgz", ".tar")):
        entries: list[str] = []
        with tarfile.open(path, "r:*") as archive:
            for member in archive.getmembers():
                stripped = _strip_sdist_root(member.name, is_dir=member.isdir())
                if stripped:
                    entries.append(stripped)
                if (member.issym() or member.islnk()) and member.linkname:
                    raw_link = member.linkname.replace("\\", "/")
                    entries.append(raw_link)
                    stripped_link = _strip_sdist_root(member.linkname)
                    if stripped_link and stripped_link != raw_link:
                        entries.append(stripped_link)
        return entries
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as archive:
            return [
                normalized
                for name in archive.namelist()
                if (normalized := _normalize_wheel_member(name))
            ]
    raise ValueError(f"unsupported artifact type: {path}")


def _is_forbidden(member: str) -> bool:
    norm = member.replace("\\", "/")
    if norm.startswith("/"):
        return True
    parts = [part for part in norm.split("/") if part]
    if not parts:
        return False
    if ".." in parts:
        return True
    if parts[0] in FORBIDDEN_ROOTS:
        return True
    if any(part in FORBIDDEN_SEGMENTS for part in parts):
        return True
    if parts[-1] in FORBIDDEN_FILENAMES:
        return True
    if parts[-1].endswith(FORBIDDEN_SUFFIXES):
        return True
    return parts[0].startswith("LLM_SCAFFOLD")


def audit_artifacts(paths: list[Path]) -> list[str]:
    """Return forbidden member paths, raising AssertionError when any exist."""
    failures: list[str] = []
    for artifact in paths:
        for member in _artifact_members(artifact):
            if _is_forbidden(member):
                failures.append(f"{artifact.name}: {member}")
    if failures:
        raise AssertionError("forbidden release artifact paths:\n" + "\n".join(failures))
    return failures


def _canonical_schema_resources() -> set[str]:
    try:
        from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY
    except ModuleNotFoundError:
        repo_src = Path(__file__).resolve().parents[2] / "src"
        sys.path.insert(0, str(repo_src))
        try:
            from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY
        finally:
            if sys.path and sys.path[0] == str(repo_src):
                sys.path.pop(0)
    resources = set(SCHEMA_RESOURCE_BY_FAMILY.values())
    if not resources:
        raise AssertionError("SCHEMA_RESOURCE_BY_FAMILY resolved empty")
    return resources


def _required_wheel_schema_resources() -> set[str]:
    return _canonical_schema_resources() | set(_REQUIRED_COMMON_SCHEMA_RESOURCES)


def _record_digest(payload: bytes) -> str:
    encoded = (
        base64.urlsafe_b64encode(hashlib.sha256(payload).digest()).rstrip(b"=").decode("ascii")
    )
    return f"sha256={encoded}"


def _inspect_wheel(path: Path) -> _ParsedArtifact:
    with zipfile.ZipFile(path) as archive:
        file_infos = [info for info in archive.infolist() if not info.is_dir()]
        seen_names: set[str] = set()
        member_bytes: dict[str, bytes] = {}
        for info in file_infos:
            norm_name = info.filename.replace("\\", "/")
            if norm_name in seen_names:
                raise AssertionError(f"{path.name}: duplicate wheel member {norm_name}")
            seen_names.add(norm_name)
            member_bytes[norm_name] = archive.read(info.filename)

    dist_infos = sorted(
        {
            name.split("/", 1)[0]
            for name in member_bytes
            if "/" in name and name.split("/", 1)[0].endswith(".dist-info")
        }
    )
    if len(dist_infos) != 1:
        raise AssertionError(
            f"{path.name}: expected exactly 1 .dist-info directory, found {dist_infos}"
        )
    dist_info = dist_infos[0]
    for required_meta in ("METADATA", "WHEEL", "RECORD"):
        meta_member = f"{dist_info}/{required_meta}"
        if meta_member not in member_bytes:
            raise AssertionError(f"{path.name}: missing required {meta_member}")

    msg = BytesParser().parsebytes(member_bytes[f"{dist_info}/METADATA"])
    raw_name = msg.get("Name")
    raw_version = msg.get("Version")
    if not raw_name or not raw_version:
        raise AssertionError(f"{path.name}: METADATA missing Name or Version")
    dist_name = _normalize_dist_name(raw_name)
    version = str(Version(raw_version.strip()))
    dist_slug = dist_name.replace("-", "_")
    if dist_info != f"{dist_slug}-{version}.dist-info":
        raise AssertionError(
            f"{path.name}: dist-info {dist_info} does not match {dist_slug}-{version}.dist-info"
        )
    if not path.name.startswith(f"{dist_slug}-{version}-"):
        raise AssertionError(
            f"{path.name}: wheel filename does not match metadata {dist_slug}-{version}"
        )

    record_key = f"{dist_info}/RECORD"
    record_text = member_bytes[record_key].decode("utf-8")
    recorded: dict[str, tuple[str, str]] = {}
    for row in csv.reader(io.StringIO(record_text)):
        if not row:
            continue
        if len(row) != 3:
            raise AssertionError(f"{path.name}: malformed RECORD row {row!r}")
        rec_path, rec_hash, rec_size = row[0].replace("\\", "/"), row[1], row[2]
        if rec_path in recorded:
            raise AssertionError(f"{path.name}: duplicate RECORD entry for {rec_path}")
        recorded[rec_path] = (rec_hash, rec_size)

    if record_key not in recorded:
        raise AssertionError(f"{path.name}: RECORD missing self-entry {record_key}")
    self_hash, self_size = recorded[record_key]
    if self_hash or self_size:
        raise AssertionError(f"{path.name}: RECORD self-entry must have empty hash and size")

    expected_members = set(member_bytes) - {record_key}
    recorded_members = set(recorded) - {record_key}
    unrecorded = sorted(expected_members - recorded_members)
    if unrecorded:
        raise AssertionError(f"{path.name}: unrecorded wheel member(s): {', '.join(unrecorded)}")
    missing_from_zip = sorted(recorded_members - expected_members)
    if missing_from_zip:
        raise AssertionError(
            f"{path.name}: RECORD references missing member(s): {', '.join(missing_from_zip)}"
        )

    for member_name in sorted(expected_members):
        payload = member_bytes[member_name]
        rec_hash, rec_size = recorded[member_name]
        actual_hash = _record_digest(payload)
        if rec_hash != actual_hash or not rec_size.isdigit() or int(rec_size) != len(payload):
            raise AssertionError(
                f"{path.name}: RECORD integrity mismatch for {member_name} "
                f"(expected {rec_hash}/{rec_size}, actual {actual_hash}/{len(payload)})"
            )

    requires_dist = tuple(
        req.strip() for req in (msg.get_all("Requires-Dist") or []) if req.strip()
    )
    return _ParsedArtifact(
        path=path,
        kind="whl",
        dist_name=dist_name,
        version=version,
        requires_dist=requires_dist,
        members=frozenset(member_bytes),
    )


def _inspect_sdist(path: Path) -> _ParsedArtifact:
    file_payloads: dict[str, bytes] = {}
    stripped_members: set[str] = set()
    with tarfile.open(path, "r:*") as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            stripped = _strip_sdist_root(member.name)
            if stripped:
                stripped_members.add(stripped)
            if stripped in {"PKG-INFO", "pyproject.toml"}:
                extracted = archive.extractfile(member)
                if extracted is not None:
                    file_payloads[stripped] = extracted.read()

    if "PKG-INFO" not in file_payloads:
        raise AssertionError(f"{path.name}: sdist missing PKG-INFO")
    msg = BytesParser().parsebytes(file_payloads["PKG-INFO"])
    raw_name = msg.get("Name")
    raw_version = msg.get("Version")
    if not raw_name or not raw_version:
        raise AssertionError(f"{path.name}: sdist PKG-INFO missing Name or Version")
    dist_name = _normalize_dist_name(raw_name)
    version = str(Version(raw_version.strip()))
    dist_slug = dist_name.replace("-", "_")
    if path.name not in {f"{dist_slug}-{version}.tar.gz", f"{dist_slug}-{version}.tgz"}:
        raise AssertionError(
            f"{path.name}: sdist filename does not match metadata {dist_slug}-{version}"
        )

    if "pyproject.toml" in file_payloads:
        pyproject_doc = tomllib.loads(file_payloads["pyproject.toml"].decode("utf-8"))
        pyproject_ver = pyproject_doc.get("project", {}).get("version")
        if isinstance(pyproject_ver, str) and str(Version(pyproject_ver)) != version:
            raise AssertionError(
                f"{path.name}: pyproject.toml version {pyproject_ver} != PKG-INFO {version}"
            )

    requires_dist = tuple(
        req.strip() for req in (msg.get_all("Requires-Dist") or []) if req.strip()
    )
    return _ParsedArtifact(
        path=path,
        kind="sdist",
        dist_name=dist_name,
        version=version,
        requires_dist=requires_dist,
        members=frozenset(stripped_members),
    )


def _has_unconditional_exact_commander_pin(requires_dist: tuple[str, ...]) -> bool:
    for raw_req in requires_dist:
        try:
            req = Requirement(raw_req)
        except InvalidRequirement:
            return False
        if _normalize_dist_name(req.name) != "keepercommander":
            continue
        if req.marker is not None:
            return False
        specs = list(req.specifier)
        if len(specs) == 1 and specs[0].operator == "==" and bool(specs[0].version):
            return True
    return False


def _validate_sibling_requires(
    artifact: _ParsedArtifact,
    *,
    core_version: str,
) -> list[str]:
    errors: list[str] = []
    parsed_reqs: list[Requirement] = []
    for raw_req in artifact.requires_dist:
        try:
            parsed_reqs.append(Requirement(raw_req))
        except InvalidRequirement as exc:
            errors.append(f"{artifact.path.name}: invalid Requires-Dist {raw_req!r}: {exc}")
            return errors

    km_reqs = [r for r in parsed_reqs if _normalize_dist_name(r.name) == "keeper-manifest"]
    if len(km_reqs) != 1:
        errors.append(
            f"{artifact.path.name}: expected exactly 1 keeper-manifest dependency, found {len(km_reqs)}"
        )
        return errors

    if km_reqs[0].marker is not None:
        errors.append(
            f"{artifact.path.name}: keeper-manifest dependency must not carry environment marker '{km_reqs[0].marker}'"
        )

    spec = km_reqs[0].specifier
    operators = {item.operator for item in spec}
    has_lower = bool(operators & {">=", "==", "~=", ">"})
    has_upper = bool(operators & {"<", "<=", "==", "~="})
    if not (has_lower and has_upper):
        errors.append(
            f"{artifact.path.name}: keeper-manifest specifier '{spec}' must declare bounded lower and upper constraints"
        )

    core_ver = Version(core_version)
    if not spec.contains(core_ver, prereleases=True):
        errors.append(
            f"{artifact.path.name}: keeper-manifest specifier '{spec}' rejects core version {core_version}"
        )

    next_minor = Version(f"{core_ver.major}.{core_ver.minor + 1}.0")
    next_major = Version(f"{core_ver.major + 1}.0.0")
    if spec.contains(next_minor, prereleases=True) or spec.contains(next_major, prereleases=True):
        errors.append(
            f"{artifact.path.name}: keeper-manifest specifier '{spec}' allows incompatible future release {next_minor}"
        )
    if core_ver.minor > 0:
        prev_minor = Version(f"{core_ver.major}.{core_ver.minor - 1}.9")
        if spec.contains(prev_minor, prereleases=True):
            errors.append(
                f"{artifact.path.name}: keeper-manifest specifier '{spec}' allows prior minor {prev_minor}"
            )
    return errors


def audit_release_bundle(
    paths: list[Path],
    *,
    expected_version: str | None = None,
    verify_completeness: bool = True,
) -> list[str]:
    """Audit the 3-package release bundle for leaks, completeness, RECORD hashes, and version lockstep."""
    normalized_expected = (
        _normalize_expected_version(expected_version) if expected_version is not None else None
    )
    if not paths:
        raise AssertionError("release bundle audit requires at least one artifact")

    audit_artifacts(paths)

    by_dist_and_kind: dict[tuple[str, str], list[_ParsedArtifact]] = {}
    parsed_all: list[_ParsedArtifact] = []
    for artifact_path in paths:
        if artifact_path.suffix == ".whl":
            parsed = _inspect_wheel(artifact_path)
        elif artifact_path.name.endswith((".tar.gz", ".tgz")):
            parsed = _inspect_sdist(artifact_path)
        else:
            raise ValueError(f"unsupported release bundle artifact: {artifact_path}")
        if parsed.dist_name not in EXPECTED_DISTRIBUTIONS:
            raise AssertionError(
                f"{artifact_path.name}: unexpected distribution name {parsed.dist_name!r}"
            )
        parsed_all.append(parsed)
        by_dist_and_kind.setdefault((parsed.dist_name, parsed.kind), []).append(parsed)

    failures: list[str] = []
    if verify_completeness:
        for dist_name in EXPECTED_DISTRIBUTIONS:
            for kind in ("whl", "sdist"):
                entries = by_dist_and_kind.get((dist_name, kind), [])
                if len(entries) != 1:
                    failures.append(f"expected 1 {kind} for {dist_name}, found {len(entries)}")

    versions = sorted({item.version for item in parsed_all})
    if len(versions) != 1:
        detail = ", ".join(f"{item.path.name}={item.version}" for item in parsed_all)
        failures.append(f"cross-package version skew across bundle: {detail}")
    bundle_version = versions[0] if versions else ""
    if normalized_expected is not None and bundle_version != normalized_expected:
        failures.append(
            f"bundle version {bundle_version!r} does not match expected {normalized_expected!r}"
        )

    root_wheels = by_dist_and_kind.get(("keeper-manifest", "whl"), [])
    core_version = (
        root_wheels[0].version if root_wheels else (normalized_expected or bundle_version)
    )

    schema_resources = _required_wheel_schema_resources()
    for item in parsed_all:
        pkg_dir = EXPECTED_DISTRIBUTIONS[item.dist_name]
        if item.kind == "whl":
            if f"{pkg_dir}/__init__.py" not in item.members:
                failures.append(f"{item.path.name}: missing {pkg_dir}/__init__.py")
            if f"{pkg_dir}/py.typed" not in item.members:
                failures.append(f"{item.path.name}: missing {pkg_dir}/py.typed")
            if item.dist_name == "keeper-manifest":
                missing_schemas = sorted(
                    rel
                    for rel in schema_resources
                    if f"keeper_manifest/core/schemas/{rel}" not in item.members
                )
                if missing_schemas:
                    failures.append(
                        f"{item.path.name}: missing {len(missing_schemas)} packaged schema(s): "
                        + ", ".join(missing_schemas[:5])
                    )
                if not _has_unconditional_exact_commander_pin(item.requires_dist):
                    failures.append(
                        f"{item.path.name}: missing unconditional exact keepercommander== pin in Requires-Dist"
                    )
            elif item.dist_name == "keeper-manifest-mcp-server":
                if "keeper_manifest_mcp_server/sample.yaml" not in item.members:
                    failures.append(
                        f"{item.path.name}: missing keeper_manifest_mcp_server/sample.yaml"
                    )
        elif item.dist_name == "keeper-manifest":
            if not _has_unconditional_exact_commander_pin(item.requires_dist):
                failures.append(
                    f"{item.path.name}: missing unconditional exact keepercommander== pin in Requires-Dist"
                )

        if (
            item.dist_name
            in {
                "keeper-manifest-mcp-server",
                "keeper-manifest-drift-watch",
            }
            and core_version
        ):
            failures.extend(_validate_sibling_requires(item, core_version=core_version))

    if failures:
        raise AssertionError("release bundle audit failed:\n" + "\n".join(failures))
    return failures


def verify_installed_wheel_origins(
    origins: Mapping[str, str | Path],
    *,
    repo_root: Path,
    venv_root: Path | None = None,
) -> dict[str, Path]:
    """Verify all three workspace packages resolve strictly outside repo_root (and inside venv_root)."""
    expected_keys = set(EXPECTED_IMPORT_PACKAGES)
    provided_keys = set(origins.keys())
    if provided_keys != expected_keys:
        missing = sorted(expected_keys - provided_keys)
        extra = sorted(provided_keys - expected_keys)
        raise AssertionError(
            f"installed wheel origins mismatch (missing={missing}, unexpected={extra})"
        )

    resolved_repo = Path(repo_root).resolve()
    resolved_venv: Path | None = None
    if venv_root is not None:
        resolved_venv = Path(venv_root).resolve()
        if resolved_venv == resolved_repo or resolved_venv.is_relative_to(resolved_repo):
            raise AssertionError(
                f"clean smoke venv_root {resolved_venv} must reside outside repo_root {resolved_repo}"
            )

    verified: dict[str, Path] = {}
    for pkg_name in EXPECTED_IMPORT_PACKAGES:
        raw_origin = origins[pkg_name]
        if not raw_origin:
            raise AssertionError(f"missing __file__ origin for {pkg_name}")
        try:
            resolved_origin = Path(raw_origin).resolve(strict=True)
        except OSError as exc:
            raise AssertionError(f"unresolvable origin for {pkg_name}: {raw_origin}") from exc
        if not resolved_origin.is_file():
            raise AssertionError(f"origin for {pkg_name} is not a file: {resolved_origin}")
        if resolved_origin.is_relative_to(resolved_repo):
            raise AssertionError(f"{pkg_name} resolved inside source repo_root ({resolved_origin})")
        if resolved_venv is not None and not resolved_origin.is_relative_to(resolved_venv):
            raise AssertionError(
                f"{pkg_name} origin {resolved_origin} is outside venv_root {resolved_venv}"
            )
        verified[pkg_name] = resolved_origin
    return verified


_SMOKE_STAGE1_CODE = """\
import importlib.metadata as md
import importlib.resources as res
import ipaddress
import json
import os
import socket
import subprocess
import sys
from pathlib import Path
from packaging.requirements import Requirement
from packaging.version import Version

def _is_loopback_host(host: object) -> bool:
    if host in ("127.0.0.1", "::1", "localhost"):
        return True
    if isinstance(host, str):
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False
    return False

_orig_connect = socket.socket.connect
def _guarded_connect(self, address):
    host = address[0] if isinstance(address, tuple) and address else None
    if not _is_loopback_host(host):
        raise RuntimeError(f"non-loopback socket blocked in wheel smoke: {address!r}")
    return _orig_connect(self, address)
socket.socket.connect = _guarded_connect

expected_ver = sys.argv[1]
work_dir = Path(sys.argv[2]).resolve()

import keeper_manifest
import keeper_manifest_mcp_server
import keeper_manifest_drift_watch
from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY
from keeper_manifest_drift_watch.drift_watch import (
    _empty_watch_state,
    _load_watch_state,
    _save_watch_state,
    _validate_plan_envelope,
)

origins = {
    "keeper_manifest": str(keeper_manifest.__file__ or ""),
    "keeper_manifest_mcp_server": str(keeper_manifest_mcp_server.__file__ or ""),
    "keeper_manifest_drift_watch": str(keeper_manifest_drift_watch.__file__ or ""),
}

dists = (
    "keeper-manifest",
    "keeper-manifest-mcp-server",
    "keeper-manifest-drift-watch",
)
versions = {}
for dist_name in dists:
    dist = md.distribution(dist_name)
    versions[dist_name] = dist.version
    direct_raw = dist.read_text("direct_url.json")
    if direct_raw:
        direct_doc = json.loads(direct_raw)
        if direct_doc.get("dir_info", {}).get("editable"):
            raise AssertionError(f"{dist_name} is an editable install, not a built wheel")

if len(set(Version(value) for value in versions.values())) != 1:
    raise AssertionError(f"installed wheel version skew: {versions}")
sole_ver = next(iter(versions.values()))
if expected_ver and str(Version(sole_ver)) != expected_ver:
    raise AssertionError(f"installed version {sole_ver} != expected {expected_ver}")

for sib in ("keeper-manifest-mcp-server", "keeper-manifest-drift-watch"):
    reqs = [Requirement(r) for r in (md.requires(sib) or [])]
    km_req = next((r for r in reqs if r.name == "keeper-manifest" and r.marker is None), None)
    if km_req is None or not km_req.specifier.contains(Version(sole_ver), prereleases=True):
        raise AssertionError(f"{sib} dependency incompatible with keeper-manifest {sole_ver}")

schema_root = res.files("keeper_manifest.core.schemas")
canonical_schemas = sorted(
    set(SCHEMA_RESOURCE_BY_FAMILY.values()) | {"_common/lock.v1.schema.json"}
)
if len(canonical_schemas) < 59:
    raise AssertionError(f"expected >=59 packaged schemas, found {len(canonical_schemas)}")
for rel in canonical_schemas:
    node = schema_root.joinpath(*rel.split("/"))
    parsed_schema = json.loads(node.read_text(encoding="utf-8"))
    if not isinstance(parsed_schema, dict):
        raise AssertionError(f"packaged schema {rel} is not a JSON object")

bin_dir = Path(sys.executable).parent
km_cli = bin_dir / ("keeper-manifest.exe" if os.name == "nt" else "keeper-manifest")
mcp_cli = bin_dir / (
    "keeper-manifest-mcp-server.exe" if os.name == "nt" else "keeper-manifest-mcp-server"
)
if not km_cli.is_file() or not mcp_cli.is_file():
    raise AssertionError(f"missing console script entrypoints in {bin_dir}")

manifest_file = work_dir / "smoke-vault.yaml"
manifest_file.write_text(
    "schema: keeper-vault.v1\\nrecords: []\\n",
    encoding="utf-8",
)

plan_proc = subprocess.run(
    [str(km_cli), "--provider", "mock", "plan", str(manifest_file), "--json"],
    cwd=work_dir,
    capture_output=True,
    text=True,
    check=False,
)
if plan_proc.returncode not in (0, 2) or not plan_proc.stdout.strip():
    raise AssertionError(
        f"keeper-manifest plan failed ({plan_proc.returncode}): {plan_proc.stderr or plan_proc.stdout}"
    )
plan_json = json.loads(plan_proc.stdout)
if plan_json.get("schema") != "keeper-plan-result.v1":
    raise AssertionError(f"unexpected plan schema: {plan_json.get('schema')!r}")

apply_proc = subprocess.run(
    [str(km_cli), "--provider", "mock", "apply", str(manifest_file), "--dry-run"],
    cwd=work_dir,
    capture_output=True,
    text=True,
    check=False,
)
if apply_proc.returncode != 0:
    raise AssertionError(
        f"keeper-manifest apply --dry-run failed ({apply_proc.returncode}): {apply_proc.stderr}"
    )

summary, fingerprint = _validate_plan_envelope(
    plan_json,
    returncode=plan_proc.returncode,
    manifest_path=str(manifest_file),
)
state_file = work_dir / "drift-state.json"
if not _save_watch_state(state_file, _empty_watch_state(healthy=True)):
    raise AssertionError("drift-watch failed to persist clean watch state")
if os.name != "nt" and (state_file.stat().st_mode & 0o777) != 0o600:
    raise AssertionError(f"drift-watch state mode {oct(state_file.stat().st_mode)} != 0o600")
loaded_state, load_err = _load_watch_state(state_file)
if load_err is not None or loaded_state.get("healthy") is not True:
    raise AssertionError(f"drift-watch health check failed: {load_err}")

print(
    json.dumps(
        {
            "sys_prefix": str(Path(sys.prefix).resolve()),
            "origins": origins,
            "versions": versions,
            "schema_count": len(canonical_schemas),
            "plan_summary": summary,
            "plan_fingerprint": fingerprint,
            "drift_healthy": True,
        }
    )
)
"""

_SMOKE_MCP_CODE = """\
import importlib.resources as res
import json
import sys
from pathlib import Path

from keeper_manifest_mcp_server.safety import APPLY_BLOCKED, assert_no_apply
from keeper_manifest_mcp_server.server import TOOL_SPECS
from keeper_manifest_mcp_server.tools.km_list_families import km_list_families
from keeper_manifest_mcp_server.tools.km_validate import km_validate

work_dir = Path(sys.argv[1]).resolve()
if APPLY_BLOCKED is not True:
    raise AssertionError("MCP APPLY_BLOCKED must be True")
assert_no_apply()
if len(TOOL_SPECS) != 17:
    raise AssertionError(f"expected 17 MCP TOOL_SPECS, found {len(TOOL_SPECS)}")
families = km_list_families()
if len(families) < 58:
    raise AssertionError(f"expected >=58 MCP families, found {len(families)}")
sample_node = res.files("keeper_manifest_mcp_server").joinpath("sample.yaml")
if not sample_node.is_file():
    raise AssertionError("packaged keeper_manifest_mcp_server/sample.yaml missing")

manifest_file = work_dir / "smoke-vault.yaml"
val_res = km_validate(str(manifest_file))
if val_res.get("valid") is not True or val_res.get("exit_code") != 0:
    raise AssertionError(f"MCP km_validate failed: {val_res}")
assert_no_apply()
loaded_cmd = [
    m for m in sys.modules if m == "keepercommander" or m.startswith("keepercommander.")
]
if loaded_cmd:
    raise AssertionError(f"MCP process imported keepercommander: {loaded_cmd}")
print(json.dumps({"mcp_tool_count": len(TOOL_SPECS), "family_count": len(families)}))
"""


def _query_win32_system_dir(func: object) -> str | None:
    """Query a Win32 directory API safely; fail closed on errors or invalid paths."""
    if not callable(func):
        return None
    try:
        func.argtypes = [ctypes.c_wchar_p, ctypes.c_uint]  # type: ignore[attr-defined]
        func.restype = ctypes.c_uint  # type: ignore[attr-defined]
    except (AttributeError, TypeError):
        pass
    bufsize = 260
    for _ in range(2):
        buf = ctypes.create_unicode_buffer(bufsize)
        try:
            length = int(func(buf, bufsize))
        except (OSError, TypeError, ValueError):
            return None
        if length <= 0:
            return None
        if length < bufsize:
            raw = buf.value
            if not raw or "\x00" in raw or raw.startswith(("\\\\", "//")) or not os.path.isabs(raw):
                return None
            return raw
        if length > 32768:
            return None
        bufsize = length + 1
    return None


def _windows_os_system_dirs() -> tuple[str, ...]:
    """Return existing, non-symlink/non-reparse Windows system dirs via Win32 OS APIs."""
    windll = getattr(ctypes, "windll", None)
    kernel32 = getattr(windll, "kernel32", None) if windll is not None else None
    if kernel32 is None:
        return ()
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    dirs: list[str] = []
    seen: set[str] = set()
    for api_name in ("GetSystemDirectoryW", "GetWindowsDirectoryW"):
        raw = _query_win32_system_dir(getattr(kernel32, api_name, None))
        if not raw:
            continue
        abs_dir = os.path.abspath(raw)
        norm = os.path.normcase(abs_dir)
        if norm in seen:
            continue
        try:
            lst = os.lstat(abs_dir)
        except OSError:
            continue
        if not stat.S_ISDIR(lst.st_mode) or stat.S_ISLNK(lst.st_mode):
            continue
        if int(getattr(lst, "st_file_attributes", 0) or 0) & reparse_flag:
            continue
        try:
            if os.path.normcase(os.path.realpath(abs_dir)) != norm:
                continue
        except OSError:
            continue
        seen.add(norm)
        dirs.append(abs_dir)
    return tuple(dirs)


def _trusted_system_path() -> str:
    """Return a fixed allowlisted PATH of non-symlink, owner-trusted, non-writable system dirs."""
    if os.name == "nt":
        return os.pathsep.join(_windows_os_system_dirs())

    euid = os.geteuid() if hasattr(os, "geteuid") else None
    if euid is None:
        return ""
    allowed = {0, euid}
    darwin_prefixes = (
        Path("/opt/homebrew"),
        Path("/usr/local"),
        Path("/Library/Frameworks/Python.framework"),
    )
    trusted: list[str] = []
    for raw_dir in (
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
        "/usr/local/bin",
        "/opt/homebrew/bin",
        "/home/linuxbrew/.linuxbrew/bin",
    ):
        abs_dir = os.path.abspath(raw_dir)
        try:
            lst = os.lstat(abs_dir)
        except OSError:
            continue
        if not stat.S_ISDIR(lst.st_mode) or stat.S_ISLNK(lst.st_mode):
            continue
        try:
            if os.path.normcase(os.path.realpath(abs_dir)) != os.path.normcase(abs_dir):
                continue
        except OSError:
            continue
        if lst.st_uid not in allowed or (lst.st_mode & 0o002):
            continue
        if lst.st_mode & 0o020:
            if not (
                sys.platform == "darwin"
                and lst.st_gid in {0, 80}
                and any(
                    Path(abs_dir) == p or Path(abs_dir).is_relative_to(p) for p in darwin_prefixes
                )
            ):
                continue
        trusted.append(abs_dir)
    return os.pathsep.join(trusted)


def _build_smoke_env(py_path: Path, temp_dir: Path) -> dict[str, str]:
    safe_sys_path = _trusted_system_path()
    smoke_path = (
        f"{py_path.parent}{os.pathsep}{safe_sys_path}" if safe_sys_path else str(py_path.parent)
    )
    env: dict[str, str] = {
        "PATH": smoke_path,
        "HOME": str(temp_dir),
        "TMPDIR": str(temp_dir),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY": "0",
    }
    for passthrough in ("LANG", "LC_ALL", "SYSTEMROOT"):
        val = os.environ.get(passthrough)
        if val:
            env[passthrough] = val
    return env


def run_clean_venv_wheel_smoke(
    python_executable: str | Path,
    *,
    repo_root: Path,
    venv_root: Path | None = None,
    expected_version: str | None = None,
) -> dict[str, Any]:
    """Run offline 3-wheel origin, schema, CLI, MCP, and drift-watch smoke in an isolated venv."""
    normalized_expected = (
        _normalize_expected_version(expected_version) if expected_version is not None else None
    )
    resolved_repo = Path(repo_root).resolve()
    py_path = Path(python_executable)
    if not py_path.exists():
        raise ValueError(f"smoke python executable does not exist: {py_path}")
    if py_path.absolute().is_relative_to(resolved_repo):
        raise AssertionError(
            f"smoke python executable {py_path} resides inside source repo_root {resolved_repo}"
        )

    with tempfile.TemporaryDirectory(prefix="km_wheel_smoke_") as raw_tmp:
        temp_dir = Path(raw_tmp).resolve()
        os.chmod(temp_dir, 0o700)
        if temp_dir.is_relative_to(resolved_repo):
            raise AssertionError(f"temporary smoke dir {temp_dir} is inside {resolved_repo}")

        clean_env = _build_smoke_env(py_path, temp_dir)
        stage1 = subprocess.run(
            [
                str(py_path),
                "-B",
                "-s",
                "-c",
                _SMOKE_STAGE1_CODE,
                normalized_expected or "",
                str(temp_dir),
            ],
            cwd=temp_dir,
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if stage1.returncode != 0:
            raise AssertionError(
                f"clean-venv wheel smoke stage 1 failed (exit {stage1.returncode}):\n"
                f"{stage1.stderr or stage1.stdout}"
            )
        stage1_data: dict[str, Any] = json.loads(stage1.stdout.strip().splitlines()[-1])
        child_prefix = Path(str(stage1_data["sys_prefix"])).resolve()
        effective_venv = Path(venv_root).resolve() if venv_root is not None else child_prefix
        if venv_root is not None and child_prefix != effective_venv:
            raise AssertionError(
                f"smoke interpreter sys.prefix {child_prefix} != venv_root {effective_venv}"
            )
        verified_origins = verify_installed_wheel_origins(
            stage1_data["origins"],
            repo_root=resolved_repo,
            venv_root=effective_venv,
        )

        mcp_stage = subprocess.run(
            [str(py_path), "-B", "-s", "-c", _SMOKE_MCP_CODE, str(temp_dir)],
            cwd=temp_dir,
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if mcp_stage.returncode != 0:
            raise AssertionError(
                f"clean-venv MCP wheel smoke failed (exit {mcp_stage.returncode}):\n"
                f"{mcp_stage.stderr or mcp_stage.stdout}"
            )
        mcp_data: dict[str, Any] = json.loads(mcp_stage.stdout.strip().splitlines()[-1])

    return {
        "versions": stage1_data["versions"],
        "origins": {k: str(v) for k, v in verified_origins.items()},
        "schema_count": stage1_data["schema_count"],
        "mcp_tool_count": mcp_data["mcp_tool_count"],
        "family_count": mcp_data["family_count"],
        "drift_healthy": stage1_data["drift_healthy"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", nargs="*", type=Path)
    parser.add_argument(
        "--verify-completeness",
        action="store_true",
        help="Require all 3 distributions (wheel + sdist), RECORD integrity, 58 schemas, and sibling compatibility.",
    )
    parser.add_argument(
        "--expected-version",
        type=str,
        default=None,
        help="Expected release version or tag (e.g. 0.2.0, v0.2.0, keeper-manifest-v0.2.0).",
    )
    parser.add_argument(
        "--smoke-python",
        type=Path,
        default=None,
        help="Run clean-venv 3-wheel origin and functional smoke using this Python executable.",
    )
    parser.add_argument(
        "--venv-root",
        type=Path,
        default=None,
        help="Optional isolated virtualenv root expected to own all installed package origins.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Source repository root that installed wheels must never resolve inside.",
    )
    args = parser.parse_args(argv)

    if not args.artifacts and args.smoke_python is None:
        print("no artifacts or --smoke-python provided")
        return 1

    try:
        if args.artifacts:
            if args.verify_completeness or args.expected_version is not None:
                audit_release_bundle(
                    args.artifacts,
                    expected_version=args.expected_version,
                    verify_completeness=args.verify_completeness,
                )
            else:
                audit_artifacts(args.artifacts)
        if args.smoke_python is not None:
            run_clean_venv_wheel_smoke(
                args.smoke_python,
                repo_root=args.repo_root,
                venv_root=args.venv_root,
                expected_version=args.expected_version,
            )
    except (AssertionError, ValueError) as exc:
        print(str(exc))
        return 1

    parts: list[str] = []
    if args.artifacts:
        parts.append(f"{len(args.artifacts)} artifact(s)")
    if args.smoke_python is not None:
        parts.append("clean-venv 3-wheel smoke")
    print(f"release artifact audit clean ({', '.join(parts)})")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
