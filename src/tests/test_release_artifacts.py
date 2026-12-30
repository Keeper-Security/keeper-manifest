"""Release artifact and packaging tripwires."""

from __future__ import annotations

import io
import re
import tarfile
import tomllib
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from scripts.coverage.release_artifact_audit import audit_artifacts

if TYPE_CHECKING:
    from packaging.specifiers import SpecifierSet
    from packaging.version import Version


def _write_sdist(path: Path, members: dict[str, bytes]) -> None:
    with tarfile.open(path, "w:gz") as archive:
        for name, payload in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))


def _write_wheel(path: Path, members: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        for name, payload in members.items():
            archive.writestr(name, payload)


def test_release_artifact_audit_rejects_author_only_paths(tmp_path: Path) -> None:
    artifact = tmp_path / "keeper_manifest-0.1.0.tar.gz"
    _write_sdist(
        artifact,
        {
            "keeper_manifest-0.1.0/pyproject.toml": b"[project]\n",
            "keeper_manifest-0.1.0/SCAFFOLD.md": b"author-only\n",
            "keeper_manifest-0.1.0/.internal/review.md": b"internal\n",
            "keeper_manifest-0.1.0/preview/pulumi/README.md": b"preview\n",
        },
    )

    with pytest.raises(AssertionError, match="forbidden release artifact paths"):
        audit_artifacts([artifact])


def test_release_artifact_audit_accepts_package_only_artifacts(tmp_path: Path) -> None:
    sdist = tmp_path / "keeper_manifest-0.1.0.tar.gz"
    wheel = tmp_path / "keeper_manifest-0.1.0-py3-none-any.whl"
    _write_sdist(
        sdist,
        {
            "keeper_manifest-0.1.0/pyproject.toml": b"[project]\n",
            "keeper_manifest-0.1.0/README.md": b"# readme\n",
            "keeper_manifest-0.1.0/keeper_manifest/__init__.py": b"",
        },
    )
    _write_wheel(
        wheel,
        {
            "keeper_manifest/__init__.py": b"",
            "keeper_manifest-0.1.0.dist-info/METADATA": b"",
        },
    )

    assert audit_artifacts([sdist, wheel]) == []


def test_deploy_commander_pin_matches_project_dependency() -> None:
    pyproject = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    project_pin = next(
        dep.split("==", 1)[1]
        for dep in pyproject["project"]["dependencies"]
        if dep.startswith("keepercommander==")
    )
    deploy_pin = next(
        line.split("==", 1)[1]
        for line in Path("examples/deploy/requirements-pinned.txt")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.startswith("keepercommander==")
    )

    assert deploy_pin == project_pin


@pytest.mark.parametrize("package", ["keeper_manifest_mcp_server", "keeper_manifest_drift_watch"])
def test_sibling_sdist_cannot_hide_author_paths_under_archive_root(tmp_path, package):
    path = tmp_path / (package + "-0.2.0.tar.gz")
    _write_sdist(path, {package + "-0.2.0/preview/hidden.txt": b"author-only"})
    with pytest.raises(AssertionError, match="forbidden release artifact paths"):
        audit_artifacts([path])


# ---------------------------------------------------------------------------
# Slice 3D (KM-33 / KM-34): Artifact leak hardening, release-bundle audit,
# clean-venv wheel origin smoke helpers, and workspace metadata lockstep.
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parents[2]


def _record_hash_and_size(payload: bytes) -> tuple[str, int]:
    import base64
    import hashlib

    digest = base64.urlsafe_b64encode(hashlib.sha256(payload).digest()).rstrip(b"=").decode("ascii")
    return f"sha256={digest}", len(payload)


def _build_wheel_members_with_record(
    dist_name: str,
    version: str,
    files: dict[str, bytes],
    *,
    requires_dist: tuple[str, ...] = (),
    corrupt_member: str | None = None,
    unrecorded_member: tuple[str, bytes] | None = None,
) -> dict[str, bytes]:
    dist_slug = dist_name.replace("-", "_")
    dist_info = f"{dist_slug}-{version}.dist-info"
    meta_lines = [
        "Metadata-Version: 2.4",
        f"Name: {dist_name}",
        f"Version: {version}",
        "Requires-Python: >=3.11",
    ]
    for req in requires_dist:
        meta_lines.append(f"Requires-Dist: {req}")
    metadata_bytes = ("\n".join(meta_lines) + "\n").encode()
    wheel_bytes = b"Wheel-Version: 1.0\nGenerator: pytest-synthetic\nRoot-Is-Purelib: true\nTag: py3-none-any\n"

    members = dict(files)
    members[f"{dist_info}/METADATA"] = metadata_bytes
    members[f"{dist_info}/WHEEL"] = wheel_bytes

    record_lines: list[str] = []
    for member_name in sorted(members):
        digest_str, size = _record_hash_and_size(members[member_name])
        record_lines.append(f"{member_name},{digest_str},{size}")
    record_lines.append(f"{dist_info}/RECORD,,")
    members[f"{dist_info}/RECORD"] = ("\n".join(record_lines) + "\n").encode("utf-8")

    if corrupt_member is not None:
        members[corrupt_member] = members[corrupt_member] + b"\n# tampered-after-record\n"
    if unrecorded_member is not None:
        members[unrecorded_member[0]] = unrecorded_member[1]
    return members


def _build_sdist_members(
    dist_name: str,
    version: str,
    package_rel_init: str,
    *,
    requires_dist: tuple[str, ...] = (),
) -> dict[str, bytes]:
    dist_slug = dist_name.replace("-", "_")
    root_prefix = f"{dist_slug}-{version}"
    pkg_info_lines = [
        "Metadata-Version: 2.4",
        f"Name: {dist_name}",
        f"Version: {version}",
        "Requires-Python: >=3.11",
    ]
    for req in requires_dist:
        pkg_info_lines.append(f"Requires-Dist: {req}")
    deps_toml = ", ".join(f'"{r}"' for r in requires_dist)
    pyproject_bytes = (
        f'[project]\nname = "{dist_name}"\nversion = "{version}"\ndependencies = [{deps_toml}]\n'
    ).encode()
    return {
        f"{root_prefix}/PKG-INFO": ("\n".join(pkg_info_lines) + "\n").encode(),
        f"{root_prefix}/pyproject.toml": pyproject_bytes,
        f"{root_prefix}/README.md": f"# {dist_name}\n".encode(),
        f"{root_prefix}/{package_rel_init}": f'__version__ = "{version}"\n'.encode(),
    }


def _write_complete_release_bundle(
    out_dir: Path,
    *,
    version: str = "0.2.0",
    root_version: str | None = None,
    drift_version: str | None = None,
    mcp_requires: str = "keeper-manifest>=0.2.0,<0.3.0",
    drift_requires: str = "keeper-manifest>=0.2.0,<0.3.0",
    omit_schema_count: int = 0,
    omit_common_lock_schema: bool = False,
    omit_py_typed_for: str | None = None,
    omit_mcp_sample: bool = False,
    corrupt_root_record: bool = False,
    unrecorded_root_file: bool = False,
) -> list[Path]:
    from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY

    out_dir.mkdir(parents=True, exist_ok=True)
    rv = root_version or version
    dv = drift_version or version

    schema_rels = sorted(set(SCHEMA_RESOURCE_BY_FAMILY.values()))
    if omit_schema_count > 0:
        schema_rels = schema_rels[:-omit_schema_count]

    root_files: dict[str, bytes] = {
        "keeper_manifest/__init__.py": f'__version__ = "{rv}"\n'.encode(),
        "keeper_manifest/core/__init__.py": b"",
        "keeper_manifest/core/schemas/__init__.py": b"",
    }
    if not omit_common_lock_schema:
        root_files["keeper_manifest/core/schemas/_common/lock.v1.schema.json"] = (
            b'{"type": "object"}\n'
        )
    if omit_py_typed_for != "keeper_manifest":
        root_files["keeper_manifest/py.typed"] = b""
    for rel in schema_rels:
        root_files[f"keeper_manifest/core/schemas/{rel}"] = b'{"type": "object"}\n'

    mcp_files: dict[str, bytes] = {
        "keeper_manifest_mcp_server/__init__.py": f'__version__ = "{version}"\n'.encode(),
    }
    if omit_py_typed_for != "keeper_manifest_mcp_server":
        mcp_files["keeper_manifest_mcp_server/py.typed"] = b""
    if not omit_mcp_sample:
        mcp_files["keeper_manifest_mcp_server/sample.yaml"] = (
            b"schema: keeper-vault.v1\nname: sample\nrecords: []\n"
        )

    drift_files: dict[str, bytes] = {
        "keeper_manifest_drift_watch/__init__.py": f'__version__ = "{dv}"\n'.encode(),
    }
    if omit_py_typed_for != "keeper_manifest_drift_watch":
        drift_files["keeper_manifest_drift_watch/py.typed"] = b""

    root_whl = out_dir / f"keeper_manifest-{rv}-py3-none-any.whl"
    root_sdist = out_dir / f"keeper_manifest-{rv}.tar.gz"
    mcp_whl = out_dir / f"keeper_manifest_mcp_server-{version}-py3-none-any.whl"
    mcp_sdist = out_dir / f"keeper_manifest_mcp_server-{version}.tar.gz"
    drift_whl = out_dir / f"keeper_manifest_drift_watch-{dv}-py3-none-any.whl"
    drift_sdist = out_dir / f"keeper_manifest_drift_watch-{dv}.tar.gz"

    _write_wheel(
        root_whl,
        _build_wheel_members_with_record(
            "keeper-manifest",
            rv,
            root_files,
            requires_dist=("keepercommander==18.1.9",),
            corrupt_member="keeper_manifest/__init__.py" if corrupt_root_record else None,
            unrecorded_member=(
                ("keeper_manifest/unlisted_extra.py", b"x = 1\n") if unrecorded_root_file else None
            ),
        ),
    )
    _write_sdist(
        root_sdist,
        _build_sdist_members(
            "keeper-manifest",
            rv,
            "src/keeper_manifest/__init__.py",
            requires_dist=("keepercommander==18.1.9",),
        ),
    )

    _write_wheel(
        mcp_whl,
        _build_wheel_members_with_record(
            "keeper-manifest-mcp-server",
            version,
            mcp_files,
            requires_dist=(mcp_requires, "mcp>=1.0.0"),
        ),
    )
    _write_sdist(
        mcp_sdist,
        _build_sdist_members(
            "keeper-manifest-mcp-server",
            version,
            "keeper_manifest_mcp_server/__init__.py",
            requires_dist=(mcp_requires, "mcp>=1.0.0"),
        ),
    )

    _write_wheel(
        drift_whl,
        _build_wheel_members_with_record(
            "keeper-manifest-drift-watch",
            dv,
            drift_files,
            requires_dist=(drift_requires,),
        ),
    )
    _write_sdist(
        drift_sdist,
        _build_sdist_members(
            "keeper-manifest-drift-watch",
            dv,
            "keeper_manifest_drift_watch/__init__.py",
            requires_dist=(drift_requires,),
        ),
    )

    return [root_whl, root_sdist, mcp_whl, mcp_sdist, drift_whl, drift_sdist]


@pytest.mark.parametrize(
    "leaked_member",
    [
        ".agents/teamwork/handoff.md",
        "keeper_manifest/.agents/state.json",
        ".cursor/rules/token-economy.mdc",
        "tests/test_internal.py",
        "src/tests/test_internal.py",
        "__pycache__/stale.cpython-314.pyc",
        "keeper_manifest/__pycache__/__init__.cpython-314.pyc",
        "keeper_manifest/orphan.pyc",
        "keeper_manifest\\.cursor\\hidden.mdc",
    ],
)
@pytest.mark.parametrize("archive_kind", ["whl", "sdist"])
def test_km33_audit_artifacts_rejects_leaked_workspace_tests_and_bytecode(
    tmp_path: Path,
    leaked_member: str,
    archive_kind: str,
) -> None:
    if archive_kind == "whl":
        artifact = tmp_path / "keeper_manifest-0.2.0-py3-none-any.whl"
        _write_wheel(
            artifact,
            {
                "keeper_manifest/__init__.py": b"",
                "keeper_manifest-0.2.0.dist-info/METADATA": b"",
                leaked_member: b"forbidden",
            },
        )
    else:
        artifact = tmp_path / "keeper_manifest_drift_watch-0.2.0.tar.gz"
        _write_sdist(
            artifact,
            {
                "keeper_manifest_drift_watch-0.2.0/pyproject.toml": b"[project]\n",
                f"keeper_manifest_drift_watch-0.2.0/{leaked_member}": b"forbidden",
            },
        )

    with pytest.raises(AssertionError, match="forbidden release artifact paths"):
        audit_artifacts([artifact])


def test_km33_audit_artifacts_allows_legitimate_module_names_containing_test_substring(
    tmp_path: Path,
) -> None:
    wheel = tmp_path / "keeper_manifest-0.2.0-py3-none-any.whl"
    _write_wheel(
        wheel,
        {
            "keeper_manifest/__init__.py": b"",
            "keeper_manifest/attestation.py": b"ATTESTED = True\n",
            "keeper_manifest-0.2.0.dist-info/METADATA": b"",
        },
    )
    assert audit_artifacts([wheel]) == []


def test_km33_audit_release_bundle_accepts_complete_trio_and_tag_normalization(
    tmp_path: Path,
) -> None:
    import scripts.coverage.release_artifact_audit as audit_mod

    audit_release_bundle = getattr(audit_mod, "audit_release_bundle", None)
    assert callable(audit_release_bundle), (
        "scripts.coverage.release_artifact_audit.audit_release_bundle must be implemented"
    )

    artifacts = _write_complete_release_bundle(tmp_path / "dist", version="0.2.0")
    for expected in ("0.2.0", "v0.2.0", "keeper-manifest-v0.2.0"):
        assert (
            audit_release_bundle(
                artifacts,
                expected_version=expected,
                verify_completeness=True,
            )
            == []
        )

    rc = audit_mod.main(
        [
            "--verify-completeness",
            "--expected-version",
            "keeper-manifest-v0.2.0",
            *[str(p) for p in artifacts],
        ]
    )
    assert rc == 0


@pytest.mark.parametrize(
    "case",
    [
        "missing_drift_distribution",
        "missing_root_sdist",
        "missing_mcp_wheel",
        "cross_package_version_skew",
        "expected_version_mismatch",
        "malformed_expected_version_control_char",
        "missing_packaged_schema",
        "missing_root_py_typed",
        "missing_mcp_py_typed",
        "missing_drift_py_typed",
        "missing_mcp_sample_yaml",
        "corrupted_record_sha256",
        "unrecorded_wheel_member",
    ],
)
def test_km33_audit_release_bundle_negative_completeness_and_integrity_matrix(
    tmp_path: Path,
    case: str,
) -> None:
    import scripts.coverage.release_artifact_audit as audit_mod

    audit_release_bundle = getattr(audit_mod, "audit_release_bundle", None)
    assert callable(audit_release_bundle), (
        "scripts.coverage.release_artifact_audit.audit_release_bundle must be implemented"
    )

    dist_dir = tmp_path / case
    expected_version = "keeper-manifest-v0.2.0"

    if case == "missing_drift_distribution":
        artifacts = [
            p for p in _write_complete_release_bundle(dist_dir) if "drift_watch" not in p.name
        ]
    elif case == "missing_root_sdist":
        artifacts = [
            p
            for p in _write_complete_release_bundle(dist_dir)
            if p.name != "keeper_manifest-0.2.0.tar.gz"
        ]
    elif case == "missing_mcp_wheel":
        artifacts = [
            p
            for p in _write_complete_release_bundle(dist_dir)
            if not (p.name.startswith("keeper_manifest_mcp_server-") and p.suffix == ".whl")
        ]
    elif case == "cross_package_version_skew":
        artifacts = _write_complete_release_bundle(dist_dir, drift_version="0.2.1")
    elif case == "expected_version_mismatch":
        artifacts = _write_complete_release_bundle(dist_dir, version="0.2.0")
        expected_version = "keeper-manifest-v0.2.1"
    elif case == "malformed_expected_version_control_char":
        artifacts = _write_complete_release_bundle(dist_dir, version="0.2.0")
        expected_version = "0.2.0\n0.3.0"
    elif case == "missing_packaged_schema":
        artifacts = _write_complete_release_bundle(dist_dir, omit_schema_count=1)
    elif case == "missing_root_py_typed":
        artifacts = _write_complete_release_bundle(dist_dir, omit_py_typed_for="keeper_manifest")
    elif case == "missing_mcp_py_typed":
        artifacts = _write_complete_release_bundle(
            dist_dir, omit_py_typed_for="keeper_manifest_mcp_server"
        )
    elif case == "missing_drift_py_typed":
        artifacts = _write_complete_release_bundle(
            dist_dir, omit_py_typed_for="keeper_manifest_drift_watch"
        )
    elif case == "missing_mcp_sample_yaml":
        artifacts = _write_complete_release_bundle(dist_dir, omit_mcp_sample=True)
    elif case == "corrupted_record_sha256":
        artifacts = _write_complete_release_bundle(dist_dir, corrupt_root_record=True)
    elif case == "unrecorded_wheel_member":
        artifacts = _write_complete_release_bundle(dist_dir, unrecorded_root_file=True)
    else:  # pragma: no cover
        raise AssertionError(f"unhandled test case {case}")

    with pytest.raises((AssertionError, ValueError)):
        audit_release_bundle(
            artifacts,
            expected_version=expected_version,
            verify_completeness=True,
        )

    rc = audit_mod.main(
        [
            "--verify-completeness",
            "--expected-version",
            expected_version,
            *[str(p) for p in artifacts],
        ]
    )
    assert rc == 1


@pytest.mark.parametrize(
    "root_version,drift_requires",
    [
        ("0.2.0", "keeper-manifest>=0.1.0"),
        ("0.1.9", "keeper-manifest>=0.2.0,<0.3.0"),
        ("0.3.0", "keeper-manifest>=0.2.0,<0.3.0"),
    ],
)
def test_km34_audit_release_bundle_rejects_unbounded_or_incompatible_sibling_ranges(
    tmp_path: Path,
    root_version: str,
    drift_requires: str,
) -> None:
    import scripts.coverage.release_artifact_audit as audit_mod

    audit_release_bundle = getattr(audit_mod, "audit_release_bundle", None)
    assert callable(audit_release_bundle), (
        "scripts.coverage.release_artifact_audit.audit_release_bundle must be implemented"
    )

    artifacts = _write_complete_release_bundle(
        tmp_path / f"neg-{root_version}",
        version="0.2.0",
        root_version=root_version,
        drift_requires=drift_requires,
    )
    with pytest.raises((AssertionError, ValueError)):
        audit_release_bundle(artifacts, verify_completeness=True)


def test_km33_verify_installed_wheel_origins_and_clean_venv_smoke_guard(
    tmp_path: Path,
) -> None:
    import os
    import sys

    import scripts.coverage.release_artifact_audit as audit_mod

    verify_origins = getattr(audit_mod, "verify_installed_wheel_origins", None)
    run_wheel_smoke = getattr(audit_mod, "run_clean_venv_wheel_smoke", None)
    assert callable(verify_origins), (
        "scripts.coverage.release_artifact_audit.verify_installed_wheel_origins must be implemented"
    )
    assert callable(run_wheel_smoke), (
        "scripts.coverage.release_artifact_audit.run_clean_venv_wheel_smoke must be implemented"
    )

    fake_venv = tmp_path / "isolated-venv"
    site_pkgs = fake_venv / "lib" / "site-packages"
    for pkg_name in (
        "keeper_manifest",
        "keeper_manifest_mcp_server",
        "keeper_manifest_drift_watch",
    ):
        pkg_dir = site_pkgs / pkg_name
        pkg_dir.mkdir(parents=True, exist_ok=True)
        (pkg_dir / "__init__.py").write_text('__version__ = "0.2.0"\n', encoding="utf-8")

    clean_origins = {
        "keeper_manifest": site_pkgs / "keeper_manifest" / "__init__.py",
        "keeper_manifest_mcp_server": site_pkgs / "keeper_manifest_mcp_server" / "__init__.py",
        "keeper_manifest_drift_watch": site_pkgs / "keeper_manifest_drift_watch" / "__init__.py",
    }
    verified = verify_origins(clean_origins, repo_root=REPO_ROOT, venv_root=fake_venv)
    assert set(verified) == {
        "keeper_manifest",
        "keeper_manifest_mcp_server",
        "keeper_manifest_drift_watch",
    }

    # Source-tree origin contamination (direct path inside repo_root) MUST fail closed.
    contaminated = dict(clean_origins)
    contaminated["keeper_manifest"] = REPO_ROOT / "src" / "keeper_manifest" / "__init__.py"
    with pytest.raises((AssertionError, ValueError)):
        verify_origins(contaminated, repo_root=REPO_ROOT, venv_root=fake_venv)

    # Symlink inside clean venv escaping back into repo_root/src MUST also fail closed.
    symlink_venv = tmp_path / "symlink-venv"
    sym_site = symlink_venv / "site-packages"
    sym_site.mkdir(parents=True)
    os.symlink(REPO_ROOT / "src" / "keeper_manifest", sym_site / "keeper_manifest")
    symlink_origins = dict(clean_origins)
    symlink_origins["keeper_manifest"] = sym_site / "keeper_manifest" / "__init__.py"
    with pytest.raises((AssertionError, ValueError)):
        verify_origins(symlink_origins, repo_root=REPO_ROOT)

    # Missing distribution key MUST fail closed.
    incomplete_origins = {
        "keeper_manifest": clean_origins["keeper_manifest"],
        "keeper_manifest_mcp_server": clean_origins["keeper_manifest_mcp_server"],
    }
    with pytest.raises((AssertionError, ValueError)):
        verify_origins(incomplete_origins, repo_root=REPO_ROOT, venv_root=fake_venv)

    # Running smoke against an editable workspace interpreter (resolving to REPO_ROOT/src) MUST fail.
    if (REPO_ROOT / ".git").exists():
        with pytest.raises((AssertionError, ValueError)):
            run_wheel_smoke(sys.executable, repo_root=REPO_ROOT)


def _expected_sibling_range(v: Version) -> SpecifierSet:
    """Sibling keeper-manifest range for release version ``v``.

    GA versions use the release-please form ``>=X.Y.0,<X.(Y+1).0``. Release
    candidates written by ``scripts/release/cut_release.sh`` use the exact rc as
    the lower bound, because ``>=X.Y.0`` excludes ``X.Y.ZrcN`` pre-releases.
    """
    from packaging.specifiers import SpecifierSet

    lower = str(v) if v.is_prerelease else f"{v.major}.{v.minor}.0"
    return SpecifierSet(f">={lower},<{v.major}.{v.minor + 1}.0")


def test_km34_sibling_pyproject_version_classifier_and_dependency_lockstep() -> None:
    from packaging.requirements import Requirement
    from packaging.version import Version

    root_doc = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    mcp_doc = tomllib.loads(
        (REPO_ROOT / "src" / "keeper-manifest-mcp-server" / "pyproject.toml").read_text(
            encoding="utf-8"
        )
    )
    drift_doc = tomllib.loads(
        (REPO_ROOT / "src" / "keeper-manifest-drift-watch" / "pyproject.toml").read_text(
            encoding="utf-8"
        )
    )

    root_ver = root_doc["project"]["version"]
    mcp_ver = mcp_doc["project"]["version"]
    drift_ver = drift_doc["project"]["version"]
    assert root_ver == mcp_ver == drift_ver
    v = Version(root_ver)

    # Mandatory exact Commander pin preserved on root package.
    assert "keepercommander==18.2.2" in root_doc["project"]["dependencies"]

    expected_range = _expected_sibling_range(v)
    for label, sibling_doc in (("mcp-server", mcp_doc), ("drift-watch", drift_doc)):
        reqs = [Requirement(dep) for dep in sibling_doc["project"]["dependencies"]]
        km_req = next((r for r in reqs if r.name == "keeper-manifest"), None)
        assert km_req is not None, f"{label} missing keeper-manifest dependency"
        assert km_req.specifier == expected_range, (
            f"{label} keeper-manifest specifier {km_req.specifier} != {expected_range}"
        )
        assert f"{v.major}.{v.minor}.0" in km_req.specifier
        assert f"{v.major}.{v.minor}.9" in km_req.specifier
        assert f"{v.major}.{v.minor + 1}.0" not in km_req.specifier
        assert "Programming Language :: Python :: 3.14" in sibling_doc["project"]["classifiers"], (
            f"{label} pyproject.toml missing Python 3.14 classifier"
        )


def test_km34_uv_lock_workspace_member_and_drift_watch_constraint_parity() -> None:
    from packaging.requirements import Requirement
    from packaging.specifiers import SpecifierSet
    from packaging.version import Version

    root_doc = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())
    root_ver = root_doc["project"]["version"]
    v = Version(root_ver)
    lock_text = (REPO_ROOT / "uv.lock").read_text(encoding="utf-8")
    assert "keeper-manifest>=0.1.0" not in lock_text
    lock_doc = tomllib.loads(lock_text)

    members = set(lock_doc.get("manifest", {}).get("members", []))
    assert members == {
        "keeper-manifest",
        "keeper-manifest-mcp-server",
        "keeper-manifest-drift-watch",
    }

    by_name = {pkg["name"]: pkg for pkg in lock_doc.get("package", [])}
    for pkg_name in members:
        assert pkg_name in by_name
        assert Version(by_name[pkg_name]["version"]) == v

    expected_range = _expected_sibling_range(v)
    for sibling_name, expected_editable in (
        ("keeper-manifest-mcp-server", "src/keeper-manifest-mcp-server"),
        ("keeper-manifest-drift-watch", "src/keeper-manifest-drift-watch"),
    ):
        pkg_entry = by_name[sibling_name]
        dep_names = {d["name"] for d in pkg_entry.get("dependencies", [])}
        assert "keeper-manifest" in dep_names
        meta_reqs = pkg_entry.get("metadata", {}).get("requires-dist", [])
        km_meta = next((r for r in meta_reqs if r.get("name") == "keeper-manifest"), None)
        assert km_meta is not None, f"uv.lock {sibling_name} missing keeper-manifest requires-dist"

        if "specifier" in km_meta:
            effective_spec = SpecifierSet(km_meta["specifier"])
        else:
            editable_rel = pkg_entry.get("source", {}).get("editable")
            assert editable_rel == expected_editable
            member_doc = tomllib.loads(
                (REPO_ROOT / editable_rel / "pyproject.toml").read_text(encoding="utf-8")
            )
            member_req = next(
                Requirement(d)
                for d in member_doc["project"]["dependencies"]
                if Requirement(d).name == "keeper-manifest"
            )
            effective_spec = member_req.specifier

        assert effective_spec == expected_range, (
            f"uv.lock effective constraint for {sibling_name} is {effective_spec}, expected {expected_range}"
        )


def test_km33_dynamic_spec_load_without_sys_modules_and_cli_empty_args(tmp_path: Path) -> None:
    import importlib.util

    audit_path = REPO_ROOT / "scripts" / "coverage" / "release_artifact_audit.py"
    spec = importlib.util.spec_from_file_location("_isolated_release_audit", audit_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    assert mod.main([]) == 1
    with pytest.raises(ValueError, match="does not exist"):
        mod.run_clean_venv_wheel_smoke(tmp_path / "missing-python", repo_root=REPO_ROOT)


def test_km33_audit_rejects_missing_common_lock_schema_wheel_root_pyc_and_sdist_symlink_escape(
    tmp_path: Path,
) -> None:
    """Defense-in-depth: require _common/lock.v1.schema.json, keep .whl root names, scan tar linkname."""
    import scripts.coverage.release_artifact_audit as audit_mod

    # 1. Omitting _common/lock.v1.schema.json from keeper-manifest wheel must fail bundle audit.
    missing_lock_bundle = _write_complete_release_bundle(
        tmp_path / "missing_lock",
        version="0.2.0",
        omit_common_lock_schema=True,
    )
    with pytest.raises(AssertionError, match=r"_common/lock\.v1\.schema\.json"):
        audit_mod.audit_release_bundle(
            missing_lock_bundle,
            expected_version="0.2.0",
            verify_completeness=True,
        )

    # 2. Root-level wheel member starting with keeper_manifest- must NOT be stripped to empty string.
    evil_whl = tmp_path / "keeper_manifest-0.2.0-py3-none-any.whl"
    _write_wheel(
        evil_whl,
        {
            "keeper_manifest/__init__.py": b"",
            "keeper_manifest-0.2.0.dist-info/METADATA": b"",
            "keeper_manifest-evil.pyc": b"\x00\x01",
        },
    )
    with pytest.raises(AssertionError, match="keeper_manifest-evil.pyc"):
        audit_artifacts([evil_whl])

    # 3. Tar sdist symlink/hardlink pointing to ../escape.py, /etc/passwd, or .agents/* must fail.
    for idx, bad_link in enumerate(("../escape.py", "/etc/passwd", ".agents/teamwork/leak.md")):
        sdist_path = tmp_path / f"keeper_manifest-0.2.{idx}.tar.gz"
        with tarfile.open(sdist_path, "w:gz") as archive:
            reg_data = b"[project]\n"
            reg_info = tarfile.TarInfo(name=f"keeper_manifest-0.2.{idx}/pyproject.toml")
            reg_info.size = len(reg_data)
            archive.addfile(reg_info, io.BytesIO(reg_data))

            sym_info = tarfile.TarInfo(name=f"keeper_manifest-0.2.{idx}/keeper_manifest/benign.py")
            sym_info.type = tarfile.SYMTYPE
            sym_info.linkname = bad_link
            archive.addfile(sym_info)

        with pytest.raises(AssertionError, match="forbidden release artifact paths"):
            audit_artifacts([sdist_path])


@pytest.mark.parametrize(
    ("mcp_requires", "drift_requires"),
    [
        ("keeper-manifest>=0.2.0,<0.3.0; extra == 'dev'", "keeper-manifest>=0.2.0,<0.3.0"),
        ("keeper-manifest>=0.2.0,<0.3.0", "keeper-manifest>=0.2.0,<0.3.0; extra == 'dev'"),
    ],
)
def test_km34_audit_release_bundle_rejects_marker_qualified_requires_dist(
    tmp_path: Path,
    mcp_requires: str,
    drift_requires: str,
) -> None:
    """Requires-Dist carrying an environment marker (e.g. `; extra == 'dev'`) must fail closed."""
    import scripts.coverage.release_artifact_audit as audit_mod

    artifacts = _write_complete_release_bundle(
        tmp_path / "marker_bundle",
        version="0.2.0",
        mcp_requires=mcp_requires,
        drift_requires=drift_requires,
    )
    with pytest.raises(AssertionError, match="must not carry environment marker"):
        audit_mod.audit_release_bundle(
            artifacts,
            expected_version="0.2.0",
            verify_completeness=True,
        )
    assert (
        audit_mod.main(
            [
                "--verify-completeness",
                "--expected-version",
                "0.2.0",
                *[str(p) for p in artifacts],
            ]
        )
        == 1
    )

    # Root keepercommander pin gated behind an environment marker must also fail closed.
    root_marker_dir = tmp_path / "root_marker_bundle"
    root_artifacts = _write_complete_release_bundle(root_marker_dir, version="0.2.0")
    root_whl = root_marker_dir / "keeper_manifest-0.2.0-py3-none-any.whl"
    with zipfile.ZipFile(root_whl, "r") as zf:
        existing_members = {
            name: zf.read(name)
            for name in zf.namelist()
            if not name.endswith(".dist-info/METADATA") and not name.endswith(".dist-info/RECORD")
        }
    _write_wheel(
        root_whl,
        _build_wheel_members_with_record(
            "keeper-manifest",
            "0.2.0",
            {
                k: v
                for k, v in existing_members.items()
                if not k.startswith("keeper_manifest-0.2.0.dist-info/")
            },
            requires_dist=("keepercommander==18.1.9; extra == 'dev'",),
        ),
    )
    with pytest.raises(AssertionError, match="unconditional exact keepercommander=="):
        audit_mod.audit_release_bundle(
            root_artifacts,
            expected_version="0.2.0",
            verify_completeness=True,
        )
    assert (
        audit_mod.main(
            [
                "--verify-completeness",
                "--expected-version",
                "0.2.0",
                *[str(p) for p in root_artifacts],
            ]
        )
        == 1
    )


_PUBLIC_PROJECTS = (
    "pyproject.toml",
    "src/keeper-manifest-mcp-server/pyproject.toml",
    "src/keeper-manifest-drift-watch/pyproject.toml",
)


@pytest.mark.parametrize("filename", _PUBLIC_PROJECTS)
def test_public_distribution_metadata(filename: str) -> None:
    project = tomllib.loads((REPO_ROOT / filename).read_text())["project"]
    assert "Development Status :: 5 - Production/Stable" in project["classifiers"]
    assert "Programming Language :: Python :: 3.14" in project["classifiers"]
    assert project["urls"]["Documentation"] == "https://docs.keeper.io/keeperpam/keeper-manifest/"
    assert project["maintainers"] == [{"name": "Martin Sawczyn"}, {"name": "Jeremy London"}]


def test_notice_covers_every_runtime_dependency() -> None:
    from packaging.requirements import Requirement
    from packaging.utils import canonicalize_name

    notice_names = {
        canonicalize_name(name)
        for name in re.findall(r"(?m)^Name: (.+)$", (REPO_ROOT / "NOTICE").read_text())
    }
    runtime_names = {
        canonicalize_name(Requirement(dep).name)
        for filename in _PUBLIC_PROJECTS
        for dep in tomllib.loads((REPO_ROOT / filename).read_text())["project"]["dependencies"]
        if not Requirement(dep).name.startswith("keeper-manifest")
    }
    assert runtime_names <= notice_names


@pytest.mark.parametrize(
    "filename", [p.replace("pyproject.toml", "README.md") for p in _PUBLIC_PROJECTS]
)
def test_pypi_readmes_have_no_relative_links(filename: str) -> None:
    targets = re.findall(r"\]\(([^)]+)\)", (REPO_ROOT / filename).read_text())
    assert all(target.startswith(("https://", "http://", "mailto:", "#")) for target in targets)


@pytest.mark.parametrize(
    ("versions", "expected", "error"),
    [
        (["1.0.0rc3", "1.0.0-rc3", "1.0.0-rc3"], "1.0.0rc3", None),
        (["1.0.0rc3", "1.0.0-rc3", "1.0.0rc3"], "", None),
        (["1.0.0", "1.0.0", "1.0.0"], "1.0.0", None),
        (["1.0.0rc2", "1.0.0-rc3", "1.0.0rc3"], "", "version skew"),
        (["1.0.0rc3", "1.0.0", "1.0.0rc3"], "", "version skew"),
        (["1.0.0rc3", "1.0.0rc3", "1.0.0rc3"], "1.0.0rc4", "!= expected"),
    ],
)
def test_wheel_smoke_compares_pep440_versions(versions, expected, error):
    from packaging.version import Version

    from scripts.coverage.release_artifact_audit import _SMOKE_STAGE1_CODE

    # Execute the actual embedded wheel-smoke guard, not a copy of its logic.
    start = _SMOKE_STAGE1_CODE.index("if len(set(")
    end = _SMOKE_STAGE1_CODE.index("for sib in", start)
    guard = _SMOKE_STAGE1_CODE[start:end]
    namespace = {
        "versions": dict(zip(("core", "mcp", "drift"), versions, strict=True)),
        "expected_ver": expected,
        "Version": Version,
    }
    if error:
        with pytest.raises(AssertionError, match=error):
            exec(guard, namespace)
    else:
        exec(guard, namespace)
