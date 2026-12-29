"""C325 regression tests: root-pinned dirfd/O_NOFOLLOW migration reads."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from keeper_manifest.migrate import from_env, from_kubernetes, rewriter, scanner


def _swap_dir_with_symlink(target_dir: Path, outside_dir: Path) -> None:
    shutil.rmtree(target_dir)
    target_dir.symlink_to(outside_dir)


def test_c325_from_env_refuses_ancestor_symlink_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_root = tmp_path / "scan"
    sub = scan_root / "attacker_mutable"
    sub.mkdir(parents=True)
    env_file = sub / ".env"
    env_file.write_text("DB_PASSWORD=inside-value\n", encoding="utf-8")

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / ".env").write_text("DB_PASSWORD=OUTSIDE_SECRET_C325\n", encoding="utf-8")

    orig_check = from_env.is_symlink_or_junction
    swapped = False

    def swap_on_second_check(path: Path) -> bool:
        nonlocal swapped
        if not swapped and Path(path) == env_file:
            # First check happens during os.walk enumeration; wait until read loop.
            pass
        return orig_check(path)

    orig_read_text = from_env.km_fs.read_text

    def swap_before_read(root, rel_path, **kwargs):
        nonlocal swapped
        if not swapped:
            swapped = True
            _swap_dir_with_symlink(sub, outside)
        return orig_read_text(root, rel_path, **kwargs)

    monkeypatch.setattr(from_env, "is_symlink_or_junction", swap_on_second_check)
    monkeypatch.setattr(from_env.km_fs, "read_text", swap_before_read)

    with pytest.raises(ValueError, match="cannot read .env input safely"):
        from_env.discover_env_entries_with_summary(scan_root, allow_partial=False)

    assert swapped is True


def test_c325_from_kubernetes_refuses_ancestor_symlink_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_root = tmp_path / "scan"
    sub = scan_root / "attacker_mutable"
    sub.mkdir(parents=True)
    k8s_file = sub / "secret.yaml"
    k8s_file.write_text(
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: inner\nstringData:\n  pw: inside\n",
        encoding="utf-8",
    )

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.yaml").write_text(
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: outer\nstringData:\n  pw: OUTSIDE_K8S_C325\n",
        encoding="utf-8",
    )

    orig_read_text = from_kubernetes.km_fs.read_text
    swapped = False

    def swap_before_read(root, rel_path, **kwargs):
        nonlocal swapped
        if not swapped:
            swapped = True
            _swap_dir_with_symlink(sub, outside)
        return orig_read_text(root, rel_path, **kwargs)

    monkeypatch.setattr(from_kubernetes.km_fs, "read_text", swap_before_read)
    secrets = from_kubernetes.discover_k8s_secrets(scan_root)
    assert swapped is True
    assert all("OUTSIDE_K8S_C325" not in s.value for s in secrets)
    assert secrets == []


def test_c325_scanner_refuses_ancestor_symlink_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_root = tmp_path / "scan"
    sub = scan_root / "attacker_mutable"
    sub.mkdir(parents=True)
    src = sub / ".env"
    src.write_text("API_KEY=inside-placeholder\n", encoding="utf-8")

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / ".env").write_text("API_KEY=OUTSIDE_SCAN_C325_SECRET_9999\n", encoding="utf-8")

    orig_read_bytes = scanner.km_fs.read_bytes
    swapped = False

    def swap_before_read(root, rel_path, **kwargs):
        nonlocal swapped
        if not swapped:
            swapped = True
            _swap_dir_with_symlink(sub, outside)
        return orig_read_bytes(root, rel_path, **kwargs)

    monkeypatch.setattr(scanner.km_fs, "read_bytes", swap_before_read)
    findings = scanner.scan_path(scan_root)
    assert swapped is True
    assert findings == []


def test_c325_rewriter_refuses_ancestor_symlink_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "proj"
    sub = project / "attacker_mutable"
    sub.mkdir(parents=True)
    target = sub / ".env"
    target.write_text("DB_PASSWORD=oldsecret\n", encoding="utf-8")

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / ".env").write_text("DB_PASSWORD=OUTSIDE_RW_C325\n", encoding="utf-8")

    import hashlib

    raw = target.read_bytes()
    plan = {
        "file_plans": [
            {
                "source_file": "attacker_mutable/.env",
                "file_type": "dotenv",
                "source_sha256": hashlib.sha256(raw).hexdigest(),
                "line_rewrites": [
                    {
                        "line_number": 1,
                        "line_sha256": hashlib.sha256(b"DB_PASSWORD=oldsecret").hexdigest(),
                        "original_masked": "olds****",
                        "key_name": "DB_PASSWORD",
                        "replacement": "DB_PASSWORD=  # KSM-managed: env.db_password",
                        "uid_ref": "env.db_password",
                    }
                ],
            }
        ]
    }
    plan_dir = tmp_path / "plan"
    plan_dir.mkdir()
    (plan_dir / "rewrite-plan.json").write_text(__import__("json").dumps(plan), encoding="utf-8")

    orig_read_bytes = rewriter.km_fs.read_bytes
    swapped = False

    def swap_before_read(root, rel_path, **kwargs):
        nonlocal swapped
        if not swapped:
            swapped = True
            _swap_dir_with_symlink(sub, outside)
        return orig_read_bytes(root, rel_path, **kwargs)

    monkeypatch.setattr(rewriter.km_fs, "read_bytes", swap_before_read)
    with pytest.raises(ValueError, match="cannot be read safely|symlink"):
        rewriter.apply_plan(
            plan_dir,
            project_root=project,
            dry_run=True,
        )
    assert swapped is True
