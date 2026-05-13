import keeper_manifest


def test_all_exports_importable() -> None:
    for name in keeper_manifest.__all__:
        assert hasattr(keeper_manifest, name), (
            f"{name} in __all__ but not importable from keeper_manifest"
        )


def test_version_present() -> None:
    assert hasattr(keeper_manifest, "__version__")
    assert keeper_manifest.__version__ == "0.1.0"


def test_shim_module_exposes_migrate_subset_verbs() -> None:
    from keeper_manifest import shim

    expected_migrate_verbs = {
        "adopt",
        "plan",
        "apply",
        "diff",
        "report",
        "audit_explain",
    }
    actual = {
        name
        for name in dir(shim)
        if not name.startswith("_") and callable(getattr(shim, name, None))
    }
    missing = expected_migrate_verbs - actual
    assert not missing, f"keeper_manifest.shim missing migrate-subset verbs: {missing}"


def test_deprecated_shim_aliases_present() -> None:
    from keeper_manifest import shim

    for alias in {"import_from_keepercmd", "audit"}:
        assert hasattr(shim, alias), f"keeper_manifest.shim missing deprecated alias {alias}"


def test_shim_optional_standalone_verbs_present() -> None:
    """Verify the standalone-only verbs stay in keeper_manifest.shim."""

    from keeper_manifest import shim

    standalone_verbs = {"shim_info", "verify"}
    for verb in standalone_verbs:
        assert hasattr(shim, verb), f"keeper_manifest.shim missing standalone verb {verb}"


def test_manifest_schemas_top_level_importable() -> None:
    """The declarative manifest schemas are top-level Tier 1 names."""

    expected = {"VaultManifestV1", "SharingManifestV1", "KsmManifestV1", "PolicyManifestV1"}
    for name in expected:
        assert hasattr(keeper_manifest, name), (
            f"Top-level manifest schema {name} not importable from keeper_manifest"
        )
