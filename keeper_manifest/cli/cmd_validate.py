"""Validate CLI command for keeper-manifest."""

# ruff: noqa: F403,F405
from __future__ import annotations

import importlib
from typing import Any

from keeper_manifest.cli.main import *  # noqa: F403

cli_main = importlib.import_module("keeper_manifest.cli.main")
_warn_credential_leakage = cli_main._warn_credential_leakage
_prepare_manifest_source = cli_main._prepare_manifest_source
_vault_live_inputs = cli_main._vault_live_inputs
_enterprise_live_object_count = cli_main._enterprise_live_object_count
_rotation_policy_apply_order = cli_main._rotation_policy_apply_order
_rotation_policy_missing_targets = cli_main._rotation_policy_missing_targets
_jit_apply_order = cli_main._jit_apply_order


def _make_provider(*args: Any, **kwargs: Any) -> Any:
    return cli_main._make_provider(*args, **kwargs)


def CommanderCliProvider(*args: Any, **kwargs: Any) -> Any:  # type: ignore[no-redef]
    return cli_main.CommanderCliProvider(*args, **kwargs)


# ---------------------------------------------------------------------------
# validate


@click.command()
@click.argument("manifest_path", required=False, type=click.Path(exists=True, path_type=Path))
@click.option(
    "--include",
    "include_paths",
    multiple=True,
    type=click.Path(exists=True, path_type=Path),
    help="Include and deep-merge an additional manifest file. May be used more than once.",
)
@click.option("--emit-canonical", is_flag=True, help="Print the canonicalised document")
@click.option("--json", "as_json", is_flag=True, help="Emit validation summary as JSON on stdout")
@click.option(
    "--online",
    is_flag=True,
    help=(
        "Tenant checks: PAM discover+diff; keeper-vault.v1 discover+diff; "
        "MSP discover+diff; keeper-enterprise.v1 enterprise-info discover+diff"
    ),
)
@click.pass_context
def validate(
    ctx: click.Context,
    manifest_path: Path | None,
    include_paths: tuple[Path, ...],
    emit_canonical: bool,
    as_json: bool,
    online: bool,
) -> None:
    """Validate JSON Schema for any packaged family; typed graph / online checks where wired.

    \b
    Exit codes:
      0  validation passed
      1  unexpected/internal error
      2  schema or typed-model validation failed
      3  reference error
      5  capability/provider error
    """
    try:
        manifest_path, _manifest_workdir, _temp_path = _prepare_manifest_source(
            ctx,
            manifest_path,
            include_paths,
        )
    except SchemaError as exc:
        click.echo(f"validation failed: {exc}", err=True)
        sys.exit(EXIT_SCHEMA)
    except ManifestError as exc:
        click.echo(f"manifest error: {exc}", err=True)
        sys.exit(EXIT_GENERIC)

    for warning_path in include_paths or (manifest_path,):
        _warn_credential_leakage(warning_path, quiet=as_json)
    try:
        document = ctx.obj.get("_merged_manifest_document")
        if not isinstance(document, dict):
            document = read_manifest_document(manifest_path)
        family = validate_manifest(document)
    except SchemaError as exc:
        click.echo(f"validation failed: {exc}", err=True)
        sys.exit(EXIT_SCHEMA)
    except RefError as exc:
        click.echo(f"reference error: {exc}", err=True)
        sys.exit(EXIT_REF)
    except CapabilityError as exc:
        click.echo(f"capability error: {redact(str(exc))}", err=True)
        sys.exit(EXIT_CAPABILITY)
    except UnsupportedFamilyError as exc:
        click.echo(f"capability error: {redact(str(exc))}", err=True)
        sys.exit(EXIT_CAPABILITY)
    except ManifestError as exc:
        click.echo(f"manifest error: {exc}", err=True)
        sys.exit(EXIT_GENERIC)

    if family != PAM_FAMILY:
        if online and family not in (
            VAULT_MANIFEST_FAMILY,
            MSP_FAMILY,
            ENTERPRISE_FAMILY,
            ROTATION_POLICY_FAMILY,
        ):
            click.echo(
                "`--online` is supported for pam-environment.v1, keeper-vault.v1, "
                "msp-environment.v1, keeper-enterprise.v1, and rotation-policy.v1 only.",
                err=True,
            )
            sys.exit(EXIT_CAPABILITY)

        if family == VAULT_MANIFEST_FAMILY:
            from keeper_manifest.core.vault_models import load_vault_manifest

            vm = load_vault_manifest(document)
            try:
                build_vault_graph(vm)
            except RefError as exc:
                click.echo(f"reference error: {exc}", err=True)
                sys.exit(EXIT_REF)
            uid_n = len(vm.iter_uid_refs())

            live: list[LiveRecord] | None = None
            online_suffix = ""
            create_count = update_count = delete_count = conflict_count = 0
            stage4_failed = False
            stage5_failed = False

            if online:
                if ctx.obj.get("provider") != "commander":
                    click.echo(
                        "`keeper-vault.v1` --online requires --provider commander "
                        "(tenant discover + diff smoke).",
                        err=True,
                    )
                    sys.exit(EXIT_CAPABILITY)
                folder_uid = ctx.obj.get("folder_uid") or os.environ.get(
                    "KEEPER_DECLARATIVE_FOLDER"
                )
                if not folder_uid:
                    click.echo(
                        "vault --online requires --folder-uid or KEEPER_DECLARATIVE_FOLDER.",
                        err=True,
                    )
                    sys.exit(EXIT_CAPABILITY)
                manifest_source = vm.model_dump(mode="python", exclude_none=True, by_alias=True)
                provider = CommanderCliProvider(
                    folder_uid=folder_uid, manifest_source=manifest_source
                )
                try:
                    live = provider.discover()
                except CapabilityError as exc:
                    click.echo(f"discovery failed: {redact(str(exc))}", err=True)
                    sys.exit(EXIT_CAPABILITY)

                gaps: list[str] = getattr(provider, "unsupported_capabilities", lambda _m: [])(vm)
                if gaps:
                    stage4_failed = True
                    if not as_json:
                        click.echo("capability gaps (will appear as plan conflicts):", err=True)
                        for reason in gaps:
                            click.echo(f"  - {reason}", err=True)

                try:
                    assert live is not None
                    live_records, live_record_type_defs = _vault_live_inputs(live)
                    changes = compute_vault_diff(
                        vm,
                        live_records,
                        manifest_name=manifest_path.stem,
                        adopt=False,
                        live_record_type_defs=live_record_type_defs,
                    )
                except OwnershipError as exc:
                    click.echo(f"ownership error: {exc}", err=True)
                    sys.exit(EXIT_CAPABILITY)

                create_count = sum(1 for c in changes if c.kind.value == "create")
                update_count = sum(1 for c in changes if c.kind.value == "update")
                delete_count = sum(1 for c in changes if c.kind.value == "delete")
                conflict_count = sum(1 for c in changes if c.kind.value == "conflict")
                if not as_json:
                    click.echo(
                        "stage 5: "
                        f"{create_count} create, "
                        f"{update_count} update, "
                        f"{delete_count} delete-candidates, "
                        f"{conflict_count} conflicts"
                    )

                binding_issues: list[str] = getattr(
                    provider, "check_tenant_bindings", lambda _m: []
                )(vm)
                if binding_issues:
                    stage5_failed = True
                    if not as_json:
                        click.echo("stage 5: tenant binding failures:", err=True)
                        for issue in binding_issues:
                            click.echo(f"  - {issue}", err=True)

                online_suffix = f"; online: {len(live)} live records"
                if stage4_failed or stage5_failed:
                    sys.exit(EXIT_CAPABILITY)

            if emit_canonical and not as_json:
                import yaml

                click.echo(yaml.safe_dump(document, sort_keys=False, allow_unicode=True))
            if as_json:
                vpayload: dict[str, Any] = {
                    "ok": True,
                    "family": family,
                    "mode": "vault_online" if online else "vault_offline",
                    "manifest_path": str(manifest_path.resolve()),
                    "stages_completed": [
                        "json_schema",
                        "semantic_rules",
                        "typed_model",
                        "uid_ref_graph",
                    ],
                    "uid_ref_count": uid_n,
                    "online": online,
                }
                if online and live is not None:
                    vpayload["stages_completed"].extend(
                        ["tenant_capability", "tenant_bindings", "diff_smoke"]
                    )
                    vpayload["live_record_count"] = len(live)
                    vpayload["stage5_summary"] = {
                        "create": create_count,
                        "update": update_count,
                        "delete": delete_count,
                        "conflict": conflict_count,
                    }
                if emit_canonical:
                    import yaml

                    vpayload["canonical_yaml"] = yaml.safe_dump(
                        document, sort_keys=False, allow_unicode=True
                    )
                click.echo(json.dumps(vpayload, indent=2))
            else:
                msg = f"ok: vault ({uid_n} uid_refs)"
                if online_suffix:
                    msg += online_suffix
                click.echo(msg)
            return

        if family == ENTERPRISE_FAMILY:
            try:
                enterprise_manifest = load_enterprise_manifest(document)
                build_enterprise_graph(enterprise_manifest)
                order = enterprise_apply_order(enterprise_manifest)
            except SchemaError as exc:
                click.echo(f"validation failed: {exc}", err=True)
                sys.exit(EXIT_SCHEMA)
            except RefError as exc:
                click.echo(f"reference error: {exc}", err=True)
                sys.exit(EXIT_REF)

            live_enterprise: dict[str, Any] | None = None
            online_suffix = ""
            create_count = update_count = delete_count = conflict_count = 0
            noop_count = skip_count = 0

            if online:
                if ctx.obj.get("provider") != "commander":
                    click.echo(
                        "`keeper-enterprise.v1` --online requires --provider commander "
                        "(Commander CLI enterprise-info discover + diff smoke).",
                        err=True,
                    )
                    sys.exit(EXIT_CAPABILITY)
                provider = CommanderCliProvider()
                try:
                    live_enterprise = provider.discover_enterprise()
                except CapabilityError as exc:
                    click.echo(f"discovery failed: {redact(str(exc))}", err=True)
                    sys.exit(EXIT_CAPABILITY)

                changes = compute_enterprise_diff(
                    enterprise_manifest,
                    live_enterprise,
                    manifest_name=manifest_path.stem,
                )
                create_count = sum(1 for c in changes if c.kind.value == "create")
                update_count = sum(1 for c in changes if c.kind.value == "update")
                delete_count = sum(1 for c in changes if c.kind.value == "delete")
                conflict_count = sum(1 for c in changes if c.kind.value == "conflict")
                noop_count = sum(1 for c in changes if c.kind.value == "noop")
                skip_count = sum(1 for c in changes if c.kind.value == "skip")
                if not as_json:
                    click.echo(
                        "stage 5: "
                        f"{create_count} create, "
                        f"{update_count} update, "
                        f"{delete_count} delete-candidates, "
                        f"{conflict_count} conflicts, "
                        f"{noop_count} noop, "
                        f"{skip_count} skip"
                    )
                online_suffix = (
                    f"; online: {_enterprise_live_object_count(live_enterprise)} enterprise objects"
                )

            if emit_canonical and not as_json:
                import yaml

                click.echo(yaml.safe_dump(document, sort_keys=False, allow_unicode=True))
            if as_json:
                epayload: dict[str, Any] = {
                    "ok": True,
                    "family": family,
                    "mode": "enterprise_online" if online else "enterprise_offline",
                    "manifest_path": str(manifest_path.resolve()),
                    "stages_completed": [
                        "json_schema",
                        "semantic_rules",
                        "typed_model",
                        "uid_ref_graph",
                    ],
                    "uid_ref_count": len(enterprise_manifest.iter_uid_refs()),
                    "online": online,
                }
                if online and live_enterprise is not None:
                    epayload["stages_completed"].append("diff_smoke")
                    epayload["live_enterprise_object_count"] = _enterprise_live_object_count(
                        live_enterprise
                    )
                    epayload["stage5_summary"] = {
                        "create": create_count,
                        "update": update_count,
                        "delete": delete_count,
                        "conflict": conflict_count,
                        "noop": noop_count,
                        "skip": skip_count,
                    }
                if emit_canonical:
                    import yaml

                    epayload["canonical_yaml"] = yaml.safe_dump(
                        document, sort_keys=False, allow_unicode=True
                    )
                click.echo(json.dumps(epayload, indent=2))
            else:
                click.echo(f"ok: {ENTERPRISE_FAMILY} ({len(order)} uid_refs){online_suffix}")
            return

        if family == MSP_FAMILY:
            try:
                msp_manifest = load_msp_manifest(document)
                order = msp_apply_order(msp_manifest)
            except SchemaError as exc:
                click.echo(f"validation failed: {exc}", err=True)
                sys.exit(EXIT_SCHEMA)
            except RefError as exc:
                click.echo(f"reference error: {exc}", err=True)
                sys.exit(EXIT_REF)

            live_msp: list[dict[str, Any]] | None = None
            online_suffix = ""
            create_count = update_count = delete_count = conflict_count = 0
            noop_count = skip_count = 0

            if online:
                provider = _make_provider(ctx, manifest_path, msp=msp_manifest)
                try:
                    live_msp = provider.discover_managed_companies()
                except CapabilityError as exc:
                    click.echo(f"discovery failed: {redact(str(exc))}", err=True)
                    sys.exit(EXIT_CAPABILITY)

                changes = compute_msp_diff(msp_manifest, live_msp)
                create_count = sum(1 for c in changes if c.kind.value == "create")
                update_count = sum(1 for c in changes if c.kind.value == "update")
                delete_count = sum(1 for c in changes if c.kind.value == "delete")
                conflict_count = sum(1 for c in changes if c.kind.value == "conflict")
                noop_count = sum(1 for c in changes if c.kind.value == "noop")
                skip_count = sum(1 for c in changes if c.kind.value == "skip")
                if not as_json:
                    click.echo(
                        "stage 5: "
                        f"{create_count} create, "
                        f"{update_count} update, "
                        f"{delete_count} delete-candidates, "
                        f"{conflict_count} conflicts, "
                        f"{noop_count} noop, "
                        f"{skip_count} skip"
                    )
                online_suffix = f"; online: {len(live_msp)} live managed_companies"

            if emit_canonical and not as_json:
                import yaml

                click.echo(yaml.safe_dump(document, sort_keys=False, allow_unicode=True))
            if as_json:
                mpayload: dict[str, Any] = {
                    "ok": True,
                    "family": family,
                    "mode": "msp_online" if online else "msp_offline",
                    "manifest_name": msp_manifest.name,
                    "manifest_path": str(manifest_path.resolve()),
                    "stages_completed": [
                        "json_schema",
                        "semantic_rules",
                        "typed_model",
                        "managed_company_graph",
                    ],
                    "managed_company_count": len(order),
                    "online": online,
                }
                if online and live_msp is not None:
                    mpayload["stages_completed"].append("diff_smoke")
                    mpayload["live_managed_company_count"] = len(live_msp)
                    mpayload["stage5_summary"] = {
                        "create": create_count,
                        "update": update_count,
                        "delete": delete_count,
                        "conflict": conflict_count,
                        "noop": noop_count,
                        "skip": skip_count,
                    }
                if emit_canonical:
                    import yaml

                    mpayload["canonical_yaml"] = yaml.safe_dump(
                        document, sort_keys=False, allow_unicode=True
                    )
                click.echo(json.dumps(mpayload, indent=2))
            else:
                click.echo(f"ok: {MSP_FAMILY} ({len(order)} managed_companies){online_suffix}")
            return

        if family == SHARING_FAMILY:
            try:
                sharing_manifest = load_sharing_manifest(document)
                order = sharing_apply_order(sharing_manifest)
            except SchemaError as exc:
                click.echo(f"validation failed: {exc}", err=True)
                sys.exit(EXIT_SCHEMA)
            except RefError as exc:
                click.echo(f"reference error: {exc}", err=True)
                sys.exit(EXIT_REF)
            uid_n = len(order)
            if emit_canonical and not as_json:
                import yaml

                click.echo(yaml.safe_dump(document, sort_keys=False, allow_unicode=True))
            if as_json:
                spayload: dict[str, Any] = {
                    "ok": True,
                    "family": family,
                    "mode": "sharing_offline",
                    "manifest_path": str(manifest_path.resolve()),
                    "stages_completed": [
                        "json_schema",
                        "semantic_rules",
                        "typed_model",
                        "uid_ref_graph",
                    ],
                    "uid_ref_count": uid_n,
                    "online": False,
                }
                if emit_canonical:
                    import yaml

                    spayload["canonical_yaml"] = yaml.safe_dump(
                        document, sort_keys=False, allow_unicode=True
                    )
                click.echo(json.dumps(spayload, indent=2))
            else:
                click.echo(f"ok: {SHARING_FAMILY} ({uid_n} uid_refs); online stages skipped.")
            return

        if family == ROTATION_POLICY_FAMILY:
            try:
                rotation_manifest = RotationPolicyManifestV1.model_validate(document)
            except (ValueError, TypeError) as exc:
                click.echo(f"validation failed: typed validation failed: {exc}", err=True)
                sys.exit(EXIT_SCHEMA)

            order = _rotation_policy_apply_order(rotation_manifest)
            online_suffix = ""
            live_rotation: list[LiveRecord] | None = None
            missing_targets: list[str] = []
            if online:
                if ctx.obj.get("provider") != "commander":
                    click.echo(
                        "`rotation-policy.v1` --online requires --provider commander "
                        "(tenant discover + target binding smoke).",
                        err=True,
                    )
                    sys.exit(EXIT_CAPABILITY)
                provider = _make_provider(ctx, manifest_path, rotation=rotation_manifest)
                try:
                    live_rotation = provider.discover()
                except CapabilityError as exc:
                    click.echo(f"discovery failed: {redact(str(exc))}", err=True)
                    sys.exit(EXIT_CAPABILITY)
                missing_targets = _rotation_policy_missing_targets(rotation_manifest, live_rotation)
                if missing_targets and not as_json:
                    click.echo("stage 5: rotation target binding failures:", err=True)
                    for target in missing_targets:
                        click.echo(f"  - target '{target}' not found in tenant records", err=True)
                online_suffix = f"; online: {len(live_rotation)} live records"
                if missing_targets:
                    sys.exit(EXIT_CAPABILITY)

            if emit_canonical and not as_json:
                import yaml

                click.echo(yaml.safe_dump(document, sort_keys=False, allow_unicode=True))
            if as_json:
                rpayload: dict[str, Any] = {
                    "ok": True,
                    "family": family,
                    "mode": "rotation_policy_online" if online else "rotation_policy_offline",
                    "manifest_name": rotation_manifest.name,
                    "manifest_path": str(manifest_path.resolve()),
                    "stages_completed": ["json_schema", "semantic_rules", "typed_model"],
                    "target_count": len(order),
                    "online": online,
                }
                if online and live_rotation is not None:
                    rpayload["stages_completed"].extend(["tenant_bindings", "diff_smoke"])
                    rpayload["live_record_count"] = len(live_rotation)
                    rpayload["stage5_summary"] = {
                        "update": len(order),
                        "missing": len(missing_targets),
                    }
                if emit_canonical:
                    import yaml

                    rpayload["canonical_yaml"] = yaml.safe_dump(
                        document, sort_keys=False, allow_unicode=True
                    )
                click.echo(json.dumps(rpayload, indent=2))
            else:
                click.echo(f"ok: {ROTATION_POLICY_FAMILY} ({len(order)} targets){online_suffix}")
            return

        if family == JIT_ACCESS_FAMILY:
            try:
                jit_manifest = load_jit_manifest(document)
            except SchemaError as exc:
                click.echo(f"validation failed: {exc}", err=True)
                sys.exit(EXIT_SCHEMA)
            order = _jit_apply_order(jit_manifest)
            if emit_canonical and not as_json:
                import yaml

                click.echo(yaml.safe_dump(document, sort_keys=False, allow_unicode=True))
            if as_json:
                jpayload: dict[str, Any] = {
                    "ok": True,
                    "family": family,
                    "mode": "jit_access_offline",
                    "manifest_name": jit_manifest.name,
                    "manifest_path": str(manifest_path.resolve()),
                    "stages_completed": [
                        "json_schema",
                        "semantic_rules",
                        "typed_model",
                        "uid_ref_graph",
                    ],
                    "target_count": len(order),
                    "online": bool(online),
                }
                if emit_canonical:
                    import yaml

                    jpayload["canonical_yaml"] = yaml.safe_dump(
                        document, sort_keys=False, allow_unicode=True
                    )
                click.echo(json.dumps(jpayload, indent=2))
            else:
                click.echo(f"ok: {JIT_ACCESS_FAMILY} ({len(order)} targets)")
            return

        if emit_canonical and not as_json:
            import yaml

            click.echo(yaml.safe_dump(document, sort_keys=False, allow_unicode=True))
        if as_json:
            payload: dict[str, Any] = {
                "ok": True,
                "family": family,
                "mode": "schema_only",
                "manifest_path": str(manifest_path.resolve()),
                "stages_completed": ["json_schema", "semantic_rules"],
            }
            if emit_canonical:
                import yaml

                payload["canonical_yaml"] = yaml.safe_dump(
                    document, sort_keys=False, allow_unicode=True
                )
            click.echo(json.dumps(payload, indent=2))
        else:
            click.echo(
                f"ok: schema-valid ({family}); uid_ref graph + online stages skipped "
                f"(PAM-only until docs/PAM_PARITY_PROGRAM.md provider slices land)."
            )
        return

    try:
        assert_preview_keys_allowed(document)
        manifest = Manifest.model_validate(document)
    except SchemaError as exc:
        click.echo(f"validation failed: {exc}", err=True)
        sys.exit(EXIT_SCHEMA)

    # uid_ref graph sanity
    try:
        build_graph(manifest)
    except RefError as exc:
        click.echo(f"reference error: {exc}", err=True)
        sys.exit(EXIT_REF)

    online_suffix = ""
    pam_live: list[LiveRecord] | None = None
    if online:
        provider = _make_provider(ctx, manifest_path, pam=manifest, vault=None)
        try:
            pam_live = provider.discover()
        except CapabilityError as exc:
            click.echo(f"discovery failed: {redact(str(exc))}", err=True)
            sys.exit(EXIT_CAPABILITY)

        pam_gaps: list[str] = getattr(provider, "unsupported_capabilities", lambda _m: [])(manifest)
        stage4_failed = False
        if pam_gaps:
            if not as_json:
                click.echo("capability gaps (will appear as plan conflicts):", err=True)
                for reason in pam_gaps:
                    click.echo(f"  - {reason}", err=True)
            stage4_failed = True

        live_gateway_names = {
            record.title for record in pam_live if record.resource_type == "gateway"
        }
        live_gateway_uids = {
            record.keeper_uid for record in pam_live if record.resource_type == "gateway"
        }
        for gateway in manifest.gateways:
            if gateway.mode != "reference_existing":
                continue
            # keeper_uid bypasses cross-enterprise name lookup (BUG-34 fix).
            if gateway.keeper_uid and gateway.keeper_uid in live_gateway_uids:
                continue
            if gateway.keeper_uid:
                # Known UID but not in live list — cross-enterprise gateway; skip stage-4 check.
                continue
            if gateway.name in live_gateway_names:
                continue
            if not as_json:
                click.echo(f"stage 4: gateway '{gateway.name}' not found in tenant", err=True)
            stage4_failed = True

        try:
            changes = compute_diff(manifest, pam_live, adopt=False)
        except OwnershipError as exc:
            click.echo(f"ownership error: {exc}", err=True)
            sys.exit(EXIT_CAPABILITY)

        create_count = sum(1 for change in changes if change.kind.value == "create")
        update_count = sum(1 for change in changes if change.kind.value == "update")
        delete_count = sum(1 for change in changes if change.kind.value == "delete")
        conflict_count = sum(1 for change in changes if change.kind.value == "conflict")
        if not as_json:
            click.echo(
                "stage 5: "
                f"{create_count} create, "
                f"{update_count} update, "
                f"{delete_count} delete-candidates, "
                f"{conflict_count} conflicts"
            )

        pam_binding_issues: list[str] = getattr(provider, "check_tenant_bindings", lambda _m: [])(
            manifest
        )
        stage5_failed = False
        if pam_binding_issues:
            stage5_failed = True
            if not as_json:
                click.echo("stage 5: tenant binding failures:", err=True)
                for issue in pam_binding_issues:
                    click.echo(f"  - {issue}", err=True)

        online_suffix = f"; online: {len(pam_live)} live records"
        if stage4_failed or stage5_failed:
            sys.exit(EXIT_CAPABILITY)

    uid_n = len(manifest.iter_uid_refs())
    if as_json:
        payload = {
            "ok": True,
            "family": PAM_FAMILY,
            "mode": "pam_full",
            "manifest_name": manifest.name,
            "uid_ref_count": uid_n,
            "stages_completed": ["json_schema", "semantic_rules", "typed_model", "uid_ref_graph"],
        }
        if online:
            assert pam_live is not None
            payload["stages_completed"].extend(
                ["tenant_capability", "tenant_bindings", "diff_smoke"]
            )
            payload["online"] = True
            payload["live_record_count"] = len(pam_live)
            payload["stage5_summary"] = {
                "create": create_count,
                "update": update_count,
                "delete": delete_count,
                "conflict": conflict_count,
            }
        else:
            payload["online"] = False
        if emit_canonical:
            payload["canonical_yaml"] = dump_manifest(manifest, fmt="yaml")
        click.echo(json.dumps(payload, indent=2))
    else:
        click.echo(f"ok: {manifest.name} ({uid_n} uid_refs){online_suffix}")
        if emit_canonical:
            click.echo(dump_manifest(manifest, fmt="yaml"))
