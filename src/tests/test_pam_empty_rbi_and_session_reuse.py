"""Regression tests for empty-RBI DAG skipping and apply session reuse."""

from __future__ import annotations

import hashlib
import types
from pathlib import Path
from typing import Any

import click
import pytest

from keeper_manifest.cli import plan_context
from keeper_manifest.cli._apply.flow import _run_apply_body
from keeper_manifest.cli.main import ApplyOptions
from keeper_manifest.core.apply_state import ApplyStateRegistry, DurableContextIdentity
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.boundaries import untrusted_input as km_untrusted
from keeper_manifest.core.checkpoint import ApplyRunSession
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import LiveRecord, VerifiedOutcome
from keeper_manifest.core.planner import Change, ChangeKind, PreparedPlan, build_plan
from keeper_manifest.providers._commander_handlers import pam_core as pam_core_mod
from keeper_manifest.providers._commander_handlers._pam_core_discover import (
    _PamCoreDiscoverMixin,
)


class _DummyDiscoverHost(_PamCoreDiscoverMixin):
    def __init__(self, params: Any, *, on_get_cached: Any = None) -> None:
        self._params = params
        self._on_get_cached = on_get_cached

    def _get_cached_keeper_params(self) -> Any:
        if self._on_get_cached is not None:
            self._on_get_cached()
        return self._params


def test_empty_rbi_skips_get_keeper_tokens_and_cached_params(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Zero pamRemoteBrowser records must return before touching tokens or params."""
    sentinel_called: list[str] = []

    def _sentinel_tokens(_params: Any) -> Any:
        sentinel_called.append("tokens")
        raise AssertionError("get_keeper_tokens must not be called when no RBI records exist")

    monkeypatch.setattr(pam_core_mod, "tunnel_get_keeper_tokens", lambda: _sentinel_tokens)

    host = _DummyDiscoverHost(
        params=types.SimpleNamespace(session_token="cached-tok"),  # pragma: allowlist secret
        on_get_cached=lambda: sentinel_called.append("params"),
    )
    records = [
        LiveRecord(keeper_uid="MACH1", title="Machine", resource_type="pamMachine"),
        LiveRecord(keeper_uid="USR1", title="User", resource_type="pamUser"),
    ]

    host.enrich_pam_remote_browser_dag_options(records)

    assert sentinel_called == []


def test_discover_skips_rbi_enrichment_when_no_rbi_records_exist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Discover must not enter RBI enrichment when zero pamRemoteBrowser records exist."""
    enrich_calls: list[list[LiveRecord]] = []
    cached_params = types.SimpleNamespace(session_token="cached-tok")  # pragma: allowlist secret

    monkeypatch.setattr(
        pam_core_mod,
        "tunnel_get_keeper_tokens",
        lambda: (_ for _ in ()).throw(AssertionError("token helper must not run")),
    )

    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    monkeypatch.setattr(
        "keeper_manifest.providers.commander_cli.resolve_safe_keeper_executable",
        lambda _bin, **_kw: "/usr/bin/keeper",
    )
    provider = CommanderCliProvider(
        folder_uid="FLD_NO_RBI",
        manifest_source=None,
    )
    provider._keeper_params = cached_params
    monkeypatch.setattr(provider, "_run_cmd", lambda _args: "[]")
    monkeypatch.setattr(
        provider,
        "_enrich_pam_remote_browser_dag_options",
        lambda recs: enrich_calls.append(recs),
    )
    monkeypatch.setattr(provider, "_enrich_pam_user_rotation_settings", lambda _recs: None)

    records = provider.discover()

    assert records == []
    assert enrich_calls == []


@pytest.mark.parametrize(
    "bad_params",
    [
        types.SimpleNamespace(
            session_token=None,
            password="secret-sentinel-value",  # pragma: allowlist secret
        ),
        types.SimpleNamespace(
            session_token="",
            password="secret-sentinel-value",  # pragma: allowlist secret
        ),
        types.SimpleNamespace(
            session_token="   ",
            password="secret-sentinel-value",  # pragma: allowlist secret
        ),
        types.SimpleNamespace(
            password="secret-sentinel-value",  # pragma: allowlist secret
        ),
    ],
)
def test_rbi_missing_or_empty_session_token_raises_redacted_capability_error(
    monkeypatch: pytest.MonkeyPatch,
    bad_params: Any,
) -> None:
    """Genuine pamRemoteBrowser path with bad session_token raises typed redacted CapabilityError."""

    def _fail_if_called(_params: Any) -> Any:
        raise AssertionError("get_keeper_tokens must not run without a valid session_token")

    monkeypatch.setattr(pam_core_mod, "tunnel_get_keeper_tokens", lambda: _fail_if_called)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._pam_core_discover.tunnel_dag_class",
        lambda: object,
    )

    host = _DummyDiscoverHost(params=bad_params)
    records = [
        LiveRecord(keeper_uid="RBI1", title="Browser", resource_type="pamRemoteBrowser"),
    ]

    with pytest.raises(CapabilityError) as exc_info:
        host.enrich_pam_remote_browser_dag_options(records)

    message = str(exc_info.value)
    assert "session token" in message.lower()
    assert "secret-sentinel-value" not in message


def test_rbi_real_token_error_is_not_swallowed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When session_token is valid, real token acquisition failures propagate."""

    class _TokenBackendError(RuntimeError):
        pass

    def _boom(_params: Any) -> Any:
        raise _TokenBackendError("backend failure")

    monkeypatch.setattr(pam_core_mod, "tunnel_get_keeper_tokens", lambda: _boom)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._pam_core_discover.tunnel_dag_class",
        lambda: object,
    )

    host = _DummyDiscoverHost(
        params=types.SimpleNamespace(session_token="valid-session-tok")  # pragma: allowlist secret
    )
    records = [
        LiveRecord(keeper_uid="RBI1", title="Browser", resource_type="pamRemoteBrowser"),
    ]

    with pytest.raises(_TokenBackendError, match="backend failure"):
        host.enrich_pam_remote_browser_dag_options(records)


def _write_update_manifest(path: Path) -> str:
    content = (
        "version: '1'\n"
        "name: reuse-test\n"
        "resources:\n"
        "  - uid_ref: res.one\n"
        "    type: pamMachine\n"
        "    title: box-1\n"
        "    host: 10.0.0.2\n"
    )
    path.write_text(content, encoding="utf-8")
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _write_approved_plan(
    tmp_path: Path,
    *,
    plan_obj: Any,
    ident: DurableContextIdentity,
    source_digest: str,
) -> tuple[Path, str]:
    prepared = PreparedPlan.from_plan(plan_obj, context=ident)
    with km_fs.WorkspaceRoot(tmp_path) as root:
        return km_untrusted.write_prepared_plan(
            root,
            "approved-plan.json",
            prepared,
            tenant_id=ident.tenant_id,
            mc_context_id=ident.target_mc or None,
            max_deletes=len(plan_obj.deletes),
            manifest_sha256=source_digest,
        )


def test_approved_update_reuses_commander_provider_single_login(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Approved UPDATE with persisted scoped state logs in once and reuses the provider."""
    manifest = tmp_path / "manifest.yaml"
    source_digest = _write_update_manifest(manifest)
    ident = DurableContextIdentity(
        provider="commander",
        principal="acct-reuse",
        tenant_id="tenant-reuse",
        target_mc="mc-reuse",
        folder_uid="FLD_REUSE",
        provider_scope="scope-reuse",
        account_binding_verified=True,
    )

    events: list[str] = []
    created_providers: list[_FakeCommanderProvider] = []

    class _FakeCommanderProvider:
        def __init__(self, *, folder_uid: str | None = None, manifest_source: Any = None) -> None:
            events.append("init")
            self._folder_uid = folder_uid
            self._manifest_source = manifest_source
            self._keeper_params: Any | None = None
            self.closed = 0
            created_providers.append(self)

        def _get_keeper_params(self) -> Any:
            if self._keeper_params is None:
                events.append("login")
                self._keeper_params = types.SimpleNamespace(
                    account_uid="acct-reuse",
                    session_token="tok-reuse",  # pragma: allowlist secret
                    rest_context=types.SimpleNamespace(server_base="https://keepersecurity.com"),
                )
            return self._keeper_params

        def _durable_context_identity(self, *, mc_params: Any = None) -> DurableContextIdentity:
            del mc_params
            self._get_keeper_params()
            return ident

        def _with_mc_context(self, _target_mc: Any, fn: Any) -> Any:
            return fn(self._get_keeper_params())

        def close(self) -> None:
            self.closed += 1

    monkeypatch.setattr(plan_context, "CommanderCliProvider", _FakeCommanderProvider)

    plan_obj = build_plan(
        "reuse-test",
        [
            Change(
                ChangeKind.UPDATE,
                "res.one",
                "pamMachine",
                "box-1",
                keeper_uid="UID_EXISTING_1",
                before={"host": "10.0.0.1"},
                after={"host": "10.0.0.2"},
                revision="1",
            )
        ],
        ["res.one"],
    )
    plan_obj._source_digest = source_digest  # type: ignore[attr-defined]
    plan_path, plan_sha = _write_approved_plan(
        tmp_path,
        plan_obj=plan_obj,
        ident=ident,
        source_digest=source_digest,
    )

    registry = ApplyStateRegistry()
    scoped_view = registry.for_scope(ident, "keeper-pam:resources")
    scoped_view.register("res.one", "UID_EXISTING_1")
    journal = types.SimpleNamespace(unresolved=[])
    session = ApplyRunSession(
        journal,  # type: ignore[arg-type]
        registry,
        manifest,
        source_digest,
        DurableContextIdentity(provider="commander"),
        "keeper-pam:resources",
    )

    build_plan_calls: list[int] = []
    dispatched_providers: list[Any] = []
    manifest_stub = types.SimpleNamespace(
        name="reuse-test",
        target_mc="mc-reuse",
        model_dump=lambda **_kw: {"name": "reuse-test", "target_mc": "mc-reuse"},
    )

    def _build_plan_stub(ctx: click.Context, mpath: Path, *, allow_delete: bool) -> Any:
        del allow_delete
        build_plan_calls.append(1)
        provider = plan_context._make_provider(ctx, mpath, pam=manifest_stub)  # type: ignore[arg-type]
        provider._get_keeper_params()
        ctx.obj["_plan_bundle"] = types.SimpleNamespace(
            provider=provider,
            manifest_name="reuse-test",
            pam=manifest_stub,
        )
        return plan_obj

    def _dispatch_apply_stub(bundle: Any, provider_obj: Any, *_a: Any, **_kw: Any) -> list[Any]:
        assert bundle.provider is provider_obj
        dispatched_providers.append(provider_obj)
        return [VerifiedOutcome("res.one", "UID_EXISTING_1", "update", {"dry_run": False})]

    runtime = types.SimpleNamespace(
        EXIT_OK=0,
        EXIT_GENERIC=1,
        EXIT_CONFLICT=3,
        EXIT_CAPABILITY=5,
        CapabilityError=CapabilityError,
        ApplyEnvelopeManifestV1=type("_Env", (), {}),
        KeeperManifestSpecManifestV1=type("_Spec", (), {}),
        load_declarative_manifest=lambda _p: None,
        load_declarative_manifest_document=lambda _d: None,
        _enforce_plaintext_credentials_allowed=lambda *_a, **_kw: False,
        _resolve_credential_refs_in_memory=lambda _p: None,
        warn_if_mock_provider_skips_discovery=lambda _p: None,
        _maybe_seed_mock_from_state_manifest=lambda *_a, **_kw: None,
        _build_plan=_build_plan_stub,
        _dispatch_apply_plan=_dispatch_apply_stub,
        _echo_capability_error=lambda prefix, exc: click.echo(f"{prefix}: {exc}", err=True),
        _exit_from_plan=lambda _p: 0,
        _enforce_lock_gate=lambda *_a, **_kw: None,
    )

    ctx = click.Context(
        click.Command("apply"),
        obj={
            "provider": "commander",
            "folder_uid": "FLD_REUSE",
            "_apply_run_session": session,
            "_apply_source_digest": source_digest,
            "renderer": types.SimpleNamespace(
                render_plan=lambda _p: "PLAN",
                render_outcomes=lambda _o: "OUTCOMES",
            ),
        },
    )
    options = ApplyOptions(
        dry_run=False,
        auto_approve=True,
        as_json=False,
        plan_file=plan_path,
        expected_plan_sha256=plan_sha,
    )

    with pytest.raises(SystemExit) as exc_info:
        _run_apply_body(runtime, ctx, manifest, options)

    assert exc_info.value.code == 0
    assert len(build_plan_calls) == 2
    assert events.count("init") == 1
    assert events.count("login") == 1
    assert len(created_providers) == 1
    assert dispatched_providers == [created_providers[0]]
    assert created_providers[0].closed == 1
    assert "_reusable_commander_provider" not in ctx.obj


def test_make_provider_refuses_reuse_on_folder_or_mc_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_make_provider must NOT reuse a cached Commander provider if scope bindings differ."""
    created: list[Any] = []

    class _StubProvider:
        def __init__(self, *, folder_uid: str | None = None, manifest_source: Any = None) -> None:
            self._folder_uid = folder_uid
            self._manifest_source = manifest_source
            created.append(self)

    monkeypatch.setattr(plan_context, "CommanderCliProvider", _StubProvider)
    cached = _StubProvider(folder_uid="FLD_A", manifest_source={})
    created.clear()
    manifest_path = Path("/tmp/test-scope.yaml")

    ctx = click.Context(
        click.Command("apply"),
        obj={
            "provider": "commander",
            "folder_uid": "FLD_B",
            "_reusable_commander_provider": (
                cached,
                {
                    "provider_name": "commander",
                    "account_binding_verified": True,
                    "identity_key": "k",
                    "manifest_path": manifest_path,
                    "folder_uid": "FLD_A",
                    "target_mc": "mc-1",
                },
            ),
        },
    )
    manifest_stub = types.SimpleNamespace(
        name="m",
        target_mc="mc-1",
        model_dump=lambda **_kw: {"name": "m", "target_mc": "mc-1"},
    )
    result = plan_context._make_provider(ctx, manifest_path, pam=manifest_stub)  # type: ignore[arg-type]
    assert result is not cached
    assert len(created) == 1

    # Matching folder_uid but mismatched target_mc also refuses reuse.
    ctx.obj["folder_uid"] = "FLD_A"
    other_mc_stub = types.SimpleNamespace(
        name="m",
        target_mc="mc-2",
        model_dump=lambda **_kw: {"name": "m", "target_mc": "mc-2"},
    )
    result_mc = plan_context._make_provider(ctx, manifest_path, pam=other_mc_stub)  # type: ignore[arg-type]
    assert result_mc is not cached
    assert len(created) == 2


def test_approved_update_fails_closed_when_identity_changes_on_rebuild(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If the provider identity shifts during plan rebuild, apply refuses before mutation."""
    manifest = tmp_path / "manifest.yaml"
    source_digest = _write_update_manifest(manifest)
    ident_one = DurableContextIdentity(
        provider="commander",
        principal="acct-1",
        tenant_id="tenant-1",
        target_mc="mc-1",
        folder_uid="FLD_1",
        provider_scope="scope-1",
        account_binding_verified=True,
    )
    ident_two = DurableContextIdentity(
        provider="commander",
        principal="acct-2",
        tenant_id="tenant-2",
        target_mc="mc-1",
        folder_uid="FLD_1",
        provider_scope="scope-2",
        account_binding_verified=True,
    )
    idents = iter([ident_one, ident_two])

    class _ShiftingProvider:
        def __init__(self, *, folder_uid: str | None = None, manifest_source: Any = None) -> None:
            self._folder_uid = folder_uid
            self._manifest_source = manifest_source
            self.closed = 0

        def _durable_context_identity(self, *, mc_params: Any = None) -> DurableContextIdentity:
            del mc_params
            return next(idents)

        def _with_mc_context(self, _target_mc: Any, fn: Any) -> Any:
            return fn(None)

        def close(self) -> None:
            self.closed += 1

    monkeypatch.setattr(plan_context, "CommanderCliProvider", _ShiftingProvider)

    plan_obj = build_plan(
        "reuse-test",
        [
            Change(
                ChangeKind.UPDATE,
                "res.one",
                "pamMachine",
                "box-1",
                keeper_uid="UID_1",
                before={"host": "10.0.0.1"},
                after={"host": "10.0.0.2"},
                revision="1",
            )
        ],
        ["res.one"],
    )
    plan_obj._source_digest = source_digest  # type: ignore[attr-defined]
    registry = ApplyStateRegistry()
    registry.for_scope(ident_one, "keeper-pam:resources").register("res.one", "UID_1")
    session = ApplyRunSession(
        types.SimpleNamespace(unresolved=[]),  # type: ignore[arg-type]
        registry,
        manifest,
        source_digest,
        DurableContextIdentity(provider="commander"),
        "keeper-pam:resources",
    )
    manifest_stub = types.SimpleNamespace(
        name="reuse-test",
        target_mc="mc-1",
        model_dump=lambda **_kw: {"name": "reuse-test", "target_mc": "mc-1"},
    )

    def _build_plan_stub(ctx: click.Context, mpath: Path, *, allow_delete: bool) -> Any:
        del allow_delete
        provider = plan_context._make_provider(ctx, mpath, pam=manifest_stub)  # type: ignore[arg-type]
        ctx.obj["_plan_bundle"] = types.SimpleNamespace(
            provider=provider,
            manifest_name="reuse-test",
            pam=manifest_stub,
        )
        return plan_obj

    runtime = types.SimpleNamespace(
        EXIT_OK=0,
        EXIT_GENERIC=1,
        EXIT_CONFLICT=3,
        EXIT_CAPABILITY=5,
        CapabilityError=CapabilityError,
        ApplyEnvelopeManifestV1=type("_Env", (), {}),
        KeeperManifestSpecManifestV1=type("_Spec", (), {}),
        load_declarative_manifest=lambda _p: None,
        load_declarative_manifest_document=lambda _d: None,
        _enforce_plaintext_credentials_allowed=lambda *_a, **_kw: False,
        _resolve_credential_refs_in_memory=lambda _p: None,
        warn_if_mock_provider_skips_discovery=lambda _p: None,
        _maybe_seed_mock_from_state_manifest=lambda *_a, **_kw: None,
        _build_plan=_build_plan_stub,
        _dispatch_apply_plan=lambda *_a, **_kw: (_ for _ in ()).throw(
            AssertionError("must never dispatch after identity change")
        ),
        _echo_capability_error=lambda prefix, exc: click.echo(f"{prefix}: {exc}", err=True),
        _exit_from_plan=lambda _p: 0,
        _enforce_lock_gate=lambda *_a, **_kw: None,
    )

    ctx = click.Context(
        click.Command("apply"),
        obj={
            "provider": "commander",
            "folder_uid": "FLD_1",
            "_apply_run_session": session,
            "_apply_source_digest": source_digest,
            "renderer": types.SimpleNamespace(
                render_plan=lambda _p: "PLAN",
                render_outcomes=lambda _o: "OUTCOMES",
            ),
        },
    )
    options = ApplyOptions(dry_run=False, auto_approve=True, as_json=False)

    with pytest.raises(CapabilityError, match="account/tenant/MC context changed"):
        _run_apply_body(runtime, ctx, manifest, options)

    assert "_reusable_commander_provider" not in ctx.obj


def test_approved_update_fails_closed_when_account_binding_downgrades_on_rebuild(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """True -> False downgrade of account_binding_verified on rebuild raises CapabilityError."""
    manifest = tmp_path / "manifest.yaml"
    source_digest = _write_update_manifest(manifest)
    ident_verified = DurableContextIdentity(
        provider="commander",
        principal="acct-1",
        tenant_id="tenant-1",
        target_mc="mc-1",
        folder_uid="FLD_1",
        provider_scope="scope-1",
        account_binding_verified=True,
    )
    ident_downgraded = DurableContextIdentity(
        provider="commander",
        principal="acct-1",
        tenant_id="tenant-1",
        target_mc="mc-1",
        folder_uid="FLD_1",
        provider_scope="scope-1",
        account_binding_verified=False,
    )
    assert ident_verified.key() == ident_downgraded.key()
    idents = iter([ident_verified, ident_downgraded])
    created: list[Any] = []

    class _DowngradingProvider:
        def __init__(self, *, folder_uid: str | None = None, manifest_source: Any = None) -> None:
            self._folder_uid = folder_uid
            self._manifest_source = manifest_source
            self.closed = 0
            created.append(self)

        def _durable_context_identity(self, *, mc_params: Any = None) -> DurableContextIdentity:
            del mc_params
            return next(idents)

        def _with_mc_context(self, _target_mc: Any, fn: Any) -> Any:
            return fn(None)

        def close(self) -> None:
            self.closed += 1

    monkeypatch.setattr(plan_context, "CommanderCliProvider", _DowngradingProvider)

    plan_obj = build_plan(
        "reuse-test",
        [
            Change(
                ChangeKind.UPDATE,
                "res.one",
                "pamMachine",
                "box-1",
                keeper_uid="UID_1",
                before={"host": "10.0.0.1"},
                after={"host": "10.0.0.2"},
                revision="1",
            )
        ],
        ["res.one"],
    )
    plan_obj._source_digest = source_digest  # type: ignore[attr-defined]
    registry = ApplyStateRegistry()
    registry.for_scope(ident_verified, "keeper-pam:resources").register("res.one", "UID_1")
    session = ApplyRunSession(
        types.SimpleNamespace(unresolved=[]),  # type: ignore[arg-type]
        registry,
        manifest,
        source_digest,
        DurableContextIdentity(provider="commander"),
        "keeper-pam:resources",
    )
    manifest_stub = types.SimpleNamespace(
        name="reuse-test",
        target_mc="mc-1",
        model_dump=lambda **_kw: {"name": "reuse-test", "target_mc": "mc-1"},
    )

    def _build_plan_stub(ctx: click.Context, mpath: Path, *, allow_delete: bool) -> Any:
        del allow_delete
        provider = plan_context._make_provider(ctx, mpath, pam=manifest_stub)  # type: ignore[arg-type]
        ctx.obj["_plan_bundle"] = types.SimpleNamespace(
            provider=provider,
            manifest_name="reuse-test",
            pam=manifest_stub,
        )
        return plan_obj

    runtime = types.SimpleNamespace(
        EXIT_OK=0,
        EXIT_GENERIC=1,
        EXIT_CONFLICT=3,
        EXIT_CAPABILITY=5,
        CapabilityError=CapabilityError,
        ApplyEnvelopeManifestV1=type("_Env", (), {}),
        KeeperManifestSpecManifestV1=type("_Spec", (), {}),
        load_declarative_manifest=lambda _p: None,
        load_declarative_manifest_document=lambda _d: None,
        _enforce_plaintext_credentials_allowed=lambda *_a, **_kw: False,
        _resolve_credential_refs_in_memory=lambda _p: None,
        warn_if_mock_provider_skips_discovery=lambda _p: None,
        _maybe_seed_mock_from_state_manifest=lambda *_a, **_kw: None,
        _build_plan=_build_plan_stub,
        _dispatch_apply_plan=lambda *_a, **_kw: (_ for _ in ()).throw(
            AssertionError("must never dispatch after account_binding_verified downgrade")
        ),
        _echo_capability_error=lambda prefix, exc: click.echo(f"{prefix}: {exc}", err=True),
        _exit_from_plan=lambda _p: 0,
        _enforce_lock_gate=lambda *_a, **_kw: None,
    )

    ctx = click.Context(
        click.Command("apply"),
        obj={
            "provider": "commander",
            "folder_uid": "FLD_1",
            "_apply_run_session": session,
            "_apply_source_digest": source_digest,
            "renderer": types.SimpleNamespace(
                render_plan=lambda _p: "PLAN",
                render_outcomes=lambda _o: "OUTCOMES",
            ),
        },
    )
    options = ApplyOptions(dry_run=False, auto_approve=True, as_json=False)

    with pytest.raises(CapabilityError, match="account/tenant/MC context changed"):
        _run_apply_body(runtime, ctx, manifest, options)

    assert len(created) == 1
    assert created[0].closed == 1
    assert "_reusable_commander_provider" not in ctx.obj


def test_cleanup_closes_swapped_bundle_and_suppresses_close_errors(
    tmp_path: Path,
) -> None:
    """Cleanup closes a swapped _plan_bundle provider and does not mask rebuild exceptions."""
    manifest = tmp_path / "manifest.yaml"
    source_digest = _write_update_manifest(manifest)
    ident = DurableContextIdentity(
        provider="commander",
        principal="acct-1",
        tenant_id="tenant-1",
        target_mc="mc-1",
        folder_uid="FLD_1",
        provider_scope="scope-1",
        account_binding_verified=True,
    )
    first_closed = 0
    second_closed = 0

    class _FirstProvider:
        def _durable_context_identity(self, *, mc_params: Any = None) -> DurableContextIdentity:
            del mc_params
            return ident

        def _with_mc_context(self, _target_mc: Any, fn: Any) -> Any:
            return fn(None)

        def close(self) -> None:
            nonlocal first_closed
            first_closed += 1
            raise RuntimeError("close failed")

    class _SecondProvider:
        def close(self) -> None:
            nonlocal second_closed
            second_closed += 1

    plan_obj = build_plan(
        "reuse-test",
        [
            Change(
                ChangeKind.UPDATE,
                "res.one",
                "pamMachine",
                "box-1",
                keeper_uid="UID_1",
                before={"host": "10.0.0.1"},
                after={"host": "10.0.0.2"},
                revision="1",
            )
        ],
        ["res.one"],
    )
    plan_obj._source_digest = source_digest  # type: ignore[attr-defined]
    registry = ApplyStateRegistry()
    registry.for_scope(ident, "keeper-pam:resources").register("res.one", "UID_1")
    session = ApplyRunSession(
        types.SimpleNamespace(unresolved=[]),  # type: ignore[arg-type]
        registry,
        manifest,
        source_digest,
        DurableContextIdentity(provider="commander"),
        "keeper-pam:resources",
    )
    manifest_stub = types.SimpleNamespace(name="reuse-test", target_mc="mc-1")
    build_count = 0

    def _build_plan_stub(ctx: click.Context, _mpath: Path, *, allow_delete: bool) -> Any:
        nonlocal build_count
        del allow_delete
        build_count += 1
        if build_count == 1:
            ctx.obj["_plan_bundle"] = types.SimpleNamespace(
                provider=_FirstProvider(),
                manifest_name="reuse-test",
                pam=manifest_stub,
            )
            return plan_obj
        ctx.obj["_plan_bundle"] = types.SimpleNamespace(
            provider=_SecondProvider(),
            manifest_name="reuse-test",
            pam=manifest_stub,
        )
        raise ValueError("rebuild exploded")

    runtime = types.SimpleNamespace(
        EXIT_OK=0,
        EXIT_GENERIC=1,
        EXIT_CONFLICT=3,
        EXIT_CAPABILITY=5,
        CapabilityError=CapabilityError,
        ApplyEnvelopeManifestV1=type("_Env", (), {}),
        KeeperManifestSpecManifestV1=type("_Spec", (), {}),
        load_declarative_manifest=lambda _p: None,
        load_declarative_manifest_document=lambda _d: None,
        _enforce_plaintext_credentials_allowed=lambda *_a, **_kw: False,
        _resolve_credential_refs_in_memory=lambda _p: None,
        warn_if_mock_provider_skips_discovery=lambda _p: None,
        _maybe_seed_mock_from_state_manifest=lambda *_a, **_kw: None,
        _build_plan=_build_plan_stub,
        _dispatch_apply_plan=lambda *_a, **_kw: (_ for _ in ()).throw(
            AssertionError("must not dispatch")
        ),
        _echo_capability_error=lambda prefix, exc: click.echo(f"{prefix}: {exc}", err=True),
        _exit_from_plan=lambda _p: 0,
        _enforce_lock_gate=lambda *_a, **_kw: None,
    )

    ctx = click.Context(
        click.Command("apply"),
        obj={
            "provider": "commander",
            "folder_uid": "FLD_1",
            "_apply_run_session": session,
            "_apply_source_digest": source_digest,
            "renderer": types.SimpleNamespace(
                render_plan=lambda _p: "PLAN",
                render_outcomes=lambda _o: "OUTCOMES",
            ),
        },
    )
    options = ApplyOptions(dry_run=False, auto_approve=True, as_json=False)

    with pytest.raises(ValueError, match="rebuild exploded"):
        _run_apply_body(runtime, ctx, manifest, options)

    assert first_closed == 1
    assert second_closed == 1
    assert "_reusable_commander_provider" not in ctx.obj


def test_first_manifest_target_mc_skips_empty_candidates() -> None:
    """_first_manifest_target_mc returns the first non-empty target_mc."""
    candidates = (
        ("a", None, False),
        ("b", types.SimpleNamespace(target_mc=None), False),
        ("c", types.SimpleNamespace(target_mc=""), False),
        ("d", types.SimpleNamespace(target_mc="mc-found"), False),
        ("e", types.SimpleNamespace(target_mc="mc-later"), False),
    )
    assert plan_context._first_manifest_target_mc(candidates) == "mc-found"
    assert (
        plan_context._first_manifest_target_mc(
            (
                ("a", types.SimpleNamespace(target_mc=None), False),
                ("b", types.SimpleNamespace(target_mc=""), False),
            )
        )
        is None
    )
