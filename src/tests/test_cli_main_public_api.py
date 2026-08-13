"""Public in-process helpers exposed by keeper_manifest.cli.main."""

from __future__ import annotations

import inspect

from keeper_manifest.cli.main import build_plan, dispatch_main


def test_dispatch_main_signature_is_stable() -> None:
    """``dispatch_main`` is part of the public in-process CLI API.

    The signature evolves additively only - new parameters MUST be optional
    (default value) so existing callers (e.g. ``shim/_runtime.py``,
    third-party in-process embedders) keep working. The list below pins the
    expected order; if you add a new parameter, append it here AND give it
    a default value.
    """
    sig = inspect.signature(dispatch_main)
    assert list(sig.parameters) == [
        "ctx",
        "provider",
        "folder_uid",
        "ksm_creds_record_uid",
    ]
    # New parameter must remain optional so the public contract stays stable
    # against pre-existing callers.
    assert sig.parameters["ksm_creds_record_uid"].default is None


def test_build_plan_signature_is_stable() -> None:
    signature = inspect.signature(build_plan)

    assert list(signature.parameters) == ["ctx", "manifest_path", "allow_delete"]
    assert signature.parameters["allow_delete"].kind is inspect.Parameter.KEYWORD_ONLY
