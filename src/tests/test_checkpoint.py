"""Tests for Keeper Manifest partial-apply checkpoint."""

from __future__ import annotations

import json
import os
import pathlib

import pytest

from keeper_manifest.core.checkpoint import ApplyCheckpoint


def test_checkpoint_round_trip(tmp_path: object) -> None:
    manifest = str(tmp_path) + "/manifest.yaml"
    cp = ApplyCheckpoint.load_or_create(manifest, "abc123")
    cp.mark_applied("res.db", "create")
    assert cp.is_applied("res.db")
    assert not cp.is_applied("res.gw")

    cp2 = ApplyCheckpoint.load_or_create(manifest, "abc123")
    assert cp2.is_applied("res.db")


def test_checkpoint_hash_mismatch_starts_fresh(tmp_path: object) -> None:
    manifest = str(tmp_path) + "/manifest.yaml"
    cp = ApplyCheckpoint.load_or_create(manifest, "hash1")
    cp.mark_applied("res.x", "create")

    cp2 = ApplyCheckpoint.load_or_create(manifest, "different-hash")
    assert not cp2.is_applied("res.x")


def test_checkpoint_clear(tmp_path: object) -> None:
    manifest = str(tmp_path) + "/manifest.yaml"
    cp = ApplyCheckpoint.load_or_create(manifest, "abc")
    cp.mark_applied("res.a", "create")
    assert pathlib.Path(manifest + ".keeper-manifest-checkpoint").exists()
    cp.clear()
    assert not pathlib.Path(manifest + ".keeper-manifest-checkpoint").exists()


def test_checkpoint_multiple_resources_all_tracked(tmp_path: object) -> None:
    manifest = str(tmp_path) + "/m.yaml"
    cp = ApplyCheckpoint.load_or_create(manifest, "hash-abc")
    for uid in ["res.gw", "res.cfg", "res.machine"]:
        cp.mark_applied(uid, "create")

    assert cp.is_applied("res.gw")
    assert cp.is_applied("res.cfg")
    assert cp.is_applied("res.machine")
    assert not cp.is_applied("res.missing")


def test_checkpoint_persists_kind_field(tmp_path: object) -> None:
    manifest = str(tmp_path) + "/m.yaml"
    cp = ApplyCheckpoint.load_or_create(manifest, "hash-xyz")
    cp.mark_applied("res.db", "update")

    cp2 = ApplyCheckpoint.load_or_create(manifest, "hash-xyz")
    assert cp2.is_applied("res.db")
    matching = [e for e in cp2.entries if e.uid_ref == "res.db"]
    assert matching[0].kind == "update"


def test_checkpoint_clear_then_reload_starts_empty(tmp_path: object) -> None:
    manifest = str(tmp_path) + "/m.yaml"
    cp = ApplyCheckpoint.load_or_create(manifest, "hash-reset")
    cp.mark_applied("res.x", "create")
    cp.clear()

    cp2 = ApplyCheckpoint.load_or_create(manifest, "hash-reset")
    assert not cp2.is_applied("res.x")
    assert cp2.entries == []


def test_checkpoint_load_accepts_at_byte_cap(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = str(tmp_path / "m.yaml")
    cp = ApplyCheckpoint.load_or_create(manifest, "hash-cap")
    cp.mark_applied("res.cap", "create")
    raw = pathlib.Path(manifest + ".keeper-manifest-checkpoint").read_text(encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_CHECKPOINT_MAX_BYTES", str(len(raw.encode("utf-8"))))

    cp2 = ApplyCheckpoint.load_or_create(manifest, "hash-cap")

    assert cp2.is_applied("res.cap")


def test_checkpoint_load_rejects_just_over_byte_cap(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = str(tmp_path / "m.yaml")
    payload = {
        "manifest_path": manifest,
        "manifest_hash": "hash-cap",
        "started_at": 1.0,
        "entries": [{"uid_ref": "res.big", "applied_at": 1.0, "kind": "create"}],
    }
    raw = json.dumps(payload)
    pathlib.Path(manifest + ".keeper-manifest-checkpoint").write_text(raw, encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_CHECKPOINT_MAX_BYTES", str(len(raw.encode("utf-8")) - 1))

    cp = ApplyCheckpoint.load_or_create(manifest, "hash-cap")

    assert not cp.is_applied("res.big")


def test_km15_verified_outcome_preserves_apply_outcome_field_order() -> None:
    from dataclasses import fields
    from inspect import signature
    from typing import get_args

    from keeper_manifest.core.interfaces import ApplyOutcome, VerificationState, VerifiedOutcome

    assert [f.name for f in fields(ApplyOutcome)] == [
        "uid_ref",
        "keeper_uid",
        "action",
        "details",
        "accepted",
        "observed",
        "verification_state",
    ]
    parameters = signature(ApplyOutcome).parameters
    assert parameters["accepted"].default is True
    assert parameters["observed"].default is True
    assert parameters["verification_state"].default == "verified"
    positional = ApplyOutcome("u1", "K1", "update", {"source": "test"}, False, False, "mismatch")
    assert positional.details == {"source": "test"}
    assert (positional.accepted, positional.observed, positional.verification_state) == (
        False,
        False,
        "mismatch",
    )
    first = ApplyOutcome("a", "A", "create")
    second = ApplyOutcome("b", "B", "create")
    assert first.details == second.details == {} and first.details is not second.details
    result = VerifiedOutcome("u1", "K1", "update")
    assert isinstance(result, ApplyOutcome)
    assert result.accepted is True and result.observed is True
    assert result.verification_state == "verified"
    assert {"verified", "accepted_unverified", "mismatch", "dry_run"} <= set(
        get_args(VerificationState)
    )


@pytest.mark.parametrize(
    "action,details,accepted,observed,state,expected",
    [
        ("create", {}, True, True, "verified", True),
        ("update", {"dry_run": False}, True, True, "verified", True),
        ("delete", {}, True, True, "verified", True),
        ("update", {}, True, False, "accepted_unverified", False),
        ("update", {}, True, True, "mismatch", False),
        ("update", {"dry_run": True}, True, True, "verified", False),
        ("update", {}, True, True, "dry_run", False),
        ("skipped", {}, True, True, "verified", False),
        ("noop", {}, True, True, "verified", False),
        ("conflict", {}, True, True, "verified", False),
        ("update", {"verified": False}, True, True, "verified", False),
        ("update", {}, False, True, "verified", False),
        ("update", {}, True, False, "verified", False),
    ],
)
def test_km15_checkpointability_requires_verified_live_mutation(
    action, details, accepted, observed, state, expected
) -> None:
    from keeper_manifest.core.interfaces import ApplyOutcome, VerifiedOutcome
    from keeper_manifest.core.outcome_helpers import is_outcome_checkpointable

    cls = VerifiedOutcome if expected else ApplyOutcome
    if not expected:
        # A legacy verification hint must not bypass state, acceptance, or dry-run checks.
        details = {"verified": True, **details}
    result = cls("u1", "K1", action, details, accepted, observed, state)
    assert is_outcome_checkpointable(result) is expected
    assert not is_outcome_checkpointable(ApplyOutcome("u1", "K1", "update"))
    assert not is_outcome_checkpointable(ApplyOutcome("u1", "K1", "update", {"verified": False}))


def test_km15_outcome_helpers_and_postconditions() -> None:
    from keeper_manifest.core.diff import Change, ChangeKind
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.interfaces import VerifiedOutcome
    from keeper_manifest.core.outcome_helpers import (
        accepted_unverified_outcome,
        assert_outcomes_postconditions,
        is_outcome_checkpointable,
        mismatch_outcome,
        verified_outcome,
    )

    change = Change(ChangeKind.UPDATE, "u1", "gateway_ha_cluster", "Gateway")
    verified = verified_outcome(change, "update", keeper_uid="K1")
    assert isinstance(verified, VerifiedOutcome)
    assert is_outcome_checkpointable(verified)
    assert_outcomes_postconditions([verified], dry_run=False)
    for result, state in (
        (accepted_unverified_outcome(change, "update", keeper_uid="K1"), "accepted_unverified"),
        (mismatch_outcome(change, "update", keeper_uid="K1"), "mismatch"),
    ):
        assert result.verification_state == state
        assert not is_outcome_checkpointable(result)
        with pytest.raises(CapabilityError):
            assert_outcomes_postconditions([verified, result], dry_run=False)


@pytest.mark.parametrize(
    "details,state",
    [
        ({"dry_run": True}, "verified"),
        ({"dry_run": False}, "dry_run"),
        ({"dry_run": False}, "pending"),
    ],
    ids=["dry-run-marker", "dry-run-state", "unknown-state"],
)
def test_km15_r3_postconditions_reject_live_dry_run_and_unknown_verification_states(
    details, state
) -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.interfaces import VerifiedOutcome
    from keeper_manifest.core.outcome_helpers import assert_outcomes_postconditions

    with pytest.raises(CapabilityError):
        assert_outcomes_postconditions(
            [VerifiedOutcome("u1", "K1", "update", details, verification_state=state)],
            dry_run=False,
        )


def test_km15_r3_postconditions_allow_true_dry_run_control() -> None:
    from keeper_manifest.core.interfaces import VerifiedOutcome
    from keeper_manifest.core.outcome_helpers import assert_outcomes_postconditions

    assert_outcomes_postconditions(
        [VerifiedOutcome("u1", "K1", "update", {"dry_run": True}, verification_state="dry_run")],
        dry_run=True,
    )


@pytest.mark.parametrize("state", ["accepted_unverified", "mismatch", "dry_run"])
@pytest.mark.parametrize("uid_ref", ["unverified", "prior"])
def test_km15_record_outcome_preserves_prior_verified_checkpoint(
    tmp_path: pathlib.Path, state: str, uid_ref: str
) -> None:
    from keeper_manifest.core.interfaces import ApplyOutcome, VerifiedOutcome

    manifest = str(tmp_path / "m.yaml")
    checkpoint = ApplyCheckpoint.load_or_create(manifest, "km15")
    verified = VerifiedOutcome("prior", "K1", "update", {"dry_run": False})
    assert checkpoint.record_outcome(verified) is True
    path = pathlib.Path(manifest + ".keeper-manifest-checkpoint")
    if os.name != "nt":
        assert path.stat().st_mode & 0o777 == 0o600
    assert ApplyCheckpoint.load_or_create(manifest, "km15").is_applied("prior")
    before = path.read_bytes()
    result = ApplyOutcome(
        uid_ref,
        "K2",
        "update",
        {"dry_run": state == "dry_run"},
        accepted=True,
        observed=state != "accepted_unverified",
        verification_state=state,
    )

    assert checkpoint.record_outcome(result) is False
    assert not checkpoint.is_applied("unverified")
    assert path.read_bytes() == before
    assert checkpoint.is_applied("prior")
    reloaded = ApplyCheckpoint.load_or_create(manifest, "km15")
    assert [entry.uid_ref for entry in reloaded.entries] == ["prior"]


# Phase 3A tests deliberately import proposed APIs at execution time: missing
# durability must fail an assertion, never prevent collection of healthy controls.
def _p3a_components():
    from keeper_manifest.core import apply_state, checkpoint, interfaces

    for module, name in (
        (checkpoint, "RunJournal"),
        (checkpoint, "ApplyRunSession"),
        (apply_state, "DurableContextIdentity"),
        (interfaces, "RecoveryObservation"),
    ):
        assert callable(getattr(module, name, None)), f"KM16/KM17 missing {name} contract"
    return checkpoint, apply_state, interfaces


def _p3a_context(**overrides):
    from keeper_manifest.core import apply_state as state

    assert callable(getattr(state, "DurableContextIdentity", None)), (
        "KM17 missing DurableContextIdentity contract"
    )
    return state.DurableContextIdentity(
        **{
            "provider": "commander",
            "principal": "account-uid@keeper.test",
            "tenant_id": "tenant-a",
            "folder_uid": "FOLDER",
            "account_binding_verified": True,
            **overrides,
        }
    )


def _p3a_journal(tmp_path, *, digest=None):
    import hashlib

    checkpoint, _, _ = _p3a_components()
    source = tmp_path / "source.yaml"
    if not source.exists():
        source.write_text("schema: keeper-vault.v1\nrecords: []\n")
    digest = digest or hashlib.sha256(source.read_bytes()).hexdigest()
    return checkpoint.RunJournal.open(source, digest), source, digest


def _p3a_change(*, secret="synthetic-secret-one"):  # pragma: allowlist secret
    from keeper_manifest.core.diff import Change, ChangeKind

    return Change(
        ChangeKind.UPDATE,
        "db",
        "login",
        "Database",
        keeper_uid="UID1",
        after={"title": "Database", "password": secret},
    )


def _p3a_begin(
    journal,
    *,
    context=None,
    ordinal=0,
    secret=(
        "synthetic-secret-one"  # pragma: allowlist secret
    ),
):
    import hashlib

    change = _p3a_change(secret=secret)
    digest = hashlib.sha256(json.dumps(change.after, sort_keys=True).encode()).hexdigest()
    return journal.begin_operation(
        context or _p3a_context(),
        "keeper-vault:records",
        change,
        ordinal=ordinal,
        intent_digest=digest,
    )


def _p3a_observation(
    *, context=None, status="complete", uid="UID1", owned=True, desired=True, age=0, outcome=None
):
    import time

    _, _, interfaces = _p3a_components()
    logical = context or _p3a_context()
    runtime = interfaces.ContextIdentity(
        provider=logical.provider,
        principal=logical.principal,
        tenant_id=logical.tenant_id,
        folder_uid=logical.folder_uid,
        session_generation=9,
    )
    snapshot = interfaces.ObservedSnapshot(
        [{"keeper_uid": uid}],
        status,
        context=runtime,
        observed_at_monotonic=time.monotonic() - age,
        ttl_seconds=30,
    )
    candidate = outcome or interfaces.VerifiedOutcome("db", uid, "update")
    return runtime, interfaces.RecoveryObservation(
        context_key=logical.key(),
        namespace="keeper-vault:records",
        snapshot=snapshot,
        matched_uid=uid,
        ownership_matches=owned,
        desired_state_matches=desired,
        outcome=candidate,
    )


def _p3a_bind_session_if_available(provider, source, namespace):
    """Bind the real planned session when implemented; never simulate a journal.

    Baseline pilots still reach their actual mutation seam, where the persistence
    assertion exposes the missing integration independently of class existence.
    """
    import hashlib

    from keeper_manifest.core import apply_state, checkpoint

    provider._apply_manifest_path = str(source.resolve())
    session_type = getattr(checkpoint, "ApplyRunSession", None)
    if session_type is None:
        return None
    identity = getattr(provider, "_durable_context_identity", None)
    if callable(identity):
        context = identity()
    elif callable(getattr(provider, "_effective_context_for_params", None)):
        # A direct native handler fixture supplies its own synthetic authenticated
        # runtime context. Keep the injected durable identity in that context;
        # the generic account-a/FOLDER fixture belongs to other unit tests.
        runtime = provider._effective_context_for_params(provider._get_keeper_params())
        context = _p3a_context(
            provider=runtime.provider,
            principal=runtime.principal,
            tenant_id=runtime.tenant_id,
            target_mc=runtime.target_mc,
            folder_uid=runtime.folder_uid,
        )
    else:
        context = _p3a_context(folder_uid=getattr(provider, "_folder_uid", "FOLDER") or "FOLDER")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    journal = checkpoint.RunJournal.open(source, digest)
    registry = apply_state.ApplyStateRegistry().for_scope(context, namespace)
    session = session_type(
        journal=journal,
        registry=registry,
        source_path=source.resolve(),
        source_digest=digest,
        context=context,
        family=namespace,
    )
    provider._apply_run_session = session
    return session


def _p3a_assert_intent(source, uid_ref=None):
    path = pathlib.Path(str(source.resolve()) + ".keeper-manifest-journal")
    assert path.is_file(), "KM16 remote mutation reached before durable journal intent"
    data = json.loads(path.read_bytes())
    assert data["version"] == 2
    rows = [e for e in data["events"] if e["phase"] == "intent"]
    assert rows, "KM16 journal exists but has no pre-mutation intent"
    if uid_ref is not None:
        assert any(e["uid_ref"] == uid_ref for e in rows)
    if os.name != "nt":
        assert path.stat().st_mode & 0o777 == 0o600
    return data


def test_p3a_journal_intent_durable_before_callback(tmp_path, monkeypatch):
    import os
    import stat

    checkpoint, _, _ = _p3a_components()
    events = []
    fsync, replace = os.fsync, os.replace

    def sync(fd):
        events.append("dir-sync" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file-sync")
        return fsync(fd)

    def publish(src, dst, **kwargs):
        events.append("replace")
        return replace(src, dst, **kwargs)

    monkeypatch.setattr(checkpoint.os, "fsync", sync)
    monkeypatch.setattr(checkpoint.os, "replace", publish)
    if os.name == "nt":
        from keeper_manifest.core.boundaries import _win_ntfs

        real_win_rename = _win_ntfs._rename_handle_in_dir

        def win_publish(
            file_handle: int, dst_dir_handle: int, new_name: str, *, label: str
        ) -> None:
            events.append("replace")
            real_win_rename(file_handle, dst_dir_handle, new_name, label=label)

        monkeypatch.setattr(_win_ntfs, "_rename_handle_in_dir", win_publish)
    journal, source, _ = _p3a_journal(tmp_path)
    events.clear()
    operation = _p3a_begin(journal)
    data = _p3a_assert_intent(source, "db")
    if os.name == "nt":
        assert events.index("file-sync") < events.index("replace")
    else:
        assert events.index("file-sync") < events.index("replace") < events.index("dir-sync")
    assert data["events"][-1]["operation_id"] == operation
    assert [e["seq"] for e in data["events"]] == list(range(1, len(data["events"]) + 1))
    journal.record_returned(operation, keeper_uid="UID1")
    assert (
        json.loads(pathlib.Path(str(source) + ".keeper-manifest-journal").read_bytes())["events"][
            -1
        ]["phase"]
        == "returned"
    )
    _, observation = _p3a_observation()
    journal.record_verified(operation, observation.outcome, observation)
    journal.finish_run()


def test_p3a_journal_crash_after_intent_refuses_blind_replay(tmp_path):
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.interfaces import ObservedSnapshot

    journal, source, digest = _p3a_journal(tmp_path)
    operation = _p3a_begin(journal)
    checkpoint, _, _ = _p3a_components()
    reopened = checkpoint.RunJournal.open(source, digest)
    runtime, observed = _p3a_observation()
    from dataclasses import replace

    empty = replace(
        observed,
        matched_uid="",
        desired_state_matches=False,
        snapshot=ObservedSnapshot(
            [],
            "complete",
            verified_empty=True,
            context=runtime,
            observed_at_monotonic=observed.snapshot.observed_at_monotonic,
            ttl_seconds=30,
        ),
    )
    reads = []

    def observer(*args, **kwargs):
        reads.append(True)
        return empty

    with pytest.raises(
        (CapabilityError, ValueError), match="(?i)uncertain|manual|reconcil|absence"
    ):
        reopened.reconcile(operation, observer, current_context=runtime)
    assert reads == [True]
    assert not any(e["phase"] == "verified" for e in _p3a_assert_intent(source)["events"])


def test_p3a_journal_remote_success_without_response_reconciles(tmp_path):
    checkpoint, _, _ = _p3a_components()
    journal, source, digest = _p3a_journal(tmp_path)
    operation = _p3a_begin(journal)
    # The synthetic remote row exists, but no returned event survived the crash.
    remote = {"UID1": {"title": "Database"}}
    reads = []
    runtime, observation = _p3a_observation()

    def observer(*args, **kwargs):
        reads.append(remote["UID1"])
        return observation

    result = checkpoint.RunJournal.open(source, digest).reconcile(
        operation, observer, current_context=runtime
    )
    assert result.keeper_uid == "UID1" and result.verification_state == "verified"
    assert reads == [{"title": "Database"}] and len(remote) == 1
    assert _p3a_assert_intent(source)["events"][-1]["phase"] == "verified"


@pytest.mark.parametrize(
    "damage", ["torn", "version", "phase", "sequence", "source", "digest", "context"]
)
def test_p3a_journal_torn_or_changed_scope_refuses(tmp_path, damage):
    from keeper_manifest.core.errors import CapabilityError

    checkpoint, _, _ = _p3a_components()
    journal, source, digest = _p3a_journal(tmp_path)
    operation = _p3a_begin(journal)
    path = pathlib.Path(str(source) + ".keeper-manifest-journal")
    data = json.loads(path.read_bytes())
    if damage == "torn":
        path.write_bytes(b'{"version":2,"events":[')
    elif damage == "version":
        data["version"] = 999
    elif damage == "phase":
        data["events"][0]["phase"] = "trust-me"
    elif damage == "sequence":
        data["events"][0]["seq"] = 88
    elif damage == "source":
        data["source"]["canonical_path"] = str(tmp_path / "foreign.yaml")
    if damage not in {"torn", "digest", "context"}:
        path.write_text(json.dumps(data))
    before = path.read_bytes()
    with pytest.raises((CapabilityError, ValueError)):
        recovered = checkpoint.RunJournal.open(source, "b" * 64 if damage == "digest" else digest)
        if damage == "context":
            runtime, observation = _p3a_observation(context=_p3a_context(tenant_id="tenant-b"))
            recovered.reconcile(operation, lambda *a, **k: observation, current_context=runtime)
    assert path.read_bytes() == before


@pytest.mark.parametrize(
    "bad", ["partial", "stale", "wrong-uid", "foreign", "unowned", "drift", "unverified"]
)
def test_p3a_journal_verification_requires_current_owned_exact_observation(tmp_path, bad):
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.interfaces import ApplyOutcome

    journal, source, _ = _p3a_journal(tmp_path)
    operation = _p3a_begin(journal)
    journal.record_returned(operation, keeper_uid="UID1")
    _, observation = _p3a_observation(
        status="partial" if bad == "partial" else "complete",
        age=90 if bad == "stale" else 0,
        uid="OTHER" if bad == "wrong-uid" else "UID1",
        context=_p3a_context(tenant_id="foreign") if bad == "foreign" else None,
        owned=bad != "unowned",
        desired=bad != "drift",
        outcome=ApplyOutcome("db", "UID1", "update") if bad == "unverified" else None,
    )
    before = pathlib.Path(str(source) + ".keeper-manifest-journal").read_bytes()
    with pytest.raises((CapabilityError, ValueError)):
        journal.record_verified(operation, observation.outcome, observation)
    assert pathlib.Path(str(source) + ".keeper-manifest-journal").read_bytes() == before


def test_p3a_journal_limits_redaction_and_uncertain_retention(tmp_path, monkeypatch):
    from keeper_manifest.core.errors import CapabilityError

    journal, source, _ = _p3a_journal(tmp_path)
    one = _p3a_begin(journal)
    journal.record_uncertain(one, reason="response lost")
    two = _p3a_begin(journal, ordinal=1, secret="synthetic-secret-two")
    data = _p3a_assert_intent(source)
    intents = [e for e in data["events"] if e["phase"] == "intent"]
    assert intents[0]["intent_digest"] != intents[1]["intent_digest"]
    raw = json.dumps(data)
    assert "synthetic-secret-one" not in raw and "synthetic-secret-two" not in raw
    with pytest.raises((CapabilityError, ValueError)):
        journal.finish_run()
    monkeypatch.setenv("KEEPER_MANIFEST_JOURNAL_MAX_EVENTS", str(len(data["events"])))
    checkpoint, _, _ = _p3a_components()
    bounded = checkpoint.RunJournal.open(source, data["source"]["digest"])
    before = pathlib.Path(str(source) + ".keeper-manifest-journal").read_bytes()
    with pytest.raises((CapabilityError, ValueError)):
        _p3a_begin(bounded, ordinal=2)
    assert pathlib.Path(str(source) + ".keeper-manifest-journal").read_bytes() == before
    assert {one, two} <= {e["operation_id"] for e in data["events"]}


def test_p3a_v1_checkpoint_is_advisory_not_verified(tmp_path):
    import hashlib

    # Establish valid same-epoch v1 membership before asking for any new API.
    source = tmp_path / "source.yaml"
    source.write_text("schema: keeper-vault.v1\nrecords: []\n")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    legacy = ApplyCheckpoint.load_or_create(str(source), digest)
    legacy.mark_applied("db", "update")
    assert ApplyCheckpoint.load_or_create(str(source), digest).is_applied("db")
    journal, journal_source, journal_digest = _p3a_journal(tmp_path, digest=digest)
    assert journal_source == source and journal_digest == digest
    operation = _p3a_begin(journal)
    # A journal-backed view must not inherit matching v1 membership as proof.
    session_type = _p3a_components()[0].ApplyRunSession
    session = session_type(
        journal=journal,
        registry=None,
        source_path=source,
        source_digest=digest,
        context=_p3a_context(),
        family="keeper-vault:records",
    )
    assert not session.checkpoint.is_applied("db")
    session.checkpoint.clear()
    assert operation in {e["operation_id"] for e in _p3a_assert_intent(source)["events"]}


@pytest.mark.parametrize("damage", ["symlink", "hardlink", "oversize", "duplicate"])
def test_p3a_journal_bounded_descriptor_reads_preserve_rejected_file(tmp_path, monkeypatch, damage):
    import os

    from keeper_manifest.core.errors import CapabilityError

    checkpoint, _, _ = _p3a_components()
    journal, source, digest = _p3a_journal(tmp_path)
    _p3a_begin(journal)
    path = pathlib.Path(str(source) + ".keeper-manifest-journal")
    if damage in {"symlink", "hardlink"}:
        target = tmp_path / "retained.json"
        path.rename(target)
        if damage == "symlink":
            path.symlink_to(target)
        else:
            os.link(target, path)
    elif damage == "oversize":
        monkeypatch.setenv("KEEPER_MANIFEST_JOURNAL_MAX_BYTES", str(path.stat().st_size - 1))
    else:
        data = json.loads(path.read_bytes())
        data["events"].append(dict(data["events"][0]))
        path.write_text(json.dumps(data))
    before = path.read_bytes()
    with pytest.raises((CapabilityError, ValueError, OSError)):
        checkpoint.RunJournal.open(source, digest)
    assert path.read_bytes() == before


def test_p3a_journal_compacts_completed_runs_preserving_oldest_uncertainty(tmp_path):
    import uuid

    from keeper_manifest.core.errors import CapabilityError

    checkpoint, _, _ = _p3a_components()
    journal, source, digest = _p3a_journal(tmp_path)
    operation = _p3a_begin(journal)
    journal.record_uncertain(operation, reason="oldest unresolved operation")
    path = pathlib.Path(str(source) + ".keeper-manifest-journal")
    data = json.loads(path.read_bytes())
    # Completed empty runs are valid history. The oldest unresolved operation
    # must survive retention pressure from more than sixteen such runs.
    data["runs"].extend(
        {"run_id": str(uuid.uuid4()), "status": "complete", "context_keys": []} for _ in range(20)
    )
    path.write_text(json.dumps(data))
    reopened = checkpoint.RunJournal.open(source, digest)
    try:
        _p3a_begin(
            reopened,
            ordinal=1,
            secret="another-distinct-intent",  # pragma: allowlist secret
        )
    except (CapabilityError, ValueError):
        pass
    after = json.loads(path.read_bytes())
    assert any(
        e["operation_id"] == operation and e["phase"] == "uncertain" for e in after["events"]
    )
    assert len([r for r in after["runs"] if r["status"] == "complete"]) <= 16


def test_p3a_journal_failed_publish_never_reaches_remote_callback(tmp_path, monkeypatch):
    from keeper_manifest.core.errors import CapabilityError

    checkpoint, _, _ = _p3a_components()
    journal, source, _ = _p3a_journal(tmp_path)
    path = pathlib.Path(str(source) + ".keeper-manifest-journal")
    before = path.read_bytes()
    calls = []

    def fail(*args, **kwargs):
        raise OSError("synthetic journal publication failure")

    monkeypatch.setattr(checkpoint.os, "replace", fail)
    if os.name == "nt":
        from keeper_manifest.core.boundaries import _win_ntfs

        monkeypatch.setattr(_win_ntfs, "_rename_handle_in_dir", fail)
    with pytest.raises((OSError, CapabilityError)):
        _p3a_begin(journal)
        calls.append("remote")
    assert calls == [] and path.read_bytes() == before
    assert not list(tmp_path.glob("*.tmp"))


def _p3a_epoch_observation(context, change, remote_rows):
    """Observe a synthetic transport row and derive predicates from its contents.

    The durable store is real. Only the read-only remote transport is synthetic;
    ownership and desired state are calculated, never supplied as success flags.
    """
    import copy
    import time

    _, _, interfaces = _p3a_components()
    runtime = interfaces.ContextIdentity(
        provider=context.provider,
        principal=context.principal,
        tenant_id=context.tenant_id,
        folder_uid=context.folder_uid,
        session_generation=11,
    )
    rows = copy.deepcopy(list(remote_rows.values()))
    snapshot = interfaces.ObservedSnapshot(
        rows,
        "complete",
        verified_empty=not rows,
        context=runtime,
        observed_at_monotonic=time.monotonic(),
        ttl_seconds=30,
    )
    matches = [row for row in rows if row["keeper_uid"] == change.keeper_uid]
    row = matches[0] if len(matches) == 1 else None
    owned = bool(
        row and row["owner_context"] == context.key() and row["marker_uid_ref"] == change.uid_ref
    )
    desired = bool(row and all(row["fields"].get(k) == v for k, v in change.after.items()))
    outcome = interfaces.VerifiedOutcome(
        change.uid_ref, row["keeper_uid"] if row else "", change.kind.value
    )
    return interfaces.RecoveryObservation(
        context_key=context.key(),
        namespace="keeper-vault:records",
        snapshot=snapshot,
        matched_uid=row["keeper_uid"] if row else "",
        ownership_matches=owned,
        desired_state_matches=desired,
        outcome=outcome,
    )


def _p3a_run_source_for_operation(data, operation_id):
    """An operation obtains its epoch from its immutable owning run header."""
    event = next(e for e in data["events"] if e["operation_id"] == operation_id)
    run = next(r for r in data["runs"] if r["run_id"] == event["run_id"])
    assert isinstance(run.get("source"), dict), (
        "KM16 run lacks immutable consumed-input epoch provenance"
    )
    return run["source"]


def test_p3a_journal_completed_epoch_allows_new_digest_without_relabeling_history(tmp_path):
    import copy
    import hashlib

    checkpoint, _, _ = _p3a_components()
    journal_a, source, digest_a = _p3a_journal(tmp_path)
    input_a = {
        "path": str(source.resolve()),
        "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
    }
    context = _p3a_context()
    operation_a = _p3a_begin(journal_a, context=context)
    change = _p3a_change()
    # Simulate one successful remote write, then read back that exact row.
    remote_rows = {
        "UID1": {
            "keeper_uid": "UID1",
            "owner_context": context.key(),
            "marker_uid_ref": change.uid_ref,
            "fields": dict(change.after),
        }
    }
    journal_a.record_returned(operation_a, keeper_uid="UID1")
    observation = _p3a_epoch_observation(context, change, remote_rows)
    assert observation.ownership_matches and observation.desired_state_matches
    journal_a.record_verified(operation_a, observation.outcome, observation)
    journal_a.finish_run()
    path = pathlib.Path(str(source) + ".keeper-manifest-journal")
    completed_a = json.loads(path.read_bytes())
    old_events = copy.deepcopy(completed_a["events"])
    old_epoch = copy.deepcopy(_p3a_run_source_for_operation(completed_a, operation_a))
    assert old_epoch == {
        "canonical_path": str(source.resolve()),
        "digest": digest_a,
        "inputs": [input_a],
    }

    source.write_bytes(source.read_bytes() + b"# consumed source epoch B\n")
    digest_b = hashlib.sha256(source.read_bytes()).hexdigest()
    input_b = {"path": str(source.resolve()), "sha256": digest_b}
    assert digest_b != digest_a
    journal_b = checkpoint.RunJournal.open(source, digest_b)
    # Identical semantic row/ordinal at a new consumed-input epoch is a new op.
    operation_b = _p3a_begin(journal_b, context=context)
    assert operation_b != operation_a
    current = _p3a_assert_intent(source, "db")
    assert current["events"][: len(old_events)] == old_events
    assert _p3a_run_source_for_operation(current, operation_a) == old_epoch
    assert _p3a_run_source_for_operation(current, operation_b) == {
        "canonical_path": str(source.resolve()),
        "digest": digest_b,
        "inputs": [input_b],
    }
    phases_b = [e["phase"] for e in current["events"] if e["operation_id"] == operation_b]
    assert phases_b == ["intent"], "KM16 old epoch completion incorrectly authorized new intent"


def test_p3a_journal_uncertain_epoch_refuses_new_digest_before_mutation(tmp_path):
    import hashlib

    from keeper_manifest.core.errors import CapabilityError

    checkpoint, _, _ = _p3a_components()
    journal_a, source, digest_a = _p3a_journal(tmp_path)
    input_a = {
        "path": str(source.resolve()),
        "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
    }
    operation_a = _p3a_begin(journal_a)
    journal_a.record_uncertain(operation_a, reason="synthetic lost remote response in epoch A")
    path = pathlib.Path(str(source) + ".keeper-manifest-journal")
    before = path.read_bytes()
    prior = json.loads(before)
    assert _p3a_run_source_for_operation(prior, operation_a) == {
        "canonical_path": str(source.resolve()),
        "digest": digest_a,
        "inputs": [input_a],
    }
    source.write_bytes(source.read_bytes() + b"# consumed source epoch B\n")
    digest_b = hashlib.sha256(source.read_bytes()).hexdigest()
    assert digest_b != digest_a
    remote_mutations = []
    with pytest.raises(
        (CapabilityError, ValueError), match="(?i)digest|epoch|source|uncertain|unresolved"
    ):
        journal_b = checkpoint.RunJournal.open(source, digest_b)
        _p3a_begin(journal_b)
        remote_mutations.append("forbidden retry")
    assert remote_mutations == []
    assert path.read_bytes() == before
    retained = json.loads(path.read_bytes())
    assert any(
        e["operation_id"] == operation_a and e["phase"] == "uncertain" for e in retained["events"]
    )


def test_p3a_verified_delete_remains_checkpoint_eligible(tmp_path):
    import hashlib

    from keeper_manifest.core.interfaces import VerifiedOutcome
    from keeper_manifest.core.outcome_helpers import is_outcome_checkpointable

    source = tmp_path / "delete.yaml"
    source.write_text("schema: keeper-vault.v1\nrecords: []\n")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    checkpoint = ApplyCheckpoint.load_or_create(str(source), digest)
    assert checkpoint.record_outcome(VerifiedOutcome("prior", "UID0", "create"))
    deleted = VerifiedOutcome("db", "UID1", "delete")
    assert is_outcome_checkpointable(deleted)
    assert checkpoint.record_outcome(deleted)
    loaded = ApplyCheckpoint.load_or_create(str(source), digest)
    assert loaded.is_applied("db") and loaded.is_applied("prior")
    assert next(e for e in loaded.entries if e.uid_ref == "db").kind == "delete"


def test_p3a_verified_delete_completes_journal_through_service_readback(tmp_path, monkeypatch):
    from keeper_manifest.core.diff import Change, ChangeKind
    from keeper_manifest.core.outcome_helpers import is_outcome_checkpointable
    from keeper_manifest.core.planner import Plan
    from tests.test_commander_service_contract import create
    from tests.test_commander_service_provider import _p3a_service, _p3a_service_apply

    provider, client, source = _p3a_service(tmp_path, monkeypatch)
    created = _p3a_service_apply(provider, Plan("m", [create("res.one", "One")], ["res.one"]))
    uid = created[0].keeper_uid
    assert uid in client.records
    delete = Change(
        ChangeKind.DELETE,
        "res.one",
        "pamMachine",
        "One",
        keeper_uid=uid,
        before={"title": "One"},
        after={},
    )
    results = _p3a_service_apply(provider, Plan("m", [delete], ["res.one"]))
    assert len(results) == 1 and results[0].action == "delete"
    assert is_outcome_checkpointable(results[0]) and client.records == {}
    data = _p3a_assert_intent(source, "res.one")
    assert any(
        e["uid_ref"] == "res.one" and e["action"] == "delete" and e["phase"] == "verified"
        for e in data["events"]
    )


def test_p3a_journal_include_epoch_keeps_consumed_order_duplicates_and_prior_events(
    tmp_path, monkeypatch
):
    import copy
    import hashlib

    from keeper_manifest import api
    from tests.test_shim_library import _p3a_public_service_target

    source, _, provider, client = _p3a_public_service_target(tmp_path, monkeypatch)
    overlay_a, overlay_b = tmp_path / "overlay-a.yaml", tmp_path / "overlay-b.yaml"
    # Include concatenation preserves collection rows, so empty overlays plus
    # distinct comments vary consumed bytes/order without duplicating uid_refs.
    overlay_a.write_text('version: "1"\nresources: []\n# overlay A\n')
    overlay_b.write_text('version: "1"\nresources: []\n# overlay B\n')
    paths_a = [source, overlay_a, overlay_a, overlay_b]
    paths_b = [source, overlay_b, overlay_a, overlay_a]

    def checked_inputs(paths):
        return [
            {"path": str(p.resolve()), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
            for p in paths
        ]

    inputs_a, inputs_b = checked_inputs(paths_a), checked_inputs(paths_b)
    assert inputs_a != inputs_b
    assert sorted((i["path"], i["sha256"]) for i in inputs_a) == sorted(
        (i["path"], i["sha256"]) for i in inputs_b
    )
    from keeper_manifest.core.planner import ContextIdentity, PreparedPlan

    plan_a = api.plan(
        source,
        include_paths=paths_a[1:],
        provider="service",
        folder_uid="FOLDER",
    )
    result_a = api.apply(
        PreparedPlan.from_plan(
            plan_a,
            context=ContextIdentity(provider="service", folder_uid="FOLDER"),
        ),
        manifest_path=source,
        include_paths=paths_a[1:],
        provider="service",
        folder_uid="FOLDER",
        auto_approve=True,
    )
    assert result_a.exit_code == 0, result_a.stderr
    assert client.records["UID1"]["title"] == "New"
    journal_a = _p3a_assert_intent(source, "res.new")
    verified_a = next(e for e in reversed(journal_a["events"]) if e["phase"] == "verified")
    operation_a = verified_a["operation_id"]
    source_a = copy.deepcopy(_p3a_run_source_for_operation(journal_a, operation_a))
    assert source_a["canonical_path"] == str(source.resolve()) and source_a["inputs"] == inputs_a
    assert len(source_a["digest"]) == 64
    assert any(
        r["run_id"] == verified_a["run_id"] and r["status"] == "complete" for r in journal_a["runs"]
    )
    old_events = copy.deepcopy(journal_a["events"])
    # Fresh external drift makes epoch B need a real update even though the
    # consumed input multiset and desired document are unchanged.
    client.records["UID1"]["title"] = "Drifted outside this run"
    plan_b = api.plan(
        source,
        include_paths=paths_b[1:],
        provider="service",
        folder_uid="FOLDER",
    )
    result_b = api.apply(
        PreparedPlan.from_plan(
            plan_b,
            context=ContextIdentity(provider="service", folder_uid="FOLDER"),
        ),
        manifest_path=source,
        include_paths=paths_b[1:],
        provider="service",
        folder_uid="FOLDER",
        auto_approve=True,
    )
    assert result_b.exit_code == 0, result_b.stderr
    journal_b = _p3a_assert_intent(source, "res.new")
    verified_b = next(e for e in reversed(journal_b["events"]) if e["phase"] == "verified")
    assert verified_b["operation_id"] != operation_a
    source_b = _p3a_run_source_for_operation(journal_b, verified_b["operation_id"])
    assert source_b["inputs"] == inputs_b and source_b["digest"] != source_a["digest"]
    assert journal_b["events"][: len(old_events)] == old_events
    assert _p3a_run_source_for_operation(journal_b, operation_a) == source_a


@pytest.mark.parametrize(
    "damage", ["context-type", "binding-flag-type", "nonhex-intent", "run-input-digest"]
)
def test_p3a_journal_rejects_invalid_context_and_epoch_metadata(tmp_path, damage):
    checkpoint, _, _ = _p3a_components()
    journal, source, digest = _p3a_journal(tmp_path)
    _p3a_begin(journal)
    path = pathlib.Path(str(source) + ".keeper-manifest-journal")
    data = json.loads(path.read_bytes())
    if damage == "context-type":
        data["events"][0]["context"] = []
    elif damage == "binding-flag-type":
        data["events"][0]["context"]["account_binding_verified"] = "yes"
    elif damage == "nonhex-intent":
        data["events"][0]["intent_digest"] = "z" * 64
    else:
        data["runs"][0]["source"]["inputs"][0]["sha256"] = "0" * 64
    path.write_text(json.dumps(data))
    before = path.read_bytes()
    with pytest.raises(ValueError):
        checkpoint.RunJournal.open(source, digest)
    assert path.read_bytes() == before


def test_p3a_session_digests_consumed_secret_intent_without_disclosure(tmp_path):
    from keeper_manifest.core.checkpoint import ApplyRunSession

    journal, source, digest = _p3a_journal(tmp_path)
    context = _p3a_context()
    session = ApplyRunSession(journal, None, source, digest, context, "keeper-vault:records")
    first = _p3a_change(secret="synthetic-resolved-secret-A")
    one = session.begin(first)
    journal.record_returned(one, keeper_uid="UID1")
    remote = {
        "UID1": {
            "keeper_uid": "UID1",
            "owner_context": context.key(),
            "marker_uid_ref": first.uid_ref,
            "fields": dict(first.after),
        }
    }
    observed = _p3a_epoch_observation(context, first, remote)
    session.complete(one, observed.outcome, observed)
    two = session.begin(_p3a_change(secret="synthetic-resolved-secret-B"))
    data = _p3a_assert_intent(source)
    a = next(e for e in data["events"] if e["operation_id"] == one)
    b = next(e for e in data["events"] if e["operation_id"] == two)
    assert a["intent_digest"] != b["intent_digest"]
    assert a["summary"] == b["summary"]
    raw = pathlib.Path(str(source) + ".keeper-manifest-journal").read_text()
    assert "synthetic-resolved-secret-A" not in raw and "synthetic-resolved-secret-B" not in raw


@pytest.mark.parametrize("boundary", ["before-intent", "before-verified"])
def test_p3a_session_rechecks_logical_account_at_durable_boundaries(tmp_path, boundary):
    from dataclasses import replace

    from keeper_manifest.core.checkpoint import ApplyRunSession
    from keeper_manifest.core.errors import CapabilityError

    journal, source, digest = _p3a_journal(tmp_path)
    context = _p3a_context()
    current_authenticated_identity = [context]
    session = ApplyRunSession(journal, None, source, digest, context, "keeper-vault:records")
    session._identity_resolver = lambda: current_authenticated_identity[0]
    changed = replace(context, principal="different-authenticated-account-uid")
    change = _p3a_change()
    if boundary == "before-intent":
        current_authenticated_identity[0] = changed
        with pytest.raises(CapabilityError, match="(?i)account|context|identity"):
            session.begin(change)
        assert (
            json.loads(pathlib.Path(str(source) + ".keeper-manifest-journal").read_bytes())[
                "events"
            ]
            == []
        )
    else:
        operation = session.begin(change)
        journal.record_returned(operation, keeper_uid="UID1")
        remote = {
            "UID1": {
                "keeper_uid": "UID1",
                "owner_context": context.key(),
                "marker_uid_ref": change.uid_ref,
                "fields": dict(change.after),
            }
        }
        observed = _p3a_epoch_observation(context, change, remote)
        current_authenticated_identity[0] = changed
        with pytest.raises(CapabilityError, match="(?i)account|context|identity"):
            session.complete(operation, observed.outcome, observed)
        assert not any(e["phase"] == "verified" for e in _p3a_assert_intent(source)["events"])


@pytest.mark.parametrize("swap_live_generation", [False, True])
def test_p3a_logical_identity_keeps_exact_distinct_live_sdk_binding(tmp_path, swap_live_generation):
    from dataclasses import replace

    from keeper_manifest.core.checkpoint import ApplyRunSession
    from keeper_manifest.core.interfaces import ContextIdentity

    journal, source, digest = _p3a_journal(tmp_path)
    logical = _p3a_context()
    runtime = ContextIdentity(
        provider="commander:live-instance-a",
        principal="login-display-label",
        tenant_id=logical.tenant_id,
        folder_uid=logical.folder_uid,
        sdk_identity="pinned-native-sdk",
        session_generation=9,
    )
    session = ApplyRunSession(journal, None, source, digest, logical, "keeper-vault:records")
    change = _p3a_change()
    operation = session.begin(change, runtime_context=runtime)
    journal.record_returned(operation, keeper_uid="UID1")
    remote = {
        "UID1": {
            "keeper_uid": "UID1",
            "owner_context": logical.key(),
            "marker_uid_ref": change.uid_ref,
            "fields": dict(change.after),
        }
    }
    evidence = _p3a_epoch_observation(logical, change, remote)
    observed_runtime = replace(runtime, session_generation=10) if swap_live_generation else runtime
    evidence = replace(evidence, snapshot=replace(evidence.snapshot, context=observed_runtime))
    if swap_live_generation:
        with pytest.raises(ValueError):
            session.complete(operation, evidence.outcome, evidence)
    else:
        session.complete(operation, evidence.outcome, evidence)
        assert _p3a_assert_intent(source)["events"][-1]["phase"] == "verified"


def test_p3a_journal_explicit_event_limit_refuses_before_replacement(tmp_path):
    import hashlib

    from keeper_manifest.core.checkpoint import RunJournal

    source = tmp_path / "limited.yaml"
    source.write_text("schema: keeper-vault.v1\nrecords: []\n")
    journal = RunJournal.open(
        source, hashlib.sha256(source.read_bytes()).hexdigest(), limits={"max_events": 1}
    )
    operation = _p3a_begin(journal)
    path = pathlib.Path(str(source) + ".keeper-manifest-journal")
    before = path.read_bytes()
    with pytest.raises(ValueError, match="(?i)budget|limit"):
        journal.record_returned(operation, keeper_uid="UID1")
    assert path.read_bytes() == before


def test_p3a_journal_changed_durable_state_cannot_be_silently_overwritten(tmp_path):
    journal, source, _ = _p3a_journal(tmp_path)
    operation = _p3a_begin(journal)
    path = pathlib.Path(str(source) + ".keeper-manifest-journal")
    data = json.loads(path.read_bytes())
    data["events"].append(
        {
            **data["events"][-1],
            "seq": 2,
            "phase": "uncertain",
            "reason": "manual-reconciliation-required",
        }
    )
    path.write_text(json.dumps(data))
    before = path.read_bytes()
    with pytest.raises(ValueError, match="(?i)changed|concurrent|replaced"):
        journal.record_returned(operation, keeper_uid="UID1")
    assert path.read_bytes() == before


def test_p3a_journal_description_does_not_publish_user_controlled_field_names(tmp_path):
    from dataclasses import replace

    from keeper_manifest.core.checkpoint import ApplyRunSession

    journal, source, digest = _p3a_journal(tmp_path)
    secret_key = "synthetic_private_customer_identifier"  # pragma: allowlist secret
    change = replace(_p3a_change(), after={secret_key: "private-value", "max_instances": 2})
    ApplyRunSession(journal, None, source, digest, _p3a_context(), "keeper-vault:records").begin(
        change
    )
    raw = pathlib.Path(str(source) + ".keeper-manifest-journal").read_text()
    assert secret_key not in raw and "private-value" not in raw
    event = json.loads(raw)["events"][0]
    assert event["summary"] == {"field_names": ["max_instances"]}


def test_p3a_journal_plain_outcome_cannot_claim_typed_verification(tmp_path):
    from keeper_manifest.core.interfaces import ApplyOutcome

    journal, source, _ = _p3a_journal(tmp_path)
    operation = _p3a_begin(journal)
    journal.record_returned(operation, keeper_uid="UID1")
    plain = ApplyOutcome("db", "UID1", "update", {"verified": True})
    _, observation = _p3a_observation(outcome=plain)
    before = pathlib.Path(str(source) + ".keeper-manifest-journal").read_bytes()
    with pytest.raises(ValueError, match="(?i)verified|outcome"):
        journal.record_verified(operation, plain, observation)
    assert pathlib.Path(str(source) + ".keeper-manifest-journal").read_bytes() == before


# R3 fixtures adapted from the independently calibrated native-family probes.
def _p3a_r3_unavailable(*args, **kwargs):
    raise AssertionError("unexpected fixture dependency reached")


def _p3a_r3_attempt(fn):
    try:
        return {"returned": True, "value": fn()}
    except BaseException as exc:
        return {"returned": False, "exception": type(exc).__name__, "message": str(exc)}


def _p3a_r3_bind(owner, base, namespace):
    import hashlib

    from keeper_manifest.core.apply_state import DurableContextIdentity
    from keeper_manifest.core.checkpoint import ApplyRunSession, RunJournal

    source = base / "source.yaml"
    source.write_text("schema: keeper-vault.v1\nrecords: []\n")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    context = DurableContextIdentity(
        provider="commander",
        principal="synthetic-account",
        tenant_id="synthetic-tenant",
        folder_uid="FOLDER",
        account_binding_verified=True,
    )
    journal = RunJournal.open(source, digest)
    session = ApplyRunSession(journal, None, source.resolve(), digest, context, namespace)
    owner._apply_run_session = session
    return session


def _p3a_r3_phases(session):
    return [row["phase"] for row in session.journal._data["events"]]


def _p3a_r3_marker(uid_ref, resource_type, manifest="probe"):
    from keeper_manifest.core.metadata import encode_marker

    return encode_marker(uid_ref=uid_ref, manifest=manifest, resource_type=resource_type)


def test_p3a_r3_existing_null_journal_refuses_without_replace(tmp_path):
    import hashlib

    from keeper_manifest.core.checkpoint import RunJournal

    source = tmp_path / "source.yaml"
    source.write_text("schema: keeper-vault.v1\nrecords: []\n")
    state = source.with_name(source.name + ".keeper-manifest-journal")
    state.write_bytes(b"null\n")
    assert state.stat().st_nlink == 1
    result = _p3a_r3_attempt(
        lambda: RunJournal.open(source, hashlib.sha256(source.read_bytes()).hexdigest())
    )
    assert not result["returned"], "existing JSON null was admitted as a missing journal"
    assert state.read_bytes() == b"null\n"


def test_p3a_r3_missing_and_valid_journal_reopen(tmp_path):
    import hashlib

    from keeper_manifest.core.checkpoint import RunJournal

    source = tmp_path / "source.yaml"
    source.write_text("schema: keeper-vault.v1\nrecords: []\n")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    first = RunJournal.open(source, digest)
    assert first._run_id
    state = source.with_name(source.name + ".keeper-manifest-journal")
    before = json.loads(state.read_text())
    reopened = RunJournal.open(source, digest)
    assert reopened._run_id
    assert reopened._data["events"] == before["events"]
    assert all(run in reopened._data["runs"] for run in before["runs"])


@pytest.mark.parametrize("kind", ["missing_owned", "healthy", "dry_run", "bootstrap"])
def test_p3a_ag06_preflight_no_pending(tmp_path, monkeypatch, kind):
    import hashlib
    from dataclasses import replace
    from types import SimpleNamespace

    from keeper_manifest.core import Change, ChangeKind, Plan
    from keeper_manifest.core.checkpoint import RunJournal
    from keeper_manifest.core.interfaces import LiveRecord
    from keeper_manifest.providers._commander_handlers import _vault_apply, _vault_records
    from tests.test_vault_apply import _provider

    provider = _provider(monkeypatch)
    params = SimpleNamespace(
        record_cache={"UID1": {}}, record_owner_cache={"UID1": SimpleNamespace(owner=True)}
    )
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    native_api = SimpleNamespace(sync_down=lambda p: None)
    monkeypatch.setattr(_vault_apply, "keeper_api_module", lambda: native_api)
    monkeypatch.setattr(_vault_records, "keeper_api_module", lambda: native_api)
    provider._manifest_name = "probe"
    source = tmp_path / "source.yaml"
    source.write_text("schema: keeper-vault.v1\nrecords: []\n")
    session = _p3a_bind_session_if_available(provider, source, "keeper-vault:records")
    effects, rows = [], []
    if kind == "healthy":
        rows.append(
            LiveRecord(
                "UID1",
                "Old",
                "login",
                "folder-uid",
                {"title": "Old"},
                _p3a_r3_marker("db", "login"),
            )
        )
    monkeypatch.setattr(provider, "_discover_marker_records", lambda: list(rows))

    def update(uid, after):
        _p3a_assert_intent(source, "db")
        effects.append("update")
        rows[0] = replace(rows[0], title=after["title"], payload=after)

    monkeypatch.setattr(provider, "_vault_apply_login_body_update", update)
    monkeypatch.setattr(provider, "_write_marker", lambda *args: effects.append("marker"))
    if kind == "bootstrap":
        provider._folder_uid = None

        def bootstrap(**_kw):
            _p3a_assert_intent(source)
            effects.append("possible-bootstrap")
            raise KeyboardInterrupt("synthetic bootstrap response loss")

        monkeypatch.setattr(provider, "_ensure_operator_project_folder", bootstrap)
    change = Change(
        ChangeKind.UPDATE,
        "db",
        "login",
        "New",
        keeper_uid="UID1",
        before={"title": "Old"},
        after={"title": "New"},
    )
    result = _p3a_r3_attempt(
        lambda: provider._apply_vault_plan(
            Plan("probe", [change], ["db"]), dry_run=kind == "dry_run"
        )
    )
    phases = _p3a_r3_phases(session)
    if kind == "bootstrap":
        assert not result["returned"] and effects == ["possible-bootstrap"]
        assert phases == ["intent", "uncertain"]
    elif kind == "healthy":
        assert result["returned"] and effects == ["update", "marker"], result
        assert phases == ["intent", "returned", "verified"]
    else:
        assert not effects and phases == [], (
            "read-only refusal or dry-run left durable pending intent"
        )
    source.write_text(source.read_text() + "# next source epoch\n")
    reopened = _p3a_r3_attempt(
        lambda: RunJournal.open(source, hashlib.sha256(source.read_bytes()).hexdigest())
    )
    assert reopened["returned"] is (kind != "bootstrap"), reopened


def test_p3a_ag06_bootstrap_does_not_skip_row_ownership(tmp_path, monkeypatch):
    from keeper_manifest.core import Change, ChangeKind, Plan
    from tests.test_vault_apply import _provider

    provider = _provider(monkeypatch)
    provider._folder_uid = None
    source = tmp_path / "source.yaml"
    source.write_text("schema: keeper-vault.v1\nrecords: []\n")
    session = _p3a_bind_session_if_available(provider, source, "keeper-vault:records")
    effects = []

    def bootstrap(**_kw):
        _p3a_assert_intent(source)
        effects.append("bootstrap")
        provider._folder_uid = "FOLDER"
        return "FOLDER"

    monkeypatch.setattr(provider, "_ensure_operator_project_folder", bootstrap)
    monkeypatch.setattr(provider, "_discover_marker_records", lambda: [])
    monkeypatch.setattr(
        provider, "_vault_apply_login_body_update", lambda *a: effects.append("unowned-update")
    )
    monkeypatch.setattr(provider, "_write_marker", lambda *a: effects.append("marker"))
    change = Change(
        ChangeKind.UPDATE, "db", "login", "New", keeper_uid="UID1", after={"title": "New"}
    )
    result = _p3a_r3_attempt(lambda: provider._apply_vault_plan(Plan("probe", [change], ["db"])))
    assert not result["returned"]
    assert effects == ["bootstrap"], "bootstrap reuse bypassed exact owned target preobserve"
    assert _p3a_r3_phases(session) == ["intent", "uncertain"]
