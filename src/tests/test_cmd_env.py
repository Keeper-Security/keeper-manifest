from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

import keeper_manifest.cli.cmd_env as cmd_env
from keeper_manifest.cli.main import main

UID = "AbCdEfGhIjKlMnOpQrStUv"


def _fix3_env_document():
    return {
        "version": "1",
        "name": "local-env-control",
        "_sealed": True,
        "lock": {"mode": "warn"},
        "env": [{"name": "SAFE_VAR", "password_ksm_ref": f"{UID}:password"}],
    }


def _fix3_forbid_secret_access(monkeypatch):
    from keeper_manifest.core.credential_refs import CredentialResolver
    from keeper_manifest.secrets import ksm

    reached = []

    def forbidden(*args, **kwargs):
        reached.append(True)
        raise AssertionError("masked or rejected local input reached secret/config access")

    monkeypatch.setattr(CredentialResolver, "__init__", forbidden)
    monkeypatch.setattr(CredentialResolver, "_ksm_store", forbidden)
    monkeypatch.setattr(CredentialResolver, "_known_ksm_secrets", forbidden)
    monkeypatch.setattr(ksm, "_resolve_config_path", forbidden)
    monkeypatch.setattr(ksm, "_ksm_known_secrets", forbidden)
    monkeypatch.setattr(ksm.KsmSecretStore, "client", forbidden)
    monkeypatch.setattr(ksm.KsmSecretStore, "get_records", forbidden)
    monkeypatch.setattr(cmd_env, "resolve_ksm_value", forbidden)
    return reached


def _fix3_env_budget_file(tmp_path, monkeypatch, case):
    import yaml

    document = _fix3_env_document()
    suffix = ".yaml"
    pattern = "node budget"
    if case.startswith("bytes"):
        monkeypatch.setenv("KEEPER_MANIFEST_MAX_MANIFEST_BYTES", "200")
        document["padding"] = "x" * 2048
        suffix = ".json" if case == "bytes-json" else ".yaml"
        pattern = "KEEPER_MANIFEST_MAX_MANIFEST_BYTES"
    elif case == "json-nodes":
        suffix = ".json"
        document["nodes"] = ["x"] * 100_001
    raw = json.dumps(document) if suffix == ".json" else yaml.safe_dump(document)
    if case == "dag":
        raw += "a0: &a0 [x]\n" + "".join(
            f"a{i}: &a{i} [*a{i - 1}, *a{i - 1}]\n" for i in range(1, 26)
        )
    elif case == "cycle":
        raw += "cycle: &loop [*loop]\n"
        pattern = "cyclic"
    elif case == "depth":
        monkeypatch.setenv("KEEPER_MANIFEST_MAX_PARSE_DEPTH", "8")
        raw += "nested: " + "[" * 10 + "x" + "]" * 10 + "\n"
        pattern = "KEEPER_MANIFEST_MAX_PARSE_DEPTH"
    elif case == "aliases":
        monkeypatch.setenv("KEEPER_MANIFEST_MAX_YAML_ALIASES", "1")
        raw += "seed: &seed [x]\nitems: [*seed, *seed]\n"
        pattern = "aliases"
    path = tmp_path / f"env{suffix}"
    path.write_text(raw, encoding="utf-8")
    return path, pattern


@pytest.mark.parametrize("automatic", [False, True], ids=["explicit", "automatic"])
@pytest.mark.parametrize(
    "case", ["bytes-yaml", "bytes-json", "dag", "cycle", "depth", "aliases", "json-nodes"]
)
def test_fix3_ag02_env_limits_precede_traversal(tmp_path, monkeypatch, automatic, case) -> None:
    from keeper_manifest.core.errors import ManifestError
    from keeper_manifest.core.manifest_loader import merge_manifest_documents

    path, pattern = _fix3_env_budget_file(tmp_path, monkeypatch, case)
    original = path.read_bytes()
    with pytest.raises((ManifestError, ValueError), match=pattern):
        merge_manifest_documents([path])
    secrets = _fix3_forbid_secret_access(monkeypatch)
    walked = []

    def forbidden_walk(*args, **kwargs):
        walked.append(True)
        raise AssertionError("unchecked input reached env traversal")

    monkeypatch.setattr(cmd_env, "collect_env_mappings", forbidden_walk)
    monkeypatch.chdir(tmp_path)
    args = ["--provider", "commander", "env"]
    if not automatic:
        args += ["--manifest", str(path)]
    result = CliRunner().invoke(main, args, catch_exceptions=False)

    assert result.exit_code == 1, result.output
    assert walked == [], "env traversed input already refused by the shared checked reader"
    assert secrets == []
    assert pattern in result.output
    assert "SAFE_VAR=" not in result.output
    assert path.read_bytes() == original


@pytest.mark.parametrize("reader", ["load", "find"])
@pytest.mark.parametrize("case", ["bytes-yaml", "dag"])
def test_fix3_ag02_both_env_readers_enforce_limits(tmp_path, monkeypatch, reader, case) -> None:
    from keeper_manifest.core.errors import ManifestError

    path, pattern = _fix3_env_budget_file(tmp_path, monkeypatch, case)
    reached = _fix3_forbid_secret_access(monkeypatch)
    with pytest.raises((ManifestError, ValueError), match=pattern):
        if reader == "load":
            cmd_env._load_manifest(path)
        else:
            cmd_env._find_manifest_with_refs(tmp_path)
    assert reached == []


@pytest.mark.parametrize("suffix", [".yaml", ".json"])
@pytest.mark.parametrize("automatic", [False, True])
@pytest.mark.parametrize("provider,reveal", [("commander", False), ("mock", False), ("mock", True)])
def test_fix3_ag02_valid_raw_env_controls_remain_zero_access(
    tmp_path, monkeypatch, suffix, automatic, provider, reveal
) -> None:
    import yaml

    document = _fix3_env_document()
    path = tmp_path / f"env{suffix}"
    path.write_text(
        json.dumps(document) if suffix == ".json" else yaml.safe_dump(document), encoding="utf-8"
    )
    reached = _fix3_forbid_secret_access(monkeypatch)
    assert cmd_env._load_manifest(path) == document
    assert cmd_env._find_manifest_with_refs(tmp_path) == path
    monkeypatch.chdir(tmp_path)
    args = ["--provider", provider, "env"]
    if not automatic:
        args += ["--manifest", str(path)]
    if reveal:
        args.append("--reveal")
    result = CliRunner().invoke(main, args, catch_exceptions=False)

    if automatic and reveal:
        assert result.exit_code != 0
        assert "--reveal requires an explicit" in result.output
        assert reached == []
        return

    assert result.exit_code == 0, result.output
    assert (f"SAFE_VAR=<mock:{UID}>" if reveal else "SAFE_VAR=********") in result.output
    assert reached == []


def test_fix3_ag02_empty_automatic_discovery_stays_zero_access(tmp_path, monkeypatch) -> None:
    reached = _fix3_forbid_secret_access(monkeypatch)
    monkeypatch.chdir(tmp_path)
    assert cmd_env._find_manifest_with_refs(tmp_path) is None
    result = CliRunner().invoke(main, ["--provider", "mock", "env"], catch_exceptions=False)
    assert result.exit_code == 0, result.output
    assert reached == []


@pytest.mark.parametrize("entrypoint", ["env", "core"])
@pytest.mark.parametrize(
    "bad",
    ["", "   ", None, ["UID:password"], {"uid": "UID"}, True, 17],
    ids=["empty", "space", "null", "list", "dict", "bool", "number"],
)
def test_fix3_ag03_malformed_later_raw_ref_refuses_before_access(
    tmp_path, monkeypatch, entrypoint, bad
) -> None:
    import copy

    from keeper_manifest.core import credential_refs
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.secrets import ksm
    from tests.test_credential_refs import _km20_resolver

    resolver, store, _, fetches = _km20_resolver(monkeypatch, tmp_path)
    access = []
    client = store.client
    config = ksm._resolve_config_path

    def store_spy(self):
        access.append("store")
        return store

    def client_spy():
        access.append("client")
        return client()

    def config_spy(path):
        access.append("config")
        return config(path)

    def scrub_spy(*args, **kwargs):
        access.append("scrub-config")
        return set()

    monkeypatch.setattr(credential_refs.CredentialResolver, "_ksm_store", store_spy)
    monkeypatch.setattr(store, "client", client_spy)
    monkeypatch.setattr(ksm, "_resolve_config_path", config_spy)
    monkeypatch.setattr(credential_refs.CredentialResolver, "_known_ksm_secrets", scrub_spy)
    monkeypatch.setattr(ksm, "_ksm_known_secrets", scrub_spy)
    document = {
        "env": [
            {"name": "A_VALID", "password_ksm_ref": f"{UID}:password"},
            {"name": "Z_INVALID", "password_ksm_ref": bad},
        ]
    }
    original = copy.deepcopy(document)
    if entrypoint == "env":
        path = tmp_path / "refs.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        before = path.read_bytes()
        result = CliRunner().invoke(
            main,
            ["--provider", "commander", "env", "--manifest", str(path), "--reveal"],
            catch_exceptions=False,
        )
        assert result.exit_code in (1, 5), "malformed later reference was silently omitted"
        assert "A_VALID=" not in result.output
        assert "first-a-password" not in result.output
        assert path.read_bytes() == before
    else:
        with pytest.raises((ValueError, CapabilityError)):
            credential_refs.resolve_manifest_credentials(document, resolver)
    assert access == [], "raw reference was omitted/coerced before complete validation"
    assert fetches == []
    assert document == original


def test_fix3_ag03_valid_colon_label_batch_is_fresh_and_keeps_input(tmp_path, monkeypatch) -> None:
    from keeper_manifest.core.credential_refs import CredentialResolver
    from tests.test_credential_refs import _KM20_A, _KM20_B, _km20_resolver

    _, store, client_class, calls = _km20_resolver(monkeypatch, tmp_path)
    client_class.records[_KM20_B].dict["custom"][0]["label"] = "api:key"
    monkeypatch.setattr(CredentialResolver, "_ksm_store", lambda self: store)
    path = tmp_path / "valid-refs.json"
    path.write_text(
        json.dumps(
            {
                "env": [
                    {"name": "A_PASSWORD", "password_ksm_ref": f"{_KM20_A}:password"},
                    {"name": "B_KEY", "value_ksm_ref": f"{_KM20_B}:text:api:key"},
                ]
            }
        ),
        encoding="utf-8",
    )
    before = path.read_bytes()
    args = ["--provider", "commander", "env", "--manifest", str(path), "--reveal"]
    first = CliRunner().invoke(main, args, catch_exceptions=False)
    client_class.records[_KM20_B].dict["custom"][0]["value"] = ["synthetic-next-label-value"]
    second = CliRunner().invoke(main, args, catch_exceptions=False)

    assert first.exit_code == second.exit_code == 0
    assert "B_KEY=first-b-key" in first.output
    assert "B_KEY=synthetic-next-label-value" in second.output
    assert len(calls) == 2
    assert all(len(call) == 2 and set(call) == {_KM20_A, _KM20_B} for call in calls)
    assert path.read_bytes() == before


def _km20_env_manifest(tmp_path, *, invalid=False):
    from tests.test_credential_refs import _KM20_A, _KM20_B

    path = tmp_path / "env-operation.json"
    path.write_text(
        json.dumps(
            {
                "env": [
                    {"name": "A_PASSWORD", "password_ksm_ref": f"{_KM20_A}:password"},
                    {"name": "B_KEY", "value_ksm_ref": f"{_KM20_B}:text:api-key"},
                    {
                        "name": "Z_LOGIN",
                        "value_ksm_ref": ":password" if invalid else f"{_KM20_A}:login",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    return path


def test_km20_env_commander_reveal_uses_one_fresh_batch_per_invocation(
    tmp_path, monkeypatch
) -> None:
    from keeper_manifest.core.credential_refs import CredentialResolver
    from tests.test_credential_refs import _KM20_A, _KM20_B, _km20_records, _km20_resolver

    _, store, client_class, calls = _km20_resolver(monkeypatch, tmp_path)
    monkeypatch.setattr(CredentialResolver, "_ksm_store", lambda self: store)
    manifest = _km20_env_manifest(tmp_path)
    original = manifest.read_bytes()
    args = ["--provider", "commander", "env", "--manifest", str(manifest), "--reveal", "--export"]
    first = CliRunner().invoke(main, args, catch_exceptions=False)
    client_class.records = _km20_records("second")
    second = CliRunner().invoke(main, args, catch_exceptions=False)

    for result, revision in ((first, "first"), (second, "second")):
        assert result.exit_code == 0, result.output
        assert f"export A_PASSWORD={revision}-a-password" in result.output
        assert f"export B_KEY={revision}-b-key" in result.output
        assert f"export Z_LOGIN={revision}-a-login" in result.output
    assert manifest.read_bytes() == original
    assert len(calls) == 2, f"expected one batch per invocation, got {calls}"
    assert all(len(call) == 2 and set(call) == {_KM20_A, _KM20_B} for call in calls)


def test_km20_env_invalid_later_ref_fetches_nothing_and_prints_no_partial_values(
    tmp_path, monkeypatch
) -> None:
    from keeper_manifest.core.credential_refs import CredentialResolver
    from tests.test_credential_refs import _km20_resolver

    _, store, _, calls = _km20_resolver(monkeypatch, tmp_path)
    monkeypatch.setattr(CredentialResolver, "_ksm_store", lambda self: store)
    manifest = _km20_env_manifest(tmp_path, invalid=True)
    result = CliRunner().invoke(
        main,
        ["--provider", "commander", "env", "--manifest", str(manifest), "--reveal"],
        catch_exceptions=False,
    )

    assert result.exit_code in (1, 5), result.output
    assert calls == [], "env fetched valid earlier refs before validating later notation"
    assert "first-a-password" not in result.output
    assert "first-b-key" not in result.output
    assert "A_PASSWORD=" not in result.output


@pytest.mark.parametrize("provider,reveal", [("commander", False), ("mock", False), ("mock", True)])
def test_km20_env_masked_and_mock_modes_do_zero_config_or_client_reads(
    tmp_path, monkeypatch, provider, reveal
) -> None:
    from keeper_manifest.core.credential_refs import CredentialResolver
    from keeper_manifest.secrets import ksm

    manifest = _km20_env_manifest(tmp_path)
    calls = []

    def forbidden(*args, **kwargs):
        calls.append(True)
        raise AssertionError("masked/mock env touched KSM config, client, or resolver")

    monkeypatch.setattr(CredentialResolver, "__init__", forbidden)
    monkeypatch.setattr(ksm, "_resolve_config_path", forbidden)
    monkeypatch.setattr(ksm, "_ksm_known_secrets", forbidden)
    monkeypatch.setattr(ksm.KsmSecretStore, "client", forbidden)
    monkeypatch.setattr(cmd_env, "resolve_ksm_value", forbidden)
    args = ["--provider", provider, "env", "--manifest", str(manifest)]
    if reveal:
        args.append("--reveal")
    result = CliRunner().invoke(main, args, catch_exceptions=False)

    assert result.exit_code == 0, result.output
    assert "A_PASSWORD=" in result.output
    assert ("<mock:" if reveal else "********") in result.output
    assert calls == []


def test_km20_env_late_resolution_failure_does_not_print_partial_secrets(
    tmp_path, monkeypatch
) -> None:
    manifest = _km20_env_manifest(tmp_path)
    calls = []

    def patched_seam(notation):
        from keeper_manifest.core.errors import CapabilityError

        calls.append(notation)
        if len(calls) == 2:
            raise CapabilityError(reason="synthetic later resolution failure")
        return "synthetic-partial-secret"

    monkeypatch.setattr(cmd_env, "resolve_ksm_value", patched_seam)
    result = CliRunner().invoke(
        main,
        ["--provider", "commander", "env", "--manifest", str(manifest), "--reveal"],
        catch_exceptions=False,
    )

    assert result.exit_code == 5, result.output
    assert len(calls) == 2
    assert "synthetic-partial-secret" not in result.output
    assert "A_PASSWORD=" not in result.output


def test_env_masks_values_by_default(tmp_path) -> None:
    manifest = tmp_path / "env.yaml"
    manifest.write_text(
        f"""
schema: ai-token.v1
name: env-test
env:
  DB_PASSWORD:
    password_ksm_ref: {UID}
""",
        encoding="utf-8",
    )

    result = CliRunner().invoke(main, ["env", "--manifest", str(manifest)])

    assert result.exit_code == 0, result.output
    assert "DB_PASSWORD=********" in result.output
    assert UID not in result.output


def test_env_reveal_shows_values(tmp_path, monkeypatch) -> None:
    manifest = tmp_path / "env.yaml"
    manifest.write_text(
        f"""
schema: ai-token.v1
name: env-test
env:
  - name: API_TOKEN
    value_ksm_ref: {UID}
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(cmd_env, "resolve_ksm_value", lambda _notation: "actual-secret")

    result = CliRunner().invoke(
        main,
        ["--provider", "commander", "env", "--manifest", str(manifest), "--reveal"],
    )

    assert result.exit_code == 0, result.output
    assert "WARNING: --reveal prints sensitive values" in result.output
    assert "API_TOKEN=actual-secret" in result.output


def test_env_export_format(tmp_path, monkeypatch) -> None:
    manifest = tmp_path / "env.yaml"
    manifest.write_text(
        f"""
schema: ai-token.v1
name: env-test
env:
  - name: API_TOKEN
    value_ksm_ref: {UID}
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(cmd_env, "resolve_ksm_value", lambda _notation: "two words")

    result = CliRunner().invoke(
        main,
        ["--provider", "commander", "env", "--manifest", str(manifest), "--reveal", "--export"],
    )

    assert result.exit_code == 0, result.output
    assert "export API_TOKEN='two words'" in result.output


def test_c1d_05_env_refuses_service_provider_without_mock_fallback(tmp_path, monkeypatch) -> None:
    import json

    import pytest

    from keeper_manifest.core.errors import CapabilityError

    manifest = tmp_path / "synthetic.json"
    manifest.write_text(
        json.dumps(
            {"items": [{"name": "DEMO_PASSWORD", "password_ksm_ref": f"{UID}/field/password"}]}
        ),
        encoding="utf-8",
    )
    called = False

    def forbid_resolver(_notation: str) -> str:
        nonlocal called
        called = True
        return "should-not-be-called"

    monkeypatch.setattr(cmd_env, "resolve_ksm_value", forbid_resolver)

    for extra_flags in (["--export", "--reveal"], []):
        res = CliRunner().invoke(
            main,
            ["--provider", "service", "env", "--manifest", str(manifest), *extra_flags],
        )
        assert res.exit_code == 5, res.output
        assert "<mock:" not in res.output
        assert "DEMO_PASSWORD=" not in res.output
        assert UID not in res.output
        assert called is False

    mapping = cmd_env.EnvMapping(
        "DEMO_PASSWORD", "password_ksm_ref", f"{UID}/field/password", "items[0]"
    )
    with pytest.raises(CapabilityError):
        cmd_env._value_for_mapping(mapping, provider="service", reveal=True)
