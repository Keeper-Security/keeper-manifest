# SCAFFOLD — `keeper_manifest/providers/_commander/`

## Purpose

Internal helper subpackage for `keeper_manifest.providers.commander_cli`. Hosts per-resource-family helper modules so `commander_cli.py` stays small. The leading underscore signals these modules are not a public API; only `commander_cli` and tests should import them.

`commander_cli.py` re-imports the symbols from each family module so existing references like `commander_cli._helper_name` continue to resolve for tests and sibling production modules.

## Files

| File | Family scope |
|---|---|
| `enterprise.py` | `keeper-enterprise.v1` Commander helpers. |
| `epm.py` | `keeper-epm.v1` Commander helpers. |
| `ksm.py` | `keeper-ksm.v1` Commander helpers. |
| `msp.py` | `msp-environment.v1` Commander helpers. |
| `pam_extended.py` | `keeper-pam-extended.v1` Commander helpers. |
| `rotation.py` | `rotation-policy.v1` Commander helpers. |
| `saas.py` | `keeper-saas-rotation.v1` Commander helpers. |
| `workflow.py` | `keeper-workflow.v1` Commander helpers. |

## Where to land new work

| Change | Land here |
|---|---|
| New Commander verb for an existing family | matching `<family>.py` module; re-export from `commander_cli.py` if needed. |
| New family helper | new `<family>.py` module; mirror in `commander_cli.py` and `_commander_mixins/` if it joins the mixin chain. |
| Shared helper across families | `_commander_mixins/` (mixin layer) or a small private module in this package. |

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| Helpers must be pure functions or `staticmethod` (no provider state captured at import) | available | helper signatures take explicit Commander handles. |
| Public surface remains `commander_cli.py` | available | leading-underscore package; no `__all__` re-exports outside the parent. |

## Sibling pointers

- Parent providers scaffold: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Mixin layer: [`../_commander_mixins/SCAFFOLD.md`](../_commander_mixins/SCAFFOLD.md)
- Capability matrix: [`../../../docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../../../docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)

## Reasoning notes

`commander_cli.py` previously held all family helpers in a single file, which made review and test discovery painful. Splitting into per-family modules keeps the public class small while keeping the import surface stable for tests that monkeypatch helpers.
