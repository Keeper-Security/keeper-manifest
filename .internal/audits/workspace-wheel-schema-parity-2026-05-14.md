# Workspace / Wheel Schema Parity — 2026-05-14

**Author**: Sibling-T  
**Method**: Compared `keeper_manifest/core/schemas/` (source tree) vs.
`dist/keeper_manifest-0.1.0-py3-none-any.whl` (wheel) and
`build/lib/keeper_manifest/core/schemas/` (local build dir) at HEAD.  
**Date**: 2026-05-14

---

## Key finding: `msp-target-admin-bootstrap.v1` schema missing from wheel

| Location | Has `msp-target-admin-bootstrap`? |
|----------|-----------------------------------|
| Source tree (`keeper_manifest/core/schemas/`) | YES |
| Wheel (`dist/keeper_manifest-0.1.0-py3-none-any.whl`) | **NO** |
| Local build dir (`build/lib/…`) | **NO** |

The schema was added by commit `425d0fe` (G1 "bootstrap family registration")
but the `dist/` wheel was built from an earlier state and has not been
rebuilt since.

---

## Full diff: source tree vs. wheel

### Directories in source tree but NOT in wheel

```
msp-target-admin-bootstrap/
  msp-target-admin-bootstrap.v1.schema.json
```

### Directories in wheel but NOT in source tree

None — the wheel is a strict subset of the source tree.

### Directories present in both

| Schema directory | Status |
|-----------------|--------|
| `enterprise/` | parity |
| `jit-access/` | parity |
| `keeper-drive/` | parity |
| `keeper-enterprise/` | parity |
| `keeper-k8s-eso/` | parity |
| `keeper-ksm/` | parity |
| `keeper-pam-extended/` | parity |
| `keeper-policy/` | parity |
| `keeper-privileged-access/` | parity |
| `keeper-saas-rotation/` | parity |
| `keeper-scim/` | parity |
| `keeper-vault/` | parity |
| `keeper-vault-sharing/` | parity |
| `ksm/` | parity |
| `msp-environment/` | parity |
| `pam-environment/` | parity (+ duplicate `pam-environment.v1.schema.json` at root level) |
| `pam-extended/` | parity |
| `pam_extended/` | parity |
| `rotation-policy/` | parity |
| `_meta/` | parity (`x-keeper-live-proof.schema.json`) |

### Other source-only items (expected, non-schema)

| Item | Notes |
|------|-------|
| `CONVENTIONS.md` | Operator reference doc; not included in wheel (by design) |
| `SCAFFOLD.md` | Operator scaffold doc; not included in wheel (by design) |
| `__pycache__/` | Bytecode; not included in wheel (by design) |

---

## Root cause: stale wheel

`pyproject.toml` has the correct glob:

```toml
[tool.setuptools.package-data]
"keeper_manifest" = ["py.typed"]
"keeper_manifest.core.schemas" = ["*.json", "**/*.json"]
```

This glob WILL include `msp-target-admin-bootstrap.v1.schema.json` when
the wheel is rebuilt from the current source tree. The existing
`dist/keeper_manifest-0.1.0-py3-none-any.whl` predates commit `425d0fe`.

---

## Fix

Rebuild the wheel after confirming G4-retry work is complete:

```bash
pip install build
python -m build
# Re-run parity check:
python - <<'EOF'
import zipfile
whl = "dist/keeper_manifest-0.1.0-py3-none-any.whl"
with zipfile.ZipFile(whl) as z:
    schemas = [n for n in z.namelist() if "schemas/" in n]
    assert any("msp-target-admin-bootstrap" in s for s in schemas), \
        "MISSING: msp-target-admin-bootstrap schema"
    print("PASS: msp-target-admin-bootstrap present in rebuilt wheel")
EOF
```

The rebuild is gated on G4-retry landing (the schema is already correct;
the wheel just needs to be rebuilt).

---

## Secondary finding: `pam-environment.v1.schema.json` duplication

The source tree has:
- `keeper_manifest/core/schemas/pam-environment.v1.schema.json` (root level)
- `keeper_manifest/core/schemas/pam-environment/pam-environment.v1.schema.json` (in subdir)

Both are present in the wheel. This is a pre-existing duplication, not
introduced by recent work. `load_schema_for_family("pam-environment.v1")`
uses the subdir path (via `SCHEMA_RESOURCE_BY_FAMILY`); the root-level file
appears to be a legacy path. Safe to leave as-is unless a cleanup pass
targets it.

---

## Evidence

Evidence file: `.internal/evidence/msp-lab/570-wheel-schema-parity-2026-05-14.txt`
(created by this dispatch).

```
Method: zipfile comparison of dist/keeper_manifest-0.1.0-py3-none-any.whl
Date:   2026-05-14
Result: MISSING msp-target-admin-bootstrap; all others present
Fix:    rebuild wheel after G4-retry landing
```
