# Dogfood harness (offline + alignment probes)

`run_dogfood.sh` exercises:

1. `validate` + `plan --provider mock` on bundled vault/sharing examples (`.venv-e2e`)
2. Alignment unit probes for Commander **18.0.13** pin + `upstream/release` wiring
   (KC-1361 CONFLICT, tree JSON ACL parse, propertyFile schema, service 429,
   NSF fixtures)

## Semantics

| Result | Meaning |
|---|---|
| PASS plan exit 0 | Clean plan (no changes) |
| PASS plan exit 2, `conflict=0` | Pending creates/updates - healthy |
| FAIL plan with conflicts | Unexpected CONFLICT rows |
| SKIP | Offline mock PAM (not supported) |

Evidence: `/tmp/km-dogfood-evidence-*` with `SUMMARY.md` (includes git SHA + Commander version).

```bash
bash scripts/dogfood/run_dogfood.sh
# or:
bash scripts/dogfood/run_dogfood.sh /tmp/my-evidence
```

## Lab pin

Operator lab state is mirrored in:

- the keeper-manifest lab pin JSON under the operator config directory
- DSK profile metadata for lab and msplab (`keeper_manifest_sha`)
- smoke profile JSON for default, lab, and msplab (`repo_sha`)

These should match the checkout SHA after each land. Published Commander pin remains
`keepercommander==18.0.13`. Release-tip tree JSON ACL path is probe-gated
(`KEEPER_MANIFEST_PREVIEW_TREE_JSON=1` or `tree --help` detection on tip install).
