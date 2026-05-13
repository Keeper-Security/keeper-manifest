# 151 — `dsk.list_records` interpretation

**Tool**: `dsk.list_records` (read-only). **Args**: `{}` (no scope/kind filter). **Status**: green.

The DSK MCP returned both records declared in the bundled `sample.yaml` (`rec.db.prod`, `rec.api.deploy`), each annotated with `principals_count` (count of granted users+teams+roles), `last_rotated`, and `kind`. Secret values were not included; every row carries `redacted: true`. This is the entry point an AI agent uses to enumerate what it can reason about — it cannot read the actual credential material, only the metadata necessary to plan governance actions. The output proves the redactor is wired (no `password`, `token`, `secret_value` fields surfaced) and that the MCP server is currently pointing at the bundled fixture rather than a per-MC lab manifest.
