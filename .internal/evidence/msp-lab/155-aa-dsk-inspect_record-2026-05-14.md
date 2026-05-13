# 155 — `dsk.inspect_record` interpretation

**Tool**: `dsk.inspect_record` (read-only). **Args**: `record_uid="rec.db.prod"`. **Status**: green.

Returned the full sanitised view of `rec.db.prod`: title, principals granted, rotation settings, active refusals. The `secret_value: DUMMY_SECRET_VALUE` field present in `sample.yaml` is **not** in the response — confirming the redactor strips both well-known fields (`password`, `token`, `totp_seed`) and ad-hoc value carriers (`secret_value`). `rotation_settings.cadence_days: 30` with `last_rotated: 2026-04-30` (from 150 output) means the record is well within its rotation window — the LLM would skip this for the propose_rotation pass.
