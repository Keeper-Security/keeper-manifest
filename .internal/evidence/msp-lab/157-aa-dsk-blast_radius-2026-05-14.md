# 157 — `dsk.blast_radius` interpretation

**Tool**: `dsk.blast_radius` (read-only). **Args**: `record_uid="rec.db.prod"`. **Status**: green.

`blast_radius` is the **safety preflight** tool — before any propose_rotation/revoke/offboard the LLM should call this to surface adjacent records that share principals (transitive blast). Here `rec.db.prod` is granted to `p.alice` + `team.ops`; the only other record (`rec.api.deploy`) shares `team.ops`, so it is flagged as a downstream record. The `dependency_graph` payload (nodes + edges) is a machine-readable graph the operator UI can render directly. In a real demo this output is what stops an agent from blindly cascading a rotation that would lock out an unrelated production service. This is the **single most important tool for governance** in the 9-tool surface.
