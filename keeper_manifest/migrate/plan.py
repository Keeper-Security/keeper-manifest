"""Migration plan: from scanned credentials to a keeper-vault.v1 manifest + per-file rewrite plan.

A MigrationPlan contains:
  - vault_manifest   — keeper-vault.v1 YAML dict ready to apply (generate: true, no values)
  - file_plans        — per-file list of line rewrites + SDK snippet
  - uid_map           — key_name → uid_ref mapping for apply step
  - env_var_map       — key_name → env-var name mapping

Saved as a directory:
  <output>/
    vault-import.yaml           ← apply this to create KSM records
    rewrite-plan.json           ← machine-readable plan for migrate apply
    uid-map.yaml                ← starts with PASTE_UID_HERE placeholders; fill in after apply
    MIGRATION-GUIDE.md          ← human-readable walkthrough

The emitted `uid-map.yaml` is the SAME file `migrate apply --uid-map` consumes.
It ships with `PASTE_UID_HERE` placeholders so the apply path can detect the
"not-yet-filled" state — `load_uid_map` in `migrate/rewriter.py` filters those
out, leaving the apply with an empty map and producing the operator warning
in `cmd_migrate.py::migrate_apply`. The "uid-map-template.yaml" name used by
earlier versions has been retired in favour of one consistent name end-to-end.
"""

from __future__ import annotations

import json
import re
import textwrap
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from keeper_manifest.migrate.scanner import CredentialCandidate, deduplicate, group_by_file

# ── Data model ────────────────────────────────────────────────────────────────

@dataclass
class LineRewrite:
    """A proposed change to a single source line."""
    line_number: int
    original_preview: str   # original line with value redacted
    replacement: str        # the new line content
    uid_ref: str            # vault record uid_ref this ref resolves to
    ref_notation: str       # e.g. "env:DATABASE_PASSWORD" or "UID:password"
    note: str = ""          # human-readable explanation


@dataclass
class FileMigrationPlan:
    """Migration plan for a single source file."""
    source_file: Path
    file_type: str
    line_rewrites: list[LineRewrite]
    sdk_snippet: str            # language-specific KSM SDK boilerplate
    extra_files: dict[str, str] # extra files to write (e.g. ksm-env.sh) path→content
    notes: list[str]
    manual_steps: list[str]     # steps the human must take (can't automate)


@dataclass
class MigrationPlan:
    """Complete migration plan for a codebase."""
    source_root: Path
    candidates: list[CredentialCandidate]
    file_plans: list[FileMigrationPlan]
    vault_manifest: dict[str, Any]      # keeper-vault.v1 dict
    uid_map: dict[str, str]             # key_name_upper → uid_ref (filled after apply)
    env_var_map: dict[str, str]         # key_name_upper → env_var_name
    vault_folder_slug: str = "ksm-migrated"
    """User-facing folder slug for the migration. Consumed by
    ``_build_folders_manifest`` when emitting the companion
    ``vault-folders.yaml`` (``keeper-vault-sharing.v1`` shape).
    Default mirrors the ``build_plan(vault_folder=...)`` default."""

    @property
    def total_credentials(self) -> int:
        return len(self.candidates)

    @property
    def unique_keys(self) -> int:
        return len(deduplicate(self.candidates))

    @property
    def critical_count(self) -> int:
        return sum(1 for c in self.candidates if c.severity == "CRITICAL")


# ── Plan builder ─────────────────────────────────────────────────────────────

def build_plan(
    candidates: list[CredentialCandidate],
    source_root: Path,
    *,
    app_name: str = "my-app",
    vault_folder: str = "ksm-migrated",
) -> MigrationPlan:
    """Build a complete migration plan from scan results.

    Args:
        candidates:    Output of scanner.scan_path().
        source_root:   Root directory of the scanned project.
        app_name:      Short name used in vault record titles and uid_refs.
        vault_folder:  Folder uid_ref for all generated KSM records.
    """
    unique = deduplicate(candidates)

    # Build the vault manifest
    vault_manifest = _build_vault_manifest(unique, app_name=app_name, vault_folder=vault_folder)

    # uid_map: key_name_upper → uid_ref
    uid_map = {
        c.key_name.upper().replace("-", "_"): c.suggested_uid_ref
        for c in unique
    }
    env_var_map = {
        c.key_name.upper().replace("-", "_"): c.suggested_env_var
        for c in unique
    }

    # Build per-file plans
    by_file = group_by_file(candidates)
    file_plans: list[FileMigrationPlan] = []
    for file_path, file_candidates in sorted(by_file.items()):
        plan = _build_file_plan(file_path, file_candidates, uid_map, env_var_map, source_root)
        file_plans.append(plan)

    return MigrationPlan(
        source_root=source_root,
        candidates=candidates,
        file_plans=file_plans,
        vault_manifest=vault_manifest,
        uid_map=uid_map,
        env_var_map=env_var_map,
        vault_folder_slug=vault_folder,
    )


def save_plan(plan: MigrationPlan, output_dir: Path) -> None:
    """Write all migration artifacts to *output_dir*."""
    output_dir.mkdir(parents=True, exist_ok=True)

    import yaml  # noqa: PLC0415

    # vault-import.yaml
    vault_path = output_dir / "vault-import.yaml"
    vault_path.write_text(
        "# ── KSM Migration: Vault Import ──────────────────────────────────────────────\n"
        "# This manifest creates KSM records for all migrated credentials.\n"
        "# Credentials are auto-generated (generate: true) — no values in this file.\n"
        "#\n"
        "# STEP 1: Apply this manifest to create the KSM records:\n"
        "#   keeper-manifest apply vault-import.yaml\n"
        "#\n"
        "# STEP 2: Fill in uid-map.yaml with UIDs from KSM, then:\n"
        "#   keeper-manifest migrate apply ./ --uid-map uid-map.yaml\n"
        "# ────────────────────────────────────────────────────────────────────────────\n\n"
        + yaml.dump(plan.vault_manifest, default_flow_style=False, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )

    # rewrite-plan.json
    plan_data = {
        "source_root": str(plan.source_root),
        "uid_map": plan.uid_map,
        "env_var_map": plan.env_var_map,
        "file_plans": [_serialize_file_plan(fp) for fp in plan.file_plans],
    }
    (output_dir / "rewrite-plan.json").write_text(
        json.dumps(plan_data, indent=2),
        encoding="utf-8",
    )

    # uid-map.yaml — emitted with PASTE_UID_HERE placeholders. The apply path
    # detects template values and refuses to rewrite until the operator fills
    # them in (see migrate/rewriter.py::_uid_map_has_real_uids).
    uid_template_lines = [
        "# ── UID Map ─────────────────────────────────────────────────────────────────\n",
        "# After applying vault-import.yaml, replace every PASTE_UID_HERE below with\n",
        "# the real KSM record UID. Find UIDs via: keeper-manifest ksm-ref list\n",
        "# Then run: keeper-manifest migrate apply ./ --uid-map uid-map.yaml\n",
        "#\n",
        "# This file IS what `--uid-map` consumes; do not rename it.\n",
        "# ────────────────────────────────────────────────────────────────────────────\n\n",
    ]
    uid_template: dict[str, str] = {}
    for key_upper, uid_ref in plan.uid_map.items():
        uid_template[uid_ref] = "PASTE_UID_HERE"
    uid_template_lines.append(
        yaml.dump(uid_template, default_flow_style=False, sort_keys=True)
    )
    (output_dir / "uid-map.yaml").write_text(
        "".join(uid_template_lines), encoding="utf-8"
    )

    # Extra files from file plans (e.g. ksm-env.sh)
    for fp in plan.file_plans:
        for rel_path, content in fp.extra_files.items():
            extra = output_dir / rel_path
            extra.parent.mkdir(parents=True, exist_ok=True)
            extra.write_text(content, encoding="utf-8")
            extra.chmod(0o755)

    # vault-folders.yaml — companion `keeper-vault-sharing.v1` manifest.
    # The migrated records in vault-import.yaml land at the operator's
    # declarative folder (auto-created `keeper-manifest` if neither
    # ``--folder-uid`` nor ``KEEPER_DECLARATIVE_FOLDER`` is set). This
    # companion emits a parked-but-correct user folder that the operator
    # can apply to group migrated records under a named folder in the
    # Vault Web UI ("ksm-migrated" by default). Until V9b ships the
    # record-to-folder placement lifecycle, records still land at the
    # declarative folder root; this file is the future-compatible hook.
    folders_manifest = _build_folders_manifest(plan)
    if folders_manifest is not None:
        (output_dir / "vault-folders.yaml").write_text(
            "# ── KSM Migration: Vault Folders (companion) ────────────────────────────\n"
            "# Optional companion to vault-import.yaml. Validates against\n"
            "# keeper-vault-sharing.v1 (folders[] block; sharing_folder resource\n"
            "# type). Applying creates a single named user folder so the migrated\n"
            "# records can be grouped in the Vault Web UI.\n"
            "#\n"
            "# Apply order:\n"
            "#   1. keeper-manifest apply vault-import.yaml       # creates records\n"
            "#   2. keeper-manifest apply vault-folders.yaml       # creates folder\n"
            "#\n"
            "# Record-to-folder placement (`share_folders[].kind=record`) is\n"
            "# scaffold-only pending V9b; until it lands, this companion creates\n"
            "# the folder and you move records into it via the Vault Web UI.\n"
            "# ────────────────────────────────────────────────────────────────────────\n\n"
            + yaml.dump(
                folders_manifest,
                default_flow_style=False,
                sort_keys=False,
                allow_unicode=True,
            ),
            encoding="utf-8",
        )

    # MIGRATION-GUIDE.md
    (output_dir / "MIGRATION-GUIDE.md").write_text(
        _render_guide(plan),
        encoding="utf-8",
    )


# ── Vault manifest builder ────────────────────────────────────────────────────

def _build_vault_manifest(
    unique_candidates: list[CredentialCandidate],
    *,
    app_name: str,
    vault_folder: str,
) -> dict[str, Any]:
    records = []
    for c in unique_candidates:
        # Determine Keeper field type from pattern
        field_type = _pattern_to_field_type(c.pattern_type, c.key_name)
        record: dict[str, Any] = {
            "uid_ref": c.suggested_uid_ref,
            "type": "login",
            "title": c.suggested_title,
            "fields": [
                {
                    "type": field_type,
                    "generate": True,     # never commit values
                }
            ],
        }
        # Add login field for credentials that need it
        if c.key_name.lower() in ("database_url", "connection_string", "dsn"):
            record["fields"].append({"type": "url", "value": []})
        records.append(record)

    # Folders are intentionally omitted: keeper-vault.v1 does not support a
    # top-level folders block (folder organisation lives in keeper-vault-sharing.v1).
    # The `vault_folder` slug is consumed by `_build_folders_manifest` instead.
    _ = (vault_folder, app_name)
    return {
        "schema": "keeper-vault.v1",
        "records": records,
    }


def _build_folders_manifest(plan: MigrationPlan) -> dict[str, Any] | None:
    """Build the companion `keeper-vault-sharing.v1` folders manifest.

    Emits a single `folders[]` entry (a user folder) named after the
    plan's vault_folder. Returns None when the migration produced no
    records (empty plan → no companion needed). The body validates clean
    against `keeper-vault-sharing.v1` — assertion locked by
    `tests/test_migrate.py::test_folders_companion_validates_against_sharing_schema`.

    Trade-off with V9b: until the record-to-folder placement lifecycle
    ships (`share_folders[].kind=record`), records still land at the
    operator's declarative folder, not inside this named folder. Operators
    can move them via the Vault Web UI; the named folder is the
    forward-compatible hook for the automated placement.
    """
    if not plan.vault_manifest.get("records"):
        return None
    # Pull the slug back out of the saved plan. ``_build_vault_manifest``
    # currently drops it into the unused-args tuple; we recover it from the
    # plan struct via the env-var-map naming convention or fall back to a
    # stable default. ``MigrationPlan`` carries this on the plan itself
    # rather than tunnelling through, so the call site stays simple.
    slug = getattr(plan, "vault_folder_slug", "") or "ksm-migrated"
    uid_ref = f"migrate.folder.{_slugify(slug)}"
    return {
        "schema": "keeper-vault-sharing.v1",
        "folders": [
            {
                "uid_ref": uid_ref,
                "path": slug,
            },
        ],
    }


def _slugify(value: str) -> str:
    """Lowercase, dashed slug suitable for a uid_ref segment."""
    return re.sub(r"[^a-zA-Z0-9_.-]+", "-", value.strip()).strip("-").lower() or "migrated"


def _pattern_to_field_type(pattern_type: str, key_name: str) -> str:
    key_lower = key_name.lower()
    if pattern_type == "pem_private_key" or "ssh_key" in key_lower or "private_key" in key_lower:
        return "keyPair"
    if "token" in key_lower or "bearer" in pattern_type:
        return "secret"
    if "url" in key_lower or "dsn" in key_lower or "connection" in key_lower:
        return "url"
    if "username" in key_lower or "user" in key_lower:
        return "login"
    return "password"


# ── Per-file plan builder ─────────────────────────────────────────────────────

def _build_file_plan(
    file_path: Path,
    candidates: list[CredentialCandidate],
    uid_map: dict[str, str],
    env_var_map: dict[str, str],
    source_root: Path,
) -> FileMigrationPlan:
    file_type = candidates[0].file_type if candidates else "unknown"

    from keeper_manifest.migrate.transformers import get_transformer  # noqa: PLC0415
    transformer = get_transformer(file_type)
    return transformer.build_file_plan(file_path, candidates, uid_map, env_var_map, source_root)


def _serialize_file_plan(fp: FileMigrationPlan) -> dict[str, Any]:
    return {
        "source_file": str(fp.source_file),
        "file_type": fp.file_type,
        "line_rewrites": [asdict(r) for r in fp.line_rewrites],
        "sdk_snippet": fp.sdk_snippet,
        "extra_files": fp.extra_files,
        "notes": fp.notes,
        "manual_steps": fp.manual_steps,
    }


# ── Guide renderer ────────────────────────────────────────────────────────────

def _render_guide(plan: MigrationPlan) -> str:
    files_summary = "\n".join(
        f"  - `{fp.source_file.name}` ({len(fp.line_rewrites)} credential(s))"
        for fp in plan.file_plans
    )
    manual_steps = []
    for fp in plan.file_plans:
        for step in fp.manual_steps:
            manual_steps.append(f"  - [{fp.source_file.name}] {step}")

    return textwrap.dedent(f"""\
        # KSM Migration Guide

        Generated by `keeper-manifest migrate plan`.

        ## What was found

        **{plan.total_credentials}** credential(s) across **{len(plan.file_plans)}** file(s):

        {files_summary}

        ---

        ## Migration steps

        ### Step 1: Create KSM records

        ```bash
        keeper-manifest apply vault-import.yaml
        ```

        This creates {plan.unique_keys} KSM record(s) with auto-generated passwords.
        The actual credential values are set by the `generate: true` flag — no
        plain-text values ever enter this file or git history.

        ### Step 1b (optional): Group migrated records under a named folder

        ```bash
        keeper-manifest apply vault-folders.yaml
        ```

        Companion manifest (validates against `keeper-vault-sharing.v1`). Creates
        the user folder `{plan.vault_folder_slug}` so the migrated records can be
        grouped in the Vault Web UI. Skip if you prefer records to live at the
        operator project folder root.

        Note: until the V9b record-to-folder placement lifecycle ships, records
        from Step 1 still land at the declarative folder root; this step creates
        the named folder you'll move them into manually via the Web UI.

        ### Step 2: Get the UIDs of newly created records

        ```bash
        keeper-manifest ksm-ref list
        ```

        Open `uid-map.yaml` and replace every `PASTE_UID_HERE` value with the
        real KSM UID from the previous step. The file is emitted with that
        exact name — there is no separate template file to rename.

        ### Step 3: Rewrite your source files

        ```bash
        keeper-manifest migrate apply ./ --uid-map uid-map.yaml
        ```

        This updates each source file to reference KSM instead of embedding values.

        ### Step 4 (optional): Inject KSM SDK into your code

        ```bash
        keeper-manifest migrate inject-sdk {plan.source_root}/
        ```

        ---

        ## Manual steps required

        Some changes cannot be automated safely:

        {''.join(manual_steps) or '  *(none — all changes can be automated)*'}

        ---

        ## Security reminders

        - Never commit `uid-map.yaml` with real UIDs unless using `password_ksm_ref` notation.
        - Run `.env` files through `.gitignore` after migration.
        - Rotate all migrated credentials after confirming KSM access works.
        - Run `git log --all -S "CREDENTIAL_STRING" -- .` to verify no values are in git history.
    """)
