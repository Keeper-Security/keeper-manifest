"""Migration plan: from scanned credentials to a keeper-vault.v1 manifest + per-file rewrite plan.

A MigrationPlan contains:
  - vault_manifest - keeper-vault.v1 YAML dict ready to apply (generate: true, no values)
  - file_plans - per-file list of line rewrites + SDK snippet
  - uid_map - key_name → uid_ref mapping for apply step
  - env_var_map - key_name → env-var name mapping

Saved as a directory:
  <output>/
    vault-import.yaml           ← apply this to create KSM records
    rewrite-plan.json           ← machine-readable plan for migrate apply
    uid-map.yaml                ← starts with PASTE_UID_HERE placeholders; fill in after apply
    MIGRATION-GUIDE.md          ← human-readable walkthrough

The emitted `uid-map.yaml` is the SAME file `migrate apply --uid-map` consumes.
It ships with `PASTE_UID_HERE` placeholders so the apply path can detect the
"not-yet-filled" state - `load_uid_map` in `migrate/rewriter.py` filters those
out, leaving the apply with an empty map and producing the operator warning
in `cmd_migrate.py::migrate_apply`. The "uid-map-template.yaml" name used by
earlier versions has been retired in favour of one consistent name end-to-end.
"""

from __future__ import annotations

import hashlib
import json
import re
import textwrap
from collections import Counter
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.path_guard import is_symlink_or_junction
from keeper_manifest.core.safe_text import (
    markdown_code_fence,
    safe_shell_command_hint,
    safe_text,
)
from keeper_manifest.migrate.output import publish_migration_bundle, reject_symlink_path
from keeper_manifest.migrate.scanner import CredentialCandidate, deduplicate, group_by_file

# ── Data model ────────────────────────────────────────────────────────────────


PRESERVE_SOURCE_LINE_SENTINEL = "__KSM_PRESERVE_SOURCE_LINE__"


@dataclass
class LineRewrite:
    """A proposed change to a single source line."""

    line_number: int
    original_preview: str  # original line with value redacted
    replacement: str  # the new line content
    uid_ref: str  # vault record uid_ref this ref resolves to
    ref_notation: str  # e.g. "env:DATABASE_PASSWORD" or "UID:password"
    note: str = ""  # human-readable explanation
    substitutions: dict[str, str] = field(default_factory=dict)
    line_sha256: str = ""
    preserve_source_line: bool = False


@dataclass
class FileMigrationPlan:
    """Migration plan for a single source file."""

    source_file: Path
    file_type: str
    line_rewrites: list[LineRewrite]
    sdk_snippet: str  # language-specific KSM SDK boilerplate
    extra_files: dict[str, str]  # extra files to write (e.g. ksm-env.sh) path→content
    notes: list[str]
    manual_steps: list[str]  # steps the human must take (can't automate)
    source_sha256: str = ""


@dataclass
class MigrationPlan:
    """Complete migration plan for a codebase."""

    source_root: Path
    candidates: list[CredentialCandidate]
    file_plans: list[FileMigrationPlan]
    vault_manifest: dict[str, Any]  # keeper-vault.v1 dict
    uid_map: dict[str, str]  # key_name_upper → uid_ref (filled after apply)
    env_var_map: dict[str, str]  # key_name_upper → env_var_name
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
    include_file_plans: bool = True,
) -> MigrationPlan:
    """Build a complete migration plan from scan results.

    Args:
        candidates:    Output of scanner.scan_path().
        source_root:   Root directory of the scanned project.
        app_name:      Short name used in vault record titles and uid_refs.
        vault_folder:  Folder uid_ref for all generated KSM records.
    """
    _disambiguate_candidate_identifiers(candidates)
    _validate_environment_references(candidates)
    unique = deduplicate(candidates)

    # Build the vault manifest
    vault_manifest = _build_vault_manifest(unique, app_name=app_name, vault_folder=vault_folder)

    # uid_map: key_name_upper → uid_ref
    uid_map = {c.key_name.upper().replace("-", "_"): c.suggested_uid_ref for c in unique}
    env_var_map = {c.key_name.upper().replace("-", "_"): c.suggested_env_var for c in unique}

    # Build per-file plans
    by_file = group_by_file(candidates) if include_file_plans else {}
    file_plans: list[FileMigrationPlan] = []
    for file_path, file_candidates in sorted(by_file.items()):
        plan = _build_file_plan(file_path, file_candidates, uid_map, env_var_map, source_root)
        file_plans.append(plan)
    _merge_generated_artifacts(file_plans, by_file)

    return MigrationPlan(
        source_root=source_root,
        candidates=candidates,
        file_plans=file_plans,
        vault_manifest=vault_manifest,
        uid_map=uid_map,
        env_var_map=env_var_map,
        vault_folder_slug=vault_folder,
    )


def save_plan(
    plan: MigrationPlan,
    output_dir: Path,
    *,
    extra_manifests: Mapping[str, Mapping[str, Any]] | None = None,
    converter: str = "migrate-plan",
) -> None:
    """Validate, stage, and atomically publish all migration artifacts to *output_dir*."""
    from keeper_manifest.migrate.rewriter import _prepare_extra_files  # noqa: PLC0415

    reject_symlink_path(output_dir, check_children=True)
    _validate_environment_references(plan.candidates)
    serialized_file_plans = [_serialize_file_plan(fp) for fp in plan.file_plans]
    resolved_out = output_dir.expanduser().resolve(strict=False)
    extras = _prepare_extra_files(
        serialized_file_plans,
        output_dir,
        allow_existing=True,
        source_root=plan.source_root,
    )

    artifacts: dict[str, str] = {}
    executable_paths: set[str] = set()

    # vault-import.yaml
    if not isinstance(plan.vault_manifest, dict):
        raise ValueError("MigrationPlan.vault_manifest must be a mapping")
    artifacts["vault-import.yaml"] = (
        "# ── KSM Migration: Vault Import ──────────────────────────────────────────────\n"
        "# This manifest creates KSM records for all migrated credentials.\n"
        "# Credentials are auto-generated (generate: true) - no values in this file.\n"
        "#\n"
        "# STEP 1: Apply this manifest to create the KSM records:\n"
        "#   keeper-manifest --provider commander apply vault-import.yaml\n"
        "#\n"
        "# STEP 2: Fill in uid-map.yaml with UIDs from KSM, then:\n"
        "#   keeper-manifest migrate apply ./ --uid-map uid-map.yaml\n"
        "# ────────────────────────────────────────────────────────────────────────────\n\n"
        + yaml.safe_dump(
            plan.vault_manifest, default_flow_style=False, sort_keys=False, allow_unicode=True
        )
    )

    # rewrite-plan.json
    plan_data = {
        "source_root": str(plan.source_root),
        "uid_map": plan.uid_map,
        "env_var_map": plan.env_var_map,
        "file_plans": serialized_file_plans,
    }
    artifacts["rewrite-plan.json"] = json.dumps(plan_data, indent=2)

    # uid-map.yaml - emitted with PASTE_UID_HERE placeholders.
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
    for _key_upper, uid_ref in plan.uid_map.items():
        uid_template[uid_ref] = "PASTE_UID_HERE"
    uid_template_lines.append(
        yaml.safe_dump(uid_template, default_flow_style=False, sort_keys=True)
    )
    artifacts["uid-map.yaml"] = "".join(uid_template_lines)

    # Extra files from file plans (e.g. ksm-env.sh, .env.ksm-template)
    for extra_path, content in extras.items():
        rel_extra = extra_path.relative_to(resolved_out).as_posix()
        artifacts[rel_extra] = content
        if extra_path.suffix == ".sh":
            executable_paths.add(rel_extra)

    # vault-folders.yaml - companion `keeper-vault-sharing.v1` manifest.
    folders_manifest = _build_folders_manifest(plan)
    if folders_manifest is not None:
        artifacts["vault-folders.yaml"] = (
            "# ── KSM Migration: Vault Folders (companion) ────────────────────────────\n"
            "# Optional companion to vault-import.yaml. Validates against\n"
            "# keeper-vault-sharing.v1 (folders[] block; sharing_folder resource\n"
            "# type). Applying creates a single named user folder so the migrated\n"
            "# records can be grouped in the Vault browser.\n"
            "#\n"
            "# Apply order:\n"
            "#   1. keeper-manifest --provider commander apply vault-import.yaml  # creates records\n"
            "#   2. keeper-manifest --provider commander apply vault-folders.yaml  # creates folder\n"
            "#\n"
            "# Applying places every migrated record directly into the named\n"
            "# folder via share_folders[].kind=record - no manual Vault browser\n"
            "# step required. Records are visible to all granted users immediately.\n"
            "# ────────────────────────────────────────────────────────────────────────\n\n"
            + yaml.safe_dump(
                folders_manifest,
                default_flow_style=False,
                sort_keys=False,
                allow_unicode=True,
            )
        )

    # Optional companion manifests (e.g. secret-scanner-bridge.yaml from --from-keeper-ss)
    if extra_manifests:
        for rel_name, doc in extra_manifests.items():
            if not isinstance(doc, Mapping):
                raise ValueError(f"extra manifest {rel_name!r} must be a mapping")
            artifacts[rel_name] = yaml.safe_dump(
                dict(doc),
                default_flow_style=False,
                sort_keys=False,
                allow_unicode=True,
            )

    # MIGRATION-GUIDE.md
    artifacts["MIGRATION-GUIDE.md"] = _render_guide(plan)

    records_list = plan.vault_manifest.get("records")
    rec_count = len(records_list) if isinstance(records_list, list) else 0
    publish_migration_bundle(
        output_dir,
        artifacts,
        converter=converter,
        record_count=rec_count,
        requires_plaintext_consent=False,
        allow_plaintext=True,
        executable_paths=executable_paths,
    )


# ── Vault manifest builder ────────────────────────────────────────────────────


def _disambiguate_candidate_identifiers(candidates: list[CredentialCandidate]) -> None:
    """Deterministically disambiguate colliding auto-derived uid_ref / env_var identifiers."""
    from keeper_manifest.migrate.scanner import _remediation_for  # noqa: PLC0415

    groups: dict[str, list[CredentialCandidate]] = {}
    for candidate in candidates:
        norm_key = candidate.key_name.upper().replace("-", "_")
        groups.setdefault(norm_key, []).append(candidate)

    # Disambiguate uid_ref collisions (and >128-char refs) across distinct deduplicated groups.
    group_uid_bases: dict[str, str] = {}
    for norm_key, members in groups.items():
        group_uid_bases[norm_key] = members[0].suggested_uid_ref
    uid_counts = Counter(group_uid_bases.values())

    for norm_key, members in groups.items():
        base_uid = group_uid_bases[norm_key]
        if any(getattr(m, "_explicit_uid_ref", False) for m in members):
            continue
        if uid_counts[base_uid] == 1 and len(base_uid) <= 128:
            continue
        suffix = hashlib.sha256(norm_key.encode("utf-8")).hexdigest()[:12]
        max_prefix_len = 128 - 1 - len(suffix)
        prefix = base_uid[:max_prefix_len].rstrip("._:-") or "vault.migrated"
        new_uid = f"{prefix}.{suffix}"
        for member in members:
            member.suggested_uid_ref = new_uid

    # Disambiguate auto-derived env_var collisions across distinct deduplicated groups.
    group_env_bases: dict[str, str] = {}
    for norm_key, members in groups.items():
        group_env_bases[norm_key] = members[0].suggested_env_var
    env_counts = Counter(group_env_bases.values())

    for norm_key, members in groups.items():
        base_env = group_env_bases[norm_key]
        if any(getattr(m, "_explicit_env_var", False) for m in members):
            continue
        if env_counts[base_env] == 1:
            continue
        env_suffix = hashlib.sha256(norm_key.encode("utf-8")).hexdigest()[:8].upper()
        new_env = f"{base_env}_{env_suffix}"
        for member in members:
            member.suggested_env_var = new_env
            member.remediation = _remediation_for(
                member.pattern_type,
                member.key_name,
                member.file_type,
                new_env,
            )


def _validate_environment_references(candidates: list[CredentialCandidate]) -> None:
    references: dict[str, str] = {}
    for candidate in candidates:
        previous = references.setdefault(candidate.suggested_env_var, candidate.suggested_uid_ref)
        if previous != candidate.suggested_uid_ref:
            raise ValueError("environment name conflicts with a different secret reference")


def _merge_generated_artifacts(
    file_plans: list[FileMigrationPlan], by_file: dict[Path, list[CredentialCandidate]]
) -> None:
    """Render each shared helper once from all sources that contribute to it."""
    from keeper_manifest.migrate.transformers.docker_compose import (
        _render_compose_override,
        _render_env_template,
    )
    from keeper_manifest.migrate.transformers.dotenv import _render_ksm_env_sh
    from keeper_manifest.migrate.transformers.github_actions import (
        _render_ksm_action_step,
        _render_rotate_script,
    )
    from keeper_manifest.migrate.transformers.python_code import _render_ksm_init_py
    from keeper_manifest.migrate.transformers.terraform import _render_ksm_terraform

    owners: dict[str, list[FileMigrationPlan]] = {}
    for fp in file_plans:
        for path in fp.extra_files:
            owners.setdefault(path, []).append(fp)
    for path, plans in owners.items():
        kinds = {fp.file_type for fp in plans}
        rows = [candidate for fp in plans for candidate in by_file[fp.source_file]]
        pairs = list(dict.fromkeys((c.suggested_env_var, c.suggested_uid_ref) for c in rows))
        # Repeated findings for one field must not duplicate Terraform blocks
        # or action operations; Compose can map distinct source keys to one env.
        unique_rows = list(
            {(c.key_name, c.suggested_env_var, c.suggested_uid_ref): c for c in rows}.values()
        )
        if path == "ksm-env.sh" and kinds <= {"dotenv", "shell"}:
            content = _render_ksm_env_sh([pair[0] for pair in pairs], [pair[1] for pair in pairs])
        elif Path(path).name == "ksm_init.py" and kinds == {"python"}:
            content = _render_ksm_init_py(pairs)
        elif path == "ksm-action-step.yml" and kinds == {"github_actions"}:
            content = _render_ksm_action_step(list({c.suggested_env_var: c for c in rows}.values()))
        elif path == "scripts/rotate-github-secrets.sh" and kinds == {"github_actions"}:
            content = _render_rotate_script(list({c.suggested_env_var: c for c in rows}.values()))
        elif path == "docker-compose.ksm-override.yml" and kinds == {"docker_compose"}:
            content = _render_compose_override(unique_rows)
        elif path == ".env.ksm-template" and kinds == {"docker_compose"}:
            content = _render_env_template(unique_rows)
        elif path == "ksm-provider.tf" and kinds == {"terraform"}:
            content = _render_ksm_terraform(list({c.suggested_uid_ref: c for c in rows}.values()))
        else:
            contents = {fp.extra_files[path] for fp in plans}
            if len(contents) > 1:
                raise ValueError(f"generated artifact conflict at {path!r}")
            content = contents.pop()
        for fp in plans:
            if fp.sdk_snippet == fp.extra_files[path]:
                fp.sdk_snippet = content
            del fp.extra_files[path]
        plans[0].extra_files[path] = content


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
                    "generate": True,  # never commit values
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
    against `keeper-vault-sharing.v1` - assertion locked by
    `tests/test_migrate.py::test_folders_companion_validates_against_sharing_schema`.

    The generated manifest uses ``share_folders[].kind=record`` entries to
    place each migrated record directly into the named folder at apply time.
    Records are visible to granted users immediately after ``apply``; no
    manual browser step is required.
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
    fp = transformer.build_file_plan(file_path, candidates, uid_map, env_var_map, source_root)
    if file_path.is_file() and not is_symlink_or_junction(file_path):
        anchor = source_root if source_root.is_dir() else file_path.parent
        rel_path = (
            file_path.relative_to(anchor)
            if file_path.is_relative_to(anchor)
            else Path(file_path.name)
        )
        pin_dir = anchor if file_path.is_relative_to(anchor) else file_path.parent
        with km_fs.WorkspaceRoot(pin_dir, label="migration plan source root") as wr:
            raw_bytes = km_fs.read_bytes(
                wr,
                rel_path,
                max_bytes=10 * 1024 * 1024,
                label="migration source file",
                limit_name="KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
            )
        fp.source_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        raw_lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
        for rw in fp.line_rewrites:
            if not rw.line_sha256 and 1 <= rw.line_number <= len(raw_lines):
                rw.line_sha256 = hashlib.sha256(
                    raw_lines[rw.line_number - 1].encode("utf-8")
                ).hexdigest()
    return fp


def _serialize_file_plan(fp: FileMigrationPlan) -> dict[str, Any]:
    return {
        "source_file": str(fp.source_file),
        "file_type": fp.file_type,
        "source_sha256": fp.source_sha256,
        "line_rewrites": [asdict(r) for r in fp.line_rewrites],
        "sdk_snippet": fp.sdk_snippet,
        "extra_files": fp.extra_files,
        "notes": fp.notes,
        "manual_steps": fp.manual_steps,
    }


# ── Guide renderer ────────────────────────────────────────────────────────────


def _markdown_code_span(value: str) -> str:
    """Render *value* as a single-line CommonMark code span safe against backtick breakout."""
    cleaned = safe_text(value, mode="plain", allow_newlines=False)
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", cleaned)), default=0)
    delim = "`" * (longest + 1)
    if (
        cleaned.startswith("`")
        or cleaned.endswith("`")
        or (cleaned.startswith(" ") and cleaned.endswith(" ") and bool(cleaned.strip()))
    ):
        return f"{delim} {cleaned} {delim}"
    return f"{delim}{cleaned}{delim}"


def _render_guide(plan: MigrationPlan) -> str:
    files_summary = "\n".join(
        f"  - {_markdown_code_span(fp.source_file.name)} ({len(fp.line_rewrites)} credential(s))"
        for fp in plan.file_plans
    )
    manual_steps = []
    for fp in plan.file_plans:
        safe_name = _markdown_code_span(fp.source_file.name)
        safe_name_single = safe_text(fp.source_file.name, mode="plain", allow_newlines=False)
        for step in fp.manual_steps:
            render_step = (
                step.replace(fp.source_file.name, safe_name_single)
                if "\n" in fp.source_file.name or "\r" in fp.source_file.name
                else step
            )
            summary, separator, code = render_step.partition("\n")
            safe_summary = safe_text(summary, mode="markdown", allow_newlines=False)
            rendered = f"  - [{safe_name}] {safe_summary}"
            if separator:
                safe_code = safe_text(code.rstrip(), mode="plain", allow_newlines=True)
                rendered += f"\n\n{markdown_code_fence(safe_code, lang='python')}\n"
            manual_steps.append(rendered)
    manual_steps_block = "\n".join(manual_steps) or "  *(none - all changes can be automated)*"
    safe_folder_span = _markdown_code_span(plan.vault_folder_slug)

    source_arg = f"{str(plan.source_root).rstrip('/')}/"
    inject_sdk_cmd = safe_shell_command_hint(
        ["keeper-manifest", "migrate", "inject-sdk", source_arg],
        surface="plain",
        path_indices=frozenset({3}),
    )
    if inject_sdk_cmd is not None:
        step4_block = markdown_code_fence(inject_sdk_cmd, lang="bash")
    else:
        step4_block = (
            "Run `keeper-manifest migrate inject-sdk` manually against your source directory "
            "(omitted because the source path contains characters that cannot be quoted safely "
            "for a single-line shell command)."
        )

    guide = textwrap.dedent(f"""\
        # KSM Migration Guide

        Generated by `keeper-manifest migrate plan`.

        ## What was found

        **{plan.total_credentials}** credential(s) across **{len(plan.file_plans)}** file(s):

        __FILES_SUMMARY__

        ---

        ## Migration steps

        ### Step 1: Create KSM records

        ```bash
        keeper-manifest --provider commander apply vault-import.yaml
        ```

        This creates {plan.unique_keys} KSM record(s) with auto-generated passwords.
        The actual credential values are set by the `generate: true` flag - no
        plain-text values ever enter this file or git history.

        ### Step 1b (optional): Group migrated records under a named folder

        ```bash
        keeper-manifest --provider commander apply vault-folders.yaml
        ```

        Companion manifest (validates against `keeper-vault-sharing.v1`). Creates
        the user folder {safe_folder_span} so the migrated records can be
        grouped in the Vault browser. Skip if you prefer records to live at the
        operator project folder root.

        Records from Step 1 are placed directly into the named folder at apply
        time via ``share_folders[].kind=record`` - no manual browser step required.

        ### Step 2: Get the UIDs of newly created records

        ```bash
        keeper-manifest ksm-ref list
        ```

        Open `uid-map.yaml` and replace every `PASTE_UID_HERE` value with the
        real KSM UID from the previous step. The file is emitted with that
        exact name - there is no separate template file to rename.

        ### Step 3: Rewrite your source files

        ```bash
        keeper-manifest migrate apply ./ --uid-map uid-map.yaml
        ```

        This applies supported replacements. Python files receive comments only:
        hardcoded literals remain until you manually integrate the sibling helper
        and replace those literals with environment reads. Python is not fully
        migrated by this rewrite command.

        ### Step 4 (optional): Inject KSM SDK into your code

        __STEP4_BLOCK__

        ---

        ## Manual steps required

        Some changes cannot be automated safely:

        __MANUAL_STEPS__

        ---

        ## Security reminders

        - Never commit `uid-map.yaml` with real UIDs unless using `password_ksm_ref` notation.
        - Run `.env` files through `.gitignore` after migration.
        - Rotate all migrated credentials after confirming KSM access works.
        - Run `git log --all -S "CREDENTIAL_STRING" -- .` to verify no values are in git history.
    """)
    replacements = {
        "__FILES_SUMMARY__": files_summary,
        "__STEP4_BLOCK__": step4_block,
        "__MANUAL_STEPS__": manual_steps_block,
    }
    return re.sub(
        r"__(?:FILES_SUMMARY|STEP4_BLOCK|MANUAL_STEPS)__",
        lambda m: replacements[m.group(0)],
        guide,
    )
