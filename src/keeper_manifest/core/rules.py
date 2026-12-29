"""Semantic rules layered on top of JSON Schema.

JSON Schema can't easily express a few of our invariants:

  1. ``gateway.mode == "create"`` requires ``ksm_application_name`` and the
     caller to have KSM app creation permission.
  2. ``pamRemoteBrowser`` cannot carry a ``rotation`` option (schema already
     enforces; this rule provides a cleaner message).
  3. Unknown ``uid_ref`` targets (handled in :mod:`graph`).

``apply_semantic_rules`` runs after JSON Schema and before graph construction.
"""

from __future__ import annotations

from typing import Any

from keeper_manifest.core.errors import CapabilityError, SchemaError
from keeper_manifest.core.field_names import (
    canonical_collision_key,
    extract_field_label,
    has_disallowed_field_label_char,
)
from keeper_manifest.core.metadata import is_reserved_system_label


def enforce_drift_policy(document: dict[str, Any], has_drift: bool) -> None:
    """Enforce drift_policy.mode when drift is detected.

    Called from the plan stage after computing changes.
    Raises SchemaError with exit-2 semantics when mode='block_pipeline' and drift exists.
    """
    drift_policy = document.get("drift_policy")
    if not drift_policy or not has_drift:
        return

    mode = drift_policy.get("mode", "report")
    max_drift_fields = drift_policy.get("max_drift_fields", 5)

    if mode == "block_pipeline":
        raise SchemaError(
            reason=(
                "drift_policy.mode=block_pipeline: manifest has drift "
                f"(max_drift_fields={max_drift_fields}). "
                "Pipeline blocked until drift is resolved."
            ),
            uid_ref=None,
            resource_type="drift_policy",
            next_action=(
                "Run `keeper-manifest apply` to converge, or change drift_policy.mode to 'report' "
                "to allow pipeline to continue with drift."
            ),
        )
    elif mode == "auto_apply":
        # auto_apply is an upstream-gap: caller must trigger apply externally.
        pass


def apply_semantic_rules(document: dict[str, Any]) -> None:
    """Run cheap post-schema checks. Raises on failure."""
    _reject_vault_duplicate_field_labels(document)

    for gateway in document.get("gateways") or []:
        if gateway.get("mode") == "create" and not gateway.get("ksm_application_name"):
            raise CapabilityError(
                reason="gateway mode='create' requires ksm_application_name",
                uid_ref=gateway.get("uid_ref"),
                resource_type="gateway",
                next_action=(
                    "set ksm_application_name on the gateway, or change mode to "
                    "'reference_existing' and register the gateway manually."
                ),
            )

    for resource in document.get("resources") or []:
        if resource.get("type") == "pamRemoteBrowser":
            options = ((resource.get("pam_settings") or {}).get("options")) or {}
            if "rotation" in options:
                raise SchemaError(
                    reason="pamRemoteBrowser cannot set rotation in options",
                    uid_ref=resource.get("uid_ref"),
                    resource_type="pamRemoteBrowser",
                    next_action="remove rotation from pam_settings.options",
                )

    if document.get("pam_configurations"):
        for resource in document.get("resources") or []:
            if not resource.get("pam_configuration_uid_ref"):
                raise SchemaError(
                    reason=(
                        f"resource '{resource.get('uid_ref')}' must set "
                        "pam_configuration_uid_ref because pam_configurations "
                        "are declared"
                    ),
                    uid_ref=resource.get("uid_ref"),
                    resource_type=resource.get("type"),
                    next_action=(
                        "set pam_configuration_uid_ref on the resource or remove "
                        "all pam_configurations"
                    ),
                )

    if document.get("schema") == "msp-environment.v1":
        seen: set[str] = set()
        for mc in document.get("managed_companies") or []:
            if not isinstance(mc, dict):
                continue
            raw_name = mc.get("name")
            if not isinstance(raw_name, str):
                continue
            if raw_name in seen:
                raise SchemaError(
                    reason=f"managed_companies has duplicate name {raw_name!r}",
                    next_action=(
                        "rename or remove the duplicate; manifest names must be "
                        "unique within msp-environment.v1"
                    ),
                )
            seen.add(raw_name)

    rotatable_resource_types = {"pamMachine", "pamDatabase", "pamDirectory"}
    for resource in document.get("resources") or []:
        resource_type = resource.get("type")
        options = ((resource.get("pam_settings") or {}).get("options")) or {}

        if resource_type == "pamRemoteBrowser" and options.get("jit_settings"):
            raise SchemaError(
                reason="pamRemoteBrowser does not support jit_settings",
                uid_ref=resource.get("uid_ref"),
                resource_type="pamRemoteBrowser",
                next_action="remove jit_settings from pam_settings.options",
            )

        if resource_type not in rotatable_resource_types and "rotation" in options:
            raise SchemaError(
                reason=f"rotation is not supported for {resource_type}",
                uid_ref=resource.get("uid_ref"),
                resource_type=resource_type,
                next_action="remove rotation from pam_settings.options",
            )


def validate_jit_rotation_cross_refs(
    jit_document: dict[str, Any],
    sibling_documents: list[dict[str, Any]],
) -> None:
    """Stage-3 cross-manifest rule: rotation_on_release.policy_ref must resolve.

    If any JIT policy sets ``rotation_on_release.policy_ref``, the referenced
    ``rotation-policy.v1`` manifest must appear in *sibling_documents* (the same plan).
    The ref format is ``rotation-policy.v1/<manifest-name>``.

    Raises :class:`SchemaError` with a clear pointer if the reference cannot be resolved.
    """
    sibling_names: set[str] = set()
    for doc in sibling_documents:
        family = doc.get("schema", "")
        if family == "rotation-policy.v1":
            name = doc.get("name")
            if name:
                sibling_names.add(f"rotation-policy.v1/{name}")

    for policy in jit_document.get("policies") or []:
        if not isinstance(policy, dict):
            continue
        ror = policy.get("rotation_on_release")
        if not isinstance(ror, dict):
            continue
        ref = ror.get("policy_ref")
        if not ref:
            continue
        if ref not in sibling_names:
            raise SchemaError(
                reason=(
                    f"jit policy '{policy.get('name', '<unknown>')}' declares "
                    f"rotation_on_release.policy_ref={ref!r} but no matching "
                    "rotation-policy.v1 manifest is present in the same plan. "
                    f"Known rotation-policy.v1 refs: {sorted(sibling_names) or ['<none>']}"
                ),
                next_action=(
                    "Add the referenced rotation-policy.v1 manifest to the same "
                    "plan invocation, or remove rotation_on_release from the JIT policy."
                ),
            )


def _validate_vault_field_section(
    entries: Any,
    *,
    title: str,
    section: str,
    require_label: bool,
) -> None:
    seen: dict[str, str] = {}
    duplicates: list[str] = []
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        raw_label = extract_field_label(entry)
        if raw_label is None:
            if require_label:
                raise SchemaError(
                    reason=(
                        f"record '{title}': {section} field is missing a non-empty label "
                        "(label/name/key)"
                    ),
                )
            # Typed fields[] entries may omit label or pass "" and rely on type;
            # reject explicit whitespace-only strings like "   ".
            for attr in ("label", "name", "key"):
                val = entry.get(attr)
                if isinstance(val, str) and val != "" and not val.strip():
                    raise SchemaError(
                        reason=(
                            f"record '{title}': {section} field has whitespace-only {attr!r} label"
                        ),
                    )
            continue
        if is_reserved_system_label(raw_label):
            raise SchemaError(
                reason=(
                    f"record '{title}': {section} field label {raw_label!r} is reserved "
                    "for internal system metadata"
                ),
            )
        if has_disallowed_field_label_char(raw_label):
            raise SchemaError(
                reason=(
                    f"record '{title}': {section} field label contains disallowed "
                    "control or invisible Unicode characters"
                ),
            )
        ckey = canonical_collision_key(raw_label)
        if not ckey:
            raise SchemaError(
                reason=(
                    f"record '{title}': {section} field label {raw_label!r} has an empty "
                    "canonical identity (punctuation-only or invalid)"
                ),
            )
        if ckey in seen:
            if raw_label not in duplicates:
                duplicates.append(raw_label)
        else:
            seen[ckey] = raw_label

    if duplicates:
        labels = ", ".join(duplicates)
        noun = "field" if section == "fields" else "custom field"
        raise SchemaError(
            reason=(
                f"record '{title}': duplicate {noun} labels: {labels}. "
                "Rename fields to unique labels"
            ),
        )


def _reject_vault_duplicate_field_labels(document: dict[str, Any]) -> None:
    if document.get("schema") != "keeper-vault.v1":
        return

    for record in document.get("records") or []:
        if not isinstance(record, dict):
            continue
        title = record.get("title") or record.get("uid_ref") or "<unknown>"
        _validate_vault_field_section(
            record.get("fields"),
            title=str(title),
            section="fields",
            require_label=False,
        )
        _validate_vault_field_section(
            record.get("custom"),
            title=str(title),
            section="custom",
            require_label=True,
        )
