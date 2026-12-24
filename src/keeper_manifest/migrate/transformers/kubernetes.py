"""Transformer for Kubernetes Secret manifests → keeper-k8s-eso.v1."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import TYPE_CHECKING

import yaml

from keeper_manifest.migrate.transformers._base import BaseTransformer, _read_lines_limited

if TYPE_CHECKING:
    from keeper_manifest.migrate.plan import FileMigrationPlan
    from keeper_manifest.migrate.scanner import CredentialCandidate


class KubernetesTransformer(BaseTransformer):
    file_type = "kubernetes_secret"

    def build_file_plan(
        self,
        file_path: Path,
        candidates: list[CredentialCandidate],
        uid_map: dict[str, str],
        env_var_map: dict[str, str],
        source_root: Path,
    ) -> FileMigrationPlan:
        from keeper_manifest.migrate.plan import FileMigrationPlan, LineRewrite  # noqa: PLC0415

        lines = _read_lines_limited(file_path, label="kubernetes source file")
        rewrites: list[LineRewrite] = []

        by_line: dict[int, list[CredentialCandidate]] = defaultdict(list)
        for c in candidates:
            by_line[c.line_number].append(c)

        for line_number, rows in sorted(by_line.items()):
            if len(rows) > 1:
                raise ValueError(
                    f"Kubernetes Secret line {line_number} contains multiple credentials on one line"
                )
            c = rows[0]
            if line_number < 1 or line_number > len(lines):
                continue
            original = lines[line_number - 1]
            if "{" in original:
                raise ValueError(
                    f"Kubernetes Secret line {line_number} uses inline flow mapping syntax"
                )
            uid_ref = c.suggested_uid_ref
            _env_var = c.suggested_env_var  # noqa: F841

            indent_n = len(original) - len(original.lstrip())
            spaces = " " * indent_n
            replacement = f'{spaces}{json.dumps(c.key_name)}: "" # KSM-managed: {uid_ref}; apply the generated ESO bridge'

            rewrites.append(
                LineRewrite(
                    line_number=c.line_number,
                    original_preview=c.context,
                    replacement=replacement,
                    uid_ref=uid_ref,
                    ref_notation=f"ksm:{uid_ref}",
                    note="k8s Secret data replaced by ExternalSecret via ESO",
                )
            )

        eso_manifest = _render_eso_manifest(file_path, candidates)

        notes = [
            "Kubernetes Secret data replaced - use ExternalSecret (ESO) to populate from KSM",
            "Install External Secrets Operator: https://external-secrets.io",
            "The keeper-k8s-eso.v1 manifest is generated in the migration folder",
        ]
        manual_steps = [
            "Install External Secrets Operator (ESO) in your cluster",
            "Apply the ClusterSecretStore: kubectl apply -f eso-secret-store.yaml",
            "Apply the generated keeper-k8s-eso.v1 manifest with keeper-manifest apply",
            "Delete the original Kubernetes Secret after ESO is syncing",
        ]

        return FileMigrationPlan(
            source_file=file_path,
            file_type=self.file_type,
            line_rewrites=rewrites,
            sdk_snippet=eso_manifest,
            extra_files={
                str(
                    file_path.parent.relative_to(source_root) / f"k8s-eso-{file_path.name}.yaml"
                ): eso_manifest,
            },
            notes=notes,
            manual_steps=manual_steps,
        )


def _render_eso_manifest(file_path: Path, candidates: list[CredentialCandidate]) -> str:
    from keeper_manifest.core.models_k8s_eso import K8sEsoManifestV1
    from keeper_manifest.core.resource_limits import read_yaml_file_limited

    source = read_yaml_file_limited(
        file_path,
        max_bytes=10 * 1024 * 1024,
        max_depth=64,
        label="Kubernetes source",
        byte_limit_name="MIGRATE_MAX_FILE_BYTES",
        depth_limit_name="MIGRATE_MAX_DEPTH",
    )
    metadata = source.get("metadata", {}) if isinstance(source, dict) else {}
    name = str(metadata.get("name") or file_path.stem)
    namespace = str(metadata.get("namespace") or "default")
    bridge_name = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")[:59] + "-ksm"
    manifest = K8sEsoManifestV1.model_validate(
        {
            "schema": "keeper-k8s-eso.v1",
            "eso_stores": [
                {
                    "name": "keeper-secret-store",
                    "ks_uid": "replace-with-ksm-config-secret",
                    "namespace": namespace,
                    "allowed_namespaces": [namespace],
                }
            ],
            "external_secrets": [
                {
                    "name": bridge_name,
                    "store_ref": "keeper-secret-store",
                    "target_k8s_secret": name,
                    "namespace": namespace,
                    "data": [
                        {
                            "keeper_uid_ref": c.suggested_uid_ref,
                            "remote_key": c.key_name,
                            "property": "password",
                        }
                        for c in candidates
                    ],
                }
            ],
        }
    )
    return (
        "# Replace the KSM config secret name and logical Keeper handles with real UIDs before applying.\n"
        + yaml.safe_dump(manifest.model_dump(by_alias=True, exclude_none=True), sort_keys=False)
    )
