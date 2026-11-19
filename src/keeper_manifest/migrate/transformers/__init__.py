"""Per-file-type migration transformers.

Each transformer knows how to:
  1. Build a FileMigrationPlan for its file type.
  2. Apply a rewrite (with backup) to the actual source file.
  3. Generate appropriate KSM SDK boilerplate.

get_transformer(file_type) → BaseTransformer
"""

from __future__ import annotations

from keeper_manifest.migrate.transformers._base import BaseTransformer
from keeper_manifest.migrate.transformers.docker_compose import DockerComposeTransformer
from keeper_manifest.migrate.transformers.dotenv import DotenvTransformer
from keeper_manifest.migrate.transformers.generic import GenericTransformer
from keeper_manifest.migrate.transformers.github_actions import GitHubActionsTransformer
from keeper_manifest.migrate.transformers.json_config import JsonTransformer
from keeper_manifest.migrate.transformers.kubernetes import KubernetesTransformer
from keeper_manifest.migrate.transformers.python_code import PythonTransformer
from keeper_manifest.migrate.transformers.shell import ShellTransformer
from keeper_manifest.migrate.transformers.terraform import TerraformTransformer
from keeper_manifest.migrate.transformers.yaml_config import YamlTransformer

_REGISTRY: dict[str, BaseTransformer] = {
    "dotenv": DotenvTransformer(),
    "shell": ShellTransformer(),
    "python": PythonTransformer(),
    "yaml": YamlTransformer(),
    "json": JsonTransformer(),
    "toml": GenericTransformer("toml"),
    "ini": GenericTransformer("ini"),
    "properties": GenericTransformer("properties"),
    "docker_compose": DockerComposeTransformer(),
    "github_actions": GitHubActionsTransformer(),
    "kubernetes_secret": KubernetesTransformer(),
    "terraform": TerraformTransformer(),
    "javascript": GenericTransformer("javascript"),
    "unknown": GenericTransformer("unknown"),
}


def get_transformer(file_type: str) -> BaseTransformer:
    return _REGISTRY.get(file_type, _REGISTRY["unknown"])


__all__ = ["BaseTransformer", "get_transformer"]
