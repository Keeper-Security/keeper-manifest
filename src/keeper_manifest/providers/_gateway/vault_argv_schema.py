"""Single typed verb/flag schema shared by argv builders and the vault gateway (043 #4).

Both :mod:`keeper_manifest.providers._commander_cli_builders` and
:mod:`keeper_manifest.providers._gateway.vault_effects` import
:data:`VAULT_VERB_SPECS` so emitted flags and gateway-accepted flags cannot
drift apart.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

TargetMode = Literal["single_pos", "first_of_two_pos", "one_or_more_pos", "extract_flag"]


@dataclass(frozen=True)
class VaultVerbSpec:
    """Typed argv contract for one allowlisted mutating vault CLI verb."""

    verb: str
    prefix: tuple[str, ...]
    value_flags: frozenset[str] = frozenset()
    bool_flags: frozenset[str] = frozenset()
    extract_flags: frozenset[str] = frozenset()
    target_mode: TargetMode = "single_pos"
    target_label: str = "target UID"

    def assert_matches_prefix(self, argv: Sequence[str]) -> list[str]:
        cmd_argv = list(argv)
        if not cmd_argv or not all(isinstance(part, str) for part in cmd_argv):
            raise PermissionError("vault mutation argv must be a non-empty list of strings")
        plen = len(self.prefix)
        if tuple(cmd_argv[:plen]) != self.prefix:
            if plen == 1:
                raise PermissionError(
                    f"vault mutation argv head {cmd_argv[0]!r} does not match "
                    f"allowlisted verb {self.verb!r}"
                )
            raise PermissionError(
                f"vault mutation argv does not match allowlisted verb {self.verb!r}"
            )
        return cmd_argv

    def scan_args(self, argv: Sequence[str]) -> tuple[list[str], dict[str, list[str]]]:
        cmd_argv = self.assert_matches_prefix(argv)
        args = cmd_argv[len(self.prefix) :]
        positionals: list[str] = []
        extracted: dict[str, list[str]] = {}
        after_dd = False
        idx = 0
        all_value_flags = self.value_flags | self.extract_flags
        while idx < len(args):
            tok = args[idx]
            if after_dd:
                positionals.append(tok)
                idx += 1
                continue
            if tok == "--":
                after_dd = True
                idx += 1
                continue
            if tok in self.bool_flags:
                idx += 1
                continue
            matched_eq = False
            for flag in all_value_flags:
                eq_prefix = f"{flag}="
                if tok.startswith(eq_prefix):
                    val = tok[len(eq_prefix) :]
                    if flag in self.extract_flags:
                        extracted.setdefault(flag, []).append(val)
                    matched_eq = True
                    break
            if matched_eq:
                idx += 1
                continue
            if tok in all_value_flags:
                if idx + 1 >= len(args):
                    raise PermissionError(
                        f"vault mutation {self.verb!r} option {tok!r} is missing its value"
                    )
                val = args[idx + 1]
                if tok in self.extract_flags:
                    extracted.setdefault(tok, []).append(val)
                idx += 2
                continue
            if tok.startswith("-"):
                raise PermissionError(
                    f"vault mutation {self.verb!r} contains unexpected option {tok!r}"
                )
            positionals.append(tok)
            idx += 1
        return positionals, extracted

    def parse_targets(self, argv: Sequence[str]) -> list[str]:
        pos, ext = self.scan_args(argv)
        if self.target_mode == "single_pos":
            if len(pos) != 1 or not pos[0].strip():
                raise PermissionError(
                    f"vault mutation {self.verb!r} must specify exactly one {self.target_label}"
                )
            return [pos[0].strip()]
        if self.target_mode == "first_of_two_pos":
            if len(pos) != 2 or not pos[0].strip():
                raise PermissionError(
                    f"vault mutation {self.verb!r} must specify exactly one source UID "
                    "and one destination"
                )
            return [pos[0].strip()]
        if self.target_mode == "one_or_more_pos":
            cleaned = [p.strip() for p in pos if p.strip()]
            if not cleaned or len(cleaned) != len(pos):
                raise PermissionError(
                    f"vault mutation {self.verb!r} must specify one or more non-empty "
                    f"{self.target_label}s"
                )
            return cleaned
        if self.target_mode == "extract_flag":
            if self.verb == "nsf-move" and pos:
                raise PermissionError(
                    "vault mutation 'nsf-move' must specify exactly one unambiguous --src UID"
                )
            vals = [
                v.strip()
                for flag_vals in ext.values()
                for v in flag_vals
                if isinstance(v, str) and v.strip()
            ]
            if len(set(vals)) != 1:
                raise PermissionError(
                    f"vault mutation {self.verb!r} must specify exactly one unambiguous "
                    f"{self.target_label}"
                )
            return [vals[0]]
        raise PermissionError(f"vault mutation verb {self.verb!r} target mode is unsupported")


VAULT_VERB_SPECS: dict[str, VaultVerbSpec] = {
    "mkdir": VaultVerbSpec(
        verb="mkdir",
        prefix=("mkdir",),
        value_flags=frozenset({"--color"}),
        bool_flags=frozenset(
            {
                "-uf",
                "-sf",
                "--user-folder",
                "--shared-folder",
                "-a",
                "--all",
                "-u",
                "--manage-users",
                "-r",
                "--manage-records",
                "-s",
                "--can-share",
                "-e",
                "--can-edit",
            }
        ),
        target_mode="single_pos",
        target_label="folder path",
    ),
    "rmdir": VaultVerbSpec(
        verb="rmdir",
        prefix=("rmdir",),
        bool_flags=frozenset({"-f", "--force", "-q", "--quiet"}),
        target_mode="single_pos",
        target_label="target UID",
    ),
    "rndir": VaultVerbSpec(
        verb="rndir",
        prefix=("rndir",),
        value_flags=frozenset({"-n", "--name"}),
        target_mode="single_pos",
        target_label="target UID",
    ),
    "mv": VaultVerbSpec(
        verb="mv",
        prefix=("mv",),
        bool_flags=frozenset(
            {
                "--shared-folder",
                "--user-folder",
                "-sf",
                "-uf",
                "-f",
                "--force",
                "-s",
                "--can-reshare",
                "-e",
                "--can-edit",
            }
        ),
        target_mode="first_of_two_pos",
        target_label="source UID",
    ),
    "nsf-move": VaultVerbSpec(
        verb="nsf-move",
        prefix=("nsf-move",),
        value_flags=frozenset({"--dst"}),
        extract_flags=frozenset({"--src"}),
        target_mode="extract_flag",
        target_label="--src UID",
    ),
    "nsf-convert": VaultVerbSpec(
        verb="nsf-convert",
        prefix=("nsf-convert",),
        value_flags=frozenset({"--folder"}),
        bool_flags=frozenset({"--force", "-f", "--dry-run", "--retry"}),
        target_mode="one_or_more_pos",
        target_label="target UID",
    ),
    "nsf-convert-folder": VaultVerbSpec(
        verb="nsf-convert-folder",
        prefix=("nsf-convert-folder",),
        value_flags=frozenset({"--folder"}),
        bool_flags=frozenset({"--force", "-f", "--dry-run", "--retry"}),
        target_mode="single_pos",
        target_label="target UID",
    ),
    "upload-attachment": VaultVerbSpec(
        verb="upload-attachment",
        prefix=("upload-attachment",),
        value_flags=frozenset({"--file"}),
        target_mode="single_pos",
        target_label="target UID",
    ),
    "pam-rotation-script-add": VaultVerbSpec(
        verb="pam-rotation-script-add",
        prefix=("pam", "rotation", "script", "add"),
        value_flags=frozenset({"--script", "--add-credential", "--script-command"}),
        target_mode="single_pos",
        target_label="target UID",
    ),
    "pam-rotation-script-delete": VaultVerbSpec(
        verb="pam-rotation-script-delete",
        prefix=("pam", "rotation", "script", "delete"),
        value_flags=frozenset({"--script"}),
        target_mode="single_pos",
        target_label="target UID",
    ),
    "pam-rotation-edit": VaultVerbSpec(
        verb="pam-rotation-edit",
        prefix=("pam", "rotation", "edit"),
        value_flags=frozenset(
            {
                "--config",
                "--resource",
                "--admin-user",
                "--rotation-profile",
                "--schedulejson",
                "--schedulecron",
                "--complexity",
            }
        ),
        bool_flags=frozenset(
            {
                "--enable",
                "--disable",
                "--force",
                "-f",
                "--on-demand",
                "--schedule-only",
            }
        ),
        extract_flags=frozenset({"--record", "-r"}),
        target_mode="extract_flag",
        target_label="--record",
    ),
}

ALLOWED_VAULT_MUTATION_VERBS: frozenset[str] = frozenset(VAULT_VERB_SPECS)


def build_vault_verb_argv(
    verb: str,
    *,
    flags: Sequence[tuple[str, str | None]] = (),
    bool_flags: Sequence[str] = (),
    positionals: Sequence[str] = (),
    end_of_options: bool = False,
) -> list[str]:
    """Render and validate a mutating vault CLI argv strictly against ``VAULT_VERB_SPECS``."""
    spec = VAULT_VERB_SPECS.get(verb)
    if spec is None:
        raise PermissionError(f"vault mutation verb {verb!r} is not allowlisted")
    allowed_value = spec.value_flags | spec.extract_flags
    argv = list(spec.prefix)
    for flag, value in flags:
        if flag not in allowed_value:
            raise PermissionError(
                f"vault mutation {verb!r} builder attempted disallowed value flag {flag!r}"
            )
        if value is not None:
            argv.extend([flag, str(value)])
    for flag in bool_flags:
        if flag not in spec.bool_flags:
            raise PermissionError(
                f"vault mutation {verb!r} builder attempted disallowed bool flag {flag!r}"
            )
        argv.append(flag)
    if end_of_options and positionals:
        argv.append("--")
    argv.extend(str(p) for p in positionals)
    spec.parse_targets(argv)
    return argv


__all__ = [
    "ALLOWED_VAULT_MUTATION_VERBS",
    "VAULT_VERB_SPECS",
    "VaultVerbSpec",
    "build_vault_verb_argv",
]
