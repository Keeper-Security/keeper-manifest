"""Pydantic models for ``keeper-automator.v1`` manifests."""

from __future__ import annotations

from typing import Annotated, Any, Literal, TypeAlias

from pydantic import BaseModel, ConfigDict, Field, model_validator

AUTOMATOR_FAMILY = "keeper-automator.v1"
NativeAutomatorId: TypeAlias = Annotated[int, Field(strict=True, gt=0)]


def normalise_automator_id(value: Any) -> int | None:
    """Parse a positive integer native automator ID (never bool, float, or name)."""
    if type(value) is int:
        return value if value > 0 else None
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.isascii() and stripped.isdecimal():
            parsed = int(stripped)
            return parsed if parsed > 0 else None
    return None


class AutomatorEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")
    uid_ref: str
    name: str
    node_id: int
    automator_id: NativeAutomatorId | None = None
    url: str | None = None
    enabled: bool = True
    skills: list[Literal["device", "team", "team_for_user"]] = Field(default_factory=lambda: list())


class AutomatorManifestV1(BaseModel):
    automator_schema: Literal["keeper-automator.v1"] = Field(
        default="keeper-automator.v1",
        alias="schema",
    )
    automators: list[AutomatorEntry] = Field(default_factory=lambda: list())

    model_config = {"populate_by_name": True, "extra": "forbid"}

    @model_validator(mode="after")
    def _uid_refs_unique(self) -> AutomatorManifestV1:
        seen: set[str] = set()
        dups: list[str] = []
        seen_ids: set[int] = set()
        dup_ids: list[str] = []
        seen_names: set[str] = set()
        dup_names: list[str] = []
        for entry in self.automators:
            if entry.uid_ref in seen:
                dups.append(entry.uid_ref)
            seen.add(entry.uid_ref)
            if entry.automator_id is not None:
                if entry.automator_id in seen_ids:
                    dup_ids.append(str(entry.automator_id))
                seen_ids.add(entry.automator_id)
            folded_name = entry.name.strip().casefold()
            if folded_name in seen_names:
                dup_names.append(entry.name)
            seen_names.add(folded_name)
        if dups:
            raise ValueError(f"duplicate automators uid_ref(s): {', '.join(dups)}")
        if dup_ids:
            raise ValueError(f"duplicate automators automator_id(s): {', '.join(dup_ids)}")
        if dup_names:
            raise ValueError(f"duplicate automators name(s): {', '.join(dup_names)}")
        return self
