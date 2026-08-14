"""Pydantic models for ``keeper-automator.v1`` manifests."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, model_validator

AUTOMATOR_FAMILY = "keeper-automator.v1"


class AutomatorEntry(BaseModel):
    uid_ref: str
    name: str
    node_id: int
    url: str | None = None
    enabled: bool = True
    skills: list[Literal["device", "team", "team_for_user"]] = Field(default_factory=lambda: list())


class AutomatorManifestV1(BaseModel):
    automator_schema: Literal["keeper-automator.v1"] = Field(
        default="keeper-automator.v1",
        alias="schema",
    )
    automators: list[AutomatorEntry] = Field(default_factory=lambda: list())

    model_config = {"populate_by_name": True}

    @model_validator(mode="after")
    def _uid_refs_unique(self) -> AutomatorManifestV1:
        seen: set[str] = set()
        dups = []
        for entry in self.automators:
            if entry.uid_ref in seen:
                dups.append(entry.uid_ref)
            seen.add(entry.uid_ref)
        if dups:
            raise ValueError(f"duplicate automators uid_ref(s): {', '.join(dups)}")
        return self
