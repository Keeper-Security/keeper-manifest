from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

ENTERPRISE_API_KEY_FAMILY = "keeper-enterprise-api-key.v1"


class EnterpriseApiKeyRole(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Literal["SIEM", "CSPM", "BILLING"]
    action: Literal["read", "read_write"] = "read"

    def commander_spec(self) -> str:
        action_id = 1 if self.action == "read" else 2
        return f"{self.name}:{action_id}"


class EnterpriseApiKey(BaseModel):
    model_config = ConfigDict(extra="forbid")
    uid_ref: str
    keeper_uid: str | None = None
    name: str
    roles: list[EnterpriseApiKeyRole] = Field(min_length=1)
    expires: Literal["24h", "7d", "30d", "1y", "never"] = "never"
    external: bool = False


class EnterpriseApiKeyManifestV1(BaseModel):
    enterprise_api_key_schema: Literal["keeper-enterprise-api-key.v1"] = Field(
        default="keeper-enterprise-api-key.v1",
        alias="schema",
    )
    api_keys: list[EnterpriseApiKey] = Field(default_factory=lambda: list())

    model_config = {"populate_by_name": True, "extra": "forbid"}

    @model_validator(mode="after")
    def _uid_refs_unique(self) -> EnterpriseApiKeyManifestV1:
        seen: set[str] = set()
        dups = []
        for key in self.api_keys:
            if key.uid_ref in seen:
                dups.append(key.uid_ref)
            seen.add(key.uid_ref)
        if dups:
            raise ValueError(f"duplicate api_keys uid_ref(s): {', '.join(dups)}")
        return self
