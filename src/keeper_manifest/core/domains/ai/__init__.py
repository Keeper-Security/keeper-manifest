"""AI domain: agent kits, memory policy, agentic skill policy, AI Act, AI agents,
AI policy, AI tokens, and non-human identities (NHI)."""

from keeper_manifest.core.domains.ai.agent_kit_diff import (
    compute_agent_kit_diff,
)
from keeper_manifest.core.domains.ai.agent_memory_policy_diff import (
    compute_agent_memory_policy_diff,
)
from keeper_manifest.core.domains.ai.agentic_skill_policy_diff import (
    compute_agentic_skill_policy_diff,
)
from keeper_manifest.core.domains.ai.ai_act_diff import (
    compute_ai_act_diff,
)
from keeper_manifest.core.domains.ai.ai_agent_diff import (
    compute_ai_agent_diff,
)
from keeper_manifest.core.domains.ai.ai_policy_diff import (
    compute_ai_policy_diff,
)
from keeper_manifest.core.domains.ai.ai_token_diff import (
    compute_ai_token_diff,
)
from keeper_manifest.core.domains.ai.models_agent_kit import (
    AgentKitManifestV1,
    SakAgent,
    SakCommanderBinding,
    SakKsmBinding,
    SakPolicy,
    SakSkill,
)

# UidRef and NonEmptyString appear in multiple source files; expose once each.
from keeper_manifest.core.domains.ai.models_agent_memory_policy import (
    AGENT_MEMORY_POLICY_FAMILY,
    AgentMemoryPolicyManifest,
    MemoryIsolationMode,
    MemoryPolicyEntry,
    NonEmptyString,
    UidRef,
    load_agent_memory_policy_manifest,
)
from keeper_manifest.core.domains.ai.models_agentic_skill_policy import (
    AGENTIC_SKILL_POLICY_FAMILY,
    AgenticSkillPolicyManifest,
    AgentRolePolicy,
    SkillEntry,
    load_agentic_skill_policy_manifest,
)
from keeper_manifest.core.domains.ai.models_ai_act import (
    AiActAnnexIiiCategory,
    AiActArticleStatus,
    AiActControlMapping,
    AiActLoggingRequirement,
    AiActOversightGate,
    AiActProfileManifestV1,
    AiActRiskTier,
)
from keeper_manifest.core.domains.ai.models_ai_agent import (
    AI_AGENT_FAMILY,
    AiAgentManifest,
    AiAgentResource,
    load_ai_agent_manifest,
)
from keeper_manifest.core.domains.ai.models_ai_policy import (
    AI_POLICY_FAMILY,
    AiPolicyManifestV1,
    AiSessionPolicy,
    AnomalyRule,
    AnomalySensitivity,
    SessionAction,
)
from keeper_manifest.core.domains.ai.models_ai_token import (
    AiCapabilityToken,
    AiTokenManifestV1,
    AiTokenResourceBinding,
    FederationType,
    TokenRevocationTrigger,
    TokenScope,
    WorkloadIdentityBinding,
)
from keeper_manifest.core.domains.ai.models_nhi import (
    NHI_FAMILY,
    NhiAgent,
    NhiAgentKind,
    NhiAgentManifest,
    NhiAgentResource,
    NhiAgentType,
    NhiManifestV1,
    NhiRotationPolicy,
    NhiScopeBinding,
    load_nhi_manifest,
)
from keeper_manifest.core.domains.ai.nhi_diff import (
    compute_nhi_diff,
)

__all__ = [
    # models_agent_kit
    "SakSkill",
    "SakAgent",
    "SakKsmBinding",
    "SakCommanderBinding",
    "SakPolicy",
    "AgentKitManifestV1",
    # agent_kit_diff
    "compute_agent_kit_diff",
    # models_agent_memory_policy
    "AGENT_MEMORY_POLICY_FAMILY",
    "UidRef",
    "NonEmptyString",
    "MemoryIsolationMode",
    "MemoryPolicyEntry",
    "AgentMemoryPolicyManifest",
    "load_agent_memory_policy_manifest",
    # agent_memory_policy_diff
    "compute_agent_memory_policy_diff",
    # models_agentic_skill_policy
    "AGENTIC_SKILL_POLICY_FAMILY",
    "SkillEntry",
    "AgentRolePolicy",
    "AgenticSkillPolicyManifest",
    "load_agentic_skill_policy_manifest",
    # agentic_skill_policy_diff
    "compute_agentic_skill_policy_diff",
    # models_ai_act
    "AiActRiskTier",
    "AiActAnnexIiiCategory",
    "AiActArticleStatus",
    "AiActLoggingRequirement",
    "AiActOversightGate",
    "AiActControlMapping",
    "AiActProfileManifestV1",
    # ai_act_diff
    "compute_ai_act_diff",
    # models_ai_agent
    "AI_AGENT_FAMILY",
    "AiAgentResource",
    "AiAgentManifest",
    "load_ai_agent_manifest",
    # ai_agent_diff
    "compute_ai_agent_diff",
    # models_ai_policy
    "AnomalySensitivity",
    "SessionAction",
    "AnomalyRule",
    "AiSessionPolicy",
    "AiPolicyManifestV1",
    "AI_POLICY_FAMILY",
    # ai_policy_diff
    "compute_ai_policy_diff",
    # models_ai_token
    "TokenScope",
    "TokenRevocationTrigger",
    "FederationType",
    "WorkloadIdentityBinding",
    "AiTokenResourceBinding",
    "AiCapabilityToken",
    "AiTokenManifestV1",
    # ai_token_diff
    "compute_ai_token_diff",
    # models_nhi
    "NhiAgentKind",
    "NhiRotationPolicy",
    "NhiScopeBinding",
    "NhiAgent",
    "NhiManifestV1",
    "NHI_FAMILY",
    "NhiAgentType",
    "NhiAgentResource",
    "NhiAgentManifest",
    "load_nhi_manifest",
    # nhi_diff
    "compute_nhi_diff",
]
