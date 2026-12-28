//! Protobuf wire types, policy JSON schemas, and cryptographic builders for Keeper
//! Endpoint Privilege Manager `pedm.proto` (package `PEDM`, syntax `proto3`).

use std::num::NonZeroU32;

use hmac::{Hmac, Mac};
use prost::Message as _;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::{
    automator::{keeper_aes256_gcm_decrypt, keeper_aes256_gcm_encrypt},
    encode_base64url, ProtoExtError,
};

pub use keeper_api::proto::folder::SetBooleanValue;

type HmacSha256 = Hmac<Sha256>;

/// Default PBKDF2-HMAC-SHA256 iteration count used by Keeper Commander to derive `agent_key`.
pub const PEDM_AGENT_KEY_ITERATIONS: u32 = 1_000_000;

/// Sentinel 16-byte all-zeros UID representing "all agents / wildcard" in PEDM requests.
pub const PEDM_ALL_AGENTS_UID: [u8; 16] = [0u8; 16];

/// KRouter endpoint paths for Keeper Endpoint Privilege Manager (PEDM / EPM).
pub const ENDPOINT_PEDM_SYNC_DATA: &str = "pedm/sync_pedm_data";
pub const ENDPOINT_PEDM_MODIFY_POLICY: &str = "pedm/modify_policy";
pub const ENDPOINT_PEDM_SET_POLICY_COLLECTIONS: &str = "pedm/set_policy_collections";
pub const ENDPOINT_PEDM_MODIFY_COLLECTION: &str = "pedm/modify_collection";
pub const ENDPOINT_PEDM_GET_COLLECTION_LINKS: &str = "pedm/get_collection_links";
pub const ENDPOINT_PEDM_SET_COLLECTION_LINKS: &str = "pedm/set_collection_links";
pub const ENDPOINT_PEDM_MODIFY_DEPLOYMENT: &str = "pedm/modify_deployment";
pub const ENDPOINT_PEDM_MODIFY_AGENT: &str = "pedm/modify_agent";
pub const ENDPOINT_PEDM_APPROVAL_ACTION: &str = "pedm/approval_action";
pub const ENDPOINT_PEDM_GET_AUDIT_COLLECTIONS: &str = "pedm/get_audit_collections";
pub const ENDPOINT_PEDM_GET_POLICY_AGENTS: &str = "pedm/get_policy_agents";
pub const ENDPOINT_PEDM_GET_AUDIT_EVENT_DIMENSIONS: &str = "pedm/get_audit_event_dimensions";
pub const ENDPOINT_PEDM_GET_SUMMARY_AUDIT_REPORT: &str = "pedm/get_summary_audit_report";

/// Entity link target category (`PEDM.CollectionLinkType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum CollectionLinkType {
    CltOther = 0,
    CltAgent = 1,
    CltPolicy = 2,
    CltCollection = 3,
    CltDeployment = 4,
}

impl CollectionLinkType {
    pub fn as_str_name(&self) -> &'static str {
        match self {
            Self::CltOther => "CLT_OTHER",
            Self::CltAgent => "CLT_AGENT",
            Self::CltPolicy => "CLT_POLICY",
            Self::CltCollection => "CLT_COLLECTION",
            Self::CltDeployment => "CLT_DEPLOYMENT",
        }
    }

    pub fn from_str_name(value: &str) -> Option<Self> {
        match value {
            "CLT_OTHER" => Some(Self::CltOther),
            "CLT_AGENT" => Some(Self::CltAgent),
            "CLT_POLICY" => Some(Self::CltPolicy),
            "CLT_COLLECTION" => Some(Self::CltCollection),
            "CLT_DEPLOYMENT" => Some(Self::CltDeployment),
            _ => None,
        }
    }
}

/// Privilege elevation approval state (`PEDM.ApprovalStatusType`).
///
/// Note: value `4` is intentionally skipped in upstream `pedm.proto`; `AST_ESCALATED = 5`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ApprovalStatusType {
    AstUnspecified = 0,
    AstApproved = 1,
    AstDenied = 2,
    AstExpired = 3,
    AstEscalated = 5,
}

impl ApprovalStatusType {
    pub fn as_str_name(&self) -> &'static str {
        match self {
            Self::AstUnspecified => "AST_UNSPECIFIED",
            Self::AstApproved => "AST_APPROVED",
            Self::AstDenied => "AST_DENIED",
            Self::AstExpired => "AST_EXPIRED",
            Self::AstEscalated => "AST_ESCALATED",
        }
    }

    pub fn from_str_name(value: &str) -> Option<Self> {
        match value {
            "AST_UNSPECIFIED" => Some(Self::AstUnspecified),
            "AST_APPROVED" => Some(Self::AstApproved),
            "AST_DENIED" => Some(Self::AstDenied),
            "AST_EXPIRED" => Some(Self::AstExpired),
            "AST_ESCALATED" => Some(Self::AstEscalated),
            _ => None,
        }
    }
}

/// Wire-compatible `google.protobuf.BytesValue` wrapper used for binary UID filters.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct BytesValue {
    #[prost(bytes = "vec", tag = "1")]
    pub value: Vec<u8>,
}

/// Validate a PEDM TOTP code (`PEDM.PEDMTOTPValidateRequest`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PedmTotpValidateRequest {
    #[prost(string, tag = "1")]
    pub username: String,
    #[prost(int32, tag = "2")]
    pub enterprise_id: i32,
    #[prost(int32, tag = "3")]
    pub code: i32,
}

/// Exact-case alias matching `PEDM.PEDMTOTPValidateRequest` in `pedm.proto`.
pub type PEDMTOTPValidateRequest = PedmTotpValidateRequest;

/// Per-entity mutation status (`PEDM.PedmStatus`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PedmStatus {
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub key: Vec<Vec<u8>>,
    #[prost(bool, tag = "2")]
    pub success: bool,
    #[prost(string, tag = "3")]
    pub message: String,
}

/// Batch mutation status response (`PEDM.PedmStatusResponse`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PedmStatusResponse {
    #[prost(message, repeated, tag = "1")]
    pub add_status: Vec<PedmStatus>,
    #[prost(message, repeated, tag = "2")]
    pub update_status: Vec<PedmStatus>,
    #[prost(message, repeated, tag = "3")]
    pub remove_status: Vec<PedmStatus>,
}

/// Encrypted deployment inner payload (`PEDM.DeploymentData`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct DeploymentData {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(bytes = "vec", tag = "2")]
    pub ec_private_key: Vec<u8>,
}

/// Create a PEDM deployment (`PEDM.DeploymentCreateRequest`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct DeploymentCreateRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub deployment_uid: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub aes_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub ec_public_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub spiffe_certificate: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    pub encrypted_data: Vec<u8>,
    #[prost(bytes = "vec", tag = "6")]
    pub agent_data: Vec<u8>,
}

/// Update an existing PEDM deployment (`PEDM.DeploymentUpdateRequest`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct DeploymentUpdateRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub deployment_uid: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub encrypted_data: Vec<u8>,
    #[prost(enumeration = "SetBooleanValue", tag = "3")]
    pub disabled: i32,
    #[prost(bytes = "vec", tag = "4")]
    pub spiffe_certificate: Vec<u8>,
}

/// Batch deployment mutation request (`PEDM.ModifyDeploymentRequest`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ModifyDeploymentRequest {
    #[prost(message, repeated, tag = "1")]
    pub add_deployment: Vec<DeploymentCreateRequest>,
    #[prost(message, repeated, tag = "2")]
    pub update_deployment: Vec<DeploymentUpdateRequest>,
    #[prost(bytes = "vec", repeated, tag = "3")]
    pub remove_deployment: Vec<Vec<u8>>,
}

/// Update a PEDM endpoint agent (`PEDM.AgentUpdate`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AgentUpdate {
    #[prost(bytes = "vec", tag = "1")]
    pub agent_uid: Vec<u8>,
    #[prost(enumeration = "SetBooleanValue", tag = "2")]
    pub disabled: i32,
    #[prost(bytes = "vec", tag = "3")]
    pub deployment_uid: Vec<u8>,
}

/// Batch agent mutation request (`PEDM.ModifyAgentRequest`).
///
/// Note: field tag `1` is intentionally absent in upstream `pedm.proto`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ModifyAgentRequest {
    #[prost(message, repeated, tag = "2")]
    pub update_agent: Vec<AgentUpdate>,
    #[prost(bytes = "vec", repeated, tag = "3")]
    pub remove_agent: Vec<Vec<u8>>,
}

/// Create a PEDM policy (`PEDM.PolicyAdd`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PolicyAdd {
    #[prost(bytes = "vec", tag = "1")]
    pub policy_uid: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub plain_data: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub encrypted_data: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub encrypted_key: Vec<u8>,
    #[prost(bool, tag = "5")]
    pub disabled: bool,
}

/// Update an existing PEDM policy (`PEDM.PolicyUpdate`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PolicyUpdate {
    #[prost(bytes = "vec", tag = "1")]
    pub policy_uid: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub plain_data: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub encrypted_data: Vec<u8>,
    #[prost(enumeration = "SetBooleanValue", tag = "4")]
    pub disabled: i32,
}

/// Batch policy mutation request (`PEDM.PolicyRequest`, sent to `pedm/modify_policy`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PolicyRequest {
    #[prost(message, repeated, tag = "1")]
    pub add_policy: Vec<PolicyAdd>,
    #[prost(message, repeated, tag = "2")]
    pub update_policy: Vec<PolicyUpdate>,
    #[prost(bytes = "vec", repeated, tag = "3")]
    pub remove_policy: Vec<Vec<u8>>,
}

/// Alias matching Keeper's `ModifyPolicesRequest` naming convention.
pub type ModifyPolicesRequest = PolicyRequest;
/// Correctly spelled alias for [`PolicyRequest`].
pub type ModifyPoliciesRequest = PolicyRequest;

/// Link a policy to one or more collections (`PEDM.PolicyLink`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PolicyLink {
    #[prost(bytes = "vec", tag = "1")]
    pub policy_uid: Vec<u8>,
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub collection_uid: Vec<Vec<u8>>,
}

/// Assign collections to policies (`PEDM.SetPolicyCollectionRequest`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct SetPolicyCollectionRequest {
    #[prost(message, repeated, tag = "1")]
    pub set_collection: Vec<PolicyLink>,
}

/// Collection entity payload (`PEDM.CollectionValue`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct CollectionValue {
    #[prost(bytes = "vec", tag = "1")]
    pub collection_uid: Vec<u8>,
    #[prost(int32, tag = "2")]
    pub collection_type: i32,
    #[prost(bytes = "vec", tag = "3")]
    pub encrypted_data: Vec<u8>,
}

/// Link record associating a collection with a target entity (`PEDM.CollectionLinkData`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct CollectionLinkData {
    #[prost(bytes = "vec", tag = "1")]
    pub collection_uid: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub link_uid: Vec<u8>,
    #[prost(enumeration = "CollectionLinkType", tag = "3")]
    pub link_type: i32,
    #[prost(bytes = "vec", tag = "4")]
    pub link_data: Vec<u8>,
}

/// Batch collection mutation request (`PEDM.CollectionRequest`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct CollectionRequest {
    #[prost(message, repeated, tag = "1")]
    pub add_collection: Vec<CollectionValue>,
    #[prost(message, repeated, tag = "2")]
    pub update_collection: Vec<CollectionValue>,
    #[prost(bytes = "vec", repeated, tag = "3")]
    pub remove_collection: Vec<Vec<u8>>,
}

/// Add or remove collection links (`PEDM.SetCollectionLinkRequest`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct SetCollectionLinkRequest {
    #[prost(message, repeated, tag = "1")]
    pub add_collection: Vec<CollectionLinkData>,
    #[prost(message, repeated, tag = "2")]
    pub remove_collection: Vec<CollectionLink>,
}

/// Approval expiration extension (`PEDM.ApprovalExtendData`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ApprovalExtendData {
    #[prost(bytes = "vec", tag = "1")]
    pub approval_uid: Vec<u8>,
    #[prost(int32, tag = "2")]
    pub expire_in: i32,
}

/// Modify approval expiration (`PEDM.ModifyApprovalRequest`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ModifyApprovalRequest {
    #[prost(message, repeated, tag = "1")]
    pub extend_approval: Vec<ApprovalExtendData>,
}

/// Approve, deny, or remove elevation requests (`PEDM.ApprovalActionRequest`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ApprovalActionRequest {
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub approve: Vec<Vec<u8>>,
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub deny: Vec<Vec<u8>>,
    #[prost(bytes = "vec", repeated, tag = "3")]
    pub remove: Vec<Vec<u8>>,
}

/// Synced deployment state node (`PEDM.DeploymentNode`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct DeploymentNode {
    #[prost(bytes = "vec", tag = "1")]
    pub deployment_uid: Vec<u8>,
    #[prost(bool, tag = "2")]
    pub disabled: bool,
    #[prost(bytes = "vec", tag = "3")]
    pub aes_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub ec_public_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    pub encrypted_data: Vec<u8>,
    #[prost(bytes = "vec", tag = "6")]
    pub agent_data: Vec<u8>,
    #[prost(int64, tag = "7")]
    pub created: i64,
    #[prost(int64, tag = "8")]
    pub modified: i64,
}

/// Synced endpoint agent state node (`PEDM.AgentNode`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AgentNode {
    #[prost(bytes = "vec", tag = "1")]
    pub agent_uid: Vec<u8>,
    #[prost(string, tag = "2")]
    pub machine_id: String,
    #[prost(bytes = "vec", tag = "3")]
    pub deployment_uid: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub ec_public_key: Vec<u8>,
    #[prost(bool, tag = "5")]
    pub disabled: bool,
    #[prost(bytes = "vec", tag = "6")]
    pub encrypted_data: Vec<u8>,
    #[prost(int64, tag = "7")]
    pub created: i64,
    #[prost(int64, tag = "8")]
    pub modified: i64,
}

/// Synced policy state node (`PEDM.PolicyNode`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PolicyNode {
    #[prost(bytes = "vec", tag = "1")]
    pub policy_uid: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub plain_data: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub encrypted_data: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub encrypted_key: Vec<u8>,
    #[prost(int64, tag = "5")]
    pub created: i64,
    #[prost(int64, tag = "6")]
    pub modified: i64,
    #[prost(bool, tag = "7")]
    pub disabled: bool,
}

/// Synced collection state node (`PEDM.CollectionNode`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct CollectionNode {
    #[prost(bytes = "vec", tag = "1")]
    pub collection_uid: Vec<u8>,
    #[prost(int32, tag = "2")]
    pub collection_type: i32,
    #[prost(bytes = "vec", tag = "3")]
    pub encrypted_data: Vec<u8>,
    #[prost(int64, tag = "4")]
    pub created: i64,
}

/// Synced collection link key (`PEDM.CollectionLink`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct CollectionLink {
    #[prost(bytes = "vec", tag = "1")]
    pub collection_uid: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub link_uid: Vec<u8>,
    #[prost(enumeration = "CollectionLinkType", tag = "3")]
    pub link_type: i32,
}

/// Synced approval status transition (`PEDM.ApprovalStatusNode`).
///
/// Note: tags 4..6 and 8..9 are intentionally absent in upstream `pedm.proto`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ApprovalStatusNode {
    #[prost(bytes = "vec", tag = "1")]
    pub approval_uid: Vec<u8>,
    #[prost(enumeration = "ApprovalStatusType", tag = "2")]
    pub approval_status: i32,
    #[prost(int64, tag = "3")]
    pub enterprise_user_id: i64,
    #[prost(int32, tag = "7")]
    pub expire_in: i32,
    #[prost(int64, tag = "10")]
    pub modified: i64,
}

/// Synced privilege elevation approval request (`PEDM.ApprovalNode`).
///
/// Note: tags 8..9 are intentionally absent in upstream `pedm.proto`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ApprovalNode {
    #[prost(bytes = "vec", tag = "1")]
    pub approval_uid: Vec<u8>,
    #[prost(int32, tag = "2")]
    pub approval_type: i32,
    #[prost(bytes = "vec", tag = "3")]
    pub agent_uid: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub account_info: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    pub application_info: Vec<u8>,
    #[prost(bytes = "vec", tag = "6")]
    pub justification: Vec<u8>,
    #[prost(int32, tag = "7")]
    pub expire_in: i32,
    #[prost(int64, tag = "10")]
    pub created: i64,
}

/// Full sync cursor (`PEDM.FullSyncToken`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct FullSyncToken {
    #[prost(int64, tag = "1")]
    pub start_revision: i64,
    #[prost(int32, tag = "2")]
    pub entity: i32,
    #[prost(bytes = "vec", repeated, tag = "3")]
    pub key: Vec<Vec<u8>>,
}

/// Incremental sync cursor (`PEDM.IncSyncToken`).
///
/// Note: field tag `1` is intentionally absent in upstream `pedm.proto`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct IncSyncToken {
    #[prost(int64, tag = "2")]
    pub last_revision: i64,
}

/// Continuation token union for PEDM state sync (`PEDM.PedmSyncToken`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PedmSyncToken {
    #[prost(oneof = "pedm_sync_token::Token", tags = "2, 3")]
    pub token: Option<pedm_sync_token::Token>,
}

/// Nested oneof variants for [`PedmSyncToken`].
pub mod pedm_sync_token {
    use super::*;

    #[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
    pub enum Token {
        #[prost(message, tag = "2")]
        FullSync(FullSyncToken),
        #[prost(message, tag = "3")]
        IncSync(IncSyncToken),
    }
}

/// Request PEDM enterprise state page (`PEDM.GetPedmDataRequest`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct GetPedmDataRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub continuation_token: Vec<u8>,
}

/// Paginated PEDM state sync response (`PEDM.GetPedmDataResponse`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct GetPedmDataResponse {
    #[prost(bytes = "vec", tag = "1")]
    pub continuation_token: Vec<u8>,
    #[prost(bool, tag = "2")]
    pub reset_cache: bool,
    #[prost(bool, tag = "3")]
    pub has_more: bool,
    #[prost(bytes = "vec", repeated, tag = "10")]
    pub removed_deployments: Vec<Vec<u8>>,
    #[prost(bytes = "vec", repeated, tag = "11")]
    pub removed_agents: Vec<Vec<u8>>,
    #[prost(bytes = "vec", repeated, tag = "12")]
    pub removed_policies: Vec<Vec<u8>>,
    #[prost(bytes = "vec", repeated, tag = "13")]
    pub removed_collection: Vec<Vec<u8>>,
    #[prost(message, repeated, tag = "14")]
    pub removed_collection_link: Vec<CollectionLink>,
    #[prost(bytes = "vec", repeated, tag = "15")]
    pub removed_approvals: Vec<Vec<u8>>,
    #[prost(message, repeated, tag = "20")]
    pub deployments: Vec<DeploymentNode>,
    #[prost(message, repeated, tag = "21")]
    pub agents: Vec<AgentNode>,
    #[prost(message, repeated, tag = "22")]
    pub policies: Vec<PolicyNode>,
    #[prost(message, repeated, tag = "23")]
    pub collections: Vec<CollectionNode>,
    #[prost(message, repeated, tag = "24")]
    pub collection_link: Vec<CollectionLink>,
    #[prost(message, repeated, tag = "25")]
    pub approvals: Vec<ApprovalNode>,
    #[prost(message, repeated, tag = "26")]
    pub approval_status: Vec<ApprovalStatusNode>,
}

/// Query agents governed by one or more policies (`PEDM.PolicyAgentRequest`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PolicyAgentRequest {
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub policy_uid: Vec<Vec<u8>>,
    #[prost(bool, tag = "2")]
    pub summary_only: bool,
}

/// Agents governed by queried policies (`PEDM.PolicyAgentResponse`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PolicyAgentResponse {
    #[prost(int32, tag = "1")]
    pub agent_count: i32,
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub agent_uid: Vec<Vec<u8>>,
}

/// Fetch encrypted audit/collection values (`PEDM.AuditCollectionRequest`, `pedm/get_audit_collections`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AuditCollectionRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub continuation_token: Vec<u8>,
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub value_uid: Vec<Vec<u8>>,
    #[prost(string, repeated, tag = "3")]
    pub collection_name: Vec<String>,
}

/// Alias for fetching collection data (`GetCollectionDataRequest`).
pub type GetCollectionDataRequest = AuditCollectionRequest;

/// Single audit collection value record (`PEDM.AuditCollectionValue`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AuditCollectionValue {
    #[prost(string, tag = "1")]
    pub collection_name: String,
    #[prost(bytes = "vec", tag = "2")]
    pub value_uid: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub encrypted_data: Vec<u8>,
    #[prost(int64, tag = "4")]
    pub created: i64,
}

/// Paginated audit collection data response (`PEDM.AuditCollectionResponse`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AuditCollectionResponse {
    #[prost(message, repeated, tag = "1")]
    pub values: Vec<AuditCollectionValue>,
    #[prost(bool, tag = "2")]
    pub has_more: bool,
    #[prost(bytes = "vec", tag = "3")]
    pub continuation_token: Vec<u8>,
}

/// Alias for collection data response (`GetCollectionDataResponse`).
pub type GetCollectionDataResponse = AuditCollectionResponse;

/// Query collection link metadata (`PEDM.GetCollectionLinkRequest`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct GetCollectionLinkRequest {
    #[prost(message, repeated, tag = "1")]
    pub collection_link: Vec<CollectionLink>,
}

/// Collection link metadata response (`PEDM.GetCollectionLinkResponse`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct GetCollectionLinkResponse {
    #[prost(message, repeated, tag = "1")]
    pub collection_link_data: Vec<CollectionLinkData>,
}

/// Offline agent registration payload (`PEDM.OfflineAgentRegisterRequest`).
///
/// Note: field tag `6` is intentionally absent in upstream `pedm.proto`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct OfflineAgentRegisterRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub agent_uid: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub deployment_uid: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub public_key: Vec<u8>,
    #[prost(string, tag = "4")]
    pub machine_id: String,
    #[prost(message, repeated, tag = "5")]
    pub collection: Vec<CollectionValue>,
    #[prost(bytes = "vec", tag = "7")]
    pub agent_data: Vec<u8>,
}

/// Offline agent registration response (`PEDM.OfflineAgentRegisterResponse`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct OfflineAgentRegisterResponse {
    #[prost(bytes = "vec", tag = "1")]
    pub agent_uid: Vec<u8>,
}

/// Offline agent sync-down request (`PEDM.OfflineAgentSyncDownRequest`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct OfflineAgentSyncDownRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub agent_uid: Vec<u8>,
}

/// Offline agent sync-down response (`PEDM.OfflineAgentSyncDownResponse`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct OfflineAgentSyncDownResponse {
    #[prost(bytes = "vec", tag = "1")]
    pub encrypted_sync_data: Vec<u8>,
}

/// Query last-seen timestamps for agents (`PEDM.GetAgentLastSeenRequest`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct GetAgentLastSeenRequest {
    #[prost(bool, tag = "1")]
    pub active_only: bool,
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub agent_uid: Vec<Vec<u8>>,
}

/// Per-agent last-seen timestamp (`PEDM.AgentLastSeen`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AgentLastSeen {
    #[prost(bytes = "vec", tag = "1")]
    pub agent_uid: Vec<u8>,
    #[prost(int64, tag = "2")]
    pub last_seen: i64,
}

/// Last-seen response (`PEDM.GetAgentLastSeenResponse`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct GetAgentLastSeenResponse {
    #[prost(message, repeated, tag = "1")]
    pub last_seen: Vec<AgentLastSeen>,
}

/// Query active agent counts across enterprises (`PEDM.GetActiveAgentCountRequest`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct GetActiveAgentCountRequest {
    #[prost(int32, repeated, tag = "1")]
    pub enterprise_id: Vec<i32>,
}

/// Active agent count for an enterprise (`PEDM.ActiveAgentCount`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ActiveAgentCount {
    #[prost(int32, tag = "1")]
    pub enterprise_id: i32,
    #[prost(int32, tag = "2")]
    pub active_agents: i32,
}

/// Failure record when querying active agent count (`PEDM.ActiveAgentFailure`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ActiveAgentFailure {
    #[prost(int32, tag = "1")]
    pub enterprise_id: i32,
    #[prost(string, tag = "2")]
    pub message: String,
}

/// Active agent count response (`PEDM.GetActiveAgentCountResponse`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct GetActiveAgentCountResponse {
    #[prost(message, repeated, tag = "1")]
    pub agent_count: Vec<ActiveAgentCount>,
    #[prost(message, repeated, tag = "2")]
    pub failed_count: Vec<ActiveAgentFailure>,
}

/// Query daily active agent counts (`PEDM.GetAgentDailyCountRequest`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct GetAgentDailyCountRequest {
    #[prost(int32, repeated, tag = "1")]
    pub enterprise_id: Vec<i32>,
    #[prost(oneof = "get_agent_daily_count_request::Period", tags = "2, 3")]
    pub period: Option<get_agent_daily_count_request::Period>,
}

/// Nested oneof variants for [`GetAgentDailyCountRequest`].
pub mod get_agent_daily_count_request {
    use super::*;

    #[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
    pub enum Period {
        #[prost(message, tag = "2")]
        MonthYear(MonthYear),
        #[prost(message, tag = "3")]
        DateRange(DateRange),
    }
}

/// Calendar month and year filter (`PEDM.MonthYear`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct MonthYear {
    #[prost(int32, tag = "1")]
    pub month: i32,
    #[prost(int32, tag = "2")]
    pub year: i32,
}

/// Epoch timestamp range filter (`PEDM.DateRange`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct DateRange {
    #[prost(int64, tag = "1")]
    pub start: i64,
    #[prost(int64, tag = "2")]
    pub end: i64,
}

/// Single day agent count (`PEDM.AgentDailyCount`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AgentDailyCount {
    #[prost(int64, tag = "1")]
    pub date: i64,
    #[prost(int32, tag = "2")]
    pub agent_count: i32,
}

/// Daily agent counts grouped by enterprise (`PEDM.AgentCountForEnterprise`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AgentCountForEnterprise {
    #[prost(int32, tag = "1")]
    pub enterprise_id: i32,
    #[prost(message, repeated, tag = "2")]
    pub counts: Vec<AgentDailyCount>,
}

/// Daily agent count response (`PEDM.GetAgentDailyCountResponse`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct GetAgentDailyCountResponse {
    #[prost(message, repeated, tag = "1")]
    pub enterprise_counts: Vec<AgentCountForEnterprise>,
}

/// Query agentic workload counts (`PEDM.GetAgenticWorkloadCountRequest`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct GetAgenticWorkloadCountRequest {
    #[prost(int32, repeated, tag = "1")]
    pub enterprise_id: Vec<i32>,
    #[prost(oneof = "get_agentic_workload_count_request::Period", tags = "2, 3")]
    pub period: Option<get_agentic_workload_count_request::Period>,
}

/// Nested oneof variants for [`GetAgenticWorkloadCountRequest`].
pub mod get_agentic_workload_count_request {
    use super::*;

    #[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
    pub enum Period {
        #[prost(string, tag = "2")]
        Preset(String),
        #[prost(message, tag = "3")]
        Range(DateRange),
    }
}

/// Per-enterprise agentic workload count (`PEDM.EnterpriseWorkloadCount`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct EnterpriseWorkloadCount {
    #[prost(int32, tag = "1")]
    pub enterprise_id: i32,
    #[prost(int64, tag = "2")]
    pub workload_count: i64,
}

/// Agentic workload count response (`PEDM.GetAgenticWorkloadCountResponse`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct GetAgenticWorkloadCountResponse {
    #[prost(message, repeated, tag = "1")]
    pub counts: Vec<EnterpriseWorkloadCount>,
}

// ---------------------------------------------------------------------------
// PEDM PolicyData JSON Schema & Cryptographic / Request Helpers
// ---------------------------------------------------------------------------

/// `Actions.OnSuccess` block inside a PEDM [`PolicyData`] JSON document.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyOnSuccess {
    #[serde(rename = "Controls", default)]
    pub controls: Vec<String>,
}

/// `Actions.OnFailure` block inside a PEDM [`PolicyData`] JSON document.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyOnFailure {
    #[serde(rename = "Command", default)]
    pub command: String,
}

/// `Actions` block inside a PEDM [`PolicyData`] JSON document.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyActions {
    #[serde(rename = "OnSuccess", default)]
    pub on_success: PolicyOnSuccess,
    #[serde(rename = "OnFailure", default)]
    pub on_failure: PolicyOnFailure,
}

/// Built-in rule evaluation entry inside a PEDM [`PolicyData`] JSON document.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    #[serde(rename = "RuleName", default)]
    pub rule_name: String,
    #[serde(rename = "ErrorMessage", default)]
    pub error_message: String,
    #[serde(rename = "RuleExpressionType", default)]
    pub rule_expression_type: String,
    #[serde(rename = "Expression", default)]
    pub expression: String,
}

/// Structured representation of the AES-256-GCM encrypted JSON document stored in
/// `PolicyNode.encrypted_data`, `PolicyAdd.encrypted_data`, and `PolicyUpdate.encrypted_data`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyData {
    #[serde(rename = "PolicyName", default)]
    pub policy_name: String,
    #[serde(rename = "PolicyType", default)]
    pub policy_type: String,
    #[serde(rename = "PolicyId", default)]
    pub policy_id: String,
    #[serde(rename = "Status", default)]
    pub status: String,
    #[serde(rename = "Actions", default)]
    pub actions: PolicyActions,
    #[serde(
        rename = "NotificationMessage",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub notification_message: Option<String>,
    #[serde(
        rename = "NotificationRequiresAcknowledge",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub notification_requires_acknowledge: Option<bool>,
    #[serde(
        rename = "RiskLevel",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub risk_level: Option<i32>,
    #[serde(rename = "Operator", default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    #[serde(rename = "Rules", default)]
    pub rules: Vec<PolicyRule>,
    #[serde(rename = "UserCheck", default)]
    pub user_check: Vec<String>,
    #[serde(rename = "MachineCheck", default)]
    pub machine_check: Vec<String>,
    #[serde(rename = "ApplicationCheck", default)]
    pub application_check: Vec<String>,
    #[serde(rename = "DateCheck", default)]
    pub date_check: Vec< serde_json::Value>,
    #[serde(rename = "TimeCheck", default)]
    pub time_check: Vec<serde_json::Value>,
    #[serde(rename = "DayCheck", default)]
    pub day_check: Vec<serde_json::Value>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// Normalize an EPM policy type slug or PascalCase string into the canonical
/// Keeper PEDM wire value (`PrivilegeElevation`, `CommandLine`, `FileAccess`,
/// `LeastPrivilege`, `AgenticPrivilegeElevation`, `AgenticAi`, `AgenticAccess`,
/// `KeeperUpdate`).
pub fn normalize_policy_type(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "PrivilegeElevation".to_string();
    }
    match trimmed.to_ascii_lowercase().replace(['-', ' '], "_").as_str() {
        "elevation" | "privilege_elevation" | "privilegeelevation" => {
            "PrivilegeElevation".to_string()
        }
        "command" | "command_line" | "commandline" => "CommandLine".to_string(),
        "file_access" | "fileaccess" => "FileAccess".to_string(),
        "least_privilege" | "leastprivilege" => "LeastPrivilege".to_string(),
        "agentic_privilege_elevation" | "agenticprivilegeelevation" => {
            "AgenticPrivilegeElevation".to_string()
        }
        "agentic_ai" | "agenticai" => "AgenticAi".to_string(),
        "agentic_access" | "agenticaccess" => "AgenticAccess".to_string(),
        "keeper_update" | "keeperupdate" => "KeeperUpdate".to_string(),
        _ => trimmed.to_string(),
    }
}

impl PolicyData {
    /// Construct a default PEDM policy JSON document matching Commander's `pedm policy add` schema.
    pub fn new_default(
        policy_id: impl Into<String>,
        policy_name: impl Into<String>,
        policy_type: impl Into<String>,
        status: impl Into<String>,
        controls: Vec<String>,
    ) -> Self {
        let policy_type_str = normalize_policy_type(&policy_type.into());
        let (user_check, machine_check, app_check) = match policy_type_str.as_str() {
            "CommandLine" => (vec!["*".to_string()], vec!["*".to_string()], Vec::new()),
            "LeastPrivilege" => (Vec::new(), vec!["*".to_string()], Vec::new()),
            _ => (
                vec!["*".to_string()],
                vec!["*".to_string()],
                vec!["*".to_string()],
            ),
        };

        Self {
            policy_name: policy_name.into(),
            policy_type: policy_type_str,
            policy_id: policy_id.into(),
            status: status.into(),
            actions: PolicyActions {
                on_success: PolicyOnSuccess { controls },
                on_failure: PolicyOnFailure {
                    command: String::new(),
                },
            },
            notification_message: Some(
                "A policy has been set to monitor mode.  When this policy is enabled, [mfa, justification, request] will be required to run this process as an administrator.".to_string(),
            ),
            notification_requires_acknowledge: Some(false),
            risk_level: Some(50),
            operator: Some("And".to_string()),
            rules: vec![
                PolicyRule {
                    rule_name: "UserCheck".to_string(),
                    error_message: "This user is not included in this policy".to_string(),
                    rule_expression_type: "BuiltInAction".to_string(),
                    expression: "CheckUser()".to_string(),
                },
                PolicyRule {
                    rule_name: "MachineCheck".to_string(),
                    error_message: "This Machine is not included in this policy".to_string(),
                    rule_expression_type: "BuiltInAction".to_string(),
                    expression: "CheckMachine()".to_string(),
                },
                PolicyRule {
                    rule_name: "ApplicationCheck".to_string(),
                    error_message: "This application is not included in this policy".to_string(),
                    rule_expression_type: "BuiltInAction".to_string(),
                    expression: "CheckFile(false)".to_string(),
                },
                PolicyRule {
                    rule_name: "DateCheck".to_string(),
                    error_message: "Current date is not covered by this policy".to_string(),
                    rule_expression_type: "BuiltInAction".to_string(),
                    expression: "CheckDate()".to_string(),
                },
                PolicyRule {
                    rule_name: "TimeCheck".to_string(),
                    error_message: "Current time is not covered by this policy".to_string(),
                    rule_expression_type: "BuiltInAction".to_string(),
                    expression: "CheckTime()".to_string(),
                },
                PolicyRule {
                    rule_name: "DayCheck".to_string(),
                    error_message: "Today is not included in this policy".to_string(),
                    rule_expression_type: "BuiltInAction".to_string(),
                    expression: "CheckDay()".to_string(),
                },
            ],
            user_check,
            machine_check,
            application_check: app_check,
            date_check: Vec::new(),
            time_check: Vec::new(),
            day_check: Vec::new(),
            extra: serde_json::Map::new(),
        }
    }
}

/// Decrypted view of a synced [`PolicyNode`].
#[derive(Clone, PartialEq, Eq)]
pub struct DecodedPolicyNode {
    pub policy_uid: String,
    pub policy_key: [u8; 32],
    pub data: PolicyData,
    pub admin_data: serde_json::Value,
    pub disabled: bool,
    pub created: i64,
    pub modified: i64,
}

impl std::fmt::Debug for DecodedPolicyNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecodedPolicyNode")
            .field("policy_uid", &self.policy_uid)
            .field("policy_key", &"<redacted>")
            .field("data", &self.data)
            .field("admin_data", &self.admin_data)
            .field("disabled", &self.disabled)
            .field("created", &self.created)
            .field("modified", &self.modified)
            .finish()
    }
}

/// Derive the 32-byte PEDM `agent_key` matching `PedmPlugin.agent_key` in Keeper Commander:
///
/// - `salt = tree_key[0..16] XOR tree_key[16..32]` (16 bytes)
/// - `password = base64url_no_pad(ec_private_key)` (UTF-8 bytes)
/// - `agent_key = PBKDF2-HMAC-SHA256(password, salt, 1_000_000)`
pub fn derive_pedm_agent_key(
    tree_key: &[u8; 32],
    ec_private_key: &[u8],
) -> Result<[u8; 32], ProtoExtError> {
    derive_pedm_agent_key_with_iterations(tree_key, ec_private_key, PEDM_AGENT_KEY_ITERATIONS)
}

/// Derive the 32-byte PEDM `agent_key` with a caller-specified PBKDF2 iteration count.
pub fn derive_pedm_agent_key_with_iterations(
    tree_key: &[u8; 32],
    ec_private_key: &[u8],
    iterations: u32,
) -> Result<[u8; 32], ProtoExtError> {
    let iter = NonZeroU32::new(iterations).ok_or_else(|| {
        ProtoExtError::InvalidArgument("PBKDF2 iteration count must be non-zero".to_string())
    })?;

    let mut salt = [0u8; 16];
    for i in 0..16 {
        salt[i] = tree_key[i] ^ tree_key[16 + i];
    }

    let password = crate::ZeroizingString::new(encode_base64url(ec_private_key));
    let mut agent_key = [0u8; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        iter,
        &salt,
        password.as_bytes(),
        &mut agent_key,
    );
    drop(password);
    Ok(agent_key)
}

/// Deterministically compute the 16-byte PEDM `collection_uid` matching `pedm_shared.get_collection_uid`:
/// `HMAC-SHA256(agent_key, be_i32(collection_type) || lower(trim(value)))` folded via 16-byte XOR.
pub fn compute_collection_uid_bytes(
    agent_key: &[u8],
    collection_type: i32,
    value: &str,
) -> Result<[u8; 16], ProtoExtError> {
    let mut mac = HmacSha256::new_from_slice(agent_key)
        .map_err(|e| ProtoExtError::InvalidKey(format!("invalid HMAC key length: {e}")))?;
    mac.update(&collection_type.to_be_bytes());
    mac.update(value.trim().to_lowercase().as_bytes());
    let digest = mac.finalize().into_bytes();

    let mut folded = [0u8; 16];
    for i in 0..16 {
        folded[i] = digest[i] ^ digest[16 + i];
    }
    Ok(folded)
}

/// Deterministically compute the base64url-encoded PEDM `collection_uid`.
pub fn compute_collection_uid(
    agent_key: &[u8],
    collection_type: i32,
    value: &str,
) -> Result<String, ProtoExtError> {
    let uid_bytes = compute_collection_uid_bytes(agent_key, collection_type, value)?;
    Ok(encode_base64url(&uid_bytes))
}

const MAX_PEDM_POLICY_JSON_BYTES: usize = 4 * 1024 * 1024;
const MAX_PEDM_JSON_DEPTH: usize = 64;

fn check_pedm_json_bounded(raw: &[u8]) -> Result<(), ProtoExtError> {
    if raw.len() > MAX_PEDM_POLICY_JSON_BYTES {
        return Err(ProtoExtError::InvalidArgument(format!(
            "PEDM JSON payload exceeds byte limit ({} > {MAX_PEDM_POLICY_JSON_BYTES})",
            raw.len()
        )));
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for &b in raw {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_PEDM_JSON_DEPTH {
                    return Err(ProtoExtError::InvalidArgument(format!(
                        "PEDM JSON nesting depth exceeds limit ({MAX_PEDM_JSON_DEPTH})"
                    )));
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

/// Decode a plaintext JSON byte slice into [`PolicyData`].
pub fn decode_policy_data_bytes(raw_json: &[u8]) -> Result<PolicyData, ProtoExtError> {
    check_pedm_json_bounded(raw_json)?;
    Ok(serde_json::from_slice(raw_json)?)
}

/// Serialize [`PolicyData`] into canonical UTF-8 JSON bytes.
pub fn encode_policy_data_bytes(policy_data: &PolicyData) -> Result<Vec<u8>, ProtoExtError> {
    Ok(serde_json::to_vec(policy_data)?)
}

/// Decrypt and decode a synced [`PolicyNode`] using the enterprise PEDM `agent_key`.
pub fn decode_policy_node(
    node: &PolicyNode,
    agent_key: &[u8; 32],
) -> Result<DecodedPolicyNode, ProtoExtError> {
    let key_vec = keeper_aes256_gcm_decrypt(&node.encrypted_key, agent_key)?;
    if key_vec.len() != 32 {
        return Err(ProtoExtError::InvalidKey(format!(
            "decrypted PEDM policy_key must be 32 bytes, got {}",
            key_vec.len()
        )));
    }
    let mut policy_key = [0u8; 32];
    policy_key.copy_from_slice(&key_vec);

    let decrypted_json = keeper_aes256_gcm_decrypt(&node.encrypted_data, &policy_key)?;
    let data = decode_policy_data_bytes(&decrypted_json)?;

    let admin_data = if node.plain_data.is_empty() {
        serde_json::json!({})
    } else {
        check_pedm_json_bounded(&node.plain_data)?;
        serde_json::from_slice(&node.plain_data)?
    };

    Ok(DecodedPolicyNode {
        policy_uid: encode_base64url(&node.policy_uid),
        policy_key,
        data,
        admin_data,
        disabled: node.disabled,
        created: node.created,
        modified: node.modified,
    })
}

/// Build a [`BytesValue`] filter message wrapping raw UID/filter bytes.
pub fn build_bytes_value_filter(value: impl Into<Vec<u8>>) -> BytesValue {
    BytesValue {
        value: value.into(),
    }
}

/// Encode a [`BytesValue`] filter directly into protobuf wire bytes.
pub fn encode_bytes_value_filter(value: &[u8]) -> Vec<u8> {
    use prost::Message;
    BytesValue {
        value: value.to_vec(),
    }
    .encode_to_vec()
}

/// Build a [`GetCollectionDataRequest`] (`AuditCollectionRequest`, `pedm/get_audit_collections`).
pub fn build_get_collection_data_request(
    continuation_token: Option<Vec<u8>>,
    value_uids: Vec<Vec<u8>>,
    collection_names: Vec<String>,
) -> GetCollectionDataRequest {
    AuditCollectionRequest {
        continuation_token: continuation_token.unwrap_or_default(),
        value_uid: value_uids,
        collection_name: collection_names,
    }
}

/// Build a [`GetPedmDataRequest`] for `pedm/sync_pedm_data`.
pub fn build_get_pedm_data_request(continuation_token: Option<Vec<u8>>) -> GetPedmDataRequest {
    GetPedmDataRequest {
        continuation_token: continuation_token.unwrap_or_default(),
    }
}

/// Build a [`GetCollectionLinkRequest`] for `pedm/get_collection_links`.
pub fn build_get_collection_link_request(links: Vec<CollectionLink>) -> GetCollectionLinkRequest {
    GetCollectionLinkRequest {
        collection_link: links,
    }
}

/// Encrypt and build a [`PolicyAdd`] message ready for [`ModifyPolicesRequest`].
pub fn build_policy_add(
    policy_uid: &[u8],
    policy_data: &PolicyData,
    admin_data: Option<&serde_json::Value>,
    policy_key: &[u8; 32],
    agent_key: &[u8; 32],
    disabled: bool,
) -> Result<PolicyAdd, ProtoExtError> {
    let encrypted_key = keeper_aes256_gcm_encrypt(policy_key, agent_key)?;
    let plain_data = match admin_data {
        Some(v) => serde_json::to_vec(v)?,
        None => b"{}".to_vec(),
    };
    let json_bytes = encode_policy_data_bytes(policy_data)?;
    let encrypted_data = keeper_aes256_gcm_encrypt(&json_bytes, policy_key)?;

    Ok(PolicyAdd {
        policy_uid: policy_uid.to_vec(),
        plain_data,
        encrypted_data,
        encrypted_key,
        disabled,
    })
}

/// Encrypt and build a [`PolicyUpdate`] message ready for [`ModifyPolicesRequest`].
pub fn build_policy_update(
    policy_uid: &[u8],
    policy_data: Option<&PolicyData>,
    admin_data: Option<&serde_json::Value>,
    policy_key: &[u8; 32],
    disabled: Option<bool>,
) -> Result<PolicyUpdate, ProtoExtError> {
    let plain_data = match admin_data {
        Some(v) => serde_json::to_vec(v)?,
        None => Vec::new(),
    };
    let encrypted_data = match policy_data {
        Some(pd) => {
            let json_bytes = encode_policy_data_bytes(pd)?;
            keeper_aes256_gcm_encrypt(&json_bytes, policy_key)?
        }
        None => Vec::new(),
    };
    let disabled_enum = match disabled {
        None => SetBooleanValue::BooleanNoChange as i32,
        Some(true) => SetBooleanValue::BooleanTrue as i32,
        Some(false) => SetBooleanValue::BooleanFalse as i32,
    };

    Ok(PolicyUpdate {
        policy_uid: policy_uid.to_vec(),
        plain_data,
        encrypted_data,
        disabled: disabled_enum,
    })
}

/// Build a [`ModifyPolicesRequest`] (`PolicyRequest`) for `pedm/modify_policy`.
pub fn build_modify_policies_request(
    add_policy: Vec<PolicyAdd>,
    update_policy: Vec<PolicyUpdate>,
    remove_policy: Vec<Vec<u8>>,
) -> ModifyPolicesRequest {
    PolicyRequest {
        add_policy,
        update_policy,
        remove_policy,
    }
}

/// Build a [`SetPolicyCollectionRequest`] linking a policy UID to collection UIDs.
pub fn build_set_policy_collections_request(
    policy_uids: &[Vec<u8>],
    collection_uids: &[Vec<u8>],
) -> SetPolicyCollectionRequest {
    SetPolicyCollectionRequest {
        set_collection: policy_uids
            .iter()
            .map(|p_uid| PolicyLink {
                policy_uid: p_uid.clone(),
                collection_uid: collection_uids.to_vec(),
            })
            .collect(),
    }
}

/// Decrypted PEDM deployment node from [`GetPedmDataResponse::deployments`].
#[derive(Clone, PartialEq, Eq)]
pub struct DecodedDeploymentNode {
    pub deployment_uid: String,
    pub name: String,
    pub disabled: bool,
    pub deployment_key: [u8; 32],
    pub ec_private_key: Vec<u8>,
    pub ec_public_key: Vec<u8>,
    pub created: i64,
    pub modified: i64,
}

impl std::fmt::Debug for DecodedDeploymentNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecodedDeploymentNode")
            .field("deployment_uid", &self.deployment_uid)
            .field("name", &self.name)
            .field("disabled", &self.disabled)
            .field("deployment_key", &"<redacted>")
            .field("ec_private_key", &"<redacted>")
            .field("ec_public_key_len", &self.ec_public_key.len())
            .field("created", &self.created)
            .field("modified", &self.modified)
            .finish()
    }
}

/// Decrypt a [`DeploymentNode`] using the enterprise `tree_key` (with optional fallback to `agent_key`).
///
/// Mirrors Keeper Commander `pedm/admin_plugin.py:load_deployment`:
/// 1. Unwraps `node.aes_key` (32-byte deployment AES key) using `tree_key`.
/// 2. Decrypts `node.encrypted_data` using the unwrapped `deployment_key` and decodes [`DeploymentData`].
pub fn decode_deployment_node(
    node: &DeploymentNode,
    tree_key: &[u8; 32],
    fallback_agent_key: Option<&[u8; 32]>,
) -> Result<DecodedDeploymentNode, ProtoExtError> {
    let key_bytes = match keeper_aes256_gcm_decrypt(&node.aes_key, tree_key) {
        Ok(b) => b,
        Err(primary_err) => match fallback_agent_key {
            Some(ak) => keeper_aes256_gcm_decrypt(&node.aes_key, ak)?,
            None => return Err(primary_err),
        },
    };
    let deployment_key: [u8; 32] = key_bytes.try_into().map_err(|v: Vec<u8>| {
        ProtoExtError::InvalidKey(format!(
            "decrypted PEDM deployment key must be 32 bytes, got {}",
            v.len()
        ))
    })?;

    let (name, ec_private_key) = if node.encrypted_data.is_empty() {
        (String::new(), Vec::new())
    } else {
        let plain = keeper_aes256_gcm_decrypt(&node.encrypted_data, &deployment_key)?;
        match DeploymentData::decode(plain.as_slice()) {
            Ok(dd) if !dd.name.is_empty() || !dd.ec_private_key.is_empty() => {
                (dd.name, dd.ec_private_key)
            }
            Ok(dd) => {
                if plain.first() == Some(&b'{') {
                    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&plain) {
                        let json_name = val
                            .get("name")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        (json_name, dd.ec_private_key)
                    } else {
                        (dd.name, dd.ec_private_key)
                    }
                } else {
                    (dd.name, dd.ec_private_key)
                }
            }
            Err(decode_err) => {
                if plain.first() == Some(&b'{') {
                    let val: serde_json::Value = serde_json::from_slice(&plain)?;
                    let json_name = val
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    (json_name, Vec::new())
                } else {
                    return Err(ProtoExtError::from(decode_err));
                }
            }
        }
    };

    Ok(DecodedDeploymentNode {
        deployment_uid: encode_base64url(&node.deployment_uid),
        name,
        disabled: node.disabled,
        deployment_key,
        ec_private_key,
        ec_public_key: node.ec_public_key.clone(),
        created: node.created,
        modified: node.modified,
    })
}

/// Build an encrypted [`DeploymentCreateRequest`] ready for [`ModifyDeploymentRequest`].
///
/// Mirrors Keeper Commander `pedm/admin_plugin.py:add_deployment`:
/// - Generates a P-256 EC keypair `(d_priv, d_pub)` for the deployment.
/// - Encrypts `deployment_key` under `tree_key` (`aes_key`).
/// - Encodes `DeploymentData { name, ec_private_key: d_priv }` and encrypts under `deployment_key`.
/// - Encodes `{"hash_key": b64url(agent_key), "peer_public_key": b64url(enterprise_ec_public_key)}`
///   and ECIES-encrypts it under `d_pub` (`agent_data`).
pub fn build_deployment_create_request(
    deployment_uid: &[u8],
    name: &str,
    deployment_key: &[u8; 32],
    tree_key: &[u8; 32],
    agent_key: &[u8; 32],
    enterprise_ec_public_key: &[u8],
    spiffe_certificate: Option<&[u8]>,
) -> Result<DeploymentCreateRequest, ProtoExtError> {
    let (ec_priv, ec_pub) = keeper_crypto::generate_ec_keypair()?;
    let aes_key = keeper_aes256_gcm_encrypt(deployment_key, tree_key)?;
    let dep_data = DeploymentData {
        ec_private_key: ec_priv,
        name: name.to_string(),
    };
    let encrypted_data = keeper_aes256_gcm_encrypt(&dep_data.encode_to_vec(), deployment_key)?;
    let agent_info_bytes = serde_json::to_vec(&serde_json::json!({
        "hash_key": encode_base64url(agent_key),
        "peer_public_key": encode_base64url(enterprise_ec_public_key),
    }))?;
    let agent_data = keeper_crypto::encrypt_ec(&agent_info_bytes, &ec_pub)?;

    Ok(DeploymentCreateRequest {
        deployment_uid: deployment_uid.to_vec(),
        aes_key,
        ec_public_key: ec_pub,
        encrypted_data,
        agent_data,
        spiffe_certificate: spiffe_certificate.unwrap_or_default().to_vec(),
    })
}

/// Build a [`DeploymentUpdateRequest`] ready for [`ModifyDeploymentRequest`].
pub fn build_deployment_update_request(
    deployment_uid: &[u8],
    name: Option<&str>,
    existing_ec_private_key: &[u8],
    deployment_key: &[u8; 32],
    disabled: Option<bool>,
    spiffe_certificate: Option<&[u8]>,
) -> Result<DeploymentUpdateRequest, ProtoExtError> {
    let disabled_enum = match disabled {
        None => SetBooleanValue::BooleanNoChange as i32,
        Some(true) => SetBooleanValue::BooleanTrue as i32,
        Some(false) => SetBooleanValue::BooleanFalse as i32,
    };
    let encrypted_data = match name {
        Some(new_name) => {
            let dep_data = DeploymentData {
                ec_private_key: existing_ec_private_key.to_vec(),
                name: new_name.to_string(),
            };
            keeper_aes256_gcm_encrypt(&dep_data.encode_to_vec(), deployment_key)?
        }
        None => Vec::new(),
    };

    Ok(DeploymentUpdateRequest {
        deployment_uid: deployment_uid.to_vec(),
        disabled: disabled_enum,
        encrypted_data,
        spiffe_certificate: spiffe_certificate.unwrap_or_default().to_vec(),
    })
}

/// Build a [`ModifyDeploymentRequest`] for `pedm/modify_deployment`.
pub fn build_modify_deployment_request(
    add_deployment: Vec<DeploymentCreateRequest>,
    update_deployment: Vec<DeploymentUpdateRequest>,
    remove_deployment: Vec<Vec<u8>>,
) -> ModifyDeploymentRequest {
    ModifyDeploymentRequest {
        add_deployment,
        update_deployment,
        remove_deployment,
    }
}

/// Decoded PEDM agent node from [`GetPedmDataResponse::agents`].
#[derive(Clone, Debug, PartialEq)]
pub struct DecodedAgentNode {
    pub agent_uid: String,
    pub machine_id: String,
    pub deployment_uid: String,
    pub disabled: bool,
    pub properties: Option<serde_json::Value>,
    pub created: i64,
    pub modified: i64,
}

/// Decode an [`AgentNode`], optionally decrypting `encrypted_data` JSON properties with `agent_key`.
pub fn decode_agent_node(node: &AgentNode, agent_key: Option<&[u8; 32]>) -> DecodedAgentNode {
    let properties = if !node.encrypted_data.is_empty() {
        agent_key
            .and_then(|ak| keeper_aes256_gcm_decrypt(&node.encrypted_data, ak).ok())
            .and_then(|plain| serde_json::from_slice::<serde_json::Value>(&plain).ok())
    } else {
        None
    };

    DecodedAgentNode {
        agent_uid: encode_base64url(&node.agent_uid),
        machine_id: node.machine_id.clone(),
        deployment_uid: if node.deployment_uid.is_empty() {
            String::new()
        } else {
            encode_base64url(&node.deployment_uid)
        },
        disabled: node.disabled,
        properties,
        created: node.created,
        modified: node.modified,
    }
}

/// Build an [`AgentUpdate`] message ready for [`ModifyAgentRequest`].
pub fn build_agent_update(
    agent_uid: &[u8],
    deployment_uid: Option<&[u8]>,
    disabled: Option<bool>,
) -> AgentUpdate {
    let disabled_enum = match disabled {
        None => SetBooleanValue::BooleanNoChange as i32,
        Some(true) => SetBooleanValue::BooleanTrue as i32,
        Some(false) => SetBooleanValue::BooleanFalse as i32,
    };
    AgentUpdate {
        agent_uid: agent_uid.to_vec(),
        disabled: disabled_enum,
        deployment_uid: deployment_uid.map(|d| d.to_vec()).unwrap_or_default(),
    }
}

/// Build a [`ModifyAgentRequest`] for `pedm/modify_agent`.
pub fn build_modify_agent_request(
    update_agent: Vec<AgentUpdate>,
    remove_agent: Vec<Vec<u8>>,
) -> ModifyAgentRequest {
    ModifyAgentRequest {
        update_agent,
        remove_agent,
    }
}

/// Canonical string label for a PEDM approval request type integer.
pub fn approval_type_name(approval_type: i32) -> &'static str {
    match approval_type {
        1 => "PrivilegeElevation",
        2 => "FileAccess",
        5 => "CommandLine",
        6 => "LeastPrivilege",
        99 => "Custom",
        _ => "Other",
    }
}

/// Canonical string label for a PEDM [`ApprovalStatusType`] integer.
pub fn approval_status_name(status: i32) -> &'static str {
    match ApprovalStatusType::try_from(status) {
        Ok(ApprovalStatusType::AstApproved) => "Approved",
        Ok(ApprovalStatusType::AstDenied) => "Denied",
        Ok(ApprovalStatusType::AstExpired) => "Expired",
        Ok(ApprovalStatusType::AstEscalated) => "Escalated",
        _ => "Pending",
    }
}

/// Decoded PEDM approval request joined with its latest [`ApprovalStatusNode`].
#[derive(Clone, Debug, PartialEq)]
pub struct DecodedApprovalNode {
    pub approval_uid: String,
    pub approval_type: i32,
    pub approval_type_name: String,
    pub agent_uid: String,
    pub status: String,
    pub status_code: i32,
    pub enterprise_user_id: i64,
    pub account_info: Option<serde_json::Value>,
    pub application_info: Option<serde_json::Value>,
    pub justification: Option<String>,
    pub expire_in: i32,
    pub created: i64,
    pub modified: i64,
}

fn decrypt_optional_pedm_json(
    ciphertext: &[u8],
    agent_key: Option<&[u8; 32]>,
) -> Option<serde_json::Value> {
    if ciphertext.is_empty() {
        return None;
    }
    let ak = agent_key?;
    let plain = keeper_aes256_gcm_decrypt(ciphertext, ak).ok()?;
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&plain) {
        Some(val)
    } else {
        String::from_utf8(plain)
            .ok()
            .map(serde_json::Value::String)
    }
}

/// Decode an [`ApprovalNode`] merged with its latest [`ApprovalStatusNode`], optionally decrypting
/// `account_info`, `application_info`, and `justification` with `agent_key`.
pub fn decode_approval_node(
    node: &ApprovalNode,
    latest_status: Option<&ApprovalStatusNode>,
    agent_key: Option<&[u8; 32]>,
) -> DecodedApprovalNode {
    let status_code = latest_status
        .map(|s| s.approval_status)
        .unwrap_or(ApprovalStatusType::AstUnspecified as i32);
    let status = approval_status_name(status_code).to_string();
    let enterprise_user_id = latest_status.map(|s| s.enterprise_user_id).unwrap_or(0);
    let modified = latest_status.map(|s| s.modified).unwrap_or(node.created);
    let expire_in = latest_status
        .filter(|s| s.expire_in > 0)
        .map(|s| s.expire_in)
        .unwrap_or(node.expire_in);

    let account_info = decrypt_optional_pedm_json(&node.account_info, agent_key);
    let application_info = decrypt_optional_pedm_json(&node.application_info, agent_key);
    let justification = decrypt_optional_pedm_json(&node.justification, agent_key).and_then(|v| {
        match v {
            serde_json::Value::String(s) => Some(s),
            serde_json::Value::Object(map) => map
                .get("justification")
                .or_else(|| map.get("message"))
                .or_else(|| map.get("reason"))
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned)
                .or_else(|| serde_json::to_string(&map).ok()),
            other => serde_json::to_string(&other).ok(),
        }
    });

    DecodedApprovalNode {
        approval_uid: encode_base64url(&node.approval_uid),
        approval_type: node.approval_type,
        approval_type_name: approval_type_name(node.approval_type).to_string(),
        agent_uid: if node.agent_uid.is_empty() {
            String::new()
        } else {
            encode_base64url(&node.agent_uid)
        },
        status,
        status_code,
        enterprise_user_id,
        account_info,
        application_info,
        justification,
        expire_in,
        created: node.created,
        modified,
    }
}

/// Build an [`ApprovalActionRequest`] for `pedm/approval_action`.
pub fn build_approval_action_request(
    approve: Vec<Vec<u8>>,
    deny: Vec<Vec<u8>>,
    remove: Vec<Vec<u8>>,
) -> ApprovalActionRequest {
    ApprovalActionRequest {
        approve,
        deny,
        remove,
    }
}

/// Canonical lowercase string label for a [`CollectionLinkType`] integer.
pub fn collection_link_type_name(link_type: i32) -> &'static str {
    match CollectionLinkType::try_from(link_type) {
        Ok(CollectionLinkType::CltAgent) => "agent",
        Ok(CollectionLinkType::CltPolicy) => "policy",
        Ok(CollectionLinkType::CltCollection) => "collection",
        Ok(CollectionLinkType::CltDeployment) => "deployment",
        _ => "other",
    }
}

/// Parse a string or integer link type label into a [`CollectionLinkType`] wire integer.
pub fn parse_collection_link_type(raw: &str) -> i32 {
    match raw.trim().to_ascii_lowercase().as_str() {
        "agent" | "clt_agent" | "cltagent" | "1" => CollectionLinkType::CltAgent as i32,
        "policy" | "clt_policy" | "cltpolicy" | "2" => CollectionLinkType::CltPolicy as i32,
        "collection" | "clt_collection" | "cltcollection" | "3" => {
            CollectionLinkType::CltCollection as i32
        }
        "deployment" | "clt_deployment" | "cltdeployment" | "4" => {
            CollectionLinkType::CltDeployment as i32
        }
        "other" | "clt_other" | "cltother" | "0" => CollectionLinkType::CltOther as i32,
        other => other
            .parse::<i32>()
            .unwrap_or(CollectionLinkType::CltOther as i32),
    }
}

/// Decoded [`CollectionLink`] edge from [`GetPedmDataResponse::collection_link`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedCollectionLink {
    pub collection_uid: String,
    pub link_uid: String,
    pub link_type: i32,
    pub link_type_name: String,
}

/// Decode a [`CollectionLink`] into base64url UIDs and normalized link type name.
pub fn decode_collection_link(link: &CollectionLink) -> DecodedCollectionLink {
    DecodedCollectionLink {
        collection_uid: encode_base64url(&link.collection_uid),
        link_uid: encode_base64url(&link.link_uid),
        link_type: link.link_type,
        link_type_name: collection_link_type_name(link.link_type).to_string(),
    }
}

/// Build a [`CollectionLink`] coordinate for removal or queries.
pub fn build_collection_link(
    collection_uid: &[u8],
    link_uid: &[u8],
    link_type: i32,
) -> CollectionLink {
    CollectionLink {
        collection_uid: collection_uid.to_vec(),
        link_uid: link_uid.to_vec(),
        link_type,
    }
}

/// Build a [`CollectionLinkData`] entry for [`SetCollectionLinkRequest::add_collection`].
pub fn build_collection_link_data(
    collection_uid: &[u8],
    link_uid: &[u8],
    link_type: i32,
    link_data: Vec<u8>,
) -> CollectionLinkData {
    CollectionLinkData {
        collection_uid: collection_uid.to_vec(),
        link_uid: link_uid.to_vec(),
        link_type,
        link_data,
    }
}

/// Build a [`SetCollectionLinkRequest`] for `pedm/set_collection_links`.
pub fn build_set_collection_link_request(
    add_collection: Vec<CollectionLinkData>,
    remove_collection: Vec<CollectionLink>,
) -> SetCollectionLinkRequest {
    SetCollectionLinkRequest {
        add_collection,
        remove_collection,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[test]
    fn prost_pedm_sync_response_oneofs_and_tag_gaps_roundtrip() {
        // Verify PedmSyncToken oneof (tags 2 and 3, no tag 1)
        let inc_token = PedmSyncToken {
            token: Some(pedm_sync_token::Token::IncSync(IncSyncToken {
                last_revision: 42_001,
            })),
        };
        let token_bytes = inc_token.encode_to_vec();
        assert_eq!(
            PedmSyncToken::decode(token_bytes.as_slice()).expect("decode PedmSyncToken"),
            inc_token
        );

        // Verify ApprovalStatusType::AstEscalated = 5 (skipping 4) and ApprovalStatusNode tags 1,2,3,7,10
        let sync_resp = GetPedmDataResponse {
            continuation_token: token_bytes,
            reset_cache: false,
            has_more: true,
            removed_deployments: vec![vec![0x01; 16]],
            removed_agents: Vec::new(),
            removed_policies: vec![vec![0x02; 16]],
            removed_collection: Vec::new(),
            removed_collection_link: vec![CollectionLink {
                collection_uid: vec![0x10; 16],
                link_uid: vec![0x20; 16],
                link_type: CollectionLinkType::CltPolicy as i32,
            }],
            removed_approvals: Vec::new(),
            deployments: vec![DeploymentNode {
                deployment_uid: vec![0xAA; 16],
                disabled: false,
                aes_key: vec![0xBB; 60],
                ec_public_key: vec![0x04; 65],
                encrypted_data: vec![0xCC; 48],
                agent_data: vec![0xDD; 96],
                created: 1_700_000_000_000,
                modified: 1_700_000_050_000,
            }],
            agents: Vec::new(),
            policies: Vec::new(),
            collections: Vec::new(),
            collection_link: Vec::new(),
            approvals: vec![ApprovalNode {
                approval_uid: vec![0x55; 16],
                approval_type: 1,
                agent_uid: vec![0x66; 16],
                account_info: vec![1, 2, 3],
                application_info: vec![4, 5, 6],
                justification: vec![7, 8, 9],
                expire_in: 3600,
                created: 1_700_000_100_000,
            }],
            approval_status: vec![ApprovalStatusNode {
                approval_uid: vec![0x55; 16],
                approval_status: ApprovalStatusType::AstEscalated as i32,
                enterprise_user_id: 1001,
                expire_in: 1800,
                modified: 1_700_000_200_000,
            }],
        };

        let encoded = sync_resp.encode_to_vec();
        let decoded =
            GetPedmDataResponse::decode(encoded.as_slice()).expect("decode GetPedmDataResponse");
        assert_eq!(decoded, sync_resp);

        // Verify ModifyAgentRequest (tags 2, 3) and GetAgenticWorkloadCountRequest oneof
        let mod_agent = ModifyAgentRequest {
            update_agent: vec![AgentUpdate {
                agent_uid: vec![0x77; 16],
                disabled: SetBooleanValue::BooleanTrue as i32,
                deployment_uid: vec![0x88; 16],
            }],
            remove_agent: vec![vec![0x99; 16]],
        };
        assert_eq!(
            ModifyAgentRequest::decode(mod_agent.encode_to_vec().as_slice()).expect("mod_agent"),
            mod_agent
        );

        let workload_req = GetAgenticWorkloadCountRequest {
            enterprise_id: vec![101, 102],
            period: Some(get_agentic_workload_count_request::Period::Range(
                DateRange {
                    start: 1_700_000_000,
                    end: 1_700_086_400,
                },
            )),
        };
        assert_eq!(
            GetAgenticWorkloadCountRequest::decode(workload_req.encode_to_vec().as_slice())
                .expect("workload_req"),
            workload_req
        );
    }

    #[test]
    fn modify_policies_and_policy_data_encrypt_decode_roundtrip() {
        let tree_key = [0x42u8; 32];
        let ec_priv = [0x24u8; 32];
        let agent_key = derive_pedm_agent_key_with_iterations(&tree_key, &ec_priv, 1_000)
            .expect("derive agent_key");

        let policy_uid_bytes = [0x11u8; 16];
        let policy_uid_str = encode_base64url(&policy_uid_bytes);
        let policy_key = [0x7Au8; 32];

        let mut policy_data = PolicyData::new_default(
            &policy_uid_str,
            "Require MFA for sudo",
            "PrivilegeElevation",
            "enforce",
            vec!["mfa".to_string(), "justify".to_string()],
        );
        let app_collection_uid =
            compute_collection_uid(&agent_key, 102, "Root Sudo Binaries").expect("collection uid");
        policy_data.application_check = vec![app_collection_uid];

        let admin_meta = serde_json::json!({"managedBy": "keeper-manifest"});
        let add = build_policy_add(
            &policy_uid_bytes,
            &policy_data,
            Some(&admin_meta),
            &policy_key,
            &agent_key,
            false,
        )
        .expect("build_policy_add");

        let mut updated_data = policy_data.clone();
        updated_data.status = "monitor".to_string();
        let update = build_policy_update(
            &policy_uid_bytes,
            Some(&updated_data),
            None,
            &policy_key,
            Some(true),
        )
        .expect("build_policy_update");

        let filter_bytes = encode_bytes_value_filter(&PEDM_ALL_AGENTS_UID);
        let decoded_filter = BytesValue::decode(filter_bytes.as_slice()).expect("decode filter");
        assert_eq!(decoded_filter, build_bytes_value_filter(PEDM_ALL_AGENTS_UID));

        let modify_req =
            build_modify_policies_request(vec![add.clone()], vec![update], vec![vec![0xFE; 16]]);
        let wire = modify_req.encode_to_vec();
        let decoded_req =
            ModifyPolicesRequest::decode(wire.as_slice()).expect("decode ModifyPolicesRequest");
        assert_eq!(decoded_req, modify_req);

        // Simulate backend returning PolicyNode on sync_pedm_data and decode it with agent_key
        let synced_node = PolicyNode {
            policy_uid: add.policy_uid,
            plain_data: add.plain_data,
            encrypted_data: add.encrypted_data,
            encrypted_key: add.encrypted_key,
            created: 1_700_000_000_000,
            modified: 1_700_000_001_000,
            disabled: add.disabled,
        };
        let opened = decode_policy_node(&synced_node, &agent_key).expect("decode_policy_node");
        assert_eq!(opened.policy_uid, policy_uid_str);
        assert_eq!(opened.policy_key, policy_key);
        assert_eq!(opened.data, policy_data);
        assert_eq!(opened.admin_data, admin_meta);
        assert!(!opened.disabled);
    }

    #[test]
    fn get_collection_data_request_and_hmac_uid_roundtrip() {
        let agent_key = [0x33u8; 32];
        let uid_a = compute_collection_uid_bytes(&agent_key, 2, "  SHA256:DeadBeef  ")
            .expect("uid_a");
        let uid_b =
            compute_collection_uid_bytes(&agent_key, 2, "sha256:deadbeef").expect("uid_b");
        assert_eq!(uid_a, uid_b);

        let req = build_get_collection_data_request(
            Some(vec![0x01, 0x02]),
            vec![uid_a.to_vec()],
            vec!["target_info".to_string()],
        );
        let encoded = req.encode_to_vec();
        let decoded = GetCollectionDataRequest::decode(encoded.as_slice())
            .expect("decode GetCollectionDataRequest");
        assert_eq!(decoded, req);
    }

    #[test]
    fn deployment_create_update_and_decode_roundtrip() {
        let tree_key = [0x51u8; 32];
        let agent_key = [0x62u8; 32];
        let deployment_key = [0x73u8; 32];
        let deployment_uid = [0x84u8; 16];
        let (_, enterprise_ec_pub) =
            keeper_crypto::generate_ec_keypair().expect("enterprise ec keypair");

        let create_req = build_deployment_create_request(
            &deployment_uid,
            "MacOS Fleet Prod",
            &deployment_key,
            &tree_key,
            &agent_key,
            &enterprise_ec_pub,
            Some(b"spiffe-cert-bytes"),
        )
        .expect("build_deployment_create_request");

        let synced_node = DeploymentNode {
            deployment_uid: create_req.deployment_uid.clone(),
            disabled: false,
            aes_key: create_req.aes_key.clone(),
            ec_public_key: create_req.ec_public_key.clone(),
            encrypted_data: create_req.encrypted_data.clone(),
            agent_data: create_req.agent_data.clone(),
            created: 1_700_000_000_000,
            modified: 1_700_000_001_000,
        };
        let opened = decode_deployment_node(&synced_node, &tree_key, Some(&agent_key))
            .expect("decode_deployment_node");
        assert_eq!(opened.deployment_uid, encode_base64url(&deployment_uid));
        assert_eq!(opened.name, "MacOS Fleet Prod");
        assert_eq!(opened.deployment_key, deployment_key);
        assert_eq!(opened.ec_private_key.len(), 32);
        assert!(!opened.disabled);

        // Verify agent_data ECIES decrypts with deployment's ec_private_key
        let agent_info_plain =
            keeper_crypto::decrypt_ec(&create_req.agent_data, &opened.ec_private_key)
                .expect("decrypt agent_data");
        let agent_info: serde_json::Value =
            serde_json::from_slice(&agent_info_plain).expect("parse agent_info");
        assert_eq!(agent_info["hash_key"], encode_base64url(&agent_key));
        assert_eq!(
            agent_info["peer_public_key"],
            encode_base64url(&enterprise_ec_pub)
        );

        let update_req = build_deployment_update_request(
            &deployment_uid,
            Some("MacOS Fleet Prod v2"),
            &opened.ec_private_key,
            &opened.deployment_key,
            Some(true),
            None,
        )
        .expect("build_deployment_update_request");

        let mod_req = build_modify_deployment_request(
            vec![create_req],
            vec![update_req.clone()],
            vec![vec![0x99; 16]],
        );
        let wire = mod_req.encode_to_vec();
        let decoded_mod = ModifyDeploymentRequest::decode(wire.as_slice())
            .expect("decode ModifyDeploymentRequest");
        assert_eq!(decoded_mod, mod_req);

        // Verify updated encrypted_data decodes new name while preserving ec_private_key
        let updated_node = DeploymentNode {
            encrypted_data: update_req.encrypted_data,
            disabled: true,
            ..synced_node
        };
        let reopened =
            decode_deployment_node(&updated_node, &tree_key, None).expect("reopen deployment");
        assert_eq!(reopened.name, "MacOS Fleet Prod v2");
        assert_eq!(reopened.ec_private_key, opened.ec_private_key);
        assert!(reopened.disabled);
    }

    #[test]
    fn agent_approval_and_collection_links_builders_roundtrip() {
        let agent_key = [0x44u8; 32];
        let agent_uid = [0x12u8; 16];
        let dep_uid = [0x34u8; 16];
        let props_bytes = serde_json::to_vec(&serde_json::json!({
            "hostname": "mbp-01.corp",
            "os": "macOS"
        }))
        .expect("props json");
        let enc_props = keeper_aes256_gcm_encrypt(&props_bytes, &agent_key).expect("encrypt props");
        let agent_node = AgentNode {
            agent_uid: agent_uid.to_vec(),
            machine_id: "MACH-001".to_string(),
            deployment_uid: dep_uid.to_vec(),
            ec_public_key: vec![0x04; 65],
            encrypted_data: enc_props,
            disabled: false,
            created: 1_700_000_000_000,
            modified: 1_700_000_005_000,
        };
        let decoded_agent = decode_agent_node(&agent_node, Some(&agent_key));
        assert_eq!(decoded_agent.agent_uid, encode_base64url(&agent_uid));
        assert_eq!(decoded_agent.deployment_uid, encode_base64url(&dep_uid));
        assert_eq!(decoded_agent.machine_id, "MACH-001");
        assert_eq!(
            decoded_agent.properties.expect("props")["hostname"],
            "mbp-01.corp"
        );

        let agent_upd = build_agent_update(&agent_uid, Some(&dep_uid), Some(true));
        let mod_agent_req = build_modify_agent_request(vec![agent_upd], vec![vec![0xAB; 16]]);
        let mod_agent_wire = mod_agent_req.encode_to_vec();
        assert_eq!(
            ModifyAgentRequest::decode(mod_agent_wire.as_slice())
                .expect("decode ModifyAgentRequest"),
            mod_agent_req
        );

        let approval_uid = [0x56u8; 16];
        let enc_just = keeper_aes256_gcm_encrypt(b"Need sudo for hotfix", &agent_key)
            .expect("encrypt justification");
        let approval_node = ApprovalNode {
            approval_uid: approval_uid.to_vec(),
            approval_type: 1,
            agent_uid: agent_uid.to_vec(),
            account_info: keeper_aes256_gcm_encrypt(
                br#"{"username":"alice"}"#,
                &agent_key,
            )
            .expect("enc account"),
            application_info: Vec::new(),
            justification: enc_just,
            expire_in: 1800,
            created: 1_700_000_010_000,
        };
        let status_node = ApprovalStatusNode {
            approval_uid: approval_uid.to_vec(),
            approval_status: ApprovalStatusType::AstApproved as i32,
            enterprise_user_id: 9001,
            expire_in: 3600,
            modified: 1_700_000_020_000,
        };
        let decoded_approval =
            decode_approval_node(&approval_node, Some(&status_node), Some(&agent_key));
        assert_eq!(decoded_approval.status, "Approved");
        assert_eq!(decoded_approval.approval_type_name, "PrivilegeElevation");
        assert_eq!(
            decoded_approval.justification.as_deref(),
            Some("Need sudo for hotfix")
        );
        assert_eq!(decoded_approval.expire_in, 3600);

        let approval_req = build_approval_action_request(
            vec![approval_uid.to_vec()],
            vec![vec![0x77; 16]],
            vec![vec![0x88; 16]],
        );
        let approval_wire = approval_req.encode_to_vec();
        assert_eq!(
            ApprovalActionRequest::decode(approval_wire.as_slice())
                .expect("decode ApprovalActionRequest"),
            approval_req
        );

        let col_uid = [0xC1u8; 16];
        let link_uid = [0xD2u8; 16];
        assert_eq!(
            parse_collection_link_type("deployment"),
            CollectionLinkType::CltDeployment as i32
        );
        let link_data = build_collection_link_data(
            &col_uid,
            &link_uid,
            CollectionLinkType::CltAgent as i32,
            Vec::new(),
        );
        let rem_link = build_collection_link(
            &col_uid,
            &link_uid,
            CollectionLinkType::CltPolicy as i32,
        );
        let decoded_link = decode_collection_link(&rem_link);
        assert_eq!(decoded_link.link_type_name, "policy");

        let set_links_req =
            build_set_collection_link_request(vec![link_data], vec![rem_link.clone()]);
        let set_links_wire = set_links_req.encode_to_vec();
        assert_eq!(
            SetCollectionLinkRequest::decode(set_links_wire.as_slice())
                .expect("decode SetCollectionLinkRequest"),
            set_links_req
        );

        let get_links_req = build_get_collection_link_request(vec![rem_link]);
        let get_links_wire = get_links_req.encode_to_vec();
        assert_eq!(
            GetCollectionLinkRequest::decode(get_links_wire.as_slice())
                .expect("decode GetCollectionLinkRequest"),
            get_links_req
        );
    }
}
