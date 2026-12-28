//! Protobuf wire types and cryptographic workflow helpers for Keeper `automator.proto`
//! (package `Automator`, syntax `proto3`).

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm,
};
use hkdf::Hkdf;
use p256::{
    ecdh::EphemeralSecret,
    elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint},
    pkcs8::{DecodePrivateKey, DecodePublicKey},
    EncodedPoint, PublicKey, SecretKey,
};
use rand::RngCore;
use rsa::{pkcs1::DecodeRsaPrivateKey, traits::PublicKeyParts, PrivateKey};
use sha2::{Digest, Sha256};

use crate::ProtoExtError;

pub use keeper_api::proto::enterprise::EncryptedKeyType;

/// AES-256-GCM nonce size in bytes used by Keeper v2 encryption.
pub const AES_GCM_NONCE_LEN: usize = 12;
/// AES-256-GCM authentication tag size in bytes used by Keeper v2 encryption.
pub const AES_GCM_TAG_LEN: usize = 16;
/// SEC1 uncompressed P-256 public key byte length (`0x04 || X || Y`).
pub const P256_UNCOMPRESSED_PUBKEY_LEN: usize = 65;

/// REST endpoint paths for Keeper Automator administration.
pub const ENDPOINT_AUTOMATOR_GET_FOR_ENTERPRISE: &str =
    "automator/automator_get_all_for_enterprise";
pub const ENDPOINT_AUTOMATOR_GET_FOR_NODE: &str = "automator/automator_get_for_node";
pub const ENDPOINT_AUTOMATOR_GET: &str = "automator/automator_get";
pub const ENDPOINT_AUTOMATOR_CREATE: &str = "automator/automator_create";
pub const ENDPOINT_AUTOMATOR_EDIT: &str = "automator/automator_edit";
pub const ENDPOINT_AUTOMATOR_SETUP: &str = "automator/automator_setup";
pub const ENDPOINT_AUTOMATOR_INITIALIZE: &str = "automator/automator_initialize";
pub const ENDPOINT_AUTOMATOR_ENABLE: &str = "automator/automator_enable";
pub const ENDPOINT_AUTOMATOR_STATE_CHANGE: &str = "automator/automator_state_change";
pub const ENDPOINT_AUTOMATOR_DELETE: &str = "automator/automator_delete";
pub const ENDPOINT_AUTOMATOR_FULL_RESET: &str = "automator/automator_full_reset";
pub const ENDPOINT_AUTOMATOR_SKILLS_GET: &str = "automator/automator_skills_get";
pub const ENDPOINT_AUTOMATOR_LOG_GET: &str = "automator/automator_log_get";
pub const ENDPOINT_AUTOMATOR_LOG_CLEAR: &str = "automator/automator_log_clear";

/// Semantic version message (`SemanticVersion.Version` from `version.proto`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Version {
    #[prost(int32, tag = "1")]
    pub major: i32,
    #[prost(int32, tag = "2")]
    pub minor: i32,
    #[prost(int32, tag = "3")]
    pub patch: i32,
    #[prost(int32, tag = "4")]
    pub build: i32,
}

/// Alias matching the `SemanticVersion.Version` package-qualified name.
pub type SemanticVersion = Version;

/// Authentication protocol type (`Automator.SsoAuthenticationProtocolType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum SsoAuthenticationProtocolType {
    UnknownProtocol = 0,
    Saml2 = 1,
    Jwt = 2,
}

impl SsoAuthenticationProtocolType {
    pub fn as_str_name(&self) -> &'static str {
        match self {
            Self::UnknownProtocol => "UNKNOWN_PROTOCOL",
            Self::Saml2 => "SAML2",
            Self::Jwt => "JWT",
        }
    }

    pub fn from_str_name(value: &str) -> Option<Self> {
        match value {
            "UNKNOWN_PROTOCOL" => Some(Self::UnknownProtocol),
            "SAML2" => Some(Self::Saml2),
            "JWT" => Some(Self::Jwt),
            _ => None,
        }
    }
}

/// Signing/TLS certificate container format (`Automator.CertificateFormat`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum CertificateFormat {
    UnknownFormat = 0,
    Pkcs12 = 1,
    Jks = 2,
}

impl CertificateFormat {
    pub fn as_str_name(&self) -> &'static str {
        match self {
            Self::UnknownFormat => "UNKNOWN_FORMAT",
            Self::Pkcs12 => "PKCS12",
            Self::Jks => "JKS",
        }
    }

    pub fn from_str_name(value: &str) -> Option<Self> {
        match value {
            "UNKNOWN_FORMAT" => Some(Self::UnknownFormat),
            "PKCS12" => Some(Self::Pkcs12),
            "JKS" => Some(Self::Jks),
            _ => None,
        }
    }
}

/// Automator capability skill (`Automator.SkillType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum SkillType {
    UnknownSkillType = 0,
    DeviceApproval = 1,
    TeamApproval = 2,
    TeamForUserApproval = 3,
    Reporting = 4,
}

impl SkillType {
    pub fn as_str_name(&self) -> &'static str {
        match self {
            Self::UnknownSkillType => "UNKNOWN_SKILL_TYPE",
            Self::DeviceApproval => "DEVICE_APPROVAL",
            Self::TeamApproval => "TEAM_APPROVAL",
            Self::TeamForUserApproval => "TEAM_FOR_USER_APPROVAL",
            Self::Reporting => "REPORTING",
        }
    }

    pub fn from_str_name(value: &str) -> Option<Self> {
        match value {
            "UNKNOWN_SKILL_TYPE" => Some(Self::UnknownSkillType),
            "DEVICE_APPROVAL" => Some(Self::DeviceApproval),
            "TEAM_APPROVAL" => Some(Self::TeamApproval),
            "TEAM_FOR_USER_APPROVAL" => Some(Self::TeamForUserApproval),
            "REPORTING" => Some(Self::Reporting),
            _ => None,
        }
    }
}

/// Automator lifecycle state (`Automator.AutomatorState`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum AutomatorState {
    UnknownState = 0,
    Running = 1,
    Error = 2,
    NeedsInitialization = 3,
    NeedsCryptoStep1 = 4,
    NeedsCryptoStep2 = 5,
}

impl AutomatorState {
    pub fn as_str_name(&self) -> &'static str {
        match self {
            Self::UnknownState => "UNKNOWN_STATE",
            Self::Running => "RUNNING",
            Self::Error => "ERROR",
            Self::NeedsInitialization => "NEEDS_INITIALIZATION",
            Self::NeedsCryptoStep1 => "NEEDS_CRYPTO_STEP_1",
            Self::NeedsCryptoStep2 => "NEEDS_CRYPTO_STEP_2",
        }
    }

    pub fn from_str_name(value: &str) -> Option<Self> {
        match value {
            "UNKNOWN_STATE" => Some(Self::UnknownState),
            "RUNNING" => Some(Self::Running),
            "ERROR" => Some(Self::Error),
            "NEEDS_INITIALIZATION" => Some(Self::NeedsInitialization),
            "NEEDS_CRYPTO_STEP_1" => Some(Self::NeedsCryptoStep1),
            "NEEDS_CRYPTO_STEP_2" => Some(Self::NeedsCryptoStep2),
            _ => None,
        }
    }
}

/// Configuration key-value setting on an Automator (`Automator.AutomatorSettingValue`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AutomatorSettingValue {
    #[prost(int64, tag = "1")]
    pub setting_id: i64,
    #[prost(int32, tag = "2")]
    pub setting_type_id: i32,
    #[prost(string, tag = "3")]
    pub setting_tag: String,
    #[prost(string, tag = "4")]
    pub setting_name: String,
    #[prost(string, tag = "5")]
    pub setting_value: String,
    #[prost(enumeration = "super::ssocloud::DataType", tag = "6")]
    pub data_type: i32,
    #[prost(string, tag = "7")]
    pub last_modified: String,
    #[prost(bool, tag = "8")]
    pub from_file: bool,
    #[prost(bool, tag = "9")]
    pub encrypted: bool,
    #[prost(bool, tag = "10")]
    pub encoded: bool,
    #[prost(bool, tag = "11")]
    pub editable: bool,
    #[prost(bool, tag = "12")]
    pub translated: bool,
    #[prost(bool, tag = "13")]
    pub user_visible: bool,
    #[prost(bool, tag = "14")]
    pub required: bool,
}

/// Device approval request delivered to an Automator (`Automator.ApproveDeviceRequest`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ApproveDeviceRequest {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
    #[prost(enumeration = "SsoAuthenticationProtocolType", tag = "2")]
    pub sso_authentication_protocol_type: i32,
    #[prost(string, tag = "3")]
    pub auth_message: String,
    #[prost(string, tag = "4")]
    pub email: String,
    #[prost(bytes = "vec", tag = "5")]
    pub device_public_key: Vec<u8>,
    #[prost(int32, tag = "6")]
    pub server_ecc_public_key_id: i32,
    #[prost(bytes = "vec", tag = "7")]
    pub user_encrypted_data_key: Vec<u8>,
    #[prost(enumeration = "EncryptedKeyType", tag = "8")]
    pub user_encrypted_data_key_type: i32,
    #[prost(string, tag = "9")]
    pub ip_address: String,
    #[prost(bool, tag = "10")]
    pub is_testing: bool,
    #[prost(bool, tag = "11")]
    pub is_ecc_only: bool,
}

/// Direct setup payload sent by Keeper backend to an Automator (`Automator.SetupRequest`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SetupRequest {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
    #[prost(int32, tag = "2")]
    pub server_ecc_public_key_id: i32,
    #[prost(enumeration = "AutomatorState", tag = "3")]
    pub automator_state: i32,
    #[prost(bytes = "vec", tag = "4")]
    pub encrypted_enterprise_private_ecc_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    pub encrypted_enterprise_private_rsa_key: Vec<u8>,
    #[prost(message, repeated, tag = "6")]
    pub automator_skills: Vec<AutomatorSkill>,
    #[prost(bytes = "vec", tag = "7")]
    pub encrypted_tree_key: Vec<u8>,
    #[prost(bool, tag = "8")]
    pub is_ecc_only: bool,
}

/// Automator status probe request (`Automator.StatusRequest`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct StatusRequest {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
    #[prost(int32, tag = "2")]
    pub server_ecc_public_key_id: i32,
    #[prost(bool, tag = "3")]
    pub is_ecc_only: bool,
}

/// Automator initialization payload (`Automator.InitializeRequest`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct InitializeRequest {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
    #[prost(string, tag = "2")]
    pub idp_metadata: String,
    #[prost(bytes = "vec", tag = "3")]
    pub idp_signing_certificate: Vec<u8>,
    #[prost(string, tag = "4")]
    pub sso_entity_id: String,
    #[prost(string, tag = "5")]
    pub email_mapping: String,
    #[prost(string, tag = "6")]
    pub firstname_mapping: String,
    #[prost(string, tag = "7")]
    pub lastname_mapping: String,
    #[prost(bool, tag = "8")]
    pub disabled: bool,
    #[prost(int32, tag = "9")]
    pub server_ecc_public_key_id: i32,
    #[prost(bytes = "vec", tag = "10")]
    pub config: Vec<u8>,
    #[prost(string, tag = "11")]
    pub ssl_mode: String,
    #[prost(bool, tag = "12")]
    pub persist_state: bool,
    #[prost(bool, tag = "13")]
    pub disable_sni_check: bool,
    #[prost(string, tag = "14")]
    pub ssl_certificate_filename: String,
    #[prost(string, tag = "15")]
    pub ssl_certificate_file_password: String,
    #[prost(string, tag = "16")]
    pub ssl_certificate_key_password: String,
    #[prost(bytes = "vec", tag = "17")]
    pub ssl_certificate_contents: Vec<u8>,
    #[prost(string, tag = "18")]
    pub automator_host: String,
    #[prost(string, tag = "19")]
    pub automator_port: String,
    #[prost(string, tag = "20")]
    pub ip_allow: String,
    #[prost(string, tag = "21")]
    pub ip_deny: String,
    #[prost(bool, tag = "22")]
    pub is_ecc_only: bool,
}

/// Uninitialized Automator handshake material (`Automator.NotInitializedResponse`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct NotInitializedResponse {
    #[prost(bytes = "vec", tag = "1")]
    pub automator_transmission_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub signing_certificate: Vec<u8>,
    #[prost(string, tag = "3")]
    pub signing_certificate_filename: String,
    #[prost(string, tag = "4")]
    pub signing_certificate_password: String,
    #[prost(string, tag = "5")]
    pub signing_key_password: String,
    #[prost(enumeration = "CertificateFormat", tag = "6")]
    pub signing_certificate_format: i32,
    #[prost(bytes = "vec", tag = "7")]
    pub automator_public_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "8")]
    pub config: Vec<u8>,
}

/// Envelope returned by an Automator service (`Automator.AutomatorResponse`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AutomatorResponse {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
    #[prost(bool, tag = "2")]
    pub enabled: bool,
    #[prost(int64, tag = "3")]
    pub timestamp: i64,
    #[prost(enumeration = "AutomatorState", tag = "8")]
    pub automator_state: i32,
    #[prost(bytes = "vec", tag = "9")]
    pub automator_public_ecc_key: Vec<u8>,
    #[prost(message, optional, tag = "12")]
    pub version: Option<Version>,
    #[prost(oneof = "automator_response::Response", tags = "4, 5, 6, 7, 10, 11")]
    pub response: Option<automator_response::Response>,
}

/// Nested oneof types for [`AutomatorResponse`].
pub mod automator_response {
    use super::*;

    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Response {
        #[prost(message, tag = "4")]
        ApproveDevice(ApproveDeviceResponse),
        #[prost(message, tag = "5")]
        Status(StatusResponse),
        #[prost(message, tag = "6")]
        NotInitialized(NotInitializedResponse),
        #[prost(message, tag = "7")]
        Error(ErrorResponse),
        #[prost(message, tag = "10")]
        ApproveTeamsForUser(ApproveTeamsForUserResponse),
        #[prost(message, tag = "11")]
        ApproveTeams(ApproveTeamsResponse),
    }
}

/// Device approval outcome (`Automator.ApproveDeviceResponse`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ApproveDeviceResponse {
    #[prost(bool, tag = "1")]
    pub approved: bool,
    #[prost(bytes = "vec", tag = "2")]
    pub encrypted_user_data_key: Vec<u8>,
    #[prost(string, tag = "3")]
    pub message: String,
    #[prost(enumeration = "EncryptedKeyType", tag = "4")]
    pub encrypted_user_data_key_type: i32,
}

/// Automator runtime telemetry and certificate health (`Automator.StatusResponse`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct StatusResponse {
    #[prost(bool, tag = "1")]
    pub initialized: bool,
    #[prost(int64, tag = "2")]
    pub enabled_timestamp: i64,
    #[prost(int64, tag = "3")]
    pub initialized_timestamp: i64,
    #[prost(int64, tag = "4")]
    pub updated_timestamp: i64,
    #[prost(int64, tag = "5")]
    pub number_of_devices_approved: i64,
    #[prost(int64, tag = "6")]
    pub number_of_devices_denied: i64,
    #[prost(int64, tag = "7")]
    pub number_of_errors: i64,
    #[prost(int64, tag = "8")]
    pub ssl_certificate_expiration: i64,
    #[prost(message, optional, tag = "9")]
    pub not_initialized_response: Option<NotInitializedResponse>,
    #[prost(bytes = "vec", tag = "10")]
    pub config: Vec<u8>,
    #[prost(int64, tag = "11")]
    pub number_of_team_memberships_approved: i64,
    #[prost(int64, tag = "12")]
    pub number_of_team_memberships_denied: i64,
    #[prost(int64, tag = "13")]
    pub number_of_teams_approved: i64,
    #[prost(int64, tag = "14")]
    pub number_of_teams_denied: i64,
    #[prost(message, repeated, tag = "15")]
    pub ssl_certificate_info: Vec<SslCertificateInfo>,
}

/// Automator error payload (`Automator.ErrorResponse`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ErrorResponse {
    #[prost(string, tag = "1")]
    pub message: String,
}

/// Automator diagnostic log record (`Automator.LogEntry`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct LogEntry {
    #[prost(string, tag = "1")]
    pub server_time: String,
    #[prost(string, tag = "2")]
    pub message_level: String,
    #[prost(string, tag = "3")]
    pub component: String,
    #[prost(string, tag = "4")]
    pub message: String,
}

/// Administrative Automator response envelope (`Automator.AdminResponse`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AdminResponse {
    #[prost(bool, tag = "1")]
    pub success: bool,
    #[prost(string, tag = "2")]
    pub message: String,
    #[prost(message, repeated, tag = "3")]
    pub automator_info: Vec<AutomatorInfo>,
}

/// Full Automator descriptor (`Automator.AutomatorInfo`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AutomatorInfo {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
    #[prost(int64, tag = "2")]
    pub node_id: i64,
    #[prost(string, tag = "3")]
    pub name: String,
    #[prost(bool, tag = "4")]
    pub enabled: bool,
    #[prost(string, tag = "5")]
    pub url: String,
    #[prost(message, repeated, tag = "6")]
    pub automator_skills: Vec<AutomatorSkill>,
    #[prost(message, repeated, tag = "7")]
    pub automator_setting_values: Vec<AutomatorSettingValue>,
    #[prost(message, optional, tag = "8")]
    pub status: Option<StatusResponse>,
    #[prost(message, repeated, tag = "9")]
    pub log_entries: Vec<LogEntry>,
    #[prost(enumeration = "AutomatorState", tag = "10")]
    pub automator_state: i32,
    #[prost(string, tag = "11")]
    pub version: String,
    #[prost(string, tag = "12")]
    pub ssl_certificate_expiration_date: String,
}

/// Create a new Automator on an enterprise node (`Automator.AdminCreateAutomatorRequest`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AdminCreateAutomatorRequest {
    #[prost(int64, tag = "1")]
    pub node_id: i64,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(message, optional, tag = "3")]
    pub skill: Option<AutomatorSkill>,
}

/// Delete or full-reset an Automator (`Automator.AdminDeleteAutomatorRequest`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AdminDeleteAutomatorRequest {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
}

/// Query Automators bound to a node (`Automator.AdminGetAutomatorsOnNodeRequest`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AdminGetAutomatorsOnNodeRequest {
    #[prost(int64, tag = "1")]
    pub node_id: i64,
}

/// Query all Automators in an enterprise (`Automator.AdminGetAutomatorsForEnterpriseRequest`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AdminGetAutomatorsForEnterpriseRequest {
    #[prost(int32, tag = "1")]
    pub enterprise_id: i32,
}

/// Query a single Automator by ID (`Automator.AdminGetAutomatorRequest`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AdminGetAutomatorRequest {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
}

/// Enable or disable an Automator (`Automator.AdminEnableAutomatorRequest`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AdminEnableAutomatorRequest {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
    #[prost(bool, tag = "2")]
    pub enabled: bool,
}

/// Edit Automator metadata, URL, skills, and settings (`Automator.AdminEditAutomatorRequest`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AdminEditAutomatorRequest {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(bool, tag = "3")]
    pub enabled: bool,
    #[prost(string, tag = "4")]
    pub url: String,
    #[prost(enumeration = "SkillType", repeated, tag = "5")]
    pub skill_types: Vec<i32>,
    #[prost(message, repeated, tag = "6")]
    pub automator_setting_values: Vec<AutomatorSettingValue>,
}

/// Two-step cryptographic Automator setup request (`Automator.AdminSetupAutomatorRequest`).
///
/// Note: tags 7 and 8 are intentionally absent in Keeper's upstream `automator.proto`;
/// `enrollment_secret` uses field tag `9`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AdminSetupAutomatorRequest {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
    #[prost(enumeration = "AutomatorState", tag = "2")]
    pub automator_state: i32,
    #[prost(bytes = "vec", tag = "3")]
    pub encrypted_ecc_enterprise_private_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub encrypted_rsa_enterprise_private_key: Vec<u8>,
    #[prost(enumeration = "SkillType", repeated, tag = "5")]
    pub skill_types: Vec<i32>,
    #[prost(bytes = "vec", tag = "6")]
    pub encrypted_tree_key: Vec<u8>,
    #[prost(string, tag = "9")]
    pub enrollment_secret: String,
}

/// Response from `automator/automator_setup` (`Automator.AdminSetupAutomatorResponse`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AdminSetupAutomatorResponse {
    #[prost(bool, tag = "1")]
    pub success: bool,
    #[prost(string, tag = "2")]
    pub message: String,
    #[prost(int64, tag = "3")]
    pub automator_id: i64,
    #[prost(enumeration = "AutomatorState", tag = "4")]
    pub automator_state: i32,
    #[prost(bytes = "vec", tag = "5")]
    pub automator_ecc_public_key: Vec<u8>,
}

/// Query Automator skills (`Automator.AdminAutomatorSkillsRequest`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AdminAutomatorSkillsRequest {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
}

/// Automator skill descriptor (`Automator.AutomatorSkill`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AutomatorSkill {
    #[prost(enumeration = "SkillType", tag = "1")]
    pub skill_type: i32,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub translated_name: String,
}

/// Response listing Automator skills (`Automator.AdminAutomatorSkillsResponse`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AdminAutomatorSkillsResponse {
    #[prost(bool, tag = "1")]
    pub success: bool,
    #[prost(string, tag = "2")]
    pub message: String,
    #[prost(message, repeated, tag = "3")]
    pub automator_skills: Vec<AutomatorSkill>,
}

/// Reset an Automator (`Automator.AdminResetAutomatorRequest`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AdminResetAutomatorRequest {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
}

/// Initialize an Automator (`Automator.AdminInitializeAutomatorRequest`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AdminInitializeAutomatorRequest {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
}

/// Fetch Automator logs (`Automator.AdminAutomatorLogRequest`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AdminAutomatorLogRequest {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
}

/// Clear Automator logs (`Automator.AdminAutomatorLogClearRequest`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AdminAutomatorLogClearRequest {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
}

/// Request to approve team memberships for a user (`Automator.ApproveTeamsForUserRequest`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ApproveTeamsForUserRequest {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
    #[prost(enumeration = "SsoAuthenticationProtocolType", tag = "2")]
    pub sso_authentication_protocol_type: i32,
    #[prost(string, tag = "3")]
    pub auth_message: String,
    #[prost(string, tag = "4")]
    pub email: String,
    #[prost(int32, tag = "5")]
    pub server_ecc_public_key_id: i32,
    #[prost(string, tag = "6")]
    pub ip_address: String,
    #[prost(bytes = "vec", tag = "7")]
    pub user_public_key: Vec<u8>,
    #[prost(message, repeated, tag = "8")]
    pub team_description: Vec<TeamDescription>,
    #[prost(bool, tag = "9")]
    pub is_testing: bool,
    #[prost(bool, tag = "10")]
    pub is_ecc_only: bool,
    #[prost(bytes = "vec", tag = "11")]
    pub user_public_key_ecc: Vec<u8>,
}

/// Team key payload attached to team approval requests (`Automator.TeamDescription`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct TeamDescription {
    #[prost(bytes = "vec", tag = "1")]
    pub team_uid: Vec<u8>,
    #[prost(string, tag = "2")]
    pub team_name: String,
    #[prost(bytes = "vec", tag = "3")]
    pub encrypted_team_key: Vec<u8>,
    #[prost(enumeration = "EncryptedKeyType", tag = "4")]
    pub encrypted_team_key_type: i32,
}

/// Batch response for user team approvals (`Automator.ApproveTeamsForUserResponse`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ApproveTeamsForUserResponse {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
    #[prost(string, tag = "2")]
    pub email: String,
    #[prost(string, tag = "3")]
    pub message: String,
    #[prost(message, repeated, tag = "4")]
    pub approve_team_response: Vec<ApproveOneTeamForUserResponse>,
}

/// Per-team user approval result (`Automator.ApproveOneTeamForUserResponse`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ApproveOneTeamForUserResponse {
    #[prost(bool, tag = "1")]
    pub approved: bool,
    #[prost(string, tag = "2")]
    pub message: String,
    #[prost(bytes = "vec", tag = "3")]
    pub team_uid: Vec<u8>,
    #[prost(string, tag = "4")]
    pub team_name: String,
    #[prost(bytes = "vec", tag = "5")]
    pub user_encrypted_team_key: Vec<u8>,
    #[prost(enumeration = "EncryptedKeyType", tag = "6")]
    pub user_encrypted_team_key_type: i32,
    #[prost(bytes = "vec", tag = "7")]
    pub user_encrypted_team_key_by_ecc: Vec<u8>,
    #[prost(enumeration = "EncryptedKeyType", tag = "8")]
    pub user_encrypted_team_key_by_ecc_type: i32,
}

/// Request to provision/approve enterprise teams (`Automator.ApproveTeamsRequest`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ApproveTeamsRequest {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
    #[prost(enumeration = "SsoAuthenticationProtocolType", tag = "2")]
    pub sso_authentication_protocol_type: i32,
    #[prost(string, tag = "3")]
    pub auth_message: String,
    #[prost(string, tag = "4")]
    pub email: String,
    #[prost(int32, tag = "5")]
    pub server_ecc_public_key_id: i32,
    #[prost(string, tag = "6")]
    pub ip_address: String,
    #[prost(message, repeated, tag = "7")]
    pub team_description: Vec<TeamDescription>,
    #[prost(bool, tag = "8")]
    pub is_ecc_only: bool,
    #[prost(bool, tag = "9")]
    pub is_testing: bool,
}

/// Batch response for team provisioning/approval (`Automator.ApproveTeamsResponse`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ApproveTeamsResponse {
    #[prost(int64, tag = "1")]
    pub automator_id: i64,
    #[prost(string, tag = "2")]
    pub message: String,
    #[prost(message, repeated, tag = "3")]
    pub approve_team_response: Vec<ApproveOneTeamResponse>,
}

/// Per-team key material generated/approved by an Automator (`Automator.ApproveOneTeamResponse`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ApproveOneTeamResponse {
    #[prost(bool, tag = "1")]
    pub approved: bool,
    #[prost(string, tag = "2")]
    pub message: String,
    #[prost(bytes = "vec", tag = "3")]
    pub team_uid: Vec<u8>,
    #[prost(string, tag = "4")]
    pub team_name: String,
    #[prost(bytes = "vec", tag = "5")]
    pub encrypted_team_key_cbc: Vec<u8>,
    #[prost(enumeration = "EncryptedKeyType", tag = "6")]
    pub encrypted_team_key_cbc_type: i32,
    #[prost(bytes = "vec", tag = "7")]
    pub encrypted_team_key_gcm: Vec<u8>,
    #[prost(enumeration = "EncryptedKeyType", tag = "8")]
    pub encrypted_team_key_gcm_type: i32,
    #[prost(bytes = "vec", tag = "9")]
    pub team_public_key_rsa: Vec<u8>,
    #[prost(bytes = "vec", tag = "10")]
    pub encrypted_team_private_key_rsa: Vec<u8>,
    #[prost(enumeration = "EncryptedKeyType", tag = "11")]
    pub encrypted_team_private_key_rsa_type: i32,
    #[prost(bytes = "vec", tag = "12")]
    pub team_public_key_ecc: Vec<u8>,
    #[prost(bytes = "vec", tag = "13")]
    pub encrypted_team_private_key_ecc: Vec<u8>,
    #[prost(enumeration = "EncryptedKeyType", tag = "14")]
    pub encrypted_team_private_key_ecc_type: i32,
}

/// TLS certificate metadata reported by an Automator (`Automator.SSLCertificateInfo`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct SslCertificateInfo {
    #[prost(uint64, tag = "1")]
    pub automator_id: u64,
    #[prost(string, tag = "2")]
    pub host_url: String,
    #[prost(string, tag = "3")]
    pub subject: String,
    #[prost(string, tag = "4")]
    pub issuer: String,
    #[prost(uint64, tag = "5")]
    pub issued_on: u64,
    #[prost(uint64, tag = "6")]
    pub expires_on: u64,
    #[prost(uint64, tag = "7")]
    pub checked_on: u64,
}

/// Exact-case alias matching `Automator.SSLCertificateInfo` in `automator.proto`.
pub type SSLCertificateInfo = SslCertificateInfo;

// ---------------------------------------------------------------------------
// Pure-Rust Keeper Cryptographic Primitives & Automator Setup Helpers
// ---------------------------------------------------------------------------

/// Encrypt `plaintext` using Keeper's v2 AES-256-GCM wire layout:
/// `12-byte random nonce || ciphertext || 16-byte GCM authentication tag`.
pub fn keeper_aes256_gcm_encrypt(
    plaintext: &[u8],
    key: &[u8; 32],
) -> Result<Vec<u8>, ProtoExtError> {
    let cipher = Aes256Gcm::new(key.into());
    let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

    let ciphertext_and_tag = cipher
        .encrypt((&nonce_bytes).into(), plaintext)
        .map_err(|_| ProtoExtError::EncryptionFailed("AES-256-GCM seal failed".to_string()))?;

    let mut out = Vec::with_capacity(AES_GCM_NONCE_LEN + ciphertext_and_tag.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext_and_tag);
    Ok(out)
}

/// Decrypt Keeper's v2 AES-256-GCM wire layout:
/// `12-byte nonce || ciphertext || 16-byte GCM authentication tag`.
pub fn keeper_aes256_gcm_decrypt(
    data: &[u8],
    key: &[u8; 32],
) -> Result<Vec<u8>, ProtoExtError> {
    if data.len() < AES_GCM_NONCE_LEN + AES_GCM_TAG_LEN {
        return Err(ProtoExtError::InvalidCiphertext(format!(
            "AES-256-GCM payload too short: {} bytes (minimum {})",
            data.len(),
            AES_GCM_NONCE_LEN + AES_GCM_TAG_LEN
        )));
    }

    let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
    nonce_bytes.copy_from_slice(&data[..AES_GCM_NONCE_LEN]);

    let cipher = Aes256Gcm::new(key.into());
    cipher
        .decrypt((&nonce_bytes).into(), &data[AES_GCM_NONCE_LEN..])
        .map_err(|_| ProtoExtError::DecryptionFailed("AES-256-GCM open failed".to_string()))
}

/// Generate a fresh P-256 key pair as `(32-byte raw scalar, 65-byte uncompressed SEC1 point)`.
pub fn generate_p256_keypair() -> ([u8; 32], [u8; P256_UNCOMPRESSED_PUBKEY_LEN]) {
    let secret = SecretKey::random(&mut rand::rngs::OsRng);
    let public = secret.public_key();

    let mut priv_bytes = [0u8; 32];
    priv_bytes.copy_from_slice(&secret.to_bytes());

    let encoded = public.to_encoded_point(false);
    let mut pub_bytes = [0u8; P256_UNCOMPRESSED_PUBKEY_LEN];
    pub_bytes.copy_from_slice(encoded.as_bytes());

    (priv_bytes, pub_bytes)
}

/// Parse a P-256 public key from:
/// - 65-byte uncompressed SEC1 (`0x04 || X || Y`)
/// - 33-byte compressed SEC1 (`0x02`/`0x03 || X`)
/// - 64-byte raw coordinates (`X || Y` without `0x04` prefix)
/// - SubjectPublicKeyInfo (SPKI) DER
/// - SubjectPublicKeyInfo PEM
pub fn parse_p256_public_key(der_or_raw: &[u8]) -> Result<PublicKey, ProtoExtError> {
    if der_or_raw.is_empty() {
        return Err(ProtoExtError::InvalidKey(
            "empty P-256 public key bytes".to_string(),
        ));
    }

    // 65-byte uncompressed or 33-byte compressed SEC1 point
    if (der_or_raw.len() == 65 && der_or_raw[0] == 0x04)
        || (der_or_raw.len() == 33 && (der_or_raw[0] == 0x02 || der_or_raw[0] == 0x03))
    {
        let point = EncodedPoint::from_bytes(der_or_raw).map_err(|e| {
            ProtoExtError::InvalidKey(format!("invalid SEC1 P-256 public point: {e}"))
        })?;
        if let Some(pk) = Option::<PublicKey>::from(PublicKey::from_encoded_point(&point)) {
            return Ok(pk);
        }
        return Err(ProtoExtError::InvalidKey(
            "P-256 point is not on curve".to_string(),
        ));
    }

    // 64-byte raw X || Y coordinates without leading 0x04 marker
    if der_or_raw.len() == 64 {
        let mut sec1 = [0u8; 65];
        sec1[0] = 0x04;
        sec1[1..].copy_from_slice(der_or_raw);
        if let Ok(point) = EncodedPoint::from_bytes(sec1) {
            if let Some(pk) = Option::<PublicKey>::from(PublicKey::from_encoded_point(&point)) {
                return Ok(pk);
            }
        }
    }

    // SubjectPublicKeyInfo DER (as produced by Commander's X962/SubjectPublicKeyInfo loaders)
    if let Ok(pk) = PublicKey::from_public_key_der(der_or_raw) {
        return Ok(pk);
    }

    // SubjectPublicKeyInfo PEM
    if let Ok(pem_str) = std::str::from_utf8(der_or_raw) {
        let trimmed = pem_str.trim();
        if trimmed.starts_with("-----BEGIN") {
            if let Ok(pk) = PublicKey::from_public_key_pem(trimmed) {
                return Ok(pk);
            }
        }
    }

    Err(ProtoExtError::InvalidKey(format!(
        "unsupported or malformed P-256 public key ({} bytes)",
        der_or_raw.len()
    )))
}

/// Parse a P-256 private key from:
/// - 32-byte raw big-endian scalar
/// - PKCS#8 DER
/// - SEC1 DER
/// - PKCS#8 or SEC1 PEM
pub fn parse_p256_private_key(raw_or_der: &[u8]) -> Result<SecretKey, ProtoExtError> {
    if raw_or_der.len() == 32 {
        return SecretKey::from_slice(raw_or_der).map_err(|e| {
            ProtoExtError::InvalidKey(format!("invalid 32-byte P-256 scalar: {e}"))
        });
    }

    if let Ok(sk) = SecretKey::from_pkcs8_der(raw_or_der) {
        return Ok(sk);
    }

    if let Ok(sk) = SecretKey::from_sec1_der(raw_or_der) {
        return Ok(sk);
    }

    if let Ok(pem_str) = std::str::from_utf8(raw_or_der) {
        let trimmed = pem_str.trim();
        if trimmed.starts_with("-----BEGIN") {
            if let Ok(sk) = SecretKey::from_pkcs8_pem(trimmed) {
                return Ok(sk);
            }
            if let Ok(sk) = SecretKey::from_sec1_pem(trimmed) {
                return Ok(sk);
            }
        }
    }

    Err(ProtoExtError::InvalidKey(format!(
        "unsupported or malformed P-256 private key ({} bytes)",
        raw_or_der.len()
    )))
}

/// Derive a 32-byte key via HKDF-SHA256 (`hkdf` crate).
pub fn derive_hkdf_sha256(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
) -> Result<[u8; 32], ProtoExtError> {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .map_err(|_| ProtoExtError::InvalidKey("HKDF-SHA256 output length invalid".to_string()))?;
    Ok(okm)
}

/// Validate a DER-encoded RSA private key (PKCS#1 or PKCS#8) and return its modulus size in bytes.
pub fn inspect_rsa_private_key_der(der: &[u8]) -> Result<usize, ProtoExtError> {
    let key = PrivateKey::from_pkcs1_der(der)
        .or_else(|_| <PrivateKey as rsa::pkcs8::DecodePrivateKey>::from_pkcs8_der(der))
        .map_err(|e| ProtoExtError::InvalidKey(format!("invalid RSA private key DER: {e}")))?;
    Ok(key.size())
}

/// Encrypt `plaintext` using Keeper's P-256 ECIES scheme (`crypto.encrypt_ec`):
///
/// `65-byte uncompressed ephemeral SEC1 public key || 12-byte GCM nonce || ciphertext || 16-byte GCM tag`
///
/// Symmetric key derivation matches Keeper Commander and `keeper-crypto`:
/// `aes_key = SHA-256(ECDH_shared_x_coordinate_32_bytes)`.
pub fn keeper_ecies_p256_encrypt(
    plaintext: &[u8],
    recipient_public_key_der_or_raw: &[u8],
) -> Result<Vec<u8>, ProtoExtError> {
    let recipient_key = parse_p256_public_key(recipient_public_key_der_or_raw)?;

    let ephemeral_secret = EphemeralSecret::random(&mut rand::rngs::OsRng);
    let ephemeral_public = ephemeral_secret.public_key();
    let shared_secret = ephemeral_secret.diffie_hellman(&recipient_key);

    let mut hasher = Sha256::new();
    hasher.update(shared_secret.raw_secret_bytes());
    let mut aes_key = [0u8; 32];
    aes_key.copy_from_slice(&hasher.finalize());

    let encrypted_payload = keeper_aes256_gcm_encrypt(plaintext, &aes_key);
    aes_key.fill(0);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    let encrypted_payload = encrypted_payload?;
    let ephemeral_sec1 = ephemeral_public.to_encoded_point(false);

    let mut wire = Vec::with_capacity(P256_UNCOMPRESSED_PUBKEY_LEN + encrypted_payload.len());
    wire.extend_from_slice(ephemeral_sec1.as_bytes());
    wire.extend_from_slice(&encrypted_payload);
    Ok(wire)
}

/// Decrypt Keeper's P-256 ECIES wire payload:
/// `65-byte uncompressed ephemeral SEC1 public key || 12-byte GCM nonce || ciphertext || 16-byte GCM tag`.
pub fn keeper_ecies_p256_decrypt(
    ciphertext: &[u8],
    recipient_private_key_raw_or_der: &[u8],
) -> Result<Vec<u8>, ProtoExtError> {
    let min_len = P256_UNCOMPRESSED_PUBKEY_LEN + AES_GCM_NONCE_LEN + AES_GCM_TAG_LEN;
    if ciphertext.len() < min_len {
        return Err(ProtoExtError::InvalidCiphertext(format!(
            "P-256 ECIES payload too short: {} bytes (minimum {min_len})",
            ciphertext.len()
        )));
    }

    let ephemeral_public = parse_p256_public_key(&ciphertext[..P256_UNCOMPRESSED_PUBKEY_LEN])?;
    let secret_key = parse_p256_private_key(recipient_private_key_raw_or_der)?;

    let shared_secret = p256::ecdh::diffie_hellman(
        secret_key.to_nonzero_scalar(),
        ephemeral_public.as_affine(),
    );

    let mut hasher = Sha256::new();
    hasher.update(shared_secret.raw_secret_bytes());
    let mut aes_key = [0u8; 32];
    aes_key.copy_from_slice(&hasher.finalize());

    let out = keeper_aes256_gcm_decrypt(&ciphertext[P256_UNCOMPRESSED_PUBKEY_LEN..], &aes_key);
    aes_key.fill(0);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    out
}

/// Build the Step-1 `AdminSetupAutomatorRequest` (`AutomatorState::NeedsCryptoStep1`)
/// for `automator/automator_setup`, requesting the Automator's `automator_ecc_public_key`.
pub fn build_automator_step1_setup_request(automator_id: i64) -> AdminSetupAutomatorRequest {
    AdminSetupAutomatorRequest {
        automator_id,
        automator_state: AutomatorState::NeedsCryptoStep1 as i32,
        ..Default::default()
    }
}

/// Build the Step-2 `AdminSetupAutomatorRequest` (`AutomatorState::NeedsCryptoStep2`)
/// for `automator/automator_setup`:
///
/// 1. Validates and parses `automator_public_key_der_or_raw` (raw SEC1 or SPKI DER/PEM).
/// 2. Decrypts `encrypted_ec_private_key` (if provided and non-empty) with `tree_key`
///    using Keeper AES-256-GCM, then re-encrypts the enterprise EC private key under
///    `automator_public_key` using Keeper P-256 ECIES.
/// 3. Decrypts `encrypted_rsa_private_key` (if provided and non-empty) with `tree_key`
///    using Keeper AES-256-GCM, then re-encrypts the enterprise RSA private key under
///    `automator_public_key` using Keeper P-256 ECIES.
/// 4. Encrypts `tree_key` under `automator_public_key` using Keeper P-256 ECIES.
/// 5. Wraps the requested `skill_types` and returns the ready-to-send protobuf request.
pub fn build_automator_step2_setup_request(
    automator_id: i64,
    automator_public_key_der_or_raw: &[u8],
    tree_key: &[u8; 32],
    encrypted_ec_private_key: Option<&[u8]>,
    encrypted_rsa_private_key: Option<&[u8]>,
    skill_types: &[SkillType],
) -> Result<AdminSetupAutomatorRequest, ProtoExtError> {
    // Validate recipient public key upfront before decrypting enterprise keys.
    let _ = parse_p256_public_key(automator_public_key_der_or_raw)?;

    let reencrypted_ecc_key = match encrypted_ec_private_key {
        Some(enc_ecc) if !enc_ecc.is_empty() => {
            let plain_ecc = crate::ZeroizingBytes::new(keeper_aes256_gcm_decrypt(enc_ecc, tree_key)?);
            keeper_ecies_p256_encrypt(&plain_ecc, automator_public_key_der_or_raw)?
        }
        _ => Vec::new(),
    };

    let reencrypted_rsa_key = match encrypted_rsa_private_key {
        Some(enc_rsa) if !enc_rsa.is_empty() => {
            let plain_rsa = crate::ZeroizingBytes::new(keeper_aes256_gcm_decrypt(enc_rsa, tree_key)?);
            keeper_ecies_p256_encrypt(&plain_rsa, automator_public_key_der_or_raw)?
        }
        _ => Vec::new(),
    };

    let encrypted_tree_key = keeper_ecies_p256_encrypt(tree_key, automator_public_key_der_or_raw)?;

    Ok(AdminSetupAutomatorRequest {
        automator_id,
        automator_state: AutomatorState::NeedsCryptoStep2 as i32,
        encrypted_ecc_enterprise_private_key: reencrypted_ecc_key,
        encrypted_rsa_enterprise_private_key: reencrypted_rsa_key,
        skill_types: skill_types.iter().map(|s| *s as i32).collect(),
        encrypted_tree_key,
        enrollment_secret: String::new(),
    })
}

/// Strictly normalize an Automator endpoint URL, enforcing HTTPS-only (case-insensitive)
/// and rejecting non-HTTPS schemes (e.g. `http://`, `file://`, `ftp://`, `javascript:`),
/// embedded userinfo (`@`), and control/whitespace characters.
pub fn try_normalize_automator_url(raw_url: &str) -> Result<String, ProtoExtError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '#' || c == '@')
    {
        return Err(ProtoExtError::InvalidArgument(
            "automator URL contains forbidden whitespace, control, fragment, or userinfo characters"
                .to_string(),
        ));
    }
    let normalized = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        let rest = &trimmed[8..];
        if rest.trim_end_matches('/').is_empty() {
            return Err(ProtoExtError::InvalidArgument(
                "automator URL is missing host".to_string(),
            ));
        }
        format!("https://{rest}")
    } else if trimmed.contains("://")
        || trimmed
            .split_once(':')
            .is_some_and(|(scheme, _)| {
                let s = scheme.to_ascii_lowercase();
                matches!(s.as_str(), "javascript" | "data" | "file" | "ftp" | "http" | "https")
            })
    {
        return Err(ProtoExtError::InvalidArgument(
            "automator URL must use https:// (plaintext http:// and non-HTTPS schemes are forbidden)"
                .to_string(),
        ));
    } else {
        format!("https://{trimmed}")
    };
    Ok(normalized.trim_end_matches('/').to_string())
}

/// Normalize an Automator endpoint URL matching Commander's `automator edit --url` rules
/// (case-insensitively enforces `https://` and strips trailing `/`; returns empty string on
/// rejected non-HTTPS or malformed input).
pub fn normalize_automator_url(raw_url: &str) -> String {
    try_normalize_automator_url(raw_url).unwrap_or_default()
}

/// Parse CLI/manifest skill identifiers (`device`, `team`, `team_for_user`, `reporting`, or proto names)
/// into [`SkillType`].
pub fn parse_skill_type(skill: &str) -> Result<SkillType, ProtoExtError> {
    match skill.trim().to_ascii_lowercase().as_str() {
        "device" | "device_approval" => Ok(SkillType::DeviceApproval),
        "team" | "team_approval" => Ok(SkillType::TeamApproval),
        "team_for_user" | "team_for_user_approval" => Ok(SkillType::TeamForUserApproval),
        "reporting" => Ok(SkillType::Reporting),
        other => Err(ProtoExtError::InvalidArgument(format!(
            "unsupported automator skill: {other}"
        ))),
    }
}

/// Human-readable display name for a [`SkillType`].
pub fn skill_type_display_name(skill_type: SkillType) -> &'static str {
    match skill_type {
        SkillType::DeviceApproval => "Device Approval",
        SkillType::TeamApproval => "Team Approval",
        SkillType::TeamForUserApproval => "Team Membership Approval",
        SkillType::Reporting => "Reporting",
        SkillType::UnknownSkillType => "Unknown",
    }
}

/// Build an `AdminCreateAutomatorRequest` for `automator/automator_create`.
pub fn build_automator_create_request(
    node_id: i64,
    name: impl Into<String>,
    initial_skill: Option<SkillType>,
) -> AdminCreateAutomatorRequest {
    AdminCreateAutomatorRequest {
        node_id,
        name: name.into(),
        skill: initial_skill.map(|st| AutomatorSkill {
            skill_type: st as i32,
            name: skill_type_display_name(st).to_string(),
            translated_name: String::new(),
        }),
    }
}

/// Build an `AdminEditAutomatorRequest` for `automator/automator_edit`.
pub fn build_automator_edit_request(
    automator_id: i64,
    enabled: bool,
    name: Option<&str>,
    url: Option<&str>,
    skill_types: &[SkillType],
    settings: Vec<AutomatorSettingValue>,
) -> AdminEditAutomatorRequest {
    AdminEditAutomatorRequest {
        automator_id,
        name: name.unwrap_or_default().to_string(),
        enabled,
        url: url.map(normalize_automator_url).unwrap_or_default(),
        skill_types: skill_types.iter().map(|s| *s as i32).collect(),
        automator_setting_values: settings,
    }
}

/// Build an `AdminInitializeAutomatorRequest` for `automator/automator_initialize`.
pub fn build_automator_initialize_request(automator_id: i64) -> AdminInitializeAutomatorRequest {
    AdminInitializeAutomatorRequest { automator_id }
}

/// Build an `AdminEnableAutomatorRequest` for `automator/automator_enable`.
pub fn build_automator_enable_request(
    automator_id: i64,
    enabled: bool,
) -> AdminEnableAutomatorRequest {
    AdminEnableAutomatorRequest {
        automator_id,
        enabled,
    }
}

/// Build an `AdminDeleteAutomatorRequest` for `automator/automator_delete` or `automator/automator_full_reset`.
pub fn build_automator_delete_request(automator_id: i64) -> AdminDeleteAutomatorRequest {
    AdminDeleteAutomatorRequest { automator_id }
}

/// Build an `AdminResetAutomatorRequest` for resetting an Automator.
pub fn build_automator_reset_request(automator_id: i64) -> AdminResetAutomatorRequest {
    AdminResetAutomatorRequest { automator_id }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
    use prost::Message;

    #[test]
    fn prost_automator_response_oneof_and_non_contiguous_tags_roundtrip() {
        let msg = AutomatorResponse {
            automator_id: 9876543210,
            enabled: true,
            timestamp: 1_700_000_123,
            automator_state: AutomatorState::Running as i32,
            automator_public_ecc_key: vec![0x04; 65],
            version: Some(Version {
                major: 2,
                minor: 1,
                patch: 4,
                build: 99,
            }),
            response: Some(automator_response::Response::Status(StatusResponse {
                initialized: true,
                enabled_timestamp: 1_700_000_000,
                initialized_timestamp: 1_700_000_010,
                updated_timestamp: 1_700_000_100,
                number_of_devices_approved: 42,
                number_of_devices_denied: 3,
                number_of_errors: 0,
                ssl_certificate_expiration: 1_800_000_000,
                not_initialized_response: None,
                config: b"{\"mode\":\"tls\"}".to_vec(),
                number_of_team_memberships_approved: 12,
                number_of_team_memberships_denied: 1,
                number_of_teams_approved: 5,
                number_of_teams_denied: 0,
                ssl_certificate_info: vec![SslCertificateInfo {
                    automator_id: 9876543210,
                    host_url: "https://automator.acme.example:8089".to_string(),
                    subject: "CN=automator.acme.example".to_string(),
                    issuer: "CN=DigiCert".to_string(),
                    issued_on: 1_700_000_000,
                    expires_on: 1_800_000_000,
                    checked_on: 1_700_000_120,
                }],
            })),
        };

        let encoded = msg.encode_to_vec();
        let decoded = AutomatorResponse::decode(encoded.as_slice()).expect("decode AutomatorResponse");
        assert_eq!(decoded, msg);

        // Also verify tag 10 (`ApproveTeamsForUser`) and tag 9 (`enrollment_secret` on AdminSetupAutomatorRequest)
        let teams_resp = AutomatorResponse {
            automator_id: 11,
            enabled: true,
            timestamp: 55,
            automator_state: AutomatorState::Running as i32,
            automator_public_ecc_key: Vec::new(),
            version: None,
            response: Some(automator_response::Response::ApproveTeamsForUser(
                ApproveTeamsForUserResponse {
                    automator_id: 11,
                    email: "alice@acme.example".to_string(),
                    message: "ok".to_string(),
                    approve_team_response: vec![ApproveOneTeamForUserResponse {
                        approved: true,
                        message: String::new(),
                        team_uid: vec![0xAA; 16],
                        team_name: "SecOps".to_string(),
                        user_encrypted_team_key: vec![0xBB; 60],
                        user_encrypted_team_key_type: EncryptedKeyType::KtEncryptedByPublicKeyEcc
                            as i32,
                        user_encrypted_team_key_by_ecc: vec![0xCC; 125],
                        user_encrypted_team_key_by_ecc_type:
                            EncryptedKeyType::KtEncryptedByPublicKeyEcc as i32,
                    }],
                },
            )),
        };
        let encoded_teams = teams_resp.encode_to_vec();
        let decoded_teams =
            AutomatorResponse::decode(encoded_teams.as_slice()).expect("decode ApproveTeamsForUser");
        assert_eq!(decoded_teams, teams_resp);

        let setup_with_secret = AdminSetupAutomatorRequest {
            automator_id: 77,
            automator_state: AutomatorState::NeedsCryptoStep2 as i32,
            encrypted_ecc_enterprise_private_key: vec![1, 2, 3],
            encrypted_rsa_enterprise_private_key: vec![4, 5, 6],
            skill_types: vec![
                SkillType::DeviceApproval as i32,
                SkillType::TeamApproval as i32,
                SkillType::TeamForUserApproval as i32,
            ],
            encrypted_tree_key: vec![7, 8, 9],
            enrollment_secret: "k8s-enroll-secret".to_string(),
        };
        let secret_bytes = setup_with_secret.encode_to_vec();
        // Field 9 string wire tag is (9 << 3) | 2 = 74 (0x4A)
        assert!(secret_bytes.contains(&0x4A));
        let decoded_setup =
            AdminSetupAutomatorRequest::decode(secret_bytes.as_slice()).expect("decode setup");
        assert_eq!(decoded_setup, setup_with_secret);
    }

    #[test]
    fn keeper_aes256_gcm_roundtrip_and_interop_with_keeper_crypto() {
        let key = keeper_crypto::generate_aes_key();
        let plaintext = b"enterprise-tree-key-protected-secret-material";

        let encrypted = keeper_aes256_gcm_encrypt(plaintext, &key).expect("encrypt");
        assert_eq!(
            encrypted.len(),
            AES_GCM_NONCE_LEN + plaintext.len() + AES_GCM_TAG_LEN
        );

        // Cross-decrypt with keeper_crypto::decrypt_aes_v2
        let via_keeper_crypto =
            keeper_crypto::decrypt_aes_v2(&encrypted, &key).expect("keeper_crypto decrypt");
        assert_eq!(via_keeper_crypto, plaintext);

        // Encrypt with keeper_crypto::encrypt_aes_v2 and decrypt with our pure-Rust helper
        let from_keeper_crypto =
            keeper_crypto::encrypt_aes_v2(plaintext, &key).expect("keeper_crypto encrypt");
        let opened = keeper_aes256_gcm_decrypt(&from_keeper_crypto, &key).expect("pure-Rust open");
        assert_eq!(opened, plaintext);

        // Tamper detection
        let mut tampered = encrypted.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(keeper_aes256_gcm_decrypt(&tampered, &key).is_err());
    }

    #[test]
    fn keeper_ecies_p256_supports_raw_sec1_spki_der_and_keeper_crypto_interop() {
        let secret = SecretKey::random(&mut rand::rngs::OsRng);
        let public = secret.public_key();

        let raw_priv = secret.to_bytes();
        let pkcs8_priv = secret.to_pkcs8_der().expect("pkcs8 der");
        let raw_pub = public.to_encoded_point(false);
        let spki_pub = public.to_public_key_der().expect("spki der");

        let msg = b"automator-ecies-test-payload";

        // Encrypt using SPKI DER public key, decrypt using raw 32-byte private scalar AND keeper_crypto
        let ct_from_spki =
            keeper_ecies_p256_encrypt(msg, spki_pub.as_bytes()).expect("encrypt with SPKI DER");
        assert_eq!(ct_from_spki[0], 0x04);
        assert_eq!(
            ct_from_spki.len(),
            P256_UNCOMPRESSED_PUBKEY_LEN + AES_GCM_NONCE_LEN + msg.len() + AES_GCM_TAG_LEN
        );

        let pt_raw =
            keeper_ecies_p256_decrypt(&ct_from_spki, raw_priv.as_slice()).expect("decrypt raw");
        assert_eq!(pt_raw, msg);

        let pt_pkcs8 =
            keeper_ecies_p256_decrypt(&ct_from_spki, pkcs8_priv.as_bytes()).expect("decrypt pkcs8");
        assert_eq!(pt_pkcs8, msg);

        let pt_keeper_crypto =
            keeper_crypto::decrypt_ec(&ct_from_spki, raw_priv.as_slice()).expect("keeper_crypto");
        assert_eq!(pt_keeper_crypto, msg);

        // Encrypt with keeper_crypto::encrypt_ec, decrypt with keeper_ecies_p256_decrypt
        let ct_keeper =
            keeper_crypto::encrypt_ec(msg, raw_pub.as_bytes()).expect("keeper_crypto encrypt_ec");
        let pt_ours =
            keeper_ecies_p256_decrypt(&ct_keeper, raw_priv.as_slice()).expect("decrypt ours");
        assert_eq!(pt_ours, msg);
    }

    #[test]
    fn two_step_automator_enterprise_key_exchange_end_to_end_roundtrip() {
        let automator_id = 445566778899_i64;

        // Step 1: Client builds NeedsCryptoStep1 request and encodes over wire
        let step1_req = build_automator_step1_setup_request(automator_id);
        assert_eq!(step1_req.automator_state, AutomatorState::NeedsCryptoStep1 as i32);
        let step1_wire = step1_req.encode_to_vec();
        let step1_decoded =
            AdminSetupAutomatorRequest::decode(step1_wire.as_slice()).expect("step1 decode");
        assert_eq!(step1_decoded.automator_id, automator_id);

        // Automator generates its P-256 keypair and returns SPKI DER in AdminSetupAutomatorResponse
        let automator_secret = SecretKey::random(&mut rand::rngs::OsRng);
        let automator_spki_der = automator_secret
            .public_key()
            .to_public_key_der()
            .expect("spki der");
        let step1_resp = AdminSetupAutomatorResponse {
            success: true,
            message: String::new(),
            automator_id,
            automator_state: AutomatorState::NeedsCryptoStep2 as i32,
            automator_ecc_public_key: automator_spki_der.as_bytes().to_vec(),
        };

        // Enterprise holds tree_key + tree_key-encrypted EC & 2048-bit RSA private keys
        let tree_key = derive_hkdf_sha256(
            b"enterprise-master-seed",
            Some(b"keeper-enterprise-salt"),
            b"tree-key-v2",
        )
        .expect("hkdf tree_key");
        let (enterprise_ec_priv, _enterprise_ec_pub) = generate_p256_keypair();
        let (enterprise_rsa_priv_der, _enterprise_rsa_pub_der) =
            keeper_crypto::generate_rsa_keypair().expect("generate 2048-bit RSA keypair");
        assert_eq!(
            inspect_rsa_private_key_der(&enterprise_rsa_priv_der).expect("valid RSA DER"),
            256
        );

        let encrypted_ec_under_tree =
            keeper_aes256_gcm_encrypt(&enterprise_ec_priv, &tree_key).expect("encrypt EC key");
        let encrypted_rsa_under_tree =
            keeper_aes256_gcm_encrypt(&enterprise_rsa_priv_der, &tree_key).expect("encrypt RSA key");

        // Step 2: Client builds NeedsCryptoStep2 request with re-encrypted enterprise keys
        let skills = [
            SkillType::DeviceApproval,
            SkillType::TeamApproval,
            SkillType::TeamForUserApproval,
        ];
        let step2_req = build_automator_step2_setup_request(
            step1_resp.automator_id,
            &step1_resp.automator_ecc_public_key,
            &tree_key,
            Some(&encrypted_ec_under_tree),
            Some(&encrypted_rsa_under_tree),
            &skills,
        )
        .expect("build step2 setup request");

        assert_eq!(step2_req.automator_state, AutomatorState::NeedsCryptoStep2 as i32);
        assert_eq!(step2_req.skill_types.len(), 3);

        // Encode & decode Step-2 request over protobuf wire
        let step2_wire = step2_req.encode_to_vec();
        let received_step2 =
            AdminSetupAutomatorRequest::decode(step2_wire.as_slice()).expect("decode step2");

        // Automator side decrypts tree_key, EC private key, and RSA private key using its P-256 secret
        let automator_priv_bytes = automator_secret.to_bytes();
        let recovered_tree_key = keeper_ecies_p256_decrypt(
            &received_step2.encrypted_tree_key,
            automator_priv_bytes.as_slice(),
        )
        .expect("Automator decrypts tree_key");
        let recovered_ec_priv = keeper_ecies_p256_decrypt(
            &received_step2.encrypted_ecc_enterprise_private_key,
            automator_priv_bytes.as_slice(),
        )
        .expect("Automator decrypts enterprise EC private key");
        let recovered_rsa_priv = keeper_ecies_p256_decrypt(
            &received_step2.encrypted_rsa_enterprise_private_key,
            automator_priv_bytes.as_slice(),
        )
        .expect("Automator decrypts enterprise RSA private key");

        assert_eq!(recovered_tree_key.as_slice(), tree_key.as_slice());
        assert_eq!(recovered_ec_priv.as_slice(), enterprise_ec_priv.as_slice());
        assert_eq!(
            recovered_rsa_priv.as_slice(),
            enterprise_rsa_priv_der.as_slice()
        );
    }

    #[test]
    fn url_normalization_and_skill_parsing() {
        assert_eq!(
            normalize_automator_url("automator.company.com:8089/"),
            "https://automator.company.com:8089"
        );
        assert_eq!(
            normalize_automator_url("https://sso.company.com/automator/"),
            "https://sso.company.com/automator"
        );
        assert_eq!(
            normalize_automator_url("HTTPS://sso.company.com/automator/"),
            "https://sso.company.com/automator"
        );
        // Non-HTTPS, mixed-case http, userinfo, fragment, and control chars rejected.
        for bad in [
            "http://automator.company.com",
            "HTTP://automator.company.com",
            "HtTp://automator.company.com",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://user:pass@automator.company.com",
            "https://automator.company.com/#frag",
            "https://",
        ] {
            assert!(
                try_normalize_automator_url(bad).is_err(),
                "expected rejection for {bad:?}"
            );
            assert_eq!(
                normalize_automator_url(bad),
                "",
                "expected empty string for {bad:?}"
            );
        }
        assert_eq!(
            parse_skill_type("device").expect("device"),
            SkillType::DeviceApproval
        );
        assert_eq!(
            parse_skill_type("team_for_user").expect("team_for_user"),
            SkillType::TeamForUserApproval
        );
        assert!(parse_skill_type("nonexistent").is_err());
    }
}
