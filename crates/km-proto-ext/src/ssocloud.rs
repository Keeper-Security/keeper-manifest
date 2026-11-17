//! Protobuf wire types and builders for Keeper `ssocloud.proto` (package `SsoCloud`).

pub use keeper_api::proto::authentication::SupportedLanguage;

/// REST endpoint paths for Keeper SSO Connect Cloud administration.
pub const ENDPOINT_SSO_SP_CONFIGURATION_LIST: &str = "sso/config/sso_cloud_sp_configuration_get";
pub const ENDPOINT_SSO_CONFIGURATION_ADD: &str = "sso/config/sso_cloud_configuration_add";
pub const ENDPOINT_SSO_CONFIGURATION_GET: &str = "sso/config/sso_cloud_configuration_get";
pub const ENDPOINT_SSO_CONFIGURATION_SETTING_SET: &str =
    "sso/config/sso_cloud_configuration_setting_set";
pub const ENDPOINT_SSO_CONFIGURATION_VALIDATE: &str =
    "sso/config/sso_cloud_configuration_validate";
pub const ENDPOINT_SSO_UPLOAD_IDP_METADATA: &str = "sso/config/sso_cloud_upload_idp_metadata";
pub const ENDPOINT_SSO_SP_UPDATE: &str = "sso/config/sso_cloud_service_provider_update";
pub const ENDPOINT_SSO_SAML_LOG_GET: &str = "sso/config/sso_cloud_saml_log_get";
pub const ENDPOINT_SSO_SAML_LOG_CLEAR: &str = "sso/config/sso_cloud_saml_log_clear";

/// Authentication protocols supported by SSO Connect Cloud (`SsoCloud.AuthProtocolType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum AuthProtocolType {
    Saml2 = 0,
    Jwt = 1,
}

impl AuthProtocolType {
    pub fn as_str_name(&self) -> &'static str {
        match self {
            Self::Saml2 => "SAML2",
            Self::Jwt => "JWT",
        }
    }

    pub fn from_str_name(value: &str) -> Option<Self> {
        match value {
            "SAML2" => Some(Self::Saml2),
            "JWT" => Some(Self::Jwt),
            _ => None,
        }
    }
}

/// Setting value data types (`SsoCloud.DataType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum DataType {
    Any = 0,
    Boolean = 1,
    Integer = 2,
    String = 3,
    Bytes = 4,
    Url = 5,
    ComKeepersecurityProtoSsoCloudDataType = 6,
    ComKeepersecurityProtoSsoCloudAuthProtocolType = 7,
    ComKeepersecurityProtoSsoCloudSsoIdpType = 8,
    Long = 9,
    Timestamp = 10,
}

impl DataType {
    pub fn as_str_name(&self) -> &'static str {
        match self {
            Self::Any => "ANY",
            Self::Boolean => "BOOLEAN",
            Self::Integer => "INTEGER",
            Self::String => "STRING",
            Self::Bytes => "BYTES",
            Self::Url => "URL",
            Self::ComKeepersecurityProtoSsoCloudDataType => {
                "com_keepersecurity_proto_SsoCloud_DataType"
            }
            Self::ComKeepersecurityProtoSsoCloudAuthProtocolType => {
                "com_keepersecurity_proto_SsoCloud_AuthProtocolType"
            }
            Self::ComKeepersecurityProtoSsoCloudSsoIdpType => {
                "com_keepersecurity_proto_SsoCloud_SsoIdpType"
            }
            Self::Long => "LONG",
            Self::Timestamp => "TIMESTAMP",
        }
    }

    pub fn from_str_name(value: &str) -> Option<Self> {
        match value {
            "ANY" => Some(Self::Any),
            "BOOLEAN" => Some(Self::Boolean),
            "INTEGER" => Some(Self::Integer),
            "STRING" => Some(Self::String),
            "BYTES" => Some(Self::Bytes),
            "URL" => Some(Self::Url),
            "com_keepersecurity_proto_SsoCloud_DataType" => {
                Some(Self::ComKeepersecurityProtoSsoCloudDataType)
            }
            "com_keepersecurity_proto_SsoCloud_AuthProtocolType" => {
                Some(Self::ComKeepersecurityProtoSsoCloudAuthProtocolType)
            }
            "com_keepersecurity_proto_SsoCloud_SsoIdpType" => {
                Some(Self::ComKeepersecurityProtoSsoCloudSsoIdpType)
            }
            "LONG" => Some(Self::Long),
            "TIMESTAMP" => Some(Self::Timestamp),
            _ => None,
        }
    }
}

/// Configuration setting mutation operation (`SsoCloud.SsoCloudSettingOperationType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum SsoCloudSettingOperationType {
    Set = 0,
    Get = 1,
    Delete = 2,
    ResetToDefault = 3,
}

impl SsoCloudSettingOperationType {
    pub fn as_str_name(&self) -> &'static str {
        match self {
            Self::Set => "SET",
            Self::Get => "GET",
            Self::Delete => "DELETE",
            Self::ResetToDefault => "RESET_TO_DEFAULT",
        }
    }

    pub fn from_str_name(value: &str) -> Option<Self> {
        match value {
            "SET" => Some(Self::Set),
            "GET" => Some(Self::Get),
            "DELETE" => Some(Self::Delete),
            "RESET_TO_DEFAULT" => Some(Self::ResetToDefault),
            _ => None,
        }
    }
}

/// Supported SSO Identity Provider types (`SsoCloud.SsoIdpType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum SsoIdpType {
    XxUnused = 0,
    Generic = 1,
    F5 = 2,
    Google = 3,
    Okta = 4,
    Adfs = 5,
    Azure = 6,
    Onelogin = 7,
    Aws = 8,
    Centrify = 9,
    Duo = 10,
    Ibm = 11,
    Jumpcloud = 12,
    Ping = 13,
    Pingone = 14,
    Rsa = 15,
    Secureauth = 16,
    Thales = 17,
    Auth0 = 18,
    Beyond = 19,
    Hypr = 20,
    Pureid = 21,
    Sdo = 22,
    Trait = 23,
    Transmit = 24,
    Trusona = 25,
    Veridium = 26,
    Cas = 27,
}

impl SsoIdpType {
    pub fn as_str_name(&self) -> &'static str {
        match self {
            Self::XxUnused => "XX_UNUSED",
            Self::Generic => "GENERIC",
            Self::F5 => "F5",
            Self::Google => "GOOGLE",
            Self::Okta => "OKTA",
            Self::Adfs => "ADFS",
            Self::Azure => "AZURE",
            Self::Onelogin => "ONELOGIN",
            Self::Aws => "AWS",
            Self::Centrify => "CENTRIFY",
            Self::Duo => "DUO",
            Self::Ibm => "IBM",
            Self::Jumpcloud => "JUMPCLOUD",
            Self::Ping => "PING",
            Self::Pingone => "PINGONE",
            Self::Rsa => "RSA",
            Self::Secureauth => "SECUREAUTH",
            Self::Thales => "THALES",
            Self::Auth0 => "AUTH0",
            Self::Beyond => "BEYOND",
            Self::Hypr => "HYPR",
            Self::Pureid => "PUREID",
            Self::Sdo => "SDO",
            Self::Trait => "TRAIT",
            Self::Transmit => "TRANSMIT",
            Self::Trusona => "TRUSONA",
            Self::Veridium => "VERIDIUM",
            Self::Cas => "CAS",
        }
    }

    pub fn from_str_name(value: &str) -> Option<Self> {
        match value {
            "XX_UNUSED" => Some(Self::XxUnused),
            "GENERIC" => Some(Self::Generic),
            "F5" => Some(Self::F5),
            "GOOGLE" => Some(Self::Google),
            "OKTA" => Some(Self::Okta),
            "ADFS" => Some(Self::Adfs),
            "AZURE" => Some(Self::Azure),
            "ONELOGIN" => Some(Self::Onelogin),
            "AWS" => Some(Self::Aws),
            "CENTRIFY" => Some(Self::Centrify),
            "DUO" => Some(Self::Duo),
            "IBM" => Some(Self::Ibm),
            "JUMPCLOUD" => Some(Self::Jumpcloud),
            "PING" => Some(Self::Ping),
            "PINGONE" => Some(Self::Pingone),
            "RSA" => Some(Self::Rsa),
            "SECUREAUTH" => Some(Self::Secureauth),
            "THALES" => Some(Self::Thales),
            "AUTH0" => Some(Self::Auth0),
            "BEYOND" => Some(Self::Beyond),
            "HYPR" => Some(Self::Hypr),
            "PUREID" => Some(Self::Pureid),
            "SDO" => Some(Self::Sdo),
            "TRAIT" => Some(Self::Trait),
            "TRANSMIT" => Some(Self::Transmit),
            "TRUSONA" => Some(Self::Trusona),
            "VERIDIUM" => Some(Self::Veridium),
            "CAS" => Some(Self::Cas),
            _ => None,
        }
    }

    /// Resolve human-friendly CLI / manifest IdP identifiers (e.g. `"entra"`, `"azure"`, `"okta"`).
    pub fn from_idp_label(label: &str) -> Option<Self> {
        let normalized = label.trim().to_ascii_uppercase().replace(['-', ' '], "_");
        if let Some(exact) = Self::from_str_name(&normalized) {
            if exact != Self::XxUnused {
                return Some(exact);
            }
        }
        match normalized.as_str() {
            "ENTRA" | "ENTRA_ID" | "AZURE_AD" | "ENTRAID" => Some(Self::Azure),
            "GOOGLE_WORKSPACE" | "GSUITE" => Some(Self::Google),
            "ONE_LOGIN" => Some(Self::Onelogin),
            "PING_IDENTITY" => Some(Self::Ping),
            "PING_ONE" => Some(Self::Pingone),
            "JUMP_CLOUD" => Some(Self::Jumpcloud),
            "AWS_SSO" | "IAM_IDENTITY_CENTER" => Some(Self::Aws),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudSettingValue {
    #[prost(uint64, tag = "1")]
    pub setting_id: u64,
    #[prost(string, tag = "2")]
    pub setting_name: ::prost::alloc::string::String,
    #[prost(string, tag = "3")]
    pub label: ::prost::alloc::string::String,
    #[prost(string, tag = "4")]
    pub value: ::prost::alloc::string::String,
    #[prost(enumeration = "DataType", tag = "5")]
    pub value_type: i32,
    #[prost(string, tag = "7")]
    pub last_modified: ::prost::alloc::string::String,
    #[prost(bool, tag = "8")]
    pub is_from_file: bool,
    #[prost(bool, tag = "9")]
    pub is_editable: bool,
    #[prost(bool, tag = "10")]
    pub is_required: bool,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudSettingAction {
    #[prost(uint64, tag = "1")]
    pub setting_id: u64,
    #[prost(string, tag = "2")]
    pub setting_name: ::prost::alloc::string::String,
    #[prost(enumeration = "SsoCloudSettingOperationType", tag = "3")]
    pub operation: i32,
    #[prost(string, tag = "4")]
    pub value: ::prost::alloc::string::String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudConfigurationRequest {
    #[prost(uint64, tag = "1")]
    pub sso_service_provider_id: u64,
    #[prost(uint64, tag = "2")]
    pub sso_sp_configuration_id: u64,
    #[prost(string, tag = "3")]
    pub name: ::prost::alloc::string::String,
    #[prost(enumeration = "AuthProtocolType", tag = "4")]
    pub sso_auth_protocol_type: i32,
    #[prost(message, repeated, tag = "5")]
    pub sso_cloud_setting_action: ::prost::alloc::vec::Vec<SsoCloudSettingAction>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoSharedConfigItem {
    #[prost(uint64, tag = "1")]
    pub sso_sp_configuration_id: u64,
    #[prost(uint64, tag = "2")]
    pub sso_service_provider_id: u64,
    #[prost(uint64, tag = "3")]
    pub sso_node_id: u64,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudConfigurationResponse {
    #[prost(uint64, tag = "1")]
    pub sso_service_provider_id: u64,
    #[prost(uint64, tag = "2")]
    pub sso_sp_configuration_id: u64,
    #[prost(uint64, tag = "3")]
    pub enterprise_id: u64,
    #[prost(string, tag = "4")]
    pub name: ::prost::alloc::string::String,
    #[prost(string, tag = "5")]
    pub protocol: ::prost::alloc::string::String,
    #[prost(string, tag = "6")]
    pub last_modified: ::prost::alloc::string::String,
    #[prost(message, repeated, tag = "7")]
    pub sso_cloud_setting_value: ::prost::alloc::vec::Vec<SsoCloudSettingValue>,
    #[prost(bool, tag = "8")]
    pub is_shared: bool,
    #[prost(message, repeated, tag = "9")]
    pub shared_configs: ::prost::alloc::vec::Vec<SsoSharedConfigItem>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoIdpTypeRequest {
    #[prost(uint32, tag = "1")]
    pub sso_idp_type_id: u32,
    #[prost(string, tag = "2")]
    pub tag: ::prost::alloc::string::String,
    #[prost(string, tag = "3")]
    pub label: ::prost::alloc::string::String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoIdpTypeResponse {
    #[prost(int32, tag = "1")]
    pub sso_idp_type_id: i32,
    #[prost(int32, tag = "2")]
    pub tag: i32,
    #[prost(int32, tag = "3")]
    pub label: i32,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudSamlLogRequest {
    #[prost(uint64, tag = "1")]
    pub sso_service_provider_id: u64,
}

/// Exact proto message identifier alias (`SsoCloudSAMLLogRequest`).
pub type SsoCloudSAMLLogRequest = SsoCloudSamlLogRequest;

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudSamlLogEntry {
    #[prost(string, tag = "1")]
    pub server_time: ::prost::alloc::string::String,
    #[prost(string, tag = "2")]
    pub direction: ::prost::alloc::string::String,
    #[prost(string, tag = "3")]
    pub message_type: ::prost::alloc::string::String,
    #[prost(string, tag = "4")]
    pub message_issued: ::prost::alloc::string::String,
    #[prost(string, tag = "5")]
    pub from_entity_id: ::prost::alloc::string::String,
    #[prost(string, tag = "6")]
    pub saml_status: ::prost::alloc::string::String,
    #[prost(string, tag = "7")]
    pub relay_state: ::prost::alloc::string::String,
    #[prost(string, tag = "8")]
    pub saml_content: ::prost::alloc::string::String,
    #[prost(bool, tag = "9")]
    pub is_signed: bool,
    #[prost(bool, tag = "10")]
    pub is_ok: bool,
}

/// Exact proto message identifier alias (`SsoCloudSAMLLogEntry`).
pub type SsoCloudSAMLLogEntry = SsoCloudSamlLogEntry;

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudSamlLogResponse {
    #[prost(uint64, tag = "1")]
    pub sso_service_provider_id: u64,
    #[prost(message, repeated, tag = "2")]
    pub entry: ::prost::alloc::vec::Vec<SsoCloudSamlLogEntry>,
}

/// Exact proto message identifier alias (`SsoCloudSAMLLogResponse`).
pub type SsoCloudSAMLLogResponse = SsoCloudSamlLogResponse;

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudServiceProviderUpdateRequest {
    #[prost(uint64, tag = "1")]
    pub sso_service_provider_id: u64,
    #[prost(uint64, tag = "2")]
    pub sso_sp_configuration_id: u64,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudIdpMetadataRequest {
    #[prost(uint64, tag = "1")]
    pub sso_sp_configuration_id: u64,
    #[prost(string, tag = "2")]
    pub filename: ::prost::alloc::string::String,
    #[prost(bytes = "vec", tag = "3")]
    pub content: ::prost::alloc::vec::Vec<u8>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudIdpMetadataSupportRequest {
    #[prost(uint64, tag = "1")]
    pub sso_service_provider_id: u64,
    #[prost(uint64, tag = "2")]
    pub sso_sp_configuration_id: u64,
    #[prost(uint64, tag = "3")]
    pub sso_enterprise_id: u64,
    #[prost(string, tag = "4")]
    pub filename: ::prost::alloc::string::String,
    #[prost(bytes = "vec", tag = "5")]
    pub content: ::prost::alloc::vec::Vec<u8>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudConfigurationValidationRequest {
    #[prost(uint64, repeated, tag = "1")]
    pub sso_sp_configuration_id: ::prost::alloc::vec::Vec<u64>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ValidationContent {
    #[prost(uint64, tag = "1")]
    pub sso_sp_configuration_id: u64,
    #[prost(bool, tag = "2")]
    pub is_successful: bool,
    #[prost(string, repeated, tag = "3")]
    pub error_message: ::prost::alloc::vec::Vec<::prost::alloc::string::String>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudConfigurationValidationResponse {
    #[prost(message, repeated, tag = "1")]
    pub validation_content: ::prost::alloc::vec::Vec<ValidationContent>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudServiceProviderConfigurationListRequest {
    #[prost(uint64, tag = "1")]
    pub sso_service_provider_id: u64,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConfigurationListItem {
    #[prost(uint64, tag = "1")]
    pub sso_sp_configuration_id: u64,
    #[prost(string, tag = "2")]
    pub name: ::prost::alloc::string::String,
    #[prost(bool, tag = "3")]
    pub is_selected: bool,
    #[prost(uint64, repeated, tag = "4")]
    pub sso_service_provider_id: ::prost::alloc::vec::Vec<u64>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudServiceProviderConfigurationListResponse {
    #[prost(message, repeated, tag = "1")]
    pub configuration_item: ::prost::alloc::vec::Vec<ConfigurationListItem>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub message_session_uid: ::prost::alloc::vec::Vec<u8>,
    #[prost(string, tag = "2")]
    pub client_version: ::prost::alloc::string::String,
    #[prost(bool, tag = "3")]
    pub embedded: bool,
    #[prost(bool, tag = "4")]
    pub json: bool,
    #[prost(string, tag = "5")]
    pub dest: ::prost::alloc::string::String,
    #[prost(string, tag = "6")]
    pub idp_session_id: ::prost::alloc::string::String,
    #[prost(bool, tag = "7")]
    pub force_login: bool,
    #[prost(string, tag = "8")]
    pub username: ::prost::alloc::string::String,
    #[prost(bool, tag = "9")]
    pub detached: bool,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudResponse {
    #[prost(string, tag = "1")]
    pub command: ::prost::alloc::string::String,
    #[prost(bytes = "vec", tag = "2")]
    pub message_session_uid: ::prost::alloc::vec::Vec<u8>,
    #[prost(string, tag = "3")]
    pub email: ::prost::alloc::string::String,
    #[prost(bytes = "vec", tag = "4")]
    pub encrypted_login_token: ::prost::alloc::vec::Vec<u8>,
    #[prost(string, tag = "5")]
    pub provider_name: ::prost::alloc::string::String,
    #[prost(string, tag = "6")]
    pub idp_session_id: ::prost::alloc::string::String,
    #[prost(bytes = "vec", tag = "7")]
    pub encrypted_session_token: ::prost::alloc::vec::Vec<u8>,
    #[prost(string, tag = "8")]
    pub error_token: ::prost::alloc::string::String,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudLogRequest {
    #[prost(uint64, tag = "1")]
    pub sso_service_provider_id: u64,
    #[prost(string, tag = "2")]
    pub service_name: ::prost::alloc::string::String,
    #[prost(uint32, tag = "3")]
    pub service_id: u32,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SamlRelayState {
    #[prost(bytes = "vec", tag = "1")]
    pub message_session_uid: ::prost::alloc::vec::Vec<u8>,
    #[prost(string, tag = "2")]
    pub username: ::prost::alloc::string::String,
    #[prost(bool, tag = "3")]
    pub embedded: bool,
    #[prost(bool, tag = "4")]
    pub json: bool,
    #[prost(uint32, tag = "5")]
    pub dest_id: u32,
    #[prost(int32, tag = "6")]
    pub key_id: i32,
    #[prost(enumeration = "SupportedLanguage", tag = "7")]
    pub supported_language: i32,
    #[prost(uint64, tag = "8")]
    pub checksum: u64,
    #[prost(bool, tag = "9")]
    pub is_generated_uid: bool,
    #[prost(int64, tag = "10")]
    pub device_id: i64,
    #[prost(bool, tag = "11")]
    pub detached: bool,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudMigrationStatusRequest {
    #[prost(uint64, tag = "1")]
    pub node_id: u64,
    #[prost(bool, tag = "2")]
    pub full_status: bool,
    #[prost(bool, tag = "3")]
    pub include_migrated_users: bool,
    #[prost(int32, tag = "4")]
    pub limit: i32,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudMigrationStatusResponse {
    #[prost(bool, tag = "1")]
    pub success: bool,
    #[prost(string, tag = "2")]
    pub message: ::prost::alloc::string::String,
    #[prost(uint64, tag = "3")]
    pub node_id: u64,
    #[prost(uint64, tag = "4")]
    pub sso_connect_id: u64,
    #[prost(string, tag = "5")]
    pub sso_connect_name: ::prost::alloc::string::String,
    #[prost(uint64, tag = "6")]
    pub sso_connect_cloud_id: u64,
    #[prost(string, tag = "7")]
    pub sso_connect_cloud_name: ::prost::alloc::string::String,
    #[prost(uint32, tag = "8")]
    pub total_users_count: u32,
    #[prost(uint32, tag = "9")]
    pub users_migrated_count: u32,
    #[prost(message, repeated, tag = "10")]
    pub migrated_users: ::prost::alloc::vec::Vec<SsoCloudMigrationUserInfo>,
    #[prost(message, repeated, tag = "11")]
    pub unmigrated_users: ::prost::alloc::vec::Vec<SsoCloudMigrationUserInfo>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SsoCloudMigrationUserInfo {
    #[prost(uint32, tag = "1")]
    pub user_id: u32,
    #[prost(string, tag = "2")]
    pub email: ::prost::alloc::string::String,
    #[prost(string, tag = "3")]
    pub full_name: ::prost::alloc::string::String,
    #[prost(bool, tag = "4")]
    pub is_migrated: bool,
}

/// Build a request to create an SSO Connect Cloud configuration for a service provider.
pub fn build_sso_configuration_add_request(
    sso_service_provider_id: u64,
    name: impl Into<String>,
    protocol: AuthProtocolType,
) -> SsoCloudConfigurationRequest {
    SsoCloudConfigurationRequest {
        sso_service_provider_id,
        sso_sp_configuration_id: 0,
        name: name.into(),
        sso_auth_protocol_type: protocol as i32,
        sso_cloud_setting_action: Vec::new(),
    }
}

/// Build a request to set or reset SSO Connect Cloud configuration settings.
pub fn build_sso_configuration_setting_request(
    sso_service_provider_id: u64,
    sso_sp_configuration_id: u64,
    actions: Vec<SsoCloudSettingAction>,
) -> SsoCloudConfigurationRequest {
    SsoCloudConfigurationRequest {
        sso_service_provider_id,
        sso_sp_configuration_id,
        name: String::new(),
        sso_auth_protocol_type: AuthProtocolType::Saml2 as i32,
        sso_cloud_setting_action: actions,
    }
}

/// Construct a `SET` action for an SSO Cloud setting key/value pair.
pub fn build_sso_setting_set_action(
    setting_name: impl Into<String>,
    value: impl Into<String>,
) -> SsoCloudSettingAction {
    SsoCloudSettingAction {
        setting_id: 0,
        setting_name: setting_name.into(),
        operation: SsoCloudSettingOperationType::Set as i32,
        value: value.into(),
    }
}

/// Construct a `RESET_TO_DEFAULT` action for an SSO Cloud setting key.
pub fn build_sso_setting_reset_action(setting_name: impl Into<String>) -> SsoCloudSettingAction {
    SsoCloudSettingAction {
        setting_id: 0,
        setting_name: setting_name.into(),
        operation: SsoCloudSettingOperationType::ResetToDefault as i32,
        value: String::new(),
    }
}

/// Build an IdP SAML metadata upload request.
pub fn build_sso_idp_metadata_request(
    sso_sp_configuration_id: u64,
    filename: impl Into<String>,
    content: Vec<u8>,
) -> SsoCloudIdpMetadataRequest {
    SsoCloudIdpMetadataRequest {
        sso_sp_configuration_id,
        filename: filename.into(),
        content,
    }
}

/// Build a validation request for one or more SSO SP configuration IDs.
pub fn build_sso_validation_request(
    config_ids: impl IntoIterator<Item = u64>,
) -> SsoCloudConfigurationValidationRequest {
    SsoCloudConfigurationValidationRequest {
        sso_sp_configuration_id: config_ids.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests {
    use prost::Message;

    use super::*;

    #[test]
    fn test_ssocloud_enums_roundtrip() {
        for proto in [AuthProtocolType::Saml2, AuthProtocolType::Jwt] {
            assert_eq!(AuthProtocolType::from_str_name(proto.as_str_name()), Some(proto));
        }

        for dt in [
            DataType::Any,
            DataType::Boolean,
            DataType::Integer,
            DataType::String,
            DataType::Bytes,
            DataType::Url,
            DataType::ComKeepersecurityProtoSsoCloudDataType,
            DataType::ComKeepersecurityProtoSsoCloudAuthProtocolType,
            DataType::ComKeepersecurityProtoSsoCloudSsoIdpType,
            DataType::Long,
            DataType::Timestamp,
        ] {
            assert_eq!(DataType::from_str_name(dt.as_str_name()), Some(dt));
        }

        assert_eq!(SsoIdpType::from_idp_label("entra-id"), Some(SsoIdpType::Azure));
        assert_eq!(SsoIdpType::from_idp_label("okta"), Some(SsoIdpType::Okta));
        assert_eq!(SsoIdpType::Cas as i32, 27);
    }

    #[test]
    fn test_ssocloud_configuration_roundtrip_and_keeper_api_wire_compat() {
        let req = build_sso_configuration_setting_request(
            42001,
            88002,
            vec![
                build_sso_setting_set_action("sso_idp_type_id", (SsoIdpType::Okta as i32).to_string()),
                build_sso_setting_set_action("sso_sp_domain", "acme.example.com"),
                build_sso_setting_reset_action("sso_idp_force_login_mode"),
            ],
        );

        let encoded = req.encode_to_vec();
        let decoded = SsoCloudConfigurationRequest::decode(encoded.as_slice()).unwrap();
        assert_eq!(decoded, req);

        // Cross-decode against keeper-api's compiled SsoCloudConfigurationRequest.
        let sdk_decoded =
            keeper_api::proto::sso_cloud::SsoCloudConfigurationRequest::decode(encoded.as_slice())
                .unwrap();
        assert_eq!(sdk_decoded.sso_service_provider_id, 42001);
        assert_eq!(sdk_decoded.sso_sp_configuration_id, 88002);
        assert_eq!(sdk_decoded.sso_cloud_setting_action.len(), 3);
        assert_eq!(sdk_decoded.sso_cloud_setting_action[0].setting_name, "sso_idp_type_id");
        assert_eq!(sdk_decoded.sso_cloud_setting_action[0].value, "4");
    }

    #[test]
    fn test_ssocloud_setting_value_tag_gap_and_metadata_roundtrip() {
        // Verify tag 6 is skipped and tags 7..10 match SsoCloudSettingValue wire format.
        let resp = SsoCloudConfigurationResponse {
            sso_service_provider_id: 10,
            sso_sp_configuration_id: 20,
            enterprise_id: 30,
            name: "Default".to_string(),
            protocol: "SAML2".to_string(),
            last_modified: "2026-11-16T20:00:00Z".to_string(),
            sso_cloud_setting_value: vec![SsoCloudSettingValue {
                setting_id: 99,
                setting_name: "sso_sp_domain".to_string(),
                label: "Enterprise Domain".to_string(),
                value: "acme.example.com".to_string(),
                value_type: DataType::String as i32,
                last_modified: "2026-11-16".to_string(),
                is_from_file: false,
                is_editable: true,
                is_required: true,
            }],
            is_shared: true,
            shared_configs: vec![SsoSharedConfigItem {
                sso_sp_configuration_id: 20,
                sso_service_provider_id: 10,
                sso_node_id: 9001,
            }],
        };

        let bytes = resp.encode_to_vec();
        let sdk_resp =
            keeper_api::proto::sso_cloud::SsoCloudConfigurationResponse::decode(bytes.as_slice())
                .unwrap();
        assert_eq!(sdk_resp.sso_cloud_setting_value[0].last_modified, "2026-11-16");
        assert!(sdk_resp.sso_cloud_setting_value[0].is_editable);
        assert!(sdk_resp.sso_cloud_setting_value[0].is_required);

        let back = SsoCloudConfigurationResponse::decode(bytes.as_slice()).unwrap();
        assert_eq!(back, resp);

        let meta_rq = build_sso_idp_metadata_request(20, "idp-metadata.xml", b"<EntityDescriptor/>".to_vec());
        let meta_bytes = meta_rq.encode_to_vec();
        assert_eq!(
            SsoCloudIdpMetadataRequest::decode(meta_bytes.as_slice()).unwrap(),
            meta_rq
        );
    }

    #[test]
    fn test_saml_relay_state_and_migration_status_roundtrip() {
        let relay = SamlRelayState {
            message_session_uid: vec![0xAA; 16],
            username: "admin@acme.example.com".to_string(),
            embedded: false,
            json: true,
            dest_id: 2,
            key_id: 7,
            supported_language: SupportedLanguage::German as i32,
            checksum: 0x1234_5678_9ABC_DEF0,
            is_generated_uid: true,
            device_id: 777,
            detached: true,
        };
        let encoded = relay.encode_to_vec();
        assert_eq!(SamlRelayState::decode(encoded.as_slice()).unwrap(), relay);

        let mig = SsoCloudMigrationStatusResponse {
            success: true,
            message: String::new(),
            node_id: 1001,
            sso_connect_id: 2001,
            sso_connect_name: "Legacy On-Prem".to_string(),
            sso_connect_cloud_id: 3001,
            sso_connect_cloud_name: "Cloud SAML".to_string(),
            total_users_count: 25,
            users_migrated_count: 20,
            migrated_users: vec![SsoCloudMigrationUserInfo {
                user_id: 1,
                email: "alice@acme.example.com".to_string(),
                full_name: "Alice Admin".to_string(),
                is_migrated: true,
            }],
            unmigrated_users: Vec::new(),
        };
        let mig_bytes = mig.encode_to_vec();
        assert_eq!(
            SsoCloudMigrationStatusResponse::decode(mig_bytes.as_slice()).unwrap(),
            mig
        );
    }
}
