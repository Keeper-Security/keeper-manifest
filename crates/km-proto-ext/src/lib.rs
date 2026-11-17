//! Extended Keeper protobuf wire definitions (`automator.proto`, `pedm.proto`, `ssocloud.proto`)
//! and pure-Rust cryptographic helpers for Automator 2-step enterprise key exchange and PEDM.

use keeper_sdk as _;

use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use sha2::{Digest, Sha256};

pub mod automator;
pub mod pedm;
pub mod ssocloud;

/// Unified error type for `km-proto-ext` protobuf encoding/decoding and cryptographic workflows.
#[derive(Debug, thiserror::Error)]
pub enum ProtoExtError {
    #[error("protobuf decode error: {0}")]
    ProtobufDecode(#[from] prost::DecodeError),

    #[error("protobuf encode error: {0}")]
    ProtobufEncode(#[from] prost::EncodeError),

    #[error("base64 decode error: {0}")]
    Base64Decode(#[from] base64::DecodeError),

    #[error("hex decode error: {0}")]
    HexDecode(#[from] hex::FromHexError),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Keeper crypto error: {0}")]
    KeeperCrypto(#[from] keeper_core::errors::CryptoError),

    #[error("invalid cryptographic key: {0}")]
    InvalidKey(String),

    #[error("invalid ciphertext layout: {0}")]
    InvalidCiphertext(String),

    #[error("encryption failed: {0}")]
    EncryptionFailed(String),

    #[error("decryption failed: {0}")]
    DecryptionFailed(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

/// Encode raw bytes as unpadded URL-safe Base64 (Keeper's canonical UID and key string format).
pub fn encode_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decode a Keeper Base64 / Base64url string (accepting unpadded or `=`-padded URL-safe or standard Base64).
pub fn decode_base64url(encoded: &str) -> Result<Vec<u8>, ProtoExtError> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let stripped = trimmed.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(stripped)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD_NO_PAD.decode(stripped))
        .or_else(|_| STANDARD.decode(trimmed))
        .map_err(ProtoExtError::from)
}

/// Compute lowercase hex-encoded SHA-256 digest of `data` (useful for certificate/key fingerprints).
pub fn sha256_hex_fingerprint(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

/// Decode a hex string into raw bytes.
pub fn decode_hex(encoded: &str) -> Result<Vec<u8>, ProtoExtError> {
    Ok(hex::decode(encoded.trim())?)
}

/// Generate a Keeper-safe 16-byte UID (masking leading `0xF8..=0xFF` bytes so Base64url never begins with `-` or `_`).
pub fn generate_keeper_uid_bytes() -> [u8; 16] {
    keeper_core::entities::Uid::generate().0
}

/// Generate a Keeper-safe 22-char Base64url UID string.
pub fn generate_keeper_uid() -> String {
    encode_base64url(&generate_keeper_uid_bytes())
}

/// Generate a cryptographically random 32-byte AES-256 key.
pub fn generate_keeper_aes_key() -> [u8; 32] {
    keeper_crypto::generate_aes_key()
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[test]
    fn base64url_and_hex_helpers_roundtrip() {
        let uid = generate_keeper_uid_bytes();
        let b64 = encode_base64url(&uid);
        assert_eq!(b64.len(), 22);
        assert!(!b64.starts_with('-') && !b64.starts_with('_'));

        let padded = format!("{b64}==");
        assert_eq!(decode_base64url(&b64).expect("unpadded"), uid);
        assert_eq!(decode_base64url(&padded).expect("padded"), uid);

        let fp = sha256_hex_fingerprint(&uid);
        assert_eq!(fp.len(), 64);
        assert_eq!(decode_hex(&fp).expect("decode hex").len(), 32);
    }

    #[test]
    fn persisted_protobuf_envelope_roundtrip_in_tempdir() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let file_path = dir.path().join("automator_setup.pb");

        let aes_key = generate_keeper_aes_key();
        let (_, pub_key) = automator::generate_p256_keypair();
        let req = automator::build_automator_step2_setup_request(
            1024,
            &pub_key,
            &aes_key,
            None,
            None,
            &[automator::SkillType::DeviceApproval],
        )
        .expect("build step2");

        std::fs::write(&file_path, req.encode_to_vec()).expect("write pb");
        let disk_bytes = std::fs::read(&file_path).expect("read pb");
        let decoded =
            automator::AdminSetupAutomatorRequest::decode(disk_bytes.as_slice()).expect("decode");
        assert_eq!(decoded, req);
    }
}
