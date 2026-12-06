//! Authentication keys (`dbauth1…`), pairing payloads, and canonical request
//! signing for Shuvbolt mobile sync.
//!
//! Shared wire format between Rust (`deadbolt-cli`) and Swift (`ios/Shared/SyncAuth.swift`):
//!
//! - `dbauth1…`: `"dbauth1" || base32_lower_nopad(ed25519_pub32 || SHA256("shuvbolt/v1 mobile auth\0" || pub32)[0..4])`
//!   (36 bytes -> 58 base32 chars -> 65 chars total).
//! - Phone pairing token (iOS -> desktop): `shuvbolt-phone:v1:<dbphone1…>:<dbauth1…>`
//! - Sync server payload (desktop -> iOS): `shuvbolt-sync:v1:<base64url_nopad(utf8_json)>`
//!   where JSON is `{"v":1,"name":"<host>","url":"https://..."}`.
//! - Signed HTTP request string (authority-bound via `X-Shuvbolt-Host`):
//!   `"shuvbolt/v1 mobile-sync\n" + AUTHORITY + "\n" + METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + NONCE + "\n"`

use anyhow::{Context, Result, bail};
use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD};
use deadbolt_viewer::{parse_phone_key, phone_key_text};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::validate_mobile_sync_url;

pub const AUTH_KEY_PREFIX: &str = "dbauth1";
const AUTH_CHECKSUM_DOMAIN: &[u8] = b"shuvbolt/v1 mobile auth\0";
const AUTH_CHECKSUM_LEN: usize = 4;
const AUTH_BODY_LEN: usize = 58;
const REQUEST_DOMAIN: &str = "shuvbolt/v1 mobile-sync";
pub const PHONE_TOKEN_PREFIX: &str = "shuvbolt-phone:v1:";
pub const SYNC_PAYLOAD_PREFIX: &str = "shuvbolt-sync:v1:";
pub const NONCE_HEX_LEN: usize = 32;

/// Desktop-to-iOS sync setup payload encoded in `shuvbolt-sync:v1:…`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPayload {
    pub v: u32,
    pub name: String,
    pub url: String,
}

fn auth_checksum(pub32: &[u8; 32]) -> [u8; AUTH_CHECKSUM_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(AUTH_CHECKSUM_DOMAIN);
    hasher.update(pub32);
    let digest = hasher.finalize();
    let mut out = [0u8; AUTH_CHECKSUM_LEN];
    out.copy_from_slice(&digest[..AUTH_CHECKSUM_LEN]);
    out
}

/// Encodes an Ed25519 public key into canonical `dbauth1…` text (65 chars).
pub fn encode_auth_key(pub32: &[u8; 32]) -> String {
    let mut raw = [0u8; 32 + AUTH_CHECKSUM_LEN];
    raw[..32].copy_from_slice(pub32);
    raw[32..].copy_from_slice(&auth_checksum(pub32));
    format!(
        "{AUTH_KEY_PREFIX}{}",
        BASE32_NOPAD.encode(&raw).to_ascii_lowercase()
    )
}

/// Parses and validates a `dbauth1…` key, returning the Ed25519 verifying key
/// and its canonical lowercase `dbauth1…` representation.
pub fn parse_auth_key(text: &str) -> Result<(VerifyingKey, String)> {
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_lowercase();
    let Some(body) = cleaned.strip_prefix(AUTH_KEY_PREFIX) else {
        bail!("an auth key starts with {AUTH_KEY_PREFIX}");
    };
    if body.len() != AUTH_BODY_LEN {
        bail!("an auth key is {AUTH_BODY_LEN} characters after {AUTH_KEY_PREFIX}");
    }
    let raw = BASE32_NOPAD
        .decode(body.to_ascii_uppercase().as_bytes())
        .map_err(|_| anyhow::anyhow!("an auth key is base32"))?;
    let Some((key, check)) = raw
        .split_first_chunk::<32>()
        .filter(|(_, check)| check.len() == AUTH_CHECKSUM_LEN)
    else {
        bail!("an auth key is 36 bytes");
    };
    if auth_checksum(key) != *check {
        bail!("the auth key has a typo");
    }
    let verifying = VerifyingKey::from_bytes(key).context("invalid Ed25519 auth key")?;
    Ok((verifying, encode_auth_key(key)))
}

/// Parses `shuvbolt-phone:v1:<dbphone1…>:<dbauth1…>` into canonical
/// `(phone_key, auth_key)`.
pub fn parse_phone_pairing_token(token: &str) -> Result<(String, String)> {
    let trimmed = token.trim();
    let Some(rest) = trimmed.strip_prefix(PHONE_TOKEN_PREFIX) else {
        bail!("a phone pairing token starts with {PHONE_TOKEN_PREFIX}");
    };
    let mut parts = rest.split(':');
    let (Some(raw_phone), Some(raw_auth), None) = (parts.next(), parts.next(), parts.next()) else {
        bail!("expected {PHONE_TOKEN_PREFIX}<dbphone1…>:<dbauth1…>");
    };
    let phone = parse_phone_key(raw_phone).context("reading phone encryption key")?;
    let (_, auth_text) = parse_auth_key(raw_auth).context("reading phone auth key")?;
    Ok((phone_key_text(&phone), auth_text))
}

/// Encodes `shuvbolt-sync:v1:<base64url_nopad(json)>` for QR/copy setup on iOS.
pub fn encode_sync_payload(name: &str, url: &str) -> Result<String> {
    let url = validate_mobile_sync_url(url)?;
    let trimmed = name.trim();
    let display_name = if trimmed.is_empty() {
        url::Url::parse(&url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_else(|| "shuvbolt".to_owned())
    } else {
        trimmed.to_owned()
    };
    let payload = SyncPayload {
        v: 1,
        name: display_name,
        url,
    };
    let json = serde_json::to_vec(&payload).context("encoding sync payload")?;
    Ok(format!(
        "{SYNC_PAYLOAD_PREFIX}{}",
        BASE64URL_NOPAD.encode(&json)
    ))
}

/// Decodes and validates `shuvbolt-sync:v1:<base64url_nopad(json)>`.
#[cfg(test)]
pub fn decode_sync_payload(text: &str) -> Result<SyncPayload> {
    let trimmed = text.trim();
    let Some(encoded) = trimmed.strip_prefix(SYNC_PAYLOAD_PREFIX) else {
        bail!("a sync payload starts with {SYNC_PAYLOAD_PREFIX}");
    };
    let bytes = BASE64URL_NOPAD
        .decode(encoded.as_bytes())
        .map_err(|_| anyhow::anyhow!("invalid base64url in sync payload"))?;
    let mut payload: SyncPayload =
        serde_json::from_slice(&bytes).context("invalid JSON in sync payload")?;
    if payload.v != 1 {
        bail!("unsupported sync payload version {}", payload.v);
    }
    payload.url = validate_mobile_sync_url(&payload.url)?;
    Ok(payload)
}

/// Extracts the normalized lowercase `host` or `host:port` authority from an
/// `https://` URL, omitting default port `:443`.
pub fn authority_from_https_url(raw_url: &str) -> Option<String> {
    let parsed = url::Url::parse(raw_url.trim()).ok()?;
    if parsed.scheme() != "https" {
        return None;
    }
    let host = parsed.host_str().filter(|h| !h.is_empty())?;
    let authority = match parsed.port() {
        Some(port) if port != 443 => format!("{host}:{port}"),
        _ => host.to_owned(),
    };
    Some(authority.to_ascii_lowercase())
}

/// Returns true iff `authority` is a strictly normalized lowercase `host` or
/// `host:port` (omitting default `:443`, with no whitespace, scheme, path,
/// userinfo, query, or fragment).
pub fn is_valid_authority(authority: &str) -> bool {
    if authority.is_empty()
        || !authority.is_ascii()
        || authority.bytes().any(|b| {
            b.is_ascii_whitespace()
                || b.is_ascii_uppercase()
                || b.is_ascii_control()
                || matches!(b, b'/' | b'?' | b'#' | b'@')
        })
        || authority.ends_with(":443")
    {
        return false;
    }
    let Ok(parsed) = url::Url::parse(&format!("https://{authority}")) else {
        return false;
    };
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return false;
    }
    let Some(host) = parsed.host_str().filter(|h| !h.is_empty()) else {
        return false;
    };
    let normalized = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    authority == normalized
}

/// Returns true iff `nonce` is 32 lowercase hexadecimal characters (16 random bytes).
pub fn is_valid_nonce(nonce: &str) -> bool {
    nonce.len() == NONCE_HEX_LEN
        && nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Builds the canonical byte string signed by the phone's Ed25519 `dbauth1` key.
pub fn canonical_request(
    authority: &str,
    method: &str,
    path: &str,
    timestamp: u64,
    nonce: &str,
) -> String {
    format!("{REQUEST_DOMAIN}\n{authority}\n{method}\n{path}\n{timestamp}\n{nonce}\n")
}

/// Strictly verifies a base64url-unpadded Ed25519 signature over the canonical
/// authority-bound request message.
pub fn verify_request_signature(
    key: &VerifyingKey,
    authority: &str,
    method: &str,
    path: &str,
    timestamp: u64,
    nonce: &str,
    signature_b64url: &str,
) -> bool {
    let Ok(bytes) = BASE64URL_NOPAD.decode(signature_b64url.as_bytes()) else {
        return false;
    };
    let Ok(raw) = <[u8; 64]>::try_from(bytes.as_slice()) else {
        return false;
    };
    let sig = Signature::from_bytes(&raw);
    let msg = canonical_request(authority, method, path, timestamp, nonce);
    key.verify_strict(msg.as_bytes(), &sig).is_ok()
}

#[cfg(test)]
pub fn sign_request(
    signing_key: &ed25519_dalek::SigningKey,
    authority: &str,
    method: &str,
    path: &str,
    timestamp: u64,
    nonce: &str,
) -> String {
    use ed25519_dalek::Signer;
    let msg = canonical_request(authority, method, path, timestamp, nonce);
    let sig = signing_key.sign(msg.as_bytes());
    BASE64URL_NOPAD.encode(&sig.to_bytes())
}

#[cfg(test)]
mod tests {
    use deadbolt_core::v2::KemSecret;
    use ed25519_dalek::SigningKey;

    use super::*;

    /// Shared deterministic test vector verified identically in Swift
    /// (`ios/Tests/DeadboltTests.swift`).
    #[test]
    fn dbauth1_encoding_and_signature_match_shared_vector() {
        const EXPECTED_AUTH: &str =
            "dbauth1efjprum3peosirjsilqv6lvlns3476t3njpngaexsyhangeb3mjeeim65m";
        const SHARED_AUTHORITY: &str = "shuvdev.tail1234.ts.net:10019";
        const EXPECTED_SIG: &str = "oUYB4kduqqco9z7kpSNOpgxMI00fCjnS6lCAHVRhyLNly9r4EhLDZHU7nOnCiovf2OAAiKib_1KvzRMuv2jQBA";

        let signing = SigningKey::from_bytes(&[0x42u8; 32]);
        let pub_bytes = signing.verifying_key().to_bytes();
        let encoded = encode_auth_key(&pub_bytes);
        assert_eq!(encoded.len(), 65);
        assert_eq!(encoded, EXPECTED_AUTH);

        let (parsed_key, canonical) = parse_auth_key(&encoded).unwrap();
        assert_eq!(parsed_key.to_bytes(), pub_bytes);
        assert_eq!(canonical, encoded);

        // Case/whitespace/dash insensitive parsing.
        let formatted = format!("  {}  ", encoded.to_ascii_uppercase());
        let (parsed_upper, canonical_upper) = parse_auth_key(&formatted).unwrap();
        assert_eq!(parsed_upper.to_bytes(), pub_bytes);
        assert_eq!(canonical_upper, encoded);

        // Single-character tamper fails checksum.
        let mut bad = encoded.clone().into_bytes();
        bad[10] = if bad[10] == b'a' { b'b' } else { b'a' };
        assert!(parse_auth_key(&String::from_utf8(bad).unwrap()).is_err());

        // Authority validation & URL extraction.
        assert!(is_valid_authority(SHARED_AUTHORITY));
        assert!(is_valid_authority("shuvdev.tail1234.ts.net"));
        assert!(!is_valid_authority("shuvdev.tail1234.ts.net:443"));
        assert!(!is_valid_authority("SHUVDEV.tail1234.ts.net"));
        assert!(!is_valid_authority("https://shuvdev.tail1234.ts.net"));
        assert!(!is_valid_authority("user@shuvdev.tail1234.ts.net"));
        assert!(!is_valid_authority("shuvdev.tail1234.ts.net/path"));
        assert_eq!(
            authority_from_https_url("https://SHUVDEV.tail1234.ts.net:443/sync").as_deref(),
            Some("shuvdev.tail1234.ts.net")
        );
        assert_eq!(
            authority_from_https_url("https://shuvdev.tail1234.ts.net:10019/").as_deref(),
            Some(SHARED_AUTHORITY)
        );

        // Request signing + strict verification.
        let nonce = "0123456789abcdef0123456789abcdef";
        assert!(is_valid_nonce(nonce));
        assert!(!is_valid_nonce("0123456789ABCDEF0123456789ABCDEF"));
        assert!(!is_valid_nonce("short"));

        let sig = sign_request(
            &signing,
            SHARED_AUTHORITY,
            "GET",
            "/v1/vaults",
            1_700_000_000,
            nonce,
        );
        assert_eq!(sig, EXPECTED_SIG);
        assert!(verify_request_signature(
            &parsed_key,
            SHARED_AUTHORITY,
            "GET",
            "/v1/vaults",
            1_700_000_000,
            nonce,
            &sig,
        ));
        // Reject wrong authority, timestamp, path, or method.
        assert!(!verify_request_signature(
            &parsed_key,
            "shuvbot.tail1234.ts.net:10019",
            "GET",
            "/v1/vaults",
            1_700_000_000,
            nonce,
            &sig,
        ));
        assert!(!verify_request_signature(
            &parsed_key,
            SHARED_AUTHORITY,
            "GET",
            "/v1/vaults",
            1_700_000_001,
            nonce,
            &sig,
        ));
        assert!(!verify_request_signature(
            &parsed_key,
            SHARED_AUTHORITY,
            "GET",
            "/v1/vaults/other",
            1_700_000_000,
            nonce,
            &sig,
        ));
        assert!(!verify_request_signature(
            &parsed_key,
            SHARED_AUTHORITY,
            "POST",
            "/v1/vaults",
            1_700_000_000,
            nonce,
            &sig,
        ));
    }

    #[test]
    fn pairing_token_and_sync_payload_round_trip() {
        let phone = KemSecret::from_bytes(&[7u8; 32]);
        let phone_text = phone_key_text(&phone.public_key());
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let auth_text = encode_auth_key(&signing.verifying_key().to_bytes());

        let token = format!("shuvbolt-phone:v1:{phone_text}:{auth_text}");
        let (got_phone, got_auth) = parse_phone_pairing_token(&token).unwrap();
        assert_eq!(got_phone, phone_text);
        assert_eq!(got_auth, auth_text);
        assert!(parse_phone_pairing_token("wrong:prefix").is_err());
        assert!(parse_phone_pairing_token(&format!("shuvbolt-phone:v1:{phone_text}")).is_err());

        let sync = encode_sync_payload("shuvdev", "https://shuvdev.tail1234.ts.net/").unwrap();
        assert!(sync.starts_with("shuvbolt-sync:v1:"));
        let decoded = decode_sync_payload(&sync).unwrap();
        assert_eq!(decoded.v, 1);
        assert_eq!(decoded.name, "shuvdev");
        assert_eq!(decoded.url, "https://shuvdev.tail1234.ts.net");
        assert!(encode_sync_payload("shuvdev", "http://shuvdev.tail1234.ts.net").is_err());
    }
}
