//! Validated room identifiers, 256-bit AES-GCM keys, and 128-bit constant-time write tokens.
//!
//! All secret material implements [`Zeroize`] / [`ZeroizeOnDrop`] and redacts [`fmt::Debug`]
//! (`CS-54`).

use std::fmt;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CollabError;

/// Room identifier byte length when randomly minted (`128` bits -> 22 base64url chars).
pub const ROOM_ID_BYTES: usize = 16;

/// Symmetric room / session key length in bytes (`256` bits for AES-256-GCM).
pub const ROOM_KEY_BYTES: usize = 32;

/// Control-link write token length in bytes (`128` bits).
pub const WRITE_TOKEN_BYTES: usize = 16;

/// Validated opaque collab room identifier (`[A-Za-z0-9_-]{10,64}`, `CS-27`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CollabRoomId(String);

impl CollabRoomId {
    /// Generate a fresh random 128-bit room identifier encoded as unpadded base64url.
    pub fn generate() -> Result<Self, CollabError> {
        let mut raw = [0_u8; ROOM_ID_BYTES];
        getrandom::fill(&mut raw)
            .map_err(|err| CollabError::CryptoFailed(format!("CSPRNG room id failed: {err}")))?;
        Ok(Self(URL_SAFE_NO_PAD.encode(raw)))
    }

    /// Parse and validate an existing room identifier.
    pub fn parse(raw: &str) -> Result<Self, CollabError> {
        if raw.len() < 10 || raw.len() > 64 {
            return Err(CollabError::InvalidArgument(
                "collab room id must be 10..=64 base64url characters".to_owned(),
            ));
        }
        if !raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Err(CollabError::InvalidArgument(
                "collab room id contains forbidden characters".to_owned(),
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the validated room identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CollabRoomId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// 256-bit AES-GCM key zeroized on drop with redacted [`fmt::Debug`] (`CS-54`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CollabRoomKey {
    bytes: [u8; ROOM_KEY_BYTES],
}

impl CollabRoomKey {
    /// Generate a fresh cryptographically random 256-bit key.
    pub fn generate() -> Result<Self, CollabError> {
        let mut bytes = [0_u8; ROOM_KEY_BYTES];
        getrandom::fill(&mut bytes)
            .map_err(|err| CollabError::CryptoFailed(format!("CSPRNG room key failed: {err}")))?;
        Ok(Self { bytes })
    }

    /// Construct from an exact 32-byte array.
    pub const fn from_bytes(bytes: [u8; ROOM_KEY_BYTES]) -> Self {
        Self { bytes }
    }

    /// Construct from a byte slice, failing closed if the length is not [`ROOM_KEY_BYTES`].
    pub fn from_slice(slice: &[u8]) -> Result<Self, CollabError> {
        let bytes: [u8; ROOM_KEY_BYTES] = slice.try_into().map_err(|_| {
            CollabError::CryptoFailed(format!(
                "room key must be exactly {ROOM_KEY_BYTES} bytes, got {}",
                slice.len()
            ))
        })?;
        Ok(Self { bytes })
    }

    /// Decode from unpadded base64url text.
    pub fn from_base64url(encoded: &str) -> Result<Self, CollabError> {
        let mut decoded = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| CollabError::InvalidLink("malformed base64url room key".to_owned()))?;
        let key = Self::from_slice(&decoded);
        decoded.zeroize();
        key
    }

    /// Encode as unpadded base64url wrapped in [`Zeroizing`].
    pub fn to_base64url(&self) -> Zeroizing<String> {
        Zeroizing::new(URL_SAFE_NO_PAD.encode(self.bytes))
    }

    /// Borrow the raw key bytes for cryptographic operations.
    pub const fn as_bytes(&self) -> &[u8; ROOM_KEY_BYTES] {
        &self.bytes
    }
}

impl fmt::Debug for CollabRoomKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CollabRoomKey([REDACTED])")
    }
}

impl PartialEq for CollabRoomKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.bytes.ct_eq(&other.bytes))
    }
}

impl Eq for CollabRoomKey {}

/// 128-bit write capability token proving [`crate::collab::CollabRole::Control`] possession.
///
/// Zeroized on drop, redacted in [`fmt::Debug`], and compared strictly in constant time.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CollabWriteToken {
    bytes: [u8; WRITE_TOKEN_BYTES],
}

impl CollabWriteToken {
    /// Generate a fresh cryptographically random 128-bit write token.
    pub fn generate() -> Result<Self, CollabError> {
        let mut bytes = [0_u8; WRITE_TOKEN_BYTES];
        getrandom::fill(&mut bytes).map_err(|err| {
            CollabError::CryptoFailed(format!("CSPRNG write token failed: {err}"))
        })?;
        Ok(Self { bytes })
    }

    /// Construct from an exact 16-byte array.
    pub const fn from_bytes(bytes: [u8; WRITE_TOKEN_BYTES]) -> Self {
        Self { bytes }
    }

    /// Construct from a byte slice, failing closed unless length equals [`WRITE_TOKEN_BYTES`].
    pub fn from_slice(slice: &[u8]) -> Result<Self, CollabError> {
        let bytes: [u8; WRITE_TOKEN_BYTES] = slice.try_into().map_err(|_| {
            CollabError::CryptoFailed(format!(
                "write token must be exactly {WRITE_TOKEN_BYTES} bytes, got {}",
                slice.len()
            ))
        })?;
        Ok(Self { bytes })
    }

    /// Decode from unpadded base64url text.
    pub fn from_base64url(encoded: &str) -> Result<Self, CollabError> {
        let mut decoded = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| CollabError::InvalidLink("malformed base64url write token".to_owned()))?;
        let token = Self::from_slice(&decoded);
        decoded.zeroize();
        token
    }

    /// Encode as unpadded base64url wrapped in [`Zeroizing`].
    pub fn to_base64url(&self) -> Zeroizing<String> {
        Zeroizing::new(URL_SAFE_NO_PAD.encode(self.bytes))
    }

    /// Borrow the raw bytes.
    pub const fn as_bytes(&self) -> &[u8; WRITE_TOKEN_BYTES] {
        &self.bytes
    }

    /// Constant-time comparison against another token.
    pub fn ct_eq_token(&self, other: &Self) -> bool {
        bool::from(self.bytes.ct_eq(&other.bytes))
    }
}

impl fmt::Debug for CollabWriteToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CollabWriteToken([REDACTED])")
    }
}

impl PartialEq for CollabWriteToken {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq_token(other)
    }
}

impl Eq for CollabWriteToken {}
