//! Zero-knowledge `[12B IV][AES-256-GCM]` encryption and bounded gzip codec for shared sessions.
//!
//! [`ShareKey`] is zeroized on drop and redacted in [`fmt::Debug`] (`CS-54`).
//! [`ShareCipher`] seals compressed snapshots into `[12B IV][ciphertext+tag]` with a fresh
//! 96-bit CSPRNG IV on every call and enforces hard decompression bounds (`CS-37`) when
//! opening untrusted share blobs.

use std::{
    fmt,
    io::{Read, Write},
};

use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CollabError;

/// Share encryption key length in bytes (`256` bits).
pub const SHARE_KEY_BYTES: usize = 32;

/// Share AES-256-GCM initialization vector length in bytes (`96` bits).
pub const SHARE_IV_BYTES: usize = 12;

/// Share AES-256-GCM authentication tag length in bytes (`128` bits).
pub const SHARE_TAG_BYTES: usize = 16;

/// Fixed sealed framing overhead: `12B IV + 16B GCM tag = 28 bytes`.
pub const SHARE_SEAL_OVERHEAD_BYTES: usize = SHARE_IV_BYTES + SHARE_TAG_BYTES;

/// Hard maximum sealed share blob size accepted for opening (`5 MiB`, `CS-37`).
pub const MAX_SEALED_SHARE_BYTES: usize = 5 * 1024 * 1024;

/// Default maximum decompressed share payload allowed during gunzip (`32 MiB`, `CS-37`).
pub const DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES: usize = 32 * 1024 * 1024;

/// 256-bit zero-knowledge share decryption key, zeroized on drop and redacted in [`fmt::Debug`].
///
/// Lives exclusively in client memory and the URL `#fragment` (`CS-54`, `R19`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ShareKey {
    bytes: [u8; SHARE_KEY_BYTES],
}

impl ShareKey {
    /// Generate a fresh cryptographically random 256-bit key.
    pub fn generate() -> Result<Self, CollabError> {
        let mut bytes = [0_u8; SHARE_KEY_BYTES];
        getrandom::fill(&mut bytes)
            .map_err(|err| CollabError::CryptoFailed(format!("CSPRNG share key failed: {err}")))?;
        Ok(Self { bytes })
    }

    /// Construct from an exact 32-byte key array.
    pub const fn from_bytes(bytes: [u8; SHARE_KEY_BYTES]) -> Self {
        Self { bytes }
    }

    /// Construct from a slice, failing closed unless length is [`SHARE_KEY_BYTES`].
    pub fn from_slice(slice: &[u8]) -> Result<Self, CollabError> {
        let bytes: [u8; SHARE_KEY_BYTES] = slice.try_into().map_err(|_| {
            CollabError::CryptoFailed(format!(
                "share key must be exactly {SHARE_KEY_BYTES} bytes, got {}",
                slice.len()
            ))
        })?;
        Ok(Self { bytes })
    }

    /// Decode an unpadded base64url fragment key.
    pub fn from_base64url(encoded: &str) -> Result<Self, CollabError> {
        if encoded.is_empty()
            || !encoded
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Err(CollabError::InvalidLink(
                "share fragment key is not valid base64url".to_owned(),
            ));
        }
        let mut decoded = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| CollabError::InvalidLink("malformed base64url share key".to_owned()))?;
        let key = Self::from_slice(&decoded);
        decoded.zeroize();
        key
    }

    /// Encode as unpadded base64url wrapped in [`Zeroizing`].
    pub fn to_base64url(&self) -> Zeroizing<String> {
        Zeroizing::new(URL_SAFE_NO_PAD.encode(self.bytes))
    }

    /// Borrow raw key bytes for AES-256-GCM sealing/opening.
    pub const fn as_bytes(&self) -> &[u8; SHARE_KEY_BYTES] {
        &self.bytes
    }
}

impl fmt::Debug for ShareKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ShareKey([REDACTED])")
    }
}

impl PartialEq for ShareKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.bytes.ct_eq(&other.bytes))
    }
}

impl Eq for ShareKey {}

/// `[12B IV][AES-256-GCM]` cipher for encrypted zero-knowledge session shares.
#[derive(Clone)]
pub struct ShareCipher {
    key: ShareKey,
}

impl fmt::Debug for ShareCipher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ShareCipher")
            .field("key", &self.key)
            .finish()
    }
}

impl ShareCipher {
    /// Construct a cipher bound to `key`.
    pub const fn new(key: ShareKey) -> Self {
        Self { key }
    }

    /// Borrow the underlying [`ShareKey`].
    pub const fn key(&self) -> &ShareKey {
        &self.key
    }

    /// Encrypt raw `plaintext` into `[12B IV][AES-256-GCM(plaintext)]` using a fresh random IV.
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, CollabError> {
        let mut iv = [0_u8; SHARE_IV_BYTES];
        getrandom::fill(&mut iv)
            .map_err(|err| CollabError::CryptoFailed(format!("CSPRNG share IV failed: {err}")))?;

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(self.key.as_bytes()));
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&iv), plaintext)
            .map_err(|_| {
                CollabError::CryptoFailed("share AES-256-GCM encryption failed".to_owned())
            })?;

        let total = SHARE_IV_BYTES
            .checked_add(ciphertext.len())
            .ok_or_else(|| {
                CollabError::CryptoFailed("sealed share length overflowed".to_owned())
            })?;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypt `[12B IV][AES-256-GCM(plaintext)]`, verifying hard size bounds and GCM auth tag.
    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, CollabError> {
        if sealed.len() > MAX_SEALED_SHARE_BYTES {
            return Err(CollabError::ShareBudgetExceeded {
                sealed_bytes: sealed.len(),
                budget_bytes: MAX_SEALED_SHARE_BYTES,
            });
        }
        if sealed.len() < SHARE_SEAL_OVERHEAD_BYTES {
            return Err(CollabError::CryptoFailed(format!(
                "sealed share truncated: {} bytes < minimum {SHARE_SEAL_OVERHEAD_BYTES} bytes",
                sealed.len()
            )));
        }
        let iv = sealed
            .get(..SHARE_IV_BYTES)
            .ok_or_else(|| CollabError::CryptoFailed("missing share IV".to_owned()))?;
        let ciphertext = sealed
            .get(SHARE_IV_BYTES..)
            .ok_or_else(|| CollabError::CryptoFailed("missing share ciphertext".to_owned()))?;

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(self.key.as_bytes()));
        cipher
            .decrypt(Nonce::from_slice(iv), ciphertext)
            .map_err(|_| {
                CollabError::CryptoFailed("share AES-256-GCM authentication failed".to_owned())
            })
    }

    /// Gzip-compress `plaintext` and seal into `[12B IV][AES-256-GCM(gzip(plaintext))]`.
    pub fn seal_gzip(&self, plaintext: &[u8]) -> Result<Vec<u8>, CollabError> {
        let compressed = gzip_bytes(plaintext)?;
        self.seal(&compressed)
    }

    /// Decrypt and gunzip `[12B IV][AES-256-GCM(gzip(plaintext))]` enforcing a hard decompressed
    /// byte ceiling (`max_decompressed_bytes`) to prevent decompression bombs (`CS-37`).
    pub fn open_gzip(
        &self,
        sealed: &[u8],
        max_decompressed_bytes: usize,
    ) -> Result<Vec<u8>, CollabError> {
        let compressed = self.open(sealed)?;
        gunzip_bounded(&compressed, max_decompressed_bytes)
    }
}

/// Deterministically gzip-compress `input` with default compression level.
pub(crate) fn gzip_bytes(input: &[u8]) -> Result<Vec<u8>, CollabError> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(input)
        .map_err(|err| CollabError::Protocol(format!("gzip compression failed: {err}")))?;
    encoder
        .finish()
        .map_err(|err| CollabError::Protocol(format!("gzip finalize failed: {err}")))
}

/// Decompress gzip payload while reading at most `max_bytes + 1` bytes (`CS-37`).
pub(crate) fn gunzip_bounded(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>, CollabError> {
    let cap_u64 = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut decoder = GzDecoder::new(compressed).take(cap_u64);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|err| CollabError::Protocol(format!("gzip decompression failed: {err}")))?;
    if out.len() > max_bytes {
        return Err(CollabError::DecompressionLimitExceeded { max_bytes });
    }
    Ok(out)
}
