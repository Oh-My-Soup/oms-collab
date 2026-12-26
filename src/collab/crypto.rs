//! Authenticated encryption for collaborative session envelopes (`AES-256-GCM`).
//!
//! - [`CollabRoomKey`] holds a 256-bit symmetric room key, zeroized on drop and redacted in
//!   [`fmt::Debug`] (`CS-54`).
//! - [`CollabWriteToken`] holds a 128-bit control capability token compared strictly in
//!   constant time via [`subtle::ConstantTimeEq`], zeroized on drop and redacted in `Debug`.
//! - [`CollabEnvelopeCipher`] encrypts every frame with a fresh 96-bit CSPRNG nonce and
//!   length-prefixed AAD binding `(room_id, seq, sender_peer_id)`, preventing cross-room,
//!   cross-sender, and sequence-tampering attacks as well as replay attacks when used with
//!   [`CollabEnvelopeCipher::open_ordered`].

use std::{collections::BTreeMap, fmt};

use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CollabError;

/// Room identifier byte length when randomly minted (`128` bits -> 22 base64url chars).
pub const ROOM_ID_BYTES: usize = 16;

/// Symmetric room key length in bytes (`256` bits for AES-256-GCM).
pub const ROOM_KEY_BYTES: usize = 32;

/// Control-link write token length in bytes (`128` bits).
pub const WRITE_TOKEN_BYTES: usize = 16;

/// AES-256-GCM nonce length in bytes (`96` bits).
pub const ENVELOPE_NONCE_BYTES: usize = 12;

/// AES-256-GCM authentication tag length in bytes (`128` bits).
pub const ENVELOPE_TAG_BYTES: usize = 16;

/// Wire header length: `4B sender_peer_id + 8B seq + 12B nonce = 24 bytes`.
pub const SEALED_ENVELOPE_HEADER_BYTES: usize = 4 + 8 + ENVELOPE_NONCE_BYTES;

/// Hard upper bound on a single sealed wire envelope (`2 MiB`, `CS-37`).
pub const MAX_SEALED_ENVELOPE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum plaintext byte length accepted by [`CollabEnvelopeCipher`] (`CS-37`).
pub const MAX_ENVELOPE_PLAINTEXT_BYTES: usize =
    MAX_SEALED_ENVELOPE_BYTES - SEALED_ENVELOPE_HEADER_BYTES - ENVELOPE_TAG_BYTES;

/// Maximum distinct sender peer IDs tracked in the anti-replay window (`CS-37`).
pub const MAX_TRACKED_REPLAY_SENDERS: usize = 256;

/// Domain-separation prefix for canonical AAD encoding.
const AAD_DOMAIN_PREFIX: &[u8] = b"oms-collab-envelope-v1\0";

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

/// 256-bit AES-GCM room key zeroized on drop with redacted [`fmt::Debug`] (`CS-54`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CollabRoomKey {
    bytes: [u8; ROOM_KEY_BYTES],
}

impl CollabRoomKey {
    /// Generate a fresh cryptographically random 256-bit room key.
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

/// Authenticated Additional Data (AAD) bound cryptographically into every AES-256-GCM frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollabEnvelopeAad {
    /// Room identifier binding ciphertext strictly to this room.
    pub room_id: CollabRoomId,
    /// Strictly monotonic per-sender sequence number (`>= 1`).
    pub seq: u64,
    /// Relay-assigned sender peer ID (`0` for host, `1..=u32::MAX` for guests).
    pub sender_peer_id: u32,
}

impl CollabEnvelopeAad {
    /// Construct canonical AAD metadata.
    pub const fn new(room_id: CollabRoomId, seq: u64, sender_peer_id: u32) -> Self {
        Self {
            room_id,
            seq,
            sender_peer_id,
        }
    }

    /// Encode canonical length-prefixed AAD bytes so field boundaries are unambiguous.
    pub fn to_aad_bytes(&self) -> Result<Vec<u8>, CollabError> {
        let room_bytes = self.room_id.as_str().as_bytes();
        let room_len = u32::try_from(room_bytes.len()).map_err(|_| {
            CollabError::CryptoFailed("room id byte length overflowed u32".to_owned())
        })?;
        let total = AAD_DOMAIN_PREFIX
            .len()
            .checked_add(4)
            .and_then(|val| val.checked_add(room_bytes.len()))
            .and_then(|val| val.checked_add(8))
            .and_then(|val| val.checked_add(4))
            .ok_or_else(|| CollabError::CryptoFailed("AAD length overflowed".to_owned()))?;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(AAD_DOMAIN_PREFIX);
        out.extend_from_slice(&room_len.to_be_bytes());
        out.extend_from_slice(room_bytes);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.sender_peer_id.to_be_bytes());
        Ok(out)
    }
}

/// Sealed collab wire envelope pairing plaintext routing metadata (authenticated via AAD)
/// with the random 96-bit nonce and AES-256-GCM ciphertext+tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedCollabEnvelope {
    /// Sender peer ID (`0` = host, `1..` = guest). Bound in AAD.
    pub sender_peer_id: u32,
    /// Per-sender monotonic sequence number (`>= 1`). Bound in AAD.
    pub seq: u64,
    /// Fresh 96-bit AES-256-GCM nonce.
    pub nonce: [u8; ENVELOPE_NONCE_BYTES],
    /// Ciphertext plus trailing 16-byte GCM authentication tag.
    pub ciphertext: Vec<u8>,
}

impl SealedCollabEnvelope {
    /// Pack into `[4B sender_peer_id BE][8B seq BE][12B nonce][ciphertext+tag]`.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, CollabError> {
        let total = SEALED_ENVELOPE_HEADER_BYTES
            .checked_add(self.ciphertext.len())
            .ok_or(CollabError::FrameTooLarge {
                actual_bytes: usize::MAX,
                limit_bytes: MAX_SEALED_ENVELOPE_BYTES,
            })?;
        if total > MAX_SEALED_ENVELOPE_BYTES {
            return Err(CollabError::FrameTooLarge {
                actual_bytes: total,
                limit_bytes: MAX_SEALED_ENVELOPE_BYTES,
            });
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&self.sender_peer_id.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        Ok(out)
    }

    /// Unpack from binary wire bytes after checking hard size bounds before allocation (`CS-37`).
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self, CollabError> {
        if wire.len() > MAX_SEALED_ENVELOPE_BYTES {
            return Err(CollabError::FrameTooLarge {
                actual_bytes: wire.len(),
                limit_bytes: MAX_SEALED_ENVELOPE_BYTES,
            });
        }
        let min_len = SEALED_ENVELOPE_HEADER_BYTES
            .checked_add(ENVELOPE_TAG_BYTES)
            .ok_or_else(|| CollabError::Protocol("header size overflow".to_owned()))?;
        if wire.len() < min_len {
            return Err(CollabError::Protocol(format!(
                "sealed envelope truncated: {} bytes < minimum {min_len} bytes",
                wire.len()
            )));
        }
        let peer_bytes: [u8; 4] = wire
            .get(0..4)
            .ok_or_else(|| CollabError::Protocol("missing sender peer header".to_owned()))?
            .try_into()
            .map_err(|_| CollabError::Protocol("invalid sender peer header".to_owned()))?;
        let seq_bytes: [u8; 8] = wire
            .get(4..12)
            .ok_or_else(|| CollabError::Protocol("missing sequence header".to_owned()))?
            .try_into()
            .map_err(|_| CollabError::Protocol("invalid sequence header".to_owned()))?;
        let nonce: [u8; ENVELOPE_NONCE_BYTES] = wire
            .get(12..SEALED_ENVELOPE_HEADER_BYTES)
            .ok_or_else(|| CollabError::Protocol("missing nonce header".to_owned()))?
            .try_into()
            .map_err(|_| CollabError::Protocol("invalid nonce header".to_owned()))?;
        let ciphertext = wire
            .get(SEALED_ENVELOPE_HEADER_BYTES..)
            .ok_or_else(|| CollabError::Protocol("missing ciphertext payload".to_owned()))?
            .to_vec();
        Ok(Self {
            sender_peer_id: u32::from_be_bytes(peer_bytes),
            seq: u64::from_be_bytes(seq_bytes),
            nonce,
            ciphertext,
        })
    }
}

/// AES-256-GCM envelope cipher with fresh per-message CSPRNG nonces, canonical AAD binding
/// `(room_id, seq, sender_peer_id)`, and bounded per-sender anti-replay tracking.
#[derive(Clone)]
pub struct CollabEnvelopeCipher {
    key: CollabRoomKey,
    next_send_seq: u64,
    highest_recv_seq: BTreeMap<u32, u64>,
}

impl fmt::Debug for CollabEnvelopeCipher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollabEnvelopeCipher")
            .field("key", &self.key)
            .field("next_send_seq", &self.next_send_seq)
            .field("tracked_senders", &self.highest_recv_seq.len())
            .finish()
    }
}

impl CollabEnvelopeCipher {
    /// Create a new envelope cipher bound to `key`.
    pub const fn new(key: CollabRoomKey) -> Self {
        Self {
            key,
            next_send_seq: 1,
            highest_recv_seq: BTreeMap::new(),
        }
    }

    /// Next outbound sequence number that [`Self::seal_next`] will assign.
    pub const fn next_send_seq(&self) -> u64 {
        self.next_send_seq
    }

    /// Highest authenticated sequence number observed from `sender_peer_id`.
    pub fn highest_received_seq(&self, sender_peer_id: u32) -> Option<u64> {
        self.highest_recv_seq.get(&sender_peer_id).copied()
    }

    /// Seal `plaintext` with the next strictly monotonic sequence number and a fresh random nonce.
    pub fn seal_next(
        &mut self,
        room_id: &CollabRoomId,
        sender_peer_id: u32,
        plaintext: &[u8],
    ) -> Result<SealedCollabEnvelope, CollabError> {
        let seq = self.next_send_seq;
        let next = seq.checked_add(1).ok_or(CollabError::SequenceExhausted)?;
        let aad = CollabEnvelopeAad::new(room_id.clone(), seq, sender_peer_id);
        let sealed = self.seal_with_aad(&aad, plaintext)?;
        self.next_send_seq = next;
        Ok(sealed)
    }

    /// Seal `plaintext` using explicit [`CollabEnvelopeAad`] and a fresh CSPRNG 96-bit nonce.
    pub fn seal_with_aad(
        &self,
        aad: &CollabEnvelopeAad,
        plaintext: &[u8],
    ) -> Result<SealedCollabEnvelope, CollabError> {
        if aad.seq == 0 {
            return Err(CollabError::InvalidArgument(
                "envelope sequence number must be >= 1".to_owned(),
            ));
        }
        if plaintext.len() > MAX_ENVELOPE_PLAINTEXT_BYTES {
            return Err(CollabError::FrameTooLarge {
                actual_bytes: plaintext.len(),
                limit_bytes: MAX_ENVELOPE_PLAINTEXT_BYTES,
            });
        }

        let mut nonce_bytes = [0_u8; ENVELOPE_NONCE_BYTES];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|err| CollabError::CryptoFailed(format!("CSPRNG nonce failed: {err}")))?;

        let aad_bytes = aad.to_aad_bytes()?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(self.key.as_bytes()));
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad_bytes,
                },
            )
            .map_err(|_| CollabError::CryptoFailed("AES-256-GCM encryption failed".to_owned()))?;

        Ok(SealedCollabEnvelope {
            sender_peer_id: aad.sender_peer_id,
            seq: aad.seq,
            nonce: nonce_bytes,
            ciphertext,
        })
    }

    /// Verify and decrypt `envelope` against `expected_room_id` without mutating replay state.
    pub fn open(
        &self,
        envelope: &SealedCollabEnvelope,
        expected_room_id: &CollabRoomId,
    ) -> Result<Vec<u8>, CollabError> {
        if envelope.seq == 0 {
            return Err(CollabError::CryptoFailed(
                "envelope sequence number 0 is invalid".to_owned(),
            ));
        }
        if envelope.ciphertext.len() < ENVELOPE_TAG_BYTES {
            return Err(CollabError::CryptoFailed(
                "ciphertext shorter than AES-GCM tag".to_owned(),
            ));
        }
        let max_ct = MAX_SEALED_ENVELOPE_BYTES.saturating_sub(SEALED_ENVELOPE_HEADER_BYTES);
        if envelope.ciphertext.len() > max_ct {
            return Err(CollabError::FrameTooLarge {
                actual_bytes: envelope.ciphertext.len(),
                limit_bytes: max_ct,
            });
        }

        let aad = CollabEnvelopeAad::new(
            expected_room_id.clone(),
            envelope.seq,
            envelope.sender_peer_id,
        );
        let aad_bytes = aad.to_aad_bytes()?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(self.key.as_bytes()));
        cipher
            .decrypt(
                Nonce::from_slice(&envelope.nonce),
                Payload {
                    msg: &envelope.ciphertext,
                    aad: &aad_bytes,
                },
            )
            .map_err(|_| {
                CollabError::CryptoFailed(
                    "AES-256-GCM authentication or AAD verification failed".to_owned(),
                )
            })
    }

    /// Verify, decrypt, and enforce strictly increasing per-sender sequence numbers (anti-replay).
    ///
    /// Replay state is updated ONLY after AEAD verification succeeds so forged frames cannot
    /// poison the sequence window.
    pub fn open_ordered(
        &mut self,
        envelope: &SealedCollabEnvelope,
        expected_room_id: &CollabRoomId,
    ) -> Result<Vec<u8>, CollabError> {
        if let Some(&highest) = self.highest_recv_seq.get(&envelope.sender_peer_id) {
            if envelope.seq <= highest {
                return Err(CollabError::ReplayDetected {
                    sender_peer_id: envelope.sender_peer_id,
                    seq: envelope.seq,
                    highest_seen: highest,
                });
            }
        } else if self.highest_recv_seq.len() >= MAX_TRACKED_REPLAY_SENDERS {
            return Err(CollabError::CapacityExceeded(format!(
                "anti-replay tracker reached maximum of {MAX_TRACKED_REPLAY_SENDERS} peers"
            )));
        }

        let plaintext = self.open(envelope, expected_room_id)?;
        self.highest_recv_seq
            .insert(envelope.sender_peer_id, envelope.seq);
        Ok(plaintext)
    }

    /// Retire a departed peer from the anti-replay table once no further frames can arrive.
    pub fn clear_sender(&mut self, sender_peer_id: u32) {
        self.highest_recv_seq.remove(&sender_peer_id);
    }
}
