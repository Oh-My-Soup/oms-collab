//! Authenticated encryption and sender authentication for collaborative session envelopes
//! (`AES-256-GCM` + `Ed25519`).
//!
//! - [`CollabRoomKey`] holds a 256-bit symmetric key, zeroized on drop and redacted in
//!   [`fmt::Debug`] (`CS-54`).
//! - [`CollabWriteToken`] holds a 128-bit control capability token compared strictly in
//!   constant time via [`subtle::ConstantTimeEq`], zeroized on drop and redacted in `Debug`.
//! - [`CollabEnvelopeCipher`] encrypts every frame with a fresh 96-bit CSPRNG nonce and
//!   length-prefixed AAD binding `(channel, room_id, key_epoch, seq, sender_peer_id,
//!   target_peer_id, handshake)`.
//! - [`CollabEnvelopeCipher::seal_signed_next`] and [`CollabEnvelopeCipher::open_verified_ordered`]
//!   bind an Ed25519 sender signature over the full envelope header, AAD, nonce, and ciphertext
//!   digest so no room member can spoof the host (`peer 0`) or another guest's peer identity.

mod keys;

use std::{collections::BTreeMap, fmt};

use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};

pub use self::keys::{
    CollabRoomId, CollabRoomKey, CollabWriteToken, ROOM_ID_BYTES, ROOM_KEY_BYTES, WRITE_TOKEN_BYTES,
};
use crate::{
    collab::identity::{
        CollabHandshakeHeader, CollabSigningKey, CollabVerifyingKey, ENVELOPE_SIGNATURE_BYTES,
        HANDSHAKE_HEADER_BYTES,
    },
    error::CollabError,
};

/// AES-256-GCM nonce length in bytes (`96` bits).
pub const ENVELOPE_NONCE_BYTES: usize = 12;

/// AES-256-GCM authentication tag length in bytes (`128` bits).
pub const ENVELOPE_TAG_BYTES: usize = 16;

/// Fixed wire header length:
/// `1B version + 1B channel + 1B flags + 4B sender + 4B target + 8B epoch + 8B seq + 12B nonce = 39 bytes`.
pub const SEALED_ENVELOPE_HEADER_BYTES: usize = 1 + 1 + 1 + 4 + 4 + 8 + 8 + ENVELOPE_NONCE_BYTES;

/// Hard upper bound on a single sealed wire envelope (`2 MiB`, `CS-37`).
pub const MAX_SEALED_ENVELOPE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum plaintext byte length accepted by [`CollabEnvelopeCipher`] (`CS-37`).
pub const MAX_ENVELOPE_PLAINTEXT_BYTES: usize = MAX_SEALED_ENVELOPE_BYTES
    - SEALED_ENVELOPE_HEADER_BYTES
    - HANDSHAKE_HEADER_BYTES
    - ENVELOPE_SIGNATURE_BYTES
    - ENVELOPE_TAG_BYTES;

/// Maximum distinct sender peer IDs tracked in the anti-replay window (`CS-37`).
pub const MAX_TRACKED_REPLAY_SENDERS: usize = 256;

/// Wire version byte for authenticated v2 sealed collab envelopes.
const ENVELOPE_WIRE_VERSION: u8 = 2;

/// Wire flag bit indicating an attached 64-byte Ed25519 sender signature.
const FLAG_HAS_SIGNATURE: u8 = 0x01;

/// Wire flag bit indicating an attached 80-byte [`CollabHandshakeHeader`].
const FLAG_HAS_HANDSHAKE: u8 = 0x02;

/// Domain-separation prefix for canonical AAD encoding.
const AAD_DOMAIN_PREFIX: &[u8] = b"oms-collab-envelope-v2\0";

/// Cryptographic channel binding separating host broadcasts, host->peer unicasts, guest
/// `Hello` handshakes, and post-handshake guest->host unicasts inside AAD and signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CollabEnvelopeChannel {
    /// Host -> all guests broadcast under the current epoch broadcast key, signed by host.
    HostBroadcast = 1,
    /// Host -> single guest unicast under that peer's `h2g` key, signed by host.
    HostUnicast = 2,
    /// Guest -> host initial `Hello` under per-session `g2h` key with handshake header, signed by guest.
    GuestHello = 3,
    /// Guest -> host post-handshake unicast under per-session `g2h` key, signed by guest.
    GuestUnicast = 4,
}

impl CollabEnvelopeChannel {
    const fn to_byte(self) -> u8 {
        self as u8
    }

    fn from_byte(byte: u8) -> Result<Self, CollabError> {
        match byte {
            1 => Ok(Self::HostBroadcast),
            2 => Ok(Self::HostUnicast),
            3 => Ok(Self::GuestHello),
            4 => Ok(Self::GuestUnicast),
            other => Err(CollabError::Protocol(format!(
                "unknown collab envelope channel tag {other}"
            ))),
        }
    }
}

/// Authenticated Additional Data (AAD) bound cryptographically into every AES-256-GCM frame
/// and covered by the Ed25519 sender signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollabEnvelopeAad {
    /// Cryptographic channel separating host broadcast, host unicast, and guest frames.
    pub channel: CollabEnvelopeChannel,
    /// Room identifier binding ciphertext strictly to this room.
    pub room_id: CollabRoomId,
    /// Broadcast key rotation epoch (`>= 1` for `HostBroadcast`, `0` for per-peer unicasts).
    pub key_epoch: u64,
    /// Strictly monotonic per-stream sequence number (`>= 1`).
    pub seq: u64,
    /// Sender peer ID (`0` for host, `1..=u32::MAX` for guests).
    pub sender_peer_id: u32,
    /// Intended peer ID (`0` for host-bound or broadcast frames, `1..` for `HostUnicast`).
    pub target_peer_id: u32,
    /// Optional authenticated handshake header carried on `GuestHello` frames.
    pub handshake: Option<CollabHandshakeHeader>,
}

impl CollabEnvelopeAad {
    /// Construct canonical AAD metadata with default channel (`HostBroadcast`) and epoch `0`
    /// for low-level symmetric envelope tests.
    pub const fn new(room_id: CollabRoomId, seq: u64, sender_peer_id: u32) -> Self {
        Self {
            channel: CollabEnvelopeChannel::HostBroadcast,
            room_id,
            key_epoch: 0,
            seq,
            sender_peer_id,
            target_peer_id: 0,
            handshake: None,
        }
    }

    /// Construct full channel-bound AAD metadata for authenticated host/guest protocol traffic.
    pub const fn for_channel(
        channel: CollabEnvelopeChannel,
        room_id: CollabRoomId,
        key_epoch: u64,
        seq: u64,
        sender_peer_id: u32,
        target_peer_id: u32,
        handshake: Option<CollabHandshakeHeader>,
    ) -> Self {
        Self {
            channel,
            room_id,
            key_epoch,
            seq,
            sender_peer_id,
            target_peer_id,
            handshake,
        }
    }

    /// Encode canonical length-prefixed AAD bytes so field boundaries are unambiguous.
    pub fn to_aad_bytes(&self) -> Result<Vec<u8>, CollabError> {
        let room_bytes = self.room_id.as_str().as_bytes();
        let room_len = u32::try_from(room_bytes.len()).map_err(|_| {
            CollabError::CryptoFailed("room id byte length overflowed u32".to_owned())
        })?;
        let handshake_len = if self.handshake.is_some() {
            HANDSHAKE_HEADER_BYTES
        } else {
            0
        };
        let total = AAD_DOMAIN_PREFIX
            .len()
            .checked_add(1)
            .and_then(|val| val.checked_add(4))
            .and_then(|val| val.checked_add(room_bytes.len()))
            .and_then(|val| val.checked_add(8))
            .and_then(|val| val.checked_add(8))
            .and_then(|val| val.checked_add(4))
            .and_then(|val| val.checked_add(4))
            .and_then(|val| val.checked_add(1))
            .and_then(|val| val.checked_add(handshake_len))
            .ok_or_else(|| CollabError::CryptoFailed("AAD length overflowed".to_owned()))?;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(AAD_DOMAIN_PREFIX);
        out.push(self.channel.to_byte());
        out.extend_from_slice(&room_len.to_be_bytes());
        out.extend_from_slice(room_bytes);
        out.extend_from_slice(&self.key_epoch.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.sender_peer_id.to_be_bytes());
        out.extend_from_slice(&self.target_peer_id.to_be_bytes());
        if let Some(header) = self.handshake {
            out.push(1);
            out.extend_from_slice(&header.to_bytes());
        } else {
            out.push(0);
        }
        Ok(out)
    }
}

/// Sealed collab wire envelope pairing authenticated routing metadata, optional handshake
/// header, optional Ed25519 sender signature, random 96-bit nonce, and AES-256-GCM ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedCollabEnvelope {
    /// Cryptographic channel (`HostBroadcast`, `HostUnicast`, `GuestHello`, `GuestUnicast`).
    pub channel: CollabEnvelopeChannel,
    /// Sender peer ID (`0` = host, `1..` = guest). Bound in AAD and signature.
    pub sender_peer_id: u32,
    /// Target peer ID (`0` = host-bound or broadcast, `1..` = unicast guest peer). Bound in AAD.
    pub target_peer_id: u32,
    /// Broadcast key rotation epoch (`>= 1` for host broadcasts, `0` for per-peer unicasts).
    pub key_epoch: u64,
    /// Per-stream monotonic sequence number (`>= 1`). Bound in AAD and signature.
    pub seq: u64,
    /// Fresh 96-bit AES-256-GCM nonce.
    pub nonce: [u8; ENVELOPE_NONCE_BYTES],
    /// Handshake header present strictly when `channel == CollabEnvelopeChannel::GuestHello`.
    pub handshake: Option<CollabHandshakeHeader>,
    /// Ed25519 sender signature over canonical envelope transcript (required by host and guest).
    pub signature: Option<[u8; ENVELOPE_SIGNATURE_BYTES]>,
    /// Ciphertext plus trailing 16-byte GCM authentication tag.
    pub ciphertext: Vec<u8>,
}

impl SealedCollabEnvelope {
    /// Pack into versioned binary wire bytes with strict size bounds before allocation (`CS-37`).
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, CollabError> {
        let is_hello = self.channel == CollabEnvelopeChannel::GuestHello;
        if is_hello != self.handshake.is_some() {
            return Err(CollabError::Protocol(
                "handshake header must be present if and only if channel is GuestHello".to_owned(),
            ));
        }
        let handshake_bytes = if self.handshake.is_some() {
            HANDSHAKE_HEADER_BYTES
        } else {
            0
        };
        let sig_bytes = if self.signature.is_some() {
            ENVELOPE_SIGNATURE_BYTES
        } else {
            0
        };
        let total = SEALED_ENVELOPE_HEADER_BYTES
            .checked_add(handshake_bytes)
            .and_then(|val| val.checked_add(sig_bytes))
            .and_then(|val| val.checked_add(self.ciphertext.len()))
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

        let mut flags = 0_u8;
        if self.signature.is_some() {
            flags |= FLAG_HAS_SIGNATURE;
        }
        if self.handshake.is_some() {
            flags |= FLAG_HAS_HANDSHAKE;
        }

        let mut out = Vec::with_capacity(total);
        out.push(ENVELOPE_WIRE_VERSION);
        out.push(self.channel.to_byte());
        out.push(flags);
        out.extend_from_slice(&self.sender_peer_id.to_be_bytes());
        out.extend_from_slice(&self.target_peer_id.to_be_bytes());
        out.extend_from_slice(&self.key_epoch.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        if let Some(header) = self.handshake {
            out.extend_from_slice(&header.to_bytes());
        }
        if let Some(sig) = self.signature {
            out.extend_from_slice(&sig);
        }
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

        let version = *wire
            .first()
            .ok_or_else(|| CollabError::Protocol("missing envelope wire version".to_owned()))?;
        if version != ENVELOPE_WIRE_VERSION {
            return Err(CollabError::Protocol(format!(
                "unsupported sealed envelope version {version}; expected {ENVELOPE_WIRE_VERSION}"
            )));
        }
        let channel_byte = *wire
            .get(1)
            .ok_or_else(|| CollabError::Protocol("missing envelope channel".to_owned()))?;
        let channel = CollabEnvelopeChannel::from_byte(channel_byte)?;
        let flags = *wire
            .get(2)
            .ok_or_else(|| CollabError::Protocol("missing envelope flags".to_owned()))?;
        let allowed_flags = FLAG_HAS_SIGNATURE | FLAG_HAS_HANDSHAKE;
        if flags & !allowed_flags != 0 {
            return Err(CollabError::Protocol(format!(
                "unknown sealed envelope flags 0x{flags:02x}"
            )));
        }
        let has_signature = (flags & FLAG_HAS_SIGNATURE) != 0;
        let has_handshake = (flags & FLAG_HAS_HANDSHAKE) != 0;
        if has_handshake != (channel == CollabEnvelopeChannel::GuestHello) {
            return Err(CollabError::Protocol(
                "envelope handshake flag mismatches channel".to_owned(),
            ));
        }

        let sender_bytes: [u8; 4] = wire
            .get(3..7)
            .ok_or_else(|| CollabError::Protocol("missing sender peer header".to_owned()))?
            .try_into()
            .map_err(|_| CollabError::Protocol("invalid sender peer header".to_owned()))?;
        let target_bytes: [u8; 4] = wire
            .get(7..11)
            .ok_or_else(|| CollabError::Protocol("missing target peer header".to_owned()))?
            .try_into()
            .map_err(|_| CollabError::Protocol("invalid target peer header".to_owned()))?;
        let epoch_bytes: [u8; 8] = wire
            .get(11..19)
            .ok_or_else(|| CollabError::Protocol("missing key epoch header".to_owned()))?
            .try_into()
            .map_err(|_| CollabError::Protocol("invalid key epoch header".to_owned()))?;
        let seq_bytes: [u8; 8] = wire
            .get(19..27)
            .ok_or_else(|| CollabError::Protocol("missing sequence header".to_owned()))?
            .try_into()
            .map_err(|_| CollabError::Protocol("invalid sequence header".to_owned()))?;
        let nonce: [u8; ENVELOPE_NONCE_BYTES] = wire
            .get(27..SEALED_ENVELOPE_HEADER_BYTES)
            .ok_or_else(|| CollabError::Protocol("missing nonce header".to_owned()))?
            .try_into()
            .map_err(|_| CollabError::Protocol("invalid nonce header".to_owned()))?;

        let mut offset = SEALED_ENVELOPE_HEADER_BYTES;
        let handshake = if has_handshake {
            let end = offset
                .checked_add(HANDSHAKE_HEADER_BYTES)
                .ok_or_else(|| CollabError::Protocol("handshake offset overflow".to_owned()))?;
            let slice = wire.get(offset..end).ok_or_else(|| {
                CollabError::Protocol("truncated envelope handshake header".to_owned())
            })?;
            offset = end;
            Some(CollabHandshakeHeader::from_slice(slice)?)
        } else {
            None
        };

        let signature = if has_signature {
            let end = offset
                .checked_add(ENVELOPE_SIGNATURE_BYTES)
                .ok_or_else(|| CollabError::Protocol("signature offset overflow".to_owned()))?;
            let sig: [u8; ENVELOPE_SIGNATURE_BYTES] = wire
                .get(offset..end)
                .ok_or_else(|| CollabError::Protocol("truncated envelope signature".to_owned()))?
                .try_into()
                .map_err(|_| CollabError::Protocol("invalid envelope signature".to_owned()))?;
            offset = end;
            Some(sig)
        } else {
            None
        };

        let ciphertext = wire
            .get(offset..)
            .ok_or_else(|| CollabError::Protocol("missing ciphertext payload".to_owned()))?;
        if ciphertext.len() < ENVELOPE_TAG_BYTES {
            return Err(CollabError::Protocol(
                "sealed envelope ciphertext shorter than AES-GCM tag".to_owned(),
            ));
        }

        Ok(Self {
            channel,
            sender_peer_id: u32::from_be_bytes(sender_bytes),
            target_peer_id: u32::from_be_bytes(target_bytes),
            key_epoch: u64::from_be_bytes(epoch_bytes),
            seq: u64::from_be_bytes(seq_bytes),
            nonce,
            handshake,
            signature,
            ciphertext: ciphertext.to_vec(),
        })
    }

    /// Reconstruct the canonical [`CollabEnvelopeAad`] committed to by this envelope.
    pub fn to_aad(&self, expected_room_id: &CollabRoomId) -> CollabEnvelopeAad {
        CollabEnvelopeAad::for_channel(
            self.channel,
            expected_room_id.clone(),
            self.key_epoch,
            self.seq,
            self.sender_peer_id,
            self.target_peer_id,
            self.handshake,
        )
    }

    /// Verify the attached Ed25519 sender signature strictly against `expected_verifying_key`
    /// BEFORE attempting decryption or updating anti-replay state.
    pub fn verify_sender_signature(
        &self,
        expected_room_id: &CollabRoomId,
        expected_verifying_key: &CollabVerifyingKey,
    ) -> Result<(), CollabError> {
        let Some(signature_bytes) = self.signature.as_ref() else {
            return Err(CollabError::CryptoFailed(
                "missing required Ed25519 sender signature on collab envelope".to_owned(),
            ));
        };
        let aad_bytes = self.to_aad(expected_room_id).to_aad_bytes()?;
        expected_verifying_key.verify_envelope_parts(
            &aad_bytes,
            &self.nonce,
            &self.ciphertext,
            signature_bytes,
        )
    }
}

/// Parameters for sealing an authenticated, channel-bound envelope.
pub struct AuthenticatedSealParams<'a> {
    pub channel: CollabEnvelopeChannel,
    pub room_id: &'a CollabRoomId,
    pub key_epoch: u64,
    pub sender_peer_id: u32,
    pub target_peer_id: u32,
    pub handshake: Option<CollabHandshakeHeader>,
}

/// AES-256-GCM envelope cipher with fresh per-message CSPRNG nonces, canonical channel/epoch
/// AAD binding, optional Ed25519 sender authentication, and bounded per-sender anti-replay tracking.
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

    /// Rotate the underlying AES-256-GCM key while preserving strictly monotonic outbound
    /// sequence numbers across key epochs.
    pub fn rotate_key_preserving_send_seq(&mut self, new_key: CollabRoomKey) {
        self.key = new_key;
    }

    /// Next outbound sequence number that sealing will assign.
    pub const fn next_send_seq(&self) -> u64 {
        self.next_send_seq
    }

    /// Highest authenticated sequence number observed from `sender_peer_id`.
    pub fn highest_received_seq(&self, sender_peer_id: u32) -> Option<u64> {
        self.highest_recv_seq.get(&sender_peer_id).copied()
    }

    /// Seal `plaintext` with the next strictly monotonic sequence number and a fresh random nonce
    /// (symmetric AEAD only; protocol endpoints use [`Self::seal_signed_next`]).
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

    /// Seal and Ed25519-sign `plaintext` on an explicit channel and key epoch with the next
    /// strictly monotonic sequence number.
    pub fn seal_signed_next(
        &mut self,
        params: &AuthenticatedSealParams<'_>,
        signing_key: &CollabSigningKey,
        plaintext: &[u8],
    ) -> Result<SealedCollabEnvelope, CollabError> {
        let seq = self.next_send_seq;
        let next = seq.checked_add(1).ok_or(CollabError::SequenceExhausted)?;
        let aad = CollabEnvelopeAad::for_channel(
            params.channel,
            params.room_id.clone(),
            params.key_epoch,
            seq,
            params.sender_peer_id,
            params.target_peer_id,
            params.handshake,
        );
        let sealed = self.seal_signed_with_aad(&aad, signing_key, plaintext)?;
        self.next_send_seq = next;
        Ok(sealed)
    }

    /// Seal `plaintext` using explicit [`CollabEnvelopeAad`] and a fresh CSPRNG 96-bit nonce.
    pub fn seal_with_aad(
        &self,
        aad: &CollabEnvelopeAad,
        plaintext: &[u8],
    ) -> Result<SealedCollabEnvelope, CollabError> {
        self.seal_inner(aad, None, plaintext)
    }

    /// Seal and Ed25519-sign `plaintext` using explicit [`CollabEnvelopeAad`] and a fresh nonce.
    pub fn seal_signed_with_aad(
        &self,
        aad: &CollabEnvelopeAad,
        signing_key: &CollabSigningKey,
        plaintext: &[u8],
    ) -> Result<SealedCollabEnvelope, CollabError> {
        self.seal_inner(aad, Some(signing_key), plaintext)
    }

    fn seal_inner(
        &self,
        aad: &CollabEnvelopeAad,
        signing_key: Option<&CollabSigningKey>,
        plaintext: &[u8],
    ) -> Result<SealedCollabEnvelope, CollabError> {
        if aad.seq == 0 {
            return Err(CollabError::InvalidArgument(
                "envelope sequence number must be >= 1".to_owned(),
            ));
        }
        if (aad.channel == CollabEnvelopeChannel::GuestHello) != aad.handshake.is_some() {
            return Err(CollabError::InvalidArgument(
                "handshake header must accompany GuestHello envelopes only".to_owned(),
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

        let signature =
            signing_key.map(|key| key.sign_envelope_parts(&aad_bytes, &nonce_bytes, &ciphertext));

        Ok(SealedCollabEnvelope {
            channel: aad.channel,
            sender_peer_id: aad.sender_peer_id,
            target_peer_id: aad.target_peer_id,
            key_epoch: aad.key_epoch,
            seq: aad.seq,
            nonce: nonce_bytes,
            handshake: aad.handshake,
            signature,
            ciphertext,
        })
    }

    /// Verify AEAD tag and decrypt `envelope` against `expected_room_id` without mutating
    /// replay state.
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

        let aad_bytes = envelope.to_aad(expected_room_id).to_aad_bytes()?;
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

    /// Verify Ed25519 sender signature FIRST, then verify AEAD tag and decrypt without
    /// mutating replay state.
    pub fn open_verified(
        &self,
        envelope: &SealedCollabEnvelope,
        expected_room_id: &CollabRoomId,
        expected_verifying_key: &CollabVerifyingKey,
    ) -> Result<Vec<u8>, CollabError> {
        envelope.verify_sender_signature(expected_room_id, expected_verifying_key)?;
        self.open(envelope, expected_room_id)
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
        self.check_replay_window(envelope)?;
        let plaintext = self.open(envelope, expected_room_id)?;
        self.highest_recv_seq
            .insert(envelope.sender_peer_id, envelope.seq);
        Ok(plaintext)
    }

    /// Verify Ed25519 sender signature, decrypt with AES-256-GCM, and enforce strictly
    /// monotonic anti-replay sequence numbers.
    ///
    /// Replay state is updated ONLY after BOTH Ed25519 signature verification and AES-256-GCM
    /// authentication succeed so forged or spoofed frames cannot poison the sequence window.
    pub fn open_verified_ordered(
        &mut self,
        envelope: &SealedCollabEnvelope,
        expected_room_id: &CollabRoomId,
        expected_verifying_key: &CollabVerifyingKey,
    ) -> Result<Vec<u8>, CollabError> {
        envelope.verify_sender_signature(expected_room_id, expected_verifying_key)?;
        self.check_replay_window(envelope)?;
        let plaintext = self.open(envelope, expected_room_id)?;
        self.highest_recv_seq
            .insert(envelope.sender_peer_id, envelope.seq);
        Ok(plaintext)
    }

    /// Retire a departed peer from the anti-replay table once no further frames can arrive.
    pub fn clear_sender(&mut self, sender_peer_id: u32) {
        self.highest_recv_seq.remove(&sender_peer_id);
    }

    fn check_replay_window(&self, envelope: &SealedCollabEnvelope) -> Result<(), CollabError> {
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
        Ok(())
    }
}
