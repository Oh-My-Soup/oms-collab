//! Cryptographic sender identity, ephemeral X25519 key agreement, and HKDF-SHA256 subkey
//! derivation for collaborative sessions.
//!
//! - [`CollabSigningKey`] / [`CollabVerifyingKey`]: Ed25519 identity keys authenticating every
//!   host and guest envelope via canonical [`ed25519_dalek::VerifyingKey::verify_strict`],
//!   preventing any guest from spoofing host frames (`peer 0`) or another guest's peer ID.
//! - [`CollabDhSecret`] / [`CollabDhPublicKey`]: X25519 key agreement with contributory-point
//!   validation (`was_contributory`), preventing passive or relay-assisted eavesdropping on
//!   guest `Hello` frames (including `write_token`) and isolating every guest's unicast stream.
//! - [`CollabInviteId`]: 128-bit per-invite credential identifier enabling individual revocation.
//! - [`derive_session_keys`]: Combines X25519 shared secret with the per-invite secret using
//!   HKDF-SHA256 bound to `(room_id, invite_id, peer_id, guest_dh_pub, host_dh_pub, guest_vk,
//!   host_vk)` to produce independent directional AES-256-GCM subkeys (`g2h` and `h2g`).

use std::fmt;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    collab::crypto::{CollabRoomId, CollabRoomKey, ROOM_KEY_BYTES},
    error::CollabError,
};

/// Byte length of an Ed25519 public verifying key (`256` bits).
pub const VERIFYING_KEY_BYTES: usize = 32;

/// Byte length of an Ed25519 signature (`512` bits).
pub const ENVELOPE_SIGNATURE_BYTES: usize = 64;

/// Byte length of an X25519 public key (`256` bits).
pub const DH_PUBLIC_KEY_BYTES: usize = 32;

/// Byte length of a per-invite revocable credential identifier (`128` bits).
pub const INVITE_ID_BYTES: usize = 16;

/// Serialized byte length of [`CollabHandshakeHeader`]:
/// `16B invite_id + 32B guest_dh_public + 32B guest_verifying_key = 80 bytes`.
pub const HANDSHAKE_HEADER_BYTES: usize =
    INVITE_ID_BYTES + DH_PUBLIC_KEY_BYTES + VERIFYING_KEY_BYTES;

const HANDSHAKE_SALT_DOMAIN: &[u8] = b"oms-collab-handshake-salt-v2\0";
const G2H_KEY_INFO: &[u8] = b"oms-collab-g2h-key-v2\0";
const H2G_KEY_INFO: &[u8] = b"oms-collab-h2g-key-v2\0";
const ENVELOPE_SIG_DOMAIN: &[u8] = b"oms-collab-envelope-sig-v2\0";

/// Individually revocable 128-bit invite credential identifier.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CollabInviteId {
    bytes: [u8; INVITE_ID_BYTES],
}

impl CollabInviteId {
    /// Generate a fresh random 128-bit invite identifier.
    pub fn generate() -> Result<Self, CollabError> {
        let mut bytes = [0_u8; INVITE_ID_BYTES];
        getrandom::fill(&mut bytes)
            .map_err(|err| CollabError::CryptoFailed(format!("CSPRNG invite id failed: {err}")))?;
        Ok(Self { bytes })
    }

    /// Construct from an exact 16-byte array.
    pub const fn from_bytes(bytes: [u8; INVITE_ID_BYTES]) -> Self {
        Self { bytes }
    }

    /// Construct from a byte slice, failing closed if the length is not [`INVITE_ID_BYTES`].
    pub fn from_slice(slice: &[u8]) -> Result<Self, CollabError> {
        let bytes: [u8; INVITE_ID_BYTES] = slice.try_into().map_err(|_| {
            CollabError::CryptoFailed(format!(
                "invite id must be exactly {INVITE_ID_BYTES} bytes, got {}",
                slice.len()
            ))
        })?;
        Ok(Self { bytes })
    }

    /// Borrow the raw 16-byte identifier.
    pub const fn as_bytes(&self) -> &[u8; INVITE_ID_BYTES] {
        &self.bytes
    }

    /// Encode as unpadded base64url for display or audit logs (not a secret).
    pub fn to_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.bytes)
    }
}

impl fmt::Debug for CollabInviteId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("CollabInviteId")
            .field(&self.to_base64url())
            .finish()
    }
}

impl fmt::Display for CollabInviteId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_base64url())
    }
}

/// Ed25519 private signing key for authenticating host or guest collab envelopes.
///
/// Underlying key material is zeroized on drop by `ed25519-dalek` and redacted in [`fmt::Debug`].
pub struct CollabSigningKey {
    inner: SigningKey,
}

impl CollabSigningKey {
    /// Generate a fresh Ed25519 signing key from OS CSPRNG.
    pub fn generate() -> Result<Self, CollabError> {
        let mut seed = Zeroizing::new([0_u8; VERIFYING_KEY_BYTES]);
        getrandom::fill(seed.as_mut()).map_err(|err| {
            CollabError::CryptoFailed(format!("CSPRNG signing key failed: {err}"))
        })?;
        Ok(Self {
            inner: SigningKey::from_bytes(&seed),
        })
    }

    /// Derive the corresponding public [`CollabVerifyingKey`].
    pub fn verifying_key(&self) -> CollabVerifyingKey {
        CollabVerifyingKey {
            bytes: self.inner.verifying_key().to_bytes(),
        }
    }

    /// Sign canonical envelope transcript bytes (`aad || nonce || sha256(ciphertext)`).
    pub fn sign_envelope_parts(
        &self,
        aad_bytes: &[u8],
        nonce: &[u8; 12],
        ciphertext: &[u8],
    ) -> [u8; ENVELOPE_SIGNATURE_BYTES] {
        let transcript = build_signature_transcript(aad_bytes, nonce, ciphertext);
        self.inner.sign(&transcript).to_bytes()
    }
}

impl fmt::Debug for CollabSigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CollabSigningKey([REDACTED])")
    }
}

/// Validated 32-byte Ed25519 verifying key for a collab host or guest.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CollabVerifyingKey {
    bytes: [u8; VERIFYING_KEY_BYTES],
}

impl CollabVerifyingKey {
    /// Parse and validate an Ed25519 public key from 32 bytes.
    pub fn from_bytes(bytes: [u8; VERIFYING_KEY_BYTES]) -> Result<Self, CollabError> {
        VerifyingKey::from_bytes(&bytes).map_err(|_| {
            CollabError::CryptoFailed("invalid Ed25519 verifying key bytes".to_owned())
        })?;
        Ok(Self { bytes })
    }

    /// Parse and validate an Ed25519 public key from a slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self, CollabError> {
        let bytes: [u8; VERIFYING_KEY_BYTES] = slice.try_into().map_err(|_| {
            CollabError::CryptoFailed(format!(
                "Ed25519 verifying key must be {VERIFYING_KEY_BYTES} bytes, got {}",
                slice.len()
            ))
        })?;
        Self::from_bytes(bytes)
    }

    /// Borrow the raw 32-byte public key.
    pub const fn as_bytes(&self) -> &[u8; VERIFYING_KEY_BYTES] {
        &self.bytes
    }

    /// Strictly verify an Ed25519 envelope signature (`verify_strict`, rejecting malleable
    /// or small-subgroup signatures fail-closed).
    pub fn verify_envelope_parts(
        &self,
        aad_bytes: &[u8],
        nonce: &[u8; 12],
        ciphertext: &[u8],
        signature_bytes: &[u8; ENVELOPE_SIGNATURE_BYTES],
    ) -> Result<(), CollabError> {
        let key = VerifyingKey::from_bytes(&self.bytes).map_err(|_| {
            CollabError::CryptoFailed("invalid Ed25519 verifying key bytes".to_owned())
        })?;
        let signature = Signature::from_bytes(signature_bytes);
        let transcript = build_signature_transcript(aad_bytes, nonce, ciphertext);
        key.verify_strict(&transcript, &signature).map_err(|_| {
            CollabError::CryptoFailed("Ed25519 sender signature verification failed".to_owned())
        })
    }
}

impl fmt::Debug for CollabVerifyingKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("CollabVerifyingKey")
            .field(&URL_SAFE_NO_PAD.encode(self.bytes))
            .finish()
    }
}

/// X25519 private Diffie-Hellman key, zeroized on drop and redacted in [`fmt::Debug`].
pub struct CollabDhSecret {
    inner: X25519StaticSecret,
}

impl CollabDhSecret {
    /// Generate a fresh random X25519 private scalar from OS CSPRNG.
    pub fn generate() -> Result<Self, CollabError> {
        let mut raw = Zeroizing::new([0_u8; DH_PUBLIC_KEY_BYTES]);
        getrandom::fill(raw.as_mut())
            .map_err(|err| CollabError::CryptoFailed(format!("CSPRNG X25519 key failed: {err}")))?;
        Ok(Self {
            inner: X25519StaticSecret::from(*raw),
        })
    }

    /// Derive the corresponding [`CollabDhPublicKey`].
    pub fn public_key(&self) -> CollabDhPublicKey {
        CollabDhPublicKey {
            bytes: X25519PublicKey::from(&self.inner).to_bytes(),
        }
    }

    /// Perform X25519 Diffie-Hellman with contributory check (rejecting all-zero / low-order
    /// points fail-closed).
    pub fn diffie_hellman(
        &self,
        peer_public: &CollabDhPublicKey,
    ) -> Result<Zeroizing<[u8; DH_PUBLIC_KEY_BYTES]>, CollabError> {
        let shared = self
            .inner
            .diffie_hellman(&X25519PublicKey::from(peer_public.bytes));
        if !shared.was_contributory() {
            return Err(CollabError::CryptoFailed(
                "X25519 shared secret was non-contributory (low-order public key rejected)"
                    .to_owned(),
            ));
        }
        Ok(Zeroizing::new(*shared.as_bytes()))
    }
}

impl fmt::Debug for CollabDhSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CollabDhSecret([REDACTED])")
    }
}

/// 32-byte X25519 public key used during guest->host session establishment.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CollabDhPublicKey {
    bytes: [u8; DH_PUBLIC_KEY_BYTES],
}

impl CollabDhPublicKey {
    /// Construct from 32 bytes, rejecting the all-zero identity point fail-closed.
    pub fn from_bytes(bytes: [u8; DH_PUBLIC_KEY_BYTES]) -> Result<Self, CollabError> {
        if bool::from(bytes.ct_eq(&[0_u8; DH_PUBLIC_KEY_BYTES])) {
            return Err(CollabError::CryptoFailed(
                "all-zero X25519 public key rejected".to_owned(),
            ));
        }
        Ok(Self { bytes })
    }

    /// Construct from a slice, rejecting wrong length or all-zero key.
    pub fn from_slice(slice: &[u8]) -> Result<Self, CollabError> {
        let bytes: [u8; DH_PUBLIC_KEY_BYTES] = slice.try_into().map_err(|_| {
            CollabError::CryptoFailed(format!(
                "X25519 public key must be {DH_PUBLIC_KEY_BYTES} bytes, got {}",
                slice.len()
            ))
        })?;
        Self::from_bytes(bytes)
    }

    /// Borrow the raw 32-byte public key.
    pub const fn as_bytes(&self) -> &[u8; DH_PUBLIC_KEY_BYTES] {
        &self.bytes
    }
}

impl fmt::Debug for CollabDhPublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("CollabDhPublicKey")
            .field(&URL_SAFE_NO_PAD.encode(self.bytes))
            .finish()
    }
}

/// Authenticated handshake metadata carried in a `GuestHello` envelope header and bound into
/// both AES-256-GCM AAD and the guest's Ed25519 signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollabHandshakeHeader {
    /// Individually revocable invite credential ID issued by the host.
    pub invite_id: CollabInviteId,
    /// Guest's fresh ephemeral X25519 public key for per-peer session key agreement.
    pub guest_dh_public: CollabDhPublicKey,
    /// Guest's fresh Ed25519 verifying key bound to this peer session for its lifetime.
    pub guest_verifying_key: CollabVerifyingKey,
}

impl CollabHandshakeHeader {
    /// Serialize into exact 80-byte big-endian layout.
    pub fn to_bytes(&self) -> [u8; HANDSHAKE_HEADER_BYTES] {
        let mut out = [0_u8; HANDSHAKE_HEADER_BYTES];
        if let Some(slot) = out.get_mut(0..INVITE_ID_BYTES) {
            slot.copy_from_slice(self.invite_id.as_bytes());
        }
        let dh_end = INVITE_ID_BYTES.saturating_add(DH_PUBLIC_KEY_BYTES);
        if let Some(slot) = out.get_mut(INVITE_ID_BYTES..dh_end) {
            slot.copy_from_slice(self.guest_dh_public.as_bytes());
        }
        if let Some(slot) = out.get_mut(dh_end..HANDSHAKE_HEADER_BYTES) {
            slot.copy_from_slice(self.guest_verifying_key.as_bytes());
        }
        out
    }

    /// Deserialize and validate cryptographic keys from an exact 80-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self, CollabError> {
        if slice.len() != HANDSHAKE_HEADER_BYTES {
            return Err(CollabError::Protocol(format!(
                "handshake header must be {HANDSHAKE_HEADER_BYTES} bytes, got {}",
                slice.len()
            )));
        }
        let invite_slice = slice
            .get(0..INVITE_ID_BYTES)
            .ok_or_else(|| CollabError::Protocol("missing handshake invite_id".to_owned()))?;
        let dh_end = INVITE_ID_BYTES.saturating_add(DH_PUBLIC_KEY_BYTES);
        let dh_slice = slice
            .get(INVITE_ID_BYTES..dh_end)
            .ok_or_else(|| CollabError::Protocol("missing handshake guest_dh_public".to_owned()))?;
        let vk_slice = slice
            .get(dh_end..HANDSHAKE_HEADER_BYTES)
            .ok_or_else(|| CollabError::Protocol("missing handshake guest_vk".to_owned()))?;
        Ok(Self {
            invite_id: CollabInviteId::from_slice(invite_slice)?,
            guest_dh_public: CollabDhPublicKey::from_slice(dh_slice)?,
            guest_verifying_key: CollabVerifyingKey::from_slice(vk_slice)?,
        })
    }
}

/// Transcript parameters binding HKDF-SHA256 per-peer directional keys to a single session.
pub struct SessionKeyContext<'a> {
    pub room_id: &'a CollabRoomId,
    pub invite_id: CollabInviteId,
    pub invite_secret: &'a CollabRoomKey,
    pub peer_id: u32,
    pub guest_dh_public: &'a CollabDhPublicKey,
    pub host_dh_public: &'a CollabDhPublicKey,
    pub guest_verifying_key: &'a CollabVerifyingKey,
    pub host_verifying_key: &'a CollabVerifyingKey,
}

/// Independent directional AES-256-GCM keys derived per guest session.
#[derive(Debug)]
pub struct CollabSessionKeys {
    /// Key used exclusively for Guest -> Host envelopes (`Hello` and post-handshake unicast).
    pub guest_to_host: CollabRoomKey,
    /// Key used exclusively for Host -> Guest unicast envelopes (`Welcome`, `SnapshotChunk`, `Rekey`).
    pub host_to_guest: CollabRoomKey,
}

/// Derive unique per-peer directional AES-256-GCM subkeys via X25519 + HKDF-SHA256.
///
/// Combines the ephemeral X25519 shared secret with the per-invite secret as HKDF IKM and
/// binds all public transcript identities (`room_id`, `invite_id`, `peer_id`, both DH public
/// keys, and both Ed25519 verifying keys) into the HKDF salt.
pub fn derive_session_keys(
    dh_shared_secret: &[u8; DH_PUBLIC_KEY_BYTES],
    ctx: &SessionKeyContext<'_>,
) -> Result<CollabSessionKeys, CollabError> {
    let mut salt_hasher = Sha256::new();
    salt_hasher.update(HANDSHAKE_SALT_DOMAIN);
    let room_bytes = ctx.room_id.as_str().as_bytes();
    let room_len = u32::try_from(room_bytes.len())
        .map_err(|_| CollabError::CryptoFailed("room id length overflowed u32".to_owned()))?;
    salt_hasher.update(room_len.to_be_bytes());
    salt_hasher.update(room_bytes);
    salt_hasher.update(ctx.invite_id.as_bytes());
    salt_hasher.update(ctx.peer_id.to_be_bytes());
    salt_hasher.update(ctx.guest_dh_public.as_bytes());
    salt_hasher.update(ctx.host_dh_public.as_bytes());
    salt_hasher.update(ctx.guest_verifying_key.as_bytes());
    salt_hasher.update(ctx.host_verifying_key.as_bytes());
    let salt = salt_hasher.finalize();

    let mut ikm = Zeroizing::new([0_u8; DH_PUBLIC_KEY_BYTES + ROOM_KEY_BYTES]);
    if let Some(first) = ikm.get_mut(0..DH_PUBLIC_KEY_BYTES) {
        first.copy_from_slice(dh_shared_secret);
    }
    if let Some(second) = ikm.get_mut(DH_PUBLIC_KEY_BYTES..) {
        second.copy_from_slice(ctx.invite_secret.as_bytes());
    }

    let hkdf = Hkdf::<Sha256>::new(Some(&salt), ikm.as_slice());

    let mut g2h_bytes = [0_u8; ROOM_KEY_BYTES];
    hkdf.expand(G2H_KEY_INFO, &mut g2h_bytes)
        .map_err(|_| CollabError::CryptoFailed("HKDF g2h key expansion failed".to_owned()))?;
    let guest_to_host = CollabRoomKey::from_bytes(g2h_bytes);
    g2h_bytes.zeroize();

    let mut h2g_bytes = [0_u8; ROOM_KEY_BYTES];
    hkdf.expand(H2G_KEY_INFO, &mut h2g_bytes)
        .map_err(|_| CollabError::CryptoFailed("HKDF h2g key expansion failed".to_owned()))?;
    let host_to_guest = CollabRoomKey::from_bytes(h2g_bytes);
    h2g_bytes.zeroize();

    Ok(CollabSessionKeys {
        guest_to_host,
        host_to_guest,
    })
}

fn build_signature_transcript(aad_bytes: &[u8], nonce: &[u8; 12], ciphertext: &[u8]) -> Vec<u8> {
    let ct_digest = Sha256::digest(ciphertext);
    let aad_len = u32::try_from(aad_bytes.len()).unwrap_or(u32::MAX);
    let ct_len = u64::try_from(ciphertext.len()).unwrap_or(u64::MAX);
    let capacity = ENVELOPE_SIG_DOMAIN
        .len()
        .saturating_add(4)
        .saturating_add(aad_bytes.len())
        .saturating_add(nonce.len())
        .saturating_add(8)
        .saturating_add(ct_digest.len());
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(ENVELOPE_SIG_DOMAIN);
    out.extend_from_slice(&aad_len.to_be_bytes());
    out.extend_from_slice(aad_bytes);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct_len.to_be_bytes());
    out.extend_from_slice(&ct_digest);
    out
}
