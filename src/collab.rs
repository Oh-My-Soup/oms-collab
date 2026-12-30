//! Live end-to-end encrypted collaborative sessions (`/collab`, `/join`, `/leave`).
//!
//! Submodules:
//! - [`identity`]: Ed25519 sender authentication, X25519 key agreement, revocable
//!   [`CollabInviteId`], and HKDF-SHA256 directional subkey derivation.
//! - [`crypto`]: [`CollabRoomKey`], [`CollabWriteToken`], [`CollabEnvelopeAad`],
//!   [`SealedCollabEnvelope`], and [`CollabEnvelopeCipher`].
//! - [`link`]: Compact and browser deep-link formatting/parsing keeping secrets in `#fragment`.
//! - [`protocol`]: Wire frame grammar, [`CollabRole`], [`CollabParticipant`], and 1 MiB
//!   replication shrinking.
//! - [`approval_boundary`]: Host-only [`HostApprovalBoundary`] enforcing `RFC-0001 R16`.
//! - [`host`]: Authoritative [`CollabHost`] hub with per-peer bounded queues, ack-paced
//!   snapshot streaming, and cryptographic revocation/rekeying.
//! - [`guest`]: Remote [`CollabGuest`] replica client.
//! - [`relay`]: DNS-pinned, brokered [`CollabRelayClient`] with explicit host/peer/broadcast
//!   routing targets.
//! - [`transcript`]: Confined, redacted [`TranscriptPager`].
//! - [`qr`]: Pure-Rust ISO/IEC 18004 QR encoder and [`render_qr_unicode`].

pub mod approval_boundary;
pub mod crypto;
pub mod guest;
pub mod host;
pub mod identity;
pub mod link;
pub mod protocol;
pub mod qr;
pub mod relay;
pub mod transcript;

pub use approval_boundary::{
    HostApprovalBoundary, MAX_ACTIVE_HOST_APPROVALS, MAX_PENDING_GUEST_UI_REQUESTS,
    PreparedHostApproval, host_ui_request_id, host_ui_response_id,
};
pub use crypto::{
    AuthenticatedSealParams, CollabEnvelopeAad, CollabEnvelopeChannel, CollabEnvelopeCipher,
    CollabRoomId, CollabRoomKey, CollabWriteToken, ENVELOPE_NONCE_BYTES, ENVELOPE_TAG_BYTES,
    MAX_ENVELOPE_PLAINTEXT_BYTES, MAX_SEALED_ENVELOPE_BYTES, MAX_TRACKED_REPLAY_SENDERS,
    ROOM_ID_BYTES, ROOM_KEY_BYTES, SEALED_ENVELOPE_HEADER_BYTES, SealedCollabEnvelope,
    WRITE_TOKEN_BYTES,
};
pub use guest::{CollabGuest, CollabGuestConfig, GuestEvent, GuestSyncPhase};
pub use host::{CollabHost, CollabHostConfig, HostGuestAction};
pub use identity::{
    CollabDhPublicKey, CollabDhSecret, CollabHandshakeHeader, CollabInviteId, CollabSessionKeys,
    CollabSigningKey, CollabVerifyingKey, DH_PUBLIC_KEY_BYTES, ENVELOPE_SIGNATURE_BYTES,
    HANDSHAKE_HEADER_BYTES, INVITE_ID_BYTES, SessionKeyContext, VERIFYING_KEY_BYTES,
    derive_session_keys,
};
pub use link::{
    CollabLink, CollabLinkAuth, DEFAULT_RELAY_URL, format_authenticated_collab_link,
    format_authenticated_collab_web_link, format_collab_link, format_collab_web_link,
    normalize_relay_base_url, parse_collab_link,
};
pub use protocol::{
    COLLAB_ENTRY_OMITTED_TYPE, COLLAB_PROTO, CollabEntry, CollabFrame, CollabParticipant,
    CollabRole, CollabSessionState, DEFAULT_SNAPSHOT_ACK_WINDOW, GuestCollabFrame, HOST_PEER_ID,
    HostCollabFrame, MAX_FRAME_QUEUE_DEPTH, MAX_GUEST_HELD_FRAMES, MAX_GUEST_PROMPT_BYTES,
    MAX_ISSUED_INVITES, MAX_PARTICIPANT_NAME_BYTES, MAX_REPLICATED_JSON_DEPTH,
    MAX_REPLICATED_PAYLOAD_BYTES, MAX_REVOKED_CREDENTIALS, MAX_ROOM_PARTICIPANTS,
    MAX_SNAPSHOT_ENTRIES, SNAPSHOT_CHUNK_MAX_ENTRIES, SNAPSHOT_CHUNK_TARGET_BYTES,
    WireBroadcastKey, WireWriteToken, shrink_replicated_entry,
};
pub use qr::{
    MAX_QR_INPUT_BYTES, QR_QUIET_ZONE, QrInk, QrLevel, QrSymbol, encode_qr, qr_half_blocks,
    render_qr_unicode, render_qr_unicode_with_options,
};
pub use relay::{
    CollabRelayClient, CollabRelayConfig, MAX_RELAY_POLL_BATCH, MAX_RELAY_RESPONSE_BYTES,
    RelayDeliveryTarget, RelayEnvelopeDelivery, RelayPollBatch, RelayRecipient,
};
pub use transcript::{
    COLLAB_TRANSCRIPT_PAGE_BYTES, DEFAULT_MAX_TRANSCRIPT_LINE_BYTES,
    DEFAULT_MAX_TRANSCRIPT_SCAN_BYTES, MAX_TRANSCRIPT_PAGE_BYTES, TranscriptCursor, TranscriptPage,
    TranscriptPageLimits, TranscriptPager,
};
