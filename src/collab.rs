//! Live end-to-end encrypted collaborative sessions (`/collab`, `/join`, `/leave`).
//!
//! Submodules:
//! - [`crypto`]: [`CollabRoomKey`], [`CollabWriteToken`], [`CollabEnvelopeAad`],
//!   [`SealedCollabEnvelope`], and [`CollabEnvelopeCipher`].
//! - [`link`]: Compact and browser deep-link formatting/parsing keeping secrets in `#fragment`.
//! - [`protocol`]: Wire frame grammar, [`CollabRole`], [`CollabParticipant`], and 1 MiB
//!   replication shrinking.
//! - [`approval_boundary`]: Host-only [`HostApprovalBoundary`] enforcing `RFC-0001 R16`.
//! - [`host`]: Authoritative [`CollabHost`] hub.
//! - [`guest`]: Remote [`CollabGuest`] replica client.
//! - [`relay`]: DNS-pinned, brokered [`CollabRelayClient`].
//! - [`transcript`]: Confined, redacted [`TranscriptPager`].
//! - [`qr`]: Pure-Rust ISO/IEC 18004 QR encoder and [`render_qr_unicode`].

pub mod approval_boundary;
pub mod crypto;
pub mod guest;
pub mod host;
pub mod link;
pub mod protocol;
pub mod qr;
pub mod relay;
pub mod transcript;

pub use approval_boundary::{
    HostApprovalBoundary, MAX_ACTIVE_HOST_APPROVALS, MAX_PENDING_GUEST_UI_REQUESTS,
    host_ui_request_id, host_ui_response_id,
};
pub use crypto::{
    CollabEnvelopeAad, CollabEnvelopeCipher, CollabRoomId, CollabRoomKey, CollabWriteToken,
    ENVELOPE_NONCE_BYTES, ENVELOPE_TAG_BYTES, MAX_ENVELOPE_PLAINTEXT_BYTES,
    MAX_SEALED_ENVELOPE_BYTES, MAX_TRACKED_REPLAY_SENDERS, ROOM_ID_BYTES, ROOM_KEY_BYTES,
    SEALED_ENVELOPE_HEADER_BYTES, SealedCollabEnvelope, WRITE_TOKEN_BYTES,
};
pub use guest::{CollabGuest, CollabGuestConfig, GuestEvent, GuestSyncPhase};
pub use host::{CollabHost, CollabHostConfig, HostGuestAction};
pub use link::{
    CollabLink, DEFAULT_RELAY_URL, format_collab_link, format_collab_web_link,
    normalize_relay_base_url, parse_collab_link,
};
pub use protocol::{
    COLLAB_ENTRY_OMITTED_TYPE, COLLAB_PROTO, CollabEntry, CollabFrame, CollabParticipant,
    CollabRole, CollabSessionState, GuestCollabFrame, HOST_PEER_ID, HostCollabFrame,
    MAX_FRAME_QUEUE_DEPTH, MAX_GUEST_HELD_FRAMES, MAX_GUEST_PROMPT_BYTES,
    MAX_PARTICIPANT_NAME_BYTES, MAX_REPLICATED_JSON_DEPTH, MAX_REPLICATED_PAYLOAD_BYTES,
    MAX_ROOM_PARTICIPANTS, MAX_SNAPSHOT_ENTRIES, SNAPSHOT_CHUNK_MAX_ENTRIES,
    SNAPSHOT_CHUNK_TARGET_BYTES, WireWriteToken, shrink_replicated_entry,
};
pub use qr::{
    MAX_QR_INPUT_BYTES, QR_QUIET_ZONE, QrInk, QrLevel, QrSymbol, encode_qr, qr_half_blocks,
    render_qr_unicode, render_qr_unicode_with_options,
};
pub use relay::{
    CollabRelayClient, CollabRelayConfig, MAX_RELAY_POLL_BATCH, MAX_RELAY_RESPONSE_BYTES,
    RelayEnvelopeDelivery, RelayPollBatch,
};
pub use transcript::{
    COLLAB_TRANSCRIPT_PAGE_BYTES, DEFAULT_MAX_TRANSCRIPT_LINE_BYTES,
    DEFAULT_MAX_TRANSCRIPT_SCAN_BYTES, MAX_TRANSCRIPT_PAGE_BYTES, TranscriptCursor, TranscriptPage,
    TranscriptPageLimits, TranscriptPager,
};
