//! `oms-collab` — Opt-in end-to-end encrypted live collaborative sessions and zero-knowledge
//! encrypted session sharing for OMS.
//!
//! # Subsystems
//! - [`collab`] (feature `collab`, enabled by default): End-to-end AES-256-GCM + Ed25519 +
//!   X25519/HKDF collaborative rooms with per-message random nonces, canonical channel/epoch AAD
//!   binding, authenticated sender identities, individually revocable invite credentials with
//!   broadcast key rotation, per-peer bounded queues with ack-paced snapshot streaming,
//!   monotonic anti-replay tracking, explicit host-only approval isolation (`RFC-0001 R16`),
//!   confined and redacted JSONL [`collab::TranscriptPager`], DNS-pinned brokered
//!   [`collab::CollabRelayClient`] with host-unicast/broadcast separation, and pure-Rust
//!   ISO/IEC 18004 [`collab::render_qr_unicode`].
//! - [`share`] (feature `share`, enabled by default): Zero-knowledge encrypted session sharing
//!   (`1 MiB` relay and `5 MiB` secret Gist budgets) with mandatory pre-encryption
//!   `oms-redaction-kernel` scrubbing, deterministic trimming, `[12B IV][AES-256-GCM(gzip)]`
//!   sealing, client-side `#fragment`-only decryption keys, and DNS-pinned brokered uploading.
//! - [`redaction`]: Mandatory Verus-verified `oms-redaction-kernel` pre-egress scrubber (`CS-55`).
//! - [`ssrf`]: Strict SSRF and DNS-pinning guard over [`oms_sdk::HttpCredentialBroker`] with
//!   [`oms_contracts::RedirectPolicy::DenyAll`] (`RFC-0001 R19/B5`).
//! - [`error`]: Typed `thiserror` error enum with secret-scrubbing diagnostics (`CS-32`, `CS-54`).

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

#[cfg(feature = "collab")]
pub mod collab;
pub mod error;
pub mod redaction;
#[cfg(feature = "share")]
pub mod share;
pub mod ssrf;

#[cfg(feature = "collab")]
pub use collab::{
    AuthenticatedSealParams, COLLAB_ENTRY_OMITTED_TYPE, COLLAB_PROTO, CollabDhPublicKey,
    CollabDhSecret, CollabEntry, CollabEnvelopeAad, CollabEnvelopeChannel, CollabEnvelopeCipher,
    CollabFrame, CollabGuest, CollabGuestConfig, CollabHandshakeHeader, CollabHost,
    CollabHostConfig, CollabInviteId, CollabLink, CollabLinkAuth, CollabParticipant,
    CollabRelayClient, CollabRelayConfig, CollabRole, CollabRoomId, CollabRoomKey,
    CollabSessionKeys, CollabSessionState, CollabSigningKey, CollabVerifyingKey, CollabWriteToken,
    DEFAULT_SNAPSHOT_ACK_WINDOW, GuestCollabFrame, GuestEvent, GuestSyncPhase, HOST_PEER_ID,
    HostApprovalBoundary, HostCollabFrame, HostGuestAction, MAX_SEALED_ENVELOPE_BYTES,
    PreparedHostApproval, QrInk, QrLevel, QrSymbol, RelayDeliveryTarget, RelayEnvelopeDelivery,
    RelayPollBatch, RelayRecipient,
    SealedCollabEnvelope, SessionKeyContext, TranscriptCursor, TranscriptPage,
    TranscriptPageLimits, TranscriptPager, WireBroadcastKey, derive_session_keys, encode_qr,
    format_authenticated_collab_link, format_authenticated_collab_web_link, format_collab_link,
    format_collab_web_link, parse_collab_link, render_qr_unicode, render_qr_unicode_with_options,
    shrink_replicated_entry,
};
pub use error::{
    CollabError, MAX_ERROR_DIAGNOSTIC_BYTES, SCRUBBED_PLACEHOLDER, SsrfViolationKind,
    scrub_diagnostic_text,
};
pub use redaction::{
    MAX_BUILTIN_REDACTION_PASSES, MAX_CHUNKED_SECRET_SPAN_BYTES, MAX_JSON_REDACT_DEPTH,
    MAX_REDACTION_PATTERN_BYTES, MAX_REDACTION_RULES, MIN_REDACTED_SECRET_BYTES, PayloadRedactor,
    REDACTED_MARKER, RedactionOutput,
};
#[cfg(feature = "share")]
pub use share::{
    BLANK_IMAGE_DATA_URL, DEFAULT_GITHUB_GISTS_API_URL, DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES,
    DEFAULT_SHARE_URL, GIST_MAX_SEALED_BYTES, GIST_SHARE_FILENAME, IMAGE_OMITTED_TEXT,
    MAX_GIST_CREATE_RESPONSE_BYTES, MAX_SEALED_SHARE_BYTES, MAX_SHARE_PUBLISH_RESPONSE_BYTES,
    PackagedShare, PublishedShare, RELAY_MAX_SEALED_BYTES, SHARE_IV_BYTES, SHARE_KEY_BYTES,
    SHARE_SEAL_OVERHEAD_BYTES, SHARE_TAG_BYTES, ShareBudget, ShareCipher, ShareContentBlock,
    ShareEntry, ShareHeader, ShareKey, ShareLink, SharePackager, SharePublishMethod,
    SharePublishTarget, SharePublisher, SharePublisherConfig, ShareSnapshot, ShareSubSession,
    ShareToolSummary, ShareTrimReport, trim_snapshot_for_budget,
};
pub use ssrf::{
    BrokerFencingEpochs, BrokerSecretInjection, DEFAULT_DNS_TIMEOUT, DEFAULT_HTTP_TIMEOUT_MS,
    DnsResolver, HARD_MAX_DNS_TIMEOUT, HARD_MAX_HTTP_TIMEOUT_MS, MAX_RESOLVED_ADDRS,
    PinnedHttpRequest, SsrfGuard, SsrfPolicy, StaticDnsResolver, TokioDnsResolver,
    ValidatedEndpoint, validate_hostname, validate_ip,
};
