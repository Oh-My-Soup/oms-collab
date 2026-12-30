//! Wire protocol types, bounded replication shrinking, and role/participant DTOs for collab.
//!
//! Defines [`CollabRole`], [`CollabParticipant`], [`GuestCollabFrame`], [`HostCollabFrame`],
//! [`CollabFrame`], [`WireBroadcastKey`], and [`shrink_replicated_entry`] enforcing hard 1 MiB
//! payload bounds (`CS-37`) and bounded participant/queue limits.

use std::fmt;

use oms_contracts::{BranchId, EngineEvent, HostUiRequest, HostUiResponse, RunId, SessionId};
use oms_sdk::sanitize_terminal_text;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    collab::crypto::{CollabRoomKey, ROOM_KEY_BYTES},
    error::{CollabError, truncate_utf8_bytes},
};

/// Wire protocol version negotiated in `hello` / `welcome`.
pub const COLLAB_PROTO: u32 = 5;

/// Peer ID reserved for the authoritative room host.
pub const HOST_PEER_ID: u32 = 0;

/// Hard per-payload ceiling for host->guest replicated entries and events (`1 MiB`, `CS-37`).
pub const MAX_REPLICATED_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Maximum metadata nesting depth after reserving six levels for the deepest
/// `CollabFrame::Host(SnapshotChunk)` wire containers (`CS-37`).
pub const MAX_REPLICATED_JSON_DEPTH: usize = 128 - 6;

/// Maximum participant display name length in UTF-8 bytes (`CS-37`).
pub const MAX_PARTICIPANT_NAME_BYTES: usize = 64;

/// Maximum simultaneous participants in a single collab room (including the host, `CS-37`).
pub const MAX_ROOM_PARTICIPANTS: usize = 32;

/// Maximum queued outbound frames per broadcast stream or per peer (`CS-37`).
pub const MAX_FRAME_QUEUE_DEPTH: usize = 256;

/// Default in-flight snapshot chunk window paced by `snapshot-ack` frames (`CS-37`).
pub const DEFAULT_SNAPSHOT_ACK_WINDOW: usize = 16;

/// Maximum individually revocable invites issued by a single host room (`CS-37`).
pub const MAX_ISSUED_INVITES: usize = 256;

/// Maximum revoked peer IDs and guest identity keys retained per room (`CS-37`).
pub const MAX_REVOKED_CREDENTIALS: usize = 512;

/// Maximum held live frames buffered on a guest while awaiting the final snapshot chunk (`CS-37`).
pub const MAX_GUEST_HELD_FRAMES: usize = 512;

/// Maximum entries accepted by a guest snapshot reassembly (`CS-37`).
pub const MAX_SNAPSHOT_ENTRIES: usize = 50_000;

/// Maximum length of a single guest prompt text (`256 KiB`, `CS-37`).
pub const MAX_GUEST_PROMPT_BYTES: usize = 256 * 1024;

/// Maximum number of entries per `snapshot-chunk` frame (`CS-37`).
pub const SNAPSHOT_CHUNK_MAX_ENTRIES: usize = 128;

/// Soft UTF-8 byte cap for a single `snapshot-chunk` frame (`64 KiB`).
pub const SNAPSHOT_CHUNK_TARGET_BYTES: usize = 64 * 1024;

/// Custom entry type substituted when an entry exceeds [`MAX_REPLICATED_PAYLOAD_BYTES`].
pub const COLLAB_ENTRY_OMITTED_TYPE: &str = "collab-entry-too-large";

/// Access role granted to a collab participant.
///
/// [`CollabRole::ViewOnly`] peers may observe the session and read paged transcripts but are
/// denied all mutating commands. [`CollabRole::Control`] peers may submit non-approval prompts,
/// steer/cancel runs, and respond to non-security [`HostUiRequest`] dialogs, but **NEVER**
/// resolve host [`oms_contracts::ApprovalRequest`] grants (`RFC-0001 R16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollabRole {
    /// Read-only observer joined via a bare view-only invite link.
    ViewOnly,
    /// Interactive contributor joined via a control invite link (still R16-isolated).
    Control,
}

impl CollabRole {
    /// Whether this role permits submitting non-approval interactive commands to the host.
    pub const fn can_control(self) -> bool {
        matches!(self, Self::Control)
    }
}

/// Participant listed in a collaborative session roster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollabParticipant {
    /// Relay-assigned peer identifier (`0` for the host, `1..` for guests).
    pub peer_id: u32,
    /// Terminal-sanitized, length-bounded display name.
    pub display_name: String,
    /// Whether this participant is the authoritative host (`peer_id == 0`).
    pub is_host: bool,
    /// Effective access role (`Control` for host and authorized guests, `ViewOnly` otherwise).
    pub role: CollabRole,
    /// Unix epoch milliseconds when this participant joined.
    pub joined_at_unix_ms: u64,
}

impl CollabParticipant {
    /// Construct a sanitized participant record enforcing display-name bounds.
    pub fn new(
        peer_id: u32,
        raw_name: &str,
        is_host: bool,
        role: CollabRole,
        joined_at_unix_ms: u64,
    ) -> Self {
        let cleaned = sanitize_terminal_text(raw_name);
        let trimmed = cleaned.trim();
        let display_name = if trimmed.is_empty() {
            if is_host {
                "host".to_owned()
            } else {
                format!("guest-{peer_id}")
            }
        } else {
            truncate_utf8_bytes(trimmed, MAX_PARTICIPANT_NAME_BYTES)
        };
        Self {
            peer_id,
            display_name,
            is_host,
            role,
            joined_at_unix_ms,
        }
    }
}

/// High-level session status snapshot broadcast to guests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollabSessionState {
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub is_streaming: bool,
    pub queued_messages: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_run_id: Option<RunId>,
    pub participants: Vec<CollabParticipant>,
}

/// Minimal replicated transcript entry carried in snapshots and live `entry` frames.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CollabEntry {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    pub entry_type: String,
    pub timestamp_unix_ms: u64,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

/// Secret-redacted base64url write token presented in a guest `hello` handshake.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct WireWriteToken(String);

impl WireWriteToken {
    /// Wrap a base64url-encoded write token string for wire transmission inside AES-GCM.
    pub fn new(encoded: String) -> Self {
        Self(encoded)
    }

    /// Borrow the base64url token string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for WireWriteToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WireWriteToken([REDACTED])")
    }
}

/// Secret-redacted 256-bit room broadcast key delivered strictly inside per-peer unicast
/// `Welcome` and `Rekey` frames (`CS-54`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct WireBroadcastKey([u8; ROOM_KEY_BYTES]);

impl WireBroadcastKey {
    /// Construct from a [`CollabRoomKey`].
    pub const fn from_key(key: &CollabRoomKey) -> Self {
        Self(*key.as_bytes())
    }

    /// Convert back into a [`CollabRoomKey`].
    pub const fn to_room_key(&self) -> CollabRoomKey {
        CollabRoomKey::from_bytes(self.0)
    }
}

impl fmt::Debug for WireBroadcastKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WireBroadcastKey([REDACTED])")
    }
}

/// Guest -> Host encrypted protocol frame.
///
/// Notice `AttemptApprovalDecision` is modelled explicitly on the wire grammar so a malicious
/// or modified guest attempting to inject an approval resolution deserializes cleanly and is
/// unconditionally rejected with [`CollabError::ApprovalIsolationViolation`] (`RFC-0001 R16`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "kebab-case")]
pub enum GuestCollabFrame {
    /// Initial handshake declaring protocol version, display name, and optional write token.
    Hello {
        proto: u32,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        write_token: Option<WireWriteToken>,
    },
    /// Submit a user prompt to the hosted session (`Control` role only).
    Prompt {
        text: String,
        #[serde(default)]
        follow_up: bool,
    },
    /// Steer an active turn (`Control` role only).
    Steer { run_id: RunId, text: String },
    /// Cancel an active turn (`Control` role only).
    Cancel { run_id: RunId, reason: String },
    /// Respond to a non-security [`HostUiRequest`] (`Control` role only, R16-filtered).
    UiResponse { response: HostUiResponse },
    /// Run a host slash command (`Control` role only; approval-granting commands forbidden).
    SlashCommand { req_id: u64, command: String },
    /// Flow-control acknowledgment for chunked welcome snapshots.
    SnapshotAck { chunks_received: u32 },
    /// Explicit wire capture for hostile guest attempts to forge or resolve host approvals.
    ///
    /// ALWAYS rejected fail-closed by [`crate::collab::HostApprovalBoundary`] (`RFC-0001 R16`).
    AttemptApprovalDecision {
        approval_id: String,
        decision: String,
    },
}

/// Host -> Guest encrypted protocol frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "kebab-case")]
pub enum HostCollabFrame {
    /// Authoritative handshake reply assigning peer identity, role, snapshot entry count, and
    /// the current epoch broadcast key (sent strictly over the peer's unicast `h2g` channel).
    Welcome {
        proto: u32,
        assigned_peer_id: u32,
        role: CollabRole,
        state: CollabSessionState,
        entry_count: u32,
        key_epoch: u64,
        broadcast_key: WireBroadcastKey,
    },
    /// Targeted chunk of initial transcript entries paced by `snapshot-ack`.
    SnapshotChunk {
        chunk_index: u32,
        entries: Vec<CollabEntry>,
        is_final: bool,
    },
    /// Per-peer broadcast key rotation emitted on participant revocation so removed peers
    /// cannot decrypt post-revocation room traffic.
    Rekey {
        key_epoch: u64,
        broadcast_key: WireBroadcastKey,
    },
    /// Incremental appended session entry.
    Entry { entry: CollabEntry },
    /// Mirrored public [`EngineEvent`] (never contains raw credentials or approval channels).
    Event { event: EngineEvent },
    /// Updated roster and streaming state.
    State { state: CollabSessionState },
    /// Non-security [`HostUiRequest`] forwarded to writable guests (never an `ApprovalRequest`).
    UiRequest { request: HostUiRequest },
    /// Dismisses a pending non-security [`HostUiRequest`] once settled locally or remotely.
    UiRequestEnd { request_id: String },
    /// Read-only notice informing guests of host status (including non-actionable approval wait).
    Notice { message: String },
    /// Graceful room termination.
    Bye { reason: String },
    /// Non-fatal protocol or permission error addressed to a single peer.
    Error { message: String },
}

/// Unified encrypted frame union carried inside [`crate::collab::SealedCollabEnvelope`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "dir", content = "frame", rename_all = "snake_case")]
pub enum CollabFrame {
    Guest(GuestCollabFrame),
    Host(HostCollabFrame),
}

/// Progressive string-cap and array-cap schedule matching the replication budget bounds.
const SHRINK_PASSES: &[(usize, usize)] = &[
    (64 * 1024, 256),
    (16 * 1024, 128),
    (4 * 1024, 64),
    (1024, 32),
    (256, 16),
    (64, 4),
];

/// Ensure a [`CollabEntry`] fits inside both live-entry and snapshot-chunk wire frames under
/// [`MAX_REPLICATED_PAYLOAD_BYTES`].
///
/// Metadata depth is bounded before the first serialization attempt. The public depth ceiling
/// reserves the full outer `CollabFrame::Host(SnapshotChunk)` container depth, so values near
/// `serde_json`'s recursion limit cannot bypass shrinking merely because the bare entry is small.
/// Progressive shape-preserving shrinking follows; if the complete wire forms still exceed
/// 1 MiB (for example, due to massive object keys), a typed placeholder preserves identity.
pub fn shrink_replicated_entry(entry: &CollabEntry) -> Result<(CollabEntry, bool), CollabError> {
    let mut depth_bounded = entry.clone();
    let mut changed = false;
    if let Some(metadata) = &entry.metadata {
        let bounded = shrink_json_value(metadata, usize::MAX, usize::MAX, 0);
        changed = bounded != *metadata;
        depth_bounded.metadata = Some(bounded);
    }
    if serialized_wire_forms_fit(&depth_bounded, MAX_REPLICATED_PAYLOAD_BYTES)? {
        return Ok((depth_bounded, changed));
    }

    for &(string_cap, array_limit) in SHRINK_PASSES {
        let mut candidate = depth_bounded.clone();
        candidate.content = clip_collab_string(&candidate.content, string_cap);
        if let Some(meta) = &depth_bounded.metadata {
            candidate.metadata = Some(shrink_json_value(meta, string_cap, array_limit, 0));
        }
        if serialized_wire_forms_fit(&candidate, MAX_REPLICATED_PAYLOAD_BYTES)? {
            return Ok((candidate, true));
        }
    }

    let placeholder = CollabEntry {
        id: entry.id.clone(),
        parent_id: entry.parent_id.clone(),
        entry_type: COLLAB_ENTRY_OMITTED_TYPE.to_owned(),
        timestamp_unix_ms: entry.timestamp_unix_ms,
        content: format!(
            "[{} entry omitted for collab session: exceeded {MAX_REPLICATED_PAYLOAD_BYTES} byte limit]",
            truncate_utf8_bytes(&entry.entry_type, 64)
        ),
        metadata: None,
    };
    if serialized_wire_forms_fit(&placeholder, MAX_REPLICATED_PAYLOAD_BYTES)? {
        Ok((placeholder, true))
    } else {
        Err(CollabError::FrameTooLarge {
            actual_bytes: serialized_wire_form_max_bytes(&placeholder)?,
            limit_bytes: MAX_REPLICATED_PAYLOAD_BYTES,
        })
    }
}

fn serialized_wire_forms_fit(entry: &CollabEntry, limit: usize) -> Result<bool, CollabError> {
    let live = CollabFrame::Host(HostCollabFrame::Entry {
        entry: entry.clone(),
    });
    if !serialized_fits(&live, limit)? {
        return Ok(false);
    }
    let snapshot = CollabFrame::Host(HostCollabFrame::SnapshotChunk {
        chunk_index: u32::MAX,
        entries: vec![entry.clone()],
        is_final: true,
    });
    serialized_fits(&snapshot, limit)
}

fn serialized_wire_form_max_bytes(entry: &CollabEntry) -> Result<usize, CollabError> {
    let live = CollabFrame::Host(HostCollabFrame::Entry {
        entry: entry.clone(),
    });
    let snapshot = CollabFrame::Host(HostCollabFrame::SnapshotChunk {
        chunk_index: u32::MAX,
        entries: vec![entry.clone()],
        is_final: true,
    });
    let live_len = serde_json::to_vec(&live)
        .map_err(|err| CollabError::Protocol(format!("failed to serialize collab frame: {err}")))?
        .len();
    let snapshot_len = serde_json::to_vec(&snapshot)
        .map_err(|err| CollabError::Protocol(format!("failed to serialize collab frame: {err}")))?
        .len();
    Ok(live_len.max(snapshot_len))
}

fn serialized_fits<T: Serialize>(value: &T, limit: usize) -> Result<bool, CollabError> {
    let encoded = serde_json::to_vec(value)
        .map_err(|err| CollabError::Protocol(format!("failed to serialize collab frame: {err}")))?;
    Ok(encoded.len() <= limit)
}

fn clip_collab_string(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let suffix = "\n...[elided for collab session]";
    let head_budget = max_bytes.saturating_sub(suffix.len());
    let head = truncate_utf8_bytes(text, head_budget);
    format!("{head}{suffix}")
}

fn shrink_json_value(
    value: &serde_json::Value,
    string_cap: usize,
    array_limit: usize,
    depth: usize,
) -> serde_json::Value {
    if depth >= MAX_REPLICATED_JSON_DEPTH {
        return serde_json::Value::String(
            "...[deeper levels elided for collab session]".to_owned(),
        );
    }
    let next_depth = depth.saturating_add(1);
    match value {
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            value.clone()
        }
        serde_json::Value::String(text) => {
            serde_json::Value::String(clip_collab_string(text, string_cap))
        }
        serde_json::Value::Array(items) => {
            let keep = items.len().min(array_limit);
            let elided = items.len().saturating_sub(keep);
            let mut out = Vec::with_capacity(keep.saturating_add(usize::from(elided > 0)));
            for item in items.iter().take(keep) {
                out.push(shrink_json_value(item, string_cap, array_limit, next_depth));
            }
            if elided > 0 {
                out.push(serde_json::Value::String(format!(
                    "...[{elided} items elided for collab session]"
                )));
            }
            serde_json::Value::Array(out)
        }
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (key, val) in map {
                out.insert(
                    key.clone(),
                    shrink_json_value(val, string_cap, array_limit, next_depth),
                );
            }
            serde_json::Value::Object(out)
        }
    }
}
