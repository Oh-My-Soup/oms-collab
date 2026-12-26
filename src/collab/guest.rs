//! Remote guest client for joining an end-to-end encrypted collaborative session.
//!
//! [`CollabGuest`] connects to a room described by a [`CollabLink`], seals outbound guest
//! frames with [`CollabEnvelopeCipher`], verifies strictly monotonic host sequence numbers
//! (anti-replay), reassembles chunked initial snapshots while buffering concurrent live frames
//! within bounded limits (`CS-37`), enforces local [`CollabRole`] restrictions, and optionally
//! persists replica snapshots atomically to private files via
//! [`oms_platform_user::private::replace_file`] (`CS-49`).

use std::{collections::VecDeque, fmt, path::Path};

use oms_contracts::{EngineEvent, HostUiRequest, HostUiResponse, RunId};
use oms_platform_user::private;
use serde::Serialize;

use crate::{
    collab::{
        crypto::{CollabEnvelopeCipher, SealedCollabEnvelope},
        link::CollabLink,
        protocol::{
            COLLAB_PROTO, CollabEntry, CollabFrame, CollabRole, CollabSessionState,
            GuestCollabFrame, HOST_PEER_ID, HostCollabFrame, MAX_FRAME_QUEUE_DEPTH,
            MAX_GUEST_HELD_FRAMES, MAX_GUEST_PROMPT_BYTES, MAX_SNAPSHOT_ENTRIES, WireWriteToken,
        },
        relay::RelayEnvelopeDelivery,
    },
    error::CollabError,
};

/// Configuration for [`CollabGuest`].
#[derive(Debug, Clone)]
pub struct CollabGuestConfig {
    /// Guest display name sent in `hello`.
    pub display_name: String,
    /// Relay-assigned local peer ID (`>= 1`).
    pub local_peer_id: u32,
    /// Maximum held live frames buffered while syncing snapshot chunks (`CS-37`).
    pub max_held_frames: usize,
    /// Maximum outbound guest frames queued (`CS-37`).
    pub max_outbound_queue: usize,
}

impl CollabGuestConfig {
    /// Create a guest configuration for a given peer ID (`>= 1`).
    pub fn new(local_peer_id: u32, display_name: impl Into<String>) -> Result<Self, CollabError> {
        if local_peer_id == HOST_PEER_ID {
            return Err(CollabError::InvalidArgument(
                "guest local_peer_id must be >= 1 (0 is reserved for host)".to_owned(),
            ));
        }
        Ok(Self {
            display_name: display_name.into(),
            local_peer_id,
            max_held_frames: MAX_GUEST_HELD_FRAMES,
            max_outbound_queue: MAX_FRAME_QUEUE_DEPTH,
        })
    }
}

/// Lifecycle phase of guest snapshot synchronization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestSyncPhase {
    /// Awaiting initial `welcome` frame from the host.
    AwaitingWelcome,
    /// Accumulating `snapshot-chunk` frames until `is_final == true`.
    SyncingSnapshot {
        expected_entries: u32,
        received_chunks: u32,
    },
    /// Replica is synchronized and applying live frames in order.
    Live,
    /// Host closed the room via `Bye`.
    Closed,
}

/// Guest-side observable event emitted when processing host frames.
#[derive(Debug, Clone, PartialEq)]
pub enum GuestEvent {
    SnapshotReady {
        entry_count: usize,
        role: CollabRole,
    },
    EntryAppended(CollabEntry),
    EngineEvent(EngineEvent),
    StateUpdated(CollabSessionState),
    UiRequested(HostUiRequest),
    UiDismissed {
        request_id: String,
    },
    Notice(String),
    HostError(String),
    RoomClosed {
        reason: String,
    },
}

#[derive(Debug, Serialize)]
struct ReplicaSnapshotDocument<'a> {
    room_id: &'a str,
    role: CollabRole,
    state: Option<&'a CollabSessionState>,
    entries: &'a [CollabEntry],
}

/// Remote collaborative session guest maintaining a verified encrypted replica.
pub struct CollabGuest {
    link: CollabLink,
    config: CollabGuestConfig,
    cipher: CollabEnvelopeCipher,
    effective_role: CollabRole,
    phase: GuestSyncPhase,
    state: Option<CollabSessionState>,
    entries: Vec<CollabEntry>,
    pending_entries: Vec<CollabEntry>,
    held_frames: VecDeque<HostCollabFrame>,
    outbound_queue: VecDeque<RelayEnvelopeDelivery>,
}

impl fmt::Debug for CollabGuest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollabGuest")
            .field("link", &self.link)
            .field("local_peer_id", &self.config.local_peer_id)
            .field("effective_role", &self.effective_role)
            .field("phase", &self.phase)
            .field("entry_count", &self.entries.len())
            .field("held_frames", &self.held_frames.len())
            .finish_non_exhaustive()
    }
}

impl CollabGuest {
    /// Create a guest bound to `link` and immediately enqueue its encrypted `Hello` handshake.
    pub fn connect(link: CollabLink, mut config: CollabGuestConfig) -> Result<Self, CollabError> {
        if config.local_peer_id == HOST_PEER_ID {
            return Err(CollabError::InvalidArgument(
                "guest local_peer_id must be >= 1".to_owned(),
            ));
        }
        config.max_held_frames = config.max_held_frames.clamp(1, MAX_GUEST_HELD_FRAMES);
        config.max_outbound_queue = config.max_outbound_queue.clamp(1, MAX_FRAME_QUEUE_DEPTH);

        let initial_role = link.role();
        let cipher = CollabEnvelopeCipher::new(link.room_key.clone());
        let mut guest = Self {
            link,
            config,
            cipher,
            effective_role: initial_role,
            phase: GuestSyncPhase::AwaitingWelcome,
            state: None,
            entries: Vec::new(),
            pending_entries: Vec::new(),
            held_frames: VecDeque::new(),
            outbound_queue: VecDeque::new(),
        };

        let write_token = guest
            .link
            .write_token
            .as_ref()
            .map(|token| WireWriteToken::new(token.to_base64url().to_string()));
        guest.enqueue_guest_frame(GuestCollabFrame::Hello {
            proto: COLLAB_PROTO,
            name: guest.config.display_name.clone(),
            write_token,
        })?;
        Ok(guest)
    }

    /// Current sync lifecycle phase.
    pub const fn phase(&self) -> GuestSyncPhase {
        self.phase
    }

    /// Effective role granted to this guest (`ViewOnly` or `Control`).
    pub const fn role(&self) -> CollabRole {
        self.effective_role
    }

    /// Latest host session state received.
    pub const fn state(&self) -> Option<&CollabSessionState> {
        self.state.as_ref()
    }

    /// Synchronized transcript entries replicated from the host.
    pub fn entries(&self) -> &[CollabEntry] {
        &self.entries
    }

    /// Submit a prompt to the host (`Control` role only).
    pub fn send_prompt(
        &mut self,
        text: impl Into<String>,
        follow_up: bool,
    ) -> Result<(), CollabError> {
        self.require_control_live()?;
        let prompt = text.into();
        if prompt.len() > MAX_GUEST_PROMPT_BYTES {
            return Err(CollabError::FrameTooLarge {
                actual_bytes: prompt.len(),
                limit_bytes: MAX_GUEST_PROMPT_BYTES,
            });
        }
        self.enqueue_guest_frame(GuestCollabFrame::Prompt {
            text: prompt,
            follow_up,
        })
    }

    /// Steer an active host turn (`Control` role only).
    pub fn send_steer(
        &mut self,
        run_id: RunId,
        text: impl Into<String>,
    ) -> Result<(), CollabError> {
        self.require_control_live()?;
        let text = text.into();
        if text.len() > MAX_GUEST_PROMPT_BYTES {
            return Err(CollabError::FrameTooLarge {
                actual_bytes: text.len(),
                limit_bytes: MAX_GUEST_PROMPT_BYTES,
            });
        }
        self.enqueue_guest_frame(GuestCollabFrame::Steer { run_id, text })
    }

    /// Cancel an active host turn (`Control` role only).
    pub fn send_cancel(
        &mut self,
        run_id: RunId,
        reason: impl Into<String>,
    ) -> Result<(), CollabError> {
        self.require_control_live()?;
        self.enqueue_guest_frame(GuestCollabFrame::Cancel {
            run_id,
            reason: reason.into(),
        })
    }

    /// Respond to a non-security [`HostUiRequest`] (`Control` role only; never an approval).
    pub fn send_ui_response(&mut self, response: HostUiResponse) -> Result<(), CollabError> {
        self.require_control_live()?;
        self.enqueue_guest_frame(GuestCollabFrame::UiResponse { response })
    }

    /// Decrypt, authenticate, anti-replay verify, and apply one inbound sealed host envelope.
    pub fn handle_sealed_host_envelope(
        &mut self,
        envelope: &SealedCollabEnvelope,
    ) -> Result<Vec<GuestEvent>, CollabError> {
        if envelope.sender_peer_id != HOST_PEER_ID {
            return Err(CollabError::Protocol(format!(
                "guest rejected non-host envelope from peer {}",
                envelope.sender_peer_id
            )));
        }
        let plaintext = self.cipher.open_ordered(envelope, &self.link.room_id)?;
        let frame: CollabFrame = serde_json::from_slice(&plaintext).map_err(|err| {
            CollabError::Protocol(format!("malformed host collab frame JSON: {err}"))
        })?;
        let CollabFrame::Host(host_frame) = frame else {
            return Err(CollabError::Protocol(
                "host sent guest-direction frame".to_owned(),
            ));
        };
        self.apply_host_frame(host_frame)
    }

    /// Drain all queued outbound sealed guest envelopes.
    pub fn drain_outbound(&mut self) -> Vec<RelayEnvelopeDelivery> {
        self.outbound_queue.drain(..).collect()
    }

    /// Atomically persist the synchronized guest replica to an owner-private (`0600`) file via
    /// [`oms_platform_user::private::replace_file`] (`CS-49`).
    pub fn save_private_replica(&self, destination: &Path) -> Result<(), CollabError> {
        let doc = ReplicaSnapshotDocument {
            room_id: self.link.room_id.as_str(),
            role: self.effective_role,
            state: self.state.as_ref(),
            entries: &self.entries,
        };
        let encoded = serde_json::to_vec_pretty(&doc)
            .map_err(|err| CollabError::Protocol(format!("encode guest replica failed: {err}")))?;
        private::replace_file(destination, &encoded).map_err(|err| {
            CollabError::storage(format!("atomic private replica write failed: {err}"))
        })
    }

    fn apply_host_frame(&mut self, frame: HostCollabFrame) -> Result<Vec<GuestEvent>, CollabError> {
        match frame {
            HostCollabFrame::Welcome {
                proto,
                assigned_peer_id,
                role,
                state,
                entry_count,
            } => {
                if proto != COLLAB_PROTO {
                    return Err(CollabError::Protocol(format!(
                        "host protocol version {proto} != expected {COLLAB_PROTO}"
                    )));
                }
                if assigned_peer_id != self.config.local_peer_id {
                    return Err(CollabError::Protocol(format!(
                        "host welcome peer id {assigned_peer_id} != local peer id {}",
                        self.config.local_peer_id
                    )));
                }
                if usize::try_from(entry_count).unwrap_or(usize::MAX) > MAX_SNAPSHOT_ENTRIES {
                    return Err(CollabError::CapacityExceeded(format!(
                        "host welcome entry_count {entry_count} exceeds cap of {MAX_SNAPSHOT_ENTRIES}"
                    )));
                }
                self.effective_role = role;
                self.state = Some(state);
                self.pending_entries.clear();
                self.held_frames.clear();
                self.phase = GuestSyncPhase::SyncingSnapshot {
                    expected_entries: entry_count,
                    received_chunks: 0,
                };
                Ok(Vec::new())
            }
            HostCollabFrame::SnapshotChunk {
                entries, is_final, ..
            } => {
                let GuestSyncPhase::SyncingSnapshot {
                    expected_entries,
                    received_chunks,
                } = self.phase
                else {
                    return Err(CollabError::Protocol(
                        "received snapshot-chunk outside SyncingSnapshot phase".to_owned(),
                    ));
                };
                let new_total = self
                    .pending_entries
                    .len()
                    .checked_add(entries.len())
                    .ok_or_else(|| {
                        CollabError::CapacityExceeded("snapshot entry count overflow".to_owned())
                    })?;
                if new_total > MAX_SNAPSHOT_ENTRIES {
                    return Err(CollabError::CapacityExceeded(format!(
                        "snapshot exceeded cap of {MAX_SNAPSHOT_ENTRIES} entries"
                    )));
                }
                self.pending_entries.extend(entries);
                let next_chunks = received_chunks.checked_add(1).ok_or_else(|| {
                    CollabError::CapacityExceeded("snapshot chunk counter overflow".to_owned())
                })?;
                self.enqueue_guest_frame(GuestCollabFrame::SnapshotAck {
                    chunks_received: next_chunks,
                })?;

                if is_final {
                    self.entries = std::mem::take(&mut self.pending_entries);
                    self.phase = GuestSyncPhase::Live;
                    let mut events = vec![GuestEvent::SnapshotReady {
                        entry_count: self.entries.len(),
                        role: self.effective_role,
                    }];
                    let held: Vec<HostCollabFrame> = self.held_frames.drain(..).collect();
                    for buffered in held {
                        events.extend(self.apply_live_frame(buffered)?);
                    }
                    Ok(events)
                } else {
                    self.phase = GuestSyncPhase::SyncingSnapshot {
                        expected_entries,
                        received_chunks: next_chunks,
                    };
                    Ok(Vec::new())
                }
            }
            HostCollabFrame::Bye { reason } => {
                self.phase = GuestSyncPhase::Closed;
                Ok(vec![GuestEvent::RoomClosed { reason }])
            }
            other => match self.phase {
                GuestSyncPhase::SyncingSnapshot { .. } => {
                    if self.held_frames.len() >= self.config.max_held_frames {
                        return Err(CollabError::CapacityExceeded(format!(
                            "guest held frame buffer reached cap of {}",
                            self.config.max_held_frames
                        )));
                    }
                    self.held_frames.push_back(other);
                    Ok(Vec::new())
                }
                GuestSyncPhase::Live => self.apply_live_frame(other),
                GuestSyncPhase::AwaitingWelcome => Err(CollabError::Protocol(
                    "received live frame before host welcome".to_owned(),
                )),
                GuestSyncPhase::Closed => Err(CollabError::Protocol(
                    "received frame after collab room closed".to_owned(),
                )),
            },
        }
    }

    fn apply_live_frame(&mut self, frame: HostCollabFrame) -> Result<Vec<GuestEvent>, CollabError> {
        match frame {
            HostCollabFrame::Entry { entry } => {
                if self.entries.len() >= MAX_SNAPSHOT_ENTRIES {
                    return Err(CollabError::CapacityExceeded(format!(
                        "guest replica exceeded cap of {MAX_SNAPSHOT_ENTRIES} entries"
                    )));
                }
                self.entries.push(entry.clone());
                Ok(vec![GuestEvent::EntryAppended(entry)])
            }
            HostCollabFrame::Event { event } => Ok(vec![GuestEvent::EngineEvent(event)]),
            HostCollabFrame::State { state } => {
                self.state = Some(state.clone());
                Ok(vec![GuestEvent::StateUpdated(state)])
            }
            HostCollabFrame::UiRequest { request } => Ok(vec![GuestEvent::UiRequested(request)]),
            HostCollabFrame::UiRequestEnd { request_id } => {
                Ok(vec![GuestEvent::UiDismissed { request_id }])
            }
            HostCollabFrame::Notice { message } => Ok(vec![GuestEvent::Notice(message)]),
            HostCollabFrame::Error { message } => Ok(vec![GuestEvent::HostError(message)]),
            HostCollabFrame::Bye { reason } => {
                self.phase = GuestSyncPhase::Closed;
                Ok(vec![GuestEvent::RoomClosed { reason }])
            }
            HostCollabFrame::Welcome { .. } | HostCollabFrame::SnapshotChunk { .. } => {
                Err(CollabError::Protocol(
                    "unexpected welcome or snapshot-chunk in live frame applier".to_owned(),
                ))
            }
        }
    }

    fn require_control_live(&self) -> Result<(), CollabError> {
        if self.phase != GuestSyncPhase::Live {
            return Err(CollabError::Protocol(
                "guest cannot send interactive commands before sync completes".to_owned(),
            ));
        }
        if !self.effective_role.can_control() {
            return Err(CollabError::PermissionDenied(
                "view-only guest cannot send control commands".to_owned(),
            ));
        }
        Ok(())
    }

    fn enqueue_guest_frame(&mut self, guest_frame: GuestCollabFrame) -> Result<(), CollabError> {
        if self.outbound_queue.len() >= self.config.max_outbound_queue {
            return Err(CollabError::CapacityExceeded(format!(
                "guest outbound queue reached cap of {}",
                self.config.max_outbound_queue
            )));
        }
        let wire_frame = CollabFrame::Guest(guest_frame);
        let plaintext = serde_json::to_vec(&wire_frame)
            .map_err(|err| CollabError::Protocol(format!("serialize guest frame failed: {err}")))?;
        let envelope =
            self.cipher
                .seal_next(&self.link.room_id, self.config.local_peer_id, &plaintext)?;
        self.outbound_queue.push_back(RelayEnvelopeDelivery {
            target_peer_id: HOST_PEER_ID,
            envelope,
        });
        Ok(())
    }
}
