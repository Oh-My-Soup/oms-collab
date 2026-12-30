//! Remote guest client for joining an end-to-end encrypted collaborative session.
//!
//! [`CollabGuest`] connects to a room described by an authenticated v2 [`CollabLink`],
//! performs ephemeral X25519 + HKDF-SHA256 session agreement with the host, signs every
//! outbound frame with its ephemeral Ed25519 identity key, targets all outbound deliveries
//! strictly to [`crate::collab::RelayDeliveryTarget::Host`], verifies the host's Ed25519
//! signature on every inbound envelope BEFORE decrypting or updating anti-replay state,
//! tracks epoch-rotated broadcast keys (`Rekey`), reassembles ack-paced chunked snapshots
//! while buffering concurrent live frames within bounded limits (`CS-37`), enforces local
//! [`CollabRole`] restrictions, and optionally persists replica snapshots atomically to
//! private files via [`oms_platform_user::private::replace_file`] (`CS-49`).

use std::{collections::VecDeque, fmt, path::Path};

use oms_contracts::{EngineEvent, HostUiRequest, HostUiResponse, RunId};
use oms_platform_user::private;
use serde::Serialize;

use crate::{
    collab::{
        crypto::{
            AuthenticatedSealParams, CollabEnvelopeChannel, CollabEnvelopeCipher,
            SealedCollabEnvelope,
        },
        identity::{
            CollabDhSecret, CollabHandshakeHeader, CollabSigningKey, CollabVerifyingKey,
            SessionKeyContext, derive_session_keys,
        },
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
        next_chunk_index: u32,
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

struct PendingSnapshotAck {
    chunks_received: u32,
    cipher_before: CollabEnvelopeCipher,
    delivery: RelayEnvelopeDelivery,
}

/// Remote collaborative session guest maintaining a verified encrypted replica.
pub struct CollabGuest {
    link: CollabLink,
    config: CollabGuestConfig,
    host_verifying_key: CollabVerifyingKey,
    guest_signing_key: CollabSigningKey,
    g2h_cipher: CollabEnvelopeCipher,
    h2g_cipher: CollabEnvelopeCipher,
    broadcast_cipher: Option<CollabEnvelopeCipher>,
    broadcast_key_epoch: u64,
    effective_role: CollabRole,
    phase: GuestSyncPhase,
    state: Option<CollabSessionState>,
    entries: Vec<CollabEntry>,
    pending_entries: Vec<CollabEntry>,
    held_frames: VecDeque<HostCollabFrame>,
    outbound_queue: VecDeque<RelayEnvelopeDelivery>,
    pending_snapshot_ack: Option<PendingSnapshotAck>,
}

impl fmt::Debug for CollabGuest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollabGuest")
            .field("link", &self.link)
            .field("local_peer_id", &self.config.local_peer_id)
            .field("effective_role", &self.effective_role)
            .field("broadcast_key_epoch", &self.broadcast_key_epoch)
            .field("phase", &self.phase)
            .field("entry_count", &self.entries.len())
            .field("held_frames", &self.held_frames.len())
            .finish_non_exhaustive()
    }
}

impl CollabGuest {
    /// Create a guest bound to an authenticated v2 `link` and immediately enqueue its
    /// X25519-encrypted, Ed25519-signed `Hello` handshake targeted strictly to the host.
    pub fn connect(link: CollabLink, mut config: CollabGuestConfig) -> Result<Self, CollabError> {
        if config.local_peer_id == HOST_PEER_ID {
            return Err(CollabError::InvalidArgument(
                "guest local_peer_id must be >= 1".to_owned(),
            ));
        }
        let Some(auth) = link.auth else {
            return Err(CollabError::InvalidLink(
                "collab link is missing host identity keys and revocable invite_id".to_owned(),
            ));
        };
        config.max_held_frames = config.max_held_frames.clamp(1, MAX_GUEST_HELD_FRAMES);
        config.max_outbound_queue = config.max_outbound_queue.clamp(1, MAX_FRAME_QUEUE_DEPTH);

        let guest_signing_key = CollabSigningKey::generate()?;
        let guest_verifying_key = guest_signing_key.verifying_key();
        let guest_dh_secret = CollabDhSecret::generate()?;
        let guest_dh_public = guest_dh_secret.public_key();
        let dh_shared = guest_dh_secret.diffie_hellman(&auth.host_dh_public)?;
        let session_keys = derive_session_keys(
            &dh_shared,
            &SessionKeyContext {
                room_id: &link.room_id,
                invite_id: auth.invite_id,
                invite_secret: &link.room_key,
                peer_id: config.local_peer_id,
                guest_dh_public: &guest_dh_public,
                host_dh_public: &auth.host_dh_public,
                guest_verifying_key: &guest_verifying_key,
                host_verifying_key: &auth.host_public_key,
            },
        )?;

        let handshake = CollabHandshakeHeader {
            invite_id: auth.invite_id,
            guest_dh_public,
            guest_verifying_key,
        };

        let initial_role = link.role();
        let mut guest = Self {
            link,
            config,
            host_verifying_key: auth.host_public_key,
            guest_signing_key,
            g2h_cipher: CollabEnvelopeCipher::new(session_keys.guest_to_host),
            h2g_cipher: CollabEnvelopeCipher::new(session_keys.host_to_guest),
            broadcast_cipher: None,
            broadcast_key_epoch: 0,
            effective_role: initial_role,
            phase: GuestSyncPhase::AwaitingWelcome,
            state: None,
            entries: Vec::new(),
            pending_entries: Vec::new(),
            held_frames: VecDeque::new(),
            outbound_queue: VecDeque::new(),
            pending_snapshot_ack: None,
        };

        let write_token = guest
            .link
            .write_token
            .as_ref()
            .map(|token| WireWriteToken::new(token.to_base64url().to_string()));
        guest.enqueue_hello_frame(
            handshake,
            GuestCollabFrame::Hello {
                proto: COLLAB_PROTO,
                name: guest.config.display_name.clone(),
                write_token,
            },
        )?;
        Ok(guest)
    }

    /// Current sync lifecycle phase.
    pub const fn phase(&self) -> GuestSyncPhase {
        self.phase
    }

    /// Current active broadcast key rotation epoch received from the host (`0` before Welcome).
    pub const fn broadcast_key_epoch(&self) -> u64 {
        self.broadcast_key_epoch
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

    /// Verify the host's Ed25519 signature, authenticate channel/epoch/AAD, enforce strictly
    /// monotonic anti-replay, decrypt, and apply one inbound sealed host envelope.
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

        // Verify host Ed25519 signature FIRST so no room-key holder can forge host traffic.
        envelope.verify_sender_signature(&self.link.room_id, &self.host_verifying_key)?;

        let plaintext = match envelope.channel {
            CollabEnvelopeChannel::HostUnicast => {
                if envelope.target_peer_id != self.config.local_peer_id {
                    return Err(CollabError::CryptoFailed(format!(
                        "host unicast targeted peer {}, not local peer {}",
                        envelope.target_peer_id, self.config.local_peer_id
                    )));
                }
                if envelope.key_epoch != 0 {
                    return Err(CollabError::Protocol(
                        "host unicast envelope must carry key_epoch 0".to_owned(),
                    ));
                }
                self.h2g_cipher.open_verified_ordered(
                    envelope,
                    &self.link.room_id,
                    &self.host_verifying_key,
                )?
            }
            CollabEnvelopeChannel::HostBroadcast => {
                if envelope.target_peer_id != HOST_PEER_ID {
                    return Err(CollabError::Protocol(
                        "host broadcast envelope must carry target_peer_id 0".to_owned(),
                    ));
                }
                let Some(ref mut broadcast_cipher) = self.broadcast_cipher else {
                    return Err(CollabError::Protocol(
                        "received host broadcast before Welcome installed broadcast key".to_owned(),
                    ));
                };
                if envelope.key_epoch != self.broadcast_key_epoch {
                    return Err(CollabError::CryptoFailed(format!(
                        "host broadcast key epoch {} != active epoch {}",
                        envelope.key_epoch, self.broadcast_key_epoch
                    )));
                }
                broadcast_cipher.open_verified_ordered(
                    envelope,
                    &self.link.room_id,
                    &self.host_verifying_key,
                )?
            }
            CollabEnvelopeChannel::GuestHello | CollabEnvelopeChannel::GuestUnicast => {
                return Err(CollabError::Protocol(
                    "guest rejected guest-channel envelope".to_owned(),
                ));
            }
        };

        let frame: CollabFrame = serde_json::from_slice(&plaintext).map_err(|err| {
            CollabError::Protocol(format!("malformed host collab frame JSON: {err}"))
        })?;
        let CollabFrame::Host(host_frame) = frame else {
            return Err(CollabError::Protocol(
                "host sent guest-direction frame".to_owned(),
            ));
        };
        validate_host_frame_channel(envelope.channel, &host_frame)?;
        self.apply_host_frame(host_frame)
    }

    /// Drain all queued outbound sealed guest envelopes (each addressed strictly to
    /// [`crate::collab::RelayDeliveryTarget::Host`]).
    pub fn drain_outbound(&mut self) -> Vec<RelayEnvelopeDelivery> {
        let mut drained = Vec::with_capacity(self.queued_outbound_len());
        if let Some(ack) = self.pending_snapshot_ack.take() {
            drained.push(ack.delivery);
        }
        drained.extend(self.outbound_queue.drain(..));
        drained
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
                key_epoch,
                broadcast_key,
            } => {
                if self.phase != GuestSyncPhase::AwaitingWelcome {
                    return Err(CollabError::Protocol(
                        "received unexpected duplicate Welcome frame".to_owned(),
                    ));
                }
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
                if key_epoch == 0 {
                    return Err(CollabError::Protocol(
                        "host welcome key_epoch must be >= 1".to_owned(),
                    ));
                }
                if usize::try_from(entry_count).unwrap_or(usize::MAX) > MAX_SNAPSHOT_ENTRIES {
                    return Err(CollabError::CapacityExceeded(format!(
                        "host welcome entry_count {entry_count} exceeds cap of {MAX_SNAPSHOT_ENTRIES}"
                    )));
                }
                self.broadcast_cipher =
                    Some(CollabEnvelopeCipher::new(broadcast_key.to_room_key()));
                self.broadcast_key_epoch = key_epoch;
                self.effective_role = role;
                self.state = Some(state);
                self.pending_entries.clear();
                self.held_frames.clear();
                self.phase = GuestSyncPhase::SyncingSnapshot {
                    expected_entries: entry_count,
                    next_chunk_index: 0,
                };
                Ok(Vec::new())
            }
            HostCollabFrame::Rekey {
                key_epoch,
                broadcast_key,
            } => {
                if !matches!(
                    self.phase,
                    GuestSyncPhase::SyncingSnapshot { .. } | GuestSyncPhase::Live
                ) {
                    return Err(CollabError::Protocol(
                        "received Rekey outside active room phase".to_owned(),
                    ));
                }
                if key_epoch <= self.broadcast_key_epoch {
                    return Err(CollabError::Protocol(format!(
                        "rekey epoch {key_epoch} must exceed current epoch {}",
                        self.broadcast_key_epoch
                    )));
                }
                if let Some(ref mut cipher) = self.broadcast_cipher {
                    cipher.rotate_key_preserving_send_seq(broadcast_key.to_room_key());
                } else {
                    self.broadcast_cipher =
                        Some(CollabEnvelopeCipher::new(broadcast_key.to_room_key()));
                }
                self.broadcast_key_epoch = key_epoch;
                Ok(Vec::new())
            }
            HostCollabFrame::SnapshotChunk {
                chunk_index,
                entries,
                is_final,
            } => {
                let GuestSyncPhase::SyncingSnapshot {
                    expected_entries,
                    next_chunk_index,
                } = self.phase
                else {
                    return Err(CollabError::Protocol(
                        "received snapshot-chunk outside SyncingSnapshot phase".to_owned(),
                    ));
                };
                if chunk_index != next_chunk_index {
                    return Err(CollabError::Protocol(format!(
                        "snapshot chunk index {chunk_index} != next required index {next_chunk_index}"
                    )));
                }
                let next_chunk_index = next_chunk_index.checked_add(1).ok_or_else(|| {
                    CollabError::CapacityExceeded("snapshot chunk counter overflow".to_owned())
                })?;
                let new_total = self
                    .pending_entries
                    .len()
                    .checked_add(entries.len())
                    .ok_or_else(|| {
                        CollabError::CapacityExceeded("snapshot entry count overflow".to_owned())
                    })?;
                let expected_total = usize::try_from(expected_entries).unwrap_or(usize::MAX);
                if new_total > expected_total || new_total > MAX_SNAPSHOT_ENTRIES {
                    return Err(CollabError::CapacityExceeded(format!(
                        "snapshot accumulated {new_total} entries, exceeding announced count {expected_entries} or cap {MAX_SNAPSHOT_ENTRIES}"
                    )));
                }
                if is_final && new_total != expected_total {
                    return Err(CollabError::Protocol(format!(
                        "final snapshot chunk produced {new_total} entries, expected {expected_entries}"
                    )));
                }
                if !is_final && new_total == expected_total {
                    return Err(CollabError::Protocol(
                        "snapshot reached announced entry count before final chunk".to_owned(),
                    ));
                }
                if is_final {
                    self.preflight_held_frames(new_total)?;
                }
                self.enqueue_snapshot_ack(next_chunk_index)?;
                self.pending_entries.extend(entries);

                if is_final {
                    self.entries = std::mem::take(&mut self.pending_entries);
                    self.phase = GuestSyncPhase::Live;
                    let mut events = vec![GuestEvent::SnapshotReady {
                        entry_count: self.entries.len(),
                        role: self.effective_role,
                    }];
                    let held: Vec<HostCollabFrame> = self.held_frames.drain(..).collect();
                    for buffered in held {
                        events.extend(self.apply_prevalidated_live_frame(buffered));
                    }
                    Ok(events)
                } else {
                    self.phase = GuestSyncPhase::SyncingSnapshot {
                        expected_entries,
                        next_chunk_index,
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
        self.preflight_live_frame(&frame, self.entries.len())?;
        Ok(self.apply_prevalidated_live_frame(frame))
    }

    fn preflight_held_frames(&self, initial_entries: usize) -> Result<(), CollabError> {
        let mut projected_entries = initial_entries;
        for frame in &self.held_frames {
            self.preflight_live_frame(frame, projected_entries)?;
            if matches!(frame, HostCollabFrame::Entry { .. }) {
                projected_entries = projected_entries.checked_add(1).ok_or_else(|| {
                    CollabError::CapacityExceeded("guest replica entry count overflow".to_owned())
                })?;
            }
        }
        Ok(())
    }

    fn preflight_live_frame(
        &self,
        frame: &HostCollabFrame,
        current_entries: usize,
    ) -> Result<(), CollabError> {
        match frame {
            HostCollabFrame::Entry { .. } if current_entries >= MAX_SNAPSHOT_ENTRIES => {
                Err(CollabError::CapacityExceeded(format!(
                    "guest replica exceeded cap of {MAX_SNAPSHOT_ENTRIES} entries"
                )))
            }
            HostCollabFrame::Welcome { .. }
            | HostCollabFrame::SnapshotChunk { .. }
            | HostCollabFrame::Rekey { .. } => Err(CollabError::Protocol(
                "unexpected welcome, rekey, or snapshot-chunk in live frame applier".to_owned(),
            )),
            _ => Ok(()),
        }
    }

    fn apply_prevalidated_live_frame(&mut self, frame: HostCollabFrame) -> Vec<GuestEvent> {
        match frame {
            HostCollabFrame::Entry { entry } => {
                self.entries.push(entry.clone());
                vec![GuestEvent::EntryAppended(entry)]
            }
            HostCollabFrame::Event { event } => vec![GuestEvent::EngineEvent(event)],
            HostCollabFrame::State { state } => {
                self.state = Some(state.clone());
                vec![GuestEvent::StateUpdated(state)]
            }
            HostCollabFrame::UiRequest { request } => vec![GuestEvent::UiRequested(request)],
            HostCollabFrame::UiRequestEnd { request_id } => {
                vec![GuestEvent::UiDismissed { request_id }]
            }
            HostCollabFrame::Notice { message } => vec![GuestEvent::Notice(message)],
            HostCollabFrame::Error { message } => vec![GuestEvent::HostError(message)],
            HostCollabFrame::Bye { reason } => {
                self.phase = GuestSyncPhase::Closed;
                vec![GuestEvent::RoomClosed { reason }]
            }
            HostCollabFrame::Welcome { .. }
            | HostCollabFrame::SnapshotChunk { .. }
            | HostCollabFrame::Rekey { .. } => Vec::new(),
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

    fn queued_outbound_len(&self) -> usize {
        self.outbound_queue
            .len()
            .saturating_add(usize::from(self.pending_snapshot_ack.is_some()))
    }

    fn enqueue_snapshot_ack(&mut self, chunks_received: u32) -> Result<(), CollabError> {
        if let Some(pending) = &self.pending_snapshot_ack {
            if chunks_received <= pending.chunks_received {
                return Err(CollabError::Protocol(format!(
                    "snapshot ACK {chunks_received} did not advance past {}",
                    pending.chunks_received
                )));
            }
        } else if self.queued_outbound_len() >= self.config.max_outbound_queue {
            return Err(CollabError::CapacityExceeded(format!(
                "guest outbound queue reached cap of {}",
                self.config.max_outbound_queue
            )));
        }

        let cipher_before = self
            .pending_snapshot_ack
            .as_ref()
            .map_or_else(|| self.g2h_cipher.clone(), |pending| pending.cipher_before.clone());
        let mut next_cipher = cipher_before.clone();
        let wire_frame = CollabFrame::Guest(GuestCollabFrame::SnapshotAck { chunks_received });
        let plaintext = serde_json::to_vec(&wire_frame)
            .map_err(|err| CollabError::Protocol(format!("serialize guest frame failed: {err}")))?;
        let params = AuthenticatedSealParams {
            channel: CollabEnvelopeChannel::GuestUnicast,
            room_id: &self.link.room_id,
            key_epoch: 0,
            sender_peer_id: self.config.local_peer_id,
            target_peer_id: HOST_PEER_ID,
            handshake: None,
        };
        let envelope =
            next_cipher.seal_signed_next(&params, &self.guest_signing_key, &plaintext)?;
        let delivery = RelayEnvelopeDelivery::to_host(envelope);
        self.g2h_cipher = next_cipher;
        self.pending_snapshot_ack = Some(PendingSnapshotAck {
            chunks_received,
            cipher_before,
            delivery,
        });
        Ok(())
    }

    fn enqueue_hello_frame(
        &mut self,
        handshake: CollabHandshakeHeader,
        guest_frame: GuestCollabFrame,
    ) -> Result<(), CollabError> {
        if self.queued_outbound_len() >= self.config.max_outbound_queue {
            return Err(CollabError::CapacityExceeded(format!(
                "guest outbound queue reached cap of {}",
                self.config.max_outbound_queue
            )));
        }
        let wire_frame = CollabFrame::Guest(guest_frame);
        let plaintext = serde_json::to_vec(&wire_frame)
            .map_err(|err| CollabError::Protocol(format!("serialize guest hello failed: {err}")))?;
        let params = AuthenticatedSealParams {
            channel: CollabEnvelopeChannel::GuestHello,
            room_id: &self.link.room_id,
            key_epoch: 0,
            sender_peer_id: self.config.local_peer_id,
            target_peer_id: HOST_PEER_ID,
            handshake: Some(handshake),
        };
        let envelope =
            self.g2h_cipher
                .seal_signed_next(&params, &self.guest_signing_key, &plaintext)?;
        self.outbound_queue
            .push_back(RelayEnvelopeDelivery::to_host(envelope));
        Ok(())
    }

    fn enqueue_guest_frame(&mut self, guest_frame: GuestCollabFrame) -> Result<(), CollabError> {
        if self.queued_outbound_len() >= self.config.max_outbound_queue {
            return Err(CollabError::CapacityExceeded(format!(
                "guest outbound queue reached cap of {}",
                self.config.max_outbound_queue
            )));
        }
        let wire_frame = CollabFrame::Guest(guest_frame);
        let plaintext = serde_json::to_vec(&wire_frame)
            .map_err(|err| CollabError::Protocol(format!("serialize guest frame failed: {err}")))?;
        let params = AuthenticatedSealParams {
            channel: CollabEnvelopeChannel::GuestUnicast,
            room_id: &self.link.room_id,
            key_epoch: 0,
            sender_peer_id: self.config.local_peer_id,
            target_peer_id: HOST_PEER_ID,
            handshake: None,
        };
        let envelope =
            self.g2h_cipher
                .seal_signed_next(&params, &self.guest_signing_key, &plaintext)?;
        self.outbound_queue
            .push_back(RelayEnvelopeDelivery::to_host(envelope));
        Ok(())
    }
}

fn validate_host_frame_channel(
    channel: CollabEnvelopeChannel,
    frame: &HostCollabFrame,
) -> Result<(), CollabError> {
    match (channel, frame) {
        (
            CollabEnvelopeChannel::HostUnicast,
            HostCollabFrame::Welcome { .. }
            | HostCollabFrame::SnapshotChunk { .. }
            | HostCollabFrame::Rekey { .. }
            | HostCollabFrame::Error { .. }
            | HostCollabFrame::Bye { .. },
        )
        | (
            CollabEnvelopeChannel::HostBroadcast,
            HostCollabFrame::Entry { .. }
            | HostCollabFrame::Event { .. }
            | HostCollabFrame::State { .. }
            | HostCollabFrame::UiRequest { .. }
            | HostCollabFrame::UiRequestEnd { .. }
            | HostCollabFrame::Notice { .. }
            | HostCollabFrame::Bye { .. },
        ) => Ok(()),
        _ => Err(CollabError::Protocol(format!(
            "host frame is not permitted on channel {channel:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use oms_contracts::{BranchId, SessionId};

    use super::*;
    use crate::collab::{
        crypto::{CollabRoomKey, CollabWriteToken},
        identity::CollabInviteId,
        link::{CollabLinkAuth, format_authenticated_collab_link, parse_collab_link},
    };

    fn snapshot_entry(id: &str) -> CollabEntry {
        CollabEntry {
            id: id.to_owned(),
            parent_id: None,
            entry_type: "message".to_owned(),
            timestamp_unix_ms: 1,
            content: id.to_owned(),
            metadata: None,
        }
    }

    fn syncing_guest(expected_entries: u32) -> CollabGuest {
        let host_signing = CollabSigningKey::generate().unwrap();
        let host_dh = CollabDhSecret::generate().unwrap();
        let invite_key = CollabRoomKey::generate().unwrap();
        let auth = CollabLinkAuth {
            host_public_key: host_signing.verifying_key(),
            host_dh_public: host_dh.public_key(),
            invite_id: CollabInviteId::generate().unwrap(),
        };
        let raw = format_authenticated_collab_link(
            "wss://relay.example.test",
            &crate::collab::crypto::CollabRoomId::generate().unwrap(),
            &invite_key,
            None::<&CollabWriteToken>,
            &auth,
        )
        .unwrap();
        let mut guest = CollabGuest::connect(
            parse_collab_link(&raw).unwrap(),
            CollabGuestConfig::new(7, "snapshot-test").unwrap(),
        )
        .unwrap();
        let _hello = guest.drain_outbound();
        guest
            .apply_host_frame(HostCollabFrame::Welcome {
                proto: COLLAB_PROTO,
                assigned_peer_id: 7,
                role: CollabRole::ViewOnly,
                state: CollabSessionState {
                    session_id: SessionId::new(1),
                    branch_id: BranchId::new(1),
                    is_streaming: false,
                    queued_messages: 0,
                    model: None,
                    active_run_id: None,
                    participants: Vec::new(),
                },
                entry_count: expected_entries,
                key_epoch: 1,
                broadcast_key: crate::collab::protocol::WireBroadcastKey::from_key(
                    &CollabRoomKey::generate().unwrap(),
                ),
            })
            .unwrap();
        guest
    }

    #[test]
    fn snapshot_chunks_reject_gaps_duplicates_and_reordering_before_mutation() {
        let mut guest = syncing_guest(2);
        assert!(matches!(
            guest.apply_host_frame(HostCollabFrame::SnapshotChunk {
                chunk_index: 1,
                entries: vec![snapshot_entry("gap")],
                is_final: false,
            }),
            Err(CollabError::Protocol(_))
        ));
        assert_eq!(guest.pending_entries.len(), 0);
        assert_eq!(guest.drain_outbound().len(), 0);

        guest
            .apply_host_frame(HostCollabFrame::SnapshotChunk {
                chunk_index: 0,
                entries: vec![snapshot_entry("first")],
                is_final: false,
            })
            .unwrap();
        let _ack = guest.drain_outbound();
        assert!(matches!(
            guest.apply_host_frame(HostCollabFrame::SnapshotChunk {
                chunk_index: 0,
                entries: vec![snapshot_entry("duplicate")],
                is_final: true,
            }),
            Err(CollabError::Protocol(_))
        ));
        assert_eq!(guest.pending_entries, vec![snapshot_entry("first")]);
        assert_eq!(guest.drain_outbound().len(), 0);
    }

    #[test]
    fn snapshot_final_chunk_requires_exact_announced_entry_count() {
        let mut guest = syncing_guest(2);
        assert!(matches!(
            guest.apply_host_frame(HostCollabFrame::SnapshotChunk {
                chunk_index: 0,
                entries: vec![snapshot_entry("short")],
                is_final: true,
            }),
            Err(CollabError::Protocol(_))
        ));
        assert_eq!(guest.pending_entries.len(), 0);
        assert_eq!(guest.drain_outbound().len(), 0);

        assert!(matches!(
            guest.apply_host_frame(HostCollabFrame::SnapshotChunk {
                chunk_index: 0,
                entries: vec![
                    snapshot_entry("one"),
                    snapshot_entry("two"),
                    snapshot_entry("three"),
                ],
                is_final: true,
            }),
            Err(CollabError::CapacityExceeded(_))
        ));
        assert_eq!(guest.pending_entries.len(), 0);

        guest
            .apply_host_frame(HostCollabFrame::SnapshotChunk {
                chunk_index: 0,
                entries: vec![snapshot_entry("one")],
                is_final: false,
            })
            .unwrap();
        let _ack = guest.drain_outbound();
        let events = guest
            .apply_host_frame(HostCollabFrame::SnapshotChunk {
                chunk_index: 1,
                entries: vec![snapshot_entry("two")],
                is_final: true,
            })
            .unwrap();
        assert_eq!(guest.phase(), GuestSyncPhase::Live);
        assert_eq!(guest.entries().len(), 2);
        assert!(matches!(
            events.as_slice(),
            [GuestEvent::SnapshotReady { entry_count: 2, .. }]
        ));
    }

    #[test]
    fn cumulative_snapshot_ack_coalesces_at_outbound_capacity_one() {
        let mut guest = syncing_guest(2);
        guest.config.max_outbound_queue = 1;
        guest
            .apply_host_frame(HostCollabFrame::SnapshotChunk {
                chunk_index: 0,
                entries: vec![snapshot_entry("one")],
                is_final: false,
            })
            .unwrap();
        assert_eq!(
            guest
                .pending_snapshot_ack
                .as_ref()
                .map(|ack| ack.chunks_received),
            Some(1)
        );
        let events = guest
            .apply_host_frame(HostCollabFrame::SnapshotChunk {
                chunk_index: 1,
                entries: vec![snapshot_entry("two")],
                is_final: true,
            })
            .unwrap();
        assert_eq!(guest.phase(), GuestSyncPhase::Live);
        assert_eq!(
            guest
                .pending_snapshot_ack
                .as_ref()
                .map(|ack| ack.chunks_received),
            Some(2)
        );
        assert!(matches!(
            events.as_slice(),
            [GuestEvent::SnapshotReady { entry_count: 2, .. }]
        ));
        assert_eq!(guest.drain_outbound().len(), 1);
    }

    #[test]
    fn final_snapshot_preflights_held_frames_before_ack_or_replica_commit() {
        let expected_entries = u32::try_from(MAX_SNAPSHOT_ENTRIES).unwrap();
        let mut guest = syncing_guest(expected_entries);
        guest.pending_entries =
            vec![snapshot_entry("pending"); MAX_SNAPSHOT_ENTRIES.saturating_sub(1)];
        guest
            .held_frames
            .push_back(HostCollabFrame::Entry {
                entry: snapshot_entry("held"),
            });

        assert!(matches!(
            guest.apply_host_frame(HostCollabFrame::SnapshotChunk {
                chunk_index: 0,
                entries: vec![snapshot_entry("final")],
                is_final: true,
            }),
            Err(CollabError::CapacityExceeded(_))
        ));
        assert_eq!(
            guest.phase(),
            GuestSyncPhase::SyncingSnapshot {
                expected_entries,
                next_chunk_index: 0,
            }
        );
        assert_eq!(guest.pending_entries.len(), MAX_SNAPSHOT_ENTRIES - 1);
        assert!(guest.entries.is_empty());
        assert!(guest.pending_snapshot_ack.is_none());
        assert_eq!(guest.held_frames.len(), 1);
    }
}
