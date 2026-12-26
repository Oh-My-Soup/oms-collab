//! Authoritative collaborative session host hub.
//!
//! [`CollabHost`] owns the symmetric [`CollabRoomKey`], optional [`CollabWriteToken`],
//! bounded participant roster (`<= MAX_ROOM_PARTICIPANTS`), bounded outbound frame queue
//! (`<= MAX_FRAME_QUEUE_DEPTH`), mandatory [`PayloadRedactor`] (`oms-redaction-kernel`),
//! and the [`HostApprovalBoundary`] enforcing `RFC-0001 R16` (remote guests can NEVER forge
//! or resolve host approvals).

use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    sync::Arc,
};

use oms_contracts::{
    ApprovalDecision, ApprovalRequest, BranchId, EngineCommand, EngineEvent, HostUiRequest, RunId,
    SessionId,
};
use oms_sdk::{Clock, SystemClock, TrustedApprovalChannel, sanitize_terminal_text};

use crate::{
    collab::{
        approval_boundary::HostApprovalBoundary,
        crypto::{
            CollabEnvelopeCipher, CollabRoomId, CollabRoomKey, CollabWriteToken,
            SealedCollabEnvelope,
        },
        link::{CollabLink, format_collab_link, format_collab_web_link},
        protocol::{
            COLLAB_PROTO, CollabEntry, CollabFrame, CollabParticipant, CollabRole,
            CollabSessionState, GuestCollabFrame, HOST_PEER_ID, HostCollabFrame,
            MAX_FRAME_QUEUE_DEPTH, MAX_GUEST_PROMPT_BYTES, MAX_ROOM_PARTICIPANTS,
            SNAPSHOT_CHUNK_MAX_ENTRIES, SNAPSHOT_CHUNK_TARGET_BYTES, shrink_replicated_entry,
        },
        relay::RelayEnvelopeDelivery,
    },
    error::{CollabError, truncate_utf8_bytes},
    redaction::PayloadRedactor,
};

/// Configuration for hosting a collaborative session room.
#[derive(Debug, Clone)]
pub struct CollabHostConfig {
    /// Hosted session identity (`CS-27`).
    pub session_id: SessionId,
    /// Active conversation branch (`CS-27`).
    pub branch_id: BranchId,
    /// Host display name shown in the participant roster.
    pub host_name: String,
    /// Relay base URL used when rendering invite links.
    pub relay_url: String,
    /// Optional browser viewer base URL for web deep links.
    pub web_url: Option<String>,
    /// Maximum access level published by this room (`ViewOnly` mints no write token).
    pub max_role: CollabRole,
    /// Maximum total participants including the host (clamped to [`MAX_ROOM_PARTICIPANTS`]).
    pub max_participants: usize,
    /// Maximum queued outbound envelopes (clamped to [`MAX_FRAME_QUEUE_DEPTH`]).
    pub max_outbound_queue: usize,
}

impl CollabHostConfig {
    /// Create a host configuration with bounded defaults.
    pub fn new(
        session_id: SessionId,
        branch_id: BranchId,
        host_name: impl Into<String>,
        relay_url: impl Into<String>,
        max_role: CollabRole,
    ) -> Self {
        Self {
            session_id,
            branch_id,
            host_name: host_name.into(),
            relay_url: relay_url.into(),
            web_url: None,
            max_role,
            max_participants: MAX_ROOM_PARTICIPANTS,
            max_outbound_queue: MAX_FRAME_QUEUE_DEPTH,
        }
    }
}

/// Non-approval host action produced when an authorized [`CollabRole::Control`] guest submits
/// an interactive frame.
#[derive(Debug, Clone, PartialEq)]
pub enum HostGuestAction {
    /// Non-approval [`EngineCommand`] ready to dispatch into the runtime session coordinator.
    EngineCommand {
        from_peer_id: u32,
        command: EngineCommand,
    },
    /// Non-approval host slash command requested by a writable guest.
    SlashCommand {
        from_peer_id: u32,
        req_id: u64,
        command: String,
    },
    /// Guest acknowledged snapshot chunk progress (no engine mutation).
    SnapshotAck {
        from_peer_id: u32,
        chunks_received: u32,
    },
    /// Peer joined and was welcomed into the room.
    GuestJoined { participant: CollabParticipant },
}

/// Authoritative hub for a live end-to-end encrypted collaborative session.
pub struct CollabHost {
    room_id: CollabRoomId,
    room_key: CollabRoomKey,
    write_token: Option<CollabWriteToken>,
    cipher: CollabEnvelopeCipher,
    config: CollabHostConfig,
    redactor: PayloadRedactor,
    approval_boundary: HostApprovalBoundary,
    clock: Arc<dyn Clock>,
    participants: BTreeMap<u32, CollabParticipant>,
    outbound_queue: VecDeque<RelayEnvelopeDelivery>,
    is_streaming: bool,
    active_run_id: Option<RunId>,
    model: Option<String>,
    closed: bool,
}

impl fmt::Debug for CollabHost {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollabHost")
            .field("room_id", &self.room_id)
            .field("room_key", &self.room_key)
            .field("write_token", &self.write_token)
            .field("session_id", &self.config.session_id)
            .field("participant_count", &self.participants.len())
            .field("queued_outbound", &self.outbound_queue.len())
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl CollabHost {
    /// Open a new authoritative collab room with freshly generated cryptographic keys and a
    /// strict local [`TrustedApprovalChannel`] (`RFC-0001 R16`).
    pub fn start(
        config: CollabHostConfig,
        redactor: PayloadRedactor,
        trusted_approval_channel: Arc<dyn TrustedApprovalChannel>,
    ) -> Result<Self, CollabError> {
        Self::start_with_clock(
            config,
            redactor,
            trusted_approval_channel,
            Arc::new(SystemClock),
        )
    }

    /// Open a new collab room with an injected [`Clock`] for deterministic tests (`CS-52`).
    pub fn start_with_clock(
        mut config: CollabHostConfig,
        redactor: PayloadRedactor,
        trusted_approval_channel: Arc<dyn TrustedApprovalChannel>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CollabError> {
        config.max_participants = config.max_participants.clamp(1, MAX_ROOM_PARTICIPANTS);
        config.max_outbound_queue = config.max_outbound_queue.clamp(1, MAX_FRAME_QUEUE_DEPTH);

        let room_id = CollabRoomId::generate()?;
        let room_key = CollabRoomKey::generate()?;
        let write_token = match config.max_role {
            CollabRole::Control => Some(CollabWriteToken::generate()?),
            CollabRole::ViewOnly => None,
        };

        let mut participants = BTreeMap::new();
        let host_participant = CollabParticipant::new(
            HOST_PEER_ID,
            &config.host_name,
            true,
            CollabRole::Control,
            clock.now_unix_ms(),
        );
        participants.insert(HOST_PEER_ID, host_participant);

        let cipher = CollabEnvelopeCipher::new(room_key.clone());
        Ok(Self {
            room_id,
            room_key,
            write_token,
            cipher,
            config,
            redactor,
            approval_boundary: HostApprovalBoundary::new(trusted_approval_channel),
            clock,
            participants,
            outbound_queue: VecDeque::new(),
            is_streaming: false,
            active_run_id: None,
            model: None,
            closed: false,
        })
    }

    /// Validated room identifier.
    pub const fn room_id(&self) -> &CollabRoomId {
        &self.room_id
    }

    /// Maximum access role configured for this room.
    pub const fn max_role(&self) -> CollabRole {
        self.config.max_role
    }

    /// Whether the room has been stopped.
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// Borrow the local R16 [`HostApprovalBoundary`] for inspection or active-approval marking.
    pub const fn approval_boundary(&self) -> &HostApprovalBoundary {
        &self.approval_boundary
    }

    /// Mutably borrow the local R16 [`HostApprovalBoundary`].
    pub fn approval_boundary_mut(&mut self) -> &mut HostApprovalBoundary {
        &mut self.approval_boundary
    }

    /// Mint an invite [`CollabLink`] for `requested_role`, failing closed if `Control` is
    /// requested on a `ViewOnly` room.
    pub fn invite_link(&self, requested_role: CollabRole) -> Result<CollabLink, CollabError> {
        let token = match requested_role {
            CollabRole::ViewOnly => None,
            CollabRole::Control => {
                let Some(token) = &self.write_token else {
                    return Err(CollabError::PermissionDenied(
                        "this room publishes view-only access; control link unavailable".to_owned(),
                    ));
                };
                Some(token.clone())
            }
        };
        let compact = format_collab_link(
            &self.config.relay_url,
            &self.room_id,
            &self.room_key,
            token.as_ref(),
        )?;
        crate::collab::link::parse_collab_link(compact.as_str())
    }

    /// Format a browser deep link keeping room key and optional write token inside `#fragment`.
    pub fn web_invite_url(
        &self,
        requested_role: CollabRole,
    ) -> Result<zeroize::Zeroizing<String>, CollabError> {
        let Some(web_url) = &self.config.web_url else {
            return Err(CollabError::InvalidLink(
                "no collab web viewer base URL configured".to_owned(),
            ));
        };
        let token = match requested_role {
            CollabRole::ViewOnly => None,
            CollabRole::Control => {
                let Some(token) = &self.write_token else {
                    return Err(CollabError::PermissionDenied(
                        "this room publishes view-only access; control link unavailable".to_owned(),
                    ));
                };
                Some(token)
            }
        };
        format_collab_web_link(
            &self.config.relay_url,
            web_url,
            &self.room_id,
            &self.room_key,
            token,
        )
    }

    /// Snapshot of all current participants (host + connected guests).
    pub fn participants(&self) -> Vec<CollabParticipant> {
        self.participants.values().cloned().collect()
    }

    /// Build the current [`CollabSessionState`].
    pub fn session_state(&self) -> CollabSessionState {
        CollabSessionState {
            session_id: self.config.session_id,
            branch_id: self.config.branch_id,
            is_streaming: self.is_streaming,
            queued_messages: u32::try_from(self.outbound_queue.len()).unwrap_or(u32::MAX),
            model: self.model.clone(),
            active_run_id: self.active_run_id,
            participants: self.participants(),
        }
    }

    /// Update streaming state / active run metadata and broadcast the updated state frame.
    pub fn update_streaming_state(
        &mut self,
        is_streaming: bool,
        active_run_id: Option<RunId>,
        model: Option<String>,
    ) -> Result<(), CollabError> {
        self.ensure_open()?;
        self.is_streaming = is_streaming;
        self.active_run_id = active_run_id;
        self.model = model;
        let state = self.session_state();
        self.enqueue_host_frame(HOST_PEER_ID, HostCollabFrame::State { state })
    }

    /// Request a capability approval strictly on the host's local [`TrustedApprovalChannel`]
    /// (`RFC-0001 R16`).
    ///
    /// Broadcasts only a non-actionable read-only status notice to guests (`HostCollabFrame::Notice`)
    /// so guests know the host is waiting for local operator approval without receiving the
    /// `approval_id`, `AuthorizationBinding`, or any means to answer it.
    pub async fn request_host_approval(
        &mut self,
        request: ApprovalRequest,
    ) -> Result<ApprovalDecision, CollabError> {
        self.ensure_open()?;
        if self.outbound_queue.len() < self.config.max_outbound_queue {
            self.enqueue_host_frame(
                HOST_PEER_ID,
                HostCollabFrame::Notice {
                    message: "Host is awaiting local security approval.".to_owned(),
                },
            )?;
        }
        self.approval_boundary
            .request_local_host_approval(request)
            .await
    }

    /// Broadcast a non-security [`HostUiRequest`] (never an `ApprovalRequest`) to guests.
    pub fn broadcast_host_ui_request(&mut self, request: HostUiRequest) -> Result<(), CollabError> {
        self.ensure_open()?;
        let scrubbed_request = self.redact_host_ui_request(request)?;
        self.approval_boundary
            .register_guest_ui_request(scrubbed_request.clone())?;
        self.enqueue_host_frame(
            HOST_PEER_ID,
            HostCollabFrame::UiRequest {
                request: scrubbed_request,
            },
        )
    }

    /// Dismiss a pending non-security [`HostUiRequest`] and notify guests.
    pub fn dismiss_host_ui_request(&mut self, request_id: &str) -> Result<(), CollabError> {
        self.ensure_open()?;
        self.approval_boundary.dismiss_guest_ui_request(request_id);
        self.enqueue_host_frame(
            HOST_PEER_ID,
            HostCollabFrame::UiRequestEnd {
                request_id: request_id.to_owned(),
            },
        )
    }

    /// Redact, shrink to `<= 1 MiB`, encrypt, and enqueue an appended transcript entry.
    pub fn broadcast_entry(&mut self, entry: &CollabEntry) -> Result<(), CollabError> {
        self.ensure_open()?;
        let redacted = self.redact_entry(entry)?;
        let (bounded, _) = shrink_replicated_entry(&redacted)?;
        self.enqueue_host_frame(HOST_PEER_ID, HostCollabFrame::Entry { entry: bounded })
    }

    /// Redact, encrypt, and enqueue a public [`EngineEvent`].
    pub fn broadcast_event(&mut self, event: &EngineEvent) -> Result<(), CollabError> {
        self.ensure_open()?;
        let scrubbed = self.redact_engine_event(event)?;
        self.enqueue_host_frame(HOST_PEER_ID, HostCollabFrame::Event { event: scrubbed })
    }

    /// Decrypt, authenticate, anti-replay verify, and handle one inbound sealed guest envelope.
    ///
    /// Enforces:
    /// 1. Valid guest peer ID (`!= 0`), valid room AAD, valid AES-256-GCM tag, monotonic seq.
    /// 2. Protocol version match (`COLLAB_PROTO`), bounded participant count, constant-time
    ///    write token authentication for `Control` vs `ViewOnly`.
    /// 3. Strict `RFC-0001 R16` isolation via [`HostApprovalBoundary::validate_guest_frame`].
    /// 4. Safe translation to non-approval [`EngineCommand`] values only.
    pub fn handle_sealed_guest_envelope(
        &mut self,
        envelope: &SealedCollabEnvelope,
        initial_snapshot: &[CollabEntry],
    ) -> Result<HostGuestAction, CollabError> {
        self.ensure_open()?;
        if envelope.sender_peer_id == HOST_PEER_ID {
            return Err(CollabError::Protocol(
                "guest envelope cannot use reserved host peer id 0".to_owned(),
            ));
        }

        let plaintext = self.cipher.open_ordered(envelope, &self.room_id)?;
        let frame: CollabFrame = serde_json::from_slice(&plaintext).map_err(|err| {
            CollabError::Protocol(format!("malformed guest collab frame JSON: {err}"))
        })?;
        let CollabFrame::Guest(guest_frame) = frame else {
            return Err(CollabError::Protocol(
                "guest peer sent host-direction frame".to_owned(),
            ));
        };

        self.handle_guest_frame(envelope.sender_peer_id, guest_frame, initial_snapshot)
    }

    /// Remove a departed guest from the roster, anti-replay window, and broadcast updated state.
    pub fn remove_guest(&mut self, peer_id: u32) -> Result<bool, CollabError> {
        if peer_id == HOST_PEER_ID {
            return Err(CollabError::InvalidArgument(
                "cannot remove host peer id 0".to_owned(),
            ));
        }
        let existed = self.participants.remove(&peer_id).is_some();
        self.cipher.clear_sender(peer_id);
        self.outbound_queue
            .retain(|delivery| delivery.target_peer_id != peer_id);
        if existed && !self.closed && self.outbound_queue.len() < self.config.max_outbound_queue {
            let state = self.session_state();
            self.enqueue_host_frame(HOST_PEER_ID, HostCollabFrame::State { state })?;
        }
        Ok(existed)
    }

    /// Drain all queued outbound sealed envelopes for delivery to [`crate::collab::CollabRelayClient`].
    pub fn drain_outbound(&mut self) -> Vec<RelayEnvelopeDelivery> {
        self.outbound_queue.drain(..).collect()
    }

    /// Current number of queued outbound sealed envelopes.
    pub fn queued_outbound_len(&self) -> usize {
        self.outbound_queue.len()
    }

    /// Stop the room gracefully, broadcasting a `Bye` frame before marking closed.
    pub fn stop(&mut self, reason: impl Into<String>) -> Result<(), CollabError> {
        if self.closed {
            return Ok(());
        }
        let reason_text = truncate_utf8_bytes(&sanitize_terminal_text(&reason.into()), 256);
        if self.outbound_queue.len() >= self.config.max_outbound_queue {
            self.outbound_queue.pop_front();
        }
        self.enqueue_host_frame(
            HOST_PEER_ID,
            HostCollabFrame::Bye {
                reason: reason_text,
            },
        )?;
        self.closed = true;
        Ok(())
    }

    fn handle_guest_frame(
        &mut self,
        peer_id: u32,
        frame: GuestCollabFrame,
        initial_snapshot: &[CollabEntry],
    ) -> Result<HostGuestAction, CollabError> {
        if let GuestCollabFrame::Hello {
            proto,
            name,
            write_token,
        } = frame
        {
            return self.handle_guest_hello(
                peer_id,
                proto,
                &name,
                write_token.as_ref(),
                initial_snapshot,
            );
        }

        let Some(participant) = self.participants.get(&peer_id) else {
            return Err(CollabError::PermissionDenied(format!(
                "peer {peer_id} has not completed hello handshake"
            )));
        };
        let role = participant.role;

        // Enforce R16 approval isolation and role permissions before any command translation.
        self.approval_boundary.validate_guest_frame(role, &frame)?;

        match frame {
            GuestCollabFrame::Prompt { text, .. } => {
                if text.len() > MAX_GUEST_PROMPT_BYTES {
                    return Err(CollabError::FrameTooLarge {
                        actual_bytes: text.len(),
                        limit_bytes: MAX_GUEST_PROMPT_BYTES,
                    });
                }
                let cleaned = sanitize_terminal_text(&text);
                Ok(HostGuestAction::EngineCommand {
                    from_peer_id: peer_id,
                    command: EngineCommand::SubmitUserMessage {
                        session_id: self.config.session_id,
                        text: cleaned,
                        attachments: Vec::new(),
                    },
                })
            }
            GuestCollabFrame::Steer { run_id, text } => {
                if text.len() > MAX_GUEST_PROMPT_BYTES {
                    return Err(CollabError::FrameTooLarge {
                        actual_bytes: text.len(),
                        limit_bytes: MAX_GUEST_PROMPT_BYTES,
                    });
                }
                Ok(HostGuestAction::EngineCommand {
                    from_peer_id: peer_id,
                    command: EngineCommand::SteerTurn {
                        session_id: self.config.session_id,
                        run_id,
                        text: sanitize_terminal_text(&text),
                    },
                })
            }
            GuestCollabFrame::Cancel { run_id, reason } => Ok(HostGuestAction::EngineCommand {
                from_peer_id: peer_id,
                command: EngineCommand::CancelTurn {
                    session_id: self.config.session_id,
                    run_id,
                    reason: truncate_utf8_bytes(&sanitize_terminal_text(&reason), 256),
                },
            }),
            GuestCollabFrame::UiResponse { response } => Ok(HostGuestAction::EngineCommand {
                from_peer_id: peer_id,
                command: EngineCommand::RespondHostUi { response },
            }),
            GuestCollabFrame::SlashCommand { req_id, command } => {
                if command.len() > 4096 {
                    return Err(CollabError::FrameTooLarge {
                        actual_bytes: command.len(),
                        limit_bytes: 4096,
                    });
                }
                Ok(HostGuestAction::SlashCommand {
                    from_peer_id: peer_id,
                    req_id,
                    command: sanitize_terminal_text(&command),
                })
            }
            GuestCollabFrame::SnapshotAck { chunks_received } => Ok(HostGuestAction::SnapshotAck {
                from_peer_id: peer_id,
                chunks_received,
            }),
            GuestCollabFrame::Hello { .. } | GuestCollabFrame::AttemptApprovalDecision { .. } => {
                Err(CollabError::ApprovalIsolationViolation(
                    "forbidden frame reached post-validation dispatch".to_owned(),
                ))
            }
        }
    }

    fn handle_guest_hello(
        &mut self,
        peer_id: u32,
        proto: u32,
        raw_name: &str,
        presented_token: Option<&crate::collab::protocol::WireWriteToken>,
        initial_snapshot: &[CollabEntry],
    ) -> Result<HostGuestAction, CollabError> {
        if proto != COLLAB_PROTO {
            return Err(CollabError::Protocol(format!(
                "unsupported collab protocol version {proto}; expected {COLLAB_PROTO}"
            )));
        }
        if !self.participants.contains_key(&peer_id)
            && self.participants.len() >= self.config.max_participants
        {
            return Err(CollabError::CapacityExceeded(format!(
                "room reached participant limit of {}",
                self.config.max_participants
            )));
        }

        let role = self.authenticate_guest_role(presented_token)?;
        let participant =
            CollabParticipant::new(peer_id, raw_name, false, role, self.clock.now_unix_ms());
        self.participants.insert(peer_id, participant.clone());

        // Redact and shrink all initial snapshot entries before enqueuing Welcome + chunks.
        let mut prepared_entries = Vec::with_capacity(initial_snapshot.len());
        for entry in initial_snapshot {
            let redacted = self.redact_entry(entry)?;
            let (bounded, _) = shrink_replicated_entry(&redacted)?;
            prepared_entries.push(bounded);
        }

        let entry_count = u32::try_from(prepared_entries.len()).unwrap_or(u32::MAX);
        let state = self.session_state();
        self.enqueue_host_frame(
            peer_id,
            HostCollabFrame::Welcome {
                proto: COLLAB_PROTO,
                assigned_peer_id: peer_id,
                role,
                state,
                entry_count,
            },
        )?;

        self.enqueue_snapshot_chunks(peer_id, &prepared_entries)?;
        Ok(HostGuestAction::GuestJoined { participant })
    }

    fn authenticate_guest_role(
        &self,
        presented_token: Option<&crate::collab::protocol::WireWriteToken>,
    ) -> Result<CollabRole, CollabError> {
        let Some(wire_token) = presented_token else {
            return Ok(CollabRole::ViewOnly);
        };
        let Some(expected) = &self.write_token else {
            return Err(CollabError::PermissionDenied(
                "write token rejected: room is configured for view-only access".to_owned(),
            ));
        };
        let decoded = CollabWriteToken::from_base64url(wire_token.as_str()).map_err(|_| {
            CollabError::PermissionDenied("malformed write token in guest hello".to_owned())
        })?;
        if expected.ct_eq_token(&decoded) {
            Ok(CollabRole::Control)
        } else {
            Err(CollabError::PermissionDenied(
                "invalid write token in guest hello".to_owned(),
            ))
        }
    }

    fn enqueue_snapshot_chunks(
        &mut self,
        target_peer_id: u32,
        entries: &[CollabEntry],
    ) -> Result<(), CollabError> {
        if entries.is_empty() {
            return self.enqueue_host_frame(
                target_peer_id,
                HostCollabFrame::SnapshotChunk {
                    chunk_index: 0,
                    entries: Vec::new(),
                    is_final: true,
                },
            );
        }

        let mut chunk: Vec<CollabEntry> = Vec::new();
        let mut chunk_bytes: usize = 0;
        let mut chunk_index: u32 = 0;

        for (idx, entry) in entries.iter().enumerate() {
            let entry_bytes = serde_json::to_vec(entry)
                .map_err(|err| CollabError::Protocol(format!("serialize entry failed: {err}")))?
                .len();
            let would_exceed = !chunk.is_empty()
                && (chunk.len() >= SNAPSHOT_CHUNK_MAX_ENTRIES
                    || chunk_bytes.saturating_add(entry_bytes) > SNAPSHOT_CHUNK_TARGET_BYTES);
            if would_exceed {
                let outgoing = std::mem::take(&mut chunk);
                self.enqueue_host_frame(
                    target_peer_id,
                    HostCollabFrame::SnapshotChunk {
                        chunk_index,
                        entries: outgoing,
                        is_final: false,
                    },
                )?;
                chunk_index = chunk_index.checked_add(1).ok_or_else(|| {
                    CollabError::CapacityExceeded("snapshot chunk counter overflowed".to_owned())
                })?;
                chunk_bytes = 0;
            }
            chunk.push(entry.clone());
            chunk_bytes = chunk_bytes.saturating_add(entry_bytes);
            if idx.saturating_add(1) == entries.len() {
                let outgoing = std::mem::take(&mut chunk);
                self.enqueue_host_frame(
                    target_peer_id,
                    HostCollabFrame::SnapshotChunk {
                        chunk_index,
                        entries: outgoing,
                        is_final: true,
                    },
                )?;
            }
        }
        Ok(())
    }

    fn enqueue_host_frame(
        &mut self,
        target_peer_id: u32,
        host_frame: HostCollabFrame,
    ) -> Result<(), CollabError> {
        if self.outbound_queue.len() >= self.config.max_outbound_queue {
            return Err(CollabError::CapacityExceeded(format!(
                "outbound collab frame queue reached cap of {}",
                self.config.max_outbound_queue
            )));
        }
        let wire_frame = CollabFrame::Host(host_frame);
        let plaintext = serde_json::to_vec(&wire_frame)
            .map_err(|err| CollabError::Protocol(format!("serialize host frame failed: {err}")))?;
        // Final mandatory redaction guard on the serialized payload bytes before encryption (CS-55).
        let scrubbed = self.redactor.redact_bytes(&plaintext)?;
        let envelope = self
            .cipher
            .seal_next(&self.room_id, HOST_PEER_ID, &scrubbed.value)?;
        self.outbound_queue.push_back(RelayEnvelopeDelivery {
            target_peer_id,
            envelope,
        });
        Ok(())
    }

    fn redact_entry(&self, entry: &CollabEntry) -> Result<CollabEntry, CollabError> {
        let content = self.redactor.redact_str(&entry.content)?.value;
        let metadata = match &entry.metadata {
            Some(meta) => Some(self.redactor.redact_json_value(meta)?.value),
            None => None,
        };
        Ok(CollabEntry {
            id: entry.id.clone(),
            parent_id: entry.parent_id.clone(),
            entry_type: entry.entry_type.clone(),
            timestamp_unix_ms: entry.timestamp_unix_ms,
            content,
            metadata,
        })
    }

    fn redact_engine_event(&self, event: &EngineEvent) -> Result<EngineEvent, CollabError> {
        let json = serde_json::to_value(event)
            .map_err(|err| CollabError::Protocol(format!("encode engine event failed: {err}")))?;
        let scrubbed = self.redactor.redact_json_value(&json)?.value;
        serde_json::from_value(scrubbed)
            .map_err(|err| CollabError::Protocol(format!("decode redacted event failed: {err}")))
    }

    fn redact_host_ui_request(&self, request: HostUiRequest) -> Result<HostUiRequest, CollabError> {
        match request {
            HostUiRequest::SelectOption {
                request_id,
                prompt,
                options,
            } => {
                let mut scrubbed_options = Vec::with_capacity(options.len());
                for option in options {
                    scrubbed_options.push(self.redactor.redact_str(&option)?.value);
                }
                Ok(HostUiRequest::SelectOption {
                    request_id,
                    prompt: self.redactor.redact_str(&prompt)?.value,
                    options: scrubbed_options,
                })
            }
            HostUiRequest::PromptInput {
                request_id,
                prompt,
                placeholder,
            } => Ok(HostUiRequest::PromptInput {
                request_id,
                prompt: self.redactor.redact_str(&prompt)?.value,
                placeholder: match placeholder {
                    Some(text) => Some(self.redactor.redact_str(&text)?.value),
                    None => None,
                },
            }),
            HostUiRequest::Notify {
                request_id,
                title,
                body,
            } => Ok(HostUiRequest::Notify {
                request_id,
                title: self.redactor.redact_str(&title)?.value,
                body: self.redactor.redact_str(&body)?.value,
            }),
        }
    }

    fn ensure_open(&self) -> Result<(), CollabError> {
        if self.closed {
            Err(CollabError::Protocol(
                "collab host room is closed".to_owned(),
            ))
        } else {
            Ok(())
        }
    }
}
