//! Authoritative collaborative session host hub.
//!
//! [`CollabHost`] owns the host's Ed25519 identity signing key, X25519 key-agreement secret,
//! epoch-rotated broadcast [`CollabRoomKey`], individually revocable invite credentials,
//! per-peer authenticated X25519/HKDF/Ed25519 sessions with bounded per-peer outbound queues
//! and ack-paced snapshot streaming (`<= MAX_FRAME_QUEUE_DEPTH`), bounded participant roster
//! (`<= MAX_ROOM_PARTICIPANTS`), mandatory [`PayloadRedactor`] (`oms-redaction-kernel`), and
//! the [`HostApprovalBoundary`] enforcing `RFC-0001 R16` (remote guests can NEVER forge or
//! resolve host approvals).

mod admission;
mod peer_state;
mod redaction;

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt,
    sync::Arc,
};

use oms_contracts::{
    ApprovalDecision, ApprovalRequest, BranchId, EngineCommand, EngineEvent, HostUiRequest, RunId,
    SessionId,
};
use oms_sdk::{Clock, SystemClock, TrustedApprovalChannel, sanitize_terminal_text};

use self::peer_state::{IssuedInvite, PeerSession, QueuedDelivery};
use crate::{
    collab::{
        approval_boundary::HostApprovalBoundary,
        crypto::{
            AuthenticatedSealParams, CollabEnvelopeChannel, CollabEnvelopeCipher, CollabRoomId,
            CollabRoomKey, CollabWriteToken, SealedCollabEnvelope,
        },
        identity::{
            CollabDhPublicKey, CollabDhSecret, CollabInviteId, CollabSigningKey,
            CollabVerifyingKey, VERIFYING_KEY_BYTES,
        },
        link::{
            CollabLink, CollabLinkAuth, format_authenticated_collab_link,
            format_authenticated_collab_web_link, parse_collab_link,
        },
        protocol::{
            CollabEntry, CollabFrame, CollabParticipant, CollabRole, CollabSessionState,
            HOST_PEER_ID, HostCollabFrame, MAX_FRAME_QUEUE_DEPTH, MAX_ISSUED_INVITES,
            MAX_REVOKED_CREDENTIALS, MAX_ROOM_PARTICIPANTS, WireBroadcastKey,
            shrink_replicated_entry,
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
    /// Maximum queued outbound envelopes per broadcast stream or per peer (clamped to
    /// [`MAX_FRAME_QUEUE_DEPTH`]).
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
    /// Guest acknowledged snapshot chunk progress (advancing ack-paced chunk delivery).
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
    host_signing_key: CollabSigningKey,
    host_dh_secret: CollabDhSecret,
    broadcast_key: CollabRoomKey,
    broadcast_key_epoch: u64,
    broadcast_cipher: CollabEnvelopeCipher,
    config: CollabHostConfig,
    redactor: PayloadRedactor,
    approval_boundary: HostApprovalBoundary,
    clock: Arc<dyn Clock>,
    participants: BTreeMap<u32, CollabParticipant>,
    peer_sessions: BTreeMap<u32, PeerSession>,
    issued_invites: BTreeMap<CollabInviteId, IssuedInvite>,
    revoked_peers: BTreeSet<u32>,
    revoked_guest_keys: BTreeSet<[u8; VERIFYING_KEY_BYTES]>,
    broadcast_queue: VecDeque<QueuedDelivery>,
    next_enqueue_order: u64,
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
            .field("host_public_key", &self.host_signing_key.verifying_key())
            .field("broadcast_key", &self.broadcast_key)
            .field("broadcast_key_epoch", &self.broadcast_key_epoch)
            .field("session_id", &self.config.session_id)
            .field("participant_count", &self.participants.len())
            .field("issued_invite_count", &self.issued_invites.len())
            .field("queued_broadcast", &self.broadcast_queue.len())
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl CollabHost {
    /// Open a new authoritative collab room with freshly generated Ed25519/X25519/AES keys
    /// and a strict local [`TrustedApprovalChannel`] (`RFC-0001 R16`).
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
        let host_signing_key = CollabSigningKey::generate()?;
        let host_dh_secret = CollabDhSecret::generate()?;
        let broadcast_key = CollabRoomKey::generate()?;

        let mut participants = BTreeMap::new();
        let host_participant = CollabParticipant::new(
            HOST_PEER_ID,
            &config.host_name,
            true,
            CollabRole::Control,
            clock.now_unix_ms(),
        );
        participants.insert(HOST_PEER_ID, host_participant);

        let broadcast_cipher = CollabEnvelopeCipher::new(broadcast_key.clone());
        Ok(Self {
            room_id,
            host_signing_key,
            host_dh_secret,
            broadcast_key,
            broadcast_key_epoch: 1,
            broadcast_cipher,
            config,
            redactor,
            approval_boundary: HostApprovalBoundary::new(trusted_approval_channel),
            clock,
            participants,
            peer_sessions: BTreeMap::new(),
            issued_invites: BTreeMap::new(),
            revoked_peers: BTreeSet::new(),
            revoked_guest_keys: BTreeSet::new(),
            broadcast_queue: VecDeque::new(),
            next_enqueue_order: 1,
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

    /// Authoritative host Ed25519 verifying key authenticating every host envelope.
    pub fn host_public_key(&self) -> CollabVerifyingKey {
        self.host_signing_key.verifying_key()
    }

    /// Authoritative host X25519 public key used for per-peer session agreement.
    pub fn host_dh_public_key(&self) -> CollabDhPublicKey {
        self.host_dh_secret.public_key()
    }

    /// Current broadcast key rotation epoch (`>= 1`, incremented on every participant removal).
    pub const fn broadcast_key_epoch(&self) -> u64 {
        self.broadcast_key_epoch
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

    /// Mint an individually revocable authenticated [`CollabLink`] for `requested_role`,
    /// failing closed if `Control` is requested on a `ViewOnly` room or invite capacity is reached.
    pub fn invite_link(&mut self, requested_role: CollabRole) -> Result<CollabLink, CollabError> {
        let (invite_id, invite_key, write_token) = self.mint_invite_credential(requested_role)?;
        let auth = self.link_auth(invite_id);
        let compact = format_authenticated_collab_link(
            &self.config.relay_url,
            &self.room_id,
            &invite_key,
            write_token.as_ref(),
            &auth,
        )?;
        parse_collab_link(compact.as_str())
    }

    /// Format a browser deep link carrying an individually revocable invite strictly inside `#fragment`.
    pub fn web_invite_url(
        &mut self,
        requested_role: CollabRole,
    ) -> Result<zeroize::Zeroizing<String>, CollabError> {
        let Some(web_url) = self.config.web_url.clone() else {
            return Err(CollabError::InvalidLink(
                "no collab web viewer base URL configured".to_owned(),
            ));
        };
        let (invite_id, invite_key, write_token) = self.mint_invite_credential(requested_role)?;
        let auth = self.link_auth(invite_id);
        format_authenticated_collab_web_link(
            &self.config.relay_url,
            &web_url,
            &self.room_id,
            &invite_key,
            write_token.as_ref(),
            &auth,
        )
    }

    /// Explicitly revoke an issued invite credential by [`CollabInviteId`] so it cannot be
    /// used to join or rejoin the room. If a guest is currently connected under this invite,
    /// that guest is also removed and remaining peers are rekeyed.
    pub fn revoke_invite(&mut self, invite_id: &CollabInviteId) -> Result<bool, CollabError> {
        let (was_active, active_peer) = {
            let Some(record) = self.issued_invites.get_mut(invite_id) else {
                return Ok(false);
            };
            let was_active = !record.revoked;
            record.revoked = true;
            (was_active, record.claimed_by_peer)
        };
        if let Some(peer_id) = active_peer {
            if self.participants.contains_key(&peer_id) {
                let _ = self.remove_guest(peer_id)?;
                return Ok(true);
            }
        }
        Ok(was_active)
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
            queued_messages: u32::try_from(self.queued_outbound_len()).unwrap_or(u32::MAX),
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
        self.enqueue_broadcast_frame(HostCollabFrame::State { state })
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
        if self.broadcast_queue.len() < self.config.max_outbound_queue {
            self.enqueue_broadcast_frame(HostCollabFrame::Notice {
                message: "Host is awaiting local security approval.".to_owned(),
            })?;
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
        self.enqueue_broadcast_frame(HostCollabFrame::UiRequest {
            request: scrubbed_request,
        })
    }

    /// Dismiss a pending non-security [`HostUiRequest`] and notify guests.
    pub fn dismiss_host_ui_request(&mut self, request_id: &str) -> Result<(), CollabError> {
        self.ensure_open()?;
        self.approval_boundary.dismiss_guest_ui_request(request_id);
        self.enqueue_broadcast_frame(HostCollabFrame::UiRequestEnd {
            request_id: request_id.to_owned(),
        })
    }

    /// Redact, shrink to `<= 1 MiB`, encrypt, sign, and enqueue an appended transcript entry.
    pub fn broadcast_entry(&mut self, entry: &CollabEntry) -> Result<(), CollabError> {
        self.ensure_open()?;
        let redacted = self.redact_entry(entry)?;
        let (bounded, _) = shrink_replicated_entry(&redacted)?;
        self.enqueue_broadcast_frame(HostCollabFrame::Entry { entry: bounded })
    }

    /// Redact, encrypt, sign, and enqueue a public [`EngineEvent`].
    pub fn broadcast_event(&mut self, event: &EngineEvent) -> Result<(), CollabError> {
        self.ensure_open()?;
        let scrubbed = self.redact_engine_event(event)?;
        self.enqueue_broadcast_frame(HostCollabFrame::Event { event: scrubbed })
    }

    /// Verify Ed25519 signature, decrypt with the peer's unique X25519+HKDF `g2h` subkey,
    /// enforce monotonic anti-replay, and handle one inbound sealed guest envelope.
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
        if envelope.target_peer_id != HOST_PEER_ID {
            return Err(CollabError::Protocol(
                "guest envelope must target host peer id 0".to_owned(),
            ));
        }

        match envelope.channel {
            CollabEnvelopeChannel::GuestHello => {
                self.handle_guest_hello_envelope(envelope, initial_snapshot)
            }
            CollabEnvelopeChannel::GuestUnicast => self.handle_guest_unicast_envelope(envelope),
            CollabEnvelopeChannel::HostBroadcast | CollabEnvelopeChannel::HostUnicast => Err(
                CollabError::Protocol("guest peer sent host-channel envelope".to_owned()),
            ),
        }
    }

    /// Cryptographically revoke and remove a guest from the room:
    /// 1. Removes the peer from the roster, active sessions, and pending queues.
    /// 2. Permanently revokes the peer ID, its Ed25519 guest key, and its [`CollabInviteId`].
    /// 3. Rotates the room broadcast key to a fresh CSPRNG epoch and delivers per-peer
    ///    unicast `Rekey` frames to every remaining active peer before broadcasting updated state.
    pub fn remove_guest(&mut self, peer_id: u32) -> Result<bool, CollabError> {
        if peer_id == HOST_PEER_ID {
            return Err(CollabError::InvalidArgument(
                "cannot remove host peer id 0".to_owned(),
            ));
        }
        let existed = self.participants.remove(&peer_id).is_some();
        let removed_session = self.peer_sessions.remove(&peer_id);
        if !existed {
            return Ok(false);
        }

        if let Some(session) = removed_session {
            if let Some(invite) = self.issued_invites.get_mut(&session.invite_id) {
                invite.revoked = true;
            }
            if self.revoked_guest_keys.len() < MAX_REVOKED_CREDENTIALS {
                self.revoked_guest_keys
                    .insert(*session.guest_verifying_key.as_bytes());
            }
        }
        if self.revoked_peers.len() < MAX_REVOKED_CREDENTIALS {
            self.revoked_peers.insert(peer_id);
        }

        if !self.closed {
            self.rotate_broadcast_key_and_rekey_peers()?;
            if self.broadcast_queue.len() < self.config.max_outbound_queue {
                let state = self.session_state();
                self.enqueue_broadcast_frame(HostCollabFrame::State { state })?;
            }
        }
        Ok(true)
    }

    /// Drain all queued outbound sealed envelopes (both per-peer unicasts and room broadcasts)
    /// in exact causal enqueue order for delivery to [`crate::collab::CollabRelayClient`].
    pub fn drain_outbound(&mut self) -> Vec<RelayEnvelopeDelivery> {
        let mut combined: Vec<QueuedDelivery> = self.broadcast_queue.drain(..).collect();
        for session in self.peer_sessions.values_mut() {
            combined.extend(session.drain_queued());
        }
        combined.sort_by_key(|item| item.enqueue_order);
        combined.into_iter().map(|item| item.delivery).collect()
    }

    /// Drain only queued broadcast envelopes without disturbing per-peer unicast queues.
    pub fn drain_broadcast_outbound(&mut self) -> Vec<RelayEnvelopeDelivery> {
        self.broadcast_queue
            .drain(..)
            .map(|item| item.delivery)
            .collect()
    }

    /// Drain only queued unicast envelopes for a specific peer (`peer_id >= 1`).
    pub fn drain_peer_outbound(&mut self, peer_id: u32) -> Vec<RelayEnvelopeDelivery> {
        let Some(session) = self.peer_sessions.get_mut(&peer_id) else {
            return Vec::new();
        };
        session
            .drain_queued()
            .into_iter()
            .map(|item| item.delivery)
            .collect()
    }

    /// Current total number of queued outbound sealed envelopes across broadcast and peer queues.
    pub fn queued_outbound_len(&self) -> usize {
        let peer_total = self.peer_sessions.values().fold(0_usize, |acc, session| {
            acc.saturating_add(session.queued_len())
        });
        self.broadcast_queue.len().saturating_add(peer_total)
    }

    /// Current number of queued room-wide broadcast envelopes.
    pub fn queued_broadcast_len(&self) -> usize {
        self.broadcast_queue.len()
    }

    /// Current number of queued unicast envelopes waiting for `peer_id`.
    pub fn queued_peer_outbound_len(&self, peer_id: u32) -> usize {
        self.peer_sessions
            .get(&peer_id)
            .map_or(0, PeerSession::queued_len)
    }

    /// Stop the room gracefully, broadcasting a signed `Bye` frame before marking closed.
    pub fn stop(&mut self, reason: impl Into<String>) -> Result<(), CollabError> {
        if self.closed {
            return Ok(());
        }
        let reason_text = truncate_utf8_bytes(&sanitize_terminal_text(&reason.into()), 256);
        if self.broadcast_queue.len() >= self.config.max_outbound_queue {
            let _ = self.broadcast_queue.pop_front();
        }
        self.enqueue_broadcast_frame(HostCollabFrame::Bye {
            reason: reason_text,
        })?;
        self.closed = true;
        Ok(())
    }

    fn mint_invite_credential(
        &mut self,
        requested_role: CollabRole,
    ) -> Result<(CollabInviteId, CollabRoomKey, Option<CollabWriteToken>), CollabError> {
        self.ensure_open()?;
        if requested_role == CollabRole::Control && self.config.max_role != CollabRole::Control {
            return Err(CollabError::PermissionDenied(
                "this room publishes view-only access; control link unavailable".to_owned(),
            ));
        }
        if self.issued_invites.len() >= MAX_ISSUED_INVITES {
            return Err(CollabError::CapacityExceeded(format!(
                "room reached maximum of {MAX_ISSUED_INVITES} issued invite credentials"
            )));
        }

        let invite_id = CollabInviteId::generate()?;
        let invite_key = CollabRoomKey::generate()?;
        let write_token = match requested_role {
            CollabRole::Control => Some(CollabWriteToken::generate()?),
            CollabRole::ViewOnly => None,
        };
        self.issued_invites.insert(
            invite_id,
            IssuedInvite {
                invite_key: invite_key.clone(),
                role: requested_role,
                write_token: write_token.clone(),
                claimed_by_peer: None,
                revoked: false,
            },
        );
        Ok((invite_id, invite_key, write_token))
    }

    fn link_auth(&self, invite_id: CollabInviteId) -> CollabLinkAuth {
        CollabLinkAuth {
            host_public_key: self.host_signing_key.verifying_key(),
            host_dh_public: self.host_dh_secret.public_key(),
            invite_id,
        }
    }

    fn rotate_broadcast_key_and_rekey_peers(&mut self) -> Result<(), CollabError> {
        let new_epoch = self
            .broadcast_key_epoch
            .checked_add(1)
            .ok_or(CollabError::SequenceExhausted)?;
        let new_broadcast_key = CollabRoomKey::generate()?;
        self.broadcast_key = new_broadcast_key.clone();
        self.broadcast_key_epoch = new_epoch;
        self.broadcast_cipher
            .rotate_key_preserving_send_seq(new_broadcast_key);

        let active_peers: Vec<u32> = self.peer_sessions.keys().copied().collect();
        for peer_id in active_peers {
            let Some(mut session) = self.peer_sessions.remove(&peer_id) else {
                continue;
            };
            let result = self.enqueue_peer_rekey(peer_id, &mut session, new_epoch);
            self.peer_sessions.insert(peer_id, session);
            result?;
        }
        Ok(())
    }

    fn enqueue_peer_rekey(
        &mut self,
        peer_id: u32,
        session: &mut PeerSession,
        key_epoch: u64,
    ) -> Result<(), CollabError> {
        let order = self.allocate_enqueue_order()?;
        let envelope = self.seal_peer_unicast_envelope(
            &mut session.h2g_cipher,
            peer_id,
            HostCollabFrame::Rekey {
                key_epoch,
                broadcast_key: WireBroadcastKey::from_key(&self.broadcast_key),
            },
            false,
        )?;
        let queued = QueuedDelivery {
            enqueue_order: order,
            delivery: RelayEnvelopeDelivery::to_peer(peer_id, envelope)?,
        };
        if session.outbound_queue.len() < self.config.max_outbound_queue {
            session.outbound_queue.push_back(queued);
        } else {
            session.pending_rekey = Some(queued);
        }
        Ok(())
    }

    fn enqueue_broadcast_frame(&mut self, host_frame: HostCollabFrame) -> Result<(), CollabError> {
        if self.broadcast_queue.len() >= self.config.max_outbound_queue {
            return Err(CollabError::CapacityExceeded(format!(
                "outbound collab broadcast queue reached cap of {}",
                self.config.max_outbound_queue
            )));
        }
        let wire_frame = CollabFrame::Host(host_frame);
        let plaintext = serde_json::to_vec(&wire_frame)
            .map_err(|err| CollabError::Protocol(format!("serialize host frame failed: {err}")))?;
        // Final mandatory redaction guard on the serialized payload bytes before encryption (CS-55).
        let scrubbed = self.redactor.redact_bytes(&plaintext)?;
        let order = self.allocate_enqueue_order()?;
        let params = AuthenticatedSealParams {
            channel: CollabEnvelopeChannel::HostBroadcast,
            room_id: &self.room_id,
            key_epoch: self.broadcast_key_epoch,
            sender_peer_id: HOST_PEER_ID,
            target_peer_id: HOST_PEER_ID,
            handshake: None,
        };
        let envelope = self.broadcast_cipher.seal_signed_next(
            &params,
            &self.host_signing_key,
            &scrubbed.value,
        )?;
        self.broadcast_queue.push_back(QueuedDelivery {
            enqueue_order: order,
            delivery: RelayEnvelopeDelivery::broadcast(envelope),
        });
        Ok(())
    }

    pub(super) fn seal_peer_unicast_envelope(
        &self,
        h2g_cipher: &mut CollabEnvelopeCipher,
        peer_id: u32,
        host_frame: HostCollabFrame,
        redact_serialized_bytes: bool,
    ) -> Result<SealedCollabEnvelope, CollabError> {
        let wire_frame = CollabFrame::Host(host_frame);
        let plaintext = serde_json::to_vec(&wire_frame)
            .map_err(|err| CollabError::Protocol(format!("serialize host frame failed: {err}")))?;
        let final_bytes = if redact_serialized_bytes {
            self.redactor.redact_bytes(&plaintext)?.value
        } else {
            plaintext
        };
        let params = AuthenticatedSealParams {
            channel: CollabEnvelopeChannel::HostUnicast,
            room_id: &self.room_id,
            key_epoch: 0,
            sender_peer_id: HOST_PEER_ID,
            target_peer_id: peer_id,
            handshake: None,
        };
        h2g_cipher.seal_signed_next(&params, &self.host_signing_key, &final_bytes)
    }

    pub(super) fn allocate_enqueue_order(&mut self) -> Result<u64, CollabError> {
        let current = self.next_enqueue_order;
        self.next_enqueue_order = current
            .checked_add(1)
            .ok_or(CollabError::SequenceExhausted)?;
        Ok(current)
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
