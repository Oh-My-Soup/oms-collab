//! Atomic guest join admission, authenticated guest frame handling, and ack-paced snapshot
//! streaming for [`CollabHost`].

use std::collections::VecDeque;

use oms_contracts::EngineCommand;
use oms_sdk::sanitize_terminal_text;

use super::{
    CollabHost, HostGuestAction,
    peer_state::{
        IssuedInvite, PeerSession, PendingSnapshotStream, QueuedDelivery, QueuedPeerDelivery,
        partition_snapshot_chunks,
    },
};
use crate::{
    collab::{
        crypto::{CollabEnvelopeCipher, CollabRoomKey, CollabWriteToken, SealedCollabEnvelope},
        identity::{CollabHandshakeHeader, SessionKeyContext, derive_session_keys},
        protocol::{
            COLLAB_PROTO, CollabEntry, CollabFrame, CollabParticipant, CollabRole,
            GuestCollabFrame, HostCollabFrame, MAX_GUEST_PROMPT_BYTES, MAX_SNAPSHOT_ENTRIES,
            WireBroadcastKey, WireWriteToken, shrink_replicated_entry,
        },
        relay::RelayEnvelopeDelivery,
    },
    error::{CollabError, truncate_utf8_bytes},
};

impl CollabHost {
    pub(super) fn handle_guest_hello_envelope(
        &mut self,
        envelope: &SealedCollabEnvelope,
        initial_snapshot: &[CollabEntry],
    ) -> Result<HostGuestAction, CollabError> {
        let peer_id = envelope.sender_peer_id;
        if envelope.key_epoch != 0 {
            return Err(CollabError::Protocol(
                "guest hello must carry key_epoch 0".to_owned(),
            ));
        }
        if envelope.seq != 1 {
            return Err(CollabError::Protocol(format!(
                "guest hello must use initial seq 1, got {}",
                envelope.seq
            )));
        }
        let Some(handshake) = envelope.handshake else {
            return Err(CollabError::Protocol(
                "guest hello envelope is missing handshake header".to_owned(),
            ));
        };

        // Fail closed BEFORE any state mutation, DH, or queueing.
        if self.participants.contains_key(&peer_id) || self.peer_sessions.contains_key(&peer_id) {
            return Err(CollabError::Protocol(format!(
                "peer {peer_id} is already joined; repeated hello rejected"
            )));
        }
        if self.revoked_peers.contains(&peer_id) {
            return Err(CollabError::PermissionDenied(format!(
                "peer {peer_id} was revoked and cannot rejoin"
            )));
        }
        if self
            .revoked_guest_keys
            .contains(handshake.guest_verifying_key.as_bytes())
        {
            return Err(CollabError::PermissionDenied(
                "guest identity key was revoked and cannot rejoin".to_owned(),
            ));
        }
        let Some(invite) = self.issued_invites.get(&handshake.invite_id) else {
            return Err(CollabError::PermissionDenied(
                "unknown invite credential in guest hello".to_owned(),
            ));
        };
        if invite.revoked {
            return Err(CollabError::PermissionDenied(
                "invite credential was revoked and cannot rejoin".to_owned(),
            ));
        }
        if self.participants.len() >= self.config.max_participants {
            return Err(CollabError::CapacityExceeded(format!(
                "room reached participant limit of {}",
                self.config.max_participants
            )));
        }
        if invite.claimed_by_peer.is_some() {
            return Err(CollabError::PermissionDenied(
                "invite credential was already claimed by another participant".to_owned(),
            ));
        }
        if self.config.max_outbound_queue < 2 {
            return Err(CollabError::CapacityExceeded(
                "per-peer outbound queue cap must be >= 2 for Welcome + initial SnapshotChunk"
                    .to_owned(),
            ));
        }
        if initial_snapshot.len() > MAX_SNAPSHOT_ENTRIES {
            return Err(CollabError::CapacityExceeded(format!(
                "initial snapshot length {} exceeds cap of {MAX_SNAPSHOT_ENTRIES}",
                initial_snapshot.len()
            )));
        }

        // Verify the guest's Ed25519 signature BEFORE DH key agreement or decryption.
        envelope.verify_sender_signature(&self.room_id, &handshake.guest_verifying_key)?;

        let (mut g2h_cipher, mut h2g_cipher) =
            self.derive_peer_ciphers(peer_id, &handshake, &invite.invite_key)?;

        let plaintext = g2h_cipher.open_verified_ordered(
            envelope,
            &self.room_id,
            &handshake.guest_verifying_key,
        )?;
        let frame: CollabFrame = serde_json::from_slice(&plaintext)
            .map_err(|err| CollabError::Protocol(format!("malformed guest hello JSON: {err}")))?;
        let CollabFrame::Guest(GuestCollabFrame::Hello {
            proto,
            name,
            write_token,
        }) = frame
        else {
            return Err(CollabError::Protocol(
                "GuestHello channel must carry a Hello frame".to_owned(),
            ));
        };

        if proto != COLLAB_PROTO {
            return Err(CollabError::Protocol(format!(
                "unsupported collab protocol version {proto}; expected {COLLAB_PROTO}"
            )));
        }
        let role = authenticate_invite_role(invite, write_token.as_ref())?;

        // Prepare ALL redacted/shrunk snapshot chunks into local buffers BEFORE mutating host state.
        let mut prepared_entries = Vec::with_capacity(initial_snapshot.len());
        for entry in initial_snapshot {
            let redacted = self.redact_entry(entry)?;
            let (bounded, _) = shrink_replicated_entry(&redacted)?;
            prepared_entries.push(bounded);
        }
        let entry_count = u32::try_from(prepared_entries.len()).unwrap_or(u32::MAX);
        let chunks = partition_snapshot_chunks(&prepared_entries)?;
        let mut pending_snapshot =
            PendingSnapshotStream::new(chunks, self.config.max_outbound_queue)?;

        let participant =
            CollabParticipant::new(peer_id, &name, false, role, self.clock.now_unix_ms());
        let welcome_state = self.projected_session_state(&participant)?;

        // Seal Welcome + initial ack-paced chunk window locally before committing admission.
        // Carry key-install metadata beside each prepared delivery so split drains do not infer
        // broadcast barriers from queue position or call order.
        let mut initial_deliveries = VecDeque::new();
        let welcome_env = self.seal_peer_unicast_envelope(
            &mut h2g_cipher,
            peer_id,
            HostCollabFrame::Welcome {
                proto: COLLAB_PROTO,
                assigned_peer_id: peer_id,
                role,
                state: welcome_state,
                entry_count,
                key_epoch: self.broadcast_key_epoch,
                broadcast_key: WireBroadcastKey::from_key(&self.broadcast_key),
            },
            false,
        )?;
        initial_deliveries.push_back((RelayEnvelopeDelivery::to_peer(peer_id, welcome_env)?, true));

        while pending_snapshot.can_send_more()
            && initial_deliveries.len() < self.config.max_outbound_queue
        {
            let Some((chunk_index, entries_slice, is_final)) = pending_snapshot.peek_next() else {
                break;
            };
            let chunk_env = self.seal_peer_unicast_envelope(
                &mut h2g_cipher,
                peer_id,
                HostCollabFrame::SnapshotChunk {
                    chunk_index,
                    entries: entries_slice.to_vec(),
                    is_final,
                },
                true,
            )?;
            initial_deliveries
                .push_back((RelayEnvelopeDelivery::to_peer(peer_id, chunk_env)?, false));
            pending_snapshot.mark_front_sent()?;
        }

        // Reserve enqueue orders atomically so the commit step cannot fail mid-way.
        let count_u64 =
            u64::try_from(initial_deliveries.len()).map_err(|_| CollabError::SequenceExhausted)?;
        let next_order_after = self
            .next_enqueue_order
            .checked_add(count_u64)
            .ok_or(CollabError::SequenceExhausted)?;
        let mut order = self.next_enqueue_order;
        let mut queued = VecDeque::with_capacity(initial_deliveries.len());
        for (delivery, installs_broadcast_key) in initial_deliveries {
            queued.push_back(QueuedPeerDelivery {
                is_rekey: false,
                key_install_barrier_order: installs_broadcast_key.then_some(order),
                queued: QueuedDelivery {
                    enqueue_order: order,
                    delivery,
                },
            });
            order = order.saturating_add(1);
        }

        // Atomic commit: admit participant + session only after every fallible step succeeded.
        self.next_enqueue_order = next_order_after;
        if let Some(issued) = self.issued_invites.get_mut(&handshake.invite_id) {
            issued.claimed_by_peer = Some(peer_id);
        }
        self.participants.insert(peer_id, participant.clone());
        self.peer_sessions.insert(
            peer_id,
            PeerSession {
                invite_id: handshake.invite_id,
                guest_verifying_key: handshake.guest_verifying_key,
                g2h_cipher,
                h2g_cipher,
                outbound_queue: queued,
                pending_rekey: None,
                pending_snapshot: Some(pending_snapshot),
            },
        );
        Ok(HostGuestAction::GuestJoined { participant })
    }

    pub(super) fn handle_guest_unicast_envelope(
        &mut self,
        envelope: &SealedCollabEnvelope,
    ) -> Result<HostGuestAction, CollabError> {
        let peer_id = envelope.sender_peer_id;
        if envelope.key_epoch != 0 {
            return Err(CollabError::Protocol(
                "guest unicast frame must carry key_epoch 0".to_owned(),
            ));
        }
        if self.revoked_peers.contains(&peer_id) {
            return Err(CollabError::PermissionDenied(format!(
                "peer {peer_id} was revoked"
            )));
        }
        let Some(participant) = self.participants.get(&peer_id) else {
            return Err(CollabError::PermissionDenied(format!(
                "peer {peer_id} has not completed hello handshake"
            )));
        };
        let role = participant.role;

        let plaintext = {
            let Some(session) = self.peer_sessions.get_mut(&peer_id) else {
                return Err(CollabError::PermissionDenied(format!(
                    "peer {peer_id} has no active authenticated session"
                )));
            };
            session.g2h_cipher.open_verified_ordered(
                envelope,
                &self.room_id,
                &session.guest_verifying_key,
            )?
        };

        let frame: CollabFrame = serde_json::from_slice(&plaintext).map_err(|err| {
            CollabError::Protocol(format!("malformed guest collab frame JSON: {err}"))
        })?;
        let CollabFrame::Guest(guest_frame) = frame else {
            return Err(CollabError::Protocol(
                "guest peer sent host-direction frame".to_owned(),
            ));
        };
        if matches!(guest_frame, GuestCollabFrame::Hello { .. }) {
            return Err(CollabError::Protocol(
                "unexpected Hello frame on established GuestUnicast channel".to_owned(),
            ));
        }
        let guest_frame = canonicalize_guest_frame(guest_frame);

        // Validate and dispatch the exact same canonical frame.
        self.approval_boundary
            .validate_guest_frame(role, &guest_frame)?;

        self.dispatch_validated_guest_frame(peer_id, guest_frame)
    }

    fn dispatch_validated_guest_frame(
        &mut self,
        peer_id: u32,
        frame: GuestCollabFrame,
    ) -> Result<HostGuestAction, CollabError> {
        match frame {
            GuestCollabFrame::Prompt { text, .. } => {
                if text.len() > MAX_GUEST_PROMPT_BYTES {
                    return Err(CollabError::FrameTooLarge {
                        actual_bytes: text.len(),
                        limit_bytes: MAX_GUEST_PROMPT_BYTES,
                    });
                }
                Ok(HostGuestAction::EngineCommand {
                    from_peer_id: peer_id,
                    command: EngineCommand::SubmitUserMessage {
                        session_id: self.config.session_id,
                        text: sanitize_terminal_text(&text),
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
                    command,
                })
            }
            GuestCollabFrame::SnapshotAck { chunks_received } => {
                self.advance_peer_snapshot_stream(peer_id, chunks_received)?;
                Ok(HostGuestAction::SnapshotAck {
                    from_peer_id: peer_id,
                    chunks_received,
                })
            }
            GuestCollabFrame::Hello { .. } | GuestCollabFrame::AttemptApprovalDecision { .. } => {
                Err(CollabError::ApprovalIsolationViolation(
                    "forbidden frame reached post-validation dispatch".to_owned(),
                ))
            }
        }
    }

    fn advance_peer_snapshot_stream(
        &mut self,
        peer_id: u32,
        chunks_received: u32,
    ) -> Result<(), CollabError> {
        let Some(mut session) = self.peer_sessions.remove(&peer_id) else {
            return Ok(());
        };
        let outcome =
            self.advance_peer_snapshot_stream_inner(peer_id, &mut session, chunks_received);
        self.peer_sessions.insert(peer_id, session);
        outcome
    }

    fn advance_peer_snapshot_stream_inner(
        &mut self,
        peer_id: u32,
        session: &mut PeerSession,
        chunks_received: u32,
    ) -> Result<(), CollabError> {
        let Some(ref mut stream) = session.pending_snapshot else {
            return Ok(());
        };
        stream.record_ack(chunks_received)?;

        while stream.can_send_more()
            && session.outbound_queue.len() < self.config.max_outbound_queue
        {
            let Some((chunk_index, entries_slice, is_final)) = stream.peek_next() else {
                break;
            };
            let order = self.allocate_enqueue_order()?;
            let chunk_env = self.seal_peer_unicast_envelope(
                &mut session.h2g_cipher,
                peer_id,
                HostCollabFrame::SnapshotChunk {
                    chunk_index,
                    entries: entries_slice.to_vec(),
                    is_final,
                },
                true,
            )?;
            let delivery = RelayEnvelopeDelivery::to_peer(peer_id, chunk_env)?;
            session.outbound_queue.push_back(QueuedPeerDelivery {
                is_rekey: false,
                key_install_barrier_order: None,
                queued: QueuedDelivery {
                    enqueue_order: order,
                    delivery,
                },
            });
            stream.mark_front_sent()?;
        }

        if stream.is_complete() {
            session.pending_snapshot = None;
        }
        Ok(())
    }

    fn derive_peer_ciphers(
        &self,
        peer_id: u32,
        handshake: &CollabHandshakeHeader,
        invite_secret: &CollabRoomKey,
    ) -> Result<(CollabEnvelopeCipher, CollabEnvelopeCipher), CollabError> {
        let dh_shared = self
            .host_dh_secret
            .diffie_hellman(&handshake.guest_dh_public)?;
        let host_dh_public = self.host_dh_secret.public_key();
        let host_verifying_key = self.host_signing_key.verifying_key();
        let keys = derive_session_keys(
            &dh_shared,
            &SessionKeyContext {
                room_id: &self.room_id,
                invite_id: handshake.invite_id,
                invite_secret,
                peer_id,
                guest_dh_public: &handshake.guest_dh_public,
                host_dh_public: &host_dh_public,
                guest_verifying_key: &handshake.guest_verifying_key,
                host_verifying_key: &host_verifying_key,
            },
        )?;
        Ok((
            CollabEnvelopeCipher::new(keys.guest_to_host),
            CollabEnvelopeCipher::new(keys.host_to_guest),
        ))
    }
}

fn authenticate_invite_role(
    invite: &IssuedInvite,
    presented_token: Option<&WireWriteToken>,
) -> Result<CollabRole, CollabError> {
    let Some(wire_token) = presented_token else {
        return Ok(CollabRole::ViewOnly);
    };
    if invite.role != CollabRole::Control {
        return Err(CollabError::PermissionDenied(
            "write token rejected: invite credential is restricted to view-only access".to_owned(),
        ));
    }
    let Some(expected) = &invite.write_token else {
        return Err(CollabError::PermissionDenied(
            "write token rejected: invite credential carries no control capability".to_owned(),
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

fn canonicalize_guest_frame(frame: GuestCollabFrame) -> GuestCollabFrame {
    match frame {
        GuestCollabFrame::SlashCommand { req_id, command } => GuestCollabFrame::SlashCommand {
            req_id,
            command: sanitize_terminal_text(&command),
        },
        other => other,
    }
}
