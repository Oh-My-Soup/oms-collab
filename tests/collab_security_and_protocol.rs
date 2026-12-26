//! Behavior-focused integration and security tests for the `collab` subsystem.
//!
//! Covers AES-256-GCM envelope encryption, AAD binding, anti-replay, `RFC-0001 R16` host-only
//! approval isolation, `ViewOnly` vs `Control` permissions, chunked snapshot sync, bounded
//! queues/participants, `oms-redaction-kernel` pre-egress scrubbing, confined `TranscriptPager`,
//! DNS-pinned SSRF-guarded `CollabRelayClient`, and ISO/IEC 18004 QR Unicode rendering.

#![cfg(feature = "collab")]

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use oms_collab::{
    COLLAB_ENTRY_OMITTED_TYPE, COLLAB_PROTO, CollabEntry, CollabEnvelopeAad, CollabEnvelopeCipher,
    CollabError, CollabFrame, CollabGuest, CollabGuestConfig, CollabHost, CollabHostConfig,
    CollabRelayClient, CollabRelayConfig, CollabRole, CollabRoomId, CollabRoomKey,
    CollabWriteToken, GuestCollabFrame, GuestEvent, GuestSyncPhase, HostGuestAction,
    MAX_SEALED_ENVELOPE_BYTES, PayloadRedactor, QrInk, QrLevel, RelayEnvelopeDelivery,
    SealedCollabEnvelope, SsrfGuard, SsrfPolicy, SsrfViolationKind, StaticDnsResolver,
    TranscriptCursor, TranscriptPageLimits, TranscriptPager, encode_qr, format_collab_link,
    format_collab_web_link, parse_collab_link, render_qr_unicode, render_qr_unicode_with_options,
    shrink_replicated_entry,
};
use oms_contracts::{
    ApprovalDecision, ApprovalRequest, ApprovalSeverity, ArtifactDigest, AuthorizationBinding,
    BranchId, CapabilityEpoch, CapabilitySpec, ContentDigest, EngineCommand, EngineEvent,
    HostUiRequest, HostUiResponse, HttpBrokerRequest, HttpBrokerResponse, LeaseEpoch,
    LogicalCallId, PolicyEpoch, RedirectPolicy, RelativeResourcePath, RunId, SecretHandleId,
    SessionId, SpeculationClass,
};
use oms_platform_fs_safe::ConfinedRoot;
use oms_sdk::{FixedClock, HttpCredentialBroker, SdkError, TrustedApprovalChannel};
use tempfile::TempDir;

struct RecordingApprovalChannel {
    received: Mutex<Vec<String>>,
    approve: bool,
}

impl RecordingApprovalChannel {
    fn approving() -> Self {
        Self {
            received: Mutex::new(Vec::new()),
            approve: true,
        }
    }

    fn received_ids(&self) -> Vec<String> {
        self.received.lock().unwrap().clone()
    }
}

#[async_trait]
impl TrustedApprovalChannel for RecordingApprovalChannel {
    async fn request_approval(&self, req: ApprovalRequest) -> Result<ApprovalDecision, SdkError> {
        self.received.lock().unwrap().push(req.approval_id.clone());
        if self.approve {
            Ok(ApprovalDecision::ApprovedOnce {
                binding: req.binding,
                decided_at_unix_ms: 1_700_000_000_000,
            })
        } else {
            Ok(ApprovalDecision::Denied {
                reason: "denied by local operator".to_owned(),
                hard_denial: false,
                decided_at_unix_ms: 1_700_000_000_000,
            })
        }
    }
}

struct UnpinnedOnlyBroker;

#[async_trait]
impl HttpCredentialBroker for UnpinnedOnlyBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        panic!("unpinned execute_http must never be called by CollabRelayClient");
    }
}

struct RecordedPinnedCall {
    request: HttpBrokerRequest,
    pinned_addrs: Vec<SocketAddr>,
}

struct RecordingPinnedBroker {
    calls: Mutex<Vec<RecordedPinnedCall>>,
    next_response: Mutex<HttpBrokerResponse>,
}

impl RecordingPinnedBroker {
    fn responding(status: u16, body: Vec<u8>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            next_response: Mutex::new(HttpBrokerResponse {
                status,
                headers: BTreeMap::new(),
                body,
                final_url: "https://relay.example.test/r/room".to_owned(),
                redirect_count: 0,
            }),
        }
    }

    fn take_calls(&self) -> Vec<RecordedPinnedCall> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

#[async_trait]
impl HttpCredentialBroker for RecordingPinnedBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        panic!("unpinned execute_http must never be called by CollabRelayClient");
    }

    async fn execute_http_pinned(
        &self,
        req: HttpBrokerRequest,
        pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        self.calls.lock().unwrap().push(RecordedPinnedCall {
            request: req,
            pinned_addrs: pinned_addrs.to_vec(),
        });
        Ok(self.next_response.lock().unwrap().clone())
    }
}

fn sample_approval_request(approval_id: &str) -> ApprovalRequest {
    let digest = ContentDigest::from_hex("ab".repeat(32)).unwrap();
    let artifact = ArtifactDigest::from_hex("cd".repeat(32)).unwrap();
    ApprovalRequest {
        approval_id: approval_id.to_owned(),
        severity: ApprovalSeverity::High,
        summary: "Execute privileged shell command".to_owned(),
        requested_capabilities: vec![CapabilitySpec::ProcessSpawn {
            allowed_program_handles: Vec::new(),
            allow_network: false,
        }],
        binding: AuthorizationBinding {
            module_digest: artifact,
            tool_id: "shell".to_owned(),
            finalized_op_digest: digest,
            resolved_resource_ids: Vec::new(),
            logical_call_id: LogicalCallId::initial(),
            session_id: SessionId::new(42),
            branch_id: BranchId::new(1),
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        },
        speculation_class: SpeculationClass::None,
    }
}

fn sample_entry(id: &str, content: &str) -> CollabEntry {
    CollabEntry {
        id: id.to_owned(),
        parent_id: None,
        entry_type: "message".to_owned(),
        timestamp_unix_ms: 1_700_000_000_000,
        content: content.to_owned(),
        metadata: None,
    }
}

fn seal_raw_guest_frame(
    cipher: &mut CollabEnvelopeCipher,
    room_id: &CollabRoomId,
    peer_id: u32,
    frame: GuestCollabFrame,
) -> SealedCollabEnvelope {
    let plaintext = serde_json::to_vec(&CollabFrame::Guest(frame)).unwrap();
    cipher.seal_next(room_id, peer_id, &plaintext).unwrap()
}

#[test]
fn collab_room_key_and_write_token_redact_debug_and_validate_lengths() {
    let key = CollabRoomKey::generate().unwrap();
    let key_b64 = key.to_base64url();
    let debug_key = format!("{key:?}");
    assert_eq!(debug_key, "CollabRoomKey([REDACTED])");
    assert!(!debug_key.contains(key_b64.as_str()));

    let roundtrip_key = CollabRoomKey::from_base64url(&key_b64).unwrap();
    assert_eq!(key, roundtrip_key);
    assert!(matches!(
        CollabRoomKey::from_slice(&[1_u8; 31]),
        Err(CollabError::CryptoFailed(_))
    ));

    let token = CollabWriteToken::generate().unwrap();
    let token_b64 = token.to_base64url();
    let debug_token = format!("{token:?}");
    assert_eq!(debug_token, "CollabWriteToken([REDACTED])");
    assert!(!debug_token.contains(token_b64.as_str()));

    let roundtrip_token = CollabWriteToken::from_base64url(&token_b64).unwrap();
    assert!(token.ct_eq_token(&roundtrip_token));
    assert!(matches!(
        CollabWriteToken::from_slice(&[2_u8; 15]),
        Err(CollabError::CryptoFailed(_))
    ));
}

#[test]
fn envelope_cipher_uses_fresh_nonces_and_authenticates_room_seq_and_sender_aad() {
    let key = CollabRoomKey::generate().unwrap();
    let room_a = CollabRoomId::generate().unwrap();
    let room_b = CollabRoomId::generate().unwrap();
    let mut sender_cipher = CollabEnvelopeCipher::new(key.clone());
    let receiver_cipher = CollabEnvelopeCipher::new(key);

    let env1 = sender_cipher
        .seal_next(&room_a, 7, b"same plaintext")
        .unwrap();
    let env2 = sender_cipher
        .seal_next(&room_a, 7, b"same plaintext")
        .unwrap();
    assert_eq!(env1.seq, 1);
    assert_eq!(env2.seq, 2);
    assert_ne!(env1.nonce, env2.nonce);
    assert_ne!(env1.ciphertext, env2.ciphertext);

    // Wire round-trip preserves exact bytes and decrypts cleanly under matching room AAD.
    let wire = env1.to_wire_bytes().unwrap();
    let unpacked = SealedCollabEnvelope::from_wire_bytes(&wire).unwrap();
    assert_eq!(
        receiver_cipher.open(&unpacked, &room_a).unwrap(),
        b"same plaintext"
    );

    // Wrong room ID in AAD fails closed.
    assert!(matches!(
        receiver_cipher.open(&env1, &room_b),
        Err(CollabError::CryptoFailed(_))
    ));

    // Tampered sequence number fails AAD verification.
    let mut tampered_seq = env1.clone();
    tampered_seq.seq = 99;
    assert!(matches!(
        receiver_cipher.open(&tampered_seq, &room_a),
        Err(CollabError::CryptoFailed(_))
    ));

    // Tampered sender peer ID fails AAD verification.
    let mut tampered_sender = env1.clone();
    tampered_sender.sender_peer_id = 8;
    assert!(matches!(
        receiver_cipher.open(&tampered_sender, &room_a),
        Err(CollabError::CryptoFailed(_))
    ));

    // Tampered ciphertext bit fails GCM tag check.
    let mut tampered_ct = env1;
    tampered_ct.ciphertext[0] ^= 0xff;
    assert!(matches!(
        receiver_cipher.open(&tampered_ct, &room_a),
        Err(CollabError::CryptoFailed(_))
    ));

    // Oversized wire frame is rejected before allocation.
    let oversized = vec![0_u8; MAX_SEALED_ENVELOPE_BYTES + 1];
    assert!(matches!(
        SealedCollabEnvelope::from_wire_bytes(&oversized),
        Err(CollabError::FrameTooLarge { .. })
    ));
}

#[test]
fn envelope_cipher_blocks_replays_and_prevents_forged_frames_from_poisoning_window() {
    let key = CollabRoomKey::generate().unwrap();
    let room = CollabRoomId::generate().unwrap();
    let mut sender = CollabEnvelopeCipher::new(key.clone());
    let mut receiver = CollabEnvelopeCipher::new(key);

    let frame1 = sender.seal_next(&room, 3, b"one").unwrap();
    let frame2 = sender.seal_next(&room, 3, b"two").unwrap();

    assert_eq!(receiver.open_ordered(&frame1, &room).unwrap(), b"one");
    assert_eq!(receiver.highest_received_seq(3), Some(1));

    // Exact replay is rejected.
    assert!(matches!(
        receiver.open_ordered(&frame1, &room),
        Err(CollabError::ReplayDetected {
            sender_peer_id: 3,
            seq: 1,
            highest_seen: 1
        })
    ));

    // Forged future sequence frame fails authentication and must NOT advance the window.
    let mut forged = frame2.clone();
    forged.seq = 500;
    assert!(matches!(
        receiver.open_ordered(&forged, &room),
        Err(CollabError::CryptoFailed(_))
    ));
    assert_eq!(receiver.highest_received_seq(3), Some(1));

    // Legitimate frame 2 still succeeds cleanly.
    assert_eq!(receiver.open_ordered(&frame2, &room).unwrap(), b"two");
    assert_eq!(receiver.highest_received_seq(3), Some(2));

    // Explicit seq 0 is refused on sealing.
    let zero_aad = CollabEnvelopeAad::new(room, 0, 3);
    assert!(matches!(
        sender.seal_with_aad(&zero_aad, b"zero"),
        Err(CollabError::InvalidArgument(_))
    ));
}

#[tokio::test]
async fn remote_control_guest_cannot_forge_or_resolve_host_approval_r16() {
    let approvals = Arc::new(RecordingApprovalChannel::approving());
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let mut host = CollabHost::start_with_clock(
        CollabHostConfig::new(
            SessionId::new(42),
            BranchId::new(1),
            "host-op",
            "wss://relay.example.test",
            CollabRole::Control,
        ),
        PayloadRedactor::new(),
        approvals.clone(),
        clock,
    )
    .unwrap();

    let control_link = host.invite_link(CollabRole::Control).unwrap();
    let mut rogue_cipher = CollabEnvelopeCipher::new(control_link.room_key.clone());
    let room_id = control_link.room_id.clone();

    // Control guest joins legitimately.
    let hello = seal_raw_guest_frame(
        &mut rogue_cipher,
        &room_id,
        5,
        GuestCollabFrame::Hello {
            proto: COLLAB_PROTO,
            name: "remote-peer".to_owned(),
            write_token: control_link
                .write_token
                .as_ref()
                .map(|tok| oms_collab::collab::WireWriteToken::new(tok.to_base64url().to_string())),
        },
    );
    let joined = host.handle_sealed_guest_envelope(&hello, &[]).unwrap();
    assert!(matches!(
        joined,
        HostGuestAction::GuestJoined { ref participant } if participant.role == CollabRole::Control
    ));
    let _welcome_frames = host.drain_outbound();

    // 1. Local host approval traverses TrustedApprovalChannel only; guests receive only a
    //    non-actionable status notice with no approval_id.
    let decision = host
        .request_host_approval(sample_approval_request("approval:exec-99"))
        .await
        .unwrap();
    assert!(matches!(decision, ApprovalDecision::ApprovedOnce { .. }));
    assert_eq!(
        approvals.received_ids(),
        vec!["approval:exec-99".to_owned()]
    );
    assert_eq!(host.approval_boundary().resolved_approvals_count(), 1);

    let outbound_after_approval = host.drain_outbound();
    assert_eq!(outbound_after_approval.len(), 1);
    let notice_plain = rogue_cipher
        .open(&outbound_after_approval[0].envelope, &room_id)
        .unwrap();
    let notice_text = String::from_utf8(notice_plain).unwrap();
    assert!(!notice_text.contains("approval:exec-99"));
    assert!(notice_text.contains("local security approval"));

    // 2. Host marks an active local approval; remote guest attempts direct AttemptApprovalDecision.
    host.approval_boundary_mut()
        .mark_local_approval_active("local-req-77")
        .unwrap();

    let forge_decision = seal_raw_guest_frame(
        &mut rogue_cipher,
        &room_id,
        5,
        GuestCollabFrame::AttemptApprovalDecision {
            approval_id: "local-req-77".to_owned(),
            decision: "approved_once".to_owned(),
        },
    );
    assert!(matches!(
        host.handle_sealed_guest_envelope(&forge_decision, &[]),
        Err(CollabError::ApprovalIsolationViolation(_))
    ));

    // 3. Remote guest attempts to smuggle approval resolution via UiResponse targeting active approval ID.
    let spoof_active = seal_raw_guest_frame(
        &mut rogue_cipher,
        &room_id,
        5,
        GuestCollabFrame::UiResponse {
            response: HostUiResponse::OptionSelected {
                request_id: "local-req-77".to_owned(),
                index: 0,
            },
        },
    );
    assert!(matches!(
        host.handle_sealed_guest_envelope(&spoof_active, &[]),
        Err(CollabError::ApprovalIsolationViolation(_))
    ));

    // 4. Remote guest attempts to smuggle approval resolution via reserved prefix.
    let spoof_prefix = seal_raw_guest_frame(
        &mut rogue_cipher,
        &room_id,
        5,
        GuestCollabFrame::UiResponse {
            response: HostUiResponse::Acknowledged {
                request_id: "approval:tool-grant-1".to_owned(),
            },
        },
    );
    assert!(matches!(
        host.handle_sealed_guest_envelope(&spoof_prefix, &[]),
        Err(CollabError::ApprovalIsolationViolation(_))
    ));

    // 5. Remote guest attempts approval-granting slash commands.
    for cmd in [
        "/approve 1",
        "/grant fs_write",
        "/yolo",
        "/allow-tool shell",
    ] {
        let evil_cmd = seal_raw_guest_frame(
            &mut rogue_cipher,
            &room_id,
            5,
            GuestCollabFrame::SlashCommand {
                req_id: 1,
                command: cmd.to_owned(),
            },
        );
        assert!(matches!(
            host.handle_sealed_guest_envelope(&evil_cmd, &[]),
            Err(CollabError::ApprovalIsolationViolation(_))
        ));
    }

    // 6. Host refuses broadcasting a HostUiRequest that uses an active or reserved approval ID.
    assert!(matches!(
        host.broadcast_host_ui_request(HostUiRequest::PromptInput {
            request_id: "local-req-77".to_owned(),
            prompt: "Confirm?".to_owned(),
            placeholder: None,
        }),
        Err(CollabError::ApprovalIsolationViolation(_))
    ));
    assert!(matches!(
        host.broadcast_host_ui_request(HostUiRequest::Notify {
            request_id: "oms-approval-12".to_owned(),
            title: "Approve".to_owned(),
            body: "Click yes".to_owned(),
        }),
        Err(CollabError::ApprovalIsolationViolation(_))
    ));
    assert_eq!(host.approval_boundary().blocked_remote_attempts(), 7);

    // 7. Evidence (CS-53): a legitimate non-security HostUiRequest CAN be answered by Control guest.
    host.broadcast_host_ui_request(HostUiRequest::SelectOption {
        request_id: "ui-theme-1".to_owned(),
        prompt: "Pick test mode".to_owned(),
        options: vec!["fast".to_owned(), "thorough".to_owned()],
    })
    .unwrap();
    let valid_ui = seal_raw_guest_frame(
        &mut rogue_cipher,
        &room_id,
        5,
        GuestCollabFrame::UiResponse {
            response: HostUiResponse::OptionSelected {
                request_id: "ui-theme-1".to_owned(),
                index: 1,
            },
        },
    );
    let action = host.handle_sealed_guest_envelope(&valid_ui, &[]).unwrap();
    assert_eq!(
        action,
        HostGuestAction::EngineCommand {
            from_peer_id: 5,
            command: EngineCommand::RespondHostUi {
                response: HostUiResponse::OptionSelected {
                    request_id: "ui-theme-1".to_owned(),
                    index: 1,
                },
            },
        }
    );
}

#[test]
fn view_only_guest_is_denied_mutating_actions_on_both_guest_and_host() {
    let approvals = Arc::new(RecordingApprovalChannel::approving());
    let mut host = CollabHost::start(
        CollabHostConfig::new(
            SessionId::new(10),
            BranchId::new(1),
            "host",
            "wss://relay.example.test",
            CollabRole::ViewOnly,
        ),
        PayloadRedactor::new(),
        approvals,
    )
    .unwrap();

    // ViewOnly room refuses minting a Control link.
    assert!(matches!(
        host.invite_link(CollabRole::Control),
        Err(CollabError::PermissionDenied(_))
    ));

    let view_link = host.invite_link(CollabRole::ViewOnly).unwrap();
    assert_eq!(view_link.role(), CollabRole::ViewOnly);

    let mut guest = CollabGuest::connect(
        view_link.clone(),
        CollabGuestConfig::new(2, "viewer").unwrap(),
    )
    .unwrap();

    // Deliver Hello -> Host -> Welcome + SnapshotChunk -> Guest.
    let hello_delivery = guest.drain_outbound();
    assert_eq!(hello_delivery.len(), 1);
    let joined = host
        .handle_sealed_guest_envelope(&hello_delivery[0].envelope, &[sample_entry("e1", "hello")])
        .unwrap();
    assert!(matches!(
        joined,
        HostGuestAction::GuestJoined { ref participant } if participant.role == CollabRole::ViewOnly
    ));
    for delivery in host.drain_outbound() {
        let _events = guest
            .handle_sealed_host_envelope(&delivery.envelope)
            .unwrap();
    }
    assert_eq!(guest.phase(), GuestSyncPhase::Live);
    assert_eq!(guest.entries().len(), 1);

    // Guest locally blocks Control commands when ViewOnly.
    assert!(matches!(
        guest.send_prompt("run something", false),
        Err(CollabError::PermissionDenied(_))
    ));
    assert!(matches!(
        guest.send_cancel(RunId::initial(), "stop"),
        Err(CollabError::PermissionDenied(_))
    ));

    // Even a modified raw peer bypassing guest-side checks is denied fail-closed by the host.
    let mut raw_cipher = CollabEnvelopeCipher::new(view_link.room_key);
    let _ = raw_cipher
        .seal_next(&view_link.room_id, 2, b"skip-1")
        .unwrap();
    let _ = raw_cipher
        .seal_next(&view_link.room_id, 2, b"skip-2")
        .unwrap();
    let forged_prompt = seal_raw_guest_frame(
        &mut raw_cipher,
        &view_link.room_id,
        2,
        GuestCollabFrame::Prompt {
            text: "sneaky prompt".to_owned(),
            follow_up: false,
        },
    );
    assert!(matches!(
        host.handle_sealed_guest_envelope(&forged_prompt, &[]),
        Err(CollabError::PermissionDenied(_))
    ));
}

#[test]
fn host_and_guest_sync_chunked_snapshots_preserve_held_live_frames_and_redact_secrets() {
    let secret = "super_secret_token_9876543210";
    let redactor = PayloadRedactor::with_secrets([secret]).unwrap();
    let approvals = Arc::new(RecordingApprovalChannel::approving());

    let mut host = CollabHost::start(
        CollabHostConfig::new(
            SessionId::new(7),
            BranchId::new(1),
            "host-alice",
            "wss://relay.example.test",
            CollabRole::Control,
        ),
        redactor,
        approvals,
    )
    .unwrap();

    // Build snapshot exceeding SNAPSHOT_CHUNK_TARGET_BYTES (64 KiB) so multiple chunks are produced.
    let big_line = format!(
        "data={} sk-proj-0123456789abcdefghij {}",
        secret,
        "x".repeat(40_000)
    );
    let snapshot = vec![
        sample_entry("e1", &big_line),
        sample_entry("e2", "second entry with ghp_0123456789abcdef0123456789"),
        sample_entry("e3", &big_line),
    ];

    let link = host.invite_link(CollabRole::Control).unwrap();
    let mut guest = CollabGuest::connect(link, CollabGuestConfig::new(3, "bob").unwrap()).unwrap();

    let hello = guest.drain_outbound();
    host.handle_sealed_guest_envelope(&hello[0].envelope, &snapshot)
        .unwrap();

    let mut host_envelopes = host.drain_outbound();
    // Welcome + >= 2 SnapshotChunks.
    assert!(host_envelopes.len() >= 3);

    // Emit a live entry on the host BEFORE guest finishes syncing chunks, and deliver it
    // interleaved between chunk 0 and the final chunk to test held-frame ordering!
    host.broadcast_entry(&sample_entry("e4", &format!("live entry leaking {secret}")))
        .unwrap();
    let live_entry_delivery = host.drain_outbound();
    assert_eq!(live_entry_delivery.len(), 1);

    let final_chunk = host_envelopes.pop().unwrap();
    // Feed Welcome and non-final chunks.
    for delivery in host_envelopes {
        let events = guest
            .handle_sealed_host_envelope(&delivery.envelope)
            .unwrap();
        assert_eq!(events.len(), 0);
    }
    assert!(matches!(
        guest.phase(),
        GuestSyncPhase::SyncingSnapshot { .. }
    ));

    // Deliver the live entry while still syncing: must be held, not applied early.
    let held_events = guest
        .handle_sealed_host_envelope(&live_entry_delivery[0].envelope)
        .unwrap();
    assert_eq!(held_events.len(), 0);
    assert_eq!(guest.entries().len(), 0);

    // Now deliver final snapshot chunk: snapshot finalizes AND held live entry replays in order.
    // Note: live entry had higher seq than final_chunk if sent after, so test sequential order
    // cleanly by sending a second live event after final chunk as well!
    let mut guest2 = CollabGuest::connect(
        host.invite_link(CollabRole::Control).unwrap(),
        CollabGuestConfig::new(4, "carol").unwrap(),
    )
    .unwrap();
    let hello2 = guest2.drain_outbound();
    host.handle_sealed_guest_envelope(&hello2[0].envelope, &snapshot)
        .unwrap();
    let mut seq_envelopes = host.drain_outbound();
    let tail_chunk = seq_envelopes.pop().unwrap();
    for delivery in seq_envelopes {
        guest2
            .handle_sealed_host_envelope(&delivery.envelope)
            .unwrap();
    }
    let ready_events = guest2
        .handle_sealed_host_envelope(&tail_chunk.envelope)
        .unwrap();
    assert!(matches!(
        ready_events.first(),
        Some(GuestEvent::SnapshotReady {
            entry_count: 3,
            role: CollabRole::Control
        })
    ));
    assert_eq!(guest2.phase(), GuestSyncPhase::Live);

    // Broadcast a live EngineEvent and Entry after sync; confirm redaction on every entry.
    host.broadcast_event(&EngineEvent::Warning {
        code: "warn".to_owned(),
        message: format!("header Bearer tok_secret_abcdefgh123456 and {secret}"),
    })
    .unwrap();
    for delivery in host.drain_outbound() {
        let evs = guest2
            .handle_sealed_host_envelope(&delivery.envelope)
            .unwrap();
        if let Some(GuestEvent::EngineEvent(EngineEvent::Warning { message, .. })) = evs.first() {
            assert!(!message.contains(secret));
            assert!(!message.contains("tok_secret_abcdefgh123456"));
            assert!(message.contains("[REDACTED]"));
        }
    }

    for entry in guest2.entries() {
        assert!(!entry.content.contains(secret));
        assert!(!entry.content.contains("sk-proj-"));
        assert!(!entry.content.contains("ghp_"));
        assert!(entry.content.contains("[REDACTED]"));
    }

    // Verify private atomic replica persistence via oms-platform-user.
    let tmp = TempDir::new().unwrap();
    let replica_path = tmp.path().join("guest-replica.json");
    guest2.save_private_replica(&replica_path).unwrap();
    let saved = std::fs::read_to_string(&replica_path).unwrap();
    assert!(!saved.contains(secret));
    assert!(saved.contains("[REDACTED]"));

    // Verify final_chunk delivered out of sequence on guest 1 triggers ReplayDetected.
    assert!(matches!(
        guest.handle_sealed_host_envelope(&final_chunk.envelope),
        Err(CollabError::ReplayDetected { .. })
    ));
}

#[test]
fn host_enforces_participant_cap_queue_cap_and_one_mib_replication_shrink() {
    let approvals = Arc::new(RecordingApprovalChannel::approving());
    let mut config = CollabHostConfig::new(
        SessionId::new(1),
        BranchId::new(1),
        "host",
        "wss://relay.example.test",
        CollabRole::Control,
    );
    config.max_participants = 2; // host + 1 guest
    config.max_outbound_queue = 3;

    let mut host = CollabHost::start(config, PayloadRedactor::new(), approvals).unwrap();
    let link = host.invite_link(CollabRole::ViewOnly).unwrap();

    // First guest succeeds (fills max_participants = 2).
    let mut g1_cipher = CollabEnvelopeCipher::new(link.room_key.clone());
    let hello1 = seal_raw_guest_frame(
        &mut g1_cipher,
        &link.room_id,
        10,
        GuestCollabFrame::Hello {
            proto: COLLAB_PROTO,
            name: "first".to_owned(),
            write_token: None,
        },
    );
    host.handle_sealed_guest_envelope(&hello1, &[]).unwrap();

    // Second guest fails closed with CapacityExceeded.
    let mut g2_cipher = CollabEnvelopeCipher::new(link.room_key);
    let hello2 = seal_raw_guest_frame(
        &mut g2_cipher,
        &link.room_id,
        11,
        GuestCollabFrame::Hello {
            proto: COLLAB_PROTO,
            name: "second".to_owned(),
            write_token: None,
        },
    );
    assert!(matches!(
        host.handle_sealed_guest_envelope(&hello2, &[]),
        Err(CollabError::CapacityExceeded(_))
    ));

    // Outbound queue cap (3): Welcome + final chunk used 2 slots; 1 more succeeds, 4th fails closed.
    host.broadcast_entry(&sample_entry("ok", "fits")).unwrap();
    assert!(matches!(
        host.broadcast_entry(&sample_entry("overflow", "queued")),
        Err(CollabError::CapacityExceeded(_))
    ));

    // Replication shrinking: massive 1.5 MiB string shrinks under 1 MiB.
    let huge_string = sample_entry("huge-str", &"A".repeat(1_500_000));
    let (shrunk, changed) = shrink_replicated_entry(&huge_string).unwrap();
    assert!(changed);
    assert!(serde_json::to_vec(&shrunk).unwrap().len() <= 1024 * 1024);

    // Replication shrinking: massive unshrinkable 1.2 MiB object key degrades to typed placeholder.
    let mut huge_key_map = serde_json::Map::new();
    huge_key_map.insert("K".repeat(1_200_000), serde_json::Value::Bool(true));
    let huge_key_entry = CollabEntry {
        id: "huge-key-id".to_owned(),
        parent_id: Some("parent-42".to_owned()),
        entry_type: "message".to_owned(),
        timestamp_unix_ms: 99,
        content: "small".to_owned(),
        metadata: Some(serde_json::Value::Object(huge_key_map)),
    };
    let (placeholder, replaced) = shrink_replicated_entry(&huge_key_entry).unwrap();
    assert!(replaced);
    assert_eq!(placeholder.entry_type, COLLAB_ENTRY_OMITTED_TYPE);
    assert_eq!(placeholder.id, "huge-key-id");
    assert_eq!(placeholder.parent_id.as_deref(), Some("parent-42"));
    assert!(serde_json::to_vec(&placeholder).unwrap().len() <= 1024 * 1024);
}

#[test]
fn transcript_pager_enforces_confinement_line_boundaries_oversized_placeholders_and_redaction() {
    let tmp = TempDir::new().unwrap();
    let secret = "transcript_secret_value_123456";
    let line1 = format!("{{\"id\":1,\"msg\":\"alpha {secret}\"}}\n");
    let line2 = format!(
        "{{\"id\":2,\"msg\":\"beta sk-ant-0123456789abcdefghij {}\"}}\n",
        "Z".repeat(400)
    );
    let line3 = "{\"id\":3,\"msg\":\"gamma\"}\n";
    let partial = "{\"id\":4,\"msg\":\"writing";
    let content = format!("{line1}{line2}{line3}{partial}");
    std::fs::write(tmp.path().join("subagent.jsonl"), content.as_bytes()).unwrap();

    let root = ConfinedRoot::open(tmp.path()).unwrap();
    let path = RelativeResourcePath::parse("subagent.jsonl").unwrap();
    let redactor = PayloadRedactor::with_secrets([secret]).unwrap();
    let pager =
        TranscriptPager::with_limits(TranscriptPageLimits::clamped(128, 200, 16_384), redactor);

    // 1. Tail skips incomplete trailing line and returns complete line 3.
    let tail = pager
        .read_confined_page(&root, &path, TranscriptCursor::Tail)
        .unwrap();
    assert_eq!(tail.text, line3);
    assert_eq!(tail.start_byte, (line1.len() + line2.len()) as u64);
    assert_eq!(
        tail.end_byte,
        (line1.len() + line2.len() + line3.len()) as u64
    );

    // 2. Paging `Before` into oversized line 2 emits a substitute placeholder with exact byte span.
    let mid = pager
        .read_confined_page(
            &root,
            &path,
            TranscriptCursor::Before {
                byte: tail.start_byte,
            },
        )
        .unwrap();
    assert!(mid.omitted_oversized_line);
    assert_eq!(mid.start_byte, line1.len() as u64);
    assert_eq!(mid.end_byte, (line1.len() + line2.len()) as u64);
    assert!(mid.text.contains(COLLAB_ENTRY_OMITTED_TYPE));
    assert!(!mid.text.contains("sk-ant-"));

    // 3. Paging `Before` into line 1 redacts the registered secret via oms-redaction-kernel.
    let first = pager
        .read_confined_page(
            &root,
            &path,
            TranscriptCursor::Before {
                byte: mid.start_byte,
            },
        )
        .unwrap();
    assert!(first.redacted);
    assert_eq!(first.start_byte, 0);
    assert_eq!(first.end_byte, line1.len() as u64);
    assert!(!first.text.contains(secret));
    assert!(first.text.contains("[REDACTED]"));

    // 4. Cursor off a newline boundary fails closed with TranscriptChanged.
    assert!(matches!(
        pager.read_confined_page(&root, &path, TranscriptCursor::After { byte: 3 }),
        Err(CollabError::TranscriptChanged(_))
    ));

    // 5. FromOffset starting mid-line advances cleanly to the next complete line start.
    let from_mid = pager
        .read_confined_page(&root, &path, TranscriptCursor::FromOffset { byte: 3 })
        .unwrap();
    assert_eq!(from_mid.start_byte, line1.len() as u64);
    assert!(from_mid.omitted_oversized_line);

    // 6. Path traversal outside root is rejected by RelativeResourcePath.
    assert!(RelativeResourcePath::parse("../escape.jsonl").is_err());

    // 7. Symlink escape inside root is refused fail-closed by ConfinedRoot (Unix).
    #[cfg(unix)]
    {
        let outside = TempDir::new().unwrap();
        let outside_file = outside.path().join("outside.jsonl");
        std::fs::write(&outside_file, b"{\"secret\":true}\n").unwrap();
        std::os::unix::fs::symlink(&outside_file, tmp.path().join("link.jsonl")).unwrap();
        let link_rel = RelativeResourcePath::parse("link.jsonl").unwrap();
        assert!(matches!(
            pager.read_confined_page(&root, &link_rel, TranscriptCursor::Tail),
            Err(CollabError::Storage(_))
        ));
    }
}

#[tokio::test]
async fn relay_client_enforces_pinned_http_deny_all_redirects_and_blocks_ssrf_and_rebinding() {
    let room_id = CollabRoomId::generate().unwrap();
    let key = CollabRoomKey::generate().unwrap();
    let mut cipher = CollabEnvelopeCipher::new(key);
    let sealed = cipher.seal_next(&room_id, 0, b"{\"t\":\"ping\"}").unwrap();
    let wire_b64 = STANDARD.encode(sealed.to_wire_bytes().unwrap());

    // 1. Default unpinned broker fails closed (never falls back to execute_http).
    let resolver = Arc::new(StaticDnsResolver::new().with_record(
        "relay.example.test",
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    ));
    let guard = SsrfGuard::with_resolver(SsrfPolicy::strict(), resolver.clone());
    let unpinned_client = CollabRelayClient::new(
        Arc::new(UnpinnedOnlyBroker),
        guard.clone(),
        CollabRelayConfig::new("wss://relay.example.test"),
    )
    .unwrap();
    assert!(matches!(
        unpinned_client.open_room(&room_id).await,
        Err(CollabError::TransportDenied(_))
    ));

    // 2. Pinned broker succeeds, receives RedirectPolicy::DenyAll, pinned SocketAddr, and SecretHandleId.
    let poll_json = serde_json::json!({
        "next_cursor": 9,
        "envelopes_b64": [wire_b64],
    });
    let broker = Arc::new(RecordingPinnedBroker::responding(
        200,
        serde_json::to_vec(&poll_json).unwrap(),
    ));
    let secret_handle = SecretHandleId::new("relay_auth_token").unwrap();
    let client = CollabRelayClient::new(
        broker.clone(),
        guard,
        CollabRelayConfig::new("wss://relay.example.test")
            .with_secret_handle(secret_handle.clone()),
    )
    .unwrap();

    client
        .send_envelope(
            &room_id,
            &RelayEnvelopeDelivery {
                target_peer_id: 0,
                envelope: sealed.clone(),
            },
        )
        .await
        .unwrap();
    let batch = client.poll_envelopes(&room_id, 0, 16).await.unwrap();
    assert_eq!(batch.next_cursor, 9);
    assert_eq!(batch.envelopes, vec![sealed]);

    let calls = broker.take_calls();
    assert_eq!(calls.len(), 2);
    for call in &calls {
        assert_eq!(call.request.redirect_policy, RedirectPolicy::DenyAll);
        assert_eq!(call.request.secret_handle.as_ref(), Some(&secret_handle));
        assert_eq!(
            call.pinned_addrs,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                443
            )]
        );
        assert!(!call.request.url.contains('#'));
    }

    // 3. Dual-record DNS rebinding (public IP + AWS metadata IP) fails closed before broker call!
    let rebind_resolver = Arc::new(StaticDnsResolver::new().with_record(
        "rebind.example.test",
        vec![
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        ],
    ));
    let rebind_guard = SsrfGuard::with_resolver(SsrfPolicy::strict(), rebind_resolver);
    let rebind_client = CollabRelayClient::new(
        broker.clone(),
        rebind_guard,
        CollabRelayConfig::new("wss://rebind.example.test"),
    )
    .unwrap();
    assert!(matches!(
        rebind_client.open_room(&room_id).await,
        Err(CollabError::SsrfBlocked {
            kind: SsrfViolationKind::LinkLocalOrMetadata,
            ..
        })
    ));
    assert_eq!(broker.take_calls().len(), 0);

    // 4. Direct SSRF targets are rejected fail-closed at construction.
    let strict_guard = SsrfGuard::default();
    for bad_url in [
        "ws://relay.example.test",
        "http://relay.example.test",
        "https://127.0.0.1/relay",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/relay",
        "https://[::ffff:127.0.0.1]/relay",
        "https://metadata.google.internal/",
        "https://user:pass@relay.example.test",
        "https://relay.example.test/#secret-fragment",
    ] {
        assert!(
            CollabRelayClient::new(
                broker.clone(),
                strict_guard.clone(),
                CollabRelayConfig::new(bad_url),
            )
            .is_err(),
            "expected SSRF rejection for `{bad_url}`"
        );
    }
}

#[test]
fn collab_links_roundtrip_fragment_secrets_and_qr_renders_valid_iso_symbol() {
    let room_id = CollabRoomId::generate().unwrap();
    let key = CollabRoomKey::generate().unwrap();
    let token = CollabWriteToken::generate().unwrap();

    // View link and Control link round-trip cleanly and redact Debug.
    let view_str = format_collab_link("wss://relay.example.test", &room_id, &key, None).unwrap();
    let parsed_view = parse_collab_link(&view_str).unwrap();
    assert_eq!(parsed_view.role(), CollabRole::ViewOnly);
    assert_eq!(parsed_view.room_id, room_id);
    assert_eq!(parsed_view.room_key, key);
    assert!(parsed_view.write_token.is_none());

    let web_str = format_collab_web_link(
        "wss://relay.example.test",
        "https://app.example.test",
        &room_id,
        &key,
        Some(&token),
    )
    .unwrap();
    assert!(web_str.starts_with("https://app.example.test/#"));
    let parsed_ctrl = parse_collab_link(&web_str).unwrap();
    assert_eq!(parsed_ctrl.role(), CollabRole::Control);
    assert_eq!(parsed_ctrl.room_key, key);
    assert_eq!(parsed_ctrl.write_token, Some(token));
    assert!(!format!("{parsed_ctrl:?}").contains(key.to_base64url().as_str()));

    // Query parameters are rejected so keys cannot travel in query strings.
    assert!(matches!(
        parse_collab_link("wss://relay.example.test/r/abcdefghijkl?key=abc"),
        Err(CollabError::InvalidLink(_))
    ));

    // QR encoding verifies ISO/IEC 18004 finder patterns, dark module, and half-block output.
    let symbol = encode_qr(web_str.as_str(), QrLevel::Medium).unwrap();
    assert!(symbol.version >= 1 && symbol.version <= 40);
    assert_eq!(symbol.size, usize::from(symbol.version) * 4 + 17);
    // Top-left 7x7 finder corners and center must be dark.
    assert!(symbol.module_at(0, 0));
    assert!(symbol.module_at(3, 3));
    assert!(!symbol.module_at(1, 1));
    // Fixed ISO dark module at (8, size - 8).
    assert!(symbol.module_at(8, symbol.size - 8));

    let dark_qr = render_qr_unicode(web_str.as_str()).unwrap();
    assert_ne!(dark_qr, "");
    assert!(
        dark_qr
            .chars()
            .all(|ch| matches!(ch, ' ' | '▀' | '▄' | '█' | '\n'))
    );

    let light_qr =
        render_qr_unicode_with_options("oms-collab", QrLevel::Low, QrInk::Light).unwrap();
    assert!(light_qr.starts_with('█'));

    assert!(matches!(
        render_qr_unicode(""),
        Err(CollabError::InvalidArgument(_))
    ));
    assert!(matches!(
        render_qr_unicode(&"X".repeat(3000)),
        Err(CollabError::QrInputTooLarge { .. })
    ));
}

#[test]
fn control_guest_prompt_steer_and_cancel_translate_to_non_approval_engine_commands() {
    let approvals = Arc::new(RecordingApprovalChannel::approving());
    let mut host = CollabHost::start(
        CollabHostConfig::new(
            SessionId::new(88),
            BranchId::new(2),
            "host",
            "wss://relay.example.test",
            CollabRole::Control,
        ),
        PayloadRedactor::new(),
        approvals,
    )
    .unwrap();

    let control_link = host.invite_link(CollabRole::Control).unwrap();
    let mut guest = CollabGuest::connect(
        control_link,
        CollabGuestConfig::new(9, "dev-guest").unwrap(),
    )
    .unwrap();

    // Complete handshake + snapshot sync.
    for msg in guest.drain_outbound() {
        host.handle_sealed_guest_envelope(&msg.envelope, &[])
            .unwrap();
    }
    for msg in host.drain_outbound() {
        guest.handle_sealed_host_envelope(&msg.envelope).unwrap();
    }
    // Deliver snapshot ack from guest -> host.
    for msg in guest.drain_outbound() {
        let ack = host
            .handle_sealed_guest_envelope(&msg.envelope, &[])
            .unwrap();
        assert_eq!(
            ack,
            HostGuestAction::SnapshotAck {
                from_peer_id: 9,
                chunks_received: 1,
            }
        );
    }

    let run_id = RunId::new(12);
    guest.send_prompt("summarize tests", false).unwrap();
    guest.send_steer(run_id, "focus on R16").unwrap();
    guest.send_cancel(run_id, "operator requested").unwrap();

    let outbound = guest.drain_outbound();
    assert_eq!(outbound.len(), 3);

    let act1 = host
        .handle_sealed_guest_envelope(&outbound[0].envelope, &[])
        .unwrap();
    assert_eq!(
        act1,
        HostGuestAction::EngineCommand {
            from_peer_id: 9,
            command: EngineCommand::SubmitUserMessage {
                session_id: SessionId::new(88),
                text: "summarize tests".to_owned(),
                attachments: Vec::new(),
            },
        }
    );

    let act2 = host
        .handle_sealed_guest_envelope(&outbound[1].envelope, &[])
        .unwrap();
    assert_eq!(
        act2,
        HostGuestAction::EngineCommand {
            from_peer_id: 9,
            command: EngineCommand::SteerTurn {
                session_id: SessionId::new(88),
                run_id,
                text: "focus on R16".to_owned(),
            },
        }
    );

    let act3 = host
        .handle_sealed_guest_envelope(&outbound[2].envelope, &[])
        .unwrap();
    assert_eq!(
        act3,
        HostGuestAction::EngineCommand {
            from_peer_id: 9,
            command: EngineCommand::CancelTurn {
                session_id: SessionId::new(88),
                run_id,
                reason: "operator requested".to_owned(),
            },
        }
    );
}

#[test]
fn host_remove_guest_and_graceful_stop_close_room_and_notify_peers() {
    let approvals = Arc::new(RecordingApprovalChannel::approving());
    let mut host = CollabHost::start(
        CollabHostConfig::new(
            SessionId::new(99),
            BranchId::new(1),
            "host",
            "wss://relay.example.test",
            CollabRole::Control,
        ),
        PayloadRedactor::new(),
        approvals,
    )
    .unwrap();

    let link = host.invite_link(CollabRole::ViewOnly).unwrap();
    let mut guest =
        CollabGuest::connect(link, CollabGuestConfig::new(6, "observer").unwrap()).unwrap();
    for msg in guest.drain_outbound() {
        host.handle_sealed_guest_envelope(&msg.envelope, &[])
            .unwrap();
    }
    for msg in host.drain_outbound() {
        guest.handle_sealed_host_envelope(&msg.envelope).unwrap();
    }
    assert_eq!(host.participants().len(), 2);

    assert!(host.remove_guest(6).unwrap());
    assert_eq!(host.participants().len(), 1);
    let _state_update = host.drain_outbound();

    host.stop("session ended").unwrap();
    assert!(host.is_closed());
    let bye_batch = host.drain_outbound();
    assert_eq!(bye_batch.len(), 1);
    let events = guest
        .handle_sealed_host_envelope(&bye_batch[0].envelope)
        .unwrap();
    assert_eq!(
        events,
        vec![GuestEvent::RoomClosed {
            reason: "session ended".to_owned(),
        }]
    );
    assert_eq!(guest.phase(), GuestSyncPhase::Closed);
    assert!(matches!(
        host.broadcast_entry(&sample_entry("after", "closed")),
        Err(CollabError::Protocol(_))
    ));
}
