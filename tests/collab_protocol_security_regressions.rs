//! End-to-end security & protocol regression tests for the `collab` subsystem.
//!
//! Covers:
//! 1. Host-unicast vs broadcast separation over `CollabRelayClient` so Control `write_token` in
//!    `Hello` is NEVER broadcast or decryptable by `ViewOnly` guests.
//! 2. Authenticated Ed25519 + per-peer X25519/HKDF sender identities blocking host (`peer 0`)
//!    forgery and peer-ID spoofing toward both guests and host.
//! 3. Bounded per-peer queues, ack-paced streaming for large snapshots (`> 255` chunks) with
//!    concurrent active peers, atomic join admission, and repeated-Hello flood resistance.
//! 4. Cryptographic participant revocation via individually revocable invites + broadcast key
//!    rotation/rekeying blocking removed peers from both rejoining and decrypting post-revocation
//!    traffic.

#![cfg(feature = "collab")]

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use oms_collab::{
    AuthenticatedSealParams, COLLAB_PROTO, CollabDhSecret, CollabEntry, CollabEnvelopeChannel,
    CollabEnvelopeCipher, CollabError, CollabFrame, CollabGuest, CollabGuestConfig,
    CollabHandshakeHeader, CollabHost, CollabHostConfig, CollabLink, CollabRelayClient,
    CollabRelayConfig, CollabRole, CollabRoomId, CollabRoomKey, CollabSigningKey,
    CollabVerifyingKey, DEFAULT_SNAPSHOT_ACK_WINDOW, GuestCollabFrame, GuestEvent, GuestSyncPhase,
    HOST_PEER_ID, HostCollabFrame, HostGuestAction, PayloadRedactor, QrLevel, RelayDeliveryTarget,
    RelayEnvelopeDelivery, RelayRecipient, SealedCollabEnvelope, SessionKeyContext, SsrfGuard,
    SsrfPolicy, StaticDnsResolver, WireBroadcastKey, derive_session_keys, encode_qr,
    format_collab_link, parse_collab_link,
};
use oms_contracts::{
    ApprovalDecision, ApprovalRequest, BranchId, EngineCommand, EngineEvent, HttpBrokerRequest,
    HttpBrokerResponse, RedirectPolicy, SessionId,
};
use oms_sdk::{FixedClock, HttpCredentialBroker, SdkError, TrustedApprovalChannel};
use serde::Deserialize;
use url::Url;

struct ApprovingChannel;

#[async_trait]
impl TrustedApprovalChannel for ApprovingChannel {
    async fn request_approval(&self, req: ApprovalRequest) -> Result<ApprovalDecision, SdkError> {
        Ok(ApprovalDecision::ApprovedOnce {
            binding: req.binding,
            decided_at_unix_ms: 1_700_000_000_000,
        })
    }
}

#[derive(Debug, Clone)]
struct StoredRelayFrame {
    cursor: u64,
    target: RelayDeliveryTarget,
    envelope_b64: String,
    raw_post_body: String,
}

#[derive(Debug, Deserialize)]
struct IncomingPostFrame {
    target: RelayDeliveryTarget,
    envelope_b64: String,
}

/// In-memory HTTP relay implementing real `RelayDeliveryTarget` routing behind
/// `HttpCredentialBroker::execute_http_pinned`.
struct InMemoryRelayBroker {
    rooms: Mutex<BTreeMap<String, Vec<StoredRelayFrame>>>,
}

impl InMemoryRelayBroker {
    fn new() -> Self {
        Self {
            rooms: Mutex::new(BTreeMap::new()),
        }
    }

    fn posted_frames(&self, room_id: &CollabRoomId) -> Vec<StoredRelayFrame> {
        self.rooms
            .lock()
            .unwrap()
            .get(room_id.as_str())
            .cloned()
            .unwrap_or_default()
    }
}

#[async_trait]
impl HttpCredentialBroker for InMemoryRelayBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        panic!("unpinned execute_http must never be invoked by CollabRelayClient");
    }

    async fn execute_http_pinned(
        &self,
        req: HttpBrokerRequest,
        pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        assert_eq!(req.redirect_policy, RedirectPolicy::DenyAll);
        assert_ne!(pinned_addrs, []);

        let parsed = Url::parse(&req.url).unwrap();
        let segments: Vec<&str> = parsed.path().trim_matches('/').split('/').collect();
        assert_eq!(segments.first().copied(), Some("r"));
        let room_id = segments[1].to_owned();

        let mut rooms = self.rooms.lock().unwrap();
        match (req.method.as_str(), segments.get(2).copied()) {
            ("POST", Some("open")) => {
                rooms.entry(room_id).or_default();
                Ok(HttpBrokerResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: b"{}".to_vec(),
                    final_url: req.url,
                    redirect_count: 0,
                })
            }
            ("POST", Some("frames")) => {
                let raw_post_body = String::from_utf8(req.body.clone()).unwrap();
                let incoming: IncomingPostFrame = serde_json::from_slice(&req.body).unwrap();
                let frames = rooms.entry(room_id).or_default();
                let cursor = u64::try_from(frames.len() + 1).unwrap();
                frames.push(StoredRelayFrame {
                    cursor,
                    target: incoming.target,
                    envelope_b64: incoming.envelope_b64,
                    raw_post_body,
                });
                Ok(HttpBrokerResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: b"{}".to_vec(),
                    final_url: req.url,
                    redirect_count: 0,
                })
            }
            ("GET", Some("frames")) => {
                let mut recipient_raw = String::new();
                let mut after: u64 = 0;
                let mut limit: usize = 64;
                for (key, val) in parsed.query_pairs() {
                    match key.as_ref() {
                        "recipient" => recipient_raw = val.into_owned(),
                        "after" => after = val.parse().unwrap(),
                        "limit" => limit = val.parse().unwrap(),
                        _ => {}
                    }
                }
                let recipient = if recipient_raw == "host" {
                    RelayRecipient::Host
                } else if let Some(peer_str) = recipient_raw.strip_prefix("peer:") {
                    RelayRecipient::peer(peer_str.parse().unwrap()).unwrap()
                } else {
                    panic!("unexpected relay recipient query `{recipient_raw}`");
                };

                let frames = rooms.get(&room_id).cloned().unwrap_or_default();
                let mut envelopes_b64 = Vec::new();
                let mut next_cursor = after;
                for stored in frames {
                    if stored.cursor <= after {
                        continue;
                    }
                    next_cursor = stored.cursor;
                    if recipient.accepts(stored.target) {
                        envelopes_b64.push(stored.envelope_b64);
                        if envelopes_b64.len() >= limit {
                            break;
                        }
                    }
                }

                let body = serde_json::to_vec(&serde_json::json!({
                    "next_cursor": next_cursor,
                    "envelopes_b64": envelopes_b64,
                }))
                .unwrap();
                Ok(HttpBrokerResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body,
                    final_url: req.url,
                    redirect_count: 0,
                })
            }
            other => panic!("unexpected relay HTTP request: {other:?}"),
        }
    }
}

fn new_host(max_role: CollabRole) -> CollabHost {
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    CollabHost::start_with_clock(
        CollabHostConfig::new(
            SessionId::new(100),
            BranchId::new(1),
            "host-main",
            "wss://relay.example.test",
            max_role,
        ),
        PayloadRedactor::new(),
        Arc::new(ApprovingChannel),
        clock,
    )
    .unwrap()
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

struct InspectableGuest {
    room_id: CollabRoomId,
    peer_id: u32,
    host_vk: CollabVerifyingKey,
    signing_key: CollabSigningKey,
    handshake: CollabHandshakeHeader,
    g2h_cipher: CollabEnvelopeCipher,
    h2g_cipher: CollabEnvelopeCipher,
    broadcast_key: Option<CollabRoomKey>,
    broadcast_epoch: u64,
}

impl InspectableGuest {
    fn connect_raw(link: &CollabLink, peer_id: u32) -> (Self, SealedCollabEnvelope) {
        let auth = link.auth.expect("v2 link auth required");
        let signing_key = CollabSigningKey::generate().unwrap();
        let guest_vk = signing_key.verifying_key();
        let dh_secret = CollabDhSecret::generate().unwrap();
        let guest_dh_pub = dh_secret.public_key();
        let shared = dh_secret.diffie_hellman(&auth.host_dh_public).unwrap();
        let keys = derive_session_keys(
            &shared,
            &SessionKeyContext {
                room_id: &link.room_id,
                invite_id: auth.invite_id,
                invite_secret: &link.room_key,
                peer_id,
                guest_dh_public: &guest_dh_pub,
                host_dh_public: &auth.host_dh_public,
                guest_verifying_key: &guest_vk,
                host_verifying_key: &auth.host_public_key,
            },
        )
        .unwrap();
        let handshake = CollabHandshakeHeader {
            invite_id: auth.invite_id,
            guest_dh_public: guest_dh_pub,
            guest_verifying_key: guest_vk,
        };
        let mut peer = Self {
            room_id: link.room_id.clone(),
            peer_id,
            host_vk: auth.host_public_key,
            signing_key,
            handshake,
            g2h_cipher: CollabEnvelopeCipher::new(keys.guest_to_host),
            h2g_cipher: CollabEnvelopeCipher::new(keys.host_to_guest),
            broadcast_key: None,
            broadcast_epoch: 0,
        };
        let hello_frame = GuestCollabFrame::Hello {
            proto: COLLAB_PROTO,
            name: format!("raw-{peer_id}"),
            write_token: link
                .write_token
                .as_ref()
                .map(|tok| oms_collab::collab::WireWriteToken::new(tok.to_base64url().to_string())),
        };
        let plaintext = serde_json::to_vec(&CollabFrame::Guest(hello_frame)).unwrap();
        let params = AuthenticatedSealParams {
            channel: CollabEnvelopeChannel::GuestHello,
            room_id: &peer.room_id,
            key_epoch: 0,
            sender_peer_id: peer.peer_id,
            target_peer_id: HOST_PEER_ID,
            handshake: Some(peer.handshake),
        };
        let hello_env = peer
            .g2h_cipher
            .seal_signed_next(&params, &peer.signing_key, &plaintext)
            .unwrap();
        (peer, hello_env)
    }

    fn absorb_welcome(&mut self, deliveries: &[RelayEnvelopeDelivery]) {
        for delivery in deliveries {
            if delivery.envelope.channel == CollabEnvelopeChannel::HostUnicast
                && delivery.envelope.target_peer_id == self.peer_id
            {
                let plain = self
                    .h2g_cipher
                    .open_verified_ordered(&delivery.envelope, &self.room_id, &self.host_vk)
                    .unwrap();
                if let CollabFrame::Host(HostCollabFrame::Welcome {
                    key_epoch,
                    broadcast_key,
                    ..
                }) = serde_json::from_slice::<CollabFrame>(&plain).unwrap()
                {
                    self.broadcast_key = Some(broadcast_key.to_room_key());
                    self.broadcast_epoch = key_epoch;
                }
            }
        }
    }
}

#[tokio::test]
async fn relay_separates_host_unicast_from_broadcast_and_protects_control_write_token() {
    let broker = Arc::new(InMemoryRelayBroker::new());
    let resolver = Arc::new(StaticDnsResolver::new().with_record(
        "relay.example.test",
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    ));
    let guard = SsrfGuard::with_resolver(SsrfPolicy::strict(), resolver);
    let relay = CollabRelayClient::new(
        broker.clone(),
        guard,
        CollabRelayConfig::new("wss://relay.example.test"),
    )
    .unwrap();

    // Verify invalid target / recipient peer_id 0 is rejected fail-closed.
    assert!(matches!(
        RelayDeliveryTarget::peer(HOST_PEER_ID),
        Err(CollabError::InvalidArgument(_))
    ));
    assert!(matches!(
        RelayRecipient::peer(HOST_PEER_ID),
        Err(CollabError::InvalidArgument(_))
    ));

    let mut host = new_host(CollabRole::Control);
    let room_id = host.room_id().clone();
    relay.open_room(&room_id).await.unwrap();

    let view_link = host.invite_link(CollabRole::ViewOnly).unwrap();
    let control_link = host.invite_link(CollabRole::Control).unwrap();
    let control_token_b64 = control_link
        .write_token
        .as_ref()
        .unwrap()
        .to_base64url()
        .to_string();

    // 1. ViewOnly guest (peer 2) connects via relay and syncs cleanly.
    let mut viewer = CollabGuest::connect(
        view_link.clone(),
        CollabGuestConfig::new(2, "viewer").unwrap(),
    )
    .unwrap();
    let viewer_hello_out = viewer.drain_outbound();
    assert_eq!(viewer_hello_out.len(), 1);
    assert_eq!(viewer_hello_out[0].target, RelayDeliveryTarget::Host);
    relay
        .send_envelope(&room_id, &viewer_hello_out[0])
        .await
        .unwrap();

    let mut host_cursor = 0;
    let mut viewer_cursor = 0;
    let mut ctrl_cursor = 0;

    let batch = relay
        .poll_envelopes_for_host(&room_id, host_cursor, 16)
        .await
        .unwrap();
    host_cursor = batch.next_cursor;
    assert_eq!(batch.envelopes.len(), 1);
    host.handle_sealed_guest_envelope(&batch.envelopes[0], &[sample_entry("e0", "welcome")])
        .unwrap();
    for delivery in host.drain_outbound() {
        assert_eq!(delivery.target, RelayDeliveryTarget::Peer { peer_id: 2 });
        relay.send_envelope(&room_id, &delivery).await.unwrap();
    }
    let viewer_welcome = relay
        .poll_envelopes_for_peer(&room_id, 2, viewer_cursor, 16)
        .await
        .unwrap();
    viewer_cursor = viewer_welcome.next_cursor;
    assert_eq!(viewer_welcome.envelopes.len(), 2);
    for env in &viewer_welcome.envelopes {
        viewer.handle_sealed_host_envelope(env).unwrap();
    }
    assert_eq!(viewer.phase(), GuestSyncPhase::Live);

    // 2. Control guest (peer 3) connects and posts Hello carrying write_token to relay.
    let mut controller = CollabGuest::connect(
        control_link.clone(),
        CollabGuestConfig::new(3, "controller").unwrap(),
    )
    .unwrap();
    let ctrl_hello_out = controller.drain_outbound();
    assert_eq!(ctrl_hello_out.len(), 1);
    assert_eq!(ctrl_hello_out[0].target, RelayDeliveryTarget::Host);
    relay
        .send_envelope(&room_id, &ctrl_hello_out[0])
        .await
        .unwrap();

    // Inspect the exact HTTP POST payload sent to the relay: explicit Host unicast, zero token leak.
    let stored = broker.posted_frames(&room_id);
    let ctrl_post = stored.last().unwrap();
    assert_eq!(ctrl_post.target, RelayDeliveryTarget::Host);
    assert!(ctrl_post.raw_post_body.contains("\"kind\":\"host\""));
    assert!(!ctrl_post.raw_post_body.contains("broadcast"));
    assert!(!ctrl_post.raw_post_body.contains(&control_token_b64));
    assert!(
        !ctrl_post
            .raw_post_body
            .contains(control_link.room_key.to_base64url().as_str())
    );

    // 3. ViewOnly guest polls relay: MUST receive ZERO envelopes (never receives Control's Hello!).
    let viewer_poll = relay
        .poll_envelopes_for_peer(&room_id, 2, viewer_cursor, 16)
        .await
        .unwrap();
    viewer_cursor = viewer_poll.next_cursor;
    assert!(
        viewer_poll.envelopes.is_empty(),
        "ViewOnly guest must never receive Control guest's host-unicast Hello"
    );

    // 4. Host polls relay: receives Control guest's Hello and admits Control peer cleanly.
    let host_poll = relay
        .poll_envelopes_for_host(&room_id, host_cursor, 16)
        .await
        .unwrap();
    host_cursor = host_poll.next_cursor;
    assert_eq!(host_poll.envelopes.len(), 1);
    let joined = host
        .handle_sealed_guest_envelope(&host_poll.envelopes[0], &[sample_entry("e0", "welcome")])
        .unwrap();
    assert!(matches!(
        joined,
        HostGuestAction::GuestJoined { ref participant }
            if participant.peer_id == 3 && participant.role == CollabRole::Control
    ));
    for delivery in host.drain_outbound() {
        assert_eq!(delivery.target, RelayDeliveryTarget::Peer { peer_id: 3 });
        relay.send_envelope(&room_id, &delivery).await.unwrap();
    }

    // ViewOnly guest STILL receives zero frames from peer 3's unicast Welcome/SnapshotChunk.
    let viewer_poll_2 = relay
        .poll_envelopes_for_peer(&room_id, 2, viewer_cursor, 16)
        .await
        .unwrap();
    viewer_cursor = viewer_poll_2.next_cursor;
    assert_eq!(viewer_poll_2.envelopes.len(), 0);

    // Control guest polls relay, completes sync, and submits a Control prompt via host unicast.
    let ctrl_welcome = relay
        .poll_envelopes_for_peer(&room_id, 3, ctrl_cursor, 16)
        .await
        .unwrap();
    ctrl_cursor = ctrl_welcome.next_cursor;
    for env in &ctrl_welcome.envelopes {
        controller.handle_sealed_host_envelope(env).unwrap();
    }
    assert_eq!(controller.phase(), GuestSyncPhase::Live);
    // Drain ack + prompt and post strictly to Host.
    controller.send_prompt("run tests", false).unwrap();
    for delivery in controller.drain_outbound() {
        assert_eq!(delivery.target, RelayDeliveryTarget::Host);
        relay.send_envelope(&room_id, &delivery).await.unwrap();
    }

    // ViewOnly guest STILL receives zero guest->host frames.
    let viewer_poll_3 = relay
        .poll_envelopes_for_peer(&room_id, 2, viewer_cursor, 16)
        .await
        .unwrap();
    assert_eq!(viewer_poll_3.envelopes.len(), 0);

    // Host polls and receives Control guest's ack + prompt cleanly.
    let host_prompt_batch = relay
        .poll_envelopes_for_host(&room_id, host_cursor, 16)
        .await
        .unwrap();
    assert_eq!(host_prompt_batch.envelopes.len(), 2);
    let _ = host
        .handle_sealed_guest_envelope(&host_prompt_batch.envelopes[0], &[])
        .unwrap();
    let prompt_action = host
        .handle_sealed_guest_envelope(&host_prompt_batch.envelopes[1], &[])
        .unwrap();
    assert_eq!(
        prompt_action,
        HostGuestAction::EngineCommand {
            from_peer_id: 3,
            command: EngineCommand::SubmitUserMessage {
                session_id: SessionId::new(100),
                text: "run tests".to_owned(),
                attachments: Vec::new(),
            },
        }
    );

    // 5. Cryptographic defense-in-depth: even if a malicious relay reflected Control guest's raw
    //    Hello envelope to ViewOnly guest, ViewOnly guest cannot decrypt or accept it!
    let leaked_hello = &ctrl_hello_out[0].envelope;
    assert!(viewer.handle_sealed_host_envelope(leaked_hello).is_err());
    let viewer_link_cipher = CollabEnvelopeCipher::new(view_link.room_key);
    assert!(matches!(
        viewer_link_cipher.open(leaked_hello, &room_id),
        Err(CollabError::CryptoFailed(_))
    ));

    // Also confirm broadcast frames DO reach both guests over the relay.
    host.broadcast_entry(&sample_entry("e1", "shared update"))
        .unwrap();
    for delivery in host.drain_outbound() {
        assert_eq!(delivery.target, RelayDeliveryTarget::Broadcast);
        relay.send_envelope(&room_id, &delivery).await.unwrap();
    }
    let v_bcast = relay
        .poll_envelopes_for_peer(&room_id, 2, viewer_poll_3.next_cursor, 16)
        .await
        .unwrap();
    let c_bcast = relay
        .poll_envelopes_for_peer(&room_id, 3, ctrl_cursor, 16)
        .await
        .unwrap();
    assert_eq!(v_bcast.envelopes.len(), 1);
    assert_eq!(c_bcast.envelopes.len(), 1);
    viewer
        .handle_sealed_host_envelope(&v_bcast.envelopes[0])
        .unwrap();
    controller
        .handle_sealed_host_envelope(&c_bcast.envelopes[0])
        .unwrap();
    assert_eq!(viewer.entries().len(), 2);
    assert_eq!(controller.entries().len(), 2);
}

#[tokio::test]
async fn split_broadcast_drain_waits_for_welcome_installation_and_snapshot_boundary() {
    let broker = Arc::new(InMemoryRelayBroker::new());
    let resolver = Arc::new(StaticDnsResolver::new().with_record(
        "relay.example.test",
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    ));
    let relay = CollabRelayClient::new(
        broker.clone(),
        SsrfGuard::with_resolver(SsrfPolicy::strict(), resolver),
        CollabRelayConfig::new("wss://relay.example.test"),
    )
    .unwrap();

    let mut host = new_host(CollabRole::Control);
    let room_id = host.room_id().clone();
    relay.open_room(&room_id).await.unwrap();

    let mut guest = CollabGuest::connect(
        host.invite_link(CollabRole::ViewOnly).unwrap(),
        CollabGuestConfig::new(2, "joining-viewer").unwrap(),
    )
    .unwrap();
    for hello in guest.drain_outbound() {
        relay.send_envelope(&room_id, &hello).await.unwrap();
    }

    let host_hello = relay
        .poll_envelopes_for_host(&room_id, 0, 16)
        .await
        .unwrap();
    assert_eq!(host_hello.envelopes.len(), 1);
    host.handle_sealed_guest_envelope(
        &host_hello.envelopes[0],
        &[sample_entry("snapshot-entry", "snapshot boundary")],
    )
    .unwrap();

    host.broadcast_entry(&sample_entry("live-entry", "queued after admission"))
        .unwrap();

    // A split relay pump that drains broadcasts first must publish nothing until this peer's
    // Welcome installs the broadcast key. Before the fix this returned the live broadcast, and
    // the newly admitted peer polled ciphertext it could not decrypt.
    assert!(
        host.drain_broadcast_outbound().is_empty(),
        "undrained Welcome must hold post-admission broadcasts"
    );
    let premature_poll = relay
        .poll_envelopes_for_peer(&room_id, 2, 0, 16)
        .await
        .unwrap();
    assert!(
        premature_poll.envelopes.is_empty(),
        "relay must expose no broadcast before Welcome"
    );

    let peer_deliveries = host.drain_peer_outbound(2);
    assert_eq!(peer_deliveries.len(), 2);
    for delivery in &peer_deliveries {
        assert_eq!(delivery.target, RelayDeliveryTarget::Peer { peer_id: 2 });
        relay.send_envelope(&room_id, delivery).await.unwrap();
    }

    let broadcast_deliveries = host.drain_broadcast_outbound();
    assert_eq!(broadcast_deliveries.len(), 1);
    assert_eq!(
        broadcast_deliveries[0].target,
        RelayDeliveryTarget::Broadcast
    );
    relay
        .send_envelope(&room_id, &broadcast_deliveries[0])
        .await
        .unwrap();

    let guest_batch = relay
        .poll_envelopes_for_peer(&room_id, 2, premature_poll.next_cursor, 16)
        .await
        .unwrap();
    assert_eq!(guest_batch.envelopes.len(), 3);

    let mut events = Vec::new();
    for envelope in &guest_batch.envelopes {
        events.extend(guest.handle_sealed_host_envelope(envelope).unwrap());
    }
    assert_eq!(guest.phase(), GuestSyncPhase::Live);
    assert_eq!(
        guest
            .entries()
            .iter()
            .map(|entry| entry.id.as_str())
            .collect::<Vec<_>>(),
        vec!["snapshot-entry", "live-entry"]
    );
    assert!(matches!(
        events.as_slice(),
        [
            GuestEvent::SnapshotReady { entry_count: 1, .. },
            GuestEvent::EntryAppended(entry)
        ] if entry.id == "live-entry"
    ));

    let posted = broker.posted_frames(&room_id);
    assert_eq!(
        posted.iter().map(|frame| frame.target).collect::<Vec<_>>(),
        vec![
            RelayDeliveryTarget::Host,
            RelayDeliveryTarget::Peer { peer_id: 2 },
            RelayDeliveryTarget::Peer { peer_id: 2 },
            RelayDeliveryTarget::Broadcast,
        ]
    );
}

#[test]
fn view_only_guest_cannot_spoof_host_frames_or_control_peer_identities() {
    let mut host = new_host(CollabRole::Control);
    let room_id = host.room_id().clone();

    let view_link = host.invite_link(CollabRole::ViewOnly).unwrap();
    let ctrl_link = host.invite_link(CollabRole::Control).unwrap();

    // Malicious ViewOnly guest (peer 2) connects and extracts the real shared broadcast key.
    let (mut evil_viewer, evil_hello) = InspectableGuest::connect_raw(&view_link, 2);
    host.handle_sealed_guest_envelope(&evil_hello, &[]).unwrap();
    let viewer_welcome = host.drain_peer_outbound(2);
    evil_viewer.absorb_welcome(&viewer_welcome);
    let shared_broadcast_key = evil_viewer.broadcast_key.clone().unwrap();
    assert_eq!(evil_viewer.broadcast_epoch, 1);

    // Legitimate Control guest (peer 3) connects and reaches Live.
    let mut ctrl_guest = CollabGuest::connect(
        ctrl_link,
        CollabGuestConfig::new(3, "honest-controller").unwrap(),
    )
    .unwrap();
    for msg in ctrl_guest.drain_outbound() {
        host.handle_sealed_guest_envelope(&msg.envelope, &[])
            .unwrap();
    }
    for msg in host.drain_peer_outbound(3) {
        ctrl_guest
            .handle_sealed_host_envelope(&msg.envelope)
            .unwrap();
    }
    for ack in ctrl_guest.drain_outbound() {
        host.handle_sealed_guest_envelope(&ack.envelope, &[])
            .unwrap();
    }
    assert_eq!(ctrl_guest.phase(), GuestSyncPhase::Live);

    // 1. ViewOnly guest forges HostBroadcast `Bye` claiming sender_peer_id = 0 under the real
    //    shared broadcast_key — unsigned. Control guest MUST reject fail-closed!
    let bye_bytes = serde_json::to_vec(&CollabFrame::Host(HostCollabFrame::Bye {
        reason: "spoofed room shutdown".to_owned(),
    }))
    .unwrap();
    let forged_aad = oms_collab::CollabEnvelopeAad::for_channel(
        CollabEnvelopeChannel::HostBroadcast,
        room_id.clone(),
        1,
        1,
        HOST_PEER_ID,
        HOST_PEER_ID,
        None,
    );
    let broadcast_cipher = CollabEnvelopeCipher::new(shared_broadcast_key.clone());
    let unsigned_forged_bye = broadcast_cipher
        .seal_with_aad(&forged_aad, &bye_bytes)
        .unwrap();
    assert!(matches!(
        ctrl_guest.handle_sealed_host_envelope(&unsigned_forged_bye),
        Err(CollabError::CryptoFailed(_))
    ));
    assert_eq!(ctrl_guest.phase(), GuestSyncPhase::Live);

    // 2. ViewOnly guest signs forged HostBroadcast `Bye`, `Entry`, and `State` with its own
    //    Ed25519 key while encrypting under the real shared broadcast_key -> MUST reject!
    for forged_frame in [
        HostCollabFrame::Bye {
            reason: "forged signed bye".to_owned(),
        },
        HostCollabFrame::Entry {
            entry: sample_entry("spoof", "injected assistant message"),
        },
        HostCollabFrame::State {
            state: host.session_state(),
        },
    ] {
        let plain = serde_json::to_vec(&CollabFrame::Host(forged_frame)).unwrap();
        let signed_forged = broadcast_cipher
            .seal_signed_with_aad(&forged_aad, &evil_viewer.signing_key, &plain)
            .unwrap();
        assert!(matches!(
            ctrl_guest.handle_sealed_host_envelope(&signed_forged),
            Err(CollabError::CryptoFailed(_))
        ));
    }
    assert_eq!(ctrl_guest.phase(), GuestSyncPhase::Live);
    assert_eq!(ctrl_guest.entries(), []);

    // 3. ViewOnly guest forges HostUnicast `Rekey` claiming sender_peer_id = 0, target = 3 -> rejected!
    let forged_rekey_bytes = serde_json::to_vec(&CollabFrame::Host(HostCollabFrame::Rekey {
        key_epoch: 2,
        broadcast_key: WireBroadcastKey::from_key(&CollabRoomKey::generate().unwrap()),
    }))
    .unwrap();
    let forged_rekey_aad = oms_collab::CollabEnvelopeAad::for_channel(
        CollabEnvelopeChannel::HostUnicast,
        room_id.clone(),
        0,
        99,
        HOST_PEER_ID,
        3,
        None,
    );
    let forged_rekey = broadcast_cipher
        .seal_signed_with_aad(
            &forged_rekey_aad,
            &evil_viewer.signing_key,
            &forged_rekey_bytes,
        )
        .unwrap();
    assert!(matches!(
        ctrl_guest.handle_sealed_host_envelope(&forged_rekey),
        Err(CollabError::CryptoFailed(_))
    ));

    // 4. ViewOnly guest (peer 2) spoofs Control guest's peer ID (peer 3) toward the Host,
    //    trying both ViewOnly's own g2h key and the shared broadcast key -> Host MUST reject!
    let spoof_prompt_plain = serde_json::to_vec(&CollabFrame::Guest(GuestCollabFrame::Prompt {
        text: "unauthorized command spoofed as peer 3".to_owned(),
        follow_up: false,
    }))
    .unwrap();
    let spoof_peer3_aad = oms_collab::CollabEnvelopeAad::for_channel(
        CollabEnvelopeChannel::GuestUnicast,
        room_id.clone(),
        0,
        10,
        3, // Spoofing Control guest peer 3!
        HOST_PEER_ID,
        None,
    );
    let spoof_with_g2h = evil_viewer
        .g2h_cipher
        .seal_signed_with_aad(
            &spoof_peer3_aad,
            &evil_viewer.signing_key,
            &spoof_prompt_plain,
        )
        .unwrap();
    assert!(matches!(
        host.handle_sealed_guest_envelope(&spoof_with_g2h, &[]),
        Err(CollabError::CryptoFailed(_))
    ));

    let spoof_with_bcast = broadcast_cipher
        .seal_signed_with_aad(
            &spoof_peer3_aad,
            &evil_viewer.signing_key,
            &spoof_prompt_plain,
        )
        .unwrap();
    assert!(matches!(
        host.handle_sealed_guest_envelope(&spoof_with_bcast, &[]),
        Err(CollabError::CryptoFailed(_))
    ));

    // 5. Neither host nor guest replay windows were poisoned: genuine traffic still works cleanly!
    host.broadcast_entry(&sample_entry("real-host", "authentic entry"))
        .unwrap();
    for delivery in host.drain_broadcast_outbound() {
        let events = ctrl_guest
            .handle_sealed_host_envelope(&delivery.envelope)
            .unwrap();
        assert_eq!(events.len(), 1);
    }
    assert_eq!(ctrl_guest.entries().len(), 1);
    assert_eq!(ctrl_guest.entries()[0].id, "real-host");

    ctrl_guest
        .send_prompt("genuine control prompt", false)
        .unwrap();
    let real_out = ctrl_guest.drain_outbound();
    assert_eq!(real_out.len(), 1);
    let act = host
        .handle_sealed_guest_envelope(&real_out[0].envelope, &[])
        .unwrap();
    assert!(matches!(
        act,
        HostGuestAction::EngineCommand {
            from_peer_id: 3,
            ..
        }
    ));
}

#[test]
fn large_snapshot_over_255_chunks_streams_via_ack_pacing_without_starving_active_peers() {
    let mut host = new_host(CollabRole::Control);

    // 1. Existing active guest (peer 2) is already Live.
    let active_link = host.invite_link(CollabRole::ViewOnly).unwrap();
    let mut active_guest = CollabGuest::connect(
        active_link,
        CollabGuestConfig::new(2, "active-peer").unwrap(),
    )
    .unwrap();
    for msg in active_guest.drain_outbound() {
        host.handle_sealed_guest_envelope(&msg.envelope, &[])
            .unwrap();
    }
    for msg in host.drain_peer_outbound(2) {
        active_guest
            .handle_sealed_host_envelope(&msg.envelope)
            .unwrap();
    }
    for ack in active_guest.drain_outbound() {
        host.handle_sealed_guest_envelope(&ack.envelope, &[])
            .unwrap();
    }
    assert_eq!(active_guest.phase(), GuestSyncPhase::Live);

    // 2. Construct a snapshot requiring 270 distinct chunks (> 255): 128 entries per chunk
    //    (SNAPSHOT_CHUNK_MAX_ENTRIES = 128) yields 270 chunks (34,560 entries).
    let chunk_count = 270_usize;
    let total_entries = chunk_count * oms_collab::collab::SNAPSHOT_CHUNK_MAX_ENTRIES;
    let large_snapshot: Vec<CollabEntry> = (0..total_entries)
        .map(|idx| sample_entry(&format!("snap-{idx}"), "m"))
        .collect();

    // 3. New guest (peer 3) joins against the 300-chunk snapshot.
    let join_link = host.invite_link(CollabRole::Control).unwrap();
    let mut joining_guest =
        CollabGuest::connect(join_link, CollabGuestConfig::new(3, "large-sync").unwrap()).unwrap();
    let hello = joining_guest.drain_outbound();
    assert_eq!(hello.len(), 1);
    let joined = host
        .handle_sealed_guest_envelope(&hello[0].envelope, &large_snapshot)
        .unwrap();
    assert!(matches!(
        joined,
        HostGuestAction::GuestJoined { ref participant } if participant.peer_id == 3
    ));

    // Broadcast queue MUST be completely unstarved (0 frames), and peer 3's initial queue MUST
    // be bounded by 1 Welcome + DEFAULT_SNAPSHOT_ACK_WINDOW chunks (17 << 256).
    assert_eq!(host.queued_broadcast_len(), 0);
    assert_eq!(
        host.queued_peer_outbound_len(3),
        1 + DEFAULT_SNAPSHOT_ACK_WINDOW
    );

    // 4. Pump ack-paced chunks while interleaving live broadcasts delivered immediately to peer 2.
    let mut delivered_chunks = 0_usize;
    let mut peak_peer_queue = host.queued_peer_outbound_len(3);
    let mut interleaved_broadcasts: Vec<RelayEnvelopeDelivery> = Vec::new();
    let mut rounds = 0_usize;

    while joining_guest.phase() != GuestSyncPhase::Live {
        rounds += 1;
        assert!(rounds < 100, "ack-paced snapshot sync failed to converge");

        let peer_batch = host.drain_peer_outbound(3);
        assert!(
            !peer_batch.is_empty(),
            "host must emit next ack-paced snapshot window"
        );
        for delivery in peer_batch {
            assert_eq!(delivery.target, RelayDeliveryTarget::Peer { peer_id: 3 });
            let events = joining_guest
                .handle_sealed_host_envelope(&delivery.envelope)
                .unwrap();
            if matches!(
                joining_guest.phase(),
                GuestSyncPhase::SyncingSnapshot { .. } | GuestSyncPhase::Live
            ) && (!events.is_empty()
                || matches!(
                    joining_guest.phase(),
                    GuestSyncPhase::SyncingSnapshot {
                        next_chunk_index, ..
                    } if next_chunk_index as usize > delivered_chunks
                ))
            {
                delivered_chunks += 1;
            }
        }

        // At three mid-sync points, broadcast a live entry and prove active peer 2 receives it
        // immediately without any starvation from peer 3's >255-chunk transfer!
        if matches!(rounds, 2 | 8 | 14) {
            let live_id = format!("live-round-{rounds}");
            host.broadcast_entry(&sample_entry(&live_id, "concurrent live update"))
                .unwrap();
            let bcast = host.drain_broadcast_outbound();
            assert_eq!(bcast.len(), 1);
            let active_evs = active_guest
                .handle_sealed_host_envelope(&bcast[0].envelope)
                .unwrap();
            assert!(matches!(
                active_evs.first(),
                Some(GuestEvent::EntryAppended(entry)) if entry.id == live_id
            ));
            // Also deliver the broadcast to joining_guest while still syncing so it buffers in held_frames.
            if joining_guest.phase() == GuestSyncPhase::Live {
                interleaved_broadcasts.push(bcast[0].clone());
            } else {
                let held_evs = joining_guest
                    .handle_sealed_host_envelope(&bcast[0].envelope)
                    .unwrap();
                assert_eq!(held_evs.len(), 0);
            }
        }

        // Pump SnapshotAck frames from peer 3 back to host to advance the ack window.
        let acks = joining_guest.drain_outbound();
        for ack in acks {
            assert_eq!(ack.target, RelayDeliveryTarget::Host);
            let act = host
                .handle_sealed_guest_envelope(&ack.envelope, &[])
                .unwrap();
            assert!(matches!(
                act,
                HostGuestAction::SnapshotAck {
                    from_peer_id: 3,
                    ..
                }
            ));
            peak_peer_queue = peak_peer_queue.max(host.queued_peer_outbound_len(3));
        }
    }

    for trailing in interleaved_broadcasts {
        joining_guest
            .handle_sealed_host_envelope(&trailing.envelope)
            .unwrap();
    }

    assert_eq!(delivered_chunks, chunk_count);
    assert!(
        peak_peer_queue <= 1 + DEFAULT_SNAPSHOT_ACK_WINDOW,
        "peak per-peer queue {peak_peer_queue} exceeded ack window bound"
    );
    assert_eq!(active_guest.entries().len(), 3);
    assert_eq!(joining_guest.entries().len(), total_entries + 3);
    assert_eq!(joining_guest.entries()[0].id, "snap-0");
    assert_eq!(
        joining_guest.entries()[total_entries - 1].id,
        format!("snap-{}", total_entries - 1)
    );
    assert_eq!(joining_guest.entries()[total_entries].id, "live-round-2");
    assert_eq!(
        joining_guest.entries()[total_entries + 1].id,
        "live-round-8"
    );
    assert_eq!(
        joining_guest.entries()[total_entries + 2].id,
        "live-round-14"
    );
}

#[test]
fn snapshot_sync_rejects_chunk_gaps_and_coalesces_acks_at_capacity_one() {
    let snapshot: Vec<CollabEntry> = (0..129)
        .map(|index| sample_entry(&format!("snapshot-{index}"), "value"))
        .collect();

    let mut gap_host = new_host(CollabRole::ViewOnly);
    let mut gap_config = CollabGuestConfig::new(2, "gap-check").unwrap();
    gap_config.max_outbound_queue = 1;
    let mut gap_guest = CollabGuest::connect(
        gap_host.invite_link(CollabRole::ViewOnly).unwrap(),
        gap_config,
    )
    .unwrap();
    let hello = gap_guest.drain_outbound();
    gap_host
        .handle_sealed_guest_envelope(&hello[0].envelope, &snapshot)
        .unwrap();
    let deliveries = gap_host.drain_peer_outbound(2);
    assert_eq!(deliveries.len(), 3);
    gap_guest
        .handle_sealed_host_envelope(&deliveries[0].envelope)
        .unwrap();
    assert!(matches!(
        gap_guest.handle_sealed_host_envelope(&deliveries[2].envelope),
        Err(CollabError::Protocol(_))
    ));
    assert_eq!(
        gap_guest.phase(),
        GuestSyncPhase::SyncingSnapshot {
            expected_entries: 129,
            next_chunk_index: 0,
        }
    );
    assert!(gap_guest.entries().is_empty());

    let mut ack_host = new_host(CollabRole::ViewOnly);
    let mut ack_config = CollabGuestConfig::new(3, "ack-coalesce").unwrap();
    ack_config.max_outbound_queue = 1;
    let mut ack_guest = CollabGuest::connect(
        ack_host.invite_link(CollabRole::ViewOnly).unwrap(),
        ack_config,
    )
    .unwrap();
    let hello = ack_guest.drain_outbound();
    ack_host
        .handle_sealed_guest_envelope(&hello[0].envelope, &snapshot)
        .unwrap();
    for delivery in ack_host.drain_peer_outbound(3) {
        ack_guest
            .handle_sealed_host_envelope(&delivery.envelope)
            .unwrap();
    }
    assert_eq!(ack_guest.phase(), GuestSyncPhase::Live);
    assert_eq!(ack_guest.entries().len(), snapshot.len());

    let cumulative_ack = ack_guest.drain_outbound();
    assert_eq!(cumulative_ack.len(), 1);
    assert!(matches!(
        ack_host
            .handle_sealed_guest_envelope(&cumulative_ack[0].envelope, &[])
            .unwrap(),
        HostGuestAction::SnapshotAck {
            from_peer_id: 3,
            chunks_received: 2,
        }
    ));
}

#[test]
fn failed_join_admission_is_atomic_and_repeated_hello_cannot_starve_peers() {
    // 1. Atomic failure when per-peer queue cap (< 2) cannot fit Welcome + initial SnapshotChunk.
    let mut tiny_cfg = CollabHostConfig::new(
        SessionId::new(101),
        BranchId::new(1),
        "host-tiny",
        "wss://relay.example.test",
        CollabRole::Control,
    );
    tiny_cfg.max_outbound_queue = 1;
    let mut tiny_host =
        CollabHost::start(tiny_cfg, PayloadRedactor::new(), Arc::new(ApprovingChannel)).unwrap();
    let tiny_link = tiny_host.invite_link(CollabRole::ViewOnly).unwrap();
    let mut tiny_guest =
        CollabGuest::connect(tiny_link, CollabGuestConfig::new(5, "tiny").unwrap()).unwrap();
    let tiny_hello = tiny_guest.drain_outbound();
    assert!(matches!(
        tiny_host.handle_sealed_guest_envelope(&tiny_hello[0].envelope, &[]),
        Err(CollabError::CapacityExceeded(_))
    ));
    assert_eq!(
        tiny_host.participants().len(),
        1,
        "failed join must NOT leave peer admitted in roster"
    );
    assert_eq!(
        tiny_host.queued_outbound_len(),
        0,
        "failed join must NOT leak partial Welcome or SnapshotChunk frames"
    );

    // 2. Atomic failure when snapshot exceeds MAX_SNAPSHOT_ENTRIES (50_001 entries).
    let mut host = new_host(CollabRole::Control);
    let overflow_link = host.invite_link(CollabRole::ViewOnly).unwrap();
    let mut overflow_guest =
        CollabGuest::connect(overflow_link, CollabGuestConfig::new(6, "huge").unwrap()).unwrap();
    let overflow_hello = overflow_guest.drain_outbound();
    let oversized_snapshot = vec![sample_entry("x", "y"); 50_001];
    assert!(matches!(
        host.handle_sealed_guest_envelope(&overflow_hello[0].envelope, &oversized_snapshot),
        Err(CollabError::CapacityExceeded(_))
    ));
    assert_eq!(host.participants().len(), 1);
    assert_eq!(host.queued_outbound_len(), 0);

    // 3. Repeated Hello frames from an already-admitted peer or spoofed guests cannot starve
    //    existing active peers or pollute broadcast_queue.
    let active_link = host.invite_link(CollabRole::ViewOnly).unwrap();
    let mut active_guest = CollabGuest::connect(
        active_link.clone(),
        CollabGuestConfig::new(7, "steady").unwrap(),
    )
    .unwrap();
    let initial_hello = active_guest.drain_outbound();
    host.handle_sealed_guest_envelope(&initial_hello[0].envelope, &[])
        .unwrap();
    for msg in host.drain_peer_outbound(7) {
        active_guest
            .handle_sealed_host_envelope(&msg.envelope)
            .unwrap();
    }

    for attempt in 0..300 {
        // Replay original Hello or forge fresh Hello for already-admitted peer 7.
        let mut flood_guest = CollabGuest::connect(
            active_link.clone(),
            CollabGuestConfig::new(7, format!("flood-{attempt}")).unwrap(),
        )
        .unwrap();
        let flood_hello = flood_guest.drain_outbound();
        assert!(matches!(
            host.handle_sealed_guest_envelope(&flood_hello[0].envelope, &[]),
            Err(CollabError::Protocol(_))
        ));
    }

    assert_eq!(host.queued_broadcast_len(), 0);
    assert_eq!(host.queued_peer_outbound_len(7), 0);
    host.broadcast_entry(&sample_entry("after-flood", "still delivered"))
        .unwrap();
    let bcast = host.drain_broadcast_outbound();
    assert_eq!(bcast.len(), 1);
    let evs = active_guest
        .handle_sealed_host_envelope(&bcast[0].envelope)
        .unwrap();
    assert!(matches!(
        evs.first(),
        Some(GuestEvent::EntryAppended(entry)) if entry.id == "after-flood"
    ));

    // 4. Bogus look-ahead SnapshotAck is rejected fail-closed.
    let ack_link = host.invite_link(CollabRole::ViewOnly).unwrap();
    let (mut raw_ack_peer, raw_hello) = InspectableGuest::connect_raw(&ack_link, 8);
    host.handle_sealed_guest_envelope(&raw_hello, &[sample_entry("s1", "ok")])
        .unwrap();
    let _ = host.drain_peer_outbound(8);
    let bogus_ack_plain = serde_json::to_vec(&CollabFrame::Guest(GuestCollabFrame::SnapshotAck {
        chunks_received: 99,
    }))
    .unwrap();
    let params = AuthenticatedSealParams {
        channel: CollabEnvelopeChannel::GuestUnicast,
        room_id: host.room_id(),
        key_epoch: 0,
        sender_peer_id: 8,
        target_peer_id: HOST_PEER_ID,
        handshake: None,
    };
    let bogus_ack = raw_ack_peer
        .g2h_cipher
        .seal_signed_next(&params, &raw_ack_peer.signing_key, &bogus_ack_plain)
        .unwrap();
    assert!(matches!(
        host.handle_sealed_guest_envelope(&bogus_ack, &[]),
        Err(CollabError::Protocol(_))
    ));
}

#[test]
fn removed_guest_is_cryptographically_revoked_from_rejoin_and_post_revocation_traffic() {
    let mut host = new_host(CollabRole::Control);

    let link_a = host.invite_link(CollabRole::Control).unwrap();
    let link_b = host.invite_link(CollabRole::Control).unwrap();
    let mut guest_a =
        CollabGuest::connect(link_a.clone(), CollabGuestConfig::new(2, "alice").unwrap()).unwrap();
    let mut guest_b =
        CollabGuest::connect(link_b, CollabGuestConfig::new(3, "bob").unwrap()).unwrap();

    for msg in guest_a.drain_outbound() {
        host.handle_sealed_guest_envelope(&msg.envelope, &[])
            .unwrap();
    }
    for msg in host.drain_peer_outbound(2) {
        guest_a.handle_sealed_host_envelope(&msg.envelope).unwrap();
    }
    for msg in guest_b.drain_outbound() {
        host.handle_sealed_guest_envelope(&msg.envelope, &[])
            .unwrap();
    }
    for msg in host.drain_peer_outbound(3) {
        guest_b.handle_sealed_host_envelope(&msg.envelope).unwrap();
    }
    assert_eq!(guest_a.broadcast_key_epoch(), 1);
    assert_eq!(guest_b.broadcast_key_epoch(), 1);

    // Pre-revocation broadcast reaches both Alice and Bob.
    host.broadcast_entry(&sample_entry("pre-1", "before revocation"))
        .unwrap();
    let pre_bcast = host.drain_outbound();
    assert_eq!(pre_bcast.len(), 1);
    guest_a
        .handle_sealed_host_envelope(&pre_bcast[0].envelope)
        .unwrap();
    guest_b
        .handle_sealed_host_envelope(&pre_bcast[0].envelope)
        .unwrap();
    assert_eq!(guest_a.entries().len(), 1);
    assert_eq!(guest_b.entries().len(), 1);

    // Remove Alice (peer 2): rotates broadcast_key to epoch 2, sends per-peer Rekey to Bob,
    // broadcasts epoch-2 State, and permanently revokes Alice's peer_id, key, and invite_id.
    assert!(host.remove_guest(2).unwrap());
    assert_eq!(host.broadcast_key_epoch(), 2);
    assert_eq!(host.participants().len(), 2);

    let post_removal_out = host.drain_outbound();
    assert_eq!(post_removal_out.len(), 2);
    assert_eq!(
        post_removal_out[0].target,
        RelayDeliveryTarget::Peer { peer_id: 3 }
    );
    assert_eq!(post_removal_out[1].target, RelayDeliveryTarget::Broadcast);

    // Alice CANNOT decrypt Bob's Rekey frame or the rotated epoch-2 State frame!
    assert!(matches!(
        guest_a.handle_sealed_host_envelope(&post_removal_out[0].envelope),
        Err(CollabError::CryptoFailed(_))
    ));
    assert!(matches!(
        guest_a.handle_sealed_host_envelope(&post_removal_out[1].envelope),
        Err(CollabError::CryptoFailed(_))
    ));

    // Bob applies Rekey + updated State cleanly and upgrades to epoch 2.
    guest_b
        .handle_sealed_host_envelope(&post_removal_out[0].envelope)
        .unwrap();
    assert_eq!(guest_b.broadcast_key_epoch(), 2);
    let b_state_evs = guest_b
        .handle_sealed_host_envelope(&post_removal_out[1].envelope)
        .unwrap();
    assert!(matches!(
        b_state_evs.first(),
        Some(GuestEvent::StateUpdated(state)) if state.participants.len() == 2
    ));

    // Post-revocation confidential entry: Bob decrypts it; Alice CANNOT decrypt it!
    host.broadcast_entry(&sample_entry(
        "post-2",
        "confidential post-revocation update",
    ))
    .unwrap();
    let post_bcast = host.drain_outbound();
    assert_eq!(post_bcast.len(), 1);
    assert!(matches!(
        guest_a.handle_sealed_host_envelope(&post_bcast[0].envelope),
        Err(CollabError::CryptoFailed(_))
    ));
    let bob_evs = guest_b
        .handle_sealed_host_envelope(&post_bcast[0].envelope)
        .unwrap();
    assert!(matches!(
        bob_evs.first(),
        Some(GuestEvent::EntryAppended(entry)) if entry.id == "post-2"
    ));

    // Removed Alice CANNOT send commands over her old session.
    guest_a.send_prompt("still here?", false).unwrap();
    for msg in guest_a.drain_outbound() {
        assert!(matches!(
            host.handle_sealed_guest_envelope(&msg.envelope, &[]),
            Err(CollabError::PermissionDenied(_))
        ));
    }

    // Removed Alice CANNOT rejoin using her original link with the SAME peer_id (2).
    let mut rejoin_same_id = CollabGuest::connect(
        link_a.clone(),
        CollabGuestConfig::new(2, "alice-again").unwrap(),
    )
    .unwrap();
    for msg in rejoin_same_id.drain_outbound() {
        assert!(matches!(
            host.handle_sealed_guest_envelope(&msg.envelope, &[]),
            Err(CollabError::PermissionDenied(_))
        ));
    }

    // Removed Alice CANNOT rejoin using her original link with a BRAND NEW peer_id (42) and
    // fresh ephemeral keys!
    let mut rejoin_new_id =
        CollabGuest::connect(link_a, CollabGuestConfig::new(42, "alice-evader").unwrap()).unwrap();
    for msg in rejoin_new_id.drain_outbound() {
        assert!(matches!(
            host.handle_sealed_guest_envelope(&msg.envelope, &[]),
            Err(CollabError::PermissionDenied(_))
        ));
    }
    assert_eq!(host.participants().len(), 2);

    // Freshly invited Carol (peer 4) joins cleanly at epoch 2 and receives post-revocation updates.
    let link_c = host.invite_link(CollabRole::ViewOnly).unwrap();
    let link_c_clone = link_c.clone();
    let mut guest_c =
        CollabGuest::connect(link_c, CollabGuestConfig::new(4, "carol").unwrap()).unwrap();
    for msg in guest_c.drain_outbound() {
        host.handle_sealed_guest_envelope(&msg.envelope, &[])
            .unwrap();
    }
    for msg in host.drain_peer_outbound(4) {
        guest_c.handle_sealed_host_envelope(&msg.envelope).unwrap();
    }
    assert_eq!(guest_c.phase(), GuestSyncPhase::Live);
    assert_eq!(guest_c.broadcast_key_epoch(), 2);

    host.broadcast_entry(&sample_entry("post-3", "epoch-2 traffic for bob and carol"))
        .unwrap();
    let epoch2_bcast = host.drain_outbound();
    guest_b
        .handle_sealed_host_envelope(&epoch2_bcast[0].envelope)
        .unwrap();
    guest_c
        .handle_sealed_host_envelope(&epoch2_bcast[0].envelope)
        .unwrap();
    assert_eq!(guest_b.entries().len(), 3);
    assert_eq!(guest_c.entries().len(), 1);
    assert!(matches!(
        guest_a.handle_sealed_host_envelope(&epoch2_bcast[0].envelope),
        Err(CollabError::CryptoFailed(_))
    ));

    // Explicitly revoking an unused invite blocks joining before any peer even uses it.
    let unused_link = host.invite_link(CollabRole::Control).unwrap();
    let unused_id = unused_link.invite_id().unwrap();
    assert!(host.revoke_invite(&unused_id).unwrap());
    assert!(!host.revoke_invite(&unused_id).unwrap());
    let mut blocked_guest =
        CollabGuest::connect(unused_link, CollabGuestConfig::new(9, "late").unwrap()).unwrap();
    for msg in blocked_guest.drain_outbound() {
        assert!(matches!(
            host.handle_sealed_guest_envelope(&msg.envelope, &[]),
            Err(CollabError::PermissionDenied(_))
        ));
    }

    // Single-use invite binding prevents a guest from cloning an active invite into a shadow peer.
    let mut shadow_guest = CollabGuest::connect(
        link_c_clone,
        CollabGuestConfig::new(44, "shadow-clone").unwrap(),
    )
    .unwrap();
    for msg in shadow_guest.drain_outbound() {
        assert!(matches!(
            host.handle_sealed_guest_envelope(&msg.envelope, &[]),
            Err(CollabError::PermissionDenied(_))
        ));
    }

    // Revoking Carol while a new peer Dave is still in SyncingSnapshot (waiting for ack-paced
    // chunks beyond the initial window) rekeys Dave immediately so post-revocation epoch-3
    // broadcasts buffered during sync replay cleanly upon completion.
    let link_d = host.invite_link(CollabRole::ViewOnly).unwrap();
    let mut guest_d =
        CollabGuest::connect(link_d, CollabGuestConfig::new(5, "dave").unwrap()).unwrap();
    let total_dave_entries =
        (DEFAULT_SNAPSHOT_ACK_WINDOW + 2) * oms_collab::collab::SNAPSHOT_CHUNK_MAX_ENTRIES;
    let multi_window_snap: Vec<CollabEntry> = (0..total_dave_entries)
        .map(|idx| sample_entry(&format!("d-{idx}"), "m"))
        .collect();
    for msg in guest_d.drain_outbound() {
        host.handle_sealed_guest_envelope(&msg.envelope, &multi_window_snap)
            .unwrap();
    }
    for msg in host.drain_peer_outbound(5) {
        guest_d.handle_sealed_host_envelope(&msg.envelope).unwrap();
    }
    assert!(matches!(
        guest_d.phase(),
        GuestSyncPhase::SyncingSnapshot { .. }
    ));

    // Remove Carol while Dave is still mid-snapshot; Dave receives Rekey in causal unicast order.
    assert!(host.remove_guest(4).unwrap());
    assert_eq!(host.broadcast_key_epoch(), 3);
    for delivery in host.drain_outbound() {
        if matches!(
            delivery.target,
            RelayDeliveryTarget::Peer { peer_id: 5 } | RelayDeliveryTarget::Broadcast
        ) {
            guest_d
                .handle_sealed_host_envelope(&delivery.envelope)
                .unwrap();
        }
    }
    assert_eq!(guest_d.broadcast_key_epoch(), 3);

    host.broadcast_entry(&sample_entry("epoch-3-live", "held during sync"))
        .unwrap();
    for delivery in host.drain_broadcast_outbound() {
        let held = guest_d
            .handle_sealed_host_envelope(&delivery.envelope)
            .unwrap();
        assert_eq!(held.len(), 0);
    }

    // Pump Dave's SnapshotAcks so the remaining chunks arrive and held epoch-3 entry replays.
    let mut final_events = Vec::new();
    while guest_d.phase() != GuestSyncPhase::Live {
        for ack in guest_d.drain_outbound() {
            host.handle_sealed_guest_envelope(&ack.envelope, &[])
                .unwrap();
        }
        for chunk in host.drain_peer_outbound(5) {
            final_events.extend(
                guest_d
                    .handle_sealed_host_envelope(&chunk.envelope)
                    .unwrap(),
            );
        }
    }
    assert_eq!(guest_d.phase(), GuestSyncPhase::Live);
    assert!(final_events.iter().any(|ev| matches!(
        ev,
        GuestEvent::EntryAppended(entry) if entry.id == "epoch-3-live"
    )));
    assert_eq!(guest_d.entries().len(), total_dave_entries + 1);
}

#[test]
fn authenticated_v2_links_roundtrip_and_unauthenticated_links_fail_closed_on_connect() {
    let mut cfg = CollabHostConfig::new(
        SessionId::new(202),
        BranchId::new(1),
        "host-web",
        "wss://relay.example.test",
        CollabRole::Control,
    );
    cfg.web_url = Some("https://app.example.test".to_owned());
    let mut host =
        CollabHost::start(cfg, PayloadRedactor::new(), Arc::new(ApprovingChannel)).unwrap();

    // Authenticated v2 compact and browser deep links round-trip cleanly with host keys & invite_id.
    let ctrl_link = host.invite_link(CollabRole::Control).unwrap();
    assert!(ctrl_link.is_authenticated());
    assert_eq!(ctrl_link.role(), CollabRole::Control);
    let frag_url = ctrl_link.to_fragment_url();
    let reparsed = parse_collab_link(&frag_url).unwrap();
    assert_eq!(reparsed, ctrl_link);

    let web_url = host.web_invite_url(CollabRole::ViewOnly).unwrap();
    assert!(web_url.starts_with("https://app.example.test/#"));
    let parsed_web = parse_collab_link(&web_url).unwrap();
    assert!(parsed_web.is_authenticated());
    assert_eq!(parsed_web.role(), CollabRole::ViewOnly);
    assert_eq!(
        parsed_web.auth.unwrap().host_public_key,
        host.host_public_key()
    );
    assert_eq!(
        parsed_web.auth.unwrap().host_dh_public,
        host.host_dh_public_key()
    );

    // Authenticated v2 web links fit comfortably within ISO/IEC 18004 QR capacity.
    let symbol = encode_qr(&web_url, QrLevel::Medium).unwrap();
    assert!(symbol.version >= 1 && symbol.version <= 40);

    // Legacy unauthenticated links (without host identity keys) MUST fail closed on CollabGuest::connect!
    let legacy_raw = format_collab_link(
        "wss://relay.example.test",
        &CollabRoomId::generate().unwrap(),
        &CollabRoomKey::generate().unwrap(),
        None,
    )
    .unwrap();
    let legacy_link = parse_collab_link(&legacy_raw).unwrap();
    assert!(!legacy_link.is_authenticated());
    assert!(matches!(
        CollabGuest::connect(legacy_link, CollabGuestConfig::new(2, "legacy").unwrap()),
        Err(CollabError::InvalidLink(_))
    ));
}

#[test]
fn full_queue_consecutive_removals_coalesce_rekeys_and_reseal_broadcasts_atomically() {
    // Part A: Full per-peer outbound queue (Welcome + initial SnapshotChunk filling cap=2)
    // combined with consecutive removals and an interleaved non-State broadcast between removals.
    // Previously, overwriting `pending_rekey` left superseded epoch-2 `State` / `Entry` frames
    // ahead of the coalesced epoch-3/4 `Rekey`, causing guests on epoch 1 to reject them at
    // `guest.rs:359-363`.
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let mut cfg = CollabHostConfig::new(
        SessionId::new(303),
        BranchId::new(1),
        "host-rekey-order",
        "wss://relay.example.test",
        CollabRole::Control,
    );
    cfg.max_outbound_queue = 2;
    let mut host = CollabHost::start_with_clock(
        cfg,
        PayloadRedactor::new(),
        Arc::new(ApprovingChannel),
        clock,
    )
    .unwrap();

    // Admit 3 guests that will be removed consecutively + 1 steady Live guest (peer 6).
    let link_rem1 = host.invite_link(CollabRole::Control).unwrap();
    let link_rem2 = host.invite_link(CollabRole::Control).unwrap();
    let link_rem3 = host.invite_link(CollabRole::ViewOnly).unwrap();
    let link_steady = host.invite_link(CollabRole::Control).unwrap();

    let mut rem_guest_1 = CollabGuest::connect(
        link_rem1.clone(),
        CollabGuestConfig::new(3, "rem1").unwrap(),
    )
    .unwrap();
    let mut rem_guest_2 = CollabGuest::connect(
        link_rem2.clone(),
        CollabGuestConfig::new(4, "rem2").unwrap(),
    )
    .unwrap();
    let mut rem_guest_3 = CollabGuest::connect(
        link_rem3.clone(),
        CollabGuestConfig::new(5, "rem3").unwrap(),
    )
    .unwrap();
    let mut steady_guest =
        CollabGuest::connect(link_steady, CollabGuestConfig::new(6, "steady").unwrap()).unwrap();

    for (peer_id, guest) in [
        (3_u32, &mut rem_guest_1),
        (4_u32, &mut rem_guest_2),
        (5_u32, &mut rem_guest_3),
        (6_u32, &mut steady_guest),
    ] {
        for msg in guest.drain_outbound() {
            host.handle_sealed_guest_envelope(&msg.envelope, &[])
                .unwrap();
        }
        for msg in host.drain_peer_outbound(peer_id) {
            guest.handle_sealed_host_envelope(&msg.envelope).unwrap();
        }
        for ack in guest.drain_outbound() {
            host.handle_sealed_guest_envelope(&ack.envelope, &[])
                .unwrap();
        }
        assert_eq!(guest.phase(), GuestSyncPhase::Live);
        assert_eq!(guest.broadcast_key_epoch(), 1);
    }

    // Admit peer 2 against a 3-chunk snapshot so its per-peer outbound_queue is IMMEDIATELY FULL
    // (Welcome + Chunk 0 == max_outbound_queue = 2) and leave it undrained before consecutive
    // removals.
    let total_snap_entries = 3 * oms_collab::collab::SNAPSHOT_CHUNK_MAX_ENTRIES;
    let multi_chunk_snap: Vec<CollabEntry> = (0..total_snap_entries)
        .map(|idx| sample_entry(&format!("fq-{idx}"), "m"))
        .collect();
    let link_full_peer = host.invite_link(CollabRole::ViewOnly).unwrap();
    let mut full_queue_guest = CollabGuest::connect(
        link_full_peer,
        CollabGuestConfig::new(2, "full-queue-peer").unwrap(),
    )
    .unwrap();
    for msg in full_queue_guest.drain_outbound() {
        host.handle_sealed_guest_envelope(&msg.envelope, &multi_chunk_snap)
            .unwrap();
    }
    assert_eq!(host.queued_peer_outbound_len(2), 2);
    assert_eq!(host.queued_peer_outbound_len(6), 0);
    assert_eq!(host.queued_broadcast_len(), 0);

    // Consecutive removals WITHOUT draining, with an interleaved Entry broadcast at epoch 2:
    // 1. Remove peer 3 (epoch 1 -> 2): peer 2 overflows into pending_rekey; State(2) queued.
    assert!(host.remove_guest(3).unwrap());
    assert_eq!(host.broadcast_key_epoch(), 2);
    assert_eq!(host.queued_peer_outbound_len(2), 3);
    assert_eq!(host.queued_broadcast_len(), 1);

    // 2. Interleaved broadcast_entry under epoch 2 (fills broadcast_queue to cap = 2).
    host.broadcast_entry(&sample_entry(
        "interleaved-e2",
        "must be resealed under latest epoch without loss",
    ))
    .unwrap();
    assert_eq!(host.queued_broadcast_len(), 2);

    // 3. Remove peer 4 (epoch 2 -> 3): overwrites peer 2's pending_rekey AND must atomically
    //    drop superseded State(2), re-seal interleaved-e2 under epoch 3, and emit State(3).
    assert!(host.remove_guest(4).unwrap());
    assert_eq!(host.broadcast_key_epoch(), 3);
    assert_eq!(host.queued_peer_outbound_len(2), 3);
    assert_eq!(host.queued_peer_outbound_len(6), 1);
    assert_eq!(host.queued_broadcast_len(), 2);

    // 4. Remove peer 5 (epoch 3 -> 4): third consecutive removal on the full peer & broadcast queues.
    assert!(host.remove_guest(5).unwrap());
    assert_eq!(host.broadcast_key_epoch(), 4);
    assert_eq!(host.queued_peer_outbound_len(2), 3);
    assert_eq!(host.queued_peer_outbound_len(6), 1);
    assert_eq!(host.queued_broadcast_len(), 2);

    // Drain unified causal stream and verify zero superseded-epoch broadcasts remain and every
    // Rekey precedes every epoch-4 broadcast.
    let drained = host.drain_outbound();
    assert_eq!(drained.len(), 6);
    let first_broadcast_pos = drained
        .iter()
        .position(|delivery| delivery.target == RelayDeliveryTarget::Broadcast)
        .expect("broadcast frames must be present");
    let last_unicast_pos = drained
        .iter()
        .rposition(|delivery| delivery.target != RelayDeliveryTarget::Broadcast)
        .expect("peer unicast frames must be present");
    assert!(
        last_unicast_pos < first_broadcast_pos,
        "all peer Rekey unicasts must be ordered strictly before re-sealed/new epoch broadcasts"
    );
    let broadcast_deliveries: Vec<&RelayEnvelopeDelivery> = drained
        .iter()
        .filter(|delivery| delivery.target == RelayDeliveryTarget::Broadcast)
        .collect();
    assert_eq!(broadcast_deliveries.len(), 2);
    for bcast in &broadcast_deliveries {
        assert_eq!(
            bcast.envelope.key_epoch, 4,
            "zero superseded-epoch broadcast frames may remain queued after rotation"
        );
    }

    // Deliver the exact drained stream to BOTH the full-queue syncing peer (2) and steady peer (6).
    for delivery in &drained {
        match delivery.target {
            RelayDeliveryTarget::Peer { peer_id: 2 } => {
                full_queue_guest
                    .handle_sealed_host_envelope(&delivery.envelope)
                    .unwrap();
            }
            RelayDeliveryTarget::Peer { peer_id: 6 } => {
                steady_guest
                    .handle_sealed_host_envelope(&delivery.envelope)
                    .unwrap();
            }
            RelayDeliveryTarget::Broadcast => {
                full_queue_guest
                    .handle_sealed_host_envelope(&delivery.envelope)
                    .unwrap();
                steady_guest
                    .handle_sealed_host_envelope(&delivery.envelope)
                    .unwrap();
            }
            other => panic!("unexpected delivery target after removals: {other:?}"),
        }
    }

    // Verify steady Live peer (6) immediately reached epoch 4 with interleaved-e2 and final roster.
    assert_eq!(steady_guest.broadcast_key_epoch(), 4);
    assert_eq!(steady_guest.entries().len(), 1);
    assert_eq!(steady_guest.entries()[0].id, "interleaved-e2");
    let steady_roster: Vec<u32> = steady_guest
        .state()
        .unwrap()
        .participants
        .iter()
        .map(|participant| participant.peer_id)
        .collect();
    assert_eq!(steady_roster, vec![HOST_PEER_ID, 2, 6]);

    // Verify full-queue peer (2) upgraded cleanly to epoch 4 while mid-snapshot, then finish its
    // ack-paced snapshot chunks and assert held interleaved-e2 + final State replay in order.
    assert_eq!(full_queue_guest.broadcast_key_epoch(), 4);
    assert!(matches!(
        full_queue_guest.phase(),
        GuestSyncPhase::SyncingSnapshot { .. }
    ));
    let mut sync_rounds = 0_usize;
    while full_queue_guest.phase() != GuestSyncPhase::Live {
        sync_rounds += 1;
        assert!(sync_rounds < 16, "peer 2 snapshot sync failed to complete");
        for ack in full_queue_guest.drain_outbound() {
            host.handle_sealed_guest_envelope(&ack.envelope, &[])
                .unwrap();
        }
        for chunk in host.drain_peer_outbound(2) {
            full_queue_guest
                .handle_sealed_host_envelope(&chunk.envelope)
                .unwrap();
        }
    }
    assert_eq!(full_queue_guest.entries().len(), total_snap_entries + 1);
    assert_eq!(
        full_queue_guest.entries()[total_snap_entries].id,
        "interleaved-e2"
    );
    let peer2_roster: Vec<u32> = full_queue_guest
        .state()
        .unwrap()
        .participants
        .iter()
        .map(|participant| participant.peer_id)
        .collect();
    assert_eq!(peer2_roster, vec![HOST_PEER_ID, 2, 6]);

    // Verify post-revocation traffic succeeds for surviving peers and fails closed for all 3 removed
    // peers (both decryption and rejoin).
    host.broadcast_entry(&sample_entry("post-epoch4", "survivors only"))
        .unwrap();
    let post_bcast = host.drain_outbound();
    assert_eq!(post_bcast.len(), 1);
    full_queue_guest
        .handle_sealed_host_envelope(&post_bcast[0].envelope)
        .unwrap();
    steady_guest
        .handle_sealed_host_envelope(&post_bcast[0].envelope)
        .unwrap();
    assert_eq!(full_queue_guest.entries().len(), total_snap_entries + 2);
    assert_eq!(steady_guest.entries().len(), 2);

    for (removed, orig_link, retry_id) in [
        (&mut rem_guest_1, link_rem1, 31_u32),
        (&mut rem_guest_2, link_rem2, 41_u32),
        (&mut rem_guest_3, link_rem3, 51_u32),
    ] {
        for bcast in &broadcast_deliveries {
            assert!(matches!(
                removed.handle_sealed_host_envelope(&bcast.envelope),
                Err(CollabError::CryptoFailed(_))
            ));
        }
        assert!(matches!(
            removed.handle_sealed_host_envelope(&post_bcast[0].envelope),
            Err(CollabError::CryptoFailed(_))
        ));
        let mut rejoin = CollabGuest::connect(
            orig_link,
            CollabGuestConfig::new(retry_id, "retry").unwrap(),
        )
        .unwrap();
        for msg in rejoin.drain_outbound() {
            assert!(matches!(
                host.handle_sealed_guest_envelope(&msg.envelope, &[]),
                Err(CollabError::PermissionDenied(_))
            ));
        }
    }

    // Part B: Post-Welcome peer already on epoch 1 with full broadcast_queue (all non-State
    // entries) and consecutive removals drained separately via `drain_peer_outbound` then
    // `drain_broadcast_outbound`.
    let mut cfg_b = CollabHostConfig::new(
        SessionId::new(304),
        BranchId::new(1),
        "host-full-bcast",
        "wss://relay.example.test",
        CollabRole::Control,
    );
    cfg_b.max_outbound_queue = 2;
    let mut host_b =
        CollabHost::start(cfg_b, PayloadRedactor::new(), Arc::new(ApprovingChannel)).unwrap();

    let snap_b_entries = 3 * oms_collab::collab::SNAPSHOT_CHUNK_MAX_ENTRIES;
    let snap_b: Vec<CollabEntry> = (0..snap_b_entries)
        .map(|idx| sample_entry(&format!("pb-{idx}"), "m"))
        .collect();
    let mut syncing_peer = CollabGuest::connect(
        host_b.invite_link(CollabRole::ViewOnly).unwrap(),
        CollabGuestConfig::new(2, "post-welcome-syncer").unwrap(),
    )
    .unwrap();
    for msg in syncing_peer.drain_outbound() {
        host_b
            .handle_sealed_guest_envelope(&msg.envelope, &snap_b)
            .unwrap();
    }
    // Deliver Welcome(epoch=1) + Chunk 0 so syncing_peer is already on epoch 1, then send Ack(1)
    // so Chunk 1 is queued in peer 2's outbound_queue.
    for msg in host_b.drain_peer_outbound(2) {
        syncing_peer
            .handle_sealed_host_envelope(&msg.envelope)
            .unwrap();
    }
    assert_eq!(syncing_peer.broadcast_key_epoch(), 1);
    for ack in syncing_peer.drain_outbound() {
        host_b
            .handle_sealed_guest_envelope(&ack.envelope, &[])
            .unwrap();
    }
    assert_eq!(host_b.queued_peer_outbound_len(2), 1);

    // Admit 3 peers to remove consecutively.
    let mut removed_b_peers = Vec::new();
    for peer_id in [3_u32, 4_u32, 5_u32] {
        let mut guest = CollabGuest::connect(
            host_b.invite_link(CollabRole::ViewOnly).unwrap(),
            CollabGuestConfig::new(peer_id, format!("rm-{peer_id}")).unwrap(),
        )
        .unwrap();
        for msg in guest.drain_outbound() {
            host_b
                .handle_sealed_guest_envelope(&msg.envelope, &[])
                .unwrap();
        }
        for msg in host_b.drain_peer_outbound(peer_id) {
            guest.handle_sealed_host_envelope(&msg.envelope).unwrap();
        }
        removed_b_peers.push(guest);
    }

    // Fill broadcast_queue completely to cap=2 with non-State entries at epoch 1.
    host_b
        .broadcast_entry(&sample_entry("cap-entry-1", "first preserved entry"))
        .unwrap();
    host_b
        .broadcast_entry(&sample_entry("cap-entry-2", "second preserved entry"))
        .unwrap();
    assert_eq!(host_b.queued_broadcast_len(), 2);

    // Three consecutive removals: peer 2's queue fills on removal 1 and coalesces on removals 2 & 3;
    // both non-State entries survive re-sealed under epoch 4 AND the authoritative post-removal
    // State snapshot is preserved in the O(1) coalesced revocation-state slot.
    assert!(host_b.remove_guest(3).unwrap());
    assert!(host_b.remove_guest(4).unwrap());
    assert!(host_b.remove_guest(5).unwrap());
    assert_eq!(host_b.broadcast_key_epoch(), 4);
    assert_eq!(host_b.queued_peer_outbound_len(2), 2);
    assert_eq!(host_b.queued_broadcast_len(), 3);

    // Separate peer-then-broadcast drain succeeds cleanly with zero epoch mismatch and delivers
    // both preserved entries plus the authoritative post-removal State snapshot.
    let peer2_unicasts = host_b.drain_peer_outbound(2);
    let final_bcasts = host_b.drain_broadcast_outbound();
    assert_eq!(peer2_unicasts.len(), 2);
    assert_eq!(final_bcasts.len(), 3);
    for msg in &peer2_unicasts {
        syncing_peer
            .handle_sealed_host_envelope(&msg.envelope)
            .unwrap();
    }
    assert_eq!(syncing_peer.broadcast_key_epoch(), 4);
    for msg in &final_bcasts {
        assert_eq!(msg.envelope.key_epoch, 4);
        syncing_peer
            .handle_sealed_host_envelope(&msg.envelope)
            .unwrap();
        for removed in &mut removed_b_peers {
            assert!(matches!(
                removed.handle_sealed_host_envelope(&msg.envelope),
                Err(CollabError::CryptoFailed(_))
            ));
        }
    }

    // Finish peer 2's snapshot sync and verify both preserved non-State entries AND the
    // authoritative post-removal State snapshot replay in order.
    let mut rounds_b = 0_usize;
    while syncing_peer.phase() != GuestSyncPhase::Live {
        rounds_b += 1;
        assert!(rounds_b < 16, "part B snapshot sync failed to complete");
        for ack in syncing_peer.drain_outbound() {
            host_b
                .handle_sealed_guest_envelope(&ack.envelope, &[])
                .unwrap();
        }
        for chunk in host_b.drain_peer_outbound(2) {
            syncing_peer
                .handle_sealed_host_envelope(&chunk.envelope)
                .unwrap();
        }
    }
    assert_eq!(syncing_peer.entries().len(), snap_b_entries + 2);
    assert_eq!(syncing_peer.entries()[snap_b_entries].id, "cap-entry-1");
    assert_eq!(syncing_peer.entries()[snap_b_entries + 1].id, "cap-entry-2");
    let syncing_roster: Vec<u32> = syncing_peer
        .state()
        .unwrap()
        .participants
        .iter()
        .map(|participant| participant.peer_id)
        .collect();
    assert_eq!(syncing_roster, vec![HOST_PEER_ID, 2]);
}

#[test]
fn full_non_state_broadcast_queue_guarantees_post_removal_state_delivery_without_dropping_entries()
{
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let mut config = CollabHostConfig::new(
        SessionId::new(305),
        BranchId::new(1),
        "host-guaranteed-state",
        "wss://relay.example.test",
        CollabRole::Control,
    );
    config.max_outbound_queue = 2;
    let mut host = CollabHost::start_with_clock(
        config,
        PayloadRedactor::new(),
        Arc::new(ApprovingChannel),
        clock,
    )
    .unwrap();

    // Admit surviving Live guest (peer 2) and two guests that will be removed (peers 3 and 4).
    let mut survivor = CollabGuest::connect(
        host.invite_link(CollabRole::Control).unwrap(),
        CollabGuestConfig::new(2, "survivor").unwrap(),
    )
    .unwrap();
    let mut removed_one = CollabGuest::connect(
        host.invite_link(CollabRole::ViewOnly).unwrap(),
        CollabGuestConfig::new(3, "removed-one").unwrap(),
    )
    .unwrap();
    let mut removed_two = CollabGuest::connect(
        host.invite_link(CollabRole::Control).unwrap(),
        CollabGuestConfig::new(4, "removed-two").unwrap(),
    )
    .unwrap();

    for (peer_id, guest) in [
        (2_u32, &mut survivor),
        (3_u32, &mut removed_one),
        (4_u32, &mut removed_two),
    ] {
        for msg in guest.drain_outbound() {
            host.handle_sealed_guest_envelope(&msg.envelope, &[])
                .unwrap();
        }
        for msg in host.drain_peer_outbound(peer_id) {
            guest.handle_sealed_host_envelope(&msg.envelope).unwrap();
        }
        for ack in guest.drain_outbound() {
            host.handle_sealed_guest_envelope(&ack.envelope, &[])
                .unwrap();
        }
        assert_eq!(guest.phase(), GuestSyncPhase::Live);
        assert_eq!(guest.broadcast_key_epoch(), 1);
    }

    // Broadcast an initial State so survivor starts with the full 4-participant roster [0, 2, 3, 4].
    host.update_streaming_state(false, None, Some("baseline-model".to_owned()))
        .unwrap();
    for delivery in host.drain_outbound() {
        survivor
            .handle_sealed_host_envelope(&delivery.envelope)
            .unwrap();
    }
    let initial_roster: Vec<u32> = survivor
        .state()
        .unwrap()
        .participants
        .iter()
        .map(|participant| participant.peer_id)
        .collect();
    assert_eq!(initial_roster, vec![HOST_PEER_ID, 2, 3, 4]);

    // Fill broadcast_queue completely to cap=2 with non-State frames (Entry + Event) and confirm
    // additional regular broadcasts hit CapacityExceeded backpressure.
    host.broadcast_entry(&sample_entry("full-entry-1", "preserved transcript entry"))
        .unwrap();
    host.broadcast_event(&EngineEvent::Warning {
        code: "queue_full".to_owned(),
        message: "preserved engine warning".to_owned(),
    })
    .unwrap();
    assert_eq!(host.queued_broadcast_len(), 2);
    assert!(matches!(
        host.broadcast_entry(&sample_entry("overflow-entry", "must fail closed")),
        Err(CollabError::CapacityExceeded(_))
    ));

    // Remove peer 3 (epoch 1 -> 2), then peer 4 (epoch 2 -> 3) WITHOUT draining in between.
    // Both non-State broadcasts must be re-sealed AND the authoritative post-removal State must
    // be coalesced in O(1) extra space (len == 3, not dropped to 2 and not growing unboundedly).
    assert!(host.remove_guest(3).unwrap());
    assert_eq!(host.broadcast_key_epoch(), 2);
    assert_eq!(host.queued_broadcast_len(), 3);
    assert_eq!(host.queued_outbound_len(), 5); // 3 broadcasts + 2 peer Rekeys (peers 2 and 4)

    assert!(host.remove_guest(4).unwrap());
    assert_eq!(host.broadcast_key_epoch(), 3);
    assert_eq!(host.queued_broadcast_len(), 3);
    assert_eq!(host.queued_outbound_len(), 4); // 3 broadcasts + 1 peer Rekey (peer 2)
    assert!(matches!(
        host.broadcast_entry(&sample_entry("still-full", "backpressure stays active")),
        Err(CollabError::CapacityExceeded(_))
    ));

    // Unified drain emits peer 2's Rekey(epoch=3) strictly before all 3 epoch-3 broadcasts:
    // Entry("full-entry-1"), Event(Warning), and authoritative State(participants=[0, 2]).
    let drained = host.drain_outbound();
    assert_eq!(drained.len(), 4);
    assert_eq!(drained[0].target, RelayDeliveryTarget::Peer { peer_id: 2 });
    for broadcast in &drained[1..] {
        assert_eq!(broadcast.target, RelayDeliveryTarget::Broadcast);
        assert_eq!(broadcast.envelope.key_epoch, 3);
        assert!(matches!(
            removed_one.handle_sealed_host_envelope(&broadcast.envelope),
            Err(CollabError::CryptoFailed(_))
        ));
        assert!(matches!(
            removed_two.handle_sealed_host_envelope(&broadcast.envelope),
            Err(CollabError::CryptoFailed(_))
        ));
    }

    let mut observed_events = Vec::new();
    for delivery in &drained {
        observed_events.extend(
            survivor
                .handle_sealed_host_envelope(&delivery.envelope)
                .unwrap(),
        );
    }
    assert_eq!(survivor.broadcast_key_epoch(), 3);
    assert_eq!(observed_events.len(), 3);
    assert!(matches!(
        &observed_events[0],
        GuestEvent::EntryAppended(entry) if entry.id == "full-entry-1"
    ));
    assert!(matches!(
        &observed_events[1],
        GuestEvent::EngineEvent(EngineEvent::Warning { code, .. }) if code == "queue_full"
    ));
    assert!(matches!(
        &observed_events[2],
        GuestEvent::StateUpdated(state)
            if state
                .participants
                .iter()
                .map(|participant| participant.peer_id)
                .collect::<Vec<u32>>()
                == vec![HOST_PEER_ID, 2]
    ));
    let final_roster: Vec<u32> = survivor
        .state()
        .unwrap()
        .participants
        .iter()
        .map(|participant| participant.peer_id)
        .collect();
    assert_eq!(final_roster, vec![HOST_PEER_ID, 2]);
    assert_eq!(host.queued_broadcast_len(), 0);
    assert_eq!(host.queued_outbound_len(), 0);

    // Graceful stop while a full non-State queue also holds a coalesced post-revocation State
    // still preserves monotonic broadcast sequence order (State arrives before Bye).
    let mut peer_five = CollabGuest::connect(
        host.invite_link(CollabRole::ViewOnly).unwrap(),
        CollabGuestConfig::new(5, "ephemeral").unwrap(),
    )
    .unwrap();
    for msg in peer_five.drain_outbound() {
        host.handle_sealed_guest_envelope(&msg.envelope, &[])
            .unwrap();
    }
    for msg in host.drain_peer_outbound(5) {
        peer_five
            .handle_sealed_host_envelope(&msg.envelope)
            .unwrap();
    }
    host.broadcast_entry(&sample_entry("pre-stop-1", "first before stop"))
        .unwrap();
    host.broadcast_entry(&sample_entry("pre-stop-2", "second before stop"))
        .unwrap();
    assert!(host.remove_guest(5).unwrap());
    assert_eq!(host.queued_broadcast_len(), 3);
    host.stop("host shutdown").unwrap();
    let stop_stream = host.drain_outbound();
    assert_eq!(stop_stream.len(), 4); // Rekey(2), pre-stop-2, State, Bye
    let mut stop_events = Vec::new();
    for delivery in &stop_stream {
        stop_events.extend(
            survivor
                .handle_sealed_host_envelope(&delivery.envelope)
                .unwrap(),
        );
    }
    assert_eq!(survivor.phase(), GuestSyncPhase::Closed);
    assert!(matches!(
        &stop_events[0],
        GuestEvent::EntryAppended(entry) if entry.id == "pre-stop-2"
    ));
    assert!(matches!(
        &stop_events[1],
        GuestEvent::StateUpdated(state)
            if state
                .participants
                .iter()
                .map(|participant| participant.peer_id)
                .collect::<Vec<u32>>()
                == vec![HOST_PEER_ID, 2]
    ));
    assert!(matches!(
        &stop_events[2],
        GuestEvent::RoomClosed { reason } if reason == "host shutdown"
    ));
}

#[test]
fn broadcast_first_split_drain_holds_new_epoch_broadcasts_until_all_peer_rekeys_drain() {
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let mut config = CollabHostConfig::new(
        SessionId::new(306),
        BranchId::new(1),
        "host-split-drain-barrier",
        "wss://relay.example.test",
        CollabRole::Control,
    );
    config.max_outbound_queue = 2;
    let mut host = CollabHost::start_with_clock(
        config,
        PayloadRedactor::new(),
        Arc::new(ApprovingChannel),
        clock,
    )
    .unwrap();

    // Admit Live survivor (peer 2) and two guests to remove (peers 3 and 4).
    let mut live_peer = CollabGuest::connect(
        host.invite_link(CollabRole::Control).unwrap(),
        CollabGuestConfig::new(2, "live-survivor").unwrap(),
    )
    .unwrap();
    let mut removed_peer_a = CollabGuest::connect(
        host.invite_link(CollabRole::ViewOnly).unwrap(),
        CollabGuestConfig::new(3, "removed-a").unwrap(),
    )
    .unwrap();
    let mut removed_peer_b = CollabGuest::connect(
        host.invite_link(CollabRole::ViewOnly).unwrap(),
        CollabGuestConfig::new(4, "removed-b").unwrap(),
    )
    .unwrap();

    for (peer_id, guest) in [
        (2_u32, &mut live_peer),
        (3_u32, &mut removed_peer_a),
        (4_u32, &mut removed_peer_b),
    ] {
        for msg in guest.drain_outbound() {
            host.handle_sealed_guest_envelope(&msg.envelope, &[])
                .unwrap();
        }
        for msg in host.drain_peer_outbound(peer_id) {
            guest.handle_sealed_host_envelope(&msg.envelope).unwrap();
        }
        for ack in guest.drain_outbound() {
            host.handle_sealed_guest_envelope(&ack.envelope, &[])
                .unwrap();
        }
        assert_eq!(guest.phase(), GuestSyncPhase::Live);
        assert_eq!(guest.broadcast_key_epoch(), 1);
    }

    // Admit a second surviving guest (peer 5) with a 3-chunk snapshot so its per-peer
    // outbound_queue is completely full (Welcome + Chunk 0 == cap 2) and its Rekey lands in
    // the overflow `pending_rekey` slot.
    let snap_entries = 3 * oms_collab::collab::SNAPSHOT_CHUNK_MAX_ENTRIES;
    let multi_chunk_snap: Vec<CollabEntry> = (0..snap_entries)
        .map(|idx| sample_entry(&format!("sd-{idx}"), "m"))
        .collect();
    let mut full_queue_peer = CollabGuest::connect(
        host.invite_link(CollabRole::ViewOnly).unwrap(),
        CollabGuestConfig::new(5, "syncing-survivor").unwrap(),
    )
    .unwrap();
    for msg in full_queue_peer.drain_outbound() {
        host.handle_sealed_guest_envelope(&msg.envelope, &multi_chunk_snap)
            .unwrap();
    }
    assert_eq!(host.queued_peer_outbound_len(5), 2);

    // Fill broadcast_queue to cap=2 with non-State entries at epoch 1 so removal also exercises
    // the coalesced `pending_revocation_state` slot behind the Rekey barrier.
    host.broadcast_entry(&sample_entry("gated-1", "first gated entry"))
        .unwrap();
    host.broadcast_entry(&sample_entry("gated-2", "second gated entry"))
        .unwrap();
    assert_eq!(host.queued_broadcast_len(), 2);

    // 1. Remove peer 3 (epoch 1 -> 2): peers 2, 4, and 5 all have pending Rekey(epoch=2).
    assert!(host.remove_guest(3).unwrap());
    assert_eq!(host.broadcast_key_epoch(), 2);
    assert_eq!(host.queued_broadcast_len(), 3);

    // Broadcast-first split drain BEFORE draining ANY peer MUST release ZERO epoch-2 broadcasts
    // and MUST keep all 3 broadcasts safely buffered.
    assert!(
        host.drain_broadcast_outbound().is_empty(),
        "drain_broadcast_outbound must hold new-epoch broadcasts while any peer Rekey is undrained"
    );
    assert_eq!(host.queued_broadcast_len(), 3);

    // 2. Drain ONLY peer 2's unicasts (upgrading peer 2 to epoch 2); peers 4 and 5 STILL have
    //    undrained Rekeys (peer 4 in outbound_queue, peer 5 in overflow pending_rekey).
    let peer2_epoch2 = host.drain_peer_outbound(2);
    assert_eq!(peer2_epoch2.len(), 1);
    live_peer
        .handle_sealed_host_envelope(&peer2_epoch2[0].envelope)
        .unwrap();
    assert_eq!(live_peer.broadcast_key_epoch(), 2);

    // Broadcast-first split drain MUST STILL return empty while peer 4 or peer 5 has pending Rekey!
    assert!(
        host.drain_broadcast_outbound().is_empty(),
        "drain_broadcast_outbound must remain gated until every active peer drains its Rekey"
    );
    assert_eq!(host.queued_broadcast_len(), 3);

    // 3. Consecutive removal of peer 4 (epoch 2 -> 3) while broadcasts are gated:
    //    peer 2 gets Rekey(epoch=3) in outbound_queue; peer 5's overflow pending_rekey coalesces
    //    to Rekey(epoch=3); all 3 broadcasts re-seal under epoch 3.
    assert!(host.remove_guest(4).unwrap());
    assert_eq!(host.broadcast_key_epoch(), 3);
    assert_eq!(host.queued_broadcast_len(), 3);
    assert_eq!(host.drain_broadcast_outbound().len(), 0);

    // Drain peer 2's Rekey(epoch=3) -> peer 5 STILL has overflow pending_rekey, so broadcasts stay gated!
    let peer2_epoch3 = host.drain_peer_outbound(2);
    assert_eq!(peer2_epoch3.len(), 1);
    live_peer
        .handle_sealed_host_envelope(&peer2_epoch3[0].envelope)
        .unwrap();
    assert_eq!(live_peer.broadcast_key_epoch(), 3);
    assert!(
        host.drain_broadcast_outbound().is_empty(),
        "overflow pending_rekey on peer 5 must gate drain_broadcast_outbound"
    );

    // 4. Drain peer 5's unicasts (Welcome + Chunk 0 + coalesced Rekey(epoch=3)) and apply them.
    let peer5_unicasts = host.drain_peer_outbound(5);
    assert_eq!(peer5_unicasts.len(), 3);
    for msg in &peer5_unicasts {
        full_queue_peer
            .handle_sealed_host_envelope(&msg.envelope)
            .unwrap();
    }
    assert_eq!(full_queue_peer.broadcast_key_epoch(), 3);

    // 5. Now ZERO active peers have pending Rekeys -> drain_broadcast_outbound releases ALL 3
    //    epoch-3 broadcasts (gated-1, gated-2, authoritative post-removal State) in exact order!
    let released = host.drain_broadcast_outbound();
    assert_eq!(released.len(), 3);
    assert_eq!(host.queued_broadcast_len(), 0);
    for delivery in &released {
        assert_eq!(delivery.target, RelayDeliveryTarget::Broadcast);
        assert_eq!(delivery.envelope.key_epoch, 3);
        live_peer
            .handle_sealed_host_envelope(&delivery.envelope)
            .unwrap();
        full_queue_peer
            .handle_sealed_host_envelope(&delivery.envelope)
            .unwrap();
        assert!(matches!(
            removed_peer_a.handle_sealed_host_envelope(&delivery.envelope),
            Err(CollabError::CryptoFailed(_))
        ));
        assert!(matches!(
            removed_peer_b.handle_sealed_host_envelope(&delivery.envelope),
            Err(CollabError::CryptoFailed(_))
        ));
    }

    // Live survivor (peer 2) observed both preserved entries and the authoritative post-removal roster.
    assert_eq!(live_peer.entries().len(), 2);
    assert_eq!(live_peer.entries()[0].id, "gated-1");
    assert_eq!(live_peer.entries()[1].id, "gated-2");
    let live_roster: Vec<u32> = live_peer
        .state()
        .unwrap()
        .participants
        .iter()
        .map(|participant| participant.peer_id)
        .collect();
    assert_eq!(live_roster, vec![HOST_PEER_ID, 2, 5]);

    // Finish peer 5's snapshot sync and confirm held entries + authoritative State replay cleanly.
    let mut sync_rounds = 0_usize;
    while full_queue_peer.phase() != GuestSyncPhase::Live {
        sync_rounds += 1;
        assert!(sync_rounds < 16, "peer 5 snapshot sync failed to complete");
        for ack in full_queue_peer.drain_outbound() {
            host.handle_sealed_guest_envelope(&ack.envelope, &[])
                .unwrap();
        }
        for chunk in host.drain_peer_outbound(5) {
            full_queue_peer
                .handle_sealed_host_envelope(&chunk.envelope)
                .unwrap();
        }
    }
    assert_eq!(full_queue_peer.entries().len(), snap_entries + 2);
    assert_eq!(full_queue_peer.entries()[snap_entries].id, "gated-1");
    assert_eq!(full_queue_peer.entries()[snap_entries + 1].id, "gated-2");
    let peer5_roster: Vec<u32> = full_queue_peer
        .state()
        .unwrap()
        .participants
        .iter()
        .map(|participant| participant.peer_id)
        .collect();
    assert_eq!(peer5_roster, vec![HOST_PEER_ID, 2, 5]);

    // 6. Newly emitted post-removal broadcast_entry is ALSO gated until remaining peer Rekeys
    //    drain, and removing the last surviving peer unblocks drain_broadcast_outbound cleanly.
    assert!(host.remove_guest(5).unwrap());
    assert_eq!(host.broadcast_key_epoch(), 4);
    host.broadcast_entry(&sample_entry(
        "post-rot-entry",
        "must stay behind peer 2 rekey",
    ))
    .unwrap();
    assert_eq!(host.queued_broadcast_len(), 2); // State(4) + post-rot-entry(4)
    assert_eq!(host.drain_broadcast_outbound().len(), 0);

    let peer2_epoch4 = host.drain_peer_outbound(2);
    assert_eq!(peer2_epoch4.len(), 1);
    live_peer
        .handle_sealed_host_envelope(&peer2_epoch4[0].envelope)
        .unwrap();
    assert_eq!(live_peer.broadcast_key_epoch(), 4);

    let epoch4_bcasts = host.drain_broadcast_outbound();
    assert_eq!(epoch4_bcasts.len(), 2);
    for delivery in &epoch4_bcasts {
        live_peer
            .handle_sealed_host_envelope(&delivery.envelope)
            .unwrap();
    }
    assert_eq!(live_peer.entries().len(), 3);
    assert_eq!(live_peer.entries()[2].id, "post-rot-entry");
    let post_roster: Vec<u32> = live_peer
        .state()
        .unwrap()
        .participants
        .iter()
        .map(|participant| participant.peer_id)
        .collect();
    assert_eq!(post_roster, vec![HOST_PEER_ID, 2]);

    // Removing the final surviving guest leaves zero pending Rekeys, so drain_broadcast_outbound
    // immediately releases the final host-only State snapshot without deadlock.
    assert!(host.remove_guest(2).unwrap());
    assert_eq!(host.broadcast_key_epoch(), 5);
    let final_host_only = host.drain_broadcast_outbound();
    assert_eq!(final_host_only.len(), 1);
    assert_eq!(final_host_only[0].envelope.key_epoch, 5);
    assert_eq!(host.queued_outbound_len(), 0);
}

#[test]
fn failed_guest_removal_and_invite_revocation_leave_peer_active_and_retryable() {
    let mut host = new_host(CollabRole::Control);
    let link = host.invite_link(CollabRole::Control).unwrap();
    let invite_id = link.invite_id().unwrap();
    let mut guest =
        CollabGuest::connect(link, CollabGuestConfig::new(9, "atomic-peer").unwrap()).unwrap();
    for hello in guest.drain_outbound() {
        host.handle_sealed_guest_envelope(&hello.envelope, &[])
            .unwrap();
    }
    for delivery in host.drain_peer_outbound(9) {
        guest
            .handle_sealed_host_envelope(&delivery.envelope)
            .unwrap();
    }
    assert_eq!(guest.phase(), GuestSyncPhase::Live);
    for ack in guest.drain_outbound() {
        host.handle_sealed_guest_envelope(&ack.envelope, &[])
            .unwrap();
    }

    let oversized_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
        "A".repeat(oms_collab::MAX_CHUNKED_SECRET_SPAN_BYTES + 1)
    );
    assert!(matches!(
        host.update_streaming_state(false, None, Some(oversized_pem)),
        Err(CollabError::RedactionFailed(_))
    ));
    assert!(matches!(
        host.remove_guest(9),
        Err(CollabError::RedactionFailed(_))
    ));
    assert!(matches!(
        host.revoke_invite(&invite_id),
        Err(CollabError::RedactionFailed(_))
    ));
    assert_eq!(host.broadcast_key_epoch(), 1);
    assert!(host.participants().iter().any(|peer| peer.peer_id == 9));
    assert_eq!(host.queued_outbound_len(), 0);

    guest.send_prompt("still active", false).unwrap();
    let prompt = guest.drain_outbound();
    assert!(matches!(
        host.handle_sealed_guest_envelope(&prompt[0].envelope, &[]),
        Ok(HostGuestAction::EngineCommand {
            from_peer_id: 9,
            ..
        })
    ));

    host.update_streaming_state(false, None, Some("safe-model".to_owned()))
        .unwrap();
    assert!(host.revoke_invite(&invite_id).unwrap());
    assert!(!host.participants().iter().any(|peer| peer.peer_id == 9));
    assert_eq!(host.broadcast_key_epoch(), 2);
}
