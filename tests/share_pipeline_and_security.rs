//! Behavior-focused integration and security tests for the `share` subsystem.
//!
//! Covers `[12B IV][AES-256-GCM]` encryption, gzip decompression-bomb defense, mandatory
//! `oms-redaction-kernel` scrubbing and opaque-blob dropping prior to sealing, hard `1 MiB`
//! relay and `5 MiB` Gist budget trimming, client-side `#fragment`-only key isolation, and
//! DNS-pinned brokered uploading with `RedirectPolicy::DenyAll`.

#![cfg(feature = "share")]

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use oms_collab::{
    BLANK_IMAGE_DATA_URL, CollabError, DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES, GIST_MAX_SEALED_BYTES,
    GIST_SHARE_FILENAME, IMAGE_OMITTED_TEXT, MAX_GIST_CREATE_RESPONSE_BYTES,
    MAX_SHARE_PUBLISH_RESPONSE_BYTES, PayloadRedactor, RELAY_MAX_SEALED_BYTES, SHARE_IV_BYTES,
    SHARE_SEAL_OVERHEAD_BYTES, ShareBudget, ShareCipher, ShareContentBlock, ShareEntry,
    ShareHeader, ShareKey, ShareLink, SharePackager, SharePublishMethod, SharePublishTarget,
    SharePublisher, SharePublisherConfig, ShareSnapshot, ShareSubSession, ShareToolSummary,
    SsrfGuard, SsrfPolicy, SsrfViolationKind, StaticDnsResolver, trim_snapshot_for_budget,
};
use oms_contracts::{
    HttpBrokerRequest, HttpBrokerResponse, RedirectPolicy, SecretHandleId, SessionId,
};
use oms_sdk::{HttpCredentialBroker, SdkError};

struct UnpinnedOnlyBroker;

#[async_trait]
impl HttpCredentialBroker for UnpinnedOnlyBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        panic!("unpinned execute_http must never be called by SharePublisher");
    }
}

struct RecordedCall {
    request: HttpBrokerRequest,
    pinned_addrs: Vec<SocketAddr>,
}

struct RecordingPinnedBroker {
    calls: Mutex<Vec<RecordedCall>>,
    response_body: Mutex<Vec<u8>>,
    status: u16,
}

impl RecordingPinnedBroker {
    fn responding(status: u16, body: Vec<u8>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            response_body: Mutex::new(body),
            status,
        }
    }

    fn take_calls(&self) -> Vec<RecordedCall> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

#[async_trait]
impl HttpCredentialBroker for RecordingPinnedBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        panic!("unpinned execute_http must never be called by SharePublisher");
    }

    async fn execute_http_pinned(
        &self,
        req: HttpBrokerRequest,
        pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        self.calls.lock().unwrap().push(RecordedCall {
            request: req,
            pinned_addrs: pinned_addrs.to_vec(),
        });
        Ok(HttpBrokerResponse {
            status: self.status,
            headers: BTreeMap::new(),
            body: self.response_body.lock().unwrap().clone(),
            final_url: "https://share.example.test".to_owned(),
            redirect_count: 0,
        })
    }
}

/// Deterministic incompressible ASCII-safe string generator (xorshift64) so gzip cannot collapse
/// size-budget test fixtures.
fn incompressible_text(seed: u64, len: usize) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut state = seed.max(1);
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let idx = usize::try_from(state & 63).unwrap();
        out.push(char::from(ALPHABET[idx]));
    }
    out
}

fn minimal_snapshot(entries: Vec<ShareEntry>) -> ShareSnapshot {
    ShareSnapshot {
        header: ShareHeader {
            session_id: SessionId::new(100),
            title: Some("Sample Session".to_owned()),
            cwd: "/workspace/project".to_owned(),
            created_at_unix_ms: 1_700_000_000_000,
        },
        system_prompt: Some("You are helpful.".to_owned()),
        tools: vec![ShareToolSummary {
            name: "read".to_owned(),
            description: "Read files".to_owned(),
        }],
        entries,
        sub_sessions: BTreeMap::new(),
    }
}

#[test]
fn share_cipher_uses_iv_prefixed_aes_gcm_and_blocks_gzip_decompression_bombs() {
    let key = ShareKey::generate().unwrap();
    let wrong_key = ShareKey::generate().unwrap();
    let cipher = ShareCipher::new(key.clone());
    let wrong_cipher = ShareCipher::new(wrong_key);

    assert_eq!(format!("{key:?}"), "ShareKey([REDACTED])");
    assert!(!format!("{key:?}").contains(key.to_base64url().as_str()));

    let sealed_a = cipher.seal(b"hello share").unwrap();
    let sealed_b = cipher.seal(b"hello share").unwrap();
    assert_eq!(sealed_a.len(), 11 + SHARE_SEAL_OVERHEAD_BYTES);
    assert_ne!(&sealed_a[..SHARE_IV_BYTES], &sealed_b[..SHARE_IV_BYTES]);
    assert_eq!(cipher.open(&sealed_a).unwrap(), b"hello share");

    // Wrong key or tampered bytes fail AEAD authentication.
    assert!(matches!(
        wrong_cipher.open(&sealed_a),
        Err(CollabError::CryptoFailed(_))
    ));
    let mut tampered = sealed_a;
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(matches!(
        cipher.open(&tampered),
        Err(CollabError::CryptoFailed(_))
    ));

    // Decompression bomb defense: 2 MiB of zeros compresses tiny, but open_gzip enforces hard cap.
    let bomb_plaintext = vec![0_u8; 2 * 1024 * 1024];
    let sealed_bomb = cipher.seal_gzip(&bomb_plaintext).unwrap();
    assert!(sealed_bomb.len() < 16 * 1024);
    assert!(matches!(
        cipher.open_gzip(&sealed_bomb, 64 * 1024),
        Err(CollabError::DecompressionLimitExceeded { max_bytes: 65_536 })
    ));
    assert_eq!(
        cipher
            .open_gzip(&sealed_bomb, 3 * 1024 * 1024)
            .unwrap()
            .len(),
        bomb_plaintext.len()
    );
}

#[test]
fn share_packager_mandatorily_redacts_secrets_and_drops_opaque_blobs_before_encryption() {
    let registered_secret = "corp_internal_secret_99887766";
    let openai_key = "sk-proj-fake0123456789abcdefghij";
    let github_token = "ghp_0123456789abcdef0123456789abcd";
    let aws_key = "AKIAIOSFODNN7EXAMPLE";
    let pem_block =
        "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0\n-----END PRIVATE KEY-----";
    let leaked_frag = "https://share.example.test/abcd123456#superSecretFragmentKey0123456789";

    let mut sub_sessions = BTreeMap::new();
    sub_sessions.insert(
        format!("sub-{registered_secret}"),
        ShareSubSession {
            header: ShareHeader {
                session_id: SessionId::new(101),
                title: Some(format!("Sub {github_token}")),
                cwd: "/tmp/work".to_owned(),
                created_at_unix_ms: 1_700_000_001_000,
            },
            entries: vec![ShareEntry {
                id: "sub-e1".to_owned(),
                parent_id: None,
                role: "assistant".to_owned(),
                timestamp_unix_ms: 1_700_000_001_000,
                blocks: vec![ShareContentBlock::Text {
                    text: format!("AWS {aws_key} and link {leaked_frag}"),
                }],
                provider_payload: Some(serde_json::json!({ "raw": "opaque" })),
                opaque_extension_data: None,
            }],
        },
    );

    let snapshot = ShareSnapshot {
        header: ShareHeader {
            session_id: SessionId::new(100),
            title: Some(format!("Debug {registered_secret}")),
            cwd: format!("/home/user/{registered_secret}"),
            created_at_unix_ms: 1_700_000_000_000,
        },
        system_prompt: Some(format!("Auth: Bearer {registered_secret}")),
        tools: vec![ShareToolSummary {
            name: "fetch".to_owned(),
            description: format!("Uses {openai_key}"),
        }],
        entries: vec![ShareEntry {
            id: "e1".to_owned(),
            parent_id: None,
            role: "assistant".to_owned(),
            timestamp_unix_ms: 1_700_000_000_000,
            blocks: vec![
                ShareContentBlock::Text {
                    text: format!("PEM:\n{pem_block}"),
                },
                ShareContentBlock::Thinking {
                    thinking: format!("saw {openai_key}"),
                },
                ShareContentBlock::ToolCall {
                    call_id: "call-1".to_owned(),
                    name: "http".to_owned(),
                    arguments: serde_json::json!({
                        "token": github_token,
                        "nested": [registered_secret],
                    }),
                    intent: Some(format!("call with {aws_key}")),
                },
                ShareContentBlock::RedactedThinking {
                    data: "opaque-encrypted-thinking".to_owned(),
                },
            ],
            provider_payload: Some(serde_json::json!({ "encrypted": "should-drop" })),
            opaque_extension_data: Some(serde_json::json!({ "ext": "should-drop" })),
        }],
        sub_sessions,
    };

    let redactor = PayloadRedactor::with_secrets([registered_secret]).unwrap();
    let packager = SharePackager::new(redactor);
    let bundle = packager.package(&snapshot, ShareBudget::Relay1MiB).unwrap();

    assert!(bundle.redacted);
    assert_eq!(bundle.dropped_opaque_fields, 4);
    assert!(bundle.sealed_bytes.len() <= RELAY_MAX_SEALED_BYTES);
    assert!(!format!("{bundle:?}").contains(bundle.key.to_base64url().as_str()));

    // Unpack and verify ZERO secret material or opaque blobs survived.
    let restored = SharePackager::unpack(
        &bundle.key,
        &bundle.sealed_bytes,
        DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES,
    )
    .unwrap();
    let restored_json = serde_json::to_string(&restored).unwrap();

    for secret in [
        registered_secret,
        openai_key,
        github_token,
        aws_key,
        "BEGIN PRIVATE KEY",
        "superSecretFragmentKey0123456789",
        "opaque-encrypted-thinking",
        "should-drop",
    ] {
        assert!(
            !restored_json.contains(secret),
            "secret `{secret}` leaked into unpacked share JSON"
        );
    }
    assert!(restored_json.contains("[REDACTED]"));
    assert!(restored.entries[0].provider_payload.is_none());
    assert!(restored.entries[0].opaque_extension_data.is_none());
}

#[test]
fn trim_snapshot_for_budget_strips_images_caps_utf8_text_and_enforces_1mib_and_5mib_caps() {
    // 1. Stage-1 image stripping: incompressible 1.5 MiB image is stripped so snapshot fits 1 MiB.
    let big_image = ShareEntry {
        id: "img-1".to_owned(),
        parent_id: None,
        role: "user".to_owned(),
        timestamp_unix_ms: 1_700_000_000_000,
        blocks: vec![
            ShareContentBlock::Image {
                mime_type: "image/png".to_owned(),
                data: incompressible_text(1, 1_500_000),
            },
            ShareContentBlock::Text {
                text: format!("data:image/png;base64,{}", incompressible_text(2, 50_000)),
            },
        ],
        provider_payload: None,
        opaque_extension_data: None,
    };
    let img_snap = minimal_snapshot(vec![big_image]);
    let (trimmed_img, img_report) =
        trim_snapshot_for_budget(&img_snap, ShareBudget::Relay1MiB).unwrap();
    assert!(img_report.truncated);
    assert_eq!(img_report.images_stripped, 2);
    assert!(img_report.sealed_bytes <= RELAY_MAX_SEALED_BYTES);
    assert_eq!(
        trimmed_img.entries[0].blocks[0],
        ShareContentBlock::Text {
            text: IMAGE_OMITTED_TEXT.to_owned(),
        }
    );
    assert_eq!(
        trimmed_img.entries[0].blocks[1],
        ShareContentBlock::Text {
            text: BLANK_IMAGE_DATA_URL.to_owned(),
        }
    );

    // 2. Multi-stage trimming (text caps + oldest entries dropped) under 1 MiB vs fitting untouched under 5 MiB.
    let mut many_entries = Vec::new();
    for idx in 0_u64..40_u64 {
        let mut text = incompressible_text(idx + 10, 60_000);
        // Embed multi-byte UTF-8 characters near truncation boundaries to prove UTF-8 safety.
        text.insert_str(510, "🔥日本語テスト🔥");
        many_entries.push(ShareEntry {
            id: format!("entry-{idx}"),
            parent_id: None,
            role: "assistant".to_owned(),
            timestamp_unix_ms: 1_700_000_000_000 + idx,
            blocks: vec![ShareContentBlock::Text { text }],
            provider_payload: None,
            opaque_extension_data: None,
        });
    }
    let big_snap = minimal_snapshot(many_entries);

    // Under 1 MiB relay budget, trimming kicks in and strictly enforces <= 1 MiB.
    let (trimmed_1m, rep_1m) = trim_snapshot_for_budget(&big_snap, ShareBudget::Relay1MiB).unwrap();
    assert!(rep_1m.truncated);
    assert!(rep_1m.applied_text_cap.is_some());
    assert!(rep_1m.sealed_bytes <= RELAY_MAX_SEALED_BYTES);
    assert_ne!(trimmed_1m.entries.len(), 0);

    // Under 5 MiB Gist budget, the ~2.4 MiB incompressible snapshot fits WITHOUT truncation!
    let (_untrimmed_5m, rep_5m) =
        trim_snapshot_for_budget(&big_snap, ShareBudget::Gist5MiB).unwrap();
    assert!(!rep_5m.truncated);
    assert!(rep_5m.sealed_bytes > RELAY_MAX_SEALED_BYTES);
    assert!(rep_5m.sealed_bytes <= GIST_MAX_SEALED_BYTES);
}

#[test]
fn share_link_keeps_decryption_key_strictly_in_fragment_and_redacts_debug() {
    let key = ShareKey::generate().unwrap();
    let key_b64 = key.to_base64url();
    let base = url::Url::parse("https://share.example.test/s").unwrap();
    let link = ShareLink::new(base, "shareId_0123456789".to_owned(), key.clone()).unwrap();

    let full = link.url_with_fragment();
    assert_eq!(
        full.as_str(),
        format!(
            "https://share.example.test/s/shareId_0123456789#{}",
            key_b64.as_str()
        )
    );
    assert_eq!(
        link.server_url_without_fragment(),
        "https://share.example.test/s/shareId_0123456789"
    );
    assert!(
        !link
            .server_url_without_fragment()
            .contains(key_b64.as_str())
    );
    assert!(!link.redacted_url().contains(key_b64.as_str()));
    assert!(!format!("{link:?}").contains(key_b64.as_str()));

    let reparsed = ShareLink::parse(full.as_str()).unwrap();
    assert_eq!(reparsed, link);

    // Reject missing fragment, query parameters, userinfo, and short IDs.
    assert!(matches!(
        ShareLink::parse("https://share.example.test/s/shareId_0123456789"),
        Err(CollabError::InvalidLink(_))
    ));
    assert!(matches!(
        ShareLink::parse(&format!(
            "https://share.example.test/s/shareId_0123456789?key={}",
            key_b64.as_str()
        )),
        Err(CollabError::InvalidLink(_))
    ));
    assert!(matches!(
        ShareLink::parse(&format!(
            "https://user:pass@share.example.test/s/shareId_0123456789#{}",
            key_b64.as_str()
        )),
        Err(CollabError::InvalidLink(_))
    ));

    for base in ["http://127.0.0.1:8080/s", "http://[::1]:8080/s"] {
        let loopback = ShareLink::new(
            url::Url::parse(base).unwrap(),
            "shareId_0123456789".to_owned(),
            key.clone(),
        )
        .unwrap();
        assert_eq!(
            ShareLink::parse(loopback.url_with_fragment().as_str()).unwrap(),
            loopback
        );
    }
}

#[tokio::test]
async fn share_publisher_never_transmits_key_enforces_pinned_http_and_supports_relay_and_gist() {
    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let resolver = Arc::new(
        StaticDnsResolver::new()
            .with_record("share.example.test", vec![public_ip])
            .with_record("api.github.com", vec![public_ip])
            .with_record(
                "rebind.example.test",
                vec![public_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42))],
            ),
    );
    let guard = SsrfGuard::with_resolver(SsrfPolicy::strict(), resolver);

    let packager = SharePackager::new(PayloadRedactor::new());
    let snap = minimal_snapshot(vec![ShareEntry {
        id: "e1".to_owned(),
        parent_id: None,
        role: "user".to_owned(),
        timestamp_unix_ms: 1_700_000_000_000,
        blocks: vec![ShareContentBlock::Text {
            text: "Zero-knowledge encrypted payload".to_owned(),
        }],
        provider_payload: None,
        opaque_extension_data: None,
    }]);

    // 1. Relay upload: verify pinned HTTP, RedirectPolicy::DenyAll, key NEVER transmitted.
    let relay_broker = Arc::new(RecordingPinnedBroker::responding(
        200,
        br#"{"id":"relayShare_0123456789"}"#.to_vec(),
    ));
    let publisher = SharePublisher::new(
        relay_broker.clone(),
        guard.clone(),
        SharePublisherConfig::default().with_server_base_url("https://share.example.test/s"),
    )
    .unwrap();
    let relay_bundle = packager.package(&snap, ShareBudget::Relay1MiB).unwrap();
    let key_b64 = relay_bundle.key.to_base64url();
    let key_raw = *relay_bundle.key.as_bytes();
    let relay_result = publisher
        .publish(relay_bundle, SharePublishTarget::Relay)
        .await
        .unwrap();

    assert_eq!(relay_result.method, SharePublishMethod::Relay);
    assert_eq!(relay_result.link.share_id(), "relayShare_0123456789");
    let relay_calls = relay_broker.take_calls();
    assert_eq!(relay_calls.len(), 1);
    let call = &relay_calls[0];
    assert_eq!(call.request.redirect_policy, RedirectPolicy::DenyAll);
    assert_eq!(call.pinned_addrs, vec![SocketAddr::new(public_ip, 443)]);
    assert!(!call.request.url.contains('#'));
    assert!(!call.request.url.contains(key_b64.as_str()));
    assert!(
        !call
            .request
            .body
            .windows(key_raw.len())
            .any(|w| w == key_raw)
    );
    assert!(!String::from_utf8_lossy(&call.request.body).contains(key_b64.as_str()));

    // Uploaded ciphertext decrypts cleanly using ONLY the client-side fragment key.
    let restored = SharePackager::unpack(
        relay_result.link.key(),
        &call.request.body,
        DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES,
    )
    .unwrap();
    assert_eq!(restored, snap);

    // 2. Gist upload: requires SecretHandleId, creates secret (public: false) gist, key never sent.
    let gist_id = "0123456789abcdef0123456789abcdef";
    let gist_broker = Arc::new(RecordingPinnedBroker::responding(
        201,
        serde_json::to_vec(&serde_json::json!({
            "id": gist_id,
            "html_url": format!("https://gist.github.com/oms/{gist_id}"),
        }))
        .unwrap(),
    ));
    let gist_handle = SecretHandleId::new("github_gist_token").unwrap();
    let gist_publisher = SharePublisher::new(
        gist_broker.clone(),
        guard.clone(),
        SharePublisherConfig::default()
            .with_server_base_url("https://share.example.test/s")
            .with_gist_secret_handle(gist_handle.clone()),
    )
    .unwrap();
    let packaged_gist = packager.package(&snap, ShareBudget::Gist5MiB).unwrap();
    let gist_key_b64 = packaged_gist.key.to_base64url();
    let published_gist = gist_publisher
        .publish(packaged_gist, SharePublishTarget::Gist)
        .await
        .unwrap();

    assert_eq!(published_gist.method, SharePublishMethod::Gist);
    assert_eq!(published_gist.link.share_id(), gist_id);
    assert_eq!(
        published_gist.gist_url.as_deref(),
        Some("https://gist.github.com/oms/0123456789abcdef0123456789abcdef")
    );
    let gist_calls = gist_broker.take_calls();
    assert_eq!(gist_calls.len(), 1);
    let gist_req = &gist_calls[0].request;
    assert_eq!(gist_req.redirect_policy, RedirectPolicy::DenyAll);
    assert_eq!(gist_req.secret_handle.as_ref(), Some(&gist_handle));
    assert!(
        !gist_req
            .headers
            .keys()
            .any(|header| header.eq_ignore_ascii_case("authorization"))
    );
    let gist_payload: serde_json::Value = serde_json::from_slice(&gist_req.body).unwrap();
    assert_eq!(gist_payload["public"], serde_json::Value::Bool(false));
    let gist_b64 = gist_payload["files"][GIST_SHARE_FILENAME]["content"]
        .as_str()
        .unwrap();
    assert!(!gist_b64.contains(gist_key_b64.as_str()));
    let decoded_sealed = STANDARD.decode(gist_b64).unwrap();
    let restored_gist = SharePackager::unpack(
        published_gist.link.key(),
        &decoded_sealed,
        DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES,
    )
    .unwrap();
    assert_eq!(restored_gist, snap);

    // 3. Missing gist secret handle fails closed.
    let no_secret_pub = SharePublisher::new(
        gist_broker,
        guard.clone(),
        SharePublisherConfig::default().with_server_base_url("https://share.example.test/s"),
    )
    .unwrap();
    let pkg_no_secret = packager.package(&snap, ShareBudget::Gist5MiB).unwrap();
    assert!(matches!(
        no_secret_pub
            .publish(pkg_no_secret, SharePublishTarget::Gist)
            .await,
        Err(CollabError::PermissionDenied(_))
    ));

    // 4. Unpinned broker fails closed (never falls back to execute_http).
    let unpinned_pub = SharePublisher::new(
        Arc::new(UnpinnedOnlyBroker),
        guard.clone(),
        SharePublisherConfig::default().with_server_base_url("https://share.example.test/s"),
    )
    .unwrap();
    let pkg_unpinned = packager.package(&snap, ShareBudget::Relay1MiB).unwrap();
    assert!(matches!(
        unpinned_pub
            .publish(pkg_unpinned, SharePublishTarget::Relay)
            .await,
        Err(CollabError::TransportDenied(_))
    ));

    // 5. Dual-record DNS rebinding fails closed with SsrfBlocked before calling broker.
    let rebind_pub = SharePublisher::new(
        relay_broker.clone(),
        guard,
        SharePublisherConfig::default().with_server_base_url("https://rebind.example.test/s"),
    )
    .unwrap();
    let pkg_rebind = packager.package(&snap, ShareBudget::Relay1MiB).unwrap();
    assert!(matches!(
        rebind_pub
            .publish(pkg_rebind, SharePublishTarget::Relay)
            .await,
        Err(CollabError::SsrfBlocked {
            kind: SsrfViolationKind::PrivateAddress,
            ..
        })
    ));
    assert_eq!(relay_broker.take_calls().len(), 0);

    // 6. A >1 MiB Gist-packaged blob is refused fail-closed if routed to the 1 MiB Relay target.
    let mut big_entries = Vec::new();
    for idx in 0_u64..25_u64 {
        big_entries.push(ShareEntry {
            id: format!("big-{idx}"),
            parent_id: None,
            role: "assistant".to_owned(),
            timestamp_unix_ms: 1_700_000_000_000 + idx,
            blocks: vec![ShareContentBlock::Text {
                text: incompressible_text(idx + 500, 60_000),
            }],
            provider_payload: None,
            opaque_extension_data: None,
        });
    }
    let big_pkg = packager
        .package(&minimal_snapshot(big_entries), ShareBudget::Gist5MiB)
        .unwrap();
    assert!(big_pkg.sealed_bytes.len() > RELAY_MAX_SEALED_BYTES);
    assert!(matches!(
        publisher.publish(big_pkg, SharePublishTarget::Relay).await,
        Err(CollabError::ShareBudgetExceeded { .. })
    ));
}

#[test]
fn share_packager_redacts_entry_metadata_small_images_and_drops_svg_payloads() {
    let secret = "embedded_meta_secret_01234567";
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI5OTk5In0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let snapshot = minimal_snapshot(vec![ShareEntry {
        id: format!("entry-{secret}"),
        parent_id: Some(format!("parent-{secret}")),
        role: format!("assistant-{secret}"),
        timestamp_unix_ms: 1_700_000_000_000,
        blocks: vec![
            ShareContentBlock::Image {
                mime_type: "image/png".to_owned(),
                data: format!("small-img-carrying-{secret}-and-sk-proj-0123456789abcdefghij"),
            },
            ShareContentBlock::Image {
                mime_type: "image/svg+xml".to_owned(),
                data: format!("<svg><script>alert('{secret}')</script></svg>"),
            },
            ShareContentBlock::ToolCall {
                call_id: format!("call-{secret}"),
                name: format!("tool-{secret}"),
                arguments: serde_json::json!({ "jwt": jwt }),
                intent: Some("Bearer  double_spaced_secret_9876".to_owned()),
            },
        ],
        provider_payload: None,
        opaque_extension_data: None,
    }]);

    let packager = SharePackager::new(PayloadRedactor::with_secrets([secret]).unwrap());
    let bundle = packager.package(&snapshot, ShareBudget::Relay1MiB).unwrap();
    assert!(bundle.redacted);
    assert_eq!(bundle.dropped_opaque_fields, 1);

    let restored = SharePackager::unpack(
        &bundle.key,
        &bundle.sealed_bytes,
        DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES,
    )
    .unwrap();
    let json = serde_json::to_string(&restored).unwrap();
    for forbidden in [
        secret,
        "sk-proj-0123456789abcdefghij",
        "double_spaced_secret_9876",
        "eyJhbGciOi",
        "<svg>",
        "alert(",
    ] {
        assert!(
            !json.contains(forbidden),
            "forbidden token `{forbidden}` leaked into unpacked share JSON"
        );
    }
    assert_eq!(
        restored.entries[0].blocks[1],
        ShareContentBlock::Text {
            text: "[non-raster image omitted from share]".to_owned(),
        }
    );
}

#[test]
fn package_trims_compressible_decoded_payload_to_the_unpack_hard_limit() {
    let snapshot = minimal_snapshot(vec![ShareEntry {
        id: "decoded-limit".to_owned(),
        parent_id: None,
        role: "assistant".to_owned(),
        timestamp_unix_ms: 1,
        blocks: vec![ShareContentBlock::Text {
            text: "A".repeat(DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES + 1),
        }],
        provider_payload: None,
        opaque_extension_data: None,
    }]);
    let bundle = SharePackager::default()
        .package(&snapshot, ShareBudget::Gist5MiB)
        .unwrap();
    assert!(bundle.trim_report.truncated);
    let restored = SharePackager::unpack(
        &bundle.key,
        &bundle.sealed_bytes,
        DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES,
    )
    .unwrap();
    assert!(serde_json::to_vec(&restored).unwrap().len() <= DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES);
}

#[tokio::test]
async fn gist_create_accepts_bounded_echoed_content_while_relay_cap_stays_64kib() {
    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let resolver = Arc::new(
        StaticDnsResolver::new()
            .with_record("share.example.test", vec![public_ip])
            .with_record("api.github.example.test", vec![public_ip]),
    );
    let guard = SsrfGuard::with_resolver(SsrfPolicy::strict(), resolver);
    let gist_id = "fedcba9876543210fedcba9876543210";
    let echoed = "A".repeat(MAX_SHARE_PUBLISH_RESPONSE_BYTES + 1);
    let response = serde_json::to_vec(&serde_json::json!({
        "id": gist_id,
        "html_url": format!("https://gist.example/{gist_id}"),
        "files": {
            GIST_SHARE_FILENAME: {
                "content": echoed,
                "truncated": true,
            }
        }
    }))
    .unwrap();
    assert!(response.len() > MAX_SHARE_PUBLISH_RESPONSE_BYTES);
    assert!(response.len() < MAX_GIST_CREATE_RESPONSE_BYTES);

    let broker = Arc::new(RecordingPinnedBroker::responding(201, response));
    let publisher = SharePublisher::new(
        broker.clone(),
        guard,
        SharePublisherConfig::default()
            .with_server_base_url("https://share.example.test/s")
            .with_gist_api_url("https://api.github.example.test/gists")
            .with_gist_secret_handle(SecretHandleId::new("gist_echo_token").unwrap()),
    )
    .unwrap();
    let bundle = SharePackager::default()
        .package(&minimal_snapshot(Vec::new()), ShareBudget::Gist5MiB)
        .unwrap();
    let publication = publisher
        .publish(bundle, SharePublishTarget::Gist)
        .await
        .unwrap();
    assert_eq!(publication.link.share_id(), gist_id);
    assert_eq!(broker.take_calls().len(), 1);
    assert_eq!(MAX_SHARE_PUBLISH_RESPONSE_BYTES, 64 * 1024);
}

#[test]
fn package_rejects_final_json_that_is_valid_value_but_not_a_share_snapshot() {
    let redactor = PayloadRedactor::with_secrets(["created_at_unix_ms"]).unwrap();
    let packager = SharePackager::new(redactor);
    let snapshot = minimal_snapshot(Vec::new());
    assert!(matches!(
        packager.package(&snapshot, ShareBudget::Relay1MiB),
        Err(CollabError::RedactionFailed(_))
    ));
}

#[test]
fn share_redaction_rejects_sub_session_key_collisions() {
    let redactor = PayloadRedactor::with_secrets(["secret-alpha", "secret-beta"]).unwrap();
    let mut snapshot = minimal_snapshot(Vec::new());
    let sub = ShareSubSession {
        header: snapshot.header.clone(),
        entries: Vec::new(),
    };
    snapshot
        .sub_sessions
        .insert("secret-alpha".to_owned(), sub.clone());
    snapshot.sub_sessions.insert("secret-beta".to_owned(), sub);
    assert!(matches!(
        SharePackager::new(redactor).package(&snapshot, ShareBudget::Relay1MiB),
        Err(CollabError::RedactionFailed(_))
    ));
}
