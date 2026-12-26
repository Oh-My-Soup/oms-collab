//! SSRF-pinned, brokered HTTP client for collaborative session relay framing.
//!
//! [`CollabRelayClient`] routes **every** relay request exclusively through
//! [`oms_sdk::HttpCredentialBroker::execute_http_pinned`] with
//! [`oms_contracts::RedirectPolicy::DenyAll`] and pre-validated socket addresses from
//! [`SsrfGuard`] (`RFC-0001 R19/B5`).
//!
//! The relay sees only opaque encrypted envelopes ([`SealedCollabEnvelope`]); room keys and
//! write tokens never touch any HTTP header, query string, path, or body.

use std::{collections::BTreeMap, fmt, sync::Arc};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use oms_contracts::{CredentialScope, SecretHandleId};
use oms_sdk::HttpCredentialBroker;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    collab::crypto::{CollabRoomId, MAX_SEALED_ENVELOPE_BYTES, SealedCollabEnvelope},
    error::CollabError,
    ssrf::{
        BrokerFencingEpochs, BrokerSecretInjection, DEFAULT_HTTP_TIMEOUT_MS, PinnedHttpRequest,
        SsrfGuard,
    },
};

/// Maximum sealed envelopes returned in a single relay poll response (`CS-37`).
pub const MAX_RELAY_POLL_BATCH: usize = 64;

/// Maximum relay HTTP response body accepted by [`CollabRelayClient`] (`4 MiB`, `CS-37`).
pub const MAX_RELAY_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Configuration for [`CollabRelayClient`].
#[derive(Debug, Clone)]
pub struct CollabRelayConfig {
    /// Base relay URL (`https://...` or `wss://...`; plaintext `http://`/`ws://` requires test SSRF policy).
    pub relay_base_url: String,
    /// Optional opaque relay authentication secret handle (`CS-54`).
    pub relay_secret_handle: Option<SecretHandleId>,
    /// Optional credential scope bound to `relay_secret_handle`.
    pub credential_scope: Option<CredentialScope>,
    /// Per-request timeout in milliseconds (clamped to hard ceiling).
    pub timeout_ms: u64,
    /// Fencing epochs forwarded with every brokered HTTP request (`CS-27`).
    pub epochs: BrokerFencingEpochs,
}

impl CollabRelayConfig {
    /// Construct a relay configuration with strict defaults.
    pub fn new(relay_base_url: impl Into<String>) -> Self {
        Self {
            relay_base_url: relay_base_url.into(),
            relay_secret_handle: None,
            credential_scope: None,
            timeout_ms: DEFAULT_HTTP_TIMEOUT_MS,
            epochs: BrokerFencingEpochs::default(),
        }
    }

    /// Attach an opaque [`SecretHandleId`] for relay authentication.
    pub fn with_secret_handle(mut self, handle: SecretHandleId) -> Self {
        self.relay_secret_handle = Some(handle);
        self
    }

    /// Override request fencing epochs.
    pub const fn with_epochs(mut self, epochs: BrokerFencingEpochs) -> Self {
        self.epochs = epochs;
        self
    }

    /// Override request deadline in milliseconds.
    pub const fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }
}

/// Outbound sealed envelope posted to the relay for broadcast (`target_peer_id = 0`) or a
/// specific peer (`target_peer_id > 0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayEnvelopeDelivery {
    /// Target peer ID (`0` = broadcast to all guests / host, `N` = single peer).
    pub target_peer_id: u32,
    /// Encrypted AES-256-GCM envelope.
    pub envelope: SealedCollabEnvelope,
}

/// Batch of inbound sealed envelopes polled from the relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPollBatch {
    /// Monotonic cursor to supply on the subsequent poll call.
    pub next_cursor: u64,
    /// Validated sealed envelopes ready for AEAD verification and anti-replay decryption.
    pub envelopes: Vec<SealedCollabEnvelope>,
}

#[derive(Debug, Serialize)]
struct RelayPostPayload {
    target_peer_id: u32,
    envelope_b64: String,
}

#[derive(Debug, Deserialize)]
struct RelayPollWireResponse {
    next_cursor: u64,
    #[serde(default)]
    envelopes_b64: Vec<String>,
}

/// Brokered, SSRF-protected, DNS-pinned relay client for collaborative sessions.
pub struct CollabRelayClient {
    broker: Arc<dyn HttpCredentialBroker>,
    ssrf_guard: SsrfGuard,
    http_base_url: Url,
    config: CollabRelayConfig,
}

impl fmt::Debug for CollabRelayClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollabRelayClient")
            .field("http_base_url", &self.http_base_url.as_str())
            .field(
                "has_secret_handle",
                &self.config.relay_secret_handle.is_some(),
            )
            .field("timeout_ms", &self.config.timeout_ms)
            .finish_non_exhaustive()
    }
}

impl CollabRelayClient {
    /// Construct a [`CollabRelayClient`] validating the base relay URL fail-closed against
    /// `ssrf_guard`.
    pub fn new(
        broker: Arc<dyn HttpCredentialBroker>,
        ssrf_guard: SsrfGuard,
        config: CollabRelayConfig,
    ) -> Result<Self, CollabError> {
        let http_base_url = normalize_relay_http_base(&config.relay_base_url, &ssrf_guard)?;
        Ok(Self {
            broker,
            ssrf_guard,
            http_base_url,
            config,
        })
    }

    /// Normalized HTTPS (or test-only HTTP) base URL of the relay.
    pub const fn http_base_url(&self) -> &Url {
        &self.http_base_url
    }

    /// Register or open a room slot on the relay (`POST /r/<room_id>/open`).
    ///
    /// Carries ONLY the opaque `room_id`; never transmits the room key or write token.
    pub async fn open_room(&self, room_id: &CollabRoomId) -> Result<(), CollabError> {
        let endpoint = self.room_endpoint(room_id, "open", None)?;
        let response = self
            .execute_json_request("POST", endpoint, b"{}".to_vec())
            .await?;
        ensure_http_success(response.status, "open relay room")
    }

    /// Close a room slot on the relay (`DELETE /r/<room_id>`).
    pub async fn close_room(&self, room_id: &CollabRoomId) -> Result<(), CollabError> {
        let endpoint = self.room_endpoint(room_id, "", None)?;
        let response = self
            .execute_json_request("DELETE", endpoint, Vec::new())
            .await?;
        ensure_http_success(response.status, "close relay room")
    }

    /// Post one sealed envelope to the relay (`POST /r/<room_id>/frames`).
    pub async fn send_envelope(
        &self,
        room_id: &CollabRoomId,
        delivery: &RelayEnvelopeDelivery,
    ) -> Result<(), CollabError> {
        let wire = delivery.envelope.to_wire_bytes()?;
        if wire.len() > MAX_SEALED_ENVELOPE_BYTES {
            return Err(CollabError::FrameTooLarge {
                actual_bytes: wire.len(),
                limit_bytes: MAX_SEALED_ENVELOPE_BYTES,
            });
        }
        let body = serde_json::to_vec(&RelayPostPayload {
            target_peer_id: delivery.target_peer_id,
            envelope_b64: STANDARD.encode(&wire),
        })
        .map_err(|err| CollabError::Protocol(format!("failed to encode relay payload: {err}")))?;
        let endpoint = self.room_endpoint(room_id, "frames", None)?;
        let response = self.execute_json_request("POST", endpoint, body).await?;
        ensure_http_success(response.status, "post relay envelope")
    }

    /// Poll up to [`MAX_RELAY_POLL_BATCH`] sealed envelopes from the relay starting after `cursor`.
    pub async fn poll_envelopes(
        &self,
        room_id: &CollabRoomId,
        after_cursor: u64,
        max_items: usize,
    ) -> Result<RelayPollBatch, CollabError> {
        let clamped_limit = max_items.clamp(1, MAX_RELAY_POLL_BATCH);
        let query = format!("after={after_cursor}&limit={clamped_limit}");
        let endpoint = self.room_endpoint(room_id, "frames", Some(&query))?;
        let response = self
            .execute_json_request("GET", endpoint, Vec::new())
            .await?;
        ensure_http_success(response.status, "poll relay envelopes")?;

        let parsed: RelayPollWireResponse =
            serde_json::from_slice(&response.body).map_err(|err| {
                CollabError::Protocol(format!("malformed relay poll response JSON: {err}"))
            })?;
        if parsed.envelopes_b64.len() > MAX_RELAY_POLL_BATCH {
            return Err(CollabError::CapacityExceeded(format!(
                "relay returned {} envelopes, exceeding batch limit of {MAX_RELAY_POLL_BATCH}",
                parsed.envelopes_b64.len()
            )));
        }

        let mut envelopes = Vec::with_capacity(parsed.envelopes_b64.len());
        for encoded in &parsed.envelopes_b64 {
            let max_b64 = MAX_SEALED_ENVELOPE_BYTES
                .saturating_mul(4)
                .saturating_div(3)
                .saturating_add(4);
            if encoded.len() > max_b64 {
                return Err(CollabError::FrameTooLarge {
                    actual_bytes: encoded.len(),
                    limit_bytes: max_b64,
                });
            }
            let raw = STANDARD.decode(encoded).map_err(|_| {
                CollabError::Protocol("invalid base64 envelope from relay".to_owned())
            })?;
            envelopes.push(SealedCollabEnvelope::from_wire_bytes(&raw)?);
        }

        Ok(RelayPollBatch {
            next_cursor: parsed.next_cursor,
            envelopes,
        })
    }

    fn room_endpoint(
        &self,
        room_id: &CollabRoomId,
        suffix: &str,
        query: Option<&str>,
    ) -> Result<Url, CollabError> {
        let base = self.http_base_url.as_str().trim_end_matches('/');
        let path_url = if suffix.is_empty() {
            format!("{base}/r/{room_id}")
        } else {
            format!("{base}/r/{room_id}/{suffix}")
        };
        let full = match query {
            Some(qs) => format!("{path_url}?{qs}"),
            None => path_url,
        };
        let parsed = Url::parse(&full)
            .map_err(|_| CollabError::InvalidLink("failed to compose relay room URL".to_owned()))?;
        self.ssrf_guard.validate_parsed_http_url(&parsed)?;
        Ok(parsed)
    }

    async fn execute_json_request(
        &self,
        method: &str,
        url: Url,
        body: Vec<u8>,
    ) -> Result<oms_contracts::HttpBrokerResponse, CollabError> {
        let mut headers = BTreeMap::new();
        headers.insert("accept".to_owned(), "application/json".to_owned());
        if !body.is_empty() {
            headers.insert("content-type".to_owned(), "application/json".to_owned());
        }
        let secret = self
            .config
            .relay_secret_handle
            .clone()
            .map(|handle| BrokerSecretInjection {
                secret_handle: handle,
                credential_header: "authorization".to_owned(),
                credential_prefix: Some("Bearer ".to_owned()),
                credential_scope: self.config.credential_scope.clone(),
            });

        self.ssrf_guard
            .execute_pinned_http(
                self.broker.as_ref(),
                PinnedHttpRequest {
                    method: method.to_owned(),
                    url,
                    headers,
                    body,
                    secret,
                    timeout_ms: self.config.timeout_ms,
                    max_response_bytes: MAX_RELAY_RESPONSE_BYTES,
                    epochs: self.config.epochs,
                },
            )
            .await
    }
}

fn normalize_relay_http_base(raw: &str, guard: &SsrfGuard) -> Result<Url, CollabError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CollabError::InvalidArgument(
            "relay_base_url must not be empty".to_owned(),
        ));
    }
    let converted = if let Some(rest) = trimmed.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("ws://") {
        format!("http://{rest}")
    } else {
        trimmed.to_owned()
    };
    let parsed = guard.validate_http_url_syntax(&converted)?;
    if parsed.query().is_some() {
        return Err(CollabError::InvalidArgument(
            "relay_base_url must not include query parameters".to_owned(),
        ));
    }
    Ok(parsed)
}

fn ensure_http_success(status: u16, action: &str) -> Result<(), CollabError> {
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(CollabError::transport_denied(format!(
            "relay rejected {action} with HTTP {status}"
        )))
    }
}
