//! SSRF-pinned, brokered HTTP client for collaborative session relay framing.
//!
//! [`CollabRelayClient`] routes **every** relay request exclusively through
//! [`oms_sdk::HttpCredentialBroker::execute_http_pinned`] with
//! [`oms_contracts::RedirectPolicy::DenyAll`] and pre-validated socket addresses from
//! [`SsrfGuard`] (`RFC-0001 R19/B5`).
//!
//! Delivery targets explicitly distinguish [`RelayDeliveryTarget::Host`] (host-only unicast),
//! [`RelayDeliveryTarget::Peer`] (single-guest unicast), and [`RelayDeliveryTarget::Broadcast`]
//! (host broadcast to all guests), preventing guest `Hello` frames carrying `write_token` from
//! ever colliding with broadcast routing.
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
    collab::{
        crypto::{CollabRoomId, MAX_SEALED_ENVELOPE_BYTES, SealedCollabEnvelope},
        protocol::HOST_PEER_ID,
    },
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

/// Explicit routing target for an outbound sealed relay envelope.
///
/// Strictly separates host-only unicast ([`Self::Host`]), single-guest unicast ([`Self::Peer`]),
/// and host->guest broadcast ([`Self::Broadcast`]) so guest `Hello` frames can never collide
/// with room-wide broadcasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RelayDeliveryTarget {
    /// Deliver exclusively to the authoritative room host (never fanned out to guests).
    Host,
    /// Deliver exclusively to one specific guest peer (`peer_id >= 1`).
    Peer { peer_id: u32 },
    /// Broadcast from the authoritative host to all connected guest peers.
    Broadcast,
}

impl RelayDeliveryTarget {
    /// Construct a validated guest unicast target, rejecting reserved `HOST_PEER_ID (0)`.
    pub fn peer(peer_id: u32) -> Result<Self, CollabError> {
        if peer_id == HOST_PEER_ID {
            return Err(CollabError::InvalidArgument(
                "RelayDeliveryTarget::Peer requires peer_id >= 1; use RelayDeliveryTarget::Host for host unicast".to_owned(),
            ));
        }
        Ok(Self::Peer { peer_id })
    }

    /// Validate invariants on an existing target before relay transmission.
    pub fn validate(self) -> Result<(), CollabError> {
        if matches!(self, Self::Peer { peer_id } if peer_id == HOST_PEER_ID) {
            return Err(CollabError::InvalidArgument(
                "RelayDeliveryTarget::Peer cannot target reserved host peer id 0".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Recipient identity supplied when polling inbound envelopes from the relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RelayRecipient {
    /// Authoritative room host: receives strictly [`RelayDeliveryTarget::Host`] envelopes.
    Host,
    /// Specific guest peer (`peer_id >= 1`): receives [`RelayDeliveryTarget::Broadcast`] and
    /// [`RelayDeliveryTarget::Peer { peer_id }`] envelopes only (never host-unicast frames).
    Peer { peer_id: u32 },
}

impl RelayRecipient {
    /// Construct a validated guest recipient (`peer_id >= 1`).
    pub fn peer(peer_id: u32) -> Result<Self, CollabError> {
        if peer_id == HOST_PEER_ID {
            return Err(CollabError::InvalidArgument(
                "RelayRecipient::Peer requires peer_id >= 1; use RelayRecipient::Host".to_owned(),
            ));
        }
        Ok(Self::Peer { peer_id })
    }

    /// Whether a relay frame addressed to `target` may be delivered to this recipient.
    pub const fn accepts(self, target: RelayDeliveryTarget) -> bool {
        match (self, target) {
            (Self::Host, RelayDeliveryTarget::Host)
            | (Self::Peer { .. }, RelayDeliveryTarget::Broadcast) => true,
            (
                Self::Peer {
                    peer_id: recipient_peer,
                },
                RelayDeliveryTarget::Peer { peer_id },
            ) => recipient_peer == peer_id,
            (Self::Host, RelayDeliveryTarget::Broadcast | RelayDeliveryTarget::Peer { .. })
            | (Self::Peer { .. }, RelayDeliveryTarget::Host) => false,
        }
    }

    fn query_value(self) -> Result<String, CollabError> {
        match self {
            Self::Host => Ok("host".to_owned()),
            Self::Peer { peer_id } => {
                if peer_id == HOST_PEER_ID {
                    return Err(CollabError::InvalidArgument(
                        "RelayRecipient::Peer requires peer_id >= 1".to_owned(),
                    ));
                }
                Ok(format!("peer:{peer_id}"))
            }
        }
    }
}

/// Outbound sealed envelope posted to the relay with an explicit [`RelayDeliveryTarget`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayEnvelopeDelivery {
    /// Explicit routing target (`Host`, `Peer { peer_id }`, or `Broadcast`).
    pub target: RelayDeliveryTarget,
    /// Encrypted and signed envelope.
    pub envelope: SealedCollabEnvelope,
}

impl RelayEnvelopeDelivery {
    /// Build a host-only unicast delivery.
    pub const fn to_host(envelope: SealedCollabEnvelope) -> Self {
        Self {
            target: RelayDeliveryTarget::Host,
            envelope,
        }
    }

    /// Build a guest-only unicast delivery (`peer_id >= 1`).
    pub fn to_peer(peer_id: u32, envelope: SealedCollabEnvelope) -> Result<Self, CollabError> {
        Ok(Self {
            target: RelayDeliveryTarget::peer(peer_id)?,
            envelope,
        })
    }

    /// Build a host->guests broadcast delivery.
    pub const fn broadcast(envelope: SealedCollabEnvelope) -> Self {
        Self {
            target: RelayDeliveryTarget::Broadcast,
            envelope,
        }
    }
}

/// Batch of inbound sealed envelopes polled from the relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPollBatch {
    /// Monotonic cursor to supply on the subsequent poll call.
    pub next_cursor: u64,
    /// Validated sealed envelopes ready for signature verification, decryption, and anti-replay.
    pub envelopes: Vec<SealedCollabEnvelope>,
}

#[derive(Debug, Serialize)]
struct RelayPostPayload {
    target: RelayDeliveryTarget,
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
        delivery.target.validate()?;
        let wire = delivery.envelope.to_wire_bytes()?;
        if wire.len() > MAX_SEALED_ENVELOPE_BYTES {
            return Err(CollabError::FrameTooLarge {
                actual_bytes: wire.len(),
                limit_bytes: MAX_SEALED_ENVELOPE_BYTES,
            });
        }
        let body = serde_json::to_vec(&RelayPostPayload {
            target: delivery.target,
            envelope_b64: STANDARD.encode(&wire),
        })
        .map_err(|err| CollabError::Protocol(format!("failed to encode relay payload: {err}")))?;
        let endpoint = self.room_endpoint(room_id, "frames", None)?;
        let response = self.execute_json_request("POST", endpoint, body).await?;
        ensure_http_success(response.status, "post relay envelope")
    }

    /// Poll up to [`MAX_RELAY_POLL_BATCH`] sealed envelopes addressed to `recipient` starting
    /// after `after_cursor`.
    pub async fn poll_envelopes_for_recipient(
        &self,
        room_id: &CollabRoomId,
        recipient: RelayRecipient,
        after_cursor: u64,
        max_items: usize,
    ) -> Result<RelayPollBatch, CollabError> {
        let clamped_limit = max_items.clamp(1, MAX_RELAY_POLL_BATCH);
        let recipient_param = recipient.query_value()?;
        let query =
            format!("recipient={recipient_param}&after={after_cursor}&limit={clamped_limit}");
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

    /// Poll inbound host-unicast envelopes from the relay for the authoritative room host.
    pub async fn poll_envelopes_for_host(
        &self,
        room_id: &CollabRoomId,
        after_cursor: u64,
        max_items: usize,
    ) -> Result<RelayPollBatch, CollabError> {
        self.poll_envelopes_for_recipient(room_id, RelayRecipient::Host, after_cursor, max_items)
            .await
    }

    /// Poll inbound broadcast and peer-unicast envelopes from the relay for guest `peer_id`.
    pub async fn poll_envelopes_for_peer(
        &self,
        room_id: &CollabRoomId,
        peer_id: u32,
        after_cursor: u64,
        max_items: usize,
    ) -> Result<RelayPollBatch, CollabError> {
        let recipient = RelayRecipient::peer(peer_id)?;
        self.poll_envelopes_for_recipient(room_id, recipient, after_cursor, max_items)
            .await
    }

    /// Convenience alias for polling host-addressed envelopes starting after `after_cursor`.
    pub async fn poll_envelopes(
        &self,
        room_id: &CollabRoomId,
        after_cursor: u64,
        max_items: usize,
    ) -> Result<RelayPollBatch, CollabError> {
        self.poll_envelopes_for_host(room_id, after_cursor, max_items)
            .await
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
