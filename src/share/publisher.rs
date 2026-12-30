//! Zero-knowledge share link formatting and SSRF-pinned, brokered share uploading.
//!
//! - [`ShareLink`] stores the decryption [`ShareKey`] strictly in the URL `#fragment`;
//!   [`fmt::Debug`] is redacted and the key is **never** transmitted to any upload endpoint
//!   (`RFC-0001 R19`, `CS-54`).
//! - [`SharePublisher`] uploads sealed blobs exclusively through
//!   [`oms_sdk::HttpCredentialBroker::execute_http_pinned`] with
//!   [`oms_contracts::RedirectPolicy::DenyAll`] and pre-validated addresses from [`SsrfGuard`],
//!   supporting both the 1 MiB share relay and 5 MiB secret GitHub Gists (authenticated via opaque
//!   [`SecretHandleId`]).

use std::{collections::BTreeMap, fmt, sync::Arc};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use oms_contracts::{CredentialScope, SecretHandleId};
use oms_sdk::HttpCredentialBroker;
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use crate::{
    error::CollabError,
    share::{
        budget::{GIST_MAX_SEALED_BYTES, ShareBudget},
        cipher::ShareKey,
        packager::PackagedShare,
    },
    ssrf::{
        BrokerFencingEpochs, BrokerSecretInjection, DEFAULT_HTTP_TIMEOUT_MS, PinnedHttpRequest,
        SsrfGuard,
    },
};

/// Default public share viewer/upload base URL.
pub const DEFAULT_SHARE_URL: &str = "https://my.omp.sh/s";

/// Default GitHub Gists REST API endpoint.
pub const DEFAULT_GITHUB_GISTS_API_URL: &str = "https://api.github.com/gists";

/// Filename written inside encrypted secret GitHub Gists so the viewer identifies it.
pub const GIST_SHARE_FILENAME: &str = "session.ompshare.txt";

/// Hard response size ceiling for relay upload replies (`64 KiB`, `CS-37`).
pub const MAX_SHARE_PUBLISH_RESPONSE_BYTES: usize = 64 * 1024;

/// Bounded Gist-create response ceiling. GitHub-compatible servers may echo one base64 file
/// plus response metadata even when marking that file truncated.
pub const MAX_GIST_CREATE_RESPONSE_BYTES: usize =
    GIST_MAX_SEALED_BYTES.div_ceil(3) * 4 + 512 * 1024;

/// Zero-knowledge encrypted share link (`<viewer_base>/<share_id>#<base64url_key>`).
///
/// The decryption key resides **strictly** in the client-side `#fragment` and is redacted in
/// [`fmt::Debug`] (`CS-54`).
#[derive(Clone, PartialEq, Eq)]
pub struct ShareLink {
    viewer_base_url: Url,
    share_id: String,
    key: ShareKey,
}

impl fmt::Debug for ShareLink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ShareLink")
            .field("viewer_base_url", &self.viewer_base_url.as_str())
            .field("share_id", &self.share_id)
            .field("url", &self.redacted_url())
            .field("key", &self.key)
            .finish()
    }
}

impl ShareLink {
    /// Construct a validated [`ShareLink`], refusing userinfo, query strings, or fragments on
    /// `viewer_base_url` and rejecting malformed `share_id`s.
    pub fn new(viewer_base_url: Url, share_id: String, key: ShareKey) -> Result<Self, CollabError> {
        if viewer_base_url.scheme() != "https"
            && !(viewer_base_url.scheme() == "http" && is_explicit_loopback_url(&viewer_base_url))
        {
            return Err(CollabError::InvalidLink(
                "share viewer base URL must use HTTPS except for explicit loopback".to_owned(),
            ));
        }
        if !viewer_base_url.username().is_empty()
            || viewer_base_url.password().is_some()
            || viewer_base_url.query().is_some()
            || viewer_base_url.fragment().is_some()
        {
            return Err(CollabError::InvalidLink(
                "share viewer base URL must not carry userinfo, query, or fragment".to_owned(),
            ));
        }
        validate_share_id(&share_id)?;
        Ok(Self {
            viewer_base_url,
            share_id,
            key,
        })
    }

    /// Parse `<viewer_base>/<share_id>#<base64url_key>`, failing closed if the decryption key
    /// is missing from `#fragment` or placed in a query parameter.
    pub fn parse(raw: &str) -> Result<Self, CollabError> {
        let trimmed = raw.trim();
        let parsed = Url::parse(trimmed)
            .map_err(|_| CollabError::InvalidLink("malformed share link URL".to_owned()))?;
        if parsed.query().is_some() {
            return Err(CollabError::InvalidLink(
                "share link must not carry query parameters (key belongs strictly in #fragment)"
                    .to_owned(),
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(CollabError::InvalidLink(
                "share link must not carry embedded userinfo".to_owned(),
            ));
        }
        let fragment = parsed.fragment().ok_or_else(|| {
            CollabError::InvalidLink("share link is missing `#<key>` fragment".to_owned())
        })?;
        let key = ShareKey::from_base64url(fragment)?;

        let path = parsed.path().trim_end_matches('/');
        let (base_path, share_id) = path.rsplit_once('/').ok_or_else(|| {
            CollabError::InvalidLink("share link path is missing `/<share_id>`".to_owned())
        })?;
        validate_share_id(share_id)?;

        let mut base = parsed.clone();
        base.set_fragment(None);
        base.set_path(if base_path.is_empty() { "/" } else { base_path });
        Self::new(base, share_id.to_owned(), key)
    }

    /// Borrow the validated share or gist identifier.
    pub fn share_id(&self) -> &str {
        &self.share_id
    }

    /// Borrow the zero-knowledge decryption key.
    pub const fn key(&self) -> &ShareKey {
        &self.key
    }

    /// Viewer URL without the `#fragment` key (safe for server fetches; never contains key).
    pub fn server_url_without_fragment(&self) -> String {
        format!(
            "{}/{}",
            self.viewer_base_url.as_str().trim_end_matches('/'),
            self.share_id
        )
    }

    /// Redacted URL safe for logging and terminal banners (`<base>/<id>#[REDACTED]`).
    pub fn redacted_url(&self) -> String {
        format!("{}#[REDACTED]", self.server_url_without_fragment())
    }

    /// Full viewer URL with the base64url key strictly in `#fragment`, wrapped in [`Zeroizing`].
    pub fn url_with_fragment(&self) -> Zeroizing<String> {
        let key_b64 = self.key.to_base64url();
        Zeroizing::new(format!(
            "{}#{}",
            self.server_url_without_fragment(),
            key_b64.as_str()
        ))
    }
}

fn is_explicit_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    }
}

/// Destination backend selected for [`SharePublisher::publish`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SharePublishTarget {
    /// Upload directly to the share relay server (`1 MiB` hard cap).
    Relay,
    /// Upload directly to a secret GitHub Gist (`5 MiB` hard cap; requires `gist_secret_handle`).
    Gist,
}

impl SharePublishTarget {
    /// Hard sealed size budget associated with this upload backend.
    pub const fn budget(self) -> ShareBudget {
        match self {
            Self::Relay => ShareBudget::Relay1MiB,
            Self::Gist => ShareBudget::Gist5MiB,
        }
    }
}

/// Backend that ultimately accepted a published share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SharePublishMethod {
    Relay,
    Gist,
}

/// Outcome of [`SharePublisher::publish`].
#[derive(Clone)]
pub struct PublishedShare {
    /// Client-assembled share link carrying the decryption key strictly in `#fragment`.
    pub link: ShareLink,
    /// Backend that stored the encrypted blob.
    pub method: SharePublishMethod,
    /// Underlying GitHub Gist HTML URL when published via [`SharePublishMethod::Gist`].
    pub gist_url: Option<String>,
    /// Whether content was trimmed to fit the upload budget.
    pub truncated: bool,
    /// Exact byte length of the uploaded ciphertext blob.
    pub sealed_bytes: usize,
    /// Whether `oms-redaction-kernel` scrubbed secret material prior to encryption.
    pub redacted: bool,
}

impl fmt::Debug for PublishedShare {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PublishedShare")
            .field("link", &self.link)
            .field("method", &self.method)
            .field("gist_url", &self.gist_url)
            .field("truncated", &self.truncated)
            .field("sealed_bytes", &self.sealed_bytes)
            .field("redacted", &self.redacted)
            .finish()
    }
}

/// Configuration for [`SharePublisher`].
#[derive(Debug, Clone)]
pub struct SharePublisherConfig {
    /// Share relay/viewer base URL (defaults to [`DEFAULT_SHARE_URL`]).
    pub server_base_url: String,
    /// GitHub Gists API endpoint (defaults to [`DEFAULT_GITHUB_GISTS_API_URL`]).
    pub gist_api_url: String,
    /// Optional opaque [`SecretHandleId`] for relay authentication (`CS-54`).
    pub relay_secret_handle: Option<SecretHandleId>,
    /// Optional opaque [`SecretHandleId`] for GitHub Gist creation (`CS-54`).
    pub gist_secret_handle: Option<SecretHandleId>,
    /// Optional credential scope bound to credentialed uploads.
    pub credential_scope: Option<CredentialScope>,
    /// Per-request timeout in milliseconds (clamped to hard ceiling).
    pub timeout_ms: u64,
    /// Fencing epochs forwarded with every brokered HTTP request (`CS-27`).
    pub epochs: BrokerFencingEpochs,
}

impl Default for SharePublisherConfig {
    fn default() -> Self {
        Self {
            server_base_url: DEFAULT_SHARE_URL.to_owned(),
            gist_api_url: DEFAULT_GITHUB_GISTS_API_URL.to_owned(),
            relay_secret_handle: None,
            gist_secret_handle: None,
            credential_scope: None,
            timeout_ms: DEFAULT_HTTP_TIMEOUT_MS,
            epochs: BrokerFencingEpochs::default(),
        }
    }
}

impl SharePublisherConfig {
    /// Configure an explicit share server/viewer base URL.
    pub fn with_server_base_url(mut self, url: impl Into<String>) -> Self {
        self.server_base_url = url.into();
        self
    }

    /// Configure an explicit GitHub Gists API endpoint (useful for offline tests).
    pub fn with_gist_api_url(mut self, url: impl Into<String>) -> Self {
        self.gist_api_url = url.into();
        self
    }

    /// Attach an opaque relay [`SecretHandleId`].
    pub fn with_relay_secret_handle(mut self, handle: SecretHandleId) -> Self {
        self.relay_secret_handle = Some(handle);
        self
    }

    /// Attach an opaque GitHub Gist [`SecretHandleId`].
    pub fn with_gist_secret_handle(mut self, handle: SecretHandleId) -> Self {
        self.gist_secret_handle = Some(handle);
        self
    }

    /// Override fencing epochs.
    pub const fn with_epochs(mut self, epochs: BrokerFencingEpochs) -> Self {
        self.epochs = epochs;
        self
    }
}

#[derive(Debug, Deserialize)]
struct RelayUploadResponse {
    id: String,
}

#[derive(Debug, Serialize)]
struct GistFileContent {
    content: String,
}

#[derive(Debug, Serialize)]
struct CreateGistRequest {
    description: String,
    public: bool,
    files: BTreeMap<String, GistFileContent>,
}

#[derive(Debug, Deserialize)]
struct CreateGistResponse {
    id: String,
    #[serde(default)]
    html_url: Option<String>,
}

/// SSRF-pinned, brokered publisher for encrypted zero-knowledge session shares.
pub struct SharePublisher {
    broker: Arc<dyn HttpCredentialBroker>,
    ssrf_guard: SsrfGuard,
    server_base_url: Url,
    gist_api_url: Url,
    config: SharePublisherConfig,
}

impl fmt::Debug for SharePublisher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SharePublisher")
            .field("server_base_url", &self.server_base_url.as_str())
            .field("gist_api_url", &self.gist_api_url.as_str())
            .field(
                "has_relay_secret",
                &self.config.relay_secret_handle.is_some(),
            )
            .field("has_gist_secret", &self.config.gist_secret_handle.is_some())
            .finish_non_exhaustive()
    }
}

impl SharePublisher {
    /// Construct a [`SharePublisher`] validating configured endpoints against `ssrf_guard`.
    pub fn new(
        broker: Arc<dyn HttpCredentialBroker>,
        ssrf_guard: SsrfGuard,
        config: SharePublisherConfig,
    ) -> Result<Self, CollabError> {
        let server_base_url = ssrf_guard.validate_http_url_syntax(&config.server_base_url)?;
        if server_base_url.query().is_some() {
            return Err(CollabError::InvalidArgument(
                "share server_base_url must not carry query parameters".to_owned(),
            ));
        }
        let gist_api_url = ssrf_guard.validate_http_url_syntax(&config.gist_api_url)?;
        if gist_api_url.query().is_some() {
            return Err(CollabError::InvalidArgument(
                "share gist_api_url must not carry query parameters".to_owned(),
            ));
        }
        Ok(Self {
            broker,
            ssrf_guard,
            server_base_url,
            gist_api_url,
            config,
        })
    }

    /// Upload a [`PackagedShare`] to `target`, assembling [`ShareLink`] client-side so
    /// `packaged.key` NEVER touches any outbound HTTP request (`RFC-0001 R19`, `CS-54`).
    pub async fn publish(
        &self,
        packaged: PackagedShare,
        target: SharePublishTarget,
    ) -> Result<PublishedShare, CollabError> {
        let max_bytes = target.budget().max_sealed_bytes();
        if packaged.sealed_bytes.len() > max_bytes {
            return Err(CollabError::ShareBudgetExceeded {
                sealed_bytes: packaged.sealed_bytes.len(),
                budget_bytes: max_bytes,
            });
        }

        let sealed_len = packaged.sealed_bytes.len();
        match target {
            SharePublishTarget::Relay => {
                let share_id = self.upload_to_relay(packaged.sealed_bytes).await?;
                let link = ShareLink::new(self.server_base_url.clone(), share_id, packaged.key)?;
                Ok(PublishedShare {
                    link,
                    method: SharePublishMethod::Relay,
                    gist_url: None,
                    truncated: packaged.trim_report.truncated,
                    sealed_bytes: sealed_len,
                    redacted: packaged.redacted,
                })
            }
            SharePublishTarget::Gist => {
                let (gist_id, gist_url) = self.upload_to_gist(&packaged.sealed_bytes).await?;
                let link = ShareLink::new(self.server_base_url.clone(), gist_id, packaged.key)?;
                Ok(PublishedShare {
                    link,
                    method: SharePublishMethod::Gist,
                    gist_url,
                    truncated: packaged.trim_report.truncated,
                    sealed_bytes: sealed_len,
                    redacted: packaged.redacted,
                })
            }
        }
    }

    async fn upload_to_relay(&self, sealed_bytes: Vec<u8>) -> Result<String, CollabError> {
        let mut headers = BTreeMap::new();
        headers.insert(
            "content-type".to_owned(),
            "application/octet-stream".to_owned(),
        );
        headers.insert("accept".to_owned(), "application/json".to_owned());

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

        let response = self
            .ssrf_guard
            .execute_pinned_http(
                self.broker.as_ref(),
                PinnedHttpRequest {
                    method: "POST".to_owned(),
                    url: self.server_base_url.clone(),
                    headers,
                    body: sealed_bytes,
                    secret,
                    timeout_ms: self.config.timeout_ms,
                    max_response_bytes: MAX_SHARE_PUBLISH_RESPONSE_BYTES,
                    epochs: self.config.epochs,
                },
            )
            .await?;

        if !(200..300).contains(&response.status) {
            return Err(CollabError::transport_denied(format!(
                "share relay rejected upload with HTTP {}",
                response.status
            )));
        }

        let parsed: RelayUploadResponse =
            serde_json::from_slice(&response.body).map_err(|err| {
                CollabError::Protocol(format!("malformed share relay response JSON: {err}"))
            })?;
        validate_share_id(&parsed.id)?;
        Ok(parsed.id)
    }

    async fn upload_to_gist(
        &self,
        sealed_bytes: &[u8],
    ) -> Result<(String, Option<String>), CollabError> {
        let gist_handle = self.config.gist_secret_handle.clone().ok_or_else(|| {
            CollabError::PermissionDenied(
                "GitHub Gist upload requires a configured SecretHandleId".to_owned(),
            )
        })?;

        let mut files = BTreeMap::new();
        files.insert(
            GIST_SHARE_FILENAME.to_owned(),
            GistFileContent {
                content: STANDARD.encode(sealed_bytes),
            },
        );
        let payload = CreateGistRequest {
            description: "OMS encrypted session share".to_owned(),
            public: false,
            files,
        };
        let body = serde_json::to_vec(&payload).map_err(|err| {
            CollabError::Protocol(format!("serialize gist payload failed: {err}"))
        })?;

        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        headers.insert(
            "accept".to_owned(),
            "application/vnd.github+json".to_owned(),
        );
        headers.insert("user-agent".to_owned(), "oms-collab".to_owned());

        let response = self
            .ssrf_guard
            .execute_pinned_http(
                self.broker.as_ref(),
                PinnedHttpRequest {
                    method: "POST".to_owned(),
                    url: self.gist_api_url.clone(),
                    headers,
                    body,
                    secret: Some(BrokerSecretInjection {
                        secret_handle: gist_handle,
                        credential_header: "authorization".to_owned(),
                        credential_prefix: Some("Bearer ".to_owned()),
                        credential_scope: self.config.credential_scope.clone(),
                    }),
                    timeout_ms: self.config.timeout_ms,
                    max_response_bytes: MAX_GIST_CREATE_RESPONSE_BYTES,
                    epochs: self.config.epochs,
                },
            )
            .await?;

        if !(200..300).contains(&response.status) {
            return Err(CollabError::transport_denied(format!(
                "GitHub Gist API rejected upload with HTTP {}",
                response.status
            )));
        }

        let parsed: CreateGistResponse = serde_json::from_slice(&response.body).map_err(|err| {
            CollabError::Protocol(format!("malformed GitHub Gist response JSON: {err}"))
        })?;
        validate_gist_id(&parsed.id)?;
        Ok((parsed.id, parsed.html_url))
    }
}

fn validate_share_id(share_id: &str) -> Result<(), CollabError> {
    if share_id.len() < 10 || share_id.len() > 64 {
        return Err(CollabError::InvalidLink(
            "share id must be 10..=64 base64url characters".to_owned(),
        ));
    }
    if !share_id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(CollabError::InvalidLink(
            "share id contains forbidden characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_gist_id(gist_id: &str) -> Result<(), CollabError> {
    if gist_id.len() < 20 || gist_id.len() > 64 {
        return Err(CollabError::InvalidLink(
            "gist id must be 20..=64 lowercase hexadecimal characters".to_owned(),
        ));
    }
    if !gist_id
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(CollabError::InvalidLink(
            "gist id must contain only lowercase hexadecimal characters".to_owned(),
        ));
    }
    Ok(())
}
