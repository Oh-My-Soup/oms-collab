//! Strict URL, SSRF, and DNS-pinned brokered HTTP transport guard (`RFC-0001 R19/B5`).
//!
//! Enforces fail-closed outbound network hygiene for both [`crate::collab::CollabRelayClient`]
//! and [`crate::share::SharePublisher`]:
//! - HTTPS-only by default (plaintext HTTP requires explicit test opt-in).
//! - Embedded URL userinfo (`user:pass@host`) and URL `#fragment`s on server requests are
//!   unconditionally rejected so fragment decryption keys can never be sent over HTTP.
//! - Complete IPv4 and IPv6 classification blocking loopback, RFC 1918 private networks,
//!   link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`),
//!   multicast, unspecified, reserved/documentation ranges, and IPv4-mapped / IPv4-translated /
//!   IPv4-compatible / NAT64 / 6to4 / Teredo IPv6 bypass encodings.
//! - Pre-connect DNS validation through an injectable [`DnsResolver`] verifying **every**
//!   returned IP address, followed strictly by [`HttpCredentialBroker::execute_http_pinned`]
//!   with [`RedirectPolicy::DenyAll`] (never falling back to unpinned OS DNS).

use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{
    CapabilityEpoch, CredentialScope, HttpBrokerRequest, HttpBrokerResponse, LeaseEpoch,
    PolicyEpoch, RedirectPolicy, SecretHandleId,
};
use oms_sdk::HttpCredentialBroker;
use url::{Host, Url};

use crate::error::{CollabError, SsrfViolationKind};

/// Hard upper bound on DNS addresses accepted per lookup (`CS-37`).
pub const MAX_RESOLVED_ADDRS: usize = 32;

/// Default DNS lookup deadline (`CS-37`).
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(10);

/// Hard upper bound on DNS lookup deadline (`CS-37`).
pub const HARD_MAX_DNS_TIMEOUT: Duration = Duration::from_secs(30);

/// Default HTTP request deadline in milliseconds (`CS-37`).
pub const DEFAULT_HTTP_TIMEOUT_MS: u64 = 15_000;

/// Hard upper bound on HTTP request deadline in milliseconds (`CS-37`).
pub const HARD_MAX_HTTP_TIMEOUT_MS: u64 = 60_000;

/// SSRF validation policy.
///
/// [`SsrfPolicy::strict`] (the default) enforces HTTPS-only URLs and blocks loopback,
/// private, link-local, metadata, CGNAT, multicast, unspecified, reserved, and IPv4-mapped
/// IPv6 bypass addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsrfPolicy {
    allow_loopback_for_tests: bool,
    allow_insecure_http_for_tests: bool,
}

impl Default for SsrfPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl SsrfPolicy {
    /// Strict production policy: HTTPS-only, blocking all private, loopback, link-local,
    /// metadata, CGNAT, multicast, unspecified, reserved, and IPv6-mapped bypass addresses.
    pub const fn strict() -> Self {
        Self {
            allow_loopback_for_tests: false,
            allow_insecure_http_for_tests: false,
        }
    }

    /// Test-only opt-in permitting plaintext `http://` URLs. Never enabled by default.
    pub const fn with_insecure_http_for_tests(mut self, allowed: bool) -> Self {
        self.allow_insecure_http_for_tests = allowed;
        self
    }

    /// Test-only opt-in permitting direct loopback targets (`127.0.0.0/8`, `::1`, `localhost`)
    /// while still blocking RFC 1918, `169.254.0.0/16` metadata, CGNAT, and IPv4-mapped IPv6.
    pub const fn with_loopback_allowed_for_tests(mut self, allowed: bool) -> Self {
        self.allow_loopback_for_tests = allowed;
        self
    }

    /// Whether direct loopback addresses are allowed.
    pub const fn loopback_allowed_for_tests(&self) -> bool {
        self.allow_loopback_for_tests
    }

    /// Whether plaintext `http://` URLs are allowed.
    pub const fn allows_insecure_http_for_tests(&self) -> bool {
        self.allow_insecure_http_for_tests
    }
}

/// Async DNS resolver trait enabling 100% deterministic offline SSRF and DNS-pinning tests.
#[async_trait]
pub trait DnsResolver: Send + Sync + fmt::Debug {
    /// Resolve `host:port` into a bounded list of socket addresses.
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, CollabError>;
}

/// Production DNS resolver backed by [`tokio::net::lookup_host`] with a strict deadline (`CS-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokioDnsResolver {
    timeout: Duration,
}

impl Default for TokioDnsResolver {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_DNS_TIMEOUT,
        }
    }
}

impl TokioDnsResolver {
    /// Construct a resolver with a bounded timeout clamped to [`HARD_MAX_DNS_TIMEOUT`].
    pub fn with_timeout(timeout: Duration) -> Self {
        let clamped = if timeout.is_zero() {
            DEFAULT_DNS_TIMEOUT
        } else {
            timeout.min(HARD_MAX_DNS_TIMEOUT)
        };
        Self { timeout: clamped }
    }

    /// Active lookup deadline.
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }
}

#[async_trait]
impl DnsResolver for TokioDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, CollabError> {
        let iter = tokio::time::timeout(self.timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| {
                CollabError::TimedOut(format!(
                    "DNS resolution timed out for `{host}` after {}ms",
                    self.timeout.as_millis()
                ))
            })?
            .map_err(|error| {
                CollabError::ssrf(
                    SsrfViolationKind::DnsResolutionFailed,
                    format!("DNS resolution failed for `{host}`: {error}"),
                )
            })?;
        let addrs: Vec<SocketAddr> = iter.take(MAX_RESOLVED_ADDRS).collect();
        if addrs.is_empty() {
            return Err(CollabError::ssrf(
                SsrfViolationKind::DnsResolutionFailed,
                format!("DNS resolution returned no addresses for `{host}`"),
            ));
        }
        Ok(addrs)
    }
}

/// Deterministic in-memory DNS resolver for offline tests.
#[derive(Debug, Default, Clone)]
pub struct StaticDnsResolver {
    records: HashMap<String, Vec<IpAddr>>,
}

impl StaticDnsResolver {
    /// Create an empty static DNS table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Map a hostname (lowercased without trailing dot) to one or more IP addresses.
    pub fn with_record(mut self, host: impl AsRef<str>, addrs: Vec<IpAddr>) -> Self {
        self.records
            .insert(normalize_hostname(host.as_ref()), addrs);
        self
    }
}

#[async_trait]
impl DnsResolver for StaticDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, CollabError> {
        let key = normalize_hostname(host);
        let Some(ips) = self.records.get(&key) else {
            return Err(CollabError::ssrf(
                SsrfViolationKind::DnsResolutionFailed,
                format!("static DNS resolver has no record for `{host}`"),
            ));
        };
        let addrs: Vec<SocketAddr> = ips
            .iter()
            .take(MAX_RESOLVED_ADDRS)
            .map(|ip| SocketAddr::new(*ip, port))
            .collect();
        if addrs.is_empty() {
            return Err(CollabError::ssrf(
                SsrfViolationKind::DnsResolutionFailed,
                format!("static DNS record for `{host}` is empty"),
            ));
        }
        Ok(addrs)
    }
}

/// A validated endpoint with its pre-resolved, SSRF-verified socket addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedEndpoint {
    /// Validated target URL without userinfo or `#fragment`.
    pub url: Url,
    /// Normalized host name or IP literal.
    pub host: String,
    /// Effective TCP port.
    pub port: u16,
    /// Non-empty bounded list of validated socket addresses pinned for the broker.
    pub pinned_addrs: Vec<SocketAddr>,
}

/// Typed fencing epochs forwarded with every brokered HTTP request (`CS-27`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrokerFencingEpochs {
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

impl Default for BrokerFencingEpochs {
    fn default() -> Self {
        Self {
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        }
    }
}

/// Optional opaque credential injection metadata for a brokered request (`CS-54`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerSecretInjection {
    pub secret_handle: SecretHandleId,
    pub credential_header: String,
    pub credential_prefix: Option<String>,
    pub credential_scope: Option<CredentialScope>,
}

/// Structured parameters for an SSRF-validated, DNS-pinned brokered HTTP request.
#[derive(Debug, Clone)]
pub struct PinnedHttpRequest {
    pub method: String,
    pub url: Url,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub secret: Option<BrokerSecretInjection>,
    pub timeout_ms: u64,
    pub max_response_bytes: usize,
    pub epochs: BrokerFencingEpochs,
}

/// SSRF validation and DNS-pinning guard enforcing fail-closed transport security.
#[derive(Debug, Clone)]
pub struct SsrfGuard {
    policy: SsrfPolicy,
    resolver: Arc<dyn DnsResolver>,
}

impl Default for SsrfGuard {
    fn default() -> Self {
        Self::new(SsrfPolicy::strict())
    }
}

impl SsrfGuard {
    /// Create a guard with the production [`TokioDnsResolver`].
    pub fn new(policy: SsrfPolicy) -> Self {
        Self {
            policy,
            resolver: Arc::new(TokioDnsResolver::default()),
        }
    }

    /// Create a guard backed by an explicit [`DnsResolver`].
    pub fn with_resolver(policy: SsrfPolicy, resolver: Arc<dyn DnsResolver>) -> Self {
        Self { policy, resolver }
    }

    /// Borrow the active [`SsrfPolicy`].
    pub const fn policy(&self) -> &SsrfPolicy {
        &self.policy
    }

    /// Parse and validate a raw HTTP endpoint URL without performing DNS resolution.
    pub fn validate_http_url_syntax(&self, raw: &str) -> Result<Url, CollabError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CollabError::InvalidArgument(
                "URL must not be empty".to_owned(),
            ));
        }
        let parsed = Url::parse(trimmed)
            .map_err(|error| CollabError::InvalidArgument(format!("invalid URL: {error}")))?;
        self.validate_parsed_http_url(&parsed)?;
        Ok(parsed)
    }

    /// Validate an already-parsed HTTP endpoint URL (rejecting schemes, userinfo, `#fragment`,
    /// blocked hosts, and non-global IPs).
    pub fn validate_parsed_http_url(&self, url: &Url) -> Result<(), CollabError> {
        match url.scheme() {
            "https" => {}
            "http" if self.policy.allow_insecure_http_for_tests => {}
            "http" => {
                return Err(CollabError::ssrf(
                    SsrfViolationKind::DisallowedScheme,
                    "plaintext `http://` URLs are disabled by SSRF policy",
                ));
            }
            other => {
                return Err(CollabError::ssrf(
                    SsrfViolationKind::DisallowedScheme,
                    format!("URL scheme `{other}` is forbidden"),
                ));
            }
        }

        if !url.username().is_empty() || url.password().is_some() {
            return Err(CollabError::ssrf(
                SsrfViolationKind::EmbeddedUserinfo,
                "embedded URL userinfo (`user:pass@host`) is forbidden",
            ));
        }

        if url.fragment().is_some() {
            return Err(CollabError::ssrf(
                SsrfViolationKind::UnexpectedFragment,
                "URL fragment is forbidden on outbound server requests",
            ));
        }

        let Some(host) = url.host() else {
            return Err(CollabError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "URL is missing a host",
            ));
        };

        let Some(port) = url.port_or_known_default() else {
            return Err(CollabError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "URL is missing a valid port",
            ));
        };
        if port == 0 {
            return Err(CollabError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "URL port 0 is forbidden",
            ));
        }

        match host {
            Host::Ipv4(addr) => validate_ip(IpAddr::V4(addr), &self.policy),
            Host::Ipv6(addr) => validate_ip(IpAddr::V6(addr), &self.policy),
            Host::Domain(domain) => validate_hostname(domain, &self.policy),
        }
    }

    /// Validate a URL, resolve DNS if needed, and verify **every** returned IP address fail-closed.
    pub async fn validate_and_resolve(&self, url: &Url) -> Result<ValidatedEndpoint, CollabError> {
        self.validate_parsed_http_url(url)?;

        let port = url.port_or_known_default().ok_or_else(|| {
            CollabError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "URL is missing a valid port",
            )
        })?;
        let Some(host) = url.host() else {
            return Err(CollabError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "URL is missing a host",
            ));
        };

        match host {
            Host::Ipv4(addr) => {
                let ip = IpAddr::V4(addr);
                validate_ip(ip, &self.policy)?;
                Ok(ValidatedEndpoint {
                    url: url.clone(),
                    host: addr.to_string(),
                    port,
                    pinned_addrs: vec![SocketAddr::new(ip, port)],
                })
            }
            Host::Ipv6(addr) => {
                let ip = IpAddr::V6(addr);
                validate_ip(ip, &self.policy)?;
                Ok(ValidatedEndpoint {
                    url: url.clone(),
                    host: addr.to_string(),
                    port,
                    pinned_addrs: vec![SocketAddr::new(ip, port)],
                })
            }
            Host::Domain(domain) => {
                let resolved = self.resolve_and_validate_host(domain, port).await?;
                Ok(ValidatedEndpoint {
                    url: url.clone(),
                    host: normalize_hostname(domain),
                    port,
                    pinned_addrs: resolved,
                })
            }
        }
    }

    /// Resolve a domain name and validate every returned address and port against [`SsrfPolicy`].
    ///
    /// Even when [`SsrfPolicy::loopback_allowed_for_tests`] is enabled, non-loopback domains
    /// resolving to loopback (`127.0.0.0/8` or `::1`) are rejected fail-closed to prevent
    /// DNS-rebinding into localhost.
    pub async fn resolve_and_validate_host(
        &self,
        domain: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, CollabError> {
        validate_hostname(domain, &self.policy)?;
        let addrs = self.resolver.resolve(domain, port).await?;
        if addrs.is_empty() {
            return Err(CollabError::ssrf(
                SsrfViolationKind::DnsResolutionFailed,
                format!("DNS resolution returned zero addresses for `{domain}`"),
            ));
        }
        let normalized = normalize_hostname(domain);
        let ip_policy = if self.policy.allow_loopback_for_tests && normalized != "localhost" {
            SsrfPolicy {
                allow_loopback_for_tests: false,
                ..self.policy.clone()
            }
        } else {
            self.policy.clone()
        };
        let bounded: Vec<SocketAddr> = addrs.into_iter().take(MAX_RESOLVED_ADDRS).collect();
        for addr in &bounded {
            if addr.port() != port {
                return Err(CollabError::ssrf(
                    SsrfViolationKind::InvalidAuthority,
                    format!(
                        "DNS resolver returned mismatched port {} for `{domain}` (expected {port})",
                        addr.port()
                    ),
                ));
            }
            validate_ip(addr.ip(), &ip_policy)?;
        }
        Ok(bounded)
    }

    /// Execute an HTTP request strictly through [`HttpCredentialBroker::execute_http_pinned`]
    /// with [`RedirectPolicy::DenyAll`] and pre-validated pinned socket addresses.
    ///
    /// Fails closed if DNS resolution fails, any resolved IP violates SSRF policy, the broker
    /// does not support `execute_http_pinned`, or the response exceeds `max_response_bytes`.
    pub async fn execute_pinned_http(
        &self,
        broker: &dyn HttpCredentialBroker,
        request: PinnedHttpRequest,
    ) -> Result<HttpBrokerResponse, CollabError> {
        let timeout_ms = request.timeout_ms.clamp(1, HARD_MAX_HTTP_TIMEOUT_MS);
        let deadline = Duration::from_millis(timeout_ms);

        let validated = tokio::time::timeout(deadline, self.validate_and_resolve(&request.url))
            .await
            .map_err(|_| {
                CollabError::TimedOut(format!("DNS resolution timed out after {timeout_ms}ms"))
            })??;

        if validated.pinned_addrs.is_empty() {
            return Err(CollabError::ssrf(
                SsrfViolationKind::DnsResolutionFailed,
                format!("no pinned addresses produced for `{}`", validated.host),
            ));
        }

        // Refuse caller-injected raw authorization headers when a secret handle is used, or
        // in general prevent leaking credentials outside the broker boundary (CS-54).
        for header_name in request.headers.keys() {
            if header_name.eq_ignore_ascii_case("authorization")
                || header_name.eq_ignore_ascii_case("proxy-authorization")
            {
                return Err(CollabError::InvalidArgument(
                    "raw Authorization header forbidden; inject credentials via SecretHandleId"
                        .to_owned(),
                ));
            }
        }

        let (secret_handle, credential_header, credential_prefix, credential_scope) =
            match request.secret {
                Some(injection) => (
                    Some(injection.secret_handle),
                    Some(injection.credential_header),
                    injection.credential_prefix,
                    injection.credential_scope,
                ),
                None => (None, None, None, None),
            };

        let broker_req = HttpBrokerRequest {
            method: request.method,
            url: validated.url.to_string(),
            headers: request.headers,
            body: request.body,
            secret_handle,
            credential_header,
            credential_prefix,
            credential_scope,
            redirect_policy: RedirectPolicy::DenyAll,
            timeout_ms,
            lease_epoch: request.epochs.lease_epoch,
            policy_epoch: request.epochs.policy_epoch,
            capability_epoch: request.epochs.capability_epoch,
        };

        let response = tokio::time::timeout(
            deadline,
            broker.execute_http_pinned(broker_req, &validated.pinned_addrs),
        )
        .await
        .map_err(|_| {
            CollabError::TimedOut(format!(
                "brokered HTTP request timed out after {timeout_ms}ms"
            ))
        })?
        .map_err(|err| CollabError::transport_denied(err.to_string()))?;

        if response.redirect_count > 0 {
            return Err(CollabError::transport_denied(
                "unexpected HTTP redirect observed under RedirectPolicy::DenyAll",
            ));
        }

        if response.body.len() > request.max_response_bytes {
            return Err(CollabError::FrameTooLarge {
                actual_bytes: response.body.len(),
                limit_bytes: request.max_response_bytes,
            });
        }

        Ok(response)
    }
}

fn normalize_hostname(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Validate a DNS hostname before resolution.
pub fn validate_hostname(domain: &str, policy: &SsrfPolicy) -> Result<(), CollabError> {
    let normalized = normalize_hostname(domain);
    if normalized.is_empty() {
        return Err(CollabError::ssrf(
            SsrfViolationKind::InvalidAuthority,
            "hostname must not be empty",
        ));
    }
    if normalized
        .bytes()
        .any(|byte| byte <= 0x20 || byte == 0x7f || matches!(byte, b'/' | b'\\' | b'@' | b':'))
    {
        return Err(CollabError::ssrf(
            SsrfViolationKind::InvalidAuthority,
            format!("hostname `{normalized}` contains forbidden characters"),
        ));
    }

    if let Ok(ip) = normalized.parse::<IpAddr>() {
        return validate_ip(ip, policy);
    }

    if normalized == "localhost" || normalized.ends_with(".localhost") {
        if policy.allow_loopback_for_tests && normalized == "localhost" {
            return Ok(());
        }
        return Err(CollabError::ssrf(
            SsrfViolationKind::BlockedHostname,
            format!("loopback hostname `{normalized}` is blocked"),
        ));
    }

    if matches!(
        normalized.as_str(),
        "localhost.localdomain"
            | "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.internal"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) || normalized.strip_suffix(".internal").is_some()
        || normalized.strip_suffix(".local").is_some()
        || normalized.strip_suffix(".localhost.localdomain").is_some()
    {
        return Err(CollabError::ssrf(
            SsrfViolationKind::BlockedHostname,
            format!("internal or metadata hostname `{normalized}` is blocked"),
        ));
    }

    Ok(())
}

/// Validate an [`IpAddr`] against [`SsrfPolicy`], blocking all non-global, private, loopback,
/// link-local/metadata, CGNAT, multicast, unspecified, reserved, and IPv4-mapped IPv6 bypass IPs.
pub fn validate_ip(ip: IpAddr, policy: &SsrfPolicy) -> Result<(), CollabError> {
    match ip {
        IpAddr::V4(v4) => validate_ipv4(v4, policy.allow_loopback_for_tests),
        IpAddr::V6(v6) => validate_ipv6(v6, policy.allow_loopback_for_tests),
    }
}

fn validate_ipv4(addr: Ipv4Addr, allow_loopback: bool) -> Result<(), CollabError> {
    let [oct0, oct1, oct2, _oct3] = addr.octets();

    if oct0 == 0 {
        return Err(CollabError::ssrf(
            SsrfViolationKind::UnspecifiedAddress,
            format!("unspecified IPv4 address `{addr}` is blocked"),
        ));
    }
    if addr.is_loopback() {
        if allow_loopback {
            return Ok(());
        }
        return Err(CollabError::ssrf(
            SsrfViolationKind::LoopbackAddress,
            format!("loopback IPv4 address `{addr}` is blocked"),
        ));
    }
    if addr.is_private() {
        return Err(CollabError::ssrf(
            SsrfViolationKind::PrivateAddress,
            format!("RFC 1918 private IPv4 address `{addr}` is blocked"),
        ));
    }
    if addr.is_link_local() {
        return Err(CollabError::ssrf(
            SsrfViolationKind::LinkLocalOrMetadata,
            format!("link-local / metadata IPv4 address `{addr}` is blocked"),
        ));
    }
    if oct0 == 100 && (oct1 & 0b1100_0000) == 64 {
        return Err(CollabError::ssrf(
            SsrfViolationKind::CgnatAddress,
            format!("CGNAT IPv4 address `{addr}` (100.64.0.0/10) is blocked"),
        ));
    }
    if addr.is_multicast() {
        return Err(CollabError::ssrf(
            SsrfViolationKind::MulticastAddress,
            format!("multicast IPv4 address `{addr}` is blocked"),
        ));
    }

    let is_ietf_protocol = oct0 == 192 && oct1 == 0 && oct2 == 0;
    let is_benchmarking = oct0 == 198 && (oct1 == 18 || oct1 == 19);
    let is_future_reserved = oct0 >= 240;
    if addr.is_broadcast()
        || addr.is_documentation()
        || is_ietf_protocol
        || is_benchmarking
        || is_future_reserved
    {
        return Err(CollabError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("reserved or non-global IPv4 address `{addr}` is blocked"),
        ));
    }
    Ok(())
}

fn ipv4_from_two_segments(high: u16, low: u16) -> Ipv4Addr {
    let [b0, b1] = high.to_be_bytes();
    let [b2, b3] = low.to_be_bytes();
    Ipv4Addr::new(b0, b1, b2, b3)
}

fn validate_ipv6(addr: Ipv6Addr, allow_loopback: bool) -> Result<(), CollabError> {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = addr.segments();

    if addr.is_unspecified() {
        return Err(CollabError::ssrf(
            SsrfViolationKind::UnspecifiedAddress,
            "unspecified IPv6 address `::` is blocked",
        ));
    }
    if addr.is_loopback() {
        if allow_loopback {
            return Ok(());
        }
        return Err(CollabError::ssrf(
            SsrfViolationKind::LoopbackAddress,
            "loopback IPv6 address `::1` is blocked",
        ));
    }

    // IPv4-mapped IPv6 (`::ffff:0:0/96`): never permit loopback bypass via mapped IPv6.
    if let Some(mapped) = addr.to_ipv4_mapped() {
        if let Err(inner) = validate_ipv4(mapped, false) {
            return Err(CollabError::ssrf(
                SsrfViolationKind::Ipv4MappedIpv6Bypass,
                format!("IPv4-mapped IPv6 `{addr}` wraps blocked IPv4 `{mapped}`: {inner}"),
            ));
        }
    }

    // IPv4-translated (`::ffff:0:0:0/96`) and deprecated IPv4-compatible (`::a.b.c.d`).
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s5 == 0 && (s4 == 0 || s4 == 0xffff) {
        let embedded = ipv4_from_two_segments(s6, s7);
        return Err(CollabError::ssrf(
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
            format!("IPv4-embedded IPv6 address `{addr}` (`{embedded}`) is blocked"),
        ));
    }

    // NAT64 (`64:ff9b::/96` and local-use `64:ff9b:1::/48`).
    if s0 == 0x0064 && s1 == 0xff9b {
        let embedded = ipv4_from_two_segments(s6, s7);
        if s2 == 1 || validate_ipv4(embedded, false).is_err() {
            return Err(CollabError::ssrf(
                SsrfViolationKind::Ipv4MappedIpv6Bypass,
                format!("NAT64 IPv6 address `{addr}` targeting `{embedded}` is blocked"),
            ));
        }
    }

    // 6to4 (`2002::/16`).
    if s0 == 0x2002 {
        let embedded = ipv4_from_two_segments(s1, s2);
        if validate_ipv4(embedded, false).is_err() {
            return Err(CollabError::ssrf(
                SsrfViolationKind::Ipv4MappedIpv6Bypass,
                format!("6to4 IPv6 address `{addr}` embeds blocked IPv4 `{embedded}`"),
            ));
        }
    }

    // Teredo (`2001:0000::/32`).
    if s0 == 0x2001 && s1 == 0x0000 {
        let embedded = ipv4_from_two_segments(!s6, !s7);
        if validate_ipv4(embedded, false).is_err() {
            return Err(CollabError::ssrf(
                SsrfViolationKind::Ipv4MappedIpv6Bypass,
                format!("Teredo IPv6 address `{addr}` embeds blocked IPv4 `{embedded}`"),
            ));
        }
    }

    if addr.is_multicast() {
        return Err(CollabError::ssrf(
            SsrfViolationKind::MulticastAddress,
            format!("multicast IPv6 address `{addr}` is blocked"),
        ));
    }
    if (s0 & 0xfe00) == 0xfc00 {
        return Err(CollabError::ssrf(
            SsrfViolationKind::PrivateAddress,
            format!("unique-local IPv6 address `{addr}` (fc00::/7) is blocked"),
        ));
    }
    if (s0 & 0xffc0) == 0xfe80 {
        return Err(CollabError::ssrf(
            SsrfViolationKind::LinkLocalOrMetadata,
            format!("link-local IPv6 address `{addr}` (fe80::/10) is blocked"),
        ));
    }
    if (s0 & 0xffc0) == 0xfec0 {
        return Err(CollabError::ssrf(
            SsrfViolationKind::PrivateAddress,
            format!("site-local IPv6 address `{addr}` (fec0::/10) is blocked"),
        ));
    }
    // Fail closed on documentation (`2001:db8::/32`) and anything outside `2000::/3`.
    if (s0 == 0x2001 && s1 == 0x0db8) || (s0 & 0xe000) != 0x2000 {
        return Err(CollabError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("non-global or documentation IPv6 address `{addr}` is blocked"),
        ));
    }
    Ok(())
}
