//! Typed error surface and credential-scrubbing diagnostics for `oms-collab`.
//!
//! Every public error variant is a typed `thiserror` enum (`CS-32`). Diagnostic
//! text embedded in error messages is scrubbed before storage so URL `#fragment`
//! keys, authorization tokens, and embedded credentials never leak into logs or
//! operator-facing errors (`CS-54`, `CS-55`).

use thiserror::Error;

/// Maximum UTF-8 byte length kept for error diagnostic messages (`CS-37`).
pub const MAX_ERROR_DIAGNOSTIC_BYTES: usize = 512;

/// Placeholder substituted when scrubbing secret fragments or tokens from diagnostics.
pub const SCRUBBED_PLACEHOLDER: &str = "[REDACTED]";

/// Specific category of SSRF or URL safety violation enforced fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SsrfViolationKind {
    /// Scheme is not permitted by policy (e.g. `file://`, `ftp://`, or plaintext `http://`).
    DisallowedScheme,
    /// URL carried embedded `user:pass@` credentials.
    EmbeddedUserinfo,
    /// URL carried a `#fragment` on an outbound server request where secrets must not travel.
    UnexpectedFragment,
    /// URL authority (host or port) was missing, invalid, or port 0.
    InvalidAuthority,
    /// Hostname matched a blocked local, internal, or cloud metadata name.
    BlockedHostname,
    /// IP address was unspecified (`0.0.0.0/8` or `::`).
    UnspecifiedAddress,
    /// IP address was loopback (`127.0.0.0/8` or `::1`).
    LoopbackAddress,
    /// IP address was private / unique-local / site-local.
    PrivateAddress,
    /// IP address was link-local or cloud metadata (`169.254.0.0/16` or `fe80::/10`).
    LinkLocalOrMetadata,
    /// IP address was RFC 6598 CGNAT (`100.64.0.0/10`).
    CgnatAddress,
    /// IP address was multicast (`224.0.0.0/4` or `ff00::/8`).
    MulticastAddress,
    /// IP address was reserved, documentation, benchmarking, or non-global.
    ReservedAddress,
    /// IPv6 address embedded or translated a blocked IPv4 address (mapped/NAT64/6to4/Teredo).
    Ipv4MappedIpv6Bypass,
    /// DNS lookup failed or returned zero addresses.
    DnsResolutionFailed,
}

/// Typed error enum returned across `oms-collab` APIs.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CollabError {
    /// Caller supplied an invalid argument, malformed identifier, or out-of-range limit.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// Cryptographic key generation, encryption, decryption, or tag verification failed.
    #[error("cryptographic operation failed: {0}")]
    CryptoFailed(String),

    /// Envelope sequence number was replayed or out of monotonic order for a sender.
    #[error(
        "replayed or out-of-order frame from peer {sender_peer_id}: seq {seq} <= highest seen {highest_seen}"
    )]
    ReplayDetected {
        sender_peer_id: u32,
        seq: u64,
        highest_seen: u64,
    },

    /// Outbound monotonic sequence counter reached `u64::MAX` (`CS-36`).
    #[error("outbound sequence counter exhausted")]
    SequenceExhausted,

    /// Mandatory pre-egress `oms-redaction-kernel` pass failed.
    #[error("redaction failed: {0}")]
    RedactionFailed(String),

    /// Remote guest attempted to forge, proxy, or resolve a host-only approval (`RFC-0001 R16`).
    #[error("approval isolation violation: {0}")]
    ApprovalIsolationViolation(String),

    /// Peer lacked permission for the requested action (e.g. `ViewOnly` guest sending a command).
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    /// A bounded participant table, frame queue, or pending request map reached its cap (`CS-37`).
    #[error("capacity exceeded: {0}")]
    CapacityExceeded(String),

    /// A wire frame or message exceeded its hard byte limit (`CS-37`).
    #[error("frame size {actual_bytes} bytes exceeds hard limit of {limit_bytes} bytes")]
    FrameTooLarge {
        actual_bytes: usize,
        limit_bytes: usize,
    },

    /// A sealed share snapshot still exceeded the selected budget after trimming.
    #[error("sealed share size {sealed_bytes} bytes exceeds budget of {budget_bytes} bytes")]
    ShareBudgetExceeded {
        sealed_bytes: usize,
        budget_bytes: usize,
    },

    /// Gzip decompression exceeded the hard expansion bound (`CS-37`).
    #[error("decompressed payload exceeded hard limit of {max_bytes} bytes")]
    DecompressionLimitExceeded { max_bytes: usize },

    /// Outbound URL or resolved socket address violated SSRF / DNS-pinning policy.
    #[error("SSRF policy blocked request ({kind:?}): {detail}")]
    SsrfBlocked {
        kind: SsrfViolationKind,
        detail: String,
    },

    /// Brokered HTTP transport denied or failed the request (including unpinned brokers).
    #[error("transport denied: {0}")]
    TransportDenied(String),

    /// A network or DNS operation exceeded its configured deadline (`CS-37`).
    #[error("operation timed out: {0}")]
    TimedOut(String),

    /// A collab or share link was syntactically invalid or carried malformed key material.
    #[error("invalid link: {0}")]
    InvalidLink(String),

    /// A transcript file changed, shrank, or lost its line boundary underneath a cursor.
    #[error("transcript changed: {0}")]
    TranscriptChanged(String),

    /// Text exceeded ISO/IEC 18004 QR capacity at the requested error-correction level.
    #[error("QR payload of {bytes} bytes exceeds maximum capacity of {max_bytes} bytes")]
    QrInputTooLarge { bytes: usize, max_bytes: usize },

    /// Confined filesystem or private-file persistence operation failed.
    #[error("storage error: {0}")]
    Storage(String),

    /// Wire framing, protocol version, or serialization contract was violated.
    #[error("protocol error: {0}")]
    Protocol(String),
}

impl CollabError {
    /// Construct a sanitized [`CollabError::SsrfBlocked`].
    pub fn ssrf(kind: SsrfViolationKind, detail: impl AsRef<str>) -> Self {
        Self::SsrfBlocked {
            kind,
            detail: scrub_diagnostic_text(detail.as_ref()),
        }
    }

    /// Construct a sanitized [`CollabError::TransportDenied`].
    pub fn transport_denied(detail: impl AsRef<str>) -> Self {
        Self::TransportDenied(scrub_diagnostic_text(detail.as_ref()))
    }

    /// Construct a sanitized [`CollabError::Storage`].
    pub fn storage(detail: impl AsRef<str>) -> Self {
        Self::Storage(scrub_diagnostic_text(detail.as_ref()))
    }
}

/// Scrub URL fragments, embedded userinfo, bearer headers, and known key prefixes from
/// diagnostic text, truncating safely at a UTF-8 character boundary (`CS-54`, `CS-55`).
pub fn scrub_diagnostic_text(raw: &str) -> String {
    let mut sanitized = String::with_capacity(raw.len().min(MAX_ERROR_DIAGNOSTIC_BYTES));
    let mut remaining = raw;

    while !remaining.is_empty() {
        if let Some(parsed) = crate::redaction::parse_url_token(remaining.as_bytes(), 0) {
            let token = remaining.get(..parsed.len).unwrap_or("");
            let mut cursor = 0;
            if let Some(userinfo) = parsed.userinfo {
                sanitized.push_str(token.get(cursor..userinfo.start).unwrap_or(""));
                sanitized.push_str(SCRUBBED_PLACEHOLDER);
                cursor = userinfo.end;
            }
            if let Some(fragment) = parsed.fragment {
                sanitized.push_str(token.get(cursor..fragment.start).unwrap_or(""));
                sanitized.push_str(SCRUBBED_PLACEHOLDER);
                cursor = fragment.end;
            }
            sanitized.push_str(token.get(cursor..).unwrap_or(""));
            remaining = remaining.get(parsed.len..).unwrap_or("");
            continue;
        }

        if let Some(rest) = remaining.strip_prefix('#') {
            sanitized.push('#');
            let frag_len = rest
                .bytes()
                .take_while(|byte| {
                    !byte.is_ascii_whitespace() && !matches!(byte, b'"' | b'\'' | b')' | b'>')
                })
                .count();
            if frag_len > 0 {
                sanitized.push_str(SCRUBBED_PLACEHOLDER);
                remaining = rest.get(frag_len..).unwrap_or("");
                continue;
            }
            remaining = rest;
            continue;
        }

        if let Some((prefix_len, after_prefix)) = match_secret_header_prefix(remaining) {
            sanitized.push_str(remaining.get(..prefix_len).unwrap_or(""));
            let token_len = after_prefix
                .bytes()
                .take_while(|byte| {
                    !byte.is_ascii_whitespace()
                        && !matches!(byte, b'"' | b'\'' | b',' | b';' | b')')
                })
                .count();
            if token_len > 0 {
                sanitized.push_str(SCRUBBED_PLACEHOLDER);
                remaining = after_prefix.get(token_len..).unwrap_or("");
                continue;
            }
            remaining = after_prefix;
            continue;
        }

        if let Some(token_len) = match_known_token_prefix(remaining) {
            sanitized.push_str(SCRUBBED_PLACEHOLDER);
            remaining = remaining.get(token_len..).unwrap_or("");
            continue;
        }

        if let Some(ch) = remaining.chars().next() {
            sanitized.push(ch);
            remaining = remaining.get(ch.len_utf8()..).unwrap_or("");
        } else {
            break;
        }
    }

    truncate_utf8_bytes(&sanitized, MAX_ERROR_DIAGNOSTIC_BYTES)
}

fn match_secret_header_prefix(text: &str) -> Option<(usize, &str)> {
    let bytes = text.as_bytes();
    for scheme in [b"bearer".as_slice(), b"basic".as_slice()] {
        if bytes
            .get(..scheme.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(scheme))
        {
            let rest = bytes.get(scheme.len()..).unwrap_or(&[]);
            let ws_len = rest
                .iter()
                .take_while(|byte| matches!(**byte, b' ' | b'\t'))
                .count();
            if ws_len > 0 {
                let prefix_len = scheme.len().saturating_add(ws_len);
                let after = text.get(prefix_len..)?;
                return Some((prefix_len, after));
            }
        }
    }
    None
}

fn match_known_token_prefix(text: &str) -> Option<usize> {
    const PREFIXES: &[&str] = &[
        "sk-proj-",
        "sk-ant-",
        "sk-live-",
        "sk-test-",
        "github_pat_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "AIza",
        "AKIA",
        "ASIA",
    ];
    if let Some(jwt_len) = crate::redaction::match_jwt_prefix(text.as_bytes()) {
        return Some(jwt_len);
    }
    for prefix in PREFIXES {
        if text.starts_with(prefix) {
            let len = text
                .bytes()
                .take_while(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
                })
                .count();
            if len >= prefix.len().saturating_add(6) {
                return Some(len);
            }
        }
    }
    None
}

/// Truncate `text` to at most `max_bytes` UTF-8 bytes without ever splitting a character.
pub(crate) fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or("").to_owned()
}
