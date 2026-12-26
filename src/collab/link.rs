//! Shareable collaborative session links keeping room secrets strictly out of server queries.
//!
//! Supports both compact relay links and browser deep links where the room key (and optional
//! write token) reside exclusively in the client-side `#fragment` so HTTP servers and proxy
//! access logs never observe key material (`CS-54`, `R19`).

use std::fmt;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    collab::{
        crypto::{
            CollabRoomId, CollabRoomKey, CollabWriteToken, ROOM_KEY_BYTES, WRITE_TOKEN_BYTES,
        },
        protocol::CollabRole,
    },
    error::CollabError,
};

/// Default public relay base URL.
pub const DEFAULT_RELAY_URL: &str = "wss://my.omp.sh";

/// Parsed collab invite link carrying relay endpoint, room ID, symmetric room key, and optional
/// write token.
///
/// [`fmt::Debug`] is redacted so keys and write tokens never appear in logs (`CS-54`).
#[derive(Clone, PartialEq, Eq)]
pub struct CollabLink {
    /// Normalized relay room endpoint (`wss://host[:port][/prefix]/r/<room_id>`), without secrets.
    pub relay_room_url: Url,
    /// Validated room identifier.
    pub room_id: CollabRoomId,
    /// 256-bit room encryption key.
    pub room_key: CollabRoomKey,
    /// Optional 128-bit control token (`Some` = `Control`, `None` = `ViewOnly`).
    pub write_token: Option<CollabWriteToken>,
}

impl fmt::Debug for CollabLink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollabLink")
            .field("relay_room_url", &self.relay_room_url.as_str())
            .field("room_id", &self.room_id)
            .field("role", &self.role())
            .field("room_key", &self.room_key)
            .field("write_token", &self.write_token)
            .finish()
    }
}

impl CollabLink {
    /// Role implied by this link (`Control` if a write token is present, else `ViewOnly`).
    pub const fn role(&self) -> CollabRole {
        if self.write_token.is_some() {
            CollabRole::Control
        } else {
            CollabRole::ViewOnly
        }
    }

    /// Redacted link string safe for logs and UI notices (`<relay_room_url>#[REDACTED]`).
    pub fn redacted_url(&self) -> String {
        format!("{}#[REDACTED]", self.relay_room_url)
    }

    /// Format a link with the secret encoded strictly in the `#fragment`.
    pub fn to_fragment_url(&self) -> Zeroizing<String> {
        let encoded_secret = encode_link_secret(&self.room_key, self.write_token.as_ref());
        Zeroizing::new(format!(
            "{}#{}",
            self.relay_room_url,
            encoded_secret.as_str()
        ))
    }
}

/// Normalize a relay base URL (`wss://`, `https://`, `ws://`, `http://`) to `wss://` or `ws://`,
/// rejecting userinfo, query strings, and fragments.
pub fn normalize_relay_base_url(relay_url: &str) -> Result<Url, CollabError> {
    let trimmed = relay_url.trim();
    if trimmed.is_empty() {
        return Err(CollabError::InvalidLink(
            "relay URL must not be empty".to_owned(),
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|_| CollabError::InvalidLink("invalid relay URL syntax".to_owned()))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CollabError::InvalidLink(
            "relay URL must not include embedded userinfo".to_owned(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(CollabError::InvalidLink(
            "relay base URL must not include a query string or fragment".to_owned(),
        ));
    }
    let scheme = match parsed.scheme() {
        "wss" | "https" => "wss",
        "ws" | "http" => "ws",
        other => {
            return Err(CollabError::InvalidLink(format!(
                "unsupported relay URL scheme `{other}`"
            )));
        }
    };
    let host = parsed
        .host_str()
        .ok_or_else(|| CollabError::InvalidLink("relay URL is missing host".to_owned()))?;
    let port_part = parsed
        .port()
        .map_or_else(String::new, |port| format!(":{port}"));
    let path = parsed.path().trim_end_matches('/');
    Url::parse(&format!("{scheme}://{host}{port_part}{path}"))
        .map_err(|_| CollabError::InvalidLink("failed to normalize relay URL".to_owned()))
}

/// Format a compact collab link (`<room_id>#<secret>` for the default relay, or
/// `<relay>/r/<room_id>#<secret>` for custom relays), keeping key material in the `#fragment`.
pub fn format_collab_link(
    relay_url: &str,
    room_id: &CollabRoomId,
    room_key: &CollabRoomKey,
    write_token: Option<&CollabWriteToken>,
) -> Result<Zeroizing<String>, CollabError> {
    let normalized = normalize_relay_base_url(relay_url)?;
    let secret = encode_link_secret(room_key, write_token);
    if normalized.as_str() == DEFAULT_RELAY_URL {
        return Ok(Zeroizing::new(format!("{room_id}#{}", secret.as_str())));
    }
    Ok(Zeroizing::new(format!(
        "{}/r/{room_id}#{}",
        normalized.as_str().trim_end_matches('/'),
        secret.as_str()
    )))
}

/// Format a browser deep link (`<web_base>/#<compact_link>`) so room secrets stay strictly
/// inside the browser URL `#fragment` and never reach HTTP paths or query parameters.
pub fn format_collab_web_link(
    relay_url: &str,
    web_base_url: &str,
    room_id: &CollabRoomId,
    room_key: &CollabRoomKey,
    write_token: Option<&CollabWriteToken>,
) -> Result<Zeroizing<String>, CollabError> {
    let web = Url::parse(web_base_url.trim())
        .map_err(|_| CollabError::InvalidLink("invalid collab web URL".to_owned()))?;
    if !matches!(web.scheme(), "https" | "http") {
        return Err(CollabError::InvalidLink(
            "collab web URL must use http:// or https://".to_owned(),
        ));
    }
    if !web.username().is_empty()
        || web.password().is_some()
        || web.query().is_some()
        || web.fragment().is_some()
    {
        return Err(CollabError::InvalidLink(
            "collab web URL must not include userinfo, query, or fragment".to_owned(),
        ));
    }
    let normalized = normalize_relay_base_url(relay_url)?;
    let secret = encode_link_secret(room_key, write_token);
    let inner = if normalized.as_str() == DEFAULT_RELAY_URL {
        format!("{room_id}.{}", secret.as_str())
    } else {
        format!(
            "{}/r/{room_id}.{}",
            normalized.as_str().trim_end_matches('/'),
            secret.as_str()
        )
    };
    Ok(Zeroizing::new(format!(
        "{}/#{inner}",
        web.as_str().trim_end_matches('/')
    )))
}

/// Parse a collab invite link in compact (`<room>#<key>`, `<room>.<key>`), full relay URL
/// (`wss://.../r/<room>#<key>`), or browser deep-link (`https://.../#<inner>`) form.
///
/// Rejects links that place key material in query parameters (`?key=...`).
pub fn parse_collab_link(raw: &str) -> Result<CollabLink, CollabError> {
    parse_collab_link_inner(raw, 0)
}

fn parse_collab_link_inner(raw: &str, depth: u8) -> Result<CollabLink, CollabError> {
    if depth > 2 {
        return Err(CollabError::InvalidLink(
            "collab link nesting exceeded maximum depth".to_owned(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CollabError::InvalidLink("collab link is empty".to_owned()));
    }

    // Bare `<roomId>#<secret>` or `<roomId>.<secret>` resolves against the default relay.
    if !trimmed.contains("://") && !trimmed.contains('/') {
        if let Some((room_part, secret_part)) = split_room_and_secret(trimmed) {
            let room_id = CollabRoomId::parse(room_part)?;
            let (room_key, write_token) = decode_link_secret(secret_part)?;
            let relay_room_url = Url::parse(&format!("{DEFAULT_RELAY_URL}/r/{room_id}"))
                .map_err(|_| CollabError::InvalidLink("invalid default relay URL".to_owned()))?;
            return Ok(CollabLink {
                relay_room_url,
                room_id,
                room_key,
                write_token,
            });
        }
    }

    let candidate = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("wss://{trimmed}")
    };
    let parsed = Url::parse(&candidate)
        .map_err(|_| CollabError::InvalidLink("malformed collab link URL".to_owned()))?;

    if parsed.query().is_some() {
        return Err(CollabError::InvalidLink(
            "collab links must not carry query parameters".to_owned(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CollabError::InvalidLink(
            "collab links must not carry embedded userinfo".to_owned(),
        ));
    }

    // Browser deep link: `https://web.example/#<inner-collab-link>`.
    if matches!(parsed.scheme(), "http" | "https") && !parsed.path().contains("/r/") {
        if let Some(fragment) = parsed.fragment() {
            if !fragment.is_empty() {
                let next_depth = depth.checked_add(1).ok_or_else(|| {
                    CollabError::InvalidLink("collab link depth overflow".to_owned())
                })?;
                return parse_collab_link_inner(fragment, next_depth);
            }
        }
    }

    let path = parsed.path();
    let Some(marker_pos) = path.rfind("/r/") else {
        return Err(CollabError::InvalidLink(
            "collab link must contain a `/r/<room_id>` path".to_owned(),
        ));
    };
    let prefix = path.get(..marker_pos).unwrap_or("");
    let after_r = path.get(marker_pos.saturating_add(3)..).unwrap_or("");
    if after_r.is_empty() || after_r.contains('/') {
        return Err(CollabError::InvalidLink(
            "collab link has invalid room path segment".to_owned(),
        ));
    }

    let (room_str, secret_str) = if let Some((room_part, dot_secret)) = after_r.split_once('.') {
        (room_part, dot_secret)
    } else {
        let frag = parsed.fragment().ok_or_else(|| {
            CollabError::InvalidLink("collab link is missing its `#<key>` fragment".to_owned())
        })?;
        (after_r, frag)
    };

    let room_id = CollabRoomId::parse(room_str)?;
    let (room_key, write_token) = decode_link_secret(secret_str)?;
    let base_input = format!(
        "{}://{}{}{prefix}",
        parsed.scheme(),
        parsed
            .host_str()
            .ok_or_else(|| CollabError::InvalidLink("collab link missing host".to_owned()))?,
        parsed
            .port()
            .map_or_else(String::new, |port| format!(":{port}"))
    );
    let normalized_base = normalize_relay_base_url(&base_input)?;
    let relay_room_url = Url::parse(&format!(
        "{}/r/{room_id}",
        normalized_base.as_str().trim_end_matches('/')
    ))
    .map_err(|_| CollabError::InvalidLink("failed to build normalized room URL".to_owned()))?;

    Ok(CollabLink {
        relay_room_url,
        room_id,
        room_key,
        write_token,
    })
}

fn split_room_and_secret(compact: &str) -> Option<(&str, &str)> {
    compact.split_once('#').or_else(|| compact.split_once('.'))
}

fn encode_link_secret(
    room_key: &CollabRoomKey,
    write_token: Option<&CollabWriteToken>,
) -> Zeroizing<String> {
    let mut combined = Zeroizing::new(Vec::with_capacity(
        ROOM_KEY_BYTES.saturating_add(WRITE_TOKEN_BYTES),
    ));
    combined.extend_from_slice(room_key.as_bytes());
    if let Some(token) = write_token {
        combined.extend_from_slice(token.as_bytes());
    }
    Zeroizing::new(URL_SAFE_NO_PAD.encode(combined.as_slice()))
}

fn decode_link_secret(
    encoded: &str,
) -> Result<(CollabRoomKey, Option<CollabWriteToken>), CollabError> {
    if encoded.is_empty()
        || !encoded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(CollabError::InvalidLink(
            "collab link key is not valid base64url".to_owned(),
        ));
    }
    let mut raw = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| CollabError::InvalidLink("malformed base64url collab key".to_owned()))?;
    let expected_control_len = ROOM_KEY_BYTES.saturating_add(WRITE_TOKEN_BYTES);
    let parsed = if raw.len() == ROOM_KEY_BYTES {
        CollabRoomKey::from_slice(&raw).map(|key| (key, None))
    } else if raw.len() == expected_control_len {
        let key_slice = raw.get(..ROOM_KEY_BYTES).unwrap_or(&[]);
        let token_slice = raw.get(ROOM_KEY_BYTES..).unwrap_or(&[]);
        let key = CollabRoomKey::from_slice(key_slice)?;
        let token = CollabWriteToken::from_slice(token_slice)?;
        Ok((key, Some(token)))
    } else {
        Err(CollabError::InvalidLink(format!(
            "collab link secret must decode to {ROOM_KEY_BYTES} (view) or {expected_control_len} (control) bytes"
        )))
    };
    raw.zeroize();
    parsed
}
