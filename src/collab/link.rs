//! Shareable collaborative session links keeping room secrets strictly out of server queries.
//!
//! Supports compact relay links and browser deep links where per-invite secrets, host identity
//! keys, invite identifiers, and optional write tokens reside exclusively in the client-side
//! `#fragment` so HTTP servers and proxy access logs never observe key material (`CS-54`, `R19`).

use std::fmt;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    collab::{
        crypto::{
            CollabRoomId, CollabRoomKey, CollabWriteToken, ROOM_KEY_BYTES, WRITE_TOKEN_BYTES,
        },
        identity::{
            CollabDhPublicKey, CollabInviteId, CollabVerifyingKey, DH_PUBLIC_KEY_BYTES,
            INVITE_ID_BYTES, VERIFYING_KEY_BYTES,
        },
        protocol::CollabRole,
    },
    error::CollabError,
};

/// Default public relay base URL.
pub const DEFAULT_RELAY_URL: &str = "wss://my.omp.sh";

/// Version prefix byte for authenticated v2 invite link fragments.
const AUTH_LINK_SECRET_VERSION: u8 = 2;

/// Decoded byte length of an authenticated v2 `ViewOnly` invite secret:
/// `1B version + 32B invite_key + 32B host_ed25519_vk + 32B host_x25519_pk + 16B invite_id`.
const AUTH_VIEW_SECRET_BYTES: usize =
    1 + ROOM_KEY_BYTES + VERIFYING_KEY_BYTES + DH_PUBLIC_KEY_BYTES + INVITE_ID_BYTES;

/// Decoded byte length of an authenticated v2 Control invite secret (`AUTH_VIEW_SECRET_BYTES + 16B write_token`).
const AUTH_CONTROL_SECRET_BYTES: usize = AUTH_VIEW_SECRET_BYTES + WRITE_TOKEN_BYTES;

/// Authenticated invite metadata embedded inside v2 collab links minted by [`crate::collab::CollabHost`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollabLinkAuth {
    /// Authoritative host Ed25519 public verifying key authenticating every host envelope.
    pub host_public_key: CollabVerifyingKey,
    /// Authoritative host X25519 public key for per-peer session key agreement.
    pub host_dh_public: CollabDhPublicKey,
    /// Individually revocable invite credential identifier.
    pub invite_id: CollabInviteId,
}

/// Parsed collab invite link carrying relay endpoint, room ID, per-invite/room secret key,
/// optional write token, and optional authenticated host identity + invite metadata.
///
/// [`fmt::Debug`] is redacted so keys and write tokens never appear in logs (`CS-54`).
#[derive(Clone, PartialEq, Eq)]
pub struct CollabLink {
    /// Normalized relay room endpoint (`wss://host[:port][/prefix]/r/<room_id>`), without secrets.
    pub relay_room_url: Url,
    /// Validated room identifier.
    pub room_id: CollabRoomId,
    /// 256-bit per-invite authentication key (or legacy room key).
    pub room_key: CollabRoomKey,
    /// Optional 128-bit control token (`Some` = `Control`, `None` = `ViewOnly`).
    pub write_token: Option<CollabWriteToken>,
    /// Authenticated v2 host identity and revocable invite metadata (required by [`crate::collab::CollabGuest::connect`]).
    pub auth: Option<CollabLinkAuth>,
}

impl fmt::Debug for CollabLink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollabLink")
            .field("relay_room_url", &self.relay_room_url.as_str())
            .field("room_id", &self.room_id)
            .field("role", &self.role())
            .field("authenticated", &self.auth.is_some())
            .field("invite_id", &self.auth.map(|meta| meta.invite_id))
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

    /// Whether this link carries v2 host identity keys and an individually revocable `invite_id`.
    pub const fn is_authenticated(&self) -> bool {
        self.auth.is_some()
    }

    /// Borrow the revocable [`CollabInviteId`] when present on an authenticated v2 invite.
    pub const fn invite_id(&self) -> Option<CollabInviteId> {
        match self.auth {
            Some(meta) => Some(meta.invite_id),
            None => None,
        }
    }

    /// Redacted link string safe for logs and UI notices (`<relay_room_url>#[REDACTED]`).
    pub fn redacted_url(&self) -> String {
        format!("{}#[REDACTED]", self.relay_room_url)
    }

    /// Format a link with the secret encoded strictly in the `#fragment`.
    pub fn to_fragment_url(&self) -> Zeroizing<String> {
        let encoded_secret = encode_link_secret(
            &self.room_key,
            self.write_token.as_ref(),
            self.auth.as_ref(),
        );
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
    let mut parsed = Url::parse(trimmed)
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
    let loopback = is_explicit_loopback_url(&parsed);
    let scheme = match parsed.scheme() {
        "wss" | "https" => "wss",
        "ws" | "http" if loopback => "ws",
        "ws" | "http" => {
            return Err(CollabError::InvalidLink(
                "insecure relay URLs are permitted only for localhost or loopback".to_owned(),
            ));
        }
        other => {
            return Err(CollabError::InvalidLink(format!(
                "unsupported relay URL scheme `{other}`"
            )));
        }
    };
    if parsed.host_str().is_none() {
        return Err(CollabError::InvalidLink(
            "relay URL is missing host".to_owned(),
        ));
    }
    parsed
        .set_scheme(scheme)
        .map_err(|()| CollabError::InvalidLink("failed to normalize relay URL".to_owned()))?;
    let normalized_path = parsed.path().trim_end_matches('/').to_owned();
    parsed.set_path(&normalized_path);
    Ok(parsed)
}

/// Format a compact collab link (`<room_id>#<secret>` for the default relay, or
/// `<relay>/r/<room_id>#<secret>` for custom relays), keeping key material in the `#fragment`.
pub fn format_collab_link(
    relay_url: &str,
    room_id: &CollabRoomId,
    room_key: &CollabRoomKey,
    write_token: Option<&CollabWriteToken>,
) -> Result<Zeroizing<String>, CollabError> {
    format_collab_link_inner(relay_url, room_id, room_key, write_token, None)
}

/// Format an authenticated v2 compact collab link binding host Ed25519/X25519 public keys and
/// a revocable [`CollabInviteId`] strictly inside the `#fragment`.
pub fn format_authenticated_collab_link(
    relay_url: &str,
    room_id: &CollabRoomId,
    invite_key: &CollabRoomKey,
    write_token: Option<&CollabWriteToken>,
    auth: &CollabLinkAuth,
) -> Result<Zeroizing<String>, CollabError> {
    format_collab_link_inner(relay_url, room_id, invite_key, write_token, Some(auth))
}

fn format_collab_link_inner(
    relay_url: &str,
    room_id: &CollabRoomId,
    room_key: &CollabRoomKey,
    write_token: Option<&CollabWriteToken>,
    auth: Option<&CollabLinkAuth>,
) -> Result<Zeroizing<String>, CollabError> {
    let normalized = normalize_relay_base_url(relay_url)?;
    let secret = encode_link_secret(room_key, write_token, auth);
    if normalized.as_str().trim_end_matches('/') == DEFAULT_RELAY_URL {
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
    format_collab_web_link_inner(
        relay_url,
        web_base_url,
        room_id,
        room_key,
        write_token,
        None,
    )
}

/// Format an authenticated v2 browser deep link keeping invite keys, host identity keys,
/// invite ID, and optional write token strictly inside `#fragment`.
pub fn format_authenticated_collab_web_link(
    relay_url: &str,
    web_base_url: &str,
    room_id: &CollabRoomId,
    invite_key: &CollabRoomKey,
    write_token: Option<&CollabWriteToken>,
    auth: &CollabLinkAuth,
) -> Result<Zeroizing<String>, CollabError> {
    format_collab_web_link_inner(
        relay_url,
        web_base_url,
        room_id,
        invite_key,
        write_token,
        Some(auth),
    )
}

fn format_collab_web_link_inner(
    relay_url: &str,
    web_base_url: &str,
    room_id: &CollabRoomId,
    room_key: &CollabRoomKey,
    write_token: Option<&CollabWriteToken>,
    auth: Option<&CollabLinkAuth>,
) -> Result<Zeroizing<String>, CollabError> {
    let web = Url::parse(web_base_url.trim())
        .map_err(|_| CollabError::InvalidLink("invalid collab web URL".to_owned()))?;
    if web.scheme() != "https" && !(web.scheme() == "http" && is_explicit_loopback_url(&web)) {
        return Err(CollabError::InvalidLink(
            "collab web URL must use HTTPS except for explicit loopback".to_owned(),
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
    let secret = encode_link_secret(room_key, write_token, auth);
    let inner = if normalized.as_str().trim_end_matches('/') == DEFAULT_RELAY_URL {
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
            let (room_key, write_token, auth) = decode_link_secret(secret_part)?;
            let relay_room_url = Url::parse(&format!("{DEFAULT_RELAY_URL}/r/{room_id}"))
                .map_err(|_| CollabError::InvalidLink("invalid default relay URL".to_owned()))?;
            return Ok(CollabLink {
                relay_room_url,
                room_id,
                room_key,
                write_token,
                auth,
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
    if parsed.scheme() == "http" && !is_explicit_loopback_url(&parsed) {
        return Err(CollabError::InvalidLink(
            "insecure browser links are permitted only for localhost or loopback".to_owned(),
        ));
    }

    // Browser fragments are classified before relay `/r/` paths because viewer deployments may
    // themselves live under a `/r/` prefix.
    if matches!(parsed.scheme(), "http" | "https") {
        if let Some(fragment) = parsed.fragment() {
            let looks_like_inner =
                fragment.contains("://") || split_room_and_secret(fragment).is_some();
            if !fragment.is_empty() && looks_like_inner {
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
    let (room_key, write_token, auth) = decode_link_secret(secret_str)?;
    let mut base_url = parsed.clone();
    base_url.set_fragment(None);
    base_url.set_query(None);
    base_url.set_path(prefix);
    let normalized_base = normalize_relay_base_url(base_url.as_str())?;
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
        auth,
    })
}

fn is_explicit_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    }
}

fn split_room_and_secret(compact: &str) -> Option<(&str, &str)> {
    compact.split_once('#').or_else(|| compact.split_once('.'))
}

fn encode_link_secret(
    room_key: &CollabRoomKey,
    write_token: Option<&CollabWriteToken>,
    auth: Option<&CollabLinkAuth>,
) -> Zeroizing<String> {
    let mut combined = Zeroizing::new(Vec::with_capacity(AUTH_CONTROL_SECRET_BYTES));
    if let Some(meta) = auth {
        combined.push(AUTH_LINK_SECRET_VERSION);
        combined.extend_from_slice(room_key.as_bytes());
        combined.extend_from_slice(meta.host_public_key.as_bytes());
        combined.extend_from_slice(meta.host_dh_public.as_bytes());
        combined.extend_from_slice(meta.invite_id.as_bytes());
        if let Some(token) = write_token {
            combined.extend_from_slice(token.as_bytes());
        }
    } else {
        combined.extend_from_slice(room_key.as_bytes());
        if let Some(token) = write_token {
            combined.extend_from_slice(token.as_bytes());
        }
    }
    Zeroizing::new(URL_SAFE_NO_PAD.encode(combined.as_slice()))
}

fn decode_link_secret(
    encoded: &str,
) -> Result<
    (
        CollabRoomKey,
        Option<CollabWriteToken>,
        Option<CollabLinkAuth>,
    ),
    CollabError,
> {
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
    let expected_legacy_control = ROOM_KEY_BYTES.saturating_add(WRITE_TOKEN_BYTES);
    let parsed = if raw.len() == ROOM_KEY_BYTES {
        CollabRoomKey::from_slice(&raw).map(|key| (key, None, None))
    } else if raw.len() == expected_legacy_control {
        let key_slice = raw.get(..ROOM_KEY_BYTES).unwrap_or(&[]);
        let token_slice = raw.get(ROOM_KEY_BYTES..).unwrap_or(&[]);
        let key = CollabRoomKey::from_slice(key_slice)?;
        let token = CollabWriteToken::from_slice(token_slice)?;
        Ok((key, Some(token), None))
    } else if raw.len() == AUTH_VIEW_SECRET_BYTES || raw.len() == AUTH_CONTROL_SECRET_BYTES {
        decode_auth_link_secret(&raw)
    } else {
        Err(CollabError::InvalidLink(format!(
            "collab link secret must decode to {ROOM_KEY_BYTES}, {expected_legacy_control}, {AUTH_VIEW_SECRET_BYTES}, or {AUTH_CONTROL_SECRET_BYTES} bytes"
        )))
    };
    raw.zeroize();
    parsed
}

fn decode_auth_link_secret(
    raw: &[u8],
) -> Result<
    (
        CollabRoomKey,
        Option<CollabWriteToken>,
        Option<CollabLinkAuth>,
    ),
    CollabError,
> {
    let version = *raw
        .first()
        .ok_or_else(|| CollabError::InvalidLink("missing collab link version byte".to_owned()))?;
    if version != AUTH_LINK_SECRET_VERSION {
        return Err(CollabError::InvalidLink(format!(
            "unsupported authenticated collab link version {version}"
        )));
    }
    let key_start = 1_usize;
    let key_end = key_start.saturating_add(ROOM_KEY_BYTES);
    let vk_end = key_end.saturating_add(VERIFYING_KEY_BYTES);
    let dh_end = vk_end.saturating_add(DH_PUBLIC_KEY_BYTES);
    let invite_end = dh_end.saturating_add(INVITE_ID_BYTES);

    let key = CollabRoomKey::from_slice(raw.get(key_start..key_end).unwrap_or(&[]))?;
    let host_public_key = CollabVerifyingKey::from_slice(raw.get(key_end..vk_end).unwrap_or(&[]))?;
    let host_dh_public = CollabDhPublicKey::from_slice(raw.get(vk_end..dh_end).unwrap_or(&[]))?;
    let invite_id = CollabInviteId::from_slice(raw.get(dh_end..invite_end).unwrap_or(&[]))?;
    let write_token = if raw.len() == AUTH_CONTROL_SECRET_BYTES {
        Some(CollabWriteToken::from_slice(
            raw.get(invite_end..).unwrap_or(&[]),
        )?)
    } else {
        None
    };

    Ok((
        key,
        write_token,
        Some(CollabLinkAuth {
            host_public_key,
            host_dh_public,
            invite_id,
        }),
    ))
}
