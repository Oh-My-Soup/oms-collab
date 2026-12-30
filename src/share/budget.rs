//! Share upload budgets (`1 MiB` relay / `5 MiB` Gist) and deterministic snapshot trimming.
//!
//! [`trim_snapshot_for_budget`] progressively reduces an oversized [`ShareSnapshot`] until its
//! sealed `[12B IV][AES-256-GCM(gzip(json))]` representation fits strictly inside
//! [`ShareBudget::max_sealed_bytes`]:
//! 1. Strip large inline images and `data:` URLs (`> 1024` bytes) with compact placeholders.
//! 2. Apply progressively tighter UTF-8-safe string length caps (`32 KiB -> 8 KiB -> 2 KiB -> 512 B`).
//! 3. Drop sub-sessions, then halve oldest transcript entries until within budget.

use std::collections::BTreeMap;

use oms_contracts::SessionId;
use serde::{Deserialize, Serialize};

use crate::{
    error::{CollabError, truncate_utf8_bytes},
    share::cipher::{
        DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES, SHARE_SEAL_OVERHEAD_BYTES, gzip_bytes,
    },
};

/// Hard sealed blob ceiling for the share relay server (`1 MiB`, `CS-37`).
pub const RELAY_MAX_SEALED_BYTES: usize = 1024 * 1024;

/// Hard sealed blob ceiling for encrypted GitHub Gists (`5 MiB`, `CS-37`).
pub const GIST_MAX_SEALED_BYTES: usize = 5 * 1024 * 1024;

/// Progressive per-string truncation caps applied when trimming oversized snapshots.
const TEXT_TRIM_CAPS: &[usize] = &[32_768, 8_192, 2_048, 512];

/// Threshold above which inline images / `data:` URLs are stripped during stage-1 trimming.
const INLINE_IMAGE_STRIP_THRESHOLD: usize = 1024;

/// Placeholder text substituted for stripped inline image blocks.
pub const IMAGE_OMITTED_TEXT: &str = "[image omitted from share]";

/// Minimal transparent 1x1 GIF data URL substituted for stripped inline `data:` images.
pub const BLANK_IMAGE_DATA_URL: &str =
    "data:image/gif;base64,R0lGODlhAQABAAAAACH5BAEKAAEALAAAAAABAAEAAAICTAEAOw==";

/// Maximum JSON depth traversed when trimming arbitrary tool arguments (`CS-37`).
const MAX_TRIM_JSON_DEPTH: usize = 128;

/// Hard sealed size budget for a share upload target (`CS-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareBudget {
    /// Default share relay server cap: `1 MiB` (`1,048,576` bytes).
    Relay1MiB,
    /// Encrypted secret GitHub Gist cap: `5 MiB` (`5,242,880` bytes).
    Gist5MiB,
}

impl ShareBudget {
    /// Maximum allowed sealed `[12B IV][AES-256-GCM]` byte length for this budget.
    pub const fn max_sealed_bytes(self) -> usize {
        match self {
            Self::Relay1MiB => RELAY_MAX_SEALED_BYTES,
            Self::Gist5MiB => GIST_MAX_SEALED_BYTES,
        }
    }
}

/// Session header metadata embedded in a [`ShareSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareHeader {
    pub session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub cwd: String,
    pub created_at_unix_ms: u64,
}

/// Tool summary included in a shared snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareToolSummary {
    pub name: String,
    pub description: String,
}

/// Content block within a shared message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ShareContentBlock {
    Text {
        text: String,
    },
    Image {
        mime_type: String,
        data: String,
    },
    Thinking {
        thinking: String,
    },
    ToolCall {
        call_id: String,
        name: String,
        arguments: serde_json::Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        intent: Option<String>,
    },
    /// Opaque encrypted/provider thinking payload; unconditionally dropped by [`crate::share::SharePackager`].
    RedactedThinking {
        data: String,
    },
}

/// One entry in a shared session snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShareEntry {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    pub role: String,
    pub timestamp_unix_ms: u64,
    pub blocks: Vec<ShareContentBlock>,
    /// Opaque provider replay payload; unconditionally dropped before sealing (`CS-55`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_payload: Option<serde_json::Value>,
    /// Opaque untyped extension payload; unconditionally dropped before sealing (`CS-55`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opaque_extension_data: Option<serde_json::Value>,
}

/// Nested sub-session transcript carried inside a [`ShareSnapshot`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShareSubSession {
    pub header: ShareHeader,
    pub entries: Vec<ShareEntry>,
}

/// Serializable snapshot of a session prepared for zero-knowledge encrypted sharing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShareSnapshot {
    pub header: ShareHeader,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_prompt: Option<String>,
    #[serde(default)]
    pub tools: Vec<ShareToolSummary>,
    pub entries: Vec<ShareEntry>,
    #[serde(default)]
    pub sub_sessions: BTreeMap<String, ShareSubSession>,
}

/// Deterministic telemetry describing what [`trim_snapshot_for_budget`] modified to fit budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareTrimReport {
    /// `true` if any content was stripped, truncated, or dropped.
    pub truncated: bool,
    /// Number of inline image blocks or `data:` URLs replaced with placeholders.
    pub images_stripped: usize,
    /// Tightest per-string cap applied (`None` if no string cap was needed).
    pub applied_text_cap: Option<usize>,
    /// Number of nested sub-sessions dropped.
    pub sub_sessions_dropped: usize,
    /// Number of oldest main transcript entries dropped.
    pub entries_dropped: usize,
    /// Exact byte length of `[12B IV][AES-256-GCM(gzip(json))]` for the resulting snapshot.
    pub sealed_bytes: usize,
}

/// Trim `snapshot` deterministically so its gzipped AES-256-GCM sealed size fits strictly
/// within `budget.max_sealed_bytes()`.
///
/// Never mutates `snapshot` in place; fails closed with [`CollabError::ShareBudgetExceeded`]
/// if even the minimal trimmed representation exceeds the cap.
pub fn trim_snapshot_for_budget(
    snapshot: &ShareSnapshot,
    budget: ShareBudget,
) -> Result<(ShareSnapshot, ShareTrimReport), CollabError> {
    let max_bytes = budget.max_sealed_bytes();
    let initial_size = measure_snapshot(snapshot)?;
    if initial_size.fits(max_bytes) {
        return Ok((
            snapshot.clone(),
            ShareTrimReport {
                truncated: false,
                images_stripped: 0,
                applied_text_cap: None,
                sub_sessions_dropped: 0,
                entries_dropped: 0,
                sealed_bytes: initial_size.sealed,
            },
        ));
    }

    let mut working = snapshot.clone();
    let images_stripped = strip_image_payloads(&mut working);
    let mut current_size = measure_snapshot(&working)?;
    if current_size.fits(max_bytes) {
        return Ok((
            working,
            ShareTrimReport {
                truncated: true,
                images_stripped,
                applied_text_cap: None,
                sub_sessions_dropped: 0,
                entries_dropped: 0,
                sealed_bytes: current_size.sealed,
            },
        ));
    }

    let mut applied_text_cap = None;
    for &cap in TEXT_TRIM_CAPS {
        cap_snapshot_strings(&mut working, cap);
        applied_text_cap = Some(cap);
        current_size = measure_snapshot(&working)?;
        if current_size.fits(max_bytes) {
            return Ok((
                working,
                ShareTrimReport {
                    truncated: true,
                    images_stripped,
                    applied_text_cap,
                    sub_sessions_dropped: 0,
                    entries_dropped: 0,
                    sealed_bytes: current_size.sealed,
                },
            ));
        }
    }

    let mut sub_sessions_dropped = 0;
    if !working.sub_sessions.is_empty() {
        sub_sessions_dropped = working.sub_sessions.len();
        working.sub_sessions.clear();
        current_size = measure_snapshot(&working)?;
        if current_size.fits(max_bytes) {
            return Ok((
                working,
                ShareTrimReport {
                    truncated: true,
                    images_stripped,
                    applied_text_cap,
                    sub_sessions_dropped,
                    entries_dropped: 0,
                    sealed_bytes: current_size.sealed,
                },
            ));
        }
    }

    let mut entries_dropped: usize = 0;
    while working.entries.len() > 1 {
        let drop_count = working.entries.len().saturating_add(1) / 2;
        let actual_drop = drop_count.min(working.entries.len().saturating_sub(1));
        if actual_drop == 0 {
            break;
        }
        working.entries.drain(..actual_drop);
        entries_dropped = entries_dropped.saturating_add(actual_drop);
        current_size = measure_snapshot(&working)?;
        if current_size.fits(max_bytes) {
            return Ok((
                working,
                ShareTrimReport {
                    truncated: true,
                    images_stripped,
                    applied_text_cap,
                    sub_sessions_dropped,
                    entries_dropped,
                    sealed_bytes: current_size.sealed,
                },
            ));
        }
    }

    if current_size.decoded > DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES {
        return Err(CollabError::DecompressionLimitExceeded {
            max_bytes: DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES,
        });
    }
    Err(CollabError::ShareBudgetExceeded {
        sealed_bytes: current_size.sealed,
        budget_bytes: max_bytes,
    })
}

struct SnapshotSize {
    decoded: usize,
    sealed: usize,
}

impl SnapshotSize {
    const fn fits(&self, max_sealed_bytes: usize) -> bool {
        self.decoded <= DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES && self.sealed <= max_sealed_bytes
    }
}

fn measure_snapshot(snapshot: &ShareSnapshot) -> Result<SnapshotSize, CollabError> {
    let json = serde_json::to_vec(snapshot)
        .map_err(|err| CollabError::Protocol(format!("serialize share snapshot failed: {err}")))?;
    let compressed = gzip_bytes(&json)?;
    let sealed = compressed
        .len()
        .checked_add(SHARE_SEAL_OVERHEAD_BYTES)
        .ok_or_else(|| CollabError::Protocol("sealed share length overflowed".to_owned()))?;
    Ok(SnapshotSize {
        decoded: json.len(),
        sealed,
    })
}

fn strip_image_payloads(snapshot: &mut ShareSnapshot) -> usize {
    let mut stripped: usize = 0;
    for entry in &mut snapshot.entries {
        stripped = stripped.saturating_add(strip_entry_images(entry));
    }
    for sub in snapshot.sub_sessions.values_mut() {
        for entry in &mut sub.entries {
            stripped = stripped.saturating_add(strip_entry_images(entry));
        }
    }
    stripped
}

fn strip_entry_images(entry: &mut ShareEntry) -> usize {
    let mut stripped: usize = 0;
    for block in &mut entry.blocks {
        match block {
            ShareContentBlock::Image { data, .. } if data.len() > INLINE_IMAGE_STRIP_THRESHOLD => {
                *block = ShareContentBlock::Text {
                    text: IMAGE_OMITTED_TEXT.to_owned(),
                };
                stripped = stripped.saturating_add(1);
            }
            ShareContentBlock::Text { text } if is_large_data_url(text) => {
                BLANK_IMAGE_DATA_URL.clone_into(text);
                stripped = stripped.saturating_add(1);
            }
            ShareContentBlock::ToolCall { arguments, .. } => {
                stripped = stripped.saturating_add(strip_json_data_urls(arguments, 0));
            }
            ShareContentBlock::Image { .. }
            | ShareContentBlock::Text { .. }
            | ShareContentBlock::Thinking { .. }
            | ShareContentBlock::RedactedThinking { .. } => {}
        }
    }
    stripped
}

fn is_large_data_url(text: &str) -> bool {
    text.len() > INLINE_IMAGE_STRIP_THRESHOLD && text.starts_with("data:")
}

fn strip_json_data_urls(value: &mut serde_json::Value, depth: usize) -> usize {
    if depth >= MAX_TRIM_JSON_DEPTH {
        return 0;
    }
    let next_depth = depth.saturating_add(1);
    match value {
        serde_json::Value::String(text) if is_large_data_url(text) => {
            BLANK_IMAGE_DATA_URL.clone_into(text);
            1
        }
        serde_json::Value::Array(items) => {
            let mut count: usize = 0;
            for item in items {
                count = count.saturating_add(strip_json_data_urls(item, next_depth));
            }
            count
        }
        serde_json::Value::Object(map) => {
            let mut count: usize = 0;
            for val in map.values_mut() {
                count = count.saturating_add(strip_json_data_urls(val, next_depth));
            }
            count
        }
        _ => 0,
    }
}

fn cap_snapshot_strings(snapshot: &mut ShareSnapshot, cap: usize) {
    if let Some(title) = &mut snapshot.header.title {
        cap_string_in_place(title, cap);
    }
    cap_string_in_place(&mut snapshot.header.cwd, cap);
    if let Some(prompt) = &mut snapshot.system_prompt {
        cap_string_in_place(prompt, cap);
    }
    for tool in &mut snapshot.tools {
        cap_string_in_place(&mut tool.description, cap);
    }
    for entry in &mut snapshot.entries {
        cap_entry_strings(entry, cap);
    }
    for sub in snapshot.sub_sessions.values_mut() {
        if let Some(title) = &mut sub.header.title {
            cap_string_in_place(title, cap);
        }
        cap_string_in_place(&mut sub.header.cwd, cap);
        for entry in &mut sub.entries {
            cap_entry_strings(entry, cap);
        }
    }
}

fn cap_entry_strings(entry: &mut ShareEntry, cap: usize) {
    for block in &mut entry.blocks {
        match block {
            ShareContentBlock::Text { text } => cap_string_in_place(text, cap),
            ShareContentBlock::Thinking { thinking } => cap_string_in_place(thinking, cap),
            ShareContentBlock::Image { data, .. }
            | ShareContentBlock::RedactedThinking { data } => cap_string_in_place(data, cap),
            ShareContentBlock::ToolCall {
                arguments, intent, ..
            } => {
                cap_json_strings(arguments, cap, 0);
                if let Some(text) = intent {
                    cap_string_in_place(text, cap);
                }
            }
        }
    }
}

fn cap_json_strings(value: &mut serde_json::Value, cap: usize, depth: usize) {
    if depth >= MAX_TRIM_JSON_DEPTH {
        *value = serde_json::Value::String("...[truncated for share]".to_owned());
        return;
    }
    let next_depth = depth.saturating_add(1);
    match value {
        serde_json::Value::String(text) => cap_string_in_place(text, cap),
        serde_json::Value::Array(items) => {
            for item in items {
                cap_json_strings(item, cap, next_depth);
            }
        }
        serde_json::Value::Object(map) => {
            for val in map.values_mut() {
                cap_json_strings(val, cap, next_depth);
            }
        }
        _ => {}
    }
}

fn cap_string_in_place(text: &mut String, cap: usize) {
    if text.len() <= cap {
        return;
    }
    let suffix = "\n...[truncated for share]";
    let head = truncate_utf8_bytes(text, cap);
    *text = format!("{head}{suffix}");
}
