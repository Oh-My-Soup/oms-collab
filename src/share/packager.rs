//! Mandatory redaction, budget trimming, and AES-256-GCM sealing pipeline for session shares.
//!
//! [`SharePackager`] enforces the strict security order before any bytes leave the host:
//! 1. Mandatory `oms-redaction-kernel` pass over EVERY text field of [`ShareSnapshot`], plus
//!    unconditional removal of opaque unredactable blobs (`provider_payload`,
//!    `opaque_extension_data`, `RedactedThinking`) (`CS-55`).
//! 2. Deterministic [`trim_snapshot_for_budget`] fitting strictly inside `1 MiB` or `5 MiB`.
//! 3. Fresh 256-bit [`ShareKey`] generation and `[12B IV][AES-256-GCM(gzip(json))]` sealing.
//! 4. Final fail-closed verification that `sealed_bytes.len() <= budget.max_sealed_bytes()`.

use std::{collections::BTreeMap, fmt};

use crate::{
    error::CollabError,
    redaction::PayloadRedactor,
    share::{
        budget::{
            ShareBudget, ShareContentBlock, ShareEntry, ShareHeader, ShareSnapshot,
            ShareSubSession, ShareToolSummary, ShareTrimReport, trim_snapshot_for_budget,
        },
        cipher::{
            DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES, SHARE_SEAL_OVERHEAD_BYTES, ShareCipher, ShareKey,
            gzip_bytes,
        },
    },
};

/// Sealed share bundle produced by [`SharePackager::package`].
///
/// [`fmt::Debug`] redacts `key` so decryption keys never leak into logs (`CS-54`).
#[derive(Clone)]
pub struct PackagedShare {
    /// Fresh 256-bit key to place strictly in the URL `#fragment` (never uploaded).
    pub key: ShareKey,
    /// Encrypted `[12B IV][AES-256-GCM(gzip(redacted_json))]` blob safe to upload.
    pub sealed_bytes: Vec<u8>,
    /// Budget enforced when sealing this blob.
    pub budget: ShareBudget,
    /// Trimming metrics recorded while fitting within `budget`.
    pub trim_report: ShareTrimReport,
    /// `true` if `oms-redaction-kernel` scrubbed one or more secrets from the snapshot.
    pub redacted: bool,
    /// Count of opaque unredactable provider/extension payloads stripped prior to sealing.
    pub dropped_opaque_fields: usize,
}

impl fmt::Debug for PackagedShare {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PackagedShare")
            .field("key", &self.key)
            .field("sealed_bytes_len", &self.sealed_bytes.len())
            .field("budget", &self.budget)
            .field("trim_report", &self.trim_report)
            .field("redacted", &self.redacted)
            .field("dropped_opaque_fields", &self.dropped_opaque_fields)
            .finish()
    }
}

/// Zero-knowledge share packager enforcing mandatory `oms-redaction-kernel` scrubbing before
/// compression and AES-256-GCM sealing.
#[derive(Debug, Clone)]
pub struct SharePackager {
    redactor: PayloadRedactor,
}

impl Default for SharePackager {
    fn default() -> Self {
        Self::new(PayloadRedactor::default())
    }
}

impl SharePackager {
    /// Construct a [`SharePackager`] bound to a mandatory [`PayloadRedactor`].
    pub const fn new(redactor: PayloadRedactor) -> Self {
        Self { redactor }
    }

    /// Borrow the mandatory pre-egress redactor.
    pub const fn redactor(&self) -> &PayloadRedactor {
        &self.redactor
    }

    /// Redact, strip opaque unredactable payloads, trim to `budget`, verify serialized JSON
    /// through `oms-redaction-kernel`, gzip, and AES-256-GCM seal.
    pub fn package(
        &self,
        snapshot: &ShareSnapshot,
        budget: ShareBudget,
    ) -> Result<PackagedShare, CollabError> {
        let (redacted_snapshot, mut redacted, dropped_opaque_fields) =
            self.redact_snapshot(snapshot)?;
        let (trimmed_snapshot, mut trim_report) =
            trim_snapshot_for_budget(&redacted_snapshot, budget)?;

        let json = serde_json::to_vec(&trimmed_snapshot)
            .map_err(|err| CollabError::Protocol(format!("serialize share JSON failed: {err}")))?;
        // Final mandatory oms-redaction-kernel verification over serialized JSON bytes before
        // compression and encryption (mirroring CollabHost::enqueue_host_frame, CS-55).
        let final_pass = self.redactor.redact_bytes(&json)?;
        redacted |= final_pass.redacted;
        let _: ShareSnapshot = serde_json::from_slice(&final_pass.value).map_err(|err| {
            CollabError::RedactionFailed(format!(
                "final share JSON is not a valid ShareSnapshot: {err}"
            ))
        })?;
        if final_pass.value.len() > DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES {
            return Err(CollabError::DecompressionLimitExceeded {
                max_bytes: DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES,
            });
        }
        let compressed = gzip_bytes(&final_pass.value)?;
        let exact_sealed_bytes = compressed
            .len()
            .checked_add(SHARE_SEAL_OVERHEAD_BYTES)
            .ok_or_else(|| CollabError::Protocol("sealed share length overflowed".to_owned()))?;
        let max_bytes = budget.max_sealed_bytes();
        if exact_sealed_bytes > max_bytes {
            return Err(CollabError::ShareBudgetExceeded {
                sealed_bytes: exact_sealed_bytes,
                budget_bytes: max_bytes,
            });
        }
        trim_report.sealed_bytes = exact_sealed_bytes;

        // Generate key material only after both exact decoded and sealed limits are known to fit.
        let key = ShareKey::generate()?;
        let cipher = ShareCipher::new(key.clone());
        let sealed_bytes = cipher.seal(&compressed)?;

        Ok(PackagedShare {
            key,
            sealed_bytes,
            budget,
            trim_report,
            redacted,
            dropped_opaque_fields,
        })
    }

    /// Decrypt, bounded-gunzip, and parse a sealed share blob using its fragment [`ShareKey`].
    pub fn unpack(
        key: &ShareKey,
        sealed_bytes: &[u8],
        max_decompressed_bytes: usize,
    ) -> Result<ShareSnapshot, CollabError> {
        let bound = if max_decompressed_bytes == 0 {
            DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES
        } else {
            max_decompressed_bytes.min(DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES)
        };
        let cipher = ShareCipher::new(key.clone());
        let json_bytes = cipher.open_gzip(sealed_bytes, bound)?;
        serde_json::from_slice(&json_bytes)
            .map_err(|err| CollabError::Protocol(format!("malformed decrypted share JSON: {err}")))
    }

    /// Run a typed end-to-end `oms-redaction-kernel` pass over every text-bearing field and drop
    /// opaque unredactable blobs (`provider_payload`, `opaque_extension_data`, `RedactedThinking`).
    pub fn redact_snapshot(
        &self,
        snapshot: &ShareSnapshot,
    ) -> Result<(ShareSnapshot, bool, usize), CollabError> {
        let mut any_redacted = false;
        let mut dropped_opaque: usize = 0;

        let header = self.redact_header(&snapshot.header, &mut any_redacted)?;
        let system_prompt = match &snapshot.system_prompt {
            Some(prompt) => {
                let out = self.redactor.redact_str(prompt)?;
                any_redacted |= out.redacted;
                Some(out.value)
            }
            None => None,
        };

        let mut tools = Vec::with_capacity(snapshot.tools.len());
        for tool in &snapshot.tools {
            let name_out = self.redactor.redact_str(&tool.name)?;
            let desc_out = self.redactor.redact_str(&tool.description)?;
            any_redacted |= name_out.redacted || desc_out.redacted;
            tools.push(ShareToolSummary {
                name: name_out.value,
                description: desc_out.value,
            });
        }

        let mut entries = Vec::with_capacity(snapshot.entries.len());
        for entry in &snapshot.entries {
            entries.push(self.redact_entry(entry, &mut any_redacted, &mut dropped_opaque)?);
        }

        let mut sub_sessions = BTreeMap::new();
        for (sub_key, sub) in &snapshot.sub_sessions {
            let key_out = self.redactor.redact_str(sub_key)?;
            any_redacted |= key_out.redacted;
            let sub_header = self.redact_header(&sub.header, &mut any_redacted)?;
            let mut sub_entries = Vec::with_capacity(sub.entries.len());
            for entry in &sub.entries {
                sub_entries.push(self.redact_entry(
                    entry,
                    &mut any_redacted,
                    &mut dropped_opaque,
                )?);
            }
            if sub_sessions
                .insert(
                    key_out.value.clone(),
                    ShareSubSession {
                        header: sub_header,
                        entries: sub_entries,
                    },
                )
                .is_some()
            {
                return Err(CollabError::RedactionFailed(format!(
                    "redaction caused duplicate sub-session key `{}`",
                    key_out.value
                )));
            }
        }

        Ok((
            ShareSnapshot {
                header,
                system_prompt,
                tools,
                entries,
                sub_sessions,
            },
            any_redacted,
            dropped_opaque,
        ))
    }

    fn redact_header(
        &self,
        header: &ShareHeader,
        any_redacted: &mut bool,
    ) -> Result<ShareHeader, CollabError> {
        let title = match &header.title {
            Some(raw) => {
                let out = self.redactor.redact_str(raw)?;
                *any_redacted |= out.redacted;
                Some(out.value)
            }
            None => None,
        };
        let cwd_out = self.redactor.redact_str(&header.cwd)?;
        *any_redacted |= cwd_out.redacted;
        Ok(ShareHeader {
            session_id: header.session_id,
            title,
            cwd: cwd_out.value,
            created_at_unix_ms: header.created_at_unix_ms,
        })
    }

    fn redact_entry(
        &self,
        entry: &ShareEntry,
        any_redacted: &mut bool,
        dropped_opaque: &mut usize,
    ) -> Result<ShareEntry, CollabError> {
        if entry.provider_payload.is_some() {
            *dropped_opaque = dropped_opaque.saturating_add(1);
        }
        if entry.opaque_extension_data.is_some() {
            *dropped_opaque = dropped_opaque.saturating_add(1);
        }

        let id_out = self.redactor.redact_str(&entry.id)?;
        *any_redacted |= id_out.redacted;
        let parent_id = match &entry.parent_id {
            Some(parent) => {
                let out = self.redactor.redact_str(parent)?;
                *any_redacted |= out.redacted;
                Some(out.value)
            }
            None => None,
        };
        let role_out = self.redactor.redact_str(&entry.role)?;
        *any_redacted |= role_out.redacted;

        let mut blocks = Vec::with_capacity(entry.blocks.len());
        for block in &entry.blocks {
            match block {
                ShareContentBlock::RedactedThinking { .. } => {
                    *dropped_opaque = dropped_opaque.saturating_add(1);
                }
                ShareContentBlock::Text { text } => {
                    let out = self.redactor.redact_str(text)?;
                    *any_redacted |= out.redacted;
                    blocks.push(ShareContentBlock::Text { text: out.value });
                }
                ShareContentBlock::Thinking { thinking } => {
                    let out = self.redactor.redact_str(thinking)?;
                    *any_redacted |= out.redacted;
                    blocks.push(ShareContentBlock::Thinking {
                        thinking: out.value,
                    });
                }
                ShareContentBlock::Image { mime_type, data } => {
                    let mime_out = self.redactor.redact_str(mime_type)?;
                    *any_redacted |= mime_out.redacted;
                    if is_safe_raster_image_mime(&mime_out.value) {
                        let data_out = self.redactor.redact_str(data)?;
                        *any_redacted |= data_out.redacted;
                        blocks.push(ShareContentBlock::Image {
                            mime_type: mime_out.value,
                            data: data_out.value,
                        });
                    } else {
                        // Non-raster / active image types (e.g. `image/svg+xml`) are omitted so
                        // embedded text secrets or SVG markup never escape in shared snapshots.
                        *dropped_opaque = dropped_opaque.saturating_add(1);
                        blocks.push(ShareContentBlock::Text {
                            text: "[non-raster image omitted from share]".to_owned(),
                        });
                    }
                }
                ShareContentBlock::ToolCall {
                    call_id,
                    name,
                    arguments,
                    intent,
                } => {
                    let call_id_out = self.redactor.redact_str(call_id)?;
                    let name_out = self.redactor.redact_str(name)?;
                    let args_out = self.redactor.redact_json_value(arguments)?;
                    *any_redacted |= call_id_out.redacted || name_out.redacted || args_out.redacted;
                    let scrubbed_intent = match intent {
                        Some(raw) => {
                            let out = self.redactor.redact_str(raw)?;
                            *any_redacted |= out.redacted;
                            Some(out.value)
                        }
                        None => None,
                    };
                    blocks.push(ShareContentBlock::ToolCall {
                        call_id: call_id_out.value,
                        name: name_out.value,
                        arguments: args_out.value,
                        intent: scrubbed_intent,
                    });
                }
            }
        }

        Ok(ShareEntry {
            id: id_out.value,
            parent_id,
            role: role_out.value,
            timestamp_unix_ms: entry.timestamp_unix_ms,
            blocks,
            provider_payload: None,
            opaque_extension_data: None,
        })
    }
}

fn is_safe_raster_image_mime(mime_type: &str) -> bool {
    matches!(
        mime_type.trim().to_ascii_lowercase().as_str(),
        "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "image/avif"
    )
}
