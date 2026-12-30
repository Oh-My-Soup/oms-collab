//! Bounded, line-aligned, confined JSONL transcript pager with mandatory pre-egress redaction.
//!
//! [`TranscriptPager`] reads whole JSONL lines strictly within byte windows (`Tail`, `Before`,
//! `After`, or `FromOffset`), opens files exclusively through
//! [`oms_platform_fs_safe::ConfinedRoot`] (preventing symlink escapes and ambient `std::fs`
//! reads, `CS-19`/`CS-48`), substitutes a structured placeholder for any single line exceeding
//! `max_line_bytes`, and unconditionally runs [`PayloadRedactor`] (`oms-redaction-kernel`,
//! `CS-55`) over every page BEFORE returning it for encryption.

use std::io::{Cursor, Read, Seek, SeekFrom};

use oms_contracts::RelativeResourcePath;
use oms_platform_fs_safe::ConfinedRoot;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    collab::protocol::COLLAB_ENTRY_OMITTED_TYPE, error::CollabError, redaction::PayloadRedactor,
};

/// Default UTF-8 byte budget per transcript page (`256 KiB`).
pub const COLLAB_TRANSCRIPT_PAGE_BYTES: usize = 256 * 1024;

/// Hard maximum UTF-8 byte budget per transcript page (`512 KiB`, `CS-37`).
pub const MAX_TRANSCRIPT_PAGE_BYTES: usize = 512 * 1024;

/// Default maximum single JSONL line length sent verbatim (`512 KiB`).
pub const DEFAULT_MAX_TRANSCRIPT_LINE_BYTES: usize = 512 * 1024;

/// Default maximum scan distance while finding the boundary of an oversized line (`64 MiB`).
pub const DEFAULT_MAX_TRANSCRIPT_SCAN_BYTES: u64 = 64 * 1024 * 1024;

/// Chunk size used while scanning backward/forward for a newline delimiter.
const SCAN_CHUNK_BYTES: usize = 64 * 1024;

/// Prefix length hashed into cross-platform file generation identities.
const GENERATION_HEAD_BYTES: usize = 256;

/// Line-aligned byte cursor for [`TranscriptPager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TranscriptCursor {
    /// Read the newest complete lines ending at the last `\n`.
    Tail,
    /// Read whole lines ending strictly at `byte` (must sit on a line boundary).
    Before { byte: u64 },
    /// Read whole lines starting strictly at `byte` (must sit on a line boundary).
    After { byte: u64 },
    /// Read whole lines starting at the first line start at or after `byte`.
    FromOffset { byte: u64 },
}

/// Configured hard byte limits enforced by [`TranscriptPager`] (`CS-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TranscriptPageLimits {
    /// Target UTF-8 byte budget per page (clamped to [`MAX_TRANSCRIPT_PAGE_BYTES`]).
    pub page_bytes: usize,
    /// Maximum single JSONL line length sent verbatim; longer lines become placeholders.
    pub max_line_bytes: usize,
    /// Maximum distance scanned while locating the far newline of an oversized line.
    pub max_scan_bytes: u64,
}

impl Default for TranscriptPageLimits {
    fn default() -> Self {
        Self {
            page_bytes: COLLAB_TRANSCRIPT_PAGE_BYTES,
            max_line_bytes: DEFAULT_MAX_TRANSCRIPT_LINE_BYTES,
            max_scan_bytes: DEFAULT_MAX_TRANSCRIPT_SCAN_BYTES,
        }
    }
}

impl TranscriptPageLimits {
    /// Construct validated limits clamped to hard crate ceilings (`CS-37`).
    pub fn clamped(page_bytes: usize, max_line_bytes: usize, max_scan_bytes: u64) -> Self {
        let clamped_page = page_bytes.clamp(64, MAX_TRANSCRIPT_PAGE_BYTES);
        let clamped_line = max_line_bytes.clamp(64, MAX_TRANSCRIPT_PAGE_BYTES);
        let clamped_scan = max_scan_bytes.clamp(
            u64::try_from(clamped_line).unwrap_or(64),
            DEFAULT_MAX_TRANSCRIPT_SCAN_BYTES,
        );
        Self {
            page_bytes: clamped_page,
            max_line_bytes: clamped_line,
            max_scan_bytes: clamped_scan,
        }
    }
}

/// One bounded, redacted page of whole JSONL transcript lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptPage {
    /// Complete JSONL lines in `[start_byte, end_byte)`, already scrubbed by `oms-redaction-kernel`.
    pub text: String,
    /// Inclusive starting byte offset in the transcript file.
    pub start_byte: u64,
    /// Exclusive ending byte offset in the transcript file.
    pub end_byte: u64,
    /// Total file size in bytes when the page was read.
    pub file_size: u64,
    /// Cross-platform generation tag changing when the file is rewritten from scratch.
    pub generation: String,
    /// `true` when one or more oversized lines were replaced with placeholders.
    pub omitted_oversized_line: bool,
    /// `true` when `oms-redaction-kernel` scrubbed secret material from this page.
    pub redacted: bool,
}

/// Bounded, symlink-confined JSONL transcript pager with mandatory pre-egress redaction.
#[derive(Debug, Clone)]
pub struct TranscriptPager {
    limits: TranscriptPageLimits,
    redactor: PayloadRedactor,
}

impl TranscriptPager {
    /// Create a pager with default limits and a mandatory [`PayloadRedactor`].
    pub fn new(redactor: PayloadRedactor) -> Self {
        Self {
            limits: TranscriptPageLimits::default(),
            redactor,
        }
    }

    /// Create a pager with explicit clamped [`TranscriptPageLimits`] and [`PayloadRedactor`].
    pub fn with_limits(limits: TranscriptPageLimits, redactor: PayloadRedactor) -> Self {
        Self {
            limits: TranscriptPageLimits::clamped(
                limits.page_bytes,
                limits.max_line_bytes,
                limits.max_scan_bytes,
            ),
            redactor,
        }
    }

    /// Borrow the active page limits.
    pub const fn limits(&self) -> &TranscriptPageLimits {
        &self.limits
    }

    /// Borrow the mandatory pre-egress redactor.
    pub const fn redactor(&self) -> &PayloadRedactor {
        &self.redactor
    }

    /// Read one bounded, redacted page from a regular JSONL transcript strictly beneath
    /// `root` using [`ConfinedRoot::open_file_readonly`] (symlink-proof, zero ambient `std::fs`).
    pub fn read_confined_page(
        &self,
        root: &ConfinedRoot,
        relative_path: &RelativeResourcePath,
        cursor: TranscriptCursor,
    ) -> Result<TranscriptPage, CollabError> {
        let mut file = root
            .open_file_readonly(relative_path.as_str())
            .map_err(|err| {
                CollabError::storage(format!("confined transcript open failed: {err}"))
            })?;
        let file_size = file
            .metadata()
            .map_err(|err| CollabError::storage(format!("transcript metadata failed: {err}")))?
            .len();
        self.read_seekable_page(&mut file, file_size, cursor)
    }

    /// Read one bounded, redacted page from an in-memory JSONL byte slice.
    pub fn read_bytes_page(
        &self,
        bytes: &[u8],
        cursor: TranscriptCursor,
    ) -> Result<TranscriptPage, CollabError> {
        let file_size = u64::try_from(bytes.len()).map_err(|_| {
            CollabError::InvalidArgument("transcript byte length overflowed u64".to_owned())
        })?;
        let mut reader = Cursor::new(bytes);
        self.read_seekable_page(&mut reader, file_size, cursor)
    }

    fn read_seekable_page<R: Read + Seek>(
        &self,
        reader: &mut R,
        file_size: u64,
        cursor: TranscriptCursor,
    ) -> Result<TranscriptPage, CollabError> {
        let generation = compute_generation_tag(reader, file_size)?;

        let raw_page = match cursor {
            TranscriptCursor::Tail => self.read_tail(reader, file_size)?,
            TranscriptCursor::Before { byte } => {
                if byte == 0 {
                    RawPage::empty(0)
                } else if byte > file_size {
                    return Err(CollabError::TranscriptChanged(format!(
                        "cursor byte {byte} exceeds transcript size {file_size}"
                    )));
                } else {
                    self.page_ending_at(reader, file_size, byte)?
                }
            }
            TranscriptCursor::After { byte } => self.read_after(reader, file_size, byte)?,
            TranscriptCursor::FromOffset { byte } => {
                self.read_from_offset(reader, file_size, byte)?
            }
        };

        let bounded_page = self.enforce_selected_line_limits(raw_page);
        // Parse and redact complete JSONL records before returning text for encryption. This
        // catches credentials hidden behind JSON escapes while preserving untouched raw records.
        let scrubbed = self.redactor.redact_jsonl_records(&bounded_page.text)?;
        Ok(TranscriptPage {
            text: scrubbed.value,
            start_byte: bounded_page.start_byte,
            end_byte: bounded_page.end_byte,
            file_size,
            generation,
            omitted_oversized_line: bounded_page.omitted_oversized_line,
            redacted: scrubbed.redacted,
        })
    }

    fn read_tail<R: Read + Seek>(
        &self,
        reader: &mut R,
        file_size: u64,
    ) -> Result<RawPage, CollabError> {
        if file_size == 0 {
            return Ok(RawPage::empty(0));
        }
        let page_u64 = u64::try_from(self.limits.page_bytes).unwrap_or(0);
        let window_start = file_size.saturating_sub(page_u64.saturating_add(1));
        let window = read_exact_range(reader, window_start, file_size)?;
        let last_nl = window
            .iter()
            .rposition(|&byte| byte == b'\n')
            .and_then(|idx| window_start.checked_add(u64::try_from(idx).ok()?));

        let newline_pos = if let Some(pos) = last_nl {
            Some(pos)
        } else if window_start > 0 {
            let floor = file_size.saturating_sub(self.limits.max_scan_bytes);
            let found = last_newline_before(reader, window_start, floor)?;
            if found.is_none() && floor > 0 {
                return Err(CollabError::FrameTooLarge {
                    actual_bytes: usize::try_from(self.limits.max_scan_bytes).unwrap_or(usize::MAX),
                    limit_bytes: self.limits.max_line_bytes,
                });
            }
            found
        } else {
            None
        };

        let Some(nl_pos) = newline_pos else {
            return Ok(RawPage::empty(0));
        };
        let end = nl_pos.checked_add(1).ok_or_else(|| {
            CollabError::TranscriptChanged("transcript offset overflowed u64".to_owned())
        })?;
        self.page_ending_at(reader, file_size, end)
    }

    fn page_ending_at<R: Read + Seek>(
        &self,
        reader: &mut R,
        _file_size: u64,
        end: u64,
    ) -> Result<RawPage, CollabError> {
        if end == 0 {
            return Ok(RawPage::empty(0));
        }
        let page_u64 = u64::try_from(self.limits.page_bytes).unwrap_or(0);
        let low = end.saturating_sub(page_u64.saturating_add(1));
        let buf = read_exact_range(reader, low, end)?;
        if buf.last().copied() != Some(b'\n') {
            return Err(CollabError::TranscriptChanged(
                "cursor does not sit on a newline boundary".to_owned(),
            ));
        }

        if end <= page_u64 {
            let text = String::from_utf8_lossy(&buf).into_owned();
            return Ok(RawPage {
                text,
                start_byte: 0,
                end_byte: end,
                omitted_oversized_line: false,
            });
        }

        let prefix_without_last = buf.get(..buf.len().saturating_sub(1)).unwrap_or(&[]);
        if let Some(first_nl) = prefix_without_last.iter().position(|&byte| byte == b'\n') {
            let start_offset = first_nl.saturating_add(1);
            let start_byte = low
                .checked_add(u64::try_from(start_offset).unwrap_or(0))
                .ok_or_else(|| {
                    CollabError::TranscriptChanged("transcript start overflow".to_owned())
                })?;
            let slice = buf.get(start_offset..).unwrap_or(&[]);
            return Ok(RawPage {
                text: String::from_utf8_lossy(slice).into_owned(),
                start_byte,
                end_byte: end,
                omitted_oversized_line: false,
            });
        }

        // The single line ending at `end` is larger than a page: locate its start.
        let floor = end.saturating_sub(self.limits.max_scan_bytes);
        let prev_nl = last_newline_before(reader, low, floor)?;
        if prev_nl.is_none() && floor > 0 {
            return Err(CollabError::FrameTooLarge {
                actual_bytes: usize::try_from(self.limits.max_scan_bytes).unwrap_or(usize::MAX),
                limit_bytes: self.limits.max_line_bytes,
            });
        }
        let line_start = prev_nl.map_or(0, |pos| pos.saturating_add(1));
        self.single_line_page(reader, line_start, end)
    }

    fn read_after<R: Read + Seek>(
        &self,
        reader: &mut R,
        file_size: u64,
        byte: u64,
    ) -> Result<RawPage, CollabError> {
        if byte > file_size {
            return Err(CollabError::TranscriptChanged(format!(
                "cursor byte {byte} exceeds transcript size {file_size}"
            )));
        }
        if byte == file_size {
            return Ok(RawPage::empty(byte));
        }

        let low = byte.saturating_sub(1);
        let page_u64 = u64::try_from(self.limits.page_bytes).unwrap_or(0);
        let high = file_size.min(byte.saturating_add(page_u64));
        let buf = read_exact_range(reader, low, high)?;

        if byte > 0 && buf.first().copied() != Some(b'\n') {
            return Err(CollabError::TranscriptChanged(
                "after-cursor does not start on a line boundary".to_owned(),
            ));
        }

        let body_offset = usize::from(byte > 0);
        let body = buf.get(body_offset..).unwrap_or(&[]);
        if let Some(last_nl) = body.iter().rposition(|&ch| ch == b'\n') {
            let line_len = last_nl.saturating_add(1);
            let end_byte = byte
                .checked_add(u64::try_from(line_len).unwrap_or(0))
                .ok_or_else(|| {
                    CollabError::TranscriptChanged("transcript end overflow".to_owned())
                })?;
            let slice = body.get(..line_len).unwrap_or(&[]);
            return Ok(RawPage {
                text: String::from_utf8_lossy(slice).into_owned(),
                start_byte: byte,
                end_byte,
                omitted_oversized_line: false,
            });
        }

        if high == file_size {
            // Trailing line is still being written without a terminating newline.
            return Ok(RawPage::empty(byte));
        }

        let ceiling = file_size.min(byte.saturating_add(self.limits.max_scan_bytes));
        if let Some(end_nl) = first_newline_from(reader, high, ceiling)? {
            let end_byte = end_nl.checked_add(1).ok_or_else(|| {
                CollabError::TranscriptChanged("transcript end overflow".to_owned())
            })?;
            return self.single_line_page(reader, byte, end_byte);
        }

        if ceiling == file_size {
            Ok(RawPage::empty(byte))
        } else {
            Err(CollabError::FrameTooLarge {
                actual_bytes: usize::try_from(self.limits.max_scan_bytes).unwrap_or(usize::MAX),
                limit_bytes: self.limits.max_line_bytes,
            })
        }
    }

    fn read_from_offset<R: Read + Seek>(
        &self,
        reader: &mut R,
        file_size: u64,
        from_byte: u64,
    ) -> Result<RawPage, CollabError> {
        if from_byte >= file_size {
            return Ok(RawPage::empty(file_size));
        }
        let mut start = from_byte;
        if start > 0 {
            let prev = read_exact_range(reader, start.saturating_sub(1), start)?;
            if prev.first().copied() != Some(b'\n') {
                let ceiling = file_size.min(start.saturating_add(self.limits.max_scan_bytes));
                let Some(next_nl) = first_newline_from(reader, start, ceiling)? else {
                    return if ceiling == file_size {
                        Ok(RawPage::empty(start))
                    } else {
                        Err(CollabError::FrameTooLarge {
                            actual_bytes: usize::try_from(self.limits.max_scan_bytes)
                                .unwrap_or(usize::MAX),
                            limit_bytes: self.limits.max_line_bytes,
                        })
                    };
                };
                start = next_nl.saturating_add(1);
                if start >= file_size {
                    return Ok(RawPage::empty(file_size));
                }
            }
        }
        self.read_after(reader, file_size, start)
    }

    fn enforce_selected_line_limits(&self, raw_page: RawPage) -> RawPage {
        if raw_page.text.is_empty() || raw_page.omitted_oversized_line {
            return raw_page;
        }
        let mut text = String::with_capacity(raw_page.text.len());
        let mut raw_offset = raw_page.start_byte;
        let mut omitted_oversized_line = false;
        for line in raw_page.text.split_inclusive('\n') {
            let line_bytes = line.len();
            if line_bytes > self.limits.max_line_bytes {
                let placeholder = serde_json::json!({
                    "type": "custom_message",
                    "id": format!("omitted-{raw_offset}"),
                    "customType": COLLAB_ENTRY_OMITTED_TYPE,
                    "display": true,
                    "content": format!("[transcript entry, {line_bytes} bytes omitted for collab session: too large to send]"),
                });
                text.push_str(&placeholder.to_string());
                text.push('\n');
                omitted_oversized_line = true;
            } else {
                text.push_str(line);
            }
            raw_offset = raw_offset.saturating_add(u64::try_from(line_bytes).unwrap_or(u64::MAX));
        }
        RawPage {
            text,
            start_byte: raw_page.start_byte,
            end_byte: raw_page.end_byte,
            omitted_oversized_line,
        }
    }

    fn single_line_page<R: Read + Seek>(
        &self,
        reader: &mut R,
        start: u64,
        end: u64,
    ) -> Result<RawPage, CollabError> {
        let len_u64 = end.saturating_sub(start);
        let max_line_u64 = u64::try_from(self.limits.max_line_bytes).unwrap_or(0);
        if len_u64 <= max_line_u64 {
            let bytes = read_exact_range(reader, start, end)?;
            return Ok(RawPage {
                text: String::from_utf8_lossy(&bytes).into_owned(),
                start_byte: start,
                end_byte: end,
                omitted_oversized_line: false,
            });
        }

        let placeholder = serde_json::json!({
            "type": "custom_message",
            "id": format!("omitted-{start}"),
            "customType": COLLAB_ENTRY_OMITTED_TYPE,
            "display": true,
            "content": format!("[transcript entry, {len_u64} bytes omitted for collab session: too large to send]"),
        });
        Ok(RawPage {
            text: format!("{placeholder}\n"),
            start_byte: start,
            end_byte: end,
            omitted_oversized_line: true,
        })
    }
}

struct RawPage {
    text: String,
    start_byte: u64,
    end_byte: u64,
    omitted_oversized_line: bool,
}

impl RawPage {
    const fn empty(at: u64) -> Self {
        Self {
            text: String::new(),
            start_byte: at,
            end_byte: at,
            omitted_oversized_line: false,
        }
    }
}

fn read_exact_range<R: Read + Seek>(
    reader: &mut R,
    start: u64,
    end: u64,
) -> Result<Vec<u8>, CollabError> {
    if end < start {
        return Err(CollabError::InvalidArgument(
            "transcript read end < start".to_owned(),
        ));
    }
    let len_u64 = end.saturating_sub(start);
    let len = usize::try_from(len_u64).map_err(|_| CollabError::FrameTooLarge {
        actual_bytes: usize::MAX,
        limit_bytes: MAX_TRANSCRIPT_PAGE_BYTES,
    })?;
    let max_single_read = MAX_TRANSCRIPT_PAGE_BYTES.saturating_add(16);
    if len > max_single_read {
        return Err(CollabError::FrameTooLarge {
            actual_bytes: len,
            limit_bytes: max_single_read,
        });
    }
    reader
        .seek(SeekFrom::Start(start))
        .map_err(|err| CollabError::storage(format!("transcript seek failed: {err}")))?;
    let mut buf = vec![0_u8; len];
    let mut filled = 0;
    while filled < len {
        let slice = buf.get_mut(filled..).unwrap_or(&mut []);
        let read_n = reader
            .read(slice)
            .map_err(|err| CollabError::storage(format!("transcript read failed: {err}")))?;
        if read_n == 0 {
            return Err(CollabError::TranscriptChanged(
                "transcript file shrank during bounded page read".to_owned(),
            ));
        }
        filled = filled.saturating_add(read_n);
    }
    Ok(buf)
}

fn last_newline_before<R: Read + Seek>(
    reader: &mut R,
    from: u64,
    floor: u64,
) -> Result<Option<u64>, CollabError> {
    let chunk_u64 = u64::try_from(SCAN_CHUNK_BYTES).unwrap_or(65_536);
    let mut end = from;
    while end > floor {
        let start = floor.max(end.saturating_sub(chunk_u64));
        let buf = read_exact_range(reader, start, end)?;
        if let Some(idx) = buf.iter().rposition(|&byte| byte == b'\n') {
            return Ok(start.checked_add(u64::try_from(idx).unwrap_or(0)));
        }
        end = start;
    }
    Ok(None)
}

fn first_newline_from<R: Read + Seek>(
    reader: &mut R,
    from: u64,
    ceiling: u64,
) -> Result<Option<u64>, CollabError> {
    let chunk_u64 = u64::try_from(SCAN_CHUNK_BYTES).unwrap_or(65_536);
    let mut start = from;
    while start < ceiling {
        let end = ceiling.min(start.saturating_add(chunk_u64));
        let buf = read_exact_range(reader, start, end)?;
        if let Some(idx) = buf.iter().position(|&byte| byte == b'\n') {
            return Ok(start.checked_add(u64::try_from(idx).unwrap_or(0)));
        }
        start = end;
    }
    Ok(None)
}

fn compute_generation_tag<R: Read + Seek>(
    reader: &mut R,
    file_size: u64,
) -> Result<String, CollabError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let head_len = file_size.min(u64::try_from(GENERATION_HEAD_BYTES).unwrap_or(256));
    let head = read_exact_range(reader, 0, head_len)?;
    let digest = Sha256::digest(&head);
    let mut hex = String::with_capacity(16);
    for &byte in digest.get(..8).unwrap_or(&[]) {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 0x0f);
        if let Some(&ch) = HEX.get(high) {
            hex.push(char::from(ch));
        }
        if let Some(&ch) = HEX.get(low) {
            hex.push(char::from(ch));
        }
    }
    Ok(hex)
}
