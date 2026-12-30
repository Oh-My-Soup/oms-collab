//! Mandatory pre-egress redaction powered by the Verus-verified `oms-redaction-kernel`.
//!
//! Every outbound share snapshot, collab transcript page, and replicated collab frame
//! passes through [`PayloadRedactor`] BEFORE encryption or transmission (`CS-55`).
//! Explicit caller-registered secrets and built-in well-known credential patterns
//! (API keys, bearer/basic tokens with arbitrary horizontal whitespace, JWTs, PEM
//! private keys of any size, embedded URL credentials, and URL `#fragment` keys) are
//! compiled into [`oms_redaction_kernel::LiteralRule`] entries and scrubbed through
//! [`oms_redaction_kernel::redact_multi_whole_exec`] in bounded passes. If detected
//! secrets cannot be completely scrubbed within the hard pass/span limits, redaction
//! fails closed with [`CollabError::RedactionFailed`].

use std::{fmt, ops::Range};

use oms_redaction_kernel::{
    LiteralRule, RedactionKernelError, VerifiedMultiLiteralRedactor, redact_multi_whole_exec,
};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::error::CollabError;

/// Canonical replacement token emitted by pre-egress redaction.
pub const REDACTED_MARKER: &str = "[REDACTED]";

/// Minimum secret literal byte length eligible for literal redaction (`CS-55`).
pub const MIN_REDACTED_SECRET_BYTES: usize = 8;

/// Hard upper bound on literal rules processed per `oms-redaction-kernel` pass (`CS-37`).
pub const MAX_REDACTION_RULES: usize = 256;

/// Hard upper bound on a single redaction pattern length in bytes (`CS-37`).
pub const MAX_REDACTION_PATTERN_BYTES: usize = 4096;

/// Maximum bounded built-in detection passes executed per payload before failing closed (`CS-37`).
pub const MAX_BUILTIN_REDACTION_PASSES: usize = 16;

/// Maximum single detected secret span size chunked across kernel rules (`64 KiB`, `CS-37`).
pub const MAX_CHUNKED_SECRET_SPAN_BYTES: usize = 64 * 1024;

/// Maximum JSON nesting depth traversed during structured redaction (`CS-37`).
pub const MAX_JSON_REDACT_DEPTH: usize = 256;

/// Result of a redaction pass, pairing the scrubbed value with whether any secret was replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionOutput<T> {
    /// Scrubbed payload safe for sealing or emission.
    pub value: T,
    /// `true` when one or more literal rules matched and modified the payload.
    pub redacted: bool,
}

#[derive(Clone)]
struct SecretLiteralRule {
    pattern: Zeroizing<Vec<u8>>,
    replacement: Vec<u8>,
}

/// Mandatory pre-egress payload redactor backed by `oms-redaction-kernel`.
///
/// Explicit secret literals are zeroized on drop and redacted in [`fmt::Debug`] (`CS-54`).
#[derive(Clone)]
pub struct PayloadRedactor {
    explicit_rules: Vec<SecretLiteralRule>,
    detect_builtin_patterns: bool,
}

impl Default for PayloadRedactor {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for PayloadRedactor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PayloadRedactor")
            .field("explicit_rule_count", &self.explicit_rules.len())
            .field("detect_builtin_patterns", &self.detect_builtin_patterns)
            .finish()
    }
}

impl PayloadRedactor {
    /// Create a redactor with built-in secret pattern detection enabled and no explicit literals.
    pub fn new() -> Self {
        Self {
            explicit_rules: Vec::new(),
            detect_builtin_patterns: true,
        }
    }

    /// Create a redactor seeded with caller-registered literal secrets (`>= 8` bytes each).
    ///
    /// Secrets shorter than [`MIN_REDACTED_SECRET_BYTES`] are skipped (`CS-55`) so short
    /// ordinary strings do not corrupt transcripts. Exceeding [`MAX_REDACTION_RULES`] or
    /// [`MAX_REDACTION_PATTERN_BYTES`] fails closed.
    pub fn with_secrets<I, S>(secrets: I) -> Result<Self, CollabError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        let mut redactor = Self::new();
        for secret in secrets {
            redactor.register_secret(secret.as_ref())?;
        }
        Ok(redactor)
    }

    /// Register an additional literal secret to scrub before egress.
    pub fn register_secret(&mut self, secret: &[u8]) -> Result<(), CollabError> {
        if secret.len() < MIN_REDACTED_SECRET_BYTES {
            return Ok(());
        }
        if secret.len() > MAX_REDACTION_PATTERN_BYTES {
            return Err(CollabError::RedactionFailed(format!(
                "secret pattern length {} exceeds maximum of {MAX_REDACTION_PATTERN_BYTES} bytes",
                secret.len()
            )));
        }
        if self
            .explicit_rules
            .iter()
            .any(|existing| existing.pattern.as_slice() == secret)
        {
            return Ok(());
        }
        if self.explicit_rules.len() >= MAX_REDACTION_RULES {
            return Err(CollabError::CapacityExceeded(format!(
                "redactor reached maximum of {MAX_REDACTION_RULES} registered secret rules"
            )));
        }
        self.explicit_rules.push(SecretLiteralRule {
            pattern: Zeroizing::new(secret.to_vec()),
            replacement: REDACTED_MARKER.as_bytes().to_vec(),
        });
        Ok(())
    }

    /// Number of explicitly registered literal secret rules.
    pub fn explicit_rule_count(&self) -> usize {
        self.explicit_rules.len()
    }

    /// Build a Verus-verified streaming redactor for the registered literal rules.
    pub fn streaming_redactor(&self) -> Result<VerifiedMultiLiteralRedactor, CollabError> {
        let rules = self.compiled_explicit_rules();
        VerifiedMultiLiteralRedactor::new(rules, MAX_REDACTION_PATTERN_BYTES)
            .map_err(map_kernel_error)
    }

    /// Scrub arbitrary bytes through [`oms_redaction_kernel::redact_multi_whole_exec`].
    ///
    /// Runs explicit rules first, then built-in credential detection in bounded passes so
    /// explicit rule counts never starve built-in detectors and payloads with >256 secrets or
    /// oversized PEM blocks (>4096 bytes) are completely scrubbed rather than silently skipped.
    /// Fails closed with [`CollabError::RedactionFailed`] if secrets remain after all passes.
    pub fn redact_bytes(&self, input: &[u8]) -> Result<RedactionOutput<Vec<u8>>, CollabError> {
        if input.is_empty() {
            return Ok(RedactionOutput {
                value: Vec::new(),
                redacted: false,
            });
        }

        let mut current = self.redact_explicit_merged(input);
        let mut any_redacted = current.as_slice() != input;

        if self.detect_builtin_patterns {
            let mut completed = false;
            for _ in 0..MAX_BUILTIN_REDACTION_PASSES {
                let scan = extract_builtin_secret_rules(&current, MAX_REDACTION_RULES)?;
                if scan.rules.is_empty() {
                    completed = true;
                    break;
                }
                let next =
                    redact_multi_whole_exec(&scan.rules, &current).map_err(map_kernel_error)?;
                if next == current {
                    return Err(CollabError::RedactionFailed(
                        "redaction pass made no progress while secrets were detected".to_owned(),
                    ));
                }
                any_redacted = true;
                current = next;
                if !scan.more_detected {
                    completed = true;
                    break;
                }
            }

            if !completed {
                // Verify whether any detectable secret still remains before deciding.
                let residual = extract_builtin_secret_rules(&current, 1)?;
                if !residual.rules.is_empty() || residual.more_detected {
                    return Err(CollabError::RedactionFailed(format!(
                        "payload exceeded maximum of {MAX_BUILTIN_REDACTION_PASSES} built-in redaction passes with unscrubbed secrets remaining"
                    )));
                }
            }
        }

        Ok(RedactionOutput {
            value: current,
            redacted: any_redacted,
        })
    }

    /// Scrub UTF-8 text through [`oms_redaction_kernel::redact_multi_whole_exec`].
    pub fn redact_str(&self, input: &str) -> Result<RedactionOutput<String>, CollabError> {
        let result = self.redact_bytes(input.as_bytes())?;
        let text = String::from_utf8(result.value).map_err(|_| {
            CollabError::RedactionFailed(
                "redaction kernel produced non-UTF-8 output for UTF-8 input".to_owned(),
            )
        })?;
        Ok(RedactionOutput {
            value: text,
            redacted: result.redacted,
        })
    }

    /// Scrub all string values and object keys inside a [`serde_json::Value`] up to
    /// [`MAX_JSON_REDACT_DEPTH`].
    pub fn redact_json_value(&self, value: &Value) -> Result<RedactionOutput<Value>, CollabError> {
        self.redact_json_recursive(value, 0)
    }

    /// Scrub complete JSONL records structurally so escaped credentials in decoded object keys
    /// and string values cannot evade detection. Records with no replacements retain their exact
    /// original bytes; changed records are re-encoded while caller-owned file offsets stay intact.
    ///
    /// Non-JSON records are rejected. Besides enforcing the JSONL contract, this prevents a page
    /// boundary from hiding the opening marker of a multiline secret such as a PEM private key.
    pub(crate) fn redact_jsonl_records(
        &self,
        input: &str,
    ) -> Result<RedactionOutput<String>, CollabError> {
        let mut output = String::with_capacity(input.len());
        let mut any_redacted = false;
        for raw_record in input.split_inclusive('\n') {
            let (record, ending) = if let Some(body) = raw_record.strip_suffix("\r\n") {
                (body, "\r\n")
            } else if let Some(body) = raw_record.strip_suffix('\n') {
                (body, "\n")
            } else {
                (raw_record, "")
            };
            if record.is_empty() {
                output.push_str(raw_record);
                continue;
            }
            let value = serde_json::from_str::<Value>(record).map_err(|err| {
                CollabError::RedactionFailed(format!("transcript record is not valid JSON: {err}"))
            })?;
            if !value.is_object() {
                return Err(CollabError::RedactionFailed(
                    "transcript JSONL record must be an object".to_owned(),
                ));
            }
            let scrubbed = self.redact_json_value(&value)?;
            if scrubbed.redacted {
                let encoded = serde_json::to_string(&scrubbed.value).map_err(|err| {
                    CollabError::RedactionFailed(format!(
                        "failed to encode redacted JSONL record: {err}"
                    ))
                })?;
                output.push_str(&encoded);
                output.push_str(ending);
                any_redacted = true;
            } else {
                output.push_str(raw_record);
            }
        }
        Ok(RedactionOutput {
            value: output,
            redacted: any_redacted,
        })
    }

    fn redact_json_recursive(
        &self,
        value: &Value,
        depth: usize,
    ) -> Result<RedactionOutput<Value>, CollabError> {
        if depth > MAX_JSON_REDACT_DEPTH {
            return Err(CollabError::RedactionFailed(format!(
                "JSON nesting depth exceeded maximum of {MAX_JSON_REDACT_DEPTH}"
            )));
        }
        let next_depth = depth.checked_add(1).ok_or_else(|| {
            CollabError::RedactionFailed("JSON nesting depth counter overflowed".to_owned())
        })?;
        match value {
            Value::Null | Value::Bool(_) => Ok(RedactionOutput {
                value: value.clone(),
                redacted: false,
            }),
            Value::Number(number) => {
                let out = self.redact_str(&number.to_string())?;
                Ok(RedactionOutput {
                    value: if out.redacted {
                        Value::String(out.value)
                    } else {
                        value.clone()
                    },
                    redacted: out.redacted,
                })
            }
            Value::String(text) => {
                let out = self.redact_str(text)?;
                Ok(RedactionOutput {
                    value: Value::String(out.value),
                    redacted: out.redacted,
                })
            }
            Value::Array(items) => {
                let mut out_items = Vec::with_capacity(items.len());
                let mut any_redacted = false;
                for item in items {
                    let scrubbed = self.redact_json_recursive(item, next_depth)?;
                    any_redacted |= scrubbed.redacted;
                    out_items.push(scrubbed.value);
                }
                Ok(RedactionOutput {
                    value: Value::Array(out_items),
                    redacted: any_redacted,
                })
            }
            Value::Object(map) => {
                let mut out_map = serde_json::Map::with_capacity(map.len());
                let mut any_redacted = false;
                for (key, val) in map {
                    let scrubbed_key = self.redact_str(key)?;
                    let scrubbed_val = self.redact_json_recursive(val, next_depth)?;
                    any_redacted |= scrubbed_key.redacted || scrubbed_val.redacted;
                    if out_map
                        .insert(scrubbed_key.value.clone(), scrubbed_val.value)
                        .is_some()
                    {
                        return Err(CollabError::RedactionFailed(format!(
                            "redaction caused duplicate JSON object key `{}`",
                            scrubbed_key.value
                        )));
                    }
                }
                Ok(RedactionOutput {
                    value: Value::Object(out_map),
                    redacted: any_redacted,
                })
            }
        }
    }

    fn compiled_explicit_rules(&self) -> Vec<LiteralRule> {
        self.explicit_rules
            .iter()
            .map(|rule| LiteralRule::new(rule.pattern.to_vec(), rule.replacement.clone()))
            .collect()
    }

    fn redact_explicit_merged(&self, input: &[u8]) -> Vec<u8> {
        if self.explicit_rules.is_empty() {
            return input.to_vec();
        }

        // A difference map keeps storage linear in the payload size even when many rules have
        // millions of overlapping matches. KMP makes each per-rule scan linear as well.
        let mut coverage_delta = vec![0_i32; input.len().saturating_add(1)];
        let mut any_match = false;
        for rule in &self.explicit_rules {
            let pattern = rule.pattern.as_slice();
            let failure = kmp_failure_table(pattern);
            let mut matched = 0_usize;
            for (index, &byte) in input.iter().enumerate() {
                while matched > 0 && pattern.get(matched).copied() != Some(byte) {
                    matched = failure.get(matched.saturating_sub(1)).copied().unwrap_or(0);
                }
                if pattern.get(matched).copied() == Some(byte) {
                    matched = matched.saturating_add(1);
                }
                if matched == pattern.len() {
                    let end = index.saturating_add(1);
                    let start = end.saturating_sub(pattern.len());
                    if let Some(delta) = coverage_delta.get_mut(start) {
                        *delta = delta.saturating_add(1);
                    }
                    if let Some(delta) = coverage_delta.get_mut(end) {
                        *delta = delta.saturating_sub(1);
                    }
                    any_match = true;
                    matched = failure.get(matched.saturating_sub(1)).copied().unwrap_or(0);
                }
            }
        }
        if !any_match {
            return input.to_vec();
        }

        let mut output = Vec::with_capacity(input.len());
        let mut active = 0_i32;
        let mut in_match = false;
        let mut cursor = 0_usize;
        for position in 0..input.len() {
            active = active.saturating_add(coverage_delta.get(position).copied().unwrap_or(0));
            if active > 0 && !in_match {
                output.extend_from_slice(input.get(cursor..position).unwrap_or(&[]));
                output.extend_from_slice(REDACTED_MARKER.as_bytes());
                in_match = true;
            } else if active == 0 && in_match {
                cursor = position;
                in_match = false;
            }
        }
        if in_match {
            cursor = input.len();
        }
        output.extend_from_slice(input.get(cursor..).unwrap_or(&[]));
        output
    }
}

fn kmp_failure_table(pattern: &[u8]) -> Vec<usize> {
    let mut failure = vec![0_usize; pattern.len()];
    let mut prefix = 0_usize;
    for index in 1..pattern.len() {
        while prefix > 0 && pattern.get(prefix) != pattern.get(index) {
            prefix = failure.get(prefix.saturating_sub(1)).copied().unwrap_or(0);
        }
        if pattern.get(prefix) == pattern.get(index) {
            prefix = prefix.saturating_add(1);
        }
        if let Some(slot) = failure.get_mut(index) {
            *slot = prefix;
        }
    }
    failure
}

fn map_kernel_error(err: RedactionKernelError) -> CollabError {
    match err {
        RedactionKernelError::EmptyPattern => {
            CollabError::RedactionFailed("empty literal redaction pattern rejected".to_owned())
        }
        RedactionKernelError::PatternTooLong => {
            CollabError::RedactionFailed("literal redaction pattern exceeded length cap".to_owned())
        }
        RedactionKernelError::InvalidMaxPatternLen => {
            CollabError::RedactionFailed("invalid redaction max pattern length".to_owned())
        }
    }
}

struct BuiltinRuleScan {
    rules: Vec<LiteralRule>,
    more_detected: bool,
}

struct RuleCollector {
    rules: Vec<LiteralRule>,
    max_rules: usize,
    more_detected: bool,
    fatal_error: Option<CollabError>,
}

impl RuleCollector {
    fn new(max_rules: usize) -> Self {
        Self {
            rules: Vec::new(),
            max_rules,
            more_detected: false,
            fatal_error: None,
        }
    }

    /// Record a detected secret span, chunking spans `> MAX_REDACTION_PATTERN_BYTES` safely
    /// up to [`MAX_CHUNKED_SECRET_SPAN_BYTES`] and failing closed beyond that ceiling.
    ///
    /// All chunks from one span are reserved atomically. A capacity boundary can therefore
    /// never redact only the PEM header/prefix and make the unredacted remainder undetectable.
    fn push_span(&mut self, span: &[u8]) {
        if self.fatal_error.is_some() || span.len() < MIN_REDACTED_SECRET_BYTES {
            return;
        }
        if span == REDACTED_MARKER.as_bytes() {
            return;
        }
        if span.len() > MAX_CHUNKED_SECRET_SPAN_BYTES {
            self.fatal_error = Some(CollabError::RedactionFailed(format!(
                "detected secret span of {} bytes exceeds chunked redaction ceiling of {MAX_CHUNKED_SECRET_SPAN_BYTES} bytes",
                span.len()
            )));
            return;
        }

        let mut chunks: Vec<&[u8]> = Vec::new();
        if span.len() <= MAX_REDACTION_PATTERN_BYTES {
            chunks.push(span);
        } else {
            let mut start: usize = 0;
            while start < span.len() {
                let remaining = span.len().saturating_sub(start);
                let mut end = if remaining <= MAX_REDACTION_PATTERN_BYTES {
                    span.len()
                } else {
                    let candidate = start.saturating_add(MAX_REDACTION_PATTERN_BYTES);
                    let tail_after = span.len().saturating_sub(candidate);
                    if tail_after < MIN_REDACTED_SECRET_BYTES {
                        span.len().saturating_sub(MIN_REDACTED_SECRET_BYTES)
                    } else {
                        candidate
                    }
                };
                while end > start
                    && end < span.len()
                    && span
                        .get(end)
                        .is_some_and(|byte| (byte & 0b1100_0000) == 0b1000_0000)
                {
                    end = end.saturating_sub(1);
                }
                if end.saturating_sub(start) < MIN_REDACTED_SECRET_BYTES {
                    self.fatal_error = Some(CollabError::RedactionFailed(
                        "unable to split oversized secret span on valid UTF-8 boundary".to_owned(),
                    ));
                    return;
                }
                if let Some(chunk) = span.get(start..end) {
                    chunks.push(chunk);
                }
                start = end;
            }
        }

        let shared_chunk = chunks.iter().any(|chunk| {
            self.rules
                .iter()
                .any(|existing| existing.pattern.as_slice() == *chunk)
        });
        let mut new_chunks: Vec<&[u8]> = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            let already_present = self
                .rules
                .iter()
                .any(|existing| existing.pattern.as_slice() == chunk)
                || new_chunks.contains(&chunk);
            if !already_present {
                new_chunks.push(chunk);
            }
        }
        if self.rules.len().saturating_add(new_chunks.len()) > self.max_rules {
            if shared_chunk {
                self.fatal_error = Some(CollabError::RedactionFailed(
                    "multi-chunk secret overlaps admitted rules without capacity for its complete span"
                        .to_owned(),
                ));
            } else {
                self.more_detected = true;
            }
            return;
        }
        for chunk in new_chunks {
            self.rules.push(LiteralRule::new(
                chunk.to_vec(),
                REDACTED_MARKER.as_bytes().to_vec(),
            ));
        }
    }

    fn finish(self) -> Result<BuiltinRuleScan, CollabError> {
        if let Some(err) = self.fatal_error {
            return Err(err);
        }
        Ok(BuiltinRuleScan {
            rules: self.rules,
            more_detected: self.more_detected,
        })
    }
}

/// Extract concrete secret spans present in `input` as [`LiteralRule`] entries so every
/// replacement is performed by [`oms_redaction_kernel::redact_multi_whole_exec`].
fn extract_builtin_secret_rules(
    input: &[u8],
    max_rules: usize,
) -> Result<BuiltinRuleScan, CollabError> {
    let mut collector = RuleCollector::new(max_rules);

    // 1. PEM private key blocks (chunked safely when > 4096 bytes).
    scan_pem_private_keys(input, &mut collector);

    // 2. Authorization Bearer / Basic tokens (consuming all horizontal whitespace).
    scan_auth_scheme_tokens(input, &mut collector);

    // 3. Well-known API key prefixes (OpenAI, Anthropic, GitHub, GitLab, Slack, Google, AWS, etc.).
    scan_prefixed_tokens(input, &mut collector);

    // 4. Three-segment JWTs (`eyJ<header>.<payload>.<sig>`).
    scan_jwt_tokens(input, &mut collector);

    // 5. Embedded URL userinfo (`://user:pass@`) and URL `#fragment` keys.
    scan_url_credentials_and_fragments(input, &mut collector);

    collector.finish()
}

fn scan_pem_private_keys(input: &[u8], collector: &mut RuleCollector) {
    const BEGIN_PREFIX: &[u8] = b"-----BEGIN ";
    const PRIVATE_KEY_MARKER: &[u8] = b"PRIVATE KEY-----";
    const END_PREFIX: &[u8] = b"-----END ";

    let mut pos: usize = 0;
    while pos < input.len() {
        let Some(rel_begin) = find_subslice(input.get(pos..).unwrap_or(&[]), BEGIN_PREFIX) else {
            break;
        };
        let begin_idx = pos.saturating_add(rel_begin);
        let rest = input.get(begin_idx..).unwrap_or(&[]);
        let header_end_limit = rest.len().min(96);
        if find_subslice(
            rest.get(..header_end_limit).unwrap_or(&[]),
            PRIVATE_KEY_MARKER,
        )
        .is_none()
        {
            pos = begin_idx.saturating_add(BEGIN_PREFIX.len());
            continue;
        }

        let mut end_cursor = begin_idx.saturating_add(BEGIN_PREFIX.len());
        let mut matched_end = None;
        while end_cursor < input.len() {
            let Some(rel_end) = find_subslice(input.get(end_cursor..).unwrap_or(&[]), END_PREFIX)
            else {
                break;
            };
            let end_prefix = end_cursor.saturating_add(rel_end);
            let after_end = input.get(end_prefix..).unwrap_or(&[]);
            if let Some(rel_marker) = find_subslice(
                after_end.get(..after_end.len().min(96)).unwrap_or(&[]),
                PRIVATE_KEY_MARKER,
            ) {
                matched_end = end_prefix
                    .checked_add(rel_marker)
                    .and_then(|value| value.checked_add(PRIVATE_KEY_MARKER.len()));
                break;
            }
            end_cursor = end_prefix.saturating_add(END_PREFIX.len());
        }
        let Some(end) = matched_end else {
            break;
        };
        if let Some(pem_slice) = input.get(begin_idx..end) {
            collector.push_span(pem_slice);
        }
        pos = end;
    }
}

fn scan_auth_scheme_tokens(input: &[u8], collector: &mut RuleCollector) {
    const SCHEMES: &[&[u8]] = &[b"bearer", b"basic"];
    let mut pos: usize = 0;
    while pos < input.len() {
        let rest = input.get(pos..).unwrap_or(&[]);
        let mut matched_scheme_len = None;
        for scheme in SCHEMES {
            if starts_with_ignore_ascii_case(rest, scheme)
                && (pos == 0
                    || !is_ident_byte(input.get(pos.saturating_sub(1)).copied().unwrap_or(b' ')))
            {
                matched_scheme_len = Some(scheme.len());
                break;
            }
        }
        if let Some(scheme_len) = matched_scheme_len {
            let after_scheme = rest.get(scheme_len..).unwrap_or(&[]);
            let ws_len = after_scheme
                .iter()
                .take_while(|byte| matches!(**byte, b' ' | b'\t'))
                .count();
            if ws_len > 0 {
                let after_ws = after_scheme.get(ws_len..).unwrap_or(&[]);
                let tok_len = after_ws
                    .iter()
                    .take_while(|byte| is_header_token_byte(**byte))
                    .count();
                if tok_len >= MIN_REDACTED_SECRET_BYTES {
                    if let Some(span) = after_ws.get(..tok_len) {
                        collector.push_span(span);
                    }
                    pos = pos
                        .saturating_add(scheme_len)
                        .saturating_add(ws_len)
                        .saturating_add(tok_len);
                    continue;
                }
            }
        }
        pos = pos.saturating_add(1);
    }
}

const PREFIXED_TOKEN_PATTERNS: &[(&[u8], usize)] = &[
    (b"sk-proj-", 20),
    (b"sk-ant-", 20),
    (b"sk-live-", 16),
    (b"sk-test-", 16),
    (b"sk-", 20),
    (b"github_pat_", 24),
    (b"ghp_", 16),
    (b"gho_", 16),
    (b"ghu_", 16),
    (b"ghs_", 16),
    (b"ghr_", 16),
    (b"glpat-", 16),
    (b"xoxb-", 16),
    (b"xoxp-", 16),
    (b"xoxa-", 16),
    (b"xoxr-", 16),
    (b"AIza", 24),
    (b"AKIA", 20),
    (b"ASIA", 20),
    (b"npm_", 16),
    (b"pypi-", 16),
];

fn scan_prefixed_tokens(input: &[u8], collector: &mut RuleCollector) {
    scan_prefixed_tokens_inner(input, collector, true);
}

fn scan_prefixed_tokens_inner(
    input: &[u8],
    collector: &mut RuleCollector,
    require_identifier_boundary: bool,
) {
    let mut pos: usize = 0;
    while pos < input.len() {
        let rest = input.get(pos..).unwrap_or(&[]);
        let prev_is_ident = require_identifier_boundary
            && pos > 0
            && is_ident_byte(input.get(pos.saturating_sub(1)).copied().unwrap_or(b' '));
        let mut advanced = false;
        if !prev_is_ident {
            for (prefix, min_total_len) in PREFIXED_TOKEN_PATTERNS {
                if rest.starts_with(prefix) {
                    let tok_len = rest.iter().take_while(|byte| is_token_byte(**byte)).count();
                    if tok_len >= *min_total_len {
                        if let Some(span) = rest.get(..tok_len) {
                            collector.push_span(span);
                        }
                        pos = pos.saturating_add(tok_len);
                        advanced = true;
                        break;
                    }
                }
            }
        }
        if !advanced {
            pos = pos.saturating_add(1);
        }
    }
}

fn scan_jwt_tokens(input: &[u8], collector: &mut RuleCollector) {
    let mut pos: usize = 0;
    while pos < input.len() {
        let rest = input.get(pos..).unwrap_or(&[]);
        let prev_is_b64 = pos > 0
            && is_jwt_segment_byte(input.get(pos.saturating_sub(1)).copied().unwrap_or(b' '));
        if !prev_is_b64 && rest.starts_with(b"eyJ") {
            if let Some(jwt_len) = match_jwt_prefix(rest) {
                if let Some(span) = rest.get(..jwt_len) {
                    collector.push_span(span);
                }
                pos = pos.saturating_add(jwt_len);
                continue;
            }
        }
        pos = pos.saturating_add(1);
    }
}

/// Match a three-segment base64url JWT (`eyJ<hdr>.<payload>.<sig>`) at the start of `bytes`.
pub(crate) fn match_jwt_prefix(bytes: &[u8]) -> Option<usize> {
    if !bytes.starts_with(b"eyJ") {
        return None;
    }
    let seg1_len = bytes
        .iter()
        .take_while(|byte| is_jwt_segment_byte(**byte))
        .count();
    if seg1_len < 8 || bytes.get(seg1_len) != Some(&b'.') {
        return None;
    }
    let seg2_start = seg1_len.checked_add(1)?;
    let seg2_slice = bytes.get(seg2_start..)?;
    let seg2_len = seg2_slice
        .iter()
        .take_while(|byte| is_jwt_segment_byte(**byte))
        .count();
    if seg2_len < 4 || seg2_slice.get(seg2_len) != Some(&b'.') {
        return None;
    }
    let seg3_start = seg2_start.checked_add(seg2_len)?.checked_add(1)?;
    let seg3_slice = bytes.get(seg3_start..)?;
    let seg3_len = seg3_slice
        .iter()
        .take_while(|byte| is_jwt_segment_byte(**byte))
        .count();
    if seg3_len < 8 {
        return None;
    }
    let total = seg3_start.checked_add(seg3_len)?;
    // Ensure a fourth `.segment` doesn't accidentally truncate a dotted identifier.
    if bytes.get(total) == Some(&b'.') {
        return None;
    }
    Some(total)
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedUrlToken {
    pub(crate) len: usize,
    pub(crate) userinfo: Option<Range<usize>>,
    pub(crate) path_and_query: Option<Range<usize>>,
    pub(crate) fragment: Option<Range<usize>>,
}

/// Parse one HTTP/WebSocket URL token at `start`, retaining bracketed IPv6 authorities while
/// stopping at surrounding prose/JSON delimiters.
pub(crate) fn parse_url_token(input: &[u8], start: usize) -> Option<ParsedUrlToken> {
    const SCHEMES: &[&[u8]] = &[b"https://", b"http://", b"wss://", b"ws://"];
    let rest = input.get(start..)?;
    let scheme_len = SCHEMES
        .iter()
        .find(|scheme| starts_with_ignore_ascii_case(rest, scheme))?
        .len();
    let mut cursor = scheme_len;
    let mut inside_ipv6_brackets = false;
    while let Some(&byte) = rest.get(cursor) {
        if byte.is_ascii_whitespace() || matches!(byte, b'"' | b'\'' | b'<' | b'>' | b')') {
            break;
        }
        if byte == b'\\' {
            let run_start = cursor;
            while rest.get(cursor) == Some(&b'\\') {
                cursor = cursor.saturating_add(1);
            }
            if rest.get(cursor) == Some(&b'"') {
                // Retain complete escaped backslashes belonging to the URL, but exclude the
                // final escape that introduces a quoted prose delimiter. This keeps serialized
                // JSON valid when the URL fragment is replaced.
                let run_len = cursor.saturating_sub(run_start);
                cursor = if run_len % 2 == 0 {
                    cursor
                } else {
                    cursor.saturating_sub(1)
                };
                break;
            }
            continue;
        }
        if byte == b'[' {
            inside_ipv6_brackets = true;
        } else if byte == b']' {
            if inside_ipv6_brackets {
                inside_ipv6_brackets = false;
            } else {
                break;
            }
        }
        cursor = cursor.saturating_add(1);
    }
    if cursor <= scheme_len {
        return None;
    }
    let token = rest.get(..cursor)?;
    let authority_end = token
        .iter()
        .enumerate()
        .skip(scheme_len)
        .find(|(_, byte)| matches!(**byte, b'/' | b'?' | b'#'))
        .map_or(cursor, |(index, _)| index);
    let authority = token.get(scheme_len..authority_end).unwrap_or(&[]);
    let userinfo = authority
        .iter()
        .rposition(|byte| *byte == b'@')
        .filter(|at| *at > 0)
        .map(|at| scheme_len..scheme_len.saturating_add(at));
    let fragment_start = token.iter().position(|byte| *byte == b'#');
    let path_and_query = (authority_end < fragment_start.unwrap_or(cursor))
        .then_some(authority_end..fragment_start.unwrap_or(cursor));
    let fragment = fragment_start.and_then(|hash| {
        let start = hash.saturating_add(1);
        (start < cursor).then_some(start..cursor)
    });
    Some(ParsedUrlToken {
        len: cursor,
        userinfo,
        path_and_query,
        fragment,
    })
}

fn prefixed_token_ranges(input: &[u8], require_identifier_boundary: bool) -> Vec<Range<usize>> {
    let mut ranges = Vec::new();
    let mut pos = 0;
    while pos < input.len() {
        let rest = input.get(pos..).unwrap_or(&[]);
        let prev_is_ident = require_identifier_boundary
            && pos > 0
            && is_ident_byte(input.get(pos.saturating_sub(1)).copied().unwrap_or(b' '));
        let mut matched = false;
        if !prev_is_ident {
            for (prefix, min_total_len) in PREFIXED_TOKEN_PATTERNS {
                if rest.starts_with(prefix) {
                    let len = rest.iter().take_while(|byte| is_token_byte(**byte)).count();
                    if len >= *min_total_len {
                        ranges.push(pos..pos.saturating_add(len));
                        pos = pos.saturating_add(len);
                        matched = true;
                        break;
                    }
                }
            }
        }
        if !matched {
            pos = pos.saturating_add(1);
        }
    }
    ranges
}

fn percent_decoded_ranges(input: &[u8]) -> (Vec<u8>, Vec<Range<usize>>) {
    let mut decoded = Vec::with_capacity(input.len());
    let mut mapping = Vec::with_capacity(input.len());
    let mut pos = 0;
    while pos < input.len() {
        if input.get(pos) == Some(&b'%') {
            if let (Some(high), Some(low)) = (
                input
                    .get(pos.saturating_add(1))
                    .and_then(|byte| hex_value(*byte)),
                input
                    .get(pos.saturating_add(2))
                    .and_then(|byte| hex_value(*byte)),
            ) {
                decoded.push((high << 4) | low);
                mapping.push(pos..pos.saturating_add(3));
                pos = pos.saturating_add(3);
                continue;
            }
        }
        decoded.push(*input.get(pos).unwrap_or(&0));
        mapping.push(pos..pos.saturating_add(1));
        pos = pos.saturating_add(1);
    }
    (decoded, mapping)
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(byte.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(byte.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

fn component_sensitive_ranges(component: &[u8]) -> Vec<Range<usize>> {
    let mut ranges = prefixed_token_ranges(component, false);
    let (decoded, mapping) = percent_decoded_ranges(component);
    for decoded_range in prefixed_token_ranges(&decoded, false) {
        if let (Some(first), Some(last)) = (
            mapping.get(decoded_range.start),
            mapping.get(decoded_range.end.saturating_sub(1)),
        ) {
            ranges.push(first.start..last.end);
        }
    }
    ranges.sort_by_key(|range| range.start);
    ranges.dedup_by(|left, right| left.start == right.start && left.end == right.end);
    ranges
}

pub(crate) fn parsed_url_sensitive_ranges(
    token: &[u8],
    parsed: &ParsedUrlToken,
) -> Vec<Range<usize>> {
    let mut ranges = Vec::new();
    if let Some(userinfo) = &parsed.userinfo {
        ranges.push(userinfo.clone());
    }
    if let Some(component) = &parsed.path_and_query {
        if let Some(bytes) = token.get(component.clone()) {
            for range in component_sensitive_ranges(bytes) {
                ranges.push(
                    component.start.saturating_add(range.start)
                        ..component.start.saturating_add(range.end),
                );
            }
        }
    }
    if let Some(fragment) = &parsed.fragment {
        ranges.push(fragment.clone());
    }
    ranges.sort_by_key(|range| range.start);
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if let Some(last) = merged.last_mut() {
            if range.start <= last.end {
                last.end = last.end.max(range.end);
                continue;
            }
        }
        merged.push(range);
    }
    merged
}

fn scan_url_credentials_and_fragments(input: &[u8], collector: &mut RuleCollector) {
    let mut pos: usize = 0;
    while pos < input.len() {
        let Some(parsed) = parse_url_token(input, pos) else {
            pos = pos.saturating_add(1);
            continue;
        };
        let token = input
            .get(pos..pos.saturating_add(parsed.len))
            .unwrap_or(&[]);
        for range in parsed_url_sensitive_ranges(token, &parsed) {
            if let Some(secret) = token.get(range) {
                collector.push_span(secret);
            }
        }
        pos = pos.saturating_add(parsed.len);
    }
}
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn starts_with_ignore_ascii_case(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

const fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

const fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

const fn is_header_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

const fn is_jwt_segment_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}
