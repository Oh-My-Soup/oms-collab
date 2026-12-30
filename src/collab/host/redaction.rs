//! Pre-egress redaction helpers for [`CollabHost`] state, entries, events, and UI prompts.

use oms_contracts::{EngineEvent, HostUiRequest};
use sha2::{Digest, Sha256};

use super::{CollabHost, peer_state::projected_participants};
use crate::{
    collab::protocol::{CollabEntry, CollabParticipant, CollabSessionState},
    error::CollabError,
};

impl CollabHost {
    pub(super) fn projected_session_state(
        &self,
        joining: &CollabParticipant,
    ) -> Result<CollabSessionState, CollabError> {
        let model = match &self.model {
            Some(text) => Some(self.redactor.redact_str(text)?.value),
            None => None,
        };
        let mut participants =
            projected_participants(self.participants.values().cloned(), joining.clone());
        for participant in &mut participants {
            participant.display_name = self.redactor.redact_str(&participant.display_name)?.value;
        }
        Ok(CollabSessionState {
            session_id: self.config.session_id,
            branch_id: self.config.branch_id,
            is_streaming: self.is_streaming,
            queued_messages: u32::try_from(self.queued_outbound_len()).unwrap_or(u32::MAX),
            model,
            active_run_id: self.active_run_id,
            participants,
        })
    }

    pub(super) fn redact_entry(&self, entry: &CollabEntry) -> Result<CollabEntry, CollabError> {
        let id = self.redact_entry_id(&entry.id)?;
        let parent_id = match &entry.parent_id {
            Some(parent) => Some(self.redact_entry_id(parent)?),
            None => None,
        };
        let entry_type = self.redactor.redact_str(&entry.entry_type)?.value;
        let content = self.redactor.redact_str(&entry.content)?.value;
        let metadata = match &entry.metadata {
            Some(meta) => Some(self.redactor.redact_json_value(meta)?.value),
            None => None,
        };
        Ok(CollabEntry {
            id,
            parent_id,
            entry_type,
            timestamp_unix_ms: entry.timestamp_unix_ms,
            content,
            metadata,
        })
    }

    fn redact_entry_id(&self, id: &str) -> Result<String, CollabError> {
        let scrubbed = self.redactor.redact_str(id)?;
        if !scrubbed.redacted {
            return Ok(id.to_owned());
        }
        let mut hasher = Sha256::new();
        hasher.update(self.room_id.as_str().as_bytes());
        hasher.update([0]);
        hasher.update(id.as_bytes());
        let digest = hasher.finalize();
        let mut opaque = String::with_capacity(44);
        opaque.push_str("redacted-id-");
        for byte in digest.iter().take(16) {
            use std::fmt::Write as _;
            if write!(opaque, "{byte:02x}").is_err() {
                return Err(CollabError::Protocol(
                    "failed to format redacted entry identity".to_owned(),
                ));
            }
        }
        Ok(opaque)
    }

    pub(super) fn redact_engine_event(
        &self,
        event: &EngineEvent,
    ) -> Result<EngineEvent, CollabError> {
        let json = serde_json::to_value(event)
            .map_err(|err| CollabError::Protocol(format!("encode engine event failed: {err}")))?;
        let scrubbed = self.redactor.redact_json_value(&json)?.value;
        serde_json::from_value(scrubbed)
            .map_err(|err| CollabError::Protocol(format!("decode redacted event failed: {err}")))
    }

    pub(super) fn redact_host_ui_request(
        &self,
        request: HostUiRequest,
    ) -> Result<HostUiRequest, CollabError> {
        match request {
            HostUiRequest::SelectOption {
                request_id,
                prompt,
                options,
            } => {
                let mut scrubbed_options = Vec::with_capacity(options.len());
                for option in options {
                    scrubbed_options.push(self.redactor.redact_str(&option)?.value);
                }
                Ok(HostUiRequest::SelectOption {
                    request_id,
                    prompt: self.redactor.redact_str(&prompt)?.value,
                    options: scrubbed_options,
                })
            }
            HostUiRequest::PromptInput {
                request_id,
                prompt,
                placeholder,
            } => Ok(HostUiRequest::PromptInput {
                request_id,
                prompt: self.redactor.redact_str(&prompt)?.value,
                placeholder: match placeholder {
                    Some(text) => Some(self.redactor.redact_str(&text)?.value),
                    None => None,
                },
            }),
            HostUiRequest::Notify {
                request_id,
                title,
                body,
            } => Ok(HostUiRequest::Notify {
                request_id,
                title: self.redactor.redact_str(&title)?.value,
                body: self.redactor.redact_str(&body)?.value,
            }),
        }
    }
}
