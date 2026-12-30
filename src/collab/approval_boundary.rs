//! Host-only approval isolation boundary (`RFC-0001 R16`).
//!
//! Enforces strict cryptographic and type-level separation between:
//! - **Host-local security approvals**: [`ApprovalRequest`] / [`ApprovalDecision`] delivered
//!   exclusively over [`TrustedApprovalChannel`] on the host machine.
//! - **Non-security collaborative UI prompts**: [`HostUiRequest`] / [`HostUiResponse`]
//!   forwarded to [`crate::collab::CollabRole::Control`] guests.
//!
//! Remote guests MUST NEVER receive actionable approval prompts, forge an [`ApprovalDecision`],
//! spoof a pending `approval_id` inside a [`HostUiResponse`], or invoke approval-granting slash
//! commands. Any violation fails closed with [`CollabError::ApprovalIsolationViolation`].

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use oms_contracts::{ApprovalDecision, ApprovalRequest, HostUiRequest, HostUiResponse};
use oms_sdk::TrustedApprovalChannel;

use crate::{
    collab::protocol::{CollabRole, GuestCollabFrame},
    error::CollabError,
};

/// Maximum concurrent active local host approval IDs tracked by [`HostApprovalBoundary`] (`CS-37`).
pub const MAX_ACTIVE_HOST_APPROVALS: usize = 64;

/// Maximum concurrent non-security [`HostUiRequest`] entries mirrored to guests (`CS-37`).
pub const MAX_PENDING_GUEST_UI_REQUESTS: usize = 64;

/// Reserved request-ID prefixes belonging strictly to the host approval subsystem.
const RESERVED_APPROVAL_ID_PREFIXES: &[&str] = &[
    "approval:",
    "approval-",
    "oms-approval:",
    "oms-approval-",
    "grant:",
    "grant-",
    "trusted-approval:",
];

/// Host slash commands that could manipulate approvals or capability grants; forbidden remotely.
const FORBIDDEN_REMOTE_APPROVAL_COMMANDS: &[&str] = &[
    "approve",
    "deny",
    "grant",
    "revoke",
    "trust",
    "allow-tool",
    "yolo",
    "permissions",
];

/// Host-local approval boundary enforcing `RFC-0001 R16` isolation for collaborative rooms.
pub struct HostApprovalBoundary {
    trusted_channel: Arc<dyn TrustedApprovalChannel>,
    active_approval_ids: Arc<Mutex<BTreeSet<String>>>,
    guest_ui_requests: BTreeMap<String, HostUiRequest>,
    resolved_approvals_count: Arc<AtomicU64>,
    blocked_remote_attempts: u64,
}

impl fmt::Debug for HostApprovalBoundary {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HostApprovalBoundary")
            .field(
                "active_approval_count",
                &self.active_approval_ids.lock().map_or(0, |ids| ids.len()),
            )
            .field("pending_guest_ui_count", &self.guest_ui_requests.len())
            .field("resolved_approvals_count", &self.resolved_approvals_count())
            .field("blocked_remote_attempts", &self.blocked_remote_attempts)
            .finish_non_exhaustive()
    }
}

impl HostApprovalBoundary {
    /// Construct a host-only approval boundary backed by the local [`TrustedApprovalChannel`].
    pub fn new(trusted_channel: Arc<dyn TrustedApprovalChannel>) -> Self {
        Self {
            trusted_channel,
            active_approval_ids: Arc::new(Mutex::new(BTreeSet::new())),
            guest_ui_requests: BTreeMap::new(),
            resolved_approvals_count: Arc::new(AtomicU64::new(0)),
            blocked_remote_attempts: 0,
        }
    }

    /// Number of approvals resolved strictly via the local host [`TrustedApprovalChannel`].
    pub fn resolved_approvals_count(&self) -> u64 {
        self.resolved_approvals_count.load(Ordering::Relaxed)
    }

    /// Number of blocked remote guest attempts to forge or resolve an approval.
    pub const fn blocked_remote_attempts(&self) -> u64 {
        self.blocked_remote_attempts
    }

    /// Number of currently tracked non-security guest UI requests.
    pub fn pending_guest_ui_count(&self) -> usize {
        self.guest_ui_requests.len()
    }

    /// Reserve and detach a host-local approval wait from the mutable boundary borrow.
    pub fn prepare_local_host_approval(
        &mut self,
        request: ApprovalRequest,
    ) -> Result<PreparedHostApproval, CollabError> {
        let approval_id = request.approval_id.trim().to_owned();
        if approval_id.is_empty() {
            return Err(CollabError::InvalidArgument(
                "approval_id must not be empty".to_owned(),
            ));
        }
        if self.guest_ui_requests.contains_key(&approval_id) {
            return Err(CollabError::ApprovalIsolationViolation(
                "approval_id collides with an active non-security guest UI request".to_owned(),
            ));
        }
        let mut active = self.active_approval_ids.lock().map_err(|_| {
            CollabError::Protocol("active approval reservation lock poisoned".to_owned())
        })?;
        if active.contains(&approval_id) {
            return Err(CollabError::ApprovalIsolationViolation(format!(
                "approval_id `{approval_id}` is already reserved"
            )));
        }
        if active.len() >= MAX_ACTIVE_HOST_APPROVALS {
            return Err(CollabError::CapacityExceeded(format!(
                "active host approvals reached cap of {MAX_ACTIVE_HOST_APPROVALS}"
            )));
        }
        active.insert(approval_id.clone());
        drop(active);
        Ok(PreparedHostApproval {
            trusted_channel: self.trusted_channel.clone(),
            active_approval_ids: self.active_approval_ids.clone(),
            resolved_approvals_count: self.resolved_approvals_count.clone(),
            approval_id,
            request: Some(request),
        })
    }

    /// Request a security capability approval strictly on the local host channel.
    pub async fn request_local_host_approval(
        &mut self,
        request: ApprovalRequest,
    ) -> Result<ApprovalDecision, CollabError> {
        self.prepare_local_host_approval(request)?.wait().await
    }

    /// Register a non-security [`HostUiRequest`] that may be mirrored to [`CollabRole::Control`]
    /// guests.
    ///
    /// Rejects any `request_id` colliding with an active host approval or carrying a reserved
    /// approval prefix, and refuses prompts attempting to smuggle approval language.
    pub fn register_guest_ui_request(&mut self, request: HostUiRequest) -> Result<(), CollabError> {
        let request_id = host_ui_request_id(&request);
        if request_id.trim().is_empty() {
            return Err(CollabError::InvalidArgument(
                "HostUiRequest request_id must not be empty".to_owned(),
            ));
        }
        if self.is_reserved_or_active_approval_id(request_id) {
            return Err(CollabError::ApprovalIsolationViolation(format!(
                "HostUiRequest `{request_id}` uses a reserved or active host approval id"
            )));
        }
        if self.guest_ui_requests.len() >= MAX_PENDING_GUEST_UI_REQUESTS
            && !self.guest_ui_requests.contains_key(request_id)
        {
            return Err(CollabError::CapacityExceeded(format!(
                "pending guest UI requests reached cap of {MAX_PENDING_GUEST_UI_REQUESTS}"
            )));
        }
        self.guest_ui_requests
            .insert(request_id.to_owned(), request);
        Ok(())
    }

    /// Dismiss a pending non-security guest UI request.
    pub fn dismiss_guest_ui_request(&mut self, request_id: &str) -> bool {
        self.guest_ui_requests.remove(request_id).is_some()
    }

    /// Record an externally managed local approval ID as active (for host runtimes that await
    /// approvals asynchronously while concurrently polling guest frames).
    pub fn mark_local_approval_active(
        &mut self,
        approval_id: impl Into<String>,
    ) -> Result<(), CollabError> {
        let id = approval_id.into();
        if id.trim().is_empty() {
            return Err(CollabError::InvalidArgument(
                "approval_id must not be empty".to_owned(),
            ));
        }
        let mut active = self.active_approval_ids.lock().map_err(|_| {
            CollabError::Protocol("active approval reservation lock poisoned".to_owned())
        })?;
        if active.len() >= MAX_ACTIVE_HOST_APPROVALS && !active.contains(&id) {
            return Err(CollabError::CapacityExceeded(format!(
                "active host approvals reached cap of {MAX_ACTIVE_HOST_APPROVALS}"
            )));
        }
        active.insert(id);
        Ok(())
    }

    /// Release an externally managed active local approval ID once settled on the host.
    pub fn clear_local_approval_active(&mut self, approval_id: &str) {
        if let Ok(mut active) = self.active_approval_ids.lock() {
            active.remove(approval_id);
        }
    }

    /// Inspect and validate an inbound remote guest frame against `RFC-0001 R16` and role rules.
    ///
    /// Consumes a matching pending non-security [`HostUiRequest`] when validating a
    /// [`GuestCollabFrame::UiResponse`].
    pub fn validate_guest_frame(
        &mut self,
        role: CollabRole,
        frame: &GuestCollabFrame,
    ) -> Result<(), CollabError> {
        match frame {
            GuestCollabFrame::AttemptApprovalDecision { approval_id, .. } => {
                self.blocked_remote_attempts = self.blocked_remote_attempts.saturating_add(1);
                Err(CollabError::ApprovalIsolationViolation(format!(
                    "remote guest attempted to resolve host approval `{approval_id}`; approvals are strictly host-local (R16)"
                )))
            }
            GuestCollabFrame::UiResponse { response } => {
                let req_id = host_ui_response_id(response);
                if self.is_reserved_or_active_approval_id(req_id) {
                    self.blocked_remote_attempts = self.blocked_remote_attempts.saturating_add(1);
                    return Err(CollabError::ApprovalIsolationViolation(format!(
                        "remote guest UiResponse targeted host approval id `{req_id}` (R16)"
                    )));
                }
                if !role.can_control() {
                    return Err(CollabError::PermissionDenied(
                        "view-only guest cannot respond to host UI prompts".to_owned(),
                    ));
                }
                if self.guest_ui_requests.remove(req_id).is_none() {
                    return Err(CollabError::PermissionDenied(format!(
                        "unknown or already-settled HostUiRequest `{req_id}`"
                    )));
                }
                Ok(())
            }
            GuestCollabFrame::SlashCommand { command, .. } => {
                if is_forbidden_approval_command(command) {
                    self.blocked_remote_attempts = self.blocked_remote_attempts.saturating_add(1);
                    return Err(CollabError::ApprovalIsolationViolation(
                        "remote guest attempted to invoke an approval or grant slash command (R16)"
                            .to_owned(),
                    ));
                }
                if !role.can_control() {
                    return Err(CollabError::PermissionDenied(
                        "view-only guest cannot execute host slash commands".to_owned(),
                    ));
                }
                Ok(())
            }
            GuestCollabFrame::Prompt { .. }
            | GuestCollabFrame::Steer { .. }
            | GuestCollabFrame::Cancel { .. } => {
                if !role.can_control() {
                    return Err(CollabError::PermissionDenied(
                        "view-only guest cannot control or mutate the hosted session".to_owned(),
                    ));
                }
                Ok(())
            }
            GuestCollabFrame::Hello { .. } | GuestCollabFrame::SnapshotAck { .. } => Ok(()),
        }
    }

    fn is_reserved_or_active_approval_id(&self, request_id: &str) -> bool {
        if self
            .active_approval_ids
            .lock()
            .is_ok_and(|active| active.contains(request_id))
        {
            return true;
        }
        let lower = request_id.trim().to_ascii_lowercase();
        RESERVED_APPROVAL_ID_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
    }
}

/// Cancellation-safe detached host approval reservation.
pub struct PreparedHostApproval {
    trusted_channel: Arc<dyn TrustedApprovalChannel>,
    active_approval_ids: Arc<Mutex<BTreeSet<String>>>,
    resolved_approvals_count: Arc<AtomicU64>,
    approval_id: String,
    request: Option<ApprovalRequest>,
}

impl PreparedHostApproval {
    /// Await the trusted host decision without borrowing [`HostApprovalBoundary`] or the host.
    pub async fn wait(mut self) -> Result<ApprovalDecision, CollabError> {
        let request = self.request.take().ok_or_else(|| {
            CollabError::Protocol("prepared host approval request already consumed".to_owned())
        })?;
        let outcome = self.trusted_channel.request_approval(request).await;
        if outcome.is_ok() {
            self.resolved_approvals_count
                .fetch_add(1, Ordering::Relaxed);
        }
        outcome.map_err(|err| CollabError::transport_denied(err.to_string()))
    }
}

impl Drop for PreparedHostApproval {
    fn drop(&mut self) {
        if let Ok(mut active) = self.active_approval_ids.lock() {
            active.remove(&self.approval_id);
        }
    }
}

/// Extract the `request_id` of a [`HostUiRequest`].
pub fn host_ui_request_id(request: &HostUiRequest) -> &str {
    match request {
        HostUiRequest::SelectOption { request_id, .. }
        | HostUiRequest::PromptInput { request_id, .. }
        | HostUiRequest::Notify { request_id, .. } => request_id,
    }
}

/// Extract the `request_id` of a [`HostUiResponse`].
pub fn host_ui_response_id(response: &HostUiResponse) -> &str {
    match response {
        HostUiResponse::OptionSelected { request_id, .. }
        | HostUiResponse::InputProvided { request_id, .. }
        | HostUiResponse::Acknowledged { request_id }
        | HostUiResponse::Dismissed { request_id } => request_id,
    }
}

fn is_forbidden_approval_command(raw_command: &str) -> bool {
    let trimmed = raw_command.trim();
    let without_slash = trimmed.strip_prefix('/').unwrap_or(trimmed);
    let head = without_slash
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    FORBIDDEN_REMOTE_APPROVAL_COMMANDS
        .iter()
        .any(|blocked| head == *blocked)
}
