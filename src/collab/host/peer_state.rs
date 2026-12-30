//! Per-peer session state, bounded unicast queues, revocable invites, and ack-paced snapshot
//! streaming for [`crate::collab::CollabHost`].

use std::collections::VecDeque;

use crate::{
    collab::{
        crypto::{CollabEnvelopeCipher, CollabRoomKey, CollabWriteToken},
        identity::{CollabInviteId, CollabVerifyingKey},
        protocol::{
            CollabEntry, CollabParticipant, CollabRole, DEFAULT_SNAPSHOT_ACK_WINDOW,
            SNAPSHOT_CHUNK_MAX_ENTRIES, SNAPSHOT_CHUNK_TARGET_BYTES,
        },
        relay::RelayEnvelopeDelivery,
    },
    error::CollabError,
};

/// Outbound envelope tagged with a strictly monotonic host enqueue order so draining across
/// broadcast and per-peer queues preserves causal ordering (e.g. `Rekey` before post-rekey
/// broadcasts).
#[derive(Debug, Clone)]
pub(super) struct QueuedDelivery {
    pub(super) enqueue_order: u64,
    pub(super) delivery: RelayEnvelopeDelivery,
}

/// Outbound peer-unicast envelope tagged with key-install ordering and whether it is a
/// coalescible `Rekey` frame.
#[derive(Debug, Clone)]
pub(super) struct QueuedPeerDelivery {
    pub(super) is_rekey: bool,
    /// Earliest broadcast enqueue order that must wait for this key installation to drain.
    pub(super) key_install_barrier_order: Option<u64>,
    pub(super) queued: QueuedDelivery,
}

/// Outbound room-wide broadcast envelope paired with its already-redacted serialized wire
/// plaintext so consecutive revocation rotations can atomically drop superseded `State`
/// snapshots and re-seal remaining undrained broadcasts under the active epoch (`CS-37`).
#[derive(Debug, Clone)]
pub(super) struct QueuedBroadcast {
    pub(super) is_state_frame: bool,
    pub(super) redacted_plaintext: Vec<u8>,
    pub(super) queued: QueuedDelivery,
}

/// Individually revocable single-use invite credential minted by [`crate::collab::CollabHost`].
#[derive(Debug, Clone)]
pub(super) struct IssuedInvite {
    pub(super) invite_key: CollabRoomKey,
    pub(super) role: CollabRole,
    pub(super) write_token: Option<CollabWriteToken>,
    pub(super) claimed_by_peer: Option<u32>,
    pub(super) revoked: bool,
}

/// Ack-paced snapshot chunk transfer state for one joining guest (`CS-37`).
#[derive(Debug)]
pub(super) struct PendingSnapshotStream {
    remaining_chunks: VecDeque<(u32, Vec<CollabEntry>)>,
    total_chunks: u32,
    sent_chunks: u32,
    acked_chunks: u32,
    ack_window: usize,
}

impl PendingSnapshotStream {
    /// Construct a new ack-paced stream from pre-partitioned snapshot chunks.
    pub(super) fn new(
        chunks: Vec<Vec<CollabEntry>>,
        max_outbound_queue: usize,
    ) -> Result<Self, CollabError> {
        let total_chunks = u32::try_from(chunks.len()).map_err(|_| {
            CollabError::CapacityExceeded("snapshot chunk count overflowed u32".to_owned())
        })?;
        let mut remaining_chunks = VecDeque::with_capacity(chunks.len());
        for (idx, entries) in chunks.into_iter().enumerate() {
            let chunk_index = u32::try_from(idx).map_err(|_| {
                CollabError::CapacityExceeded("snapshot chunk index overflowed u32".to_owned())
            })?;
            remaining_chunks.push_back((chunk_index, entries));
        }
        let ack_window = max_outbound_queue
            .saturating_sub(1)
            .clamp(1, DEFAULT_SNAPSHOT_ACK_WINDOW);
        Ok(Self {
            remaining_chunks,
            total_chunks,
            sent_chunks: 0,
            acked_chunks: 0,
            ack_window,
        })
    }

    /// Number of snapshot chunks currently in flight (sent but not yet acknowledged).
    pub(super) fn in_flight(&self) -> usize {
        usize::try_from(self.sent_chunks.saturating_sub(self.acked_chunks)).unwrap_or(usize::MAX)
    }

    /// Peek at the next unsent `(chunk_index, entries, is_final)` without mutating state.
    pub(super) fn peek_next(&self) -> Option<(u32, &[CollabEntry], bool)> {
        let (chunk_index, entries) = self.remaining_chunks.front()?;
        let is_final = chunk_index.checked_add(1) == Some(self.total_chunks);
        Some((*chunk_index, entries.as_slice(), is_final))
    }

    /// Commit sending the peeked front chunk after sealing succeeded.
    pub(super) fn mark_front_sent(&mut self) -> Result<(), CollabError> {
        let next_sent = self.sent_chunks.checked_add(1).ok_or_else(|| {
            CollabError::CapacityExceeded("sent snapshot chunk counter overflowed".to_owned())
        })?;
        let _ = self.remaining_chunks.pop_front();
        self.sent_chunks = next_sent;
        Ok(())
    }

    /// Validate and record a guest `SnapshotAck { chunks_received }`.
    pub(super) fn record_ack(&mut self, chunks_received: u32) -> Result<(), CollabError> {
        if chunks_received > self.sent_chunks {
            return Err(CollabError::Protocol(format!(
                "guest acknowledged {chunks_received} snapshot chunks, exceeding {} sent",
                self.sent_chunks
            )));
        }
        if chunks_received > self.acked_chunks {
            self.acked_chunks = chunks_received;
        }
        Ok(())
    }

    /// Whether another chunk may be pushed under the ack window.
    pub(super) fn can_send_more(&self) -> bool {
        !self.remaining_chunks.is_empty() && self.in_flight() < self.ack_window
    }

    /// Whether every chunk has been both sent and acknowledged.
    pub(super) fn is_complete(&self) -> bool {
        self.remaining_chunks.is_empty() && self.acked_chunks >= self.total_chunks
    }
}

/// Authenticated per-peer session state owned by [`crate::collab::CollabHost`].
#[derive(Debug)]
pub(super) struct PeerSession {
    pub(super) invite_id: CollabInviteId,
    pub(super) guest_verifying_key: CollabVerifyingKey,
    pub(super) g2h_cipher: CollabEnvelopeCipher,
    pub(super) h2g_cipher: CollabEnvelopeCipher,
    pub(super) outbound_queue: VecDeque<QueuedPeerDelivery>,
    /// Coalesced `O(1)` rekey slot ensuring revocation rekey delivery succeeds even when
    /// `outbound_queue` is temporarily full (`CS-37`).
    pub(super) pending_rekey: Option<QueuedPeerDelivery>,
    pub(super) pending_snapshot: Option<PendingSnapshotStream>,
}

impl PeerSession {
    /// Total queued envelopes waiting for this peer (unicast queue + optional coalesced rekey).
    pub(super) fn queued_len(&self) -> usize {
        self.outbound_queue
            .len()
            .saturating_add(usize::from(self.pending_rekey.is_some()))
    }

    /// Number of queued non-rekey unicast envelopes currently waiting for this peer.
    pub(super) fn non_rekey_queued_len(&self) -> usize {
        self.outbound_queue
            .iter()
            .filter(|item| !item.is_rekey)
            .count()
    }

    /// Earliest broadcast enqueue order blocked by any undrained broadcast-key installation
    /// queued for this peer (in either `outbound_queue` or the `O(1)` `pending_rekey` slot).
    pub(super) fn earliest_key_install_barrier_order(&self) -> Option<u64> {
        let queued_install = self
            .outbound_queue
            .iter()
            .filter_map(|item| item.key_install_barrier_order)
            .min();
        let overflow_install = self
            .pending_rekey
            .as_ref()
            .and_then(|item| item.key_install_barrier_order);
        match (queued_install, overflow_install) {
            (Some(first), Some(second)) => Some(first.min(second)),
            (Some(order), None) | (None, Some(order)) => Some(order),
            (None, None) => None,
        }
    }

    /// Atomically replace any unsent `Rekey` frames with `rekey`, placing it into
    /// `outbound_queue` when capacity allows or the `O(1)` `pending_rekey` slot when full.
    pub(super) fn replace_rekey(&mut self, rekey: QueuedDelivery, max_outbound_queue: usize) {
        self.outbound_queue.retain(|item| !item.is_rekey);
        self.pending_rekey = None;
        let barrier_order = rekey.enqueue_order;
        let rekey = QueuedPeerDelivery {
            is_rekey: true,
            key_install_barrier_order: Some(barrier_order),
            queued: rekey,
        };
        if self.outbound_queue.len() < max_outbound_queue {
            self.outbound_queue.push_back(rekey);
        } else {
            self.pending_rekey = Some(rekey);
        }
    }

    /// Drain all queued envelopes for this peer in causal enqueue order.
    pub(super) fn drain_queued(&mut self) -> Vec<QueuedDelivery> {
        let mut drained: Vec<QueuedDelivery> = self
            .outbound_queue
            .drain(..)
            .map(|item| item.queued)
            .collect();
        if let Some(rekey) = self.pending_rekey.take() {
            drained.push(rekey.queued);
            drained.sort_by_key(|item| item.enqueue_order);
        }
        drained
    }
}

/// Partition redacted, bounded snapshot entries into chunk payloads respecting both
/// [`SNAPSHOT_CHUNK_MAX_ENTRIES`] and [`SNAPSHOT_CHUNK_TARGET_BYTES`].
///
/// Always returns at least one chunk (an empty final chunk when `entries` is empty).
pub(super) fn partition_snapshot_chunks(
    entries: &[CollabEntry],
) -> Result<Vec<Vec<CollabEntry>>, CollabError> {
    if entries.is_empty() {
        return Ok(vec![Vec::new()]);
    }

    let mut chunks: Vec<Vec<CollabEntry>> = Vec::new();
    let mut current: Vec<CollabEntry> = Vec::new();
    let mut current_bytes: usize = 0;

    for entry in entries {
        let entry_bytes = serde_json::to_vec(entry)
            .map_err(|err| CollabError::Protocol(format!("serialize entry failed: {err}")))?
            .len();
        let would_exceed = !current.is_empty()
            && (current.len() >= SNAPSHOT_CHUNK_MAX_ENTRIES
                || current_bytes.saturating_add(entry_bytes) > SNAPSHOT_CHUNK_TARGET_BYTES);
        if would_exceed {
            chunks.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        current.push(entry.clone());
        current_bytes = current_bytes.saturating_add(entry_bytes);
    }

    if !current.is_empty() {
        chunks.push(current);
    }
    Ok(chunks)
}

/// Construct a projected participant roster containing `extra` without mutating host state.
pub(super) fn projected_participants(
    existing: impl Iterator<Item = CollabParticipant>,
    extra: CollabParticipant,
) -> Vec<CollabParticipant> {
    let mut list: Vec<CollabParticipant> = existing.collect();
    list.push(extra);
    list.sort_by_key(|participant| participant.peer_id);
    list
}
