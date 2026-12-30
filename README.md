# oms-collab

Standalone opt-in crate providing end-to-end encrypted live collaborative sessions and zero-knowledge encrypted session sharing for [OMS](https://github.com/Oh-My-Soup/oms-next).

## Subsystems

1. **`collab`** (Cargo feature `collab`, enabled by default):
   - **`CollabRoomKey` & `CollabWriteToken`**: 256-bit room keys and 128-bit control write tokens zeroized on drop, compared in constant time (`subtle`), and redacted in `Debug`.
   - **`CollabEnvelopeCipher`**: AES-256-GCM authenticated encryption with fresh per-message 96-bit CSPRNG nonces, canonical length-prefixed AAD binding `(room_id, seq, sender_peer_id)`, and bounded per-sender monotonic anti-replay tracking.
   - **`HostApprovalBoundary` (`RFC-0001 R16`)**: Explicit host-only approval isolation ensuring remote guests can never receive actionable `ApprovalRequest` grants, forge or resolve `ApprovalDecision` values, spoof active approval IDs inside `HostUiResponse`, or run approval-granting slash commands.
   - **`CollabHost` & `CollabGuest`**: Authoritative host hub and remote replica guest supporting `CollabRole::{ViewOnly, Control}`, bounded participant rosters, bounded frame queues, 1 MiB progressive replication shrinking, chunked snapshot sync with flow-control acknowledgments, and atomic private replica persistence via `oms-platform-user::private::replace_file`.
   - **`CollabRelayClient`**: Brokered relay transport executing exclusively through `HttpCredentialBroker::execute_http_pinned` with `RedirectPolicy::DenyAll` and pre-validated SSRF-pinned addresses.
   - **`TranscriptPager`**: Bounded, line-aligned JSONL transcript pager opening files strictly beneath `oms-platform-fs-safe::ConfinedRoot` (symlink-proof), substituting placeholders for oversized lines, and running mandatory `oms-redaction-kernel` scrubbing prior to encryption.
   - **`render_qr_unicode`**: Pure-Rust ISO/IEC 18004 QR Code encoder and Unicode half-block terminal renderer.
2. **`share`** (Cargo feature `share`, enabled by default):
   - **`SharePackager`**: Runs a mandatory `oms-redaction-kernel` pass over every text field, strips opaque unredactable provider/extension payloads, trims to budget, compresses with gzip, and seals into `[12B IV][AES-256-GCM]`.
   - **`ShareBudget` & `trim_snapshot_for_budget`**: Enforces hard `1 MiB` (`Relay1MiB`) and `5 MiB` (`Gist5MiB`) sealed caps by stripping inline images/data-URLs, progressively capping long strings at UTF-8 boundaries, and trimming oldest entries.
   - **`ShareCipher`**: `[12B IV][AES-256-GCM]` encryption with fresh random IVs and bounded gunzip decompression to defend against decompression bombs.
   - **`ShareLink` & `SharePublisher`**: Keeps decryption keys strictly in the client-side URL `#fragment` (never transmitted or logged) and uploads ciphertext strictly over DNS-pinned `HttpCredentialBroker::execute_http_pinned` with `RedirectPolicy::DenyAll` and opaque `SecretHandleId`s.

## Security Model

- **`#![forbid(unsafe_code)]`**: Zero `unsafe` code across every module (`CS-15`, `CS-64`).
- **Checked Arithmetic & Hard Limits**: `#![warn(clippy::arithmetic_side_effects)]` with explicit ceilings on sealed envelopes, share budgets (`1 MiB` / `5 MiB`), decompressed sizes, participant rosters, frame queues, and HTTP timeouts (`CS-36`, `CS-37`).
- **Mandatory `oms-redaction-kernel` Pre-Egress Scrubbing**: Every share snapshot, transcript page, and outbound collab frame passes through the Verus-verified `oms-redaction-kernel` before encryption (`CS-55`).
- **Strict Approval Isolation (`RFC-0001 R16`)**: `ApprovalRequest` and `ApprovalDecision` stay exclusively on the local host's `TrustedApprovalChannel`; remote guest inputs are restricted to non-approval `EngineCommand` and non-security `HostUiResponse` paths.
- **SSRF & DNS-Rebinding Defense (`RFC-0001 R19`, `B5`)**: Every HTTP client validates URLs, resolves and verifies every IP address against private/loopback/metadata/CGNAT/IPv6-mapped ranges, pins socket addresses via `HttpCredentialBroker::execute_http_pinned`, and enforces `RedirectPolicy::DenyAll` fail-closed.

## Development

Requires Rust `1.100.1` with `oms-contracts`, `oms-engine`, and `oms-platform` checked out alongside this repository.

```bash
cargo test --all-features
```

## License

[MIT](LICENSE)
