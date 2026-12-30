//! Zero-knowledge encrypted session sharing (`/share`, `oms share [--gist]`).
//!
//! Submodules:
//! - [`cipher`]: [`ShareKey`] and `[12B IV][AES-256-GCM]` [`ShareCipher`] with bounded gunzip.
//! - [`budget`]: [`ShareBudget`] (`Relay1MiB | Gist5MiB`), [`ShareSnapshot`], and
//!   [`trim_snapshot_for_budget`].
//! - [`packager`]: [`SharePackager`] enforcing mandatory `oms-redaction-kernel` scrubbing before
//!   trimming and encryption.
//! - [`publisher`]: [`ShareLink`] (fragment-only decryption key) and DNS-pinned, brokered
//!   [`SharePublisher`].

pub mod budget;
pub mod cipher;
pub mod packager;
pub mod publisher;

pub use budget::{
    BLANK_IMAGE_DATA_URL, GIST_MAX_SEALED_BYTES, IMAGE_OMITTED_TEXT, RELAY_MAX_SEALED_BYTES,
    ShareBudget, ShareContentBlock, ShareEntry, ShareHeader, ShareSnapshot, ShareSubSession,
    ShareToolSummary, ShareTrimReport, trim_snapshot_for_budget,
};
pub use cipher::{
    DEFAULT_MAX_DECOMPRESSED_SHARE_BYTES, MAX_SEALED_SHARE_BYTES, SHARE_IV_BYTES, SHARE_KEY_BYTES,
    SHARE_SEAL_OVERHEAD_BYTES, SHARE_TAG_BYTES, ShareCipher, ShareKey,
};
pub use packager::{PackagedShare, SharePackager};
pub use publisher::{
    DEFAULT_GITHUB_GISTS_API_URL, DEFAULT_SHARE_URL, GIST_SHARE_FILENAME,
    MAX_GIST_CREATE_RESPONSE_BYTES, MAX_SHARE_PUBLISH_RESPONSE_BYTES, PublishedShare, ShareLink,
    SharePublishMethod, SharePublishTarget, SharePublisher, SharePublisherConfig,
};
