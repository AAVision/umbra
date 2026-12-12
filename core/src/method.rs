//! The unifying abstraction every carrier implements.
//!
//! A `StegMethod` takes a *cover* (the innocent host: a string of text, a file's
//! bytes, a directory snapshot, ...) and hides `data` inside it, producing a
//! *stego* object that should be indistinguishable from an ordinary cover and —
//! critically — still fully valid/functional (see `validate`).

use anyhow::Result;
use std::path::PathBuf;

pub trait StegMethod {
    /// Stable identifier for this carrier (used in the manifest + CLI routing).
    fn id(&self) -> &'static str;

    /// Hide `data` inside `cover`, returning the stego bytes.
    fn embed(&self, cover: &[u8], data: &[u8]) -> Result<Vec<u8>>;

    /// Recover hidden data from a stego object produced by `embed`.
    fn extract(&self, stego: &[u8]) -> Result<Vec<u8>>;

    /// Maximum number of payload bytes this cover can hold.
    fn capacity(&self, cover: &[u8]) -> usize;

    /// Carrier-specific check that the stego object is still valid/functional
    /// (text renders identically, file still decodes, repo still checks out...).
    /// The scaffold's default assumes validity; real carriers override this.
    fn validate(&self, _stego: &[u8]) -> Result<()> {
        Ok(())
    }
}

/// A carrier that hides data across a set of files/paths rather than inside a
/// single byte blob — e.g. filesystem timestamps or extended attributes. These
/// operate on the filesystem directly, so they own their own verify-or-restore
/// safety (a failed embed must leave the files as it found them).
pub trait FsCarrier {
    fn id(&self) -> &'static str;

    /// Payload bytes these files can hold.
    fn capacity(&self, files: &[PathBuf]) -> usize;

    /// Hide `data` across `files`, returning the files actually used (unwritable
    /// or protected files are skipped). On any failure the touched files must be
    /// restored to their original state (no partial, corrupting writes).
    fn embed(&self, files: &[PathBuf], data: &[u8]) -> Result<Vec<PathBuf>>;

    /// Recover the hidden payload from `files`.
    fn extract(&self, files: &[PathBuf]) -> Result<Vec<u8>>;
}
