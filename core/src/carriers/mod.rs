//! Concrete carriers. Each implements [`crate::method::StegMethod`].
//!
//! - [`unicode`] — zero-width characters hidden among innocent text.
//! - [`append`]     — bytes appended after a file's valid end (EOF/slack).
//! - [`timestamps`] — bits in the nanosecond part of file mtimes (FsCarrier).
//! - [`xattrs`]     — data in files' extended attributes (FsCarrier).
//! - [`pdf`]        — payload in a PDF incremental-update stream object.
//! - [`png`]        — payload in a private PNG ancillary chunk (robust).
//! - [`zip`]        — payload in the ZIP archive comment (robust).
//! - [`ads`]        — payload in an NTFS alternate data stream (Windows).

pub mod ads;
pub mod append;
pub mod content_scatter;
pub mod pdf;
pub mod png;
pub mod timestamps;
pub mod unicode;
pub mod xattrs;
pub mod zip;
