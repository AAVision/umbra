//! Opaque, encrypted registry — the leak-free ID → location lookup.
//!
//! The registry maps an Umbra ID to *where* its data was hidden (carrier scheme
//! + file paths). This is exactly the metadata that must not leak, so:
//!
//! - each entry's filename is `hex(SHA-256-derived handle from the ID)` — the ID
//!   itself never appears, and you can't tell which entry belongs to which ID
//!   (or even enumerate meaningfully) without the ID;
//! - each entry's contents are **encrypted** (XChaCha20-Poly1305) under a key
//!   derived from the ID.
//!
//! On disk it is a directory of random-named files full of random-looking bytes.
//! Without the ID, nothing reveals the carrier type, the paths, or how many
//! hidden payloads exist.

use crate::crypto::{self, Key};
use crate::id::UmbraId;
use crate::platform;
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// What a registry entry records: the carrier scheme and the files involved.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Carrier scheme tag: "unicode" | "eof-append" | "timestamps" | "xattr" | "pdf".
    pub scheme: String,
    /// Absolute paths of the carrier files (stego file, or the scattered set).
    pub files: Vec<String>,
    /// Creation time (unix seconds), for the user's own bookkeeping.
    pub created_at: u64,
}

fn reg_dir() -> PathBuf {
    platform::vault_dir().join("reg")
}

fn entry_path(dir: &Path, id: &UmbraId) -> PathBuf {
    let handle = id.derive(b"umbra-reg-handle");
    dir.join(data_encoding::HEXLOWER.encode(&handle))
}

fn reg_key(id: &UmbraId) -> Key {
    Key(id.derive(b"umbra-reg-key"))
}

/// Store (or overwrite) the entry for `id`. Creates the registry dir if needed.
pub fn put(id: &UmbraId, entry: &Entry) -> Result<()> {
    put_in(&reg_dir(), id, entry)
}

/// Load the entry for `id`, or `None` if there is no such entry (or the ID is
/// wrong — an ID that doesn't match can't produce the right handle or key).
pub fn get(id: &UmbraId) -> Result<Option<Entry>> {
    get_in(&reg_dir(), id)
}

/// Delete the entry for `id` (best effort).
pub fn remove(id: &UmbraId) -> Result<()> {
    remove_in(&reg_dir(), id)
}

// --- dir-parameterized variants (testable without touching the real vault) ---

pub fn put_in(dir: &Path, id: &UmbraId, entry: &Entry) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| anyhow!("create registry dir: {e}"))?;
    let plaintext = serde_json::to_vec(entry)?;
    let ciphertext = crypto::encrypt(&reg_key(id), &plaintext)?;
    let path = entry_path(dir, id);
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, &ciphertext).map_err(|e| anyhow!("write registry tmp: {e}"))?;
    std::fs::rename(&tmp, &path).map_err(|e| anyhow!("commit registry entry: {e}"))?;
    Ok(())
}

pub fn get_in(dir: &Path, id: &UmbraId) -> Result<Option<Entry>> {
    let path = entry_path(dir, id);
    let ciphertext = match std::fs::read(&path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(anyhow!("read registry entry: {e}")),
    };
    let plaintext = crypto::decrypt(&reg_key(id), &ciphertext)
        .map_err(|_| anyhow!("registry entry could not be decrypted (wrong Umbra ID?)"))?;
    Ok(Some(serde_json::from_slice(&plaintext)?))
}

pub fn remove_in(dir: &Path, id: &UmbraId) -> Result<()> {
    let path = entry_path(dir, id);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(anyhow!("remove registry entry: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir {
        path: PathBuf,
    }
    impl TempDir {
        fn new() -> Self {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "umbra_reg_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&p).unwrap();
            TempDir { path: p }
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn sample_entry() -> Entry {
        Entry {
            scheme: "unicode".into(),
            files: vec!["/some/path/note.txt".into()],
            created_at: 1_700_000_000,
        }
    }

    #[test]
    fn put_get_roundtrip() {
        let d = TempDir::new();
        let id = UmbraId::generate();
        put_in(&d.path, &id, &sample_entry()).unwrap();
        assert_eq!(get_in(&d.path, &id).unwrap().unwrap(), sample_entry());
    }

    #[test]
    fn wrong_id_cannot_read_entry() {
        let d = TempDir::new();
        let id = UmbraId::generate();
        put_in(&d.path, &id, &sample_entry()).unwrap();
        // A different ID derives a different handle -> no entry found.
        let other = UmbraId::generate();
        assert!(get_in(&d.path, &other).unwrap().is_none());
    }

    #[test]
    fn on_disk_is_opaque() {
        let d = TempDir::new();
        let id = UmbraId::generate();
        put_in(&d.path, &id, &sample_entry()).unwrap();
        // The entry filename is not the ID, and contents don't contain the path.
        let files: Vec<_> = std::fs::read_dir(&d.path).unwrap().collect();
        assert_eq!(files.len(), 1);
        let name = files[0].as_ref().unwrap().file_name();
        assert!(!name.to_string_lossy().contains("UMB"));
        let raw = std::fs::read(files[0].as_ref().unwrap().path()).unwrap();
        assert!(!raw.windows(4).any(|w| w == b"note")); // path not in cleartext
    }

    #[test]
    fn remove_works() {
        let d = TempDir::new();
        let id = UmbraId::generate();
        put_in(&d.path, &id, &sample_entry()).unwrap();
        remove_in(&d.path, &id).unwrap();
        assert!(get_in(&d.path, &id).unwrap().is_none());
    }
}
