//! High-level hide / reveal — ties the pipeline, carriers, and registry together.
//!
//! `hide` packs the payload (encrypt → split → seal → chunk), embeds the package
//! into the chosen carrier within a target folder, records the (encrypted) carrier
//! location in the registry, and returns the Umbra ID. `reveal` does the reverse,
//! needing only the ID + holder keys + declared file type — the registry (opened
//! with the ID) locates the carrier.

use crate::carriers::{ads::AdsCarrier, append::AppendCarrier, content_scatter::ContentScatterCarrier,
    pdf::PdfCarrier, png::PngCarrier, timestamps::TimestampCarrier, unicode::UnicodeCarrier,
    xattrs::XattrCarrier, zip::ZipCarrier};
use crate::id::UmbraId;
use crate::method::{FsCarrier, StegMethod};
use crate::pipeline::{self, HolderPublic, HolderSecret, Package, Recovered, DEFAULT_CHUNK_SIZE};
use crate::platform;
use crate::registry::{self, Entry};
use crate::rollback::embed_verified;
use anyhow::{anyhow, Result};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// Zero-width characters in a generated text file (self-contained).
    Unicode,
    /// Nanosecond timestamps of the files in the folder (FS metadata).
    Timestamps,
    /// Extended attributes of the files in the folder (FS metadata).
    Xattr,
    /// Appended after the valid end of a host file.
    EofAppend,
    /// PDF incremental update inside a host PDF.
    Pdf,
    /// Private ancillary chunk inside a host PNG (robust).
    Png,
    /// Archive comment inside a host ZIP (robust).
    Zip,
    /// NTFS alternate data stream on the folder's files (Windows only).
    Ntfs,
    /// Append chunks into the content of appendable files across the folder.
    ContentScatter,
}

impl Scheme {
    pub fn tag(&self) -> &'static str {
        match self {
            Scheme::Unicode => "unicode",
            Scheme::Timestamps => "timestamps",
            Scheme::Xattr => "xattr",
            Scheme::EofAppend => "eof-append",
            Scheme::Pdf => "pdf",
            Scheme::Png => "png",
            Scheme::Zip => "zip",
            Scheme::Ntfs => "ntfs-ads",
            Scheme::ContentScatter => "content-scatter",
        }
    }
    pub fn from_tag(t: &str) -> Result<Scheme> {
        Ok(match t {
            "unicode" => Scheme::Unicode,
            "timestamps" => Scheme::Timestamps,
            "xattr" => Scheme::Xattr,
            "eof-append" => Scheme::EofAppend,
            "pdf" => Scheme::Pdf,
            "png" => Scheme::Png,
            "zip" => Scheme::Zip,
            "ntfs-ads" => Scheme::Ntfs,
            "content-scatter" => Scheme::ContentScatter,
            other => return Err(anyhow!("unknown carrier scheme '{other}'")),
        })
    }
}

/// Resolve the target folder: the user's choice if given, else the first
/// OS-appropriate suggestion (the caller is responsible for confirming it).
pub fn resolve_target_dir(user_choice: Option<&Path>) -> Result<PathBuf> {
    match user_choice {
        Some(p) => {
            if !p.is_dir() {
                return Err(anyhow!("target is not a directory: {}", p.display()));
            }
            Ok(p.to_path_buf())
        }
        None => platform::suggested_target_dirs()
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("no suggested folder found; please choose one")),
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("umbra-tmp");
    std::fs::write(&tmp, bytes).map_err(|e| anyhow!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| anyhow!("commit {}: {e}", path.display()))?;
    Ok(())
}

fn regular_files_in(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut v = Vec::new();
    for ent in std::fs::read_dir(dir).map_err(|e| anyhow!("read dir {}: {e}", dir.display()))? {
        let ent = ent?;
        if ent.file_type().map(|t| t.is_file()).unwrap_or(false) {
            v.push(ent.path());
        }
    }
    v.sort();
    Ok(v)
}

/// Require a host file for a file-carrier (never auto-creates one).
fn require_host<'a>(scheme: Scheme, host: Option<&'a Path>) -> Result<&'a Path> {
    host.ok_or_else(|| {
        let what = match scheme {
            Scheme::Pdf => "a host .pdf file",
            Scheme::Png => "a host .png image",
            Scheme::Zip => "a host .zip archive",
            _ => "a host file",
        };
        anyhow!("Choose {} to hide the data inside (this carrier hides inside an existing file).", what)
    })
}

fn cover_text() -> &'static str {
    "Thanks for sending this over. I went through the notes and everything looks \
consistent with what we discussed earlier in the week. Let's regroup after the \
sync and line up the next steps so nothing slips before the deadline."
}

/// Hide `payload` for `holders` using `scheme`, inside `target_dir`.
/// For `EofAppend`/`Pdf`, `host` must point at the file to embed into.
#[allow(clippy::too_many_arguments)]
pub fn hide(
    payload: &[u8],
    payload_name: &str,
    payload_type: &str,
    holders: &[HolderPublic],
    scheme: Scheme,
    target_dir: &Path,
    host: Option<&Path>,
) -> Result<UmbraId> {
    let (pkg, id) = pipeline::pack(payload, payload_name, payload_type, holders, DEFAULT_CHUNK_SIZE)?;
    let pkg_bytes = pkg.to_bytes()?;

    let files: Vec<String> = match scheme {
        Scheme::Unicode => {
            let name = format!("notes-{:08x}.txt", rand::random::<u32>());
            let path = target_dir.join(name);
            let stego = embed_verified(&UnicodeCarrier::new(rand::random()), cover_text().as_bytes(), &pkg_bytes)?;
            atomic_write(&path, &stego)?;
            vec![path.to_string_lossy().into_owned()]
        }
        Scheme::EofAppend => {
            let host = require_host(scheme, host)?;
            let original = std::fs::read(host).map_err(|e| anyhow!("read host {}: {e}", host.display()))?;
            let stego = embed_verified(&AppendCarrier, &original, &pkg_bytes)?;
            atomic_write(host, &stego)?;
            vec![host.to_string_lossy().into_owned()]
        }
        Scheme::Pdf => {
            let host = require_host(scheme, host)?;
            let original = std::fs::read(host).map_err(|e| anyhow!("read host {}: {e}", host.display()))?;
            let stego = embed_verified(&PdfCarrier, &original, &pkg_bytes)?;
            atomic_write(host, &stego)?;
            vec![host.to_string_lossy().into_owned()]
        }
        Scheme::Png => {
            let host = require_host(scheme, host)?;
            let original = std::fs::read(host).map_err(|e| anyhow!("read host {}: {e}", host.display()))?;
            let stego = embed_verified(&PngCarrier, &original, &pkg_bytes)?;
            atomic_write(host, &stego)?;
            vec![host.to_string_lossy().into_owned()]
        }
        Scheme::Zip => {
            let host = require_host(scheme, host)?;
            let original = std::fs::read(host).map_err(|e| anyhow!("read host {}: {e}", host.display()))?;
            let stego = embed_verified(&ZipCarrier, &original, &pkg_bytes)?;
            atomic_write(host, &stego)?;
            vec![host.to_string_lossy().into_owned()]
        }
        Scheme::Ntfs => {
            let files = regular_files_in(target_dir)?;
            if files.is_empty() {
                return Err(anyhow!("the folder has no files to use (NTFS streams need at least one file)"));
            }
            let used = AdsCarrier::new().embed(&files, &pkg_bytes)?;
            used.iter().map(|p| p.to_string_lossy().into_owned()).collect()
        }
        Scheme::Timestamps => {
            let files = regular_files_in(target_dir)?;
            // embed skips unwritable files and returns exactly the ones it used.
            let used = TimestampCarrier::new().embed(&files, &pkg_bytes)?;
            used.iter().map(|p| p.to_string_lossy().into_owned()).collect()
        }
        Scheme::Xattr => {
            let files = regular_files_in(target_dir)?;
            let used = XattrCarrier::new().embed(&files, &pkg_bytes)?;
            used.iter().map(|p| p.to_string_lossy().into_owned()).collect()
        }
        Scheme::ContentScatter => {
            let files = regular_files_in(target_dir)?;
            let used = ContentScatterCarrier::new().embed(&files, &pkg_bytes)?;
            used.iter().map(|p| p.to_string_lossy().into_owned()).collect()
        }
    };

    registry::put(
        &id,
        &Entry {
            scheme: scheme.tag().to_string(),
            files,
            created_at: now_secs(),
        },
    )?;
    Ok(id)
}

/// Redundancy health of a hidden payload (for erasure-coded scatter carriers).
#[derive(Debug, Clone)]
pub struct Health {
    pub scheme: String,
    /// Carrier files still present on disk, of those originally used.
    pub files_present: usize,
    pub files_total: usize,
    /// Shard-level redundancy (only for erasure-coded carriers).
    pub shards: Option<crate::method::ShardHealth>,
}

/// Inspect a hidden payload's survivability using only the Umbra ID — reports how
/// many carrier files remain and, for redundant carriers, how many more can be
/// lost before recovery becomes impossible. Reads no secrets beyond the ID.
pub fn health(id: &UmbraId) -> Result<Health> {
    let entry = registry::get(id)?
        .ok_or_else(|| anyhow!("no hidden payload found for this Umbra ID on this machine"))?;
    let scheme = Scheme::from_tag(&entry.scheme)?;
    let paths: Vec<PathBuf> = entry.files.iter().map(PathBuf::from).collect();
    let files_present = paths.iter().filter(|p| p.exists()).count();

    let shards = match scheme {
        Scheme::ContentScatter => ContentScatterCarrier::new().shard_health(&paths),
        Scheme::Xattr => XattrCarrier::new().shard_health(&paths),
        _ => None,
    };

    Ok(Health {
        scheme: entry.scheme,
        files_present,
        files_total: paths.len(),
        shards,
    })
}

/// Reveal the payload for `id` using `holders` + the declared `payload_type`.
pub fn reveal(id: &UmbraId, holders: &[HolderSecret], payload_type: &str) -> Result<Recovered> {
    let entry = registry::get(id)?
        .ok_or_else(|| anyhow!("no hidden payload found for this Umbra ID on this machine"))?;
    let scheme = Scheme::from_tag(&entry.scheme)?;
    let paths: Vec<PathBuf> = entry.files.iter().map(PathBuf::from).collect();

    let pkg_bytes = match scheme {
        Scheme::Unicode => {
            let bytes = std::fs::read(&paths[0]).map_err(|e| anyhow!("read carrier: {e}"))?;
            UnicodeCarrier::new(0).extract(&bytes)?
        }
        Scheme::EofAppend => {
            let bytes = std::fs::read(&paths[0]).map_err(|e| anyhow!("read carrier: {e}"))?;
            AppendCarrier.extract(&bytes)?
        }
        Scheme::Pdf => {
            let bytes = std::fs::read(&paths[0]).map_err(|e| anyhow!("read carrier: {e}"))?;
            PdfCarrier.extract(&bytes)?
        }
        Scheme::Png => {
            let bytes = std::fs::read(&paths[0]).map_err(|e| anyhow!("read carrier: {e}"))?;
            PngCarrier.extract(&bytes)?
        }
        Scheme::Zip => {
            let bytes = std::fs::read(&paths[0]).map_err(|e| anyhow!("read carrier: {e}"))?;
            ZipCarrier.extract(&bytes)?
        }
        Scheme::Timestamps => TimestampCarrier::new().extract(&paths)?,
        Scheme::Xattr => XattrCarrier::new().extract(&paths)?,
        Scheme::Ntfs => AdsCarrier::new().extract(&paths)?,
        Scheme::ContentScatter => ContentScatterCarrier::new().extract(&paths)?,
    };

    let pkg = Package::from_bytes(&pkg_bytes)?;
    pipeline::unpack(&pkg, holders, id, payload_type)
}
