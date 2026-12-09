//! OS detection and per-platform conventions.
//!
//! umbra adapts its default folders and which carriers are available to the
//! host OS. Detection is done at runtime via `std::env::consts::OS`.

use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    MacOs,
    Windows,
    Linux,
    Other,
}

/// The OS this build is running on.
pub fn current() -> Os {
    match std::env::consts::OS {
        "macos" => Os::MacOs,
        "windows" => Os::Windows,
        "linux" => Os::Linux,
        _ => Os::Other,
    }
}

pub fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// Sensible target folders to suggest when the user doesn't pick one.
/// Only folders that actually exist are returned.
pub fn suggested_target_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(h) = home() {
        for sub in ["Documents", "Pictures", "Downloads", "Desktop"] {
            let p = h.join(sub);
            if p.is_dir() {
                dirs.push(p);
            }
        }
    }
    dirs
}

/// Per-OS directory where umbra keeps its (encrypted, opaque) registry.
pub fn vault_dir() -> PathBuf {
    let base = match current() {
        Os::MacOs => home().map(|h| h.join("Library/Application Support")),
        Os::Windows => std::env::var_os("APPDATA").map(PathBuf::from),
        _ => std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| home().map(|h| h.join(".local/share"))),
    };
    base.unwrap_or_else(|| PathBuf::from(".")).join("umbra")
}

/// Whether the extended-attribute carrier is usable on this OS.
pub fn supports_xattr() -> bool {
    matches!(current(), Os::MacOs | Os::Linux)
}

/// Carrier scheme tags recommended for the current OS, most broadly useful first.
/// Cross-platform robust carriers are always included; OS-specific metadata
/// carriers are appended where available.
pub fn recommended_carriers() -> Vec<&'static str> {
    // Robust, cross-platform carriers.
    let mut v = vec!["eof-append", "png", "zip", "pdf", "unicode"];
    match current() {
        Os::MacOs | Os::Linux => {
            v.push("xattr");
            v.push("timestamps");
        }
        Os::Windows => {
            v.push("ntfs-ads");
            v.push("timestamps");
        }
        Os::Other => {}
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_an_os_and_builds_vault_path() {
        let _ = current();
        assert!(vault_dir().ends_with("umbra"));
    }
}
