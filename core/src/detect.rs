//! Steganalysis — the detection half.
//!
//! Scans a file or folder for signs of hidden data: umbra's own carrier
//! signatures, plus generic anomalies (data appended after a file's logical end,
//! zero-width characters in text, high-entropy regions, extended attributes, and
//! sub-millisecond timestamp clustering). Returns structured [`Finding`]s so the
//! CLI and GUI can present them uniformly.
//!
//! This is a heuristic triage tool, not proof: findings indicate *suspicion*.

use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Finding {
    pub location: String,
    pub carrier: String,
    pub severity: Severity,
    pub detail: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Report {
    pub target: String,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }
}

const EOF_MAGIC: &[u8] = b"UMBRA\x1a";
const PDF_MARKER: &[u8] = b"%UMBRA1\n";

pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let n = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Bytes after a file's logical end marker, if any (generic appended-data check).
fn trailing_after_logical_end(bytes: &[u8]) -> Option<(&'static str, usize)> {
    // PNG: IEND + 4-byte CRC
    if bytes.starts_with(b"\x89PNG") {
        if let Some(p) = bytes.windows(4).rposition(|w| w == b"IEND") {
            let end = p + 4 + 4;
            if bytes.len() > end {
                return Some(("PNG", bytes.len() - end));
            }
        }
    }
    // JPEG: ends with FFD9
    if bytes.starts_with(b"\xFF\xD8") {
        if let Some(p) = bytes.windows(2).rposition(|w| w == b"\xFF\xD9") {
            let end = p + 2;
            if bytes.len() > end {
                return Some(("JPEG", bytes.len() - end));
            }
        }
    }
    // PDF: data after the last %%EOF (beyond trailing whitespace)
    if contains(&bytes[..bytes.len().min(1024)], b"%PDF-") {
        if let Some(p) = bytes.windows(5).rposition(|w| w == b"%%EOF") {
            let mut end = p + 5;
            while end < bytes.len() && (bytes[end] == b'\n' || bytes[end] == b'\r' || bytes[end] == b' ') {
                end += 1;
            }
            if bytes.len() > end {
                return Some(("PDF", bytes.len() - end));
            }
        }
    }
    None
}

/// EOCD comment length if `bytes` is a ZIP, else None.
fn zip_comment_len(bytes: &[u8]) -> Option<usize> {
    const SIG: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
    if bytes.len() < 22 {
        return None;
    }
    let scan_start = bytes.len().saturating_sub(65535 + 22);
    for i in (scan_start..=bytes.len() - 22).rev() {
        if bytes[i..i + 4] == SIG {
            let clen = u16::from_le_bytes([bytes[i + 20], bytes[i + 21]]) as usize;
            return Some(clen);
        }
    }
    None
}

pub fn scan_file_bytes(location: &str, bytes: &[u8]) -> Vec<Finding> {
    let mut f = Vec::new();

    if bytes.ends_with(EOF_MAGIC) {
        f.push(Finding {
            location: location.into(),
            carrier: "eof-append".into(),
            severity: Severity::High,
            detail: "umbra EOF-append signature at end of file".into(),
        });
    }
    if contains(bytes, PDF_MARKER) {
        f.push(Finding {
            location: location.into(),
            carrier: "pdf".into(),
            severity: Severity::High,
            detail: "umbra PDF incremental-update marker present".into(),
        });
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let zw = text.chars().filter(|c| *c == '\u{200B}' || *c == '\u{200C}').count();
        if zw > 0 {
            f.push(Finding {
                location: location.into(),
                carrier: "unicode".into(),
                severity: Severity::High,
                detail: format!("{zw} zero-width characters in text"),
            });
        }
    }
    // PNG private umBr chunk (umbra png carrier).
    if bytes.starts_with(b"\x89PNG") && contains(bytes, b"umBr") {
        f.push(Finding {
            location: location.into(),
            carrier: "png".into(),
            severity: Severity::High,
            detail: "umbra private PNG chunk (umBr) present".into(),
        });
    }
    // ZIP with a non-empty archive comment (umbra zip carrier, or just a comment).
    if let Some(clen) = zip_comment_len(bytes) {
        if clen > 0 {
            f.push(Finding {
                location: location.into(),
                carrier: "zip".into(),
                severity: Severity::Low,
                detail: format!("ZIP archive has a {clen}-byte comment (possible zip-comment steganography)"),
            });
        }
    }
    // Generic: appended data after a known format's logical end.
    if let Some((fmt, n)) = trailing_after_logical_end(bytes) {
        // Don't double-report if it's already our EOF signature (still useful as context).
        let entropy = shannon_entropy(&bytes[bytes.len() - n.min(bytes.len())..]);
        f.push(Finding {
            location: location.into(),
            carrier: "generic".into(),
            severity: Severity::Medium,
            detail: format!(
                "{n} bytes appended after {fmt} logical end (entropy {entropy:.2})"
            ),
        });
    }
    f
}

pub fn scan_file(path: &Path) -> std::io::Result<Vec<Finding>> {
    let bytes = std::fs::read(path)?;
    Ok(scan_file_bytes(&path.to_string_lossy(), &bytes))
}

fn xattr_name() -> &'static str {
    match crate::platform::current() {
        crate::platform::Os::Linux => "user.umbra",
        _ => "umbra",
    }
}

pub fn scan_dir(path: &Path) -> std::io::Result<Vec<Finding>> {
    let mut findings = Vec::new();
    let mut total = 0usize;
    let mut subms = 0usize;
    let attr = xattr_name();

    for ent in std::fs::read_dir(path)? {
        let p = ent?.path();
        if !p.is_file() {
            continue;
        }
        total += 1;
        let loc = p.to_string_lossy().to_string();

        if xattr::get(&p, attr).ok().flatten().is_some() {
            findings.push(Finding {
                location: loc.clone(),
                carrier: "xattr".into(),
                severity: Severity::High,
                detail: "umbra extended attribute present".into(),
            });
        }
        if let Ok(meta) = std::fs::metadata(&p) {
            let nanos = filetime::FileTime::from_last_modification_time(&meta).nanoseconds();
            if nanos != 0 && nanos < (1 << 20) {
                subms += 1;
            }
        }
        // also scan the file's bytes
        if let Ok(b) = std::fs::read(&p) {
            findings.extend(scan_file_bytes(&loc, &b));
        }
    }

    if total >= 6 && subms * 2 > total {
        findings.push(Finding {
            location: path.to_string_lossy().to_string(),
            carrier: "timestamps".into(),
            severity: Severity::Low,
            detail: format!(
                "{subms}/{total} files have sub-millisecond mtime nanoseconds (possible timestamp steganography)"
            ),
        });
    }
    Ok(findings)
}

pub fn scan_path(path: &Path) -> std::io::Result<Report> {
    let findings = if path.is_dir() {
        scan_dir(path)?
    } else {
        scan_file(path)?
    };
    Ok(Report {
        target: path.to_string_lossy().to_string(),
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carriers::append::AppendCarrier;
    use crate::carriers::pdf::PdfCarrier;
    use crate::carriers::unicode::UnicodeCarrier;
    use crate::method::StegMethod;

    #[test]
    fn detects_eof_append() {
        let stego = AppendCarrier.embed(b"\x89PNG data IEND\xae\x42\x60\x82", b"secret").unwrap();
        let f = scan_file_bytes("x.png", &stego);
        assert!(f.iter().any(|x| x.carrier == "eof-append" && x.severity == Severity::High));
    }

    #[test]
    fn detects_unicode_zero_width() {
        let stego = UnicodeCarrier::new(1).embed(b"hello world", b"hi").unwrap();
        let f = scan_file_bytes("note.txt", &stego);
        assert!(f.iter().any(|x| x.carrier == "unicode" && x.severity == Severity::High));
    }

    #[test]
    fn detects_pdf_marker() {
        let pdf = b"%PDF-1.4\n1 0 obj<< >>endobj\ntrailer<< /Size 2 /Root 1 0 R >>\nstartxref\n9\n%%EOF\n";
        let stego = PdfCarrier.embed(pdf, b"secret").unwrap();
        let f = scan_file_bytes("doc.pdf", &stego);
        assert!(f.iter().any(|x| x.carrier == "pdf" && x.severity == Severity::High));
    }

    #[test]
    fn clean_file_has_no_high_findings() {
        let f = scan_file_bytes("clean.txt", b"just an ordinary text file, nothing to see");
        assert!(f.iter().all(|x| x.severity < Severity::High));
    }

    #[test]
    fn detects_generic_trailing_data() {
        let mut png = b"\x89PNG\r\n\x1a\n...data...IEND\xae\x42\x60\x82".to_vec();
        png.extend_from_slice(b"some appended junk that should not be here");
        let f = scan_file_bytes("img.png", &png);
        assert!(f.iter().any(|x| x.carrier == "generic" && x.severity == Severity::Medium));
    }
}
