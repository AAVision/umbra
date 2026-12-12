//! Verifies every carrier works end-to-end via the orchestrator: hide → reveal,
//! with the payload recovered intact. File carriers auto-create a host; metadata
//! carriers use files placed in the folder. NTFS-ADS is Windows-only (skipped here).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use umbra_core::holder::{generate_keypair, HolderKeypair};
use umbra_core::orchestrator::{hide, reveal, Scheme};
use umbra_core::pipeline::{HolderPublic, HolderSecret};
use umbra_core::registry;

struct TempDir { path: PathBuf }
impl TempDir {
    fn new(tag: &str) -> Self {
        let mut p = std::env::temp_dir();
        p.push(format!("umbra_all_{tag}_{}_{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir_all(&p).unwrap();
        TempDir { path: p }
    }
}
impl Drop for TempDir { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.path); } }

fn keys() -> (Vec<HolderKeypair>, Vec<&'static [u8]>) {
    (vec![generate_keypair(), generate_keypair(), generate_keypair()], vec![b"a", b"b", b"c"])
}

fn push_chunk(v: &mut Vec<u8>, ty: &[u8; 4], data: &[u8]) {
    v.extend_from_slice(&(data.len() as u32).to_be_bytes());
    v.extend_from_slice(ty);
    v.extend_from_slice(data);
    v.extend_from_slice(&[0, 0, 0, 0]); // CRC not checked by the carrier
}
fn make_host(scheme: Scheme, dir: &Path) -> Option<PathBuf> {
    match scheme {
        Scheme::Png | Scheme::EofAppend => {
            let p = dir.join("host.png");
            let mut v = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
            push_chunk(&mut v, b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0]);
            push_chunk(&mut v, b"IDAT", &[0x78, 0x01, 0x01, 0x02, 0x00, 0xFD, 0xFF, 0, 0, 0, 2, 0, 1]);
            push_chunk(&mut v, b"IEND", &[]);
            fs::write(&p, v).unwrap();
            Some(p)
        }
        Scheme::Zip => {
            let p = dir.join("host.zip");
            let mut z = vec![0x50, 0x4b, 0x05, 0x06];
            z.extend_from_slice(&[0u8; 18]);
            fs::write(&p, z).unwrap();
            Some(p)
        }
        Scheme::Pdf => {
            let p = dir.join("host.pdf");
            fs::write(&p, b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\ntrailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n9\n%%EOF\n").unwrap();
            Some(p)
        }
        _ => None,
    }
}

/// Run hide→reveal for one carrier and assert the payload round-trips.
fn check(scheme: Scheme, dir: &Path) {
    let (kps, ps) = keys();
    let pubs: Vec<HolderPublic> = kps.iter().zip(&ps).map(|(k, p)| HolderPublic { public_key: &k.public, passphrase: p }).collect();
    let host = make_host(scheme, dir);
    let payload = b"all carriers must round-trip this exact payload".to_vec();
    let id = hide(&payload, "p", "txt", &pubs, scheme, dir, host.as_deref())
        .unwrap_or_else(|e| panic!("hide failed for {}: {e}", scheme.tag()));
    let secs: Vec<HolderSecret> = kps.iter().zip(&ps).map(|(k, p)| HolderSecret { secret_key: &k.secret, passphrase: p }).collect();
    let rec = reveal(&id, &secs, "txt").unwrap_or_else(|e| panic!("reveal failed for {}: {e}", scheme.tag()));
    assert_eq!(rec.data, payload, "payload mismatch for {}", scheme.tag());
    registry::remove(&id).unwrap();
}

fn make_files(dir: &Path, n: usize) {
    for i in 0..n {
        let mut f = fs::File::create(dir.join(format!("f_{i:05}.dat"))).unwrap();
        writeln!(f, "file {i}").unwrap();
    }
}

#[test] fn unicode_works() { let d = TempDir::new("uni"); check(Scheme::Unicode, &d.path); }
#[test] fn eof_append_works() { let d = TempDir::new("eof"); check(Scheme::EofAppend, &d.path); }
#[test] fn png_works() { let d = TempDir::new("png"); check(Scheme::Png, &d.path); }
#[test] fn zip_works() { let d = TempDir::new("zip"); check(Scheme::Zip, &d.path); }
#[test] fn pdf_works() { let d = TempDir::new("pdf"); check(Scheme::Pdf, &d.path); }

#[test]
fn xattr_works() {
    let d = TempDir::new("xattr");
    make_files(&d.path, 8);
    // Skip gracefully if the test filesystem lacks user-xattr support.
    let (kps, ps) = keys();
    let pubs: Vec<HolderPublic> = kps.iter().zip(&ps).map(|(k, p)| HolderPublic { public_key: &k.public, passphrase: p }).collect();
    match hide(b"xattr payload", "p", "txt", &pubs, Scheme::Xattr, &d.path, None) {
        Ok(id) => {
            let secs: Vec<HolderSecret> = kps.iter().zip(&ps).map(|(k, p)| HolderSecret { secret_key: &k.secret, passphrase: p }).collect();
            assert_eq!(reveal(&id, &secs, "txt").unwrap().data, b"xattr payload");
            registry::remove(&id).unwrap();
        }
        Err(e) => eprintln!("xattr unavailable on this fs, skipping: {e}"),
    }
}

#[test]
fn timestamps_works() {
    // The package carries ~5 KB of key material; the timestamp carrier holds only
    // ~2.5 bytes/file, so it needs a few thousand files. Create enough and verify.
    let d = TempDir::new("ts");
    make_files(&d.path, 2600);
    check(Scheme::Timestamps, &d.path);
}

#[test]
fn content_scatter_works() {
    let d = TempDir::new("cs");
    for i in 0..6 {
        fs::write(d.path.join(format!("img_{i}.png")), format!("PNG fake image body {i} ...............")).unwrap();
    }
    check(Scheme::ContentScatter, &d.path);
}

#[test]
fn ntfs_ads_is_gated_off_non_windows() {
    if cfg!(not(windows)) {
        let d = TempDir::new("ads");
        make_files(&d.path, 4);
        let (kps, ps) = keys();
        let pubs: Vec<HolderPublic> = kps.iter().zip(&ps).map(|(k, p)| HolderPublic { public_key: &k.public, passphrase: p }).collect();
        // Must refuse cleanly (not silently corrupt) on non-Windows.
        assert!(hide(b"x", "p", "txt", &pubs, Scheme::Ntfs, &d.path, None).is_err());
    }
}
