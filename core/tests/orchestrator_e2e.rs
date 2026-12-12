//! End-to-end orchestration: hide a file into a folder, then reveal it with only
//! the Umbra ID + 3 holder keys + declared type (registry locates the carrier).

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use umbra_core::holder::{generate_keypair, HolderKeypair};
use umbra_core::orchestrator::{hide, reveal, Scheme};
use umbra_core::pipeline::{HolderPublic, HolderSecret};
use umbra_core::registry;

struct TempDir {
    path: PathBuf,
}
impl TempDir {
    fn new(tag: &str) -> Self {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "umbra_orch_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&p).unwrap();
        TempDir { path: p }
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn keypairs() -> (Vec<HolderKeypair>, Vec<&'static [u8]>) {
    (
        vec![generate_keypair(), generate_keypair(), generate_keypair()],
        vec![b"alpha", b"bravo", b"charlie"],
    )
}

#[test]
fn unicode_hide_reveal() {
    let (kps, ps) = keypairs();
    let pubs: Vec<HolderPublic> = kps.iter().zip(&ps)
        .map(|(k, p)| HolderPublic { public_key: &k.public, passphrase: p }).collect();
    let dir = TempDir::new("uni");

    let payload = b"launch codes: 0000 (just kidding)";
    let id = hide(payload, "secret", "txt", &pubs, Scheme::Unicode, &dir.path, None).unwrap();

    let secs: Vec<HolderSecret> = kps.iter().zip(&ps)
        .map(|(k, p)| HolderSecret { secret_key: &k.secret, passphrase: p }).collect();
    let rec = reveal(&id, &secs, "txt").unwrap();
    assert_eq!(rec.data, payload);
    assert_eq!(rec.name, "secret");

    registry::remove(&id).unwrap();
}

#[test]
fn xattr_hide_reveal() {
    let (kps, ps) = keypairs();
    let pubs: Vec<HolderPublic> = kps.iter().zip(&ps)
        .map(|(k, p)| HolderPublic { public_key: &k.public, passphrase: p }).collect();
    let dir = TempDir::new("xa");
    // a few innocent files to carry the package in their xattrs
    for i in 0..6 {
        let mut f = fs::File::create(dir.path.join(format!("doc_{i}.dat"))).unwrap();
        writeln!(f, "file {i}").unwrap();
    }

    let payload = b"the real secret lives in the attributes";
    let id = match hide(payload, "note", "txt", &pubs, Scheme::Xattr, &dir.path, None) {
        Ok(id) => id,
        Err(e) => {
            // Skip gracefully if the test filesystem lacks xattr support.
            eprintln!("xattr unavailable here: {e}");
            return;
        }
    };

    let secs: Vec<HolderSecret> = kps.iter().zip(&ps)
        .map(|(k, p)| HolderSecret { secret_key: &k.secret, passphrase: p }).collect();
    let rec = reveal(&id, &secs, "txt").unwrap();
    assert_eq!(rec.data, payload);
    registry::remove(&id).unwrap();
}

#[test]
fn eof_append_hide_reveal_keeps_host_prefix() {
    let (kps, ps) = keypairs();
    let pubs: Vec<HolderPublic> = kps.iter().zip(&ps)
        .map(|(k, p)| HolderPublic { public_key: &k.public, passphrase: p }).collect();
    let dir = TempDir::new("eof");
    let host = dir.path.join("photo.bin");
    let original = b"\x89PNG....fake image bytes....IEND".to_vec();
    fs::write(&host, &original).unwrap();

    let payload = b"appended secret that survives copying";
    let id = hide(payload, "p", "txt", &pubs, Scheme::EofAppend, &dir.path, Some(&host)).unwrap();

    // Host still begins with its original bytes (not corrupted).
    let after = fs::read(&host).unwrap();
    assert_eq!(&after[..original.len()], &original[..]);

    let secs: Vec<HolderSecret> = kps.iter().zip(&ps)
        .map(|(k, p)| HolderSecret { secret_key: &k.secret, passphrase: p }).collect();
    let rec = reveal(&id, &secs, "txt").unwrap();
    assert_eq!(rec.data, payload);
    registry::remove(&id).unwrap();
}

#[test]
fn pdf_carrier_requires_a_host() {
    let (kps, ps) = keypairs();
    let pubs: Vec<HolderPublic> = kps.iter().zip(&ps)
        .map(|(k, p)| HolderPublic { public_key: &k.public, passphrase: p }).collect();
    let dir = TempDir::new("pdfhost");

    // No host -> clean error, and NO file created in the folder.
    let err = hide(b"x", "doc", "txt", &pubs, Scheme::Pdf, &dir.path, None).err().expect("no-host should error");
    assert!(err.to_string().to_lowercase().contains("host"));
    assert_eq!(std::fs::read_dir(&dir.path).unwrap().count(), 0, "no file should be created");

    // With a real host it works.
    let host = dir.path.join("doc.pdf");
    std::fs::write(&host, b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\ntrailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n9\n%%EOF\n").unwrap();
    let id = hide(b"inside a real pdf", "doc", "txt", &pubs, Scheme::Pdf, &dir.path, Some(&host)).unwrap();
    let secs: Vec<HolderSecret> = kps.iter().zip(&ps)
        .map(|(k, p)| HolderSecret { secret_key: &k.secret, passphrase: p }).collect();
    assert_eq!(reveal(&id, &secs, "txt").unwrap().data, b"inside a real pdf");
    registry::remove(&id).unwrap();
}

#[test]
fn wrong_type_rejected_end_to_end() {
    let (kps, ps) = keypairs();
    let pubs: Vec<HolderPublic> = kps.iter().zip(&ps)
        .map(|(k, p)| HolderPublic { public_key: &k.public, passphrase: p }).collect();
    let dir = TempDir::new("type");
    let id = hide(b"%PDF fake", "doc", "pdf", &pubs, Scheme::Unicode, &dir.path, None).unwrap();

    let secs: Vec<HolderSecret> = kps.iter().zip(&ps)
        .map(|(k, p)| HolderSecret { secret_key: &k.secret, passphrase: p }).collect();
    assert!(reveal(&id, &secs, "txt").is_err()); // declared wrong type
    assert!(reveal(&id, &secs, "pdf").is_ok());
    registry::remove(&id).unwrap();
}
