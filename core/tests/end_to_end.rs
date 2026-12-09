//! Full hide → recover flow across the real pieces:
//! pipeline (encrypt/split/seal) + Unicode carrier + verify-or-rollback + Umbra ID.

use umbra_core::carriers::unicode::UnicodeCarrier;
use umbra_core::method::StegMethod;
use umbra_core::holder::{generate_keypair, HolderKeypair};
use umbra_core::id::UmbraId;
use umbra_core::pipeline::{pack, unpack, HolderPublic, HolderSecret, Package, DEFAULT_CHUNK_SIZE};
use umbra_core::rollback::embed_verified;

fn setup() -> (Vec<HolderKeypair>, Vec<&'static [u8]>) {
    (
        vec![generate_keypair(), generate_keypair(), generate_keypair()],
        vec![b"holder-one", b"holder-two", b"holder-three"],
    )
}

#[test]
fn hide_a_file_in_text_then_recover_with_id_keys_and_type() {
    let (kps, ps) = setup();
    let pubs: Vec<HolderPublic> = kps
        .iter()
        .zip(&ps)
        .map(|(kp, p)| HolderPublic { public_key: &kp.public, passphrase: p })
        .collect();

    // The "file" we want to hide.
    let file_bytes = b"TOP SECRET: the coordinates are 00.000, 00.000".to_vec();

    // 1) Pack it -> package + Umbra ID (the 4th-factor secret shown to the user).
    let (pkg, id) = pack(&file_bytes, "coords", "txt", &pubs, DEFAULT_CHUNK_SIZE).unwrap();
    let token = id.to_token();
    assert!(token.starts_with("UMB1-"));

    // 2) Serialize the package and hide it inside innocent cover text, using the
    //    package's placement seed, guarded by verify-or-rollback.
    let secs: Vec<HolderSecret> = kps
        .iter()
        .zip(&ps)
        .map(|(kp, p)| HolderSecret { secret_key: &kp.secret, passphrase: p })
        .collect();
    let seed = pkg.placement_seed(&secs, &id).unwrap();

    let package_bytes = pkg.to_bytes().unwrap();
    let cover = "Thanks for the update — looks good, let's sync tomorrow about the roadmap.".as_bytes();
    let carrier = UnicodeCarrier::new(seed);
    let stego = embed_verified(&carrier, cover, &package_bytes).unwrap();

    // The visible text is byte-for-byte unchanged (nothing broken).
    let visible: String = std::str::from_utf8(&stego)
        .unwrap()
        .chars()
        .filter(|c| *c != '\u{200B}' && *c != '\u{200C}')
        .collect();
    assert_eq!(visible, std::str::from_utf8(cover).unwrap());

    // 3) RECOVER: the user supplies the carrier + ID token + 3 keys + file type.
    let recovered_pkg_bytes = UnicodeCarrier::new(0).extract(&stego).unwrap(); // seed irrelevant to extract
    let pkg2 = Package::from_bytes(&recovered_pkg_bytes).unwrap();
    let parsed_id = UmbraId::parse(&token).unwrap();
    let rec = unpack(&pkg2, &secs, &parsed_id, "txt").unwrap();

    assert_eq!(rec.data, file_bytes);
    assert_eq!(rec.name, "coords");
}

#[test]
fn recovery_fails_without_the_id() {
    let (kps, ps) = setup();
    let pubs: Vec<HolderPublic> = kps
        .iter()
        .zip(&ps)
        .map(|(kp, p)| HolderPublic { public_key: &kp.public, passphrase: p })
        .collect();
    let (pkg, _id) = pack(b"secret", "f", "txt", &pubs, DEFAULT_CHUNK_SIZE).unwrap();
    let secs: Vec<HolderSecret> = kps
        .iter()
        .zip(&ps)
        .map(|(kp, p)| HolderSecret { secret_key: &kp.secret, passphrase: p })
        .collect();

    // All 3 holders present, but a different ID -> no recovery.
    let wrong = UmbraId::generate();
    assert!(unpack(&pkg, &secs, &wrong, "txt").is_err());
}
