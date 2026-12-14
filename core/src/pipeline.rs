//! End-to-end packing pipeline (carrier-agnostic).
//!
//! Embed path:
//! ```text
//! payload (a named file of a known type)
//!   → chunk into fixed-size pieces
//!   → encrypt every chunk IN PARALLEL under the ENCRYPTION KEY               (rayon)
//!   → XOR-split a random holder-master into one share per holder
//!   → seal each share to its holder (Kyber + passphrase)
//!   → encrypt a manifest (chunk layout, placement seed, payload name/type)
//! → Package { header(holder bundles), manifest_blob, chunks }, plus a fresh Umbra ID
//! ```
//!
//! The ENCRYPTION KEY is derived from BOTH the holder-master (reconstructed from
//! all holders) AND the Umbra ID secret:
//! ```text
//! enc_key = SHA-256("umbra-enc-v1" || holder_master || id_secret)
//! ```
//! so the 3 holders alone cannot decrypt without the ID, and the ID alone cannot
//! decrypt without the holders.
//!
//! Extract reverses it, decrypting all chunks IN PARALLEL, then verifies the
//! caller's declared file type against the manifest before returning.

use crate::crypto::{self, Key, KEY_LEN};
use crate::holder::{self, SealedBundle};
use crate::id::UmbraId;
use crate::sharing;
use anyhow::{anyhow, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const DEFAULT_CHUNK_SIZE: usize = 4096;

#[derive(Serialize, Deserialize, Clone)]
pub struct EncChunk {
    pub blob: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Manifest {
    pub version: u32,
    pub chunk_size: usize,
    pub num_chunks: u32,
    pub total_len: u64,
    /// Drives randomized carrier placement.
    pub placement_seed: u64,
    /// Original payload name (restored on extract).
    pub payload_name: String,
    /// Declared payload type/extension, verified at extract time.
    pub payload_type: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Header {
    pub holders: Vec<SealedBundle>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Package {
    pub header: Header,
    pub manifest_blob: Vec<u8>,
    pub chunks: Vec<EncChunk>,
}

impl Package {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        // Compact binary encoding (JSON would ~4x-inflate the binary chunks).
        bincode::serialize(self).map_err(|e| anyhow!("serialize package: {e}"))
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        use bincode::Options;
        // A package recovered from a carrier is UNAUTHENTICATED until its chunks
        // decrypt, so a corrupt/hostile blob could carry a bogus length prefix and
        // make bincode pre-allocate enormous buffers (OOM/DoS). Cap how many bytes
        // deserialization may consume. This matches the wire format of
        // `bincode::serialize` (fixint, little-endian, reject-trailing), so every
        // existing package still decodes byte-for-byte.
        const MAX_PACKAGE_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB ceiling
        bincode::options()
            .with_fixint_encoding()
            .with_limit(MAX_PACKAGE_BYTES)
            .deserialize(b)
            .map_err(|e| anyhow!("deserialize package: {e}"))
    }
    /// Placement seed, recovered using the ID + holders (needed to locate chunks).
    pub fn placement_seed(&self, holders: &[HolderSecret], id: &UmbraId) -> Result<u64> {
        let enc = enc_key(&recover_master(self, holders)?, id);
        let m: Manifest = serde_json::from_slice(&crypto::decrypt(&enc, &self.manifest_blob)?)?;
        Ok(m.placement_seed)
    }
}

pub struct HolderPublic<'a> {
    pub public_key: &'a [u8],
    pub passphrase: &'a [u8],
}

pub struct HolderSecret<'a> {
    pub secret_key: &'a [u8],
    pub passphrase: &'a [u8],
}

/// Derive the real encryption key from the holder-master and the Umbra ID.
fn enc_key(holder_master: &Key, id: &UmbraId) -> Key {
    let mut h = Sha256::new();
    h.update(b"umbra-enc-v1");
    h.update(holder_master.0);
    h.update(id.key_material());
    let d = h.finalize();
    let mut k = [0u8; KEY_LEN];
    k.copy_from_slice(&d);
    Key(k)
}

fn encrypt_chunk(enc: &Key, index: u32, data: &[u8]) -> Result<EncChunk> {
    let mut pt = Vec::with_capacity(4 + data.len());
    pt.extend_from_slice(&index.to_be_bytes());
    pt.extend_from_slice(data);
    Ok(EncChunk {
        blob: crypto::encrypt(enc, &pt)?,
    })
}

fn decrypt_chunk(enc: &Key, blob: &[u8]) -> Result<(u32, Vec<u8>)> {
    let pt = crypto::decrypt(enc, blob)?;
    if pt.len() < 4 {
        return Err(anyhow!("chunk too short"));
    }
    let index = u32::from_be_bytes([pt[0], pt[1], pt[2], pt[3]]);
    Ok((index, pt[4..].to_vec()))
}

/// Pack `payload` (a named file of `payload_type`) for `holders`.
/// Returns the package and the freshly generated Umbra ID (the 4th-factor secret).
pub fn pack(
    payload: &[u8],
    payload_name: &str,
    payload_type: &str,
    holders: &[HolderPublic],
    chunk_size: usize,
) -> Result<(Package, UmbraId)> {
    if holders.len() < 2 {
        return Err(anyhow!("need at least 2 holders"));
    }
    let chunk_size = chunk_size.max(1);
    let id = UmbraId::generate();
    let holder_master = Key::random();
    let enc = enc_key(&holder_master, &id);

    let chunks: Vec<EncChunk> = payload
        .par_chunks(chunk_size)
        .enumerate()
        .map(|(i, c)| encrypt_chunk(&enc, i as u32, c))
        .collect::<Result<Vec<_>>>()?;

    let manifest = Manifest {
        version: 1,
        chunk_size,
        num_chunks: chunks.len() as u32,
        total_len: payload.len() as u64,
        placement_seed: rand::random::<u64>(),
        payload_name: payload_name.to_string(),
        payload_type: payload_type.trim_start_matches('.').to_lowercase(),
    };
    let manifest_blob = crypto::encrypt(&enc, &serde_json::to_vec(&manifest)?)?;

    let mut shares = sharing::split(&holder_master.0, holders.len())?;
    let sealed: Vec<SealedBundle> = holders
        .iter()
        .zip(shares.iter())
        .map(|(h, share)| holder::seal(h.public_key, h.passphrase, share))
        .collect::<Result<Vec<_>>>()?;
    // Wipe the raw key shares from memory now that they're sealed.
    shares.iter_mut().for_each(|s| s.zeroize());

    Ok((
        Package {
            header: Header { holders: sealed },
            manifest_blob,
            chunks,
        },
        id,
    ))
}

fn recover_master(pkg: &Package, holders: &[HolderSecret]) -> Result<Key> {
    if holders.len() != pkg.header.holders.len() {
        return Err(anyhow!(
            "need all {} holders, got {}",
            pkg.header.holders.len(),
            holders.len()
        ));
    }
    let mut shares: Vec<Vec<u8>> = holders
        .iter()
        .zip(pkg.header.holders.iter())
        .map(|(h, sealed)| holder::open(h.secret_key, h.passphrase, sealed))
        .collect::<Result<Vec<_>>>()?;
    let mut key_bytes = sharing::combine(&shares)?;
    shares.iter_mut().for_each(|s| s.zeroize());
    if key_bytes.len() != KEY_LEN {
        key_bytes.zeroize();
        return Err(anyhow!("recovered key wrong length"));
    }
    let mut k = [0u8; KEY_LEN];
    k.copy_from_slice(&key_bytes);
    key_bytes.zeroize();
    Ok(Key(k))
}

/// The recovered payload plus its original name.
#[derive(Debug)]
pub struct Recovered {
    pub name: String,
    pub data: Vec<u8>,
}

/// Unpack with all holders + the Umbra ID, verifying the declared `expected_type`.
pub fn unpack(
    pkg: &Package,
    holders: &[HolderSecret],
    id: &UmbraId,
    expected_type: &str,
) -> Result<Recovered> {
    let master = recover_master(pkg, holders)?;
    let enc = enc_key(&master, id);

    let manifest: Manifest = serde_json::from_slice(&crypto::decrypt(&enc, &pkg.manifest_blob)?)
        .map_err(|_| anyhow!("decryption failed — wrong holders/passphrases or wrong Umbra ID"))?;

    let want = expected_type.trim_start_matches('.').to_lowercase();
    if want != manifest.payload_type {
        // Deliberately generic: do NOT reveal the stored file type.
        return Err(anyhow!("the declared file type does not match the hidden file"));
    }

    let mut decrypted: Vec<(u32, Vec<u8>)> = pkg
        .chunks
        .par_iter()
        .map(|ec| decrypt_chunk(&enc, &ec.blob))
        .collect::<Result<Vec<_>>>()?;
    decrypted.sort_by_key(|(i, _)| *i);

    let mut out = Vec::with_capacity(manifest.total_len as usize);
    for (_, data) in decrypted {
        out.extend_from_slice(&data);
    }
    out.truncate(manifest.total_len as usize);

    Ok(Recovered {
        name: manifest.payload_name,
        data: out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::holder::{generate_keypair, HolderKeypair};

    fn holders() -> (Vec<HolderKeypair>, Vec<&'static [u8]>) {
        (
            vec![generate_keypair(), generate_keypair(), generate_keypair()],
            vec![b"pass-A", b"pass-B", b"pass-C"],
        )
    }
    fn pubs<'a>(kps: &'a [HolderKeypair], ps: &'a [&'a [u8]]) -> Vec<HolderPublic<'a>> {
        kps.iter()
            .zip(ps)
            .map(|(kp, p)| HolderPublic { public_key: &kp.public, passphrase: p })
            .collect()
    }
    fn secs<'a>(kps: &'a [HolderKeypair], ps: &'a [&'a [u8]]) -> Vec<HolderSecret<'a>> {
        kps.iter()
            .zip(ps)
            .map(|(kp, p)| HolderSecret { secret_key: &kp.secret, passphrase: p })
            .collect()
    }

    #[test]
    fn pack_unpack_with_id_and_type() {
        let (kps, ps) = holders();
        let (pkg, id) = pack(b"secret bytes", "notes", "txt", &pubs(&kps, &ps), DEFAULT_CHUNK_SIZE).unwrap();
        let rec = unpack(&pkg, &secs(&kps, &ps), &id, "txt").unwrap();
        assert_eq!(rec.data, b"secret bytes");
        assert_eq!(rec.name, "notes");
    }

    #[test]
    fn wrong_id_fails_even_with_all_holders() {
        let (kps, ps) = holders();
        let (pkg, _id) = pack(b"secret", "f", "bin", &pubs(&kps, &ps), DEFAULT_CHUNK_SIZE).unwrap();
        let other = UmbraId::generate();
        assert!(unpack(&pkg, &secs(&kps, &ps), &other, "bin").is_err());
    }

    #[test]
    fn wrong_declared_type_is_rejected() {
        let (kps, ps) = holders();
        let (pkg, id) = pack(b"%PDF-1.7...", "doc", "pdf", &pubs(&kps, &ps), DEFAULT_CHUNK_SIZE).unwrap();
        let err = unpack(&pkg, &secs(&kps, &ps), &id, "txt").unwrap_err();
        assert!(err.to_string().contains("does not match"));
        // the error must NOT leak the real stored type
        assert!(!err.to_string().contains("pdf"));
        // correct type works
        assert!(unpack(&pkg, &secs(&kps, &ps), &id, "pdf").is_ok());
    }

    #[test]
    fn package_bytes_roundtrip_is_wire_compatible() {
        let (kps, ps) = holders();
        let (pkg, id) = pack(b"wire test", "f", "bin", &pubs(&kps, &ps), DEFAULT_CHUNK_SIZE).unwrap();
        let bytes = pkg.to_bytes().unwrap();
        let back = Package::from_bytes(&bytes).unwrap(); // size-limited deserialize decodes our own output
        let rec = unpack(&back, &secs(&kps, &ps), &id, "bin").unwrap();
        assert_eq!(rec.data, b"wire test");
    }

    #[test]
    fn hostile_bytes_are_rejected_not_ooming() {
        // Garbage / bogus length prefixes must error cleanly, never panic or
        // attempt a giant allocation.
        assert!(Package::from_bytes(&[0xffu8; 64]).is_err());
        assert!(Package::from_bytes(&[]).is_err());
        assert!(Package::from_bytes(b"not a package").is_err());
    }

    #[test]
    fn large_payload_parallel_roundtrip() {
        let (kps, ps) = holders();
        let payload: Vec<u8> = (0..200_000).map(|i| (i % 251) as u8).collect();
        let (pkg, id) = pack(&payload, "blob", "bin", &pubs(&kps, &ps), 1024).unwrap();
        assert!(pkg.chunks.len() > 150);
        let rec = unpack(&pkg, &secs(&kps, &ps), &id, "bin").unwrap();
        assert_eq!(rec.data, payload);
    }
}
