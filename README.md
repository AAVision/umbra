# umbra

Multi-carrier steganography & steganalysis toolkit (Rust + Tauri) — hides encrypted, secret-shared data across unconventional channels like filesystem timestamps, zero-width Unicode, and git history, then tries to detect it.

> ⚠️ **For research and education.** Use only on files, folders, and networks you own or are explicitly authorized to test. Steganography can be detected; no tool is perfectly secure.

## Design

```
payload
  → encrypt (XChaCha20-Poly1305, Argon2id KDF)
  → split via k-of-N secret sharing
  → group into per-holder bundles, each encrypted under that holder's key
  → scatter across carriers at randomized positions (per-run seed)
  → hide an encrypted manifest (positions + seed) inside a carrier
```

Every write is **verify-or-rollback**: a host file is modified only if it still
round-trips and passes a carrier-specific validity check, so nothing gets
corrupted.

## Workspace layout

| Crate  | Purpose                                                        |
|--------|---------------------------------------------------------------|
| `core` | UI-agnostic engine: `StegMethod` trait, crypto, sharing, carriers |
| `cli`  | `umbra` command-line front-end                                |
| `gui`  | Tauri desktop app (added later)                               |

## Carriers

| Carrier | Kind | Stealth | Durability |
|---|---|---|---|
| `unicode` | zero-width chars in text | high | survives text copy/paste |
| `eof-append` | bytes after a file's valid end | medium | robust (survives copy + email) |
| `png` | private PNG ancillary chunk | medium | robust (image stays valid) |
| `zip` | ZIP archive comment | medium | robust (archive still extracts) |
| `pdf` | PDF incremental-update object | medium | robust; lost on PDF re-save |
| `xattr` | extended attributes (mac/linux) | high | stripped by email/zip |
| `timestamps` | nanosecond file mtimes | highest | fragile (local only; tiny capacity) |
| `ntfs-ads` | NTFS alternate data stream (windows) | high | stripped by email/non-NTFS copy |

umbra detects the OS and recommends carriers accordingly
(`platform::recommended_carriers()`): macOS/Linux get `xattr`, Windows gets
`ntfs-ads`; the robust cross-platform carriers are offered everywhere.

## Security

- **XChaCha20-Poly1305** (256-bit) authenticated encryption — quantum-safe.
- **Argon2id** (256 MiB × 4) passphrase hardening.
- **XOR additive 3-of-3** secret sharing — information-theoretic.
- **ML-KEM-1024 (Kyber)** per-holder sealing — post-quantum; needs the holder's
  secret key *and* passphrase.
- **Umbra ID** — required 4th-factor secret; even all 3 holders can't decrypt
  without it.
- **Encrypted, opaque registry** — ID → location lookup that leaks nothing on disk.
- **Verify-or-rollback** on every write — a host file is only changed if the data
  round-trips and the carrier stays valid.

## Quick start (CLI)

```bash
cargo build --release
# 1) make a keypair per holder
umbra keygen holder1 --out keys
umbra keygen holder2 --out keys
umbra keygen holder3 --out keys
# 2) hide a file (prints the Umbra ID — save it!)
umbra embed --input secret.pdf --type pdf --scheme unicode --target ./folder \
  --holder keys/holder1.pub --holder keys/holder2.pub --holder keys/holder3.pub
# 3) recover it
umbra extract --id UMB1-.... --out recovered.pdf --type pdf \
  --holder keys/holder1.sec --holder keys/holder2.sec --holder keys/holder3.sec
# inspect a file/folder for hidden data
umbra scan ./folder
```

GUI: see [`gui/README.md`](gui/README.md) (`cd gui && cargo tauri dev`).

## Status

Core engine, all five carriers, CLI, and the Tauri GUI are implemented and
tested (`cargo test`). The GUI is a working scaffold (paths typed directly;
add `tauri-plugin-dialog` for native pickers).

## License

See [LICENSE](LICENSE).
