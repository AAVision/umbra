<div align="center">

# 🌑 umbra

### Hide anything in the spaces nobody inspects — then prove you can detect it.

**Multi-carrier steganography & steganalysis, built in Rust.**
Post-quantum encryption · 3-holder secret sharing · 8 carriers · a desktop app · a detector.

[![Rust](https://img.shields.io/badge/built%20with-Rust-orange?logo=rust)](https://www.rust-lang.org/)
[![Tauri](https://img.shields.io/badge/GUI-Tauri%20v2-24C8DB?logo=tauri)](https://v2.tauri.app/)
[![Post-Quantum](https://img.shields.io/badge/crypto-post--quantum-9a7bff)]()
[![License: MIT](https://img.shields.io/badge/license-MIT-43c478)](LICENSE)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-7aa2ff)]()

<img src="docs/umbra_hide.png" width="820" alt="umbra desktop app — Hide view" />

</div>

---

## Everyone hides data in image pixels. That's the first place anyone looks.

`umbra` hides it where no one is looking: the **nanosecond fraction of a file's timestamp**, the **invisible gap between characters in a sentence**, a **PNG chunk the renderer ignores**, the **comment field of a ZIP**, the **metadata of a file instead of its contents**. The file still opens. The image still renders. The archive still extracts. Nothing looks touched — because nothing *visible* was.

Then, because hiding is only half the game, umbra ships the **other half**: a steganalysis engine that hunts for exactly these tricks.

> ⚠️ **For research, education, and authorized testing only.** Use umbra only on files, folders, and systems you own or have explicit permission to test. Steganography can be detected, and no tool is unbreakable. See [Responsible use](#-responsible-use).

---

## ✨ Why umbra is different

- **8 carriers, not 1.** Text, file-tail, PNG, ZIP, PDF, extended attributes, timestamps, and NTFS streams — each with different stealth/durability trade-offs.
- **It never corrupts the host.** Every write is **verify-or-rollback**: a file is only changed if the hidden data round-trips *and* the carrier stays valid. Proven: a tampered ZIP still passes `zipfile.testzip()`.
- **Post-quantum by design.** XChaCha20-Poly1305 + Argon2id, keys split with **information-theoretic** XOR secret sharing, and sealed to each holder with **ML-KEM-1024 (Kyber)**.
- **Three keyholders.** Recovery needs **all 3** holder keys — *plus* a 4th-factor secret (the Umbra ID). No single party, and no single secret, can recover alone.
- **Leak-free by construction.** The ID → location registry is encrypted and opaque on disk: nothing reveals *where* anything is hidden, or even *that* anything is.
- **Hide and seek.** A built-in detector flags umbra's own signatures and generic anomalies (appended data, zero-width chars, entropy spikes, PNG/ZIP markers).
- **A real desktop app.** Rust core + Tauri v2 GUI + a scriptable CLI, all over one engine.

---

## 🧠 How it works (30 seconds)

```mermaid
flowchart LR
    A[Your file] --> B[Encrypt<br/>XChaCha20-Poly1305]
    B --> C[Chunk + encrypt<br/>in parallel]
    B --> D[Split master key<br/>XOR 3-of-3]
    D --> E[Seal each share<br/>Kyber + passphrase]
    C --> F[Scatter into a carrier]
    E --> F
    F --> G[Encrypted registry<br/>ID → location]
    G --> H((Umbra ID<br/>UMB1-...))
```

**To hide:** pick a file → pick a carrier → get an `UMB1-…` ID.
**To recover:** the ID + all 3 holder keys + the declared file type. Lose any one → it's gone. That's the point.

---

## 🎭 The carriers

| Carrier | Where the data lives | Stealth | Durability | OS |
|---|---|---|---|---|
| `unicode` | zero-width chars between letters | 🟢🟢🟢 | survives text copy/paste | all |
| `eof-append` | bytes after a file's valid end | 🟢🟢 | **robust** (copy + email) | all |
| `png` | a private PNG ancillary chunk | 🟢🟢 | **robust** (image stays valid) | all |
| `zip` | the ZIP archive comment field | 🟢🟢 | **robust** (archive extracts) | all |
| `pdf` | a PDF incremental-update object | 🟢🟢 | robust (lost on re-save) | all |
| `xattr` | extended file attributes | 🟢🟢🟢 | stripped by email/zip | mac/linux |
| `timestamps` | nanosecond fraction of mtimes | 🟢🟢🟢🟢 | fragile (local only) | all |
| `ntfs-ads` | NTFS alternate data streams | 🟢🟢🟢 | stripped off-NTFS | windows |

umbra detects your OS and recommends the right set automatically.

---

## 🔐 The security model

```
your file
  └─ encrypt ─────────────── XChaCha20-Poly1305 (256-bit, quantum-safe)
       key = SHA-256( holder_master  ‖  Umbra-ID secret )
                        │                   │
                        │                   └─ 4th factor: a random 256-bit token
                        │                      (even all 3 holders can't decrypt without it)
                        └─ XOR 3-of-3 split ── information-theoretic; any 2 shares reveal NOTHING
                             └─ each share sealed per holder:
                                  ML-KEM-1024 (Kyber, post-quantum) + Argon2id passphrase
```

- **Argon2id** hardened to 256 MiB × 4 passes — brute force stays infeasible even with a quantum square-root speedup.
- **No "roll-your-own" crypto.** Standard, audited primitives only. (And, by request, **no Shamir** — umbra uses XOR additive sharing instead.)
- **Verify-or-rollback** guards every carrier write, so a failed embed never leaves a corrupted file.

---

## 🚀 Quickstart

### CLI

```bash
cargo build --release

# one keypair per holder
umbra keygen holder1 --out keys
umbra keygen holder2 --out keys
umbra keygen holder3 --out keys

# hide a file → prints your UMB1-... ID (save it!)
umbra embed --input secret.pdf --type pdf --scheme png --target ./album --host cover.png \
  --holder keys/holder1.pub --holder keys/holder2.pub --holder keys/holder3.pub

# recover it
umbra extract --id UMB1-XXXX-... --out recovered.pdf --type pdf \
  --holder keys/holder1.sec --holder keys/holder2.sec --holder keys/holder3.sec

# hunt for hidden data
umbra scan ./album
```

### Desktop app

```bash
cd gui
cargo install tauri-cli --version "^2"   # if you don't have it
cargo tauri dev
```

<div align="center">
<img src="docs/umbra_scan.png" width="820" alt="umbra desktop app — Scan view" />
</div>

---

## 🏗️ Architecture

```
umbra/
├── core/   # the engine (UI-agnostic)
│   ├── crypto · sharing · holder · id       — the security stack
│   ├── pipeline                              — parallel chunking (rayon)
│   ├── carriers/ (unicode, append, png, zip, pdf, timestamps, xattr, ads)
│   ├── registry · orchestrator · platform    — leak-free lookup, hide/reveal, OS
│   ├── rollback                              — verify-or-rollback safety
│   └── detect                                — steganalysis
├── cli/    # umbra: keygen · embed · extract · scan
└── gui/    # Tauri v2 desktop app over the same core
```

Every carrier implements one of two traits (`StegMethod` for byte-transforms,
`FsCarrier` for filesystem-metadata), so adding a 9th is a single file.

---

## 🧪 Tested

`cargo test` covers the full stack: crypto round-trips, 3-holder sealing, XOR
sharing (incl. "any 2 shares reveal nothing"), the parallel pipeline, all 8
carriers, the encrypted registry's opacity, verify-or-rollback, the detector, and
full hide→reveal end-to-end. The ZIP carrier is additionally validated against a
real archive via Python's `zipfile`.

---

## 🗺️ Roadmap

- [ ] Native file/folder pickers in the GUI (`tauri-plugin-dialog`)
- [ ] A git-history carrier (hide in commit timestamps)
- [ ] One payload split across *multiple* carriers at once (k-of-N fusion)
- [ ] A detection dashboard with entropy heatmaps
- [ ] Export/import of the registry for cross-machine recovery

---

## 🛡️ Responsible use

umbra exists to **study** steganography and steganalysis. Hiding data to evade
monitoring on systems you don't control can be illegal. Use it on your own files
and networks, or with explicit authorization. The authors take no responsibility
for misuse.

## 📄 License

[MIT](LICENSE).

<div align="center">
<sub>Built with Rust 🦀 and a healthy distrust of obvious hiding places.</sub>
</div>
