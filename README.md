<div align="center">

<img src="docs/umbra_wordmark.png" width="440" alt="umbra — hidden in the gaps" />

### Hide anything in the spaces nobody inspects.

**Multi-carrier steganography, built in Rust.**
Post-quantum encryption · 3-holder secret sharing · 9 carriers · an encrypted key vault · a desktop app.

[![Rust](https://img.shields.io/badge/built%20with-Rust-orange?logo=rust)](https://www.rust-lang.org/)
[![Tauri](https://img.shields.io/badge/GUI-Tauri%20v2-24C8DB?logo=tauri)](https://v2.tauri.app/)
[![Post-Quantum](https://img.shields.io/badge/crypto-post--quantum-9a7bff)]()
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-43c478)](LICENSE)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-7aa2ff)]()

<img src="docs/umbra_hide.png" width="860" alt="umbra desktop app — Hide view" />

</div>

---

## Everyone hides data in image pixels. That's the first place anyone looks.

`umbra` hides it where no one is looking: the **nanosecond fraction of a file's timestamp**, the **invisible gap between characters in a sentence**, a **PNG chunk the renderer ignores**, the **comment field of a ZIP**, the **metadata of a file instead of its contents** — or **scattered in encrypted pieces across every image in a folder**. The file still opens. The image still renders. The archive still extracts. Nothing looks touched — because nothing *visible* was.

> ⚠️ **For research, education, and authorized testing only.** Use umbra only on files, folders, and systems you own or have explicit permission to test. Steganography can be detected, and no tool is unbreakable. See [Responsible use](#-responsible-use).

---

## ✨ Why umbra is different

- **9 carriers, not 1.** Text, file-tail, PNG, ZIP, PDF, extended attributes, timestamps, NTFS streams, and a **content-scatter** carrier that spreads one payload across many images — each with different stealth/durability trade-offs.
- **Pick a file or a folder.** Hide *inside* one file, or **scatter encrypted chunks across the images in a whole folder**. Pick nothing and umbra chooses a safe folder and asks first.
- **It never corrupts the host.** Every write is **verify-or-rollback**: a file is only changed if the hidden data round-trips *and* the carrier stays valid. The content-scatter carrier only ever *appends* to front-anchored image formats (PNG/JPEG/GIF/BMP/WebP), so the original bytes remain an untouched prefix and the image still decodes.
- **Survives deleted files.** Scattered payloads (content-scatter, xattr) are protected with **Reed-Solomon erasure coding** (~30% parity): the data is split into `k` data + `m` parity shards, one per file, and **any `k` of the `k + m` files reconstruct it** — so you can delete, edit, or re-save up to ~30% of the scattered files and still recover. A **health check** reports how many more files you can afford to lose.
- **Post-quantum by design.** XChaCha20-Poly1305 + Argon2id, keys split with **information-theoretic** XOR secret sharing, and sealed to each holder with **ML-KEM-1024 (Kyber)**.
- **Three keyholders, one vault.** umbra generates all 3 holder keys at once and seals them in a single encrypted **`vault.umbra`** file. You only remember one master passphrase.
- **A fourth factor.** Recovery needs the vault **plus** the 4th-factor secret (the Umbra ID). No single party, and no single secret, can recover alone.
- **Leak-free by construction.** The ID → location registry is encrypted and opaque on disk: nothing reveals *where* anything is hidden, or even *that* anything is.
- **Locked and logged.** The desktop app opens behind an **app password** or **Touch ID / Windows Hello**, and keeps an **encrypted history** of your Umbra IDs (IDs + timestamps only — never keys or data).
- **Hardened app lock.** The lock key is Argon2id *plus* a 250,000-round stretch, bound to a per-device keychain pepper — the history is useless if copied off your machine.
- **A real desktop app.** Rust core + Tauri v2 GUI + a scriptable CLI, all over one engine.

---

## 🧠 How it works (30 seconds)

```mermaid
flowchart LR
    A[Your file] --> B[Encrypt<br/>XChaCha20-Poly1305]
    B --> C[Chunk + encrypt<br/>in parallel]
    B --> D[Split master key<br/>XOR 3-of-3]
    D --> E[Seal all shares<br/>in vault.umbra<br/>Kyber + passphrase]
    C --> F[Scatter into a carrier<br/>one file · or a folder of images]
    E --> F
    F --> G[Encrypted registry<br/>ID → location]
    G --> H((Umbra ID<br/>UMB1-...))
```

**To hide:** pick a file *or* a folder → umbra encrypts, splits, scatters → get an `UMB1-…` ID.
**To recover:** the ID + your vault + master passphrase + the declared file type. Lose any one → it's gone. That's the point.

---

## 🎭 The carriers

| Carrier | Where the data lives | Stealth | Durability | OS |
|---|---|---|---|---|
| `unicode` | zero-width chars between letters | 🟢🟢🟢 | survives text copy/paste | all |
| `eof-append` | bytes after a file's valid end | 🟢🟢 | **robust** (copy + email) | all |
| `png` | a private PNG ancillary chunk | 🟢🟢 | **robust** (image stays valid) | all |
| `zip` | the ZIP archive comment field | 🟢🟢 | **robust** (archive extracts) | all |
| `pdf` | a PDF incremental-update object | 🟢🟢 | robust (lost on re-save) | all |
| `content-scatter` | Reed-Solomon shards across a folder's **images** | 🟢🟢🟢 | **redundant** (survives losing ~30% of files) | all |
| `xattr` | Reed-Solomon shards in extended attributes | 🟢🟢🟢 | **redundant** across files (but stripped by email/zip) | mac/linux |
| `timestamps` | nanosecond fraction of mtimes | 🟢🟢🟢🟢 | fragile (local only) | all |
| `ntfs-ads` | NTFS alternate data streams | 🟢🟢🟢 | stripped off-NTFS | windows |

umbra detects your OS and recommends the right set automatically. For a folder, it defaults to **content-scatter** so a large payload spreads safely across many images.

---

## 🔐 The security model

```
your file
  └─ encrypt ─────────────── XChaCha20-Poly1305 (256-bit, quantum-safe)
       key = SHA-256( holder_master  ‖  Umbra-ID secret )
                        │                   │
                        │                   └─ 4th factor: a random 256-bit token
                        │                      (even the full vault can't decrypt without it)
                        └─ XOR 3-of-3 split ── information-theoretic; any 2 shares reveal NOTHING
                             └─ all shares sealed in vault.umbra, per holder:
                                  ML-KEM-1024 (Kyber, post-quantum) + Argon2id passphrase
```

- **Argon2id** hardened to 256 MiB × 4 passes — brute force stays infeasible even with a quantum square-root speedup.
- **One vault, one passphrase.** The three holder keys live sealed inside `vault.umbra`; opening it needs only your master passphrase, and every chunk is encrypted under the vault **and** the Umbra ID.
- **No "roll-your-own" crypto.** Standard, audited primitives only. (And, by request, **no Shamir** — umbra uses XOR additive sharing instead.)
- **Verify-or-rollback** guards every carrier write, so a failed embed never leaves a corrupted file.
- **App password + encrypted history.** The GUI locks on open; the history of Umbra IDs is stored encrypted (Argon2id + XChaCha20-Poly1305) under that password and holds IDs and timestamps only.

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
```

### Desktop app

```bash
cd gui
cargo install tauri-cli --version "^2"   # if you don't have it
cargo tauri dev
```

The app opens behind a password you set on first launch, then it's three steps: **Create keys** (one click → `vault.umbra`), **Hide** (a file or a folder), **Reveal**.

<table>
<tr>
<td align="center" width="50%"><img src="docs/umbra_lock.png" alt="umbra — app password lock" /><br/><sub>App password on open</sub></td>
<td align="center" width="50%"><img src="docs/umbra_history.png" alt="umbra — ID history" /><br/><sub>Encrypted history of your Umbra IDs</sub></td>
</tr>
<tr>
<td align="center" width="50%"><img src="docs/umbra_hide.png" alt="umbra — Hide view" /><br/><sub>Hide a file, or scatter across a folder</sub></td>
<td align="center" width="50%"><img src="docs/umbra_howto.png" alt="umbra — How to use" /><br/><sub>Guided, three-step workflow</sub></td>
</tr>
</table>

---

## 🏗️ Architecture

```
umbra/
├── core/   # the engine (UI-agnostic)
│   ├── crypto · sharing · holder · id       — the security stack
│   ├── applock                              — hardened app-lock KDF (Argon2id + stretch)
│   ├── vault                                — the sealed 3-key vault
│   ├── pipeline                             — parallel chunking (rayon)
│   ├── carriers/ (unicode, append, png, zip, pdf, content_scatter,
│   │             timestamps, xattr, ads)
│   ├── registry · orchestrator · platform   — leak-free lookup, hide/reveal, OS
│   └── rollback                             — verify-or-rollback safety
├── cli/    # umbra: keygen · embed · extract
└── gui/    # Tauri v2 desktop app over the same core (lock · vault · history)
```

Every carrier implements one of two traits (`StegMethod` for byte-transforms,
`FsCarrier` for path-based carriers that report exactly which files they used), so
adding a 10th is a single file.

---

## 🧪 Tested

`cargo test` covers the full stack: crypto round-trips, the hardened app-lock
(stretch + device-pepper binding), 3-holder sealing, XOR sharing (incl. "any 2
shares reveal nothing"), the parallel pipeline, all 9 carriers, the encrypted
registry's opacity, verify-or-rollback, and full hide→reveal end-to-end. The ZIP
carrier is additionally validated against a real archive via Python's `zipfile`,
and the content-scatter carrier asserts the original image bytes survive untouched
as a prefix.

---

## 🗺️ Roadmap

- [x] Native file/folder pickers in the GUI (`tauri-plugin-dialog`)
- [x] Encrypted key vault + app-password lock + ID history
- [x] Content-scatter carrier (one payload across many images)
- [x] Fingerprint / Touch ID unlock + hardened app-lock KDF
- [ ] A git-history carrier (hide in commit timestamps)
- [ ] One payload split across *multiple* carrier **types** at once (k-of-N fusion)
- [ ] Export/import of the registry for cross-machine recovery

---

## 🛡️ Responsible use

umbra exists to **study** steganography. Hiding data to evade monitoring on
systems you don't control can be illegal. Use it on your own files and networks,
or with explicit authorization. The authors take no responsibility for misuse.

## 📄 License

[Apache-2.0](LICENSE).

<div align="center">
<img src="docs/umbra_logo.png" width="90" alt="umbra" />
<br/>
<sub>Built with Rust 🦀 and a healthy distrust of obvious hiding places.</sub>
</div>
