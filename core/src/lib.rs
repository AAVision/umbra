//! # umbra core
//!
//! Multi-carrier steganography engine. The payload is encrypted, split via
//! XOR additive secret sharing, sealed per-holder with post-quantum keys, and
//! scattered across unconventional carriers (filesystem timestamps, zero-width
//! Unicode, git history, ...) at randomized positions — without corrupting any
//! host file.
//!
//! This crate is UI-agnostic: both the CLI and the Tauri GUI are thin views
//! over the types defined here.
//!
//! ## Modules
//! - [`method`]   — the `StegMethod` trait every carrier implements.
//! - [`crypto`]   — XChaCha20-Poly1305 + Argon2id (quantum-safe symmetric).
//! - [`sharing`]  — XOR additive n-of-n secret sharing (information-theoretic).
//! - [`holder`]   — ML-KEM-1024 (Kyber) per-holder sealing (post-quantum).
//! - [`rollback`] — the verify-or-rollback "don't break anything" core.

pub mod applock;
pub mod carriers;
pub mod crypto;
pub mod detect;
pub mod holder;
pub mod id;
pub mod method;
pub mod orchestrator;
pub mod pipeline;
pub mod platform;
pub mod registry;
pub mod rollback;
pub mod sharing;
pub mod vault;

/// Crate version, surfaced to the CLI/GUI.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
