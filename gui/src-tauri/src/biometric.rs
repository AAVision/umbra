//! OS keychain + biometric (Touch ID / Windows Hello) helpers for the app lock.
//!
//! Everything here degrades gracefully: if the platform has no keychain or no
//! biometric sensor, these return `None`/`false` and the app simply falls back
//! to the password. Nothing ever panics the command.
//!
//! Two secrets live in the keychain:
//!  - `device-pepper`: 32 random bytes, created once per device. Mixed into the
//!    history key derivation so the encrypted history is *bound to this device* —
//!    a copied file is useless elsewhere even with the password.
//!  - `app-password`: stored only when the user turns on fingerprint unlock;
//!    released after a successful biometric check.

const SERVICE: &str = "com.umbra.umbra";
const ACCT_PEPPER: &str = "device-pepper";
const ACCT_PASSWORD: &str = "app-password";

fn entry(account: &str) -> Option<keyring::Entry> {
    keyring::Entry::new(SERVICE, account).ok()
}

fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        s.push_str(&format!("{byte:02x}"));
    }
    s
}
fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Per-device pepper, created on first use. `None` when no keychain is available.
pub fn pepper() -> Option<Vec<u8>> {
    let e = entry(ACCT_PEPPER)?;
    if let Ok(hex) = e.get_password() {
        if let Some(bytes) = from_hex(&hex) {
            if !bytes.is_empty() {
                return Some(bytes);
            }
        }
    }
    // Create a fresh 32-byte pepper (reuse core's CSPRNG via Key::random).
    let fresh = umbra_core::crypto::Key::random().0.to_vec();
    e.set_password(&to_hex(&fresh)).ok()?;
    Some(fresh)
}

pub fn store_password(pw: &str) -> bool {
    entry(ACCT_PASSWORD).and_then(|e| e.set_password(pw).ok()).is_some()
}
pub fn fetch_password() -> Option<String> {
    entry(ACCT_PASSWORD)?.get_password().ok()
}
pub fn clear_password() -> bool {
    match entry(ACCT_PASSWORD) {
        Some(e) => {
            let _ = e.delete_credential();
            true
        }
        None => false,
    }
}
pub fn has_password() -> bool {
    fetch_password().is_some()
}

/// Whether this platform has a biometric path we support (Touch ID / Hello).
pub fn available() -> bool {
    cfg!(any(target_os = "macos", target_os = "windows"))
}

/// Present a blocking biometric prompt. Returns true only on a successful check.
pub fn authenticate(reason: &str) -> bool {
    use robius_authentication::{
        AndroidText, BiometricStrength, Context, PolicyBuilder, Text, WindowsText,
    };

    // `.build()` returns Option in current versions; `.expect` also covers a
    // Result-returning version. With these options it never actually fails, and
    // any panic is contained by the spawn_blocking task this runs inside.
    let policy = PolicyBuilder::new()
        .biometrics(Some(BiometricStrength::Strong))
        .password(true)
        .action_ids(["org.umbra.unlock"]) // required on Linux, harmless elsewhere
        .build()
        .expect("build biometric policy");

    let text = Text {
        android: AndroidText {
            title: "umbra",
            subtitle: None,
            description: None,
        },
        apple: reason,
        windows: WindowsText::new_truncated("umbra", reason),
    };

    let (tx, rx) = std::sync::mpsc::channel::<bool>();
    let cb = move |res: robius_authentication::Result<()>| {
        let _ = tx.send(res.is_ok());
    };

    // Keep the context alive until the callback has fired.
    let ctx = Context::new(());
    if ctx.authenticate(text, &policy, cb).is_err() {
        return false;
    }
    let ok = rx
        .recv_timeout(std::time::Duration::from_secs(60))
        .unwrap_or(false);
    drop(ctx);
    ok
}
