//! umbra desktop GUI (Tauri v2) — thin command layer over `umbra_core`.
//!
//! The crypto-heavy commands (`hide`, `reveal`) run Argon2id several times
//! (256 MiB × 4 each), which takes seconds. They are `async` and offload the
//! work to a blocking thread via `spawn_blocking`, so the webview/UI thread is
//! never blocked and the window stays responsive (no freeze / "not responding").

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

mod biometric;

use umbra_core::holder::generate_keypair;
use umbra_core::id::UmbraId;
use umbra_core::orchestrator::{self, Scheme};
use umbra_core::pipeline::{HolderPublic, HolderSecret};

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct HolderIn {
    key_path: String,
    passphrase: String,
}

/// Run a blocking closure off the UI thread and flatten the result.
async fn offload<T, F>(f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| format!("background task failed: {e}"))?
}

/// Ensure the output path ends with the original file extension.
fn with_extension(out: &str, ftype: &str) -> PathBuf {
    let mut p = PathBuf::from(out);
    let want = ftype.trim_start_matches('.').to_lowercase();
    if !want.is_empty() {
        let cur = p.extension().and_then(|e| e.to_str()).map(|s| s.to_lowercase());
        if cur.as_deref() != Some(want.as_str()) {
            p.set_extension(&want);
        }
    }
    p
}

#[tauri::command]
async fn generate_holder(name: String, out_dir: String) -> Result<serde_json::Value, String> {
    offload(move || {
        let dir = PathBuf::from(&out_dir);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let kp = generate_keypair();
        let pubp = dir.join(format!("{name}.pub"));
        let secp = dir.join(format!("{name}.sec"));
        std::fs::write(&pubp, &kp.public).map_err(|e| e.to_string())?;
        std::fs::write(&secp, &kp.secret).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "public": pubp.to_string_lossy(),
            "secret": secp.to_string_lossy(),
        }))
    })
    .await
}

#[tauri::command]
async fn hide(
    input: String,
    name: String,
    ftype: String,
    scheme: String,
    target: String,
    host: Option<String>,
    holders: Vec<HolderIn>,
) -> Result<String, String> {
    offload(move || {
        let payload = std::fs::read(&input).map_err(|e| e.to_string())?;
        let scheme = Scheme::from_tag(&scheme).map_err(|e| e.to_string())?;

        let mut pub_bytes: Vec<Vec<u8>> = Vec::new();
        let mut passes: Vec<Vec<u8>> = Vec::new();
        for h in &holders {
            pub_bytes.push(std::fs::read(&h.key_path).map_err(|e| e.to_string())?);
            passes.push(h.passphrase.clone().into_bytes());
        }
        let refs: Vec<HolderPublic> = pub_bytes
            .iter()
            .zip(&passes)
            .map(|(k, p)| HolderPublic { public_key: k, passphrase: p })
            .collect();

        let host_pb = host.map(PathBuf::from);
        let id = orchestrator::hide(
            &payload,
            &name,
            &ftype,
            &refs,
            scheme,
            &PathBuf::from(&target),
            host_pb.as_deref(),
        )
        .map_err(|e| e.to_string())?;
        Ok(id.to_token())
    })
    .await
}

#[tauri::command]
async fn reveal(
    id: String,
    out: String,
    ftype: String,
    holders: Vec<HolderIn>,
) -> Result<String, String> {
    offload(move || {
        let id = UmbraId::parse(&id).map_err(|e| e.to_string())?;
        let mut sec_bytes: Vec<Vec<u8>> = Vec::new();
        let mut passes: Vec<Vec<u8>> = Vec::new();
        for h in &holders {
            sec_bytes.push(std::fs::read(&h.key_path).map_err(|e| e.to_string())?);
            passes.push(h.passphrase.clone().into_bytes());
        }
        let refs: Vec<HolderSecret> = sec_bytes
            .iter()
            .zip(&passes)
            .map(|(k, p)| HolderSecret { secret_key: k, passphrase: p })
            .collect();

        let rec = orchestrator::reveal(&id, &refs, &ftype).map_err(|e| e.to_string())?;
        let out_path = with_extension(&out, &ftype);
        std::fs::write(&out_path, &rec.data).map_err(|e| e.to_string())?;
        Ok(format!("Recovered '{}' ({} bytes) -> {}", rec.name, rec.data.len(), out_path.display()))
    })
    .await
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct VaultHolderIn {
    name: String,
    pub_path: String,
    sec_path: String,
    passphrase: String,
}

/// Generate 3 fresh keypairs and save them straight into one encrypted vault.
/// Keys are never written as loose files — they live only inside the vault.
#[tauri::command]
async fn vault_create(path: String, master: String) -> Result<String, String> {
    offload(move || {
        if master.len() < 6 {
            return Err("Master passphrase is too short — use at least 6 characters.".into());
        }
        let v = umbra_core::vault::Vault::generate(3);
        v.save_file(std::path::Path::new(&path), master.as_bytes())
            .map_err(|e| format!("Couldn't save the vault to '{}': {}. Check the folder exists and is writable.", path, e))?;
        Ok(format!("Created 3 keys and saved them in the vault → {}", path))
    })
    .await
}

/// Bundle existing holder keypairs (+ passphrases) into one encrypted vault file.
#[tauri::command]
async fn vault_save(path: String, master: String, holders: Vec<VaultHolderIn>) -> Result<String, String> {
    offload(move || {
        let mut v = umbra_core::vault::Vault::default();
        for h in &holders {
            let public = std::fs::read(&h.pub_path).map_err(|e| e.to_string())?;
            let secret = std::fs::read(&h.sec_path).map_err(|e| e.to_string())?;
            v.holders.push(umbra_core::vault::VaultHolder {
                name: h.name.clone(), public, secret, passphrase: h.passphrase.clone(),
            });
        }
        v.save_file(std::path::Path::new(&path), master.as_bytes()).map_err(|e| e.to_string())?;
        Ok(format!("Vault saved with {} holders → {}", v.holders.len(), path))
    })
    .await
}

/// Hide using keys loaded from a vault (master passphrase unlocks all 3).
#[tauri::command]
async fn vault_hide(
    input: String, name: String, ftype: String, scheme: String, target: String,
    host: Option<String>, vault_path: String, master: String,
) -> Result<String, String> {
    offload(move || {
        if vault_path.trim().is_empty() { return Err("Choose your key vault file first.".into()); }
        if target.trim().is_empty() { return Err("Choose a target folder to hide the data in.".into()); }
        if input.trim().is_empty() { return Err("Choose the file you want to hide.".into()); }
        let v = umbra_core::vault::Vault::load_file(std::path::Path::new(&vault_path), master.as_bytes())
            .map_err(|e| format!("Couldn't open the vault: {}. Check the vault file and master passphrase.", e))?;
        let payload = std::fs::read(&input)
            .map_err(|e| format!("Couldn't read the file to hide '{}': {}.", input, e))?;
        let scheme = Scheme::from_tag(&scheme).map_err(|e| format!("Unknown carrier '{}': {}.", scheme, e))?;
        let refs: Vec<HolderPublic> = v.holders.iter()
            .map(|h| HolderPublic { public_key: &h.public, passphrase: h.passphrase.as_bytes() }).collect();
        let host_pb = host.map(PathBuf::from);
        let id = orchestrator::hide(&payload, &name, &ftype, &refs, scheme, &PathBuf::from(&target), host_pb.as_deref())
            .map_err(|e| format!("Hiding failed: {}.", e))?;
        Ok(id.to_token())
    })
    .await
}

/// Reveal using keys loaded from a vault.
#[tauri::command]
async fn vault_reveal(id: String, out: String, ftype: String, vault_path: String, master: String) -> Result<String, String> {
    offload(move || {
        if id.trim().is_empty() { return Err("Paste your Umbra ID (UMB1-…) first.".into()); }
        if out.trim().is_empty() { return Err("Choose where to save the recovered file.".into()); }
        let v = umbra_core::vault::Vault::load_file(std::path::Path::new(&vault_path), master.as_bytes())
            .map_err(|e| format!("Couldn't open the vault: {}. Check the vault file and master passphrase.", e))?;
        let id = UmbraId::parse(&id)
            .map_err(|e| format!("That Umbra ID looks invalid: {}. It should start with 'UMB1-'.", e))?;
        let refs: Vec<HolderSecret> = v.holders.iter()
            .map(|h| HolderSecret { secret_key: &h.secret, passphrase: h.passphrase.as_bytes() }).collect();
        let rec = orchestrator::reveal(&id, &refs, &ftype)
            .map_err(|e| format!("Recovery failed: {}. Check the ID, the vault, and that the file type matches.", e))?;
        // Save with the original file extension.
        let out_path = with_extension(&out, &ftype);
        std::fs::write(&out_path, &rec.data)
            .map_err(|e| format!("Recovered the data but couldn't write '{}': {}.", out_path.display(), e))?;
        Ok(format!("Recovered '{}' ({} bytes) -> {}", rec.name, rec.data.len(), out_path.display()))
    })
    .await
}

/// The folder-scatter carrier used when the user picks a folder: content-scatter
/// appends encrypted chunks into the content of appendable files (images/PDF/ZIP),
/// which is high-capacity and survives copying/emailing (cross-platform).
#[tauri::command]
fn folder_scheme() -> String {
    "content-scatter".into()
}

// ---------- app lock + Umbra-ID history ----------
//
// The registry can't be listed (each entry is keyed by a hash of its ID), so the
// history of Umbra IDs is kept in its own small store, ENCRYPTED under the app
// password the user enters on open. It holds only the ID token + creation time.

#[derive(serde::Serialize, serde::Deserialize, Default, Clone)]
struct History {
    entries: Vec<HistEntry>,
}
#[derive(serde::Serialize, serde::Deserialize, Clone)]
struct HistEntry {
    id: String,
    created_at: u64,
}

fn history_path() -> PathBuf {
    umbra_core::platform::vault_dir().join("history.umbra")
}
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Magic prefix of the original (v1) history store, kept only so existing stores
/// can be read once and transparently upgraded to the hardened v2 format.
const HIST_MAGIC_V1: &[u8; 10] = b"UMBRAHIST1";

/// Decrypt a legacy v1 store: MAGIC(10) ‖ salt(16) ‖ XChaCha20(JSON), key =
/// Argon2id(password, salt). Used only to migrate old stores forward.
fn history_open_v1(password: &str, blob: &[u8]) -> Result<History, String> {
    use umbra_core::crypto;
    let m = HIST_MAGIC_V1.len();
    if blob.len() < m + crypto::SALT_LEN {
        return Err("history file is not valid".into());
    }
    let salt = &blob[m..m + crypto::SALT_LEN];
    let key = crypto::derive_key(password.as_bytes(), salt).map_err(|e| e.to_string())?;
    let pt = crypto::decrypt(&key, &blob[m + crypto::SALT_LEN..])
        .map_err(|_| "wrong password".to_string())?;
    serde_json::from_slice(&pt).map_err(|e| format!("parse history: {e}"))
}

/// Decrypt the history with the hardened app-lock KDF (Argon2id + long SHA-256
/// stretch), binding to the per-device keychain pepper when available. An old v1
/// store is read once with the legacy scheme and re-sealed as v2 automatically.
fn history_open(password: &str) -> Result<History, String> {
    let blob = std::fs::read(history_path()).map_err(|e| format!("read history: {e}"))?;

    // Legacy store from an earlier build → migrate it forward.
    if blob.len() >= HIST_MAGIC_V1.len() && &blob[..HIST_MAGIC_V1.len()] == HIST_MAGIC_V1 {
        let h = history_open_v1(password, &blob)?;
        // Re-seal in the hardened v2 format (best effort; ignore write errors).
        let _ = history_save(password, &h);
        return Ok(h);
    }

    let pepper = biometric::pepper();
    let pt = umbra_core::applock::open(password, pepper.as_deref(), &blob)
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&pt).map_err(|e| format!("parse history: {e}"))
}
fn history_save(password: &str, h: &History) -> Result<(), String> {
    let dir = umbra_core::platform::vault_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let pepper = biometric::pepper();
    let json = serde_json::to_vec(h).map_err(|e| e.to_string())?;
    let blob = umbra_core::applock::seal(password, pepper.as_deref(), &json)
        .map_err(|e| e.to_string())?;
    let p = history_path();
    let tmp = p.with_extension("tmp");
    std::fs::write(&tmp, &blob).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &p).map_err(|e| e.to_string())?;
    Ok(())
}

/// True if an app password has already been set (a history store exists).
#[tauri::command]
fn history_exists() -> bool {
    history_path().exists()
}

/// Unlock (or, on first run, set) the app password. Returns true if it just
/// created the store (first run).
#[tauri::command]
async fn history_unlock(password: String) -> Result<bool, String> {
    offload(move || {
        if history_path().exists() {
            history_open(&password).map(|_| false)
        } else {
            if password.len() < 6 {
                return Err("Choose an app password of at least 6 characters.".into());
            }
            history_save(&password, &History::default())?;
            Ok(true)
        }
    })
    .await
}

/// List stored Umbra IDs (newest first).
#[tauri::command]
async fn history_list(password: String) -> Result<Vec<HistEntry>, String> {
    offload(move || {
        if !history_path().exists() {
            return Ok(vec![]);
        }
        let mut h = history_open(&password)?;
        h.entries.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(h.entries)
    })
    .await
}

/// Append a newly created Umbra ID to the history.
#[tauri::command]
async fn history_add(password: String, id: String) -> Result<(), String> {
    offload(move || {
        let mut h = if history_path().exists() {
            history_open(&password)?
        } else {
            History::default()
        };
        h.entries.push(HistEntry { id, created_at: now_secs() });
        history_save(&password, &h)
    })
    .await
}

// ---------- fingerprint / Touch ID unlock ----------

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BioStatus {
    available: bool,
    enrolled: bool,
}

/// Whether a biometric sensor is usable here, and whether the user has already
/// enabled fingerprint unlock on this device.
#[tauri::command]
fn biometric_status() -> BioStatus {
    BioStatus {
        available: biometric::available(),
        enrolled: biometric::has_password(),
    }
}

/// Turn on fingerprint unlock: verify the password, run one biometric check, then
/// store the password in the OS keychain (Touch ID / Windows Hello).
#[tauri::command]
async fn biometric_enable(password: String) -> Result<bool, String> {
    offload(move || {
        if !history_path().exists() {
            return Err("Set an app password first.".into());
        }
        history_open(&password)?; // fails if the password is wrong
        if !biometric::available() {
            return Err("No fingerprint / Touch ID sensor is available on this device.".into());
        }
        if !biometric::authenticate("Enable fingerprint unlock for umbra") {
            return Err("Fingerprint check was cancelled.".into());
        }
        if !biometric::store_password(&password) {
            return Err("Couldn't access this device's secure keychain.".into());
        }
        Ok(true)
    })
    .await
}

/// Prompt for fingerprint; on success, return the stored app password so the UI
/// can unlock exactly as a typed password would.
#[tauri::command]
async fn biometric_unlock() -> Result<String, String> {
    offload(move || {
        if !biometric::has_password() {
            return Err("Fingerprint unlock isn't set up on this device.".into());
        }
        if !biometric::authenticate("Unlock umbra") {
            return Err("Fingerprint not recognized.".into());
        }
        biometric::fetch_password()
            .ok_or_else(|| "Couldn't read the saved password from the keychain.".to_string())
    })
    .await
}

/// Forget the fingerprint-stored password.
#[tauri::command]
fn biometric_disable() -> bool {
    biometric::clear_password()
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct HealthOut {
    scheme: String,
    files_present: usize,
    files_total: usize,
    recoverable: bool,
    redundant: bool,
    shards_present: Option<usize>,
    shards_needed: Option<usize>,
    shards_total: Option<usize>,
    can_lose: Option<usize>,
}

/// Report how survivable a hidden payload is (uses only the Umbra ID).
#[tauri::command]
async fn health(id: String) -> Result<HealthOut, String> {
    offload(move || {
        let uid = umbra_core::id::UmbraId::parse(id.trim()).map_err(|e| e.to_string())?;
        let h = umbra_core::orchestrator::health(&uid).map_err(|e| e.to_string())?;
        let out = match h.shards {
            Some(s) => HealthOut {
                scheme: h.scheme,
                files_present: h.files_present,
                files_total: h.files_total,
                recoverable: s.recoverable(),
                redundant: true,
                shards_present: Some(s.present),
                shards_needed: Some(s.needed),
                shards_total: Some(s.total),
                can_lose: Some(s.margin()),
            },
            None => HealthOut {
                scheme: h.scheme,
                files_present: h.files_present,
                files_total: h.files_total,
                recoverable: h.files_present == h.files_total && h.files_total > 0,
                redundant: false,
                shards_present: None,
                shards_needed: None,
                shards_total: None,
                can_lose: None,
            },
        };
        Ok(out)
    })
    .await
}

#[tauri::command]
fn suggested_folder() -> Option<String> {
    umbra_core::platform::suggested_target_dirs()
        .into_iter()
        .next()
        .map(|p| p.to_string_lossy().into_owned())
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            generate_holder,
            hide,
            reveal,
            vault_create,
            vault_save,
            vault_hide,
            vault_reveal,
            folder_scheme,
            suggested_folder,
            history_exists,
            history_unlock,
            history_list,
            history_add,
            biometric_status,
            biometric_enable,
            biometric_unlock,
            biometric_disable,
            health
        ])
        .run(tauri::generate_context!())
        .expect("error while running umbra GUI");
}
