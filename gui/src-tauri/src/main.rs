//! umbra desktop GUI (Tauri v2) — thin command layer over `umbra_core`.
//!
//! The crypto-heavy commands (`hide`, `reveal`) run Argon2id several times
//! (256 MiB × 4 each), which takes seconds. They are `async` and offload the
//! work to a blocking thread via `spawn_blocking`, so the webview/UI thread is
//! never blocked and the window stays responsive (no freeze / "not responding").

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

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
        std::fs::write(&out, &rec.data).map_err(|e| e.to_string())?;
        Ok(format!("Recovered '{}' ({} bytes) -> {}", rec.name, rec.data.len(), out))
    })
    .await
}

#[tauri::command]
async fn scan(path: String) -> Result<umbra_core::detect::Report, String> {
    offload(move || {
        umbra_core::detect::scan_path(std::path::Path::new(&path)).map_err(|e| e.to_string())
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
            scan,
            suggested_folder
        ])
        .run(tauri::generate_context!())
        .expect("error while running umbra GUI");
}
