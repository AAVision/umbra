//! `umbra` — command-line front-end over `umbra_core`.
//!
//! Commands:
//!   keygen   generate a holder's ML-KEM keypair (public + secret files)
//!   embed    hide a file across a carrier, printing the Umbra ID
//!   extract  recover a file with the Umbra ID + holder keys + declared type
//!   scan     basic steganalysis of a file or folder

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use std::io::Write;
use std::path::{Path, PathBuf};

use umbra_core::holder::generate_keypair;
use umbra_core::id::UmbraId;
use umbra_core::orchestrator::{self, Scheme};
use umbra_core::pipeline::{HolderPublic, HolderSecret};

#[derive(Parser)]
#[command(name = "umbra", version, about = "Multi-carrier steganography: encrypt, split, and scatter data across unconventional carriers — then detect it.")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a holder keypair (writes <name>.pub and <name>.sec).
    Keygen {
        /// Base name for the key files.
        name: String,
        /// Output directory (default: current dir).
        #[arg(long, default_value = ".")]
        out: PathBuf,
    },
    /// Hide a file. Prints the Umbra ID — store it safely; it is required to recover.
    Embed {
        /// File to hide.
        #[arg(long)]
        input: PathBuf,
        /// Carrier: unicode | eof-append | pdf | png | zip | xattr | timestamps | ntfs-ads
        #[arg(long)]
        scheme: String,
        /// Target folder (omit to use an OS-appropriate suggestion you confirm).
        #[arg(long)]
        target: Option<PathBuf>,
        /// Host file for eof-append / pdf carriers.
        #[arg(long)]
        host: Option<PathBuf>,
        /// Holder PUBLIC key files (repeat; 2 or more).
        #[arg(long = "holder")]
        holders: Vec<PathBuf>,
        /// Declared file type/extension (default: input's extension).
        #[arg(long = "type")]
        ftype: Option<String>,
    },
    /// Recover a hidden file.
    Extract {
        /// The Umbra ID token (UMB1-...).
        #[arg(long)]
        id: String,
        /// Where to write the recovered file.
        #[arg(long)]
        out: PathBuf,
        /// Declared file type/extension (must match what was hidden).
        #[arg(long = "type")]
        ftype: String,
        /// Holder SECRET key files (repeat, same order/count as embed).
        #[arg(long = "holder")]
        holders: Vec<PathBuf>,
    },
    /// Basic steganalysis: look for signs of hidden data.
    Scan {
        /// File or folder to inspect.
        path: PathBuf,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Commands::Keygen { name, out } => keygen(&name, &out),
        Commands::Embed { input, scheme, target, host, holders, ftype } => {
            embed(&input, &scheme, target.as_deref(), host.as_deref(), &holders, ftype.as_deref())
        }
        Commands::Extract { id, out, ftype, holders } => extract(&id, &out, &ftype, &holders),
        Commands::Scan { path } => scan(&path),
    }
}

fn keygen(name: &str, out: &Path) -> Result<()> {
    std::fs::create_dir_all(out).ok();
    let kp = generate_keypair();
    let pubp = out.join(format!("{name}.pub"));
    let secp = out.join(format!("{name}.sec"));
    std::fs::write(&pubp, &kp.public).with_context(|| format!("write {}", pubp.display()))?;
    std::fs::write(&secp, &kp.secret).with_context(|| format!("write {}", secp.display()))?;
    println!("Holder keypair written:");
    println!("  public : {}", pubp.display());
    println!("  secret : {}  (keep this private!)", secp.display());
    Ok(())
}

fn prompt_pass(label: &str) -> Result<Vec<u8>> {
    // Hidden TTY prompt when interactive; fall back to a plain stdin line when
    // there's no terminal (pipes / automation).
    match rpassword::prompt_password(format!("Passphrase for {label}: ")) {
        Ok(p) => Ok(p.into_bytes()),
        Err(_) => {
            eprint!("Passphrase for {label}: ");
            std::io::stderr().flush().ok();
            let mut s = String::new();
            std::io::stdin().read_line(&mut s)?;
            Ok(s.trim_end_matches(['\n', '\r']).as_bytes().to_vec())
        }
    }
}

fn confirm(question: &str) -> Result<bool> {
    print!("{question} [y/N]: ");
    std::io::stdout().flush().ok();
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(matches!(s.trim(), "y" | "Y" | "yes"))
}

fn embed(
    input: &Path,
    scheme: &str,
    target: Option<&Path>,
    host: Option<&Path>,
    holders: &[PathBuf],
    ftype: Option<&str>,
) -> Result<()> {
    if holders.len() < 2 {
        return Err(anyhow!("need at least 2 holder public keys (--holder)"));
    }
    let scheme = Scheme::from_tag(scheme)?;
    let payload = std::fs::read(input).with_context(|| format!("read {}", input.display()))?;
    let name = input.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "payload".into());
    let ftype = ftype
        .map(|s| s.to_string())
        .or_else(|| input.extension().map(|e| e.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "bin".into());

    // Load holder public keys and collect passphrases (owned, so borrows live).
    let mut pub_bytes: Vec<Vec<u8>> = Vec::new();
    let mut passes: Vec<Vec<u8>> = Vec::new();
    for (i, h) in holders.iter().enumerate() {
        pub_bytes.push(std::fs::read(h).with_context(|| format!("read {}", h.display()))?);
        passes.push(prompt_pass(&format!("holder {}", i + 1))?);
    }
    let holder_refs: Vec<HolderPublic> = pub_bytes
        .iter()
        .zip(&passes)
        .map(|(pk, pw)| HolderPublic { public_key: pk, passphrase: pw })
        .collect();

    // Resolve the target folder (confirm the suggestion if none given).
    let target_dir = match target {
        Some(t) => t.to_path_buf(),
        None => {
            let sug = orchestrator::resolve_target_dir(None)?;
            if !confirm(&format!("No folder given. Use suggested folder '{}'?", sug.display()))? {
                return Err(anyhow!("no target folder chosen — pass --target"));
            }
            sug
        }
    };

    let id = orchestrator::hide(&payload, &name, &ftype, &holder_refs, scheme, &target_dir, host)?;

    println!("\n✅ Hidden with carrier '{}' in {}", scheme.tag(), target_dir.display());
    println!("\n   UMBRA ID (store this safely — required to recover, and unrecoverable if lost):\n");
    println!("     {}\n", id.to_token());
    println!("   To recover you'll need: this ID + all {} holder keys/passphrases + the file type '{}'.", holders.len(), ftype);

    let warn = match scheme {
        Scheme::Timestamps | Scheme::Xattr | Scheme::Ntfs => format!(
            "This carrier spreads data across the FILES IN {}. Deleting, moving, renaming,\n   editing, or re-saving ANY file in that folder will corrupt or DESTROY the hidden data.",
            target_dir.display()
        ),
        Scheme::EofAppend | Scheme::Png | Scheme::Zip | Scheme::Pdf => {
            "The data lives inside the host file. Deleting, moving, or re-saving that file\n   destroys the hidden data.".to_string()
        }
        Scheme::Unicode => {
            "A carrier note file was created in the folder. Deleting or editing it destroys the hidden data.".to_string()
        }
    };
    println!("\n   ⚠️  {warn}");
    Ok(())
}

fn extract(id: &str, out: &Path, ftype: &str, holders: &[PathBuf]) -> Result<()> {
    if holders.len() < 2 {
        return Err(anyhow!("need at least 2 holder secret keys (--holder)"));
    }
    let id = UmbraId::parse(id).context("parsing Umbra ID")?;

    let mut sec_bytes: Vec<Vec<u8>> = Vec::new();
    let mut passes: Vec<Vec<u8>> = Vec::new();
    for (i, h) in holders.iter().enumerate() {
        sec_bytes.push(std::fs::read(h).with_context(|| format!("read {}", h.display()))?);
        passes.push(prompt_pass(&format!("holder {}", i + 1))?);
    }
    let holder_refs: Vec<HolderSecret> = sec_bytes
        .iter()
        .zip(&passes)
        .map(|(sk, pw)| HolderSecret { secret_key: sk, passphrase: pw })
        .collect();

    let rec = orchestrator::reveal(&id, &holder_refs, ftype)?;
    std::fs::write(out, &rec.data).with_context(|| format!("write {}", out.display()))?;
    println!("✅ Recovered '{}' ({} bytes) -> {}", rec.name, rec.data.len(), out.display());
    Ok(())
}

/// Steganalysis via the core detection engine.
fn scan(path: &Path) -> Result<()> {
    let report = umbra_core::detect::scan_path(path)
        .with_context(|| format!("scanning {}", path.display()))?;
    println!("Scanning: {}", report.target);
    if report.findings.is_empty() {
        println!("  no signs of hidden data found");
        return Ok(());
    }
    // Most severe first.
    let mut findings = report.findings.clone();
    findings.sort_by(|a, b| b.severity.cmp(&a.severity));
    for f in &findings {
        let sev = format!("{:?}", f.severity).to_uppercase();
        println!("  [{sev}] ({}) {} — {}", f.carrier, f.location, f.detail);
    }
    if let Some(max) = report.max_severity() {
        println!("\n  overall: {:?}", max);
    }
    Ok(())
}
