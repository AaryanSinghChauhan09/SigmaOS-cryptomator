#![forbid(unsafe_code)]
//! sigmaos-cryptomator — SigmaOS vault manager CLI
//! Backed by `sigmaos_cryptomator::CryptomatorManager`.
//! Vault state persists as JSON under `$XDG_STATE_HOME/sigmaos/cryptomator.json`.

use clap::{Parser, Subcommand};
use sigmaos_cryptomator::{CryptomatorManager, CryptomatorVault};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::exit;

#[derive(Parser)]
#[command(name = "sigmaos-cryptomator", about = "SigmaOS vault manager")]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Add a vault
    Add { name: String, path: String },
    /// Unlock a vault at a mount path
    Unlock { name: String, mount: String },
    /// Lock a vault
    Lock { name: String },
    /// List all vaults
    List,
    /// Show vault counts and state path
    Status,
}

fn state_path() -> PathBuf {
    let base = env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let mut p = env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/tmp"));
            p.push(".local/state");
            p
        });
    base.join("sigmaos/cryptomator.json")
}

fn load() -> Vec<CryptomatorVault> {
    if let Ok(text) = fs::read_to_string(state_path()) {
        if let Ok(v) = serde_json::from_str::<Vec<CryptomatorVault>>(&text) {
            return v;
        }
    }
    Vec::new()
}

fn save(vaults: &[CryptomatorVault]) -> Result<(), String> {
    let path = state_path();
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let text = serde_json::to_string_pretty(vaults).map_err(|e| e.to_string())?;
    fs::write(&path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn manager(vaults: Vec<CryptomatorVault>) -> CryptomatorManager {
    let mut mgr = CryptomatorManager::new();
    for v in vaults {
        // Tolerate duplicate names in a hand-edited/corrupt state file —
        // keep the first entry rather than dropping the whole manager.
        let _ = mgr.add_vault(v);
    }
    mgr
}

fn main() {
    let cli = Cli::parse();
    let vaults = load();
    let mut mgr = manager(vaults);
    let result: Result<(), String> = (|| {
        match cli.cmd {
            Commands::Add { name, path } => {
                let vault = CryptomatorVault::new(&name, &path).map_err(|e| e.to_string())?;
                mgr.add_vault(vault).map_err(|e| e.to_string())?;
                save(mgr.vaults())?;
                println!("added vault '{name}'");
            }
            Commands::Unlock { name, mount } => {
                mgr.get_vault_mut(&name)
                    .map_err(|e| e.to_string())?
                    .unlock(&mount)
                    .map_err(|e| e.to_string())?;
                save(mgr.vaults())?;
                println!("unlocked '{name}' at {mount}");
            }
            Commands::Lock { name } => {
                mgr.get_vault_mut(&name)
                    .map_err(|e| e.to_string())?
                    .lock()
                    .map_err(|e| e.to_string())?;
                save(mgr.vaults())?;
                println!("locked '{name}'");
            }
            Commands::List => {
                for v in mgr.vaults() {
                    let mount = v.mount_path.as_deref().unwrap_or("-");
                    println!("{} [{:?}] {} -> {}", v.name, v.state, v.vault_path, mount);
                }
                if mgr.vaults().is_empty() {
                    println!("(no vaults)");
                }
            }
            Commands::Status => {
                println!("vaults: {}", mgr.vaults().len());
                println!("unlocked: {}", mgr.unlocked_vaults().len());
                println!("state: {}", state_path().display());
            }
        }
        Ok(())
    })();
    if let Err(e) = result {
        eprintln!("sigmaos-cryptomator: {e}");
        exit(1);
    }
}
