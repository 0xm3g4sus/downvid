use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::PathBuf;

const KEYRING_SERVICE: &str = "downvid-cli";
const KEYRING_ACCOUNT: &str = "session";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub base_url: String,
    pub device_id: String,
    pub client_id: String,
    pub access_token: String,
    pub access_expires_at: i64,
    pub refresh_token: String,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn keyring_entry() -> Option<keyring::Entry> {
    keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT).ok()
}

fn config_dir() -> Result<PathBuf> {
    let base = dirs::config_dir().context("Could not locate a config directory")?;
    Ok(base.join("downvid"))
}

fn fallback_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("session.json"))
}

pub fn save(session: &Session) -> Result<()> {
    let json = serde_json::to_string(session)?;

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if let Some(entry) = keyring_entry() {
        if entry.set_password(&json).is_ok() {
            if let Ok(path) = fallback_path() {
                let _ = fs::remove_file(path);
            }
            return Ok(());
        }
    }

    save_file(&json)
}

pub fn load() -> Result<Option<Session>> {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if let Some(entry) = keyring_entry() {
        if let Ok(json) = entry.get_password() {
            if let Ok(session) = serde_json::from_str::<Session>(&json) {
                return Ok(Some(session));
            }
        }
    }

    load_file()
}

pub fn clear() -> Result<()> {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if let Some(entry) = keyring_entry() {
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => {}
            Err(_) => {}
        }
    }

    if let Ok(path) = fallback_path() {
        if path.exists() {
            fs::remove_file(&path)
                .with_context(|| format!("Could not remove {}", path.display()))?;
        }
    }
    Ok(())
}

fn load_file() -> Result<Option<Session>> {
    let path = fallback_path()?;
    if !path.exists() {
        return Ok(None);
    }
    let text =
        fs::read_to_string(&path).with_context(|| format!("Could not read {}", path.display()))?;
    let session = serde_json::from_str(&text)
        .with_context(|| format!("Saved session in {} is invalid", path.display()))?;
    Ok(Some(session))
}

fn save_file(json: &str) -> Result<()> {
    let dir = config_dir()?;
    create_private_dir(&dir)?;
    let path = dir.join("session.json");
    let tmp = dir.join("session.json.tmp");

    write_private_file(&tmp, json.as_bytes())?;
    fs::rename(&tmp, &path).with_context(|| format!("Could not write {}", path.display()))?;
    Ok(())
}

fn create_private_dir(dir: &std::path::Path) -> Result<()> {
    if dir.exists() {
        return Ok(());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("Could not create {}", dir.display()))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).with_context(|| format!("Could not create {}", dir.display()))?;
    }
    Ok(())
}

fn write_private_file(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options
        .open(path)
        .with_context(|| format!("Could not write {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
