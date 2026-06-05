/// File-based encrypted password storage.
/// Passwords are stored as a JSON array of site entries, with each password individually encrypted
/// using the master password.
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};

use crate::crypto;

/// A single password entry for a website/service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordEntry {
    /// Site name (e.g., "github.com", "netflix").
    pub site: String,
    /// Optional username/email for the site.
    pub username: Option<String>,
    /// Encrypted password (Base64).
    pub encrypted_password: String,
    /// Optional notes.
    pub notes: Option<String>,
    /// Unix timestamp when this entry was created.
    pub created_at: u64,
    /// Unix timestamp when this entry was last modified.
    pub updated_at: u64,
}

impl PasswordEntry {
    /// Decrypt the stored password using the master password.
    pub fn decrypt_password(&self, master_password: &str) -> Result<String> {
        let bytes = crypto::decrypt(&self.encrypted_password, master_password)?;
        String::from_utf8(bytes).context("Decrypted password is not valid UTF-8")
    }
}

/// The complete password store, persisted as a JSON file.
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct PasswordStore {
    pub entries: Vec<PasswordEntry>,
}

impl PasswordStore {
    /// Load the store from disk, or create an empty one if the file doesn't exist.
    pub fn load(path: &Path) -> Result<Self> {
        if path.exists() {
            let data = fs::read_to_string(path)
                .with_context(|| format!("Failed to read password file: {}", path.display()))?;
            if data.trim().is_empty() {
                return Ok(Self::default());
            }
            serde_json::from_str(&data)
                .with_context(|| format!("Failed to parse password file: {}", path.display()))
        } else {
            Ok(Self::default())
        }
    }

    /// Save the store to disk, creating directories if needed.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create directory: {}", parent.display()))?;
        }
        let data = serde_json::to_string_pretty(self)?;
        fs::write(path, &data)
            .with_context(|| format!("Failed to write password file: {}", path.display()))?;
        Ok(())
    }

    /// Add or update a password entry for the given site.
    pub fn upsert_entry(
        &mut self,
        site: &str,
        username: Option<&str>,
        password: &str,
        notes: Option<&str>,
        master_password: &str,
    ) -> Result<()> {
        let now = current_timestamp();
        let encrypted = crypto::encrypt(password.as_bytes(), master_password)?;

        if let Some(entry) = self.entries.iter_mut().find(|e| e.site == site) {
            // Update existing entry
            entry.username = username.map(|s| s.to_string());
            entry.encrypted_password = encrypted;
            entry.notes = notes.map(|s| s.to_string());
            entry.updated_at = now;
        } else {
            // Add new entry
            self.entries.push(PasswordEntry {
                site: site.to_string(),
                username: username.map(|s| s.to_string()),
                encrypted_password: encrypted,
                notes: notes.map(|s| s.to_string()),
                created_at: now,
                updated_at: now,
            });
        }
        Ok(())
    }

    /// Retrieve an entry by site name and decrypt its password.
    pub fn get_entry(&self, site: &str, master_password: &str) -> Result<Option<DecryptedEntry>> {
        let entry = match self.entries.iter().find(|e| e.site == site) {
            Some(e) => e,
            None => return Ok(None),
        };
        let password = entry.decrypt_password(master_password)?;
        Ok(Some(DecryptedEntry {
            site: entry.site.clone(),
            username: entry.username.clone(),
            password,
            notes: entry.notes.clone(),
            created_at: entry.created_at,
            updated_at: entry.updated_at,
        }))
    }

    /// Delete an entry by site name. Returns true if an entry was removed.
    pub fn delete_entry(&mut self, site: &str) -> bool {
        let len_before = self.entries.len();
        self.entries.retain(|e| e.site != site);
        self.entries.len() < len_before
    }

    /// List all sites with metadata, optionally filtered by a search query.
    pub fn list_sites(&self, query: Option<&str>) -> Vec<SiteInfo> {
        self.entries
            .iter()
            .filter(|e| {
                query.map_or(true, |q| {
                    e.site.to_lowercase().contains(&q.to_lowercase())
                        || e.username
                            .as_ref()
                            .map_or(false, |u| u.to_lowercase().contains(&q.to_lowercase()))
                })
            })
            .map(|e| SiteInfo {
                site: e.site.clone(),
                username: e.username.clone(),
                notes: e.notes.clone(),
                created_at: e.created_at,
                updated_at: e.updated_at,
            })
            .collect()
    }
}

/// A fully decrypted password entry for display.
#[derive(Debug)]
pub struct DecryptedEntry {
    pub site: String,
    pub username: Option<String>,
    pub password: String,
    pub notes: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

/// Lightweight site metadata for listing (without password).
#[derive(Debug)]
pub struct SiteInfo {
    pub site: String,
    pub username: Option<String>,
    pub notes: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

/// Get current Unix timestamp.
fn current_timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Determine the default storage path for the password file.
pub fn default_store_path() -> PathBuf {
    let dir = dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("passman");
    dir.join("passwords.json")
}
