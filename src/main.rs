mod cli;
mod crypto;
mod generator;
mod storage;

use anyhow::{Context, Result};
use clap::Parser;
use std::path::PathBuf;

use cli::{Cli, Command};
use storage::PasswordStore;

fn main() {
    if let Err(e) = run() {
        eprintln!("Error: {:#}", e);
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args = Cli::parse();
    let store_path = args
        .store
        .map(PathBuf::from)
        .unwrap_or_else(storage::default_store_path);

    let mut store = PasswordStore::load(&store_path)?;

    match args.command {
        Command::Add {
            site,
            username,
            password,
            notes,
            generate,
        } => cmd_add(&mut store, &store_path, &site, username.as_deref(), password.as_deref(), notes.as_deref(), generate)?,

        Command::Get { site, show } => {
            cmd_get(&store, &site, show)?;
        }

        Command::List { query } => {
            cmd_list(&store, query.as_deref());
        }

        Command::Remove { site } => {
            cmd_remove(&mut store, &store_path, &site)?;
        }

        Command::Gen {
            length,
            no_lowercase,
            no_uppercase,
            no_digits,
            no_symbols,
        } => {
            cmd_gen(length, no_lowercase, no_uppercase, no_digits, no_symbols);
        }
    }

    Ok(())
}

/// Prompt the user to enter their master password securely (input hidden).
fn prompt_master_password() -> Result<String> {
    let password = rpassword::prompt_password("Master password: ")
        .context("Failed to read master password")?;
    if password.is_empty() {
        anyhow::bail!("Master password cannot be empty");
    }
    Ok(password)
}

/// Confirm the master password by entering it twice.
fn prompt_master_password_with_confirm() -> Result<String> {
    let password = rpassword::prompt_password("Master password: ")
        .context("Failed to read master password")?;
    if password.is_empty() {
        anyhow::bail!("Master password cannot be empty");
    }
    let confirm = rpassword::prompt_password("Confirm master password: ")
        .context("Failed to read confirmation")?;
    if password != confirm {
        anyhow::bail!("Passwords do not match");
    }
    Ok(password)
}

/// Prompt for a regular password (hidden input).
fn prompt_password(prompt: &str) -> Result<String> {
    let password = rpassword::prompt_password(prompt).context("Failed to read password")?;
    Ok(password)
}

/// Add a new password entry or update an existing one.
fn cmd_add(
    store: &mut PasswordStore,
    store_path: &std::path::Path,
    site: &str,
    username: Option<&str>,
    password: Option<&str>,
    notes: Option<&str>,
    generate: bool,
) -> Result<()> {
    let master_password = prompt_master_password_with_confirm()?;

    let final_password: String;
    if generate {
        let config = generator::GeneratorConfig::default();
        final_password = generator::generate(&config);
        let bits = generator::estimate_strength(&final_password);
        println!("Generated password ({} bits of entropy): {}", bits, final_password);
        println!("Store this password safely — it will now be encrypted.");
    } else if let Some(pw) = password {
        final_password = pw.to_string();
    } else {
        final_password = prompt_password("Site password: ")?;
        let confirm = prompt_password("Confirm site password: ")?;
        if final_password != confirm {
            anyhow::bail!("Site passwords do not match");
        }
    }

    store.upsert_entry(site, username, &final_password, notes, &master_password)?;
    store.save(store_path)?;

    println!("✓ Password for '{}' saved successfully.", site);
    Ok(())
}

/// Retrieve and display a password entry.
fn cmd_get(store: &PasswordStore, site: &str, show: bool) -> Result<()> {
    let master_password = prompt_master_password()?;

    match store.get_entry(site, &master_password)? {
        Some(entry) => {
            println!("── {} ──", entry.site);
            if let Some(ref u) = entry.username {
                println!("  Username:  {}", u);
            }
            if show {
                println!("  Password:  {}", entry.password);
            } else {
                println!("  Password:  ******** (use --show to reveal)");
            }
            if let Some(ref n) = entry.notes {
                println!("  Notes:     {}", n);
            }
            println!("  Created:   {}", format_timestamp(entry.created_at));
            println!("  Updated:   {}", format_timestamp(entry.updated_at));
        }
        None => {
            println!("No entry found for '{}'.", site);
        }
    }
    Ok(())
}

/// List all stored sites, with optional search query.
fn cmd_list(store: &PasswordStore, query: Option<&str>) {
    let sites = store.list_sites(query);
    if sites.is_empty() {
        println!("No entries found{}.", query.map_or(String::new(), |q| format!(" matching '{}'", q)));
        return;
    }
    println!("Stored sites ({}):", sites.len());
    println!("{:-<60}", "");
    for site in &sites {
        print!("  {}", site.site);
        if let Some(ref u) = site.username {
            print!("  ({})", u);
        }
        println!();
        if let Some(ref n) = site.notes {
            println!("    ─ {}", n);
        }
        println!("    Created: {}", format_timestamp(site.created_at));
        println!("    Updated: {}", format_timestamp(site.updated_at));
    }
}

/// Delete a password entry.
fn cmd_remove(store: &mut PasswordStore, store_path: &std::path::Path, site: &str) -> Result<()> {
    if store.delete_entry(site) {
        store.save(store_path)?;
        println!("✓ Entry for '{}' deleted.", site);
    } else {
        println!("No entry found for '{}'. Nothing deleted.", site);
    }
    Ok(())
}

/// Generate a strong random password.
fn cmd_gen(
    length: usize,
    no_lowercase: bool,
    no_uppercase: bool,
    no_digits: bool,
    no_symbols: bool,
) {
    let config = generator::GeneratorConfig {
        length,
        use_lowercase: !no_lowercase,
        use_uppercase: !no_uppercase,
        use_digits: !no_digits,
        use_symbols: !no_symbols,
    };
    let password = generator::generate(&config);
    let bits = generator::estimate_strength(&password);
    println!("{}", password);
    eprintln!("(length: {}, ~{} bits of entropy)", length, bits);
}

/// Format a Unix timestamp to a human-readable string.
fn format_timestamp(ts: u64) -> String {
    use std::time::UNIX_EPOCH;
    if let Some(duration) = UNIX_EPOCH.checked_add(std::time::Duration::from_secs(ts)) {
        // Simple formatting without chrono dependency
        let secs = duration.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let days_since_epoch = secs / 86400;

        // Approximate date calculation (good enough for display)
        let mut y = 1970i64;
        let mut days = days_since_epoch as i64;
        loop {
            let days_in_year = if is_leap(y) { 366 } else { 365 };
            if days < days_in_year {
                break;
            }
            days -= days_in_year;
            y += 1;
        }
        let month_days = if is_leap(y) {
            [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        } else {
            [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        };
        let mut m = 0;
        while m < 12 && days >= month_days[m] as i64 {
            days -= month_days[m] as i64;
            m += 1;
        }
        let d = days + 1;
        let remaining = secs % 86400;
        let h = remaining / 3600;
        let min = (remaining % 3600) / 60;
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02} UTC",
            y,
            m + 1,
            d,
            h,
            min
        )
    } else {
        "unknown".to_string()
    }
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}
