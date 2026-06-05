/// CLI argument definitions using clap derive macros.
use clap::{Parser, Subcommand};

/// A secure CLI password manager with encryption.
#[derive(Parser, Debug)]
#[command(
    name = "passman",
    version = env!("CARGO_PKG_VERSION"),
    about = "A secure CLI password manager with AES-256-GCM encryption",
    long_about = "PassMan stores your passwords in an encrypted JSON file using AES-256-GCM \
                  encryption with Argon2id key derivation. All passwords are encrypted with \
                  your master password."
)]
pub struct Cli {
    /// Path to the password store file. Defaults to ~/.local/share/passman/passwords.json
    #[arg(short, long, env = "PASSMAN_STORE")]
    pub store: Option<String>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Add a new password or update an existing one
    Add {
        /// Site or service name (e.g., "github.com")
        site: String,
        /// Username or email (optional)
        #[arg(short, long)]
        username: Option<String>,
        /// The password (if not provided, you'll be prompted to enter it securely)
        #[arg(short, long)]
        password: Option<String>,
        /// Optional notes
        #[arg(short, long)]
        notes: Option<String>,
        /// Generate a strong random password instead of providing one
        #[arg(short = 'g', long)]
        generate: bool,
    },
    /// Retrieve and display a password for a site
    Get {
        /// Site or service name to retrieve
        site: String,
        /// Show the password in plain text (default hides by default)
        #[arg(short, long)]
        show: bool,
    },
    /// List all stored sites
    List {
        /// Optional search query to filter sites
        query: Option<String>,
    },
    /// Delete a stored password entry
    Remove {
        /// Site or service name to delete
        site: String,
    },
    /// Generate a strong random password
    Gen {
        /// Length of the password (default: 24)
        #[arg(short, long, default_value = "24")]
        length: usize,
        /// Disable lowercase letters
        #[arg(long)]
        no_lowercase: bool,
        /// Disable uppercase letters
        #[arg(long)]
        no_uppercase: bool,
        /// Disable digits
        #[arg(long)]
        no_digits: bool,
        /// Disable symbols
        #[arg(long)]
        no_symbols: bool,
    },
}
