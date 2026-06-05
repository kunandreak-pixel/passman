# PassMan — CLI Password Manager

A secure command-line password manager written in Rust. Passwords are encrypted with AES-256-GCM and stored in a local JSON file. The master password is derived via Argon2id for brute-force resistance.

## Features

- **Encrypted storage** — Every password is individually encrypted with AES-256-GCM. The encryption key is derived from your master password using Argon2id.
- **Strong password generation** — Generate cryptographically-random passwords with configurable length and character sets.
- **Add, retrieve, list, and delete** — Full CRUD operations via a clean CLI.
- **Secure input** — Master passwords and site passwords are entered using hidden input (no echo).
- **Search** — Filter sites by name or username.
- **Portable** — Single JSON file; defaults to `~/.local/share/passman/passwords.json`.

## Installation

### Prerequisites
- Rust toolchain (1.70+). Install via [rustup](https://rustup.rs).

### Build from source

```bash
git clone https://github.com/user/passman.git
cd passman
cargo build --release
```

The binary will be at `target/release/passman`. Copy it to a directory in your `$PATH`:

```bash
sudo cp target/release/passman /usr/local/bin/
```

## Usage

### Set the master password

There is no "setup" command — just start using PassMan. The first time you add a password, you'll be prompted to set a master password (entered twice). **Choose a strong master password and remember it — there is no recovery mechanism.**

### Commands

```bash
# Add a password (prompts for master password + site password)
passman add github.com -u myemail@example.com

# Add a password with notes
passman add netflix -u myemail@example.com -n "Shared family account"

# Add a password with a generated strong password
passman add twitter.com -u myhandle -g

# Retrieve a password
passman get github.com
passman get github.com --show    # Reveal the password

# List all stored sites
passman list
passman list github              # Search for sites matching "github"

# Delete an entry
passman remove old-site.com

# Generate a strong password (without storing)
passman gen
passman gen -l 32                # 32-character password
passman gen --no-symbols         # Alphanumeric only
```

### Environment Variables

| Variable | Description |
|----------|-------------|
| `PASSMAN_STORE` | Override the default storage path |

## Security

- **AES-256-GCM**: Authenticated encryption that provides both confidentiality and integrity.
- **Argon2id**: Memory-hard key derivation to resist GPU/ASIC brute-force attacks.
- **Individual encryption**: Each password is encrypted with its own salt and nonce.
- **No password caching**: The master password is never stored on disk.
- **Secure input**: `rpassword` hides keystrokes during password entry.

### Limitations

- The master password must be remembered — there is no recovery mechanism.
- The JSON file on disk reveals which sites you have accounts on (site names and usernames are stored in plaintext for searchability). Only the passwords are encrypted.

## File Structure

```
passman/
├── Cargo.toml
├── README.md
├── .gitignore
└── src/
    ├── main.rs          # Entry point and command handlers
    ├── cli.rs           # CLI argument definitions (clap)
    ├── crypto.rs        # Encryption/decryption (AES-256-GCM + Argon2id)
    ├── generator.rs     # Password generation
    └── storage.rs       # File-based store with CRUD operations
```

## License

MIT
