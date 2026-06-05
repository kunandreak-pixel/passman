/// Cryptographic operations: key derivation, encryption, and decryption.
/// Uses Argon2id for key derivation and AES-256-GCM for encryption.
use aes_gcm::{
    aead::{Aead, OsRng},
    AeadCore, Aes256Gcm, KeyInit, Nonce,
};
use anyhow::{Context, Result};
use argon2::Argon2;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use rand::RngCore;

const SALT_LENGTH: usize = 16;
const NONCE_LENGTH: usize = 12;

/// Derive a 256-bit encryption key from a master password using Argon2id.
fn derive_key(password: &str, salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .expect("Argon2 key derivation failed");
    key
}

/// Encrypt plaintext bytes using the given password.
/// Returns Base64-encoded ciphertext with salt and nonce prepended.
pub fn encrypt(plaintext: &[u8], password: &str) -> Result<String> {
    // Generate random salt and nonce
    let mut salt = [0u8; SALT_LENGTH];
    OsRng.fill_bytes(&mut salt);

    let key = derive_key(password, &salt);
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| anyhow::anyhow!("Invalid key length: {}", e))?;

    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|e| anyhow::anyhow!("Encryption failed: {}", e))?;

    // Pack: salt (16 bytes) + nonce (12 bytes) + ciphertext
    let mut packed = Vec::with_capacity(SALT_LENGTH + NONCE_LENGTH + ciphertext.len());
    packed.extend_from_slice(&salt);
    packed.extend_from_slice(&nonce);
    packed.extend_from_slice(&ciphertext);

    Ok(BASE64.encode(&packed))
}

/// Decrypt a Base64-encoded ciphertext (with prepended salt and nonce) using the given password.
pub fn decrypt(encoded: &str, password: &str) -> Result<Vec<u8>> {
    let packed = BASE64
        .decode(encoded)
        .context("Failed to decode Base64 ciphertext")?;

    if packed.len() < SALT_LENGTH + NONCE_LENGTH {
        anyhow::bail!("Ciphertext too short: corrupted data");
    }

    let salt = &packed[..SALT_LENGTH];
    let nonce = Nonce::from_slice(&packed[SALT_LENGTH..SALT_LENGTH + NONCE_LENGTH]);
    let ciphertext = &packed[SALT_LENGTH + NONCE_LENGTH..];

    let key = derive_key(password, salt);
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| anyhow::anyhow!("Invalid key length: {}", e))?;

    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| anyhow::anyhow!("Decryption failed. Wrong master password or corrupted data."))?;

    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let password = "my_secure_master_password";
        let plaintext = b"super_secret_site_password_123!";

        let encrypted = encrypt(plaintext, password).unwrap();
        let decrypted = decrypt(&encrypted, password).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_wrong_password_fails() {
        let plaintext = b"secret_data";
        let encrypted = encrypt(plaintext, "correct_password").unwrap();
        let result = decrypt(&encrypted, "wrong_password");
        assert!(result.is_err());
    }
}
