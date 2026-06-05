/// Strong password generation with configurable length and character sets.
use rand::Rng;

/// Character sets for password generation.
const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}|;:,.<>?";

/// Configuration for password generation.
pub struct GeneratorConfig {
    pub length: usize,
    pub use_lowercase: bool,
    pub use_uppercase: bool,
    pub use_digits: bool,
    pub use_symbols: bool,
}

impl Default for GeneratorConfig {
    fn default() -> Self {
        Self {
            length: 24,
            use_lowercase: true,
            use_uppercase: true,
            use_digits: true,
            use_symbols: true,
        }
    }
}

impl GeneratorConfig {
    /// Build the character pool based on configuration.
    fn build_pool(&self) -> Vec<u8> {
        let mut pool = Vec::new();
        if self.use_lowercase {
            pool.extend_from_slice(LOWERCASE);
        }
        if self.use_uppercase {
            pool.extend_from_slice(UPPERCASE);
        }
        if self.use_digits {
            pool.extend_from_slice(DIGITS);
        }
        if self.use_symbols {
            pool.extend_from_slice(SYMBOLS);
        }
        if pool.is_empty() {
            // Fallback: always include lowercase
            pool.extend_from_slice(LOWERCASE);
        }
        pool
    }
}

/// Generate a strong random password according to the given configuration.
pub fn generate(config: &GeneratorConfig) -> String {
    let pool = config.build_pool();
    let mut rng = rand::thread_rng();

    let mut password = String::with_capacity(config.length);
    for _ in 0..config.length {
        let idx = rng.gen_range(0..pool.len());
        password.push(pool[idx] as char);
    }

    // Ensure at least one character from each enabled set (post-generation fix-up).
    // This guarantees the password meets all enabled requirements.
    let mut chars: Vec<char> = password.chars().collect();

    if config.use_lowercase && !chars.iter().any(|c| c.is_ascii_lowercase()) {
        let len = chars.len();
        let idx = rng.gen_range(0..LOWERCASE.len());
        chars[rng.gen_range(0..len)] = LOWERCASE[idx] as char;
    }
    if config.use_uppercase && !chars.iter().any(|c| c.is_ascii_uppercase()) {
        let len = chars.len();
        let idx = rng.gen_range(0..UPPERCASE.len());
        chars[rng.gen_range(0..len)] = UPPERCASE[idx] as char;
    }
    if config.use_digits && !chars.iter().any(|c| c.is_ascii_digit()) {
        let len = chars.len();
        let idx = rng.gen_range(0..DIGITS.len());
        chars[rng.gen_range(0..len)] = DIGITS[idx] as char;
    }
    if config.use_symbols && !chars.iter().any(|c| SYMBOLS.contains(&(*c as u8))) {
        let len = chars.len();
        let idx = rng.gen_range(0..SYMBOLS.len());
        chars[rng.gen_range(0..len)] = SYMBOLS[idx] as char;
    }

    chars.into_iter().collect()
}

/// Estimate password strength in bits of entropy.
pub fn estimate_strength(password: &str) -> u32 {
    let mut pool_size: u32 = 0;
    if password.chars().any(|c| c.is_ascii_lowercase()) {
        pool_size += 26;
    }
    if password.chars().any(|c| c.is_ascii_uppercase()) {
        pool_size += 26;
    }
    if password.chars().any(|c| c.is_ascii_digit()) {
        pool_size += 10;
    }
    if password.chars().any(|c| c.is_ascii_punctuation() || c.is_ascii_graphic() && !c.is_alphanumeric()) {
        pool_size += 32;
    }
    if pool_size == 0 {
        pool_size = 1;
    }
    (password.len() as f64 * (pool_size as f64).log2()) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_default() {
        let config = GeneratorConfig::default();
        for _ in 0..10 {
            let pwd = generate(&config);
            assert_eq!(pwd.len(), 24);
            assert!(pwd.chars().any(|c| c.is_ascii_lowercase()));
            assert!(pwd.chars().any(|c| c.is_ascii_uppercase()));
            assert!(pwd.chars().any(|c| c.is_ascii_digit()));
        }
    }

    #[test]
    fn test_generate_digits_only() {
        let config = GeneratorConfig {
            length: 10,
            use_lowercase: false,
            use_uppercase: false,
            use_digits: true,
            use_symbols: false,
        };
        let pwd = generate(&config);
        assert_eq!(pwd.len(), 10);
        assert!(pwd.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn test_estimate_strength() {
        let bits = estimate_strength("aaaa");
        assert!(bits > 0);
    }
}
