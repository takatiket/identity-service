use crate::error::AppError;

pub const MAX_PASSWORD_CHARS: usize = 128;
const MIN_PASSWORD_CHARS: usize = 10;

/// Daftar singkat sebagai pengaman minimum; ganti dengan daftar password bocor
/// yang lebih lengkap (mis. 10k teratas) sebelum produksi.
const COMMON_PASSWORDS: &[&str] = &[
    "password",
    "password1",
    "password123",
    "1234567890",
    "12345678910",
    "qwertyuiop",
    "qwerty12345",
    "iloveyou12",
    "admin12345",
    "welcome123",
    "letmein123",
    "passw0rd123",
    "abc1234567",
    "1q2w3e4r5t",
    "0123456789",
    "eventku123",
    "eventku1234",
];

pub fn normalize_email(raw: &str) -> String {
    raw.trim().to_lowercase()
}

pub fn validate_email(email: &str) -> Result<(), AppError> {
    let bad = || AppError::BadRequest("format email tidak valid".to_string());

    if email.len() > 254 || email.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad());
    }
    let Some((local, domain)) = email.split_once('@') else {
        return Err(bad());
    };
    let domain_ok = domain.contains('.')
        && !domain.contains('@')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..");
    if local.is_empty() || local.len() > 64 || !domain_ok {
        return Err(bad());
    }
    Ok(())
}

pub fn validate_name(name: &str) -> Result<(), AppError> {
    let n = name.trim().chars().count();
    if n == 0 || n > 100 {
        return Err(AppError::BadRequest(
            "nama wajib diisi (maksimal 100 karakter)".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_password(password: &str, email: &str) -> Result<(), AppError> {
    let n = password.chars().count();
    if n < MIN_PASSWORD_CHARS {
        return Err(AppError::BadRequest(format!(
            "password minimal {MIN_PASSWORD_CHARS} karakter"
        )));
    }
    if n > MAX_PASSWORD_CHARS {
        return Err(AppError::BadRequest(format!(
            "password maksimal {MAX_PASSWORD_CHARS} karakter"
        )));
    }
    let lower = password.to_lowercase();
    if COMMON_PASSWORDS.contains(&lower.as_str()) || lower == email {
        return Err(AppError::BadRequest(
            "password terlalu umum, pilih yang lain".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_dinormalisasi() {
        assert_eq!(normalize_email("  Budi@Contoh.COM "), "budi@contoh.com");
    }

    #[test]
    fn email_valid_dan_tidak_valid() {
        for ok in ["a@b.co", "budi.s+tag@mail.contoh.id"] {
            assert!(validate_email(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", "tanpa-at", "@b.co", "a@", "a@b", "a@.co", "a@b.", "a@b..co", "a b@c.co",
            "a@@b.co", "a@b@c.co",
        ] {
            assert!(validate_email(bad).is_err(), "{bad}");
        }
        assert!(validate_email(&format!("{}@b.co", "a".repeat(65))).is_err());
    }

    #[test]
    fn password_aturan() {
        assert!(validate_password("cukup-panjang-1", "a@b.co").is_ok());
        assert!(validate_password("pendek", "a@b.co").is_err());
        assert!(validate_password("PASSWORD123", "a@b.co").is_err());
        assert!(validate_password(&"x".repeat(129), "a@b.co").is_err());
        assert!(validate_password("budi@contoh.com", "budi@contoh.com").is_err());
    }

    #[test]
    fn password_dihitung_per_karakter_bukan_byte() {
        // 10 karakter tapi >10 byte
        assert!(validate_password("日本語のパスワードです", "a@b.co").is_ok());
    }

    #[test]
    fn nama() {
        assert!(validate_name("Budi").is_ok());
        assert!(validate_name("   ").is_err());
        assert!(validate_name(&"n".repeat(101)).is_err());
    }
}
