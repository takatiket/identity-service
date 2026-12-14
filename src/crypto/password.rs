use std::sync::Arc;

use argon2::password_hash::{self, PasswordHash, SaltString, rand_core::OsRng};
use argon2::{Algorithm, Argon2, Params, PasswordHasher as _, PasswordVerifier as _, Version};
use tokio::sync::Semaphore;

#[derive(Debug, thiserror::Error)]
pub enum PasswordError {
    #[error("password hash: {0}")]
    Hash(String),
    #[error("password worker: {0}")]
    Worker(String),
}

/// Hashing Argon2id yang dijalankan di thread blocking dengan batas paralelisme.
///
/// Hashing sengaja mahal (CPU + memori). Tanpa `spawn_blocking` ia memblokir
/// executor async; tanpa semaphore, banjir login bisa menghabiskan CPU/RAM dan
/// dipakai untuk DoS. Permintaan berlebih mengantre di semaphore.
#[derive(Clone)]
pub struct Passwords {
    argon: Argon2<'static>,
    permits: Arc<Semaphore>,
    /// Hash tiruan untuk email yang tidak dikenal, supaya waktu respons tidak
    /// membocorkan apakah email terdaftar.
    dummy: Arc<String>,
}

impl Passwords {
    /// Parameter OWASP minimum untuk Argon2id: m=19 MiB, t=2, p=1. Sesuaikan
    /// setelah benchmark di hardware target.
    pub fn production(max_parallel: usize) -> Self {
        let params = Params::new(19 * 1024, 2, 1, None).expect("parameter argon2 valid");
        Self::with_params(max_parallel, params)
    }

    pub fn with_params(max_parallel: usize, params: Params) -> Self {
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let salt = SaltString::generate(&mut OsRng);
        let dummy = argon
            .hash_password(b"dummy-password-untuk-menyamakan-waktu", &salt)
            .expect("hash dummy")
            .to_string();
        Passwords {
            argon,
            permits: Arc::new(Semaphore::new(max_parallel.max(1))),
            dummy: Arc::new(dummy),
        }
    }

    pub async fn hash(&self, password: String) -> Result<String, PasswordError> {
        let argon = self.argon.clone();
        self.run(move || {
            let salt = SaltString::generate(&mut OsRng);
            argon
                .hash_password(password.as_bytes(), &salt)
                .map(|h| h.to_string())
                .map_err(|e| PasswordError::Hash(e.to_string()))
        })
        .await
    }

    /// `Ok(false)` untuk password salah; `Err` hanya untuk hash rusak / kegagalan worker.
    pub async fn verify(&self, password: String, phc: String) -> Result<bool, PasswordError> {
        let argon = self.argon.clone();
        self.run(move || {
            let parsed = PasswordHash::new(&phc).map_err(|e| PasswordError::Hash(e.to_string()))?;
            match argon.verify_password(password.as_bytes(), &parsed) {
                Ok(()) => Ok(true),
                Err(password_hash::Error::Password) => Ok(false),
                Err(e) => Err(PasswordError::Hash(e.to_string())),
            }
        })
        .await
    }

    /// Menjalankan pekerjaan verifikasi yang sama mahalnya dengan login asli.
    pub async fn verify_dummy(&self, password: String) {
        let _ = self.verify(password, self.dummy.as_ref().clone()).await;
    }

    async fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce() -> Result<T, PasswordError> + Send + 'static,
    ) -> Result<T, PasswordError> {
        let permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| PasswordError::Worker(e.to_string()))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            job()
        })
        .await
        .map_err(|e| PasswordError::Worker(e.to_string()))?
    }
}

#[cfg(test)]
pub fn cheap() -> Passwords {
    Passwords::with_params(4, Params::new(8, 1, 1, None).unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[rocket::async_test]
    async fn hash_lalu_verify() {
        let p = cheap();
        let phc = p.hash("rahasia-banget-1".into()).await.unwrap();
        assert!(phc.starts_with("$argon2id$"));
        assert!(
            p.verify("rahasia-banget-1".into(), phc.clone())
                .await
                .unwrap()
        );
        assert!(!p.verify("salah".into(), phc).await.unwrap());
    }

    #[rocket::async_test]
    async fn hash_berbeda_tiap_kali_karena_salt() {
        let p = cheap();
        let a = p.hash("sama".into()).await.unwrap();
        let b = p.hash("sama".into()).await.unwrap();
        assert_ne!(a, b);
    }

    #[rocket::async_test]
    async fn hash_rusak_adalah_error_bukan_false() {
        let p = cheap();
        assert!(p.verify("x".into(), "bukan-phc".into()).await.is_err());
    }

    #[rocket::async_test]
    async fn banyak_hash_paralel_melewati_semaphore() {
        let p = Passwords::with_params(2, Params::new(8, 1, 1, None).unwrap());
        let jobs: Vec<_> = (0..8)
            .map(|i| {
                let p = p.clone();
                rocket::tokio::spawn(async move { p.hash(format!("pw-{i}")).await.unwrap() })
            })
            .collect();
        for j in jobs {
            assert!(j.await.unwrap().starts_with("$argon2id$"));
        }
    }
}
