//! Logika bisnis identity. Tidak mengimpor Rocket: bila suatu saat pindah
//! framework, hanya lapisan `http/` yang berubah.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::crypto::jwt::Keys;
use crate::crypto::password::{PasswordError, Passwords};
use crate::error::AppError;
use crate::repo::{Account, AccountStatus, NewRefresh, Rotation, Store, StoreError};
use throttle::Throttle;

pub mod throttle;
pub mod validate;

/// Role yang boleh dipilih lewat pendaftaran publik. `admin` tidak pernah lewat sini.
const SELF_SERVICE_ROLES: &[&str] = &["customer", "author"];

/// Refresh token yang tidak masuk akal panjangnya ditolak sebelum menyentuh DB.
const MAX_REFRESH_TOKEN_LEN: usize = 512;

/// Panjang maksimum alamat email (RFC 5321).
const MAX_EMAIL_LEN: usize = 254;

/// Batas satu permintaan lookup internal (plan §4.2).
pub const MAX_LOOKUP_IDS: usize = 100;

const REFRESH_INVALID: &str = "refresh token tidak valid atau kedaluwarsa";

pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("jam sistem sebelum 1970")
            .as_secs() as i64
    })
}

impl From<StoreError> for AppError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::DuplicateEmail => AppError::Conflict("email sudah terdaftar".to_string()),
            StoreError::Backend(msg) => AppError::Internal(msg),
        }
    }
}

impl From<PasswordError> for AppError {
    fn from(e: PasswordError) -> Self {
        AppError::Internal(e.to_string())
    }
}

/// Bentuk sama dengan `AuthResponse` di backoffice-service supaya frontend tidak berubah.
#[derive(Debug, Serialize)]
pub struct Tokens {
    pub token_type: &'static str,
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: i64,
    pub role: String,
}

#[derive(Debug)]
pub struct RegisterInput {
    pub name: String,
    pub email: String,
    pub password: String,
    pub role: String,
}

#[derive(Debug)]
pub struct LoginInput {
    pub email: String,
    pub password: String,
    pub role: Option<String>,
    /// Alamat klien untuk throttling; `None` bila tidak diketahui.
    pub client_ip: Option<String>,
}

pub struct AuthService {
    store: Arc<dyn Store>,
    passwords: Passwords,
    keys: Arc<Keys>,
    access_ttl: i64,
    refresh_ttl: i64,
    clock: Clock,
    throttle: Throttle,
}

impl AuthService {
    pub fn new(
        store: Arc<dyn Store>,
        passwords: Passwords,
        keys: Arc<Keys>,
        access_ttl: Duration,
        refresh_ttl: Duration,
    ) -> Self {
        AuthService {
            store,
            passwords,
            keys,
            access_ttl: access_ttl.as_secs() as i64,
            refresh_ttl: refresh_ttl.as_secs() as i64,
            clock: system_clock(),
            throttle: Throttle::default(),
        }
    }

    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    pub async fn ping(&self) -> Result<(), AppError> {
        Ok(self.store.ping().await?)
    }

    pub async fn register(&self, input: RegisterInput) -> Result<Account, AppError> {
        if !SELF_SERVICE_ROLES.contains(&input.role.as_str()) {
            return Err(AppError::BadRequest(
                "role harus 'customer' atau 'author'".to_string(),
            ));
        }
        let email = validate::normalize_email(&input.email);
        validate::validate_email(&email)?;
        validate::validate_name(&input.name)?;
        validate::validate_password(&input.password, &email)?;

        let hash = self.passwords.hash(input.password).await?;
        // UNIQUE(email) di DB adalah penjaga sebenarnya; pendaftaran paralel
        // dengan email sama berakhir sebagai satu sukses + sisanya 409.
        Ok(self
            .store
            .create_account(&email, input.name.trim(), &hash, &input.role)
            .await?)
    }

    pub async fn login(&self, input: LoginInput) -> Result<Tokens, AppError> {
        if input.email.trim().is_empty() || input.password.is_empty() {
            return Err(AppError::BadRequest(
                "email dan password wajib diisi".to_string(),
            ));
        }
        // Batas atas sebelum hashing: password raksasa tidak boleh jadi vektor DoS.
        if input.password.chars().count() > validate::MAX_PASSWORD_CHARS {
            return Err(AppError::InvalidCredentials);
        }

        let email = validate::normalize_email(&input.email);
        if email.len() > MAX_EMAIL_LEN {
            return Err(AppError::InvalidCredentials);
        }

        // Berlaku juga untuk email yang tidak terdaftar, supaya 429 tidak bisa
        // dipakai menebak akun mana yang ada.
        let by_source = format!("login:{email}|{}", input.client_ip.unwrap_or_default());
        let by_email = format!("login:{email}");
        self.throttle
            .acquire(
                &[
                    (&by_source, throttle::MAX_PER_EMAIL_AND_IP),
                    (&by_email, throttle::MAX_PER_EMAIL),
                ],
                self.now(),
            )
            .map_err(|retry_after| {
                tracing::warn!("login ditahan: terlalu banyak percobaan");
                AppError::TooManyRequests(retry_after)
            })?;

        let Some(creds) = self.store.credentials_by_email(&email).await? else {
            // Email tak dikenal: tetap bayar biaya hashing agar waktu respons
            // tidak membedakannya dari password salah.
            self.passwords.verify_dummy(input.password).await;
            return Err(AppError::InvalidCredentials);
        };

        if !self
            .passwords
            .verify(input.password, creds.password_hash)
            .await?
        {
            return Err(AppError::InvalidCredentials);
        }

        // Password benar: percobaan ini bukan tebakan.
        self.throttle.clear(&by_source);
        self.throttle.release(&by_email);

        // Status baru dicek setelah password benar, agar status akun tidak bisa
        // diintip tanpa kredensial.
        match creds.account.status {
            AccountStatus::Active => {}
            AccountStatus::Banned => return Err(AppError::Forbidden("akun diblokir".to_string())),
            AccountStatus::Pending => {
                return Err(AppError::Forbidden("akun belum aktif".to_string()));
            }
        }

        let role = pick_role(&creds.account.roles, input.role.as_deref())?;
        let tokens = self.issue(creds.account.id, &role, Uuid::new_v4()).await?;
        self.store
            .touch_last_login(creds.account.id, self.now())
            .await?;
        Ok(tokens)
    }

    /// Menukar refresh token dengan pasangan baru (rotasi). Memakai ulang token
    /// yang sudah ditukar mencabut seluruh sesinya.
    pub async fn refresh(&self, refresh_token: &str) -> Result<Tokens, AppError> {
        if refresh_token.is_empty() || refresh_token.len() > MAX_REFRESH_TOKEN_LEN {
            return Err(AppError::Unauthorized(REFRESH_INVALID.to_string()));
        }
        let now = self.now();

        match self
            .store
            .rotate_refresh(&hash_token(refresh_token), now)
            .await?
        {
            Rotation::Invalid => Err(AppError::Unauthorized(REFRESH_INVALID.to_string())),
            Rotation::Reused { family_id } => {
                tracing::warn!(%family_id, "refresh token dipakai ulang; sesi dicabut");
                self.store.revoke_family(family_id, now).await?;
                Err(AppError::Unauthorized(REFRESH_INVALID.to_string()))
            }
            Rotation::Rotated {
                account_id,
                family_id,
                role,
            } => {
                let account = self.store.account_by_id(account_id).await?;
                let denied = match &account {
                    None => Some(AppError::Unauthorized(REFRESH_INVALID.to_string())),
                    Some(a) if a.status != AccountStatus::Active => {
                        Some(AppError::Forbidden("akun tidak aktif".to_string()))
                    }
                    // role yang dicabut sejak login tidak boleh hidup lewat refresh
                    Some(a) if !a.roles.contains(&role) => {
                        Some(AppError::Unauthorized(REFRESH_INVALID.to_string()))
                    }
                    Some(_) => None,
                };
                if let Some(err) = denied {
                    self.store.revoke_family(family_id, now).await?;
                    return Err(err);
                }
                self.issue(account_id, &role, family_id).await
            }
        }
    }

    /// Mencabut sesi pemilik refresh token. Idempoten: token tak dikenal pun sukses,
    /// supaya endpoint ini tidak bisa dipakai menebak token.
    pub async fn logout(&self, refresh_token: &str) -> Result<(), AppError> {
        if refresh_token.is_empty() || refresh_token.len() > MAX_REFRESH_TOKEN_LEN {
            return Ok(());
        }
        Ok(self
            .store
            .revoke_family_of(&hash_token(refresh_token), self.now())
            .await?)
    }

    /// Mencabut semua sesi akun (semua perangkat). Access token yang sudah terbit
    /// tetap berlaku sampai `exp` (maks. TTL access) karena verifikasinya stateless.
    pub async fn logout_all(&self, account_id: i64) -> Result<(), AppError> {
        Ok(self
            .store
            .revoke_all_for_account(account_id, self.now())
            .await?)
    }

    /// Mengganti password lalu mencabut SEMUA sesi (termasuk sesi pemanggil, karena
    /// access token tidak memuat id sesi). Pemanggil langsung mendapat pasangan token
    /// baru supaya tidak harus login ulang.
    pub async fn change_password(
        &self,
        account_id: i64,
        role: &str,
        old_password: String,
        new_password: String,
    ) -> Result<Tokens, AppError> {
        if old_password.is_empty() || new_password.is_empty() {
            return Err(AppError::BadRequest(
                "password lama dan password baru wajib diisi".to_string(),
            ));
        }
        // Batas atas sebelum hashing, sama seperti login.
        if old_password.chars().count() > validate::MAX_PASSWORD_CHARS {
            return Err(wrong_old_password());
        }

        let creds = self
            .store
            .credentials_by_id(account_id)
            .await?
            .filter(|c| c.account.status == AccountStatus::Active)
            .ok_or_else(|| {
                AppError::Unauthorized("akun tidak ditemukan atau tidak aktif".to_string())
            })?;
        // role di token harus masih dimiliki akun
        if !creds.account.roles.iter().any(|r| r == role) {
            return Err(AppError::Unauthorized(
                "role pada token sudah tidak berlaku".to_string(),
            ));
        }

        validate::validate_password(&new_password, &creds.account.email)?;
        if old_password == new_password {
            return Err(AppError::BadRequest(
                "password baru harus berbeda dari password lama".to_string(),
            ));
        }

        // Access token curian tidak boleh bisa menebak password lama tanpa batas.
        let attempts = format!("password:{account_id}");
        self.throttle
            .acquire(&[(&attempts, throttle::MAX_PASSWORD_CHANGE)], self.now())
            .map_err(AppError::TooManyRequests)?;
        if !self
            .passwords
            .verify(old_password, creds.password_hash.clone())
            .await?
        {
            return Err(wrong_old_password());
        }
        self.throttle.clear(&attempts);

        let new_hash = self.passwords.hash(new_password).await?;
        if !self
            .store
            .change_password(account_id, &creds.password_hash, &new_hash, self.now())
            .await?
        {
            return Err(AppError::Conflict(
                "password diubah oleh permintaan lain, coba lagi".to_string(),
            ));
        }

        self.issue(account_id, role, Uuid::new_v4()).await
    }

    /// Satu akun untuk API internal (tanpa hash). Status apa pun dikembalikan; yang
    /// memutuskan perlakuan akun BANNED adalah pemanggil.
    pub async fn account_for_internal(&self, id: i64) -> Result<Account, AppError> {
        self.store
            .account_by_id(id)
            .await?
            .ok_or_else(|| AppError::NotFound("akun tidak ditemukan".to_string()))
    }

    /// Batch lookup untuk API internal. Id tak dikenal / non-positif diabaikan.
    pub async fn lookup_accounts(&self, ids: Vec<i64>) -> Result<Vec<Account>, AppError> {
        if ids.len() > MAX_LOOKUP_IDS {
            return Err(AppError::BadRequest(format!(
                "maksimal {MAX_LOOKUP_IDS} id per permintaan"
            )));
        }
        let mut ids: Vec<i64> = ids.into_iter().filter(|id| *id > 0).collect();
        ids.sort_unstable();
        ids.dedup();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self.store.accounts_by_ids(&ids).await?)
    }

    pub async fn me(&self, account_id: i64) -> Result<Account, AppError> {
        match self.store.account_by_id(account_id).await? {
            Some(a) if a.status == AccountStatus::Active => Ok(a),
            _ => Err(AppError::Unauthorized(
                "akun tidak ditemukan atau tidak aktif".to_string(),
            )),
        }
    }

    fn now(&self) -> i64 {
        (self.clock)()
    }

    async fn issue(
        &self,
        account_id: i64,
        role: &str,
        family_id: Uuid,
    ) -> Result<Tokens, AppError> {
        let now = self.now();
        let access = self
            .keys
            .sign_access(account_id, role, now, self.access_ttl)
            .map_err(|e| AppError::Internal(e.to_string()))?;

        let refresh = random_token();
        self.store
            .insert_refresh(&NewRefresh {
                id: Uuid::new_v4(),
                account_id,
                family_id,
                role: role.to_string(),
                token_hash: hash_token(&refresh),
                issued_at: now,
                expires_at: now + self.refresh_ttl,
            })
            .await?;

        Ok(Tokens {
            token_type: "Bearer",
            access_token: access,
            refresh_token: refresh,
            expires_in: self.access_ttl,
            role: role.to_string(),
        })
    }
}

fn wrong_old_password() -> AppError {
    AppError::BadRequest("password lama salah".to_string())
}

/// Token = 256 bit acak dari CSPRNG. DB hanya menyimpan SHA-256-nya, jadi bocornya
/// DB tidak membocorkan token yang masih berlaku.
fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn hash_token(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

fn pick_role(roles: &[String], requested: Option<&str>) -> Result<String, AppError> {
    match requested {
        Some(r) if roles.iter().any(|x| x == r) => Ok(r.to_string()),
        Some(_) => Err(AppError::Forbidden(
            "akun tidak memiliki role tersebut".to_string(),
        )),
        None => match roles {
            [only] => Ok(only.clone()),
            [] => Err(AppError::Forbidden("akun tidak memiliki role".to_string())),
            many => Err(AppError::BadRequest(format!(
                "role wajib diisi, pilih salah satu: {}",
                many.join(", ")
            ))),
        },
    }
}

#[cfg(test)]
pub mod testing {
    use std::sync::atomic::{AtomicI64, Ordering};

    use super::*;
    use crate::crypto::jwt::testing as jwt_testing;
    use crate::crypto::password;
    use crate::repo::memory::MemoryStore;

    pub struct Harness {
        pub service: Arc<AuthService>,
        pub store: Arc<MemoryStore>,
        pub clock: Arc<AtomicI64>,
        pub keys: Arc<Keys>,
    }

    impl Harness {
        pub fn advance(&self, secs: i64) {
            self.clock.fetch_add(secs, Ordering::SeqCst);
        }
    }

    pub fn harness() -> Harness {
        let store = Arc::new(MemoryStore::default());
        let keys = Arc::new(jwt_testing::keys());
        let clock = Arc::new(AtomicI64::new(jwt_testing::now()));
        let c = clock.clone();
        let service = AuthService::new(
            store.clone(),
            password::cheap(),
            keys.clone(),
            Duration::from_secs(15 * 60),
            Duration::from_secs(168 * 3600),
        )
        .with_clock(Arc::new(move || c.load(Ordering::SeqCst)));
        Harness {
            service: Arc::new(service),
            store,
            clock,
            keys,
        }
    }

    pub fn register_input(email: &str, role: &str) -> RegisterInput {
        RegisterInput {
            name: "Budi".into(),
            email: email.into(),
            password: "kata-sandi-aman-1".into(),
            role: role.into(),
        }
    }

    pub fn login_input(email: &str, password: &str, role: Option<&str>) -> LoginInput {
        LoginInput {
            email: email.into(),
            password: password.into(),
            role: role.map(str::to_string),
            client_ip: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    const PW: &str = "kata-sandi-aman-1";

    #[rocket::async_test]
    async fn register_lalu_login_menerbitkan_token_valid() {
        let h = harness();
        let acc = h
            .service
            .register(register_input("Budi@Contoh.com", "author"))
            .await
            .unwrap();
        assert_eq!(acc.email, "budi@contoh.com");
        assert_eq!(acc.roles, vec!["author"]);

        let t = h
            .service
            .login(login_input("budi@contoh.com", PW, None))
            .await
            .unwrap();
        assert_eq!(t.token_type, "Bearer");
        assert_eq!(t.role, "author");
        assert_eq!(t.expires_in, 900);

        let claims = h.keys.verify_access(&t.access_token).unwrap();
        assert_eq!((claims.uid, claims.role.as_str()), (acc.id, "author"));
        assert_ne!(t.refresh_token, t.access_token);
        assert!(h.store.last_login(acc.id).is_some());
    }

    #[rocket::async_test]
    async fn login_email_tidak_peduli_huruf_besar() {
        let h = harness();
        h.service
            .register(register_input("budi@contoh.com", "customer"))
            .await
            .unwrap();
        assert!(
            h.service
                .login(login_input("  BUDI@contoh.COM ", PW, None))
                .await
                .is_ok()
        );
    }

    #[rocket::async_test]
    async fn register_admin_ditolak() {
        let h = harness();
        let err = h
            .service
            .register(register_input("a@contoh.com", "admin"))
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::BadRequest(_)), "{err:?}");
        let err = h
            .service
            .register(register_input("a@contoh.com", "superuser"))
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::BadRequest(_)));
    }

    #[rocket::async_test]
    async fn register_email_ganda_409_termasuk_beda_huruf() {
        let h = harness();
        h.service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();
        let err = h
            .service
            .register(register_input("BUDI@contoh.com", "customer"))
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Conflict(_)), "{err:?}");
    }

    #[rocket::async_test]
    async fn register_input_buruk_ditolak() {
        let h = harness();
        let mut weak = register_input("a@contoh.com", "author");
        weak.password = "pendek".into();
        assert!(matches!(
            h.service.register(weak).await,
            Err(AppError::BadRequest(_))
        ));

        let mut bad_email = register_input("bukan-email", "author");
        bad_email.name = "X".into();
        assert!(matches!(
            h.service.register(bad_email).await,
            Err(AppError::BadRequest(_))
        ));

        let mut no_name = register_input("a@contoh.com", "author");
        no_name.name = "  ".into();
        assert!(matches!(
            h.service.register(no_name).await,
            Err(AppError::BadRequest(_))
        ));
    }

    #[rocket::async_test]
    async fn password_tersimpan_sebagai_argon2id_bukan_plaintext() {
        let h = harness();
        let acc = h
            .service
            .register(register_input("a@contoh.com", "author"))
            .await
            .unwrap();
        let stored = h.store.password_hash(acc.id);
        assert!(stored.starts_with("$argon2id$"), "{stored}");
        assert!(!stored.contains(PW));
    }

    #[rocket::async_test]
    async fn login_salah_password_dan_email_tak_dikenal_tak_bisa_dibedakan() {
        let h = harness();
        h.service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();

        let wrong_pw = h
            .service
            .login(login_input("budi@contoh.com", "salah-salah-1", None))
            .await
            .unwrap_err();
        let unknown = h
            .service
            .login(login_input("tidak@ada.com", PW, None))
            .await
            .unwrap_err();
        assert!(matches!(wrong_pw, AppError::InvalidCredentials));
        assert!(matches!(unknown, AppError::InvalidCredentials));
        assert_eq!(wrong_pw.to_string(), unknown.to_string());
    }

    #[rocket::async_test]
    async fn login_input_kosong_dan_password_raksasa() {
        let h = harness();
        assert!(matches!(
            h.service.login(login_input("", PW, None)).await,
            Err(AppError::BadRequest(_))
        ));
        assert!(matches!(
            h.service.login(login_input("a@b.co", "", None)).await,
            Err(AppError::BadRequest(_))
        ));
        let huge = "x".repeat(10_000);
        assert!(matches!(
            h.service.login(login_input("a@b.co", &huge, None)).await,
            Err(AppError::InvalidCredentials)
        ));
    }

    #[rocket::async_test]
    async fn akun_banned_tidak_bisa_login_tapi_hanya_setelah_password_benar() {
        let h = harness();
        let acc = h
            .service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();
        h.store.set_status(acc.id, AccountStatus::Banned);

        let ok_pw = h
            .service
            .login(login_input("budi@contoh.com", PW, None))
            .await
            .unwrap_err();
        assert!(matches!(ok_pw, AppError::Forbidden(_)), "{ok_pw:?}");
        // password salah tidak boleh membocorkan bahwa akun diblokir
        let bad_pw = h
            .service
            .login(login_input("budi@contoh.com", "salah-salah-1", None))
            .await
            .unwrap_err();
        assert!(matches!(bad_pw, AppError::InvalidCredentials));
    }

    #[rocket::async_test]
    async fn banyak_role_login_wajib_memilih() {
        let h = harness();
        let acc = h
            .service
            .register(register_input("budi@contoh.com", "customer"))
            .await
            .unwrap();
        h.store.add_role(acc.id, "author");

        let none = h
            .service
            .login(login_input("budi@contoh.com", PW, None))
            .await
            .unwrap_err();
        assert!(matches!(none, AppError::BadRequest(_)), "{none:?}");

        let author = h
            .service
            .login(login_input("budi@contoh.com", PW, Some("author")))
            .await
            .unwrap();
        assert_eq!(
            h.keys.verify_access(&author.access_token).unwrap().role,
            "author"
        );
        let customer = h
            .service
            .login(login_input("budi@contoh.com", PW, Some("customer")))
            .await
            .unwrap();
        assert_eq!(
            h.keys.verify_access(&customer.access_token).unwrap().role,
            "customer"
        );

        let admin = h
            .service
            .login(login_input("budi@contoh.com", PW, Some("admin")))
            .await
            .unwrap_err();
        assert!(matches!(admin, AppError::Forbidden(_)), "{admin:?}");
    }

    #[rocket::async_test]
    async fn refresh_merotasi_token_dan_mempertahankan_role() {
        let h = harness();
        h.service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();
        let first = h
            .service
            .login(login_input("budi@contoh.com", PW, None))
            .await
            .unwrap();

        let second = h.service.refresh(&first.refresh_token).await.unwrap();
        assert_ne!(second.refresh_token, first.refresh_token);
        assert_eq!(second.role, "author");
        assert!(h.keys.verify_access(&second.access_token).is_ok());

        // token baru bisa dirotasi lagi
        assert!(h.service.refresh(&second.refresh_token).await.is_ok());
    }

    #[rocket::async_test]
    async fn refresh_dipakai_ulang_mencabut_seluruh_family() {
        let h = harness();
        h.service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();
        let first = h
            .service
            .login(login_input("budi@contoh.com", PW, None))
            .await
            .unwrap();
        let second = h.service.refresh(&first.refresh_token).await.unwrap();

        // pencuri memakai token lama
        let err = h.service.refresh(&first.refresh_token).await.unwrap_err();
        assert!(matches!(err, AppError::Unauthorized(_)));

        // token baru milik pengguna sah ikut mati
        let err = h.service.refresh(&second.refresh_token).await.unwrap_err();
        assert!(matches!(err, AppError::Unauthorized(_)));
    }

    #[rocket::async_test]
    async fn dua_refresh_paralel_dengan_token_sama_tepat_satu_sukses_lalu_family_dicabut() {
        let h = harness();
        h.service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();
        let first = h
            .service
            .login(login_input("budi@contoh.com", PW, None))
            .await
            .unwrap();

        let (a, b) = rocket::tokio::join!(
            h.service.refresh(&first.refresh_token),
            h.service.refresh(&first.refresh_token)
        );
        assert_eq!([a.is_ok(), b.is_ok()].iter().filter(|ok| **ok).count(), 1);

        let winner = a.or(b).unwrap();
        assert!(
            h.service.refresh(&winner.refresh_token).await.is_err(),
            "family harus sudah dicabut"
        );
    }

    fn from_ip(email: &str, password: &str, ip: &str) -> LoginInput {
        LoginInput {
            client_ip: Some(ip.to_string()),
            ..login_input(email, password, None)
        }
    }

    #[rocket::async_test]
    async fn tebakan_beruntun_ditahan_per_sumber_tanpa_mengunci_pemilik() {
        let h = harness();
        h.service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();

        for _ in 0..throttle::MAX_PER_EMAIL_AND_IP {
            let r = h
                .service
                .login(from_ip("budi@contoh.com", "salah-sekali", "10.0.0.1"))
                .await;
            assert!(matches!(r, Err(AppError::InvalidCredentials)));
        }
        // password yang BENAR pun ditahan dari sumber itu
        let r = h
            .service
            .login(from_ip("BUDI@contoh.com", PW, "10.0.0.1"))
            .await;
        assert!(
            matches!(r, Err(AppError::TooManyRequests(s)) if s > 0),
            "{r:?}"
        );
        // pemilik di jaringan lain tetap bisa masuk
        h.service
            .login(from_ip("budi@contoh.com", PW, "10.0.0.2"))
            .await
            .unwrap();

        h.advance(throttle::WINDOW_SECS);
        h.service
            .login(from_ip("budi@contoh.com", PW, "10.0.0.1"))
            .await
            .unwrap();
    }

    #[rocket::async_test]
    async fn tebakan_dari_banyak_ip_tetap_dibatasi_per_email() {
        let h = harness();
        for i in 0..throttle::MAX_PER_EMAIL {
            let r = h
                .service
                .login(from_ip(
                    "tak-ada@contoh.com",
                    "salah",
                    &format!("10.0.{i}.1"),
                ))
                .await;
            assert!(matches!(r, Err(AppError::InvalidCredentials)));
        }
        let r = h
            .service
            .login(from_ip("tak-ada@contoh.com", "salah", "10.9.9.9"))
            .await;
        assert!(matches!(r, Err(AppError::TooManyRequests(_))), "{r:?}");
    }

    #[rocket::async_test]
    async fn login_sukses_tidak_menghabiskan_jatah() {
        let h = harness();
        h.service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();
        for _ in 0..(throttle::MAX_PER_EMAIL + 1) {
            h.service
                .login(from_ip("budi@contoh.com", PW, "10.0.0.1"))
                .await
                .unwrap();
        }
    }

    #[rocket::async_test]
    async fn tebakan_password_lama_dibatasi() {
        let h = harness();
        let acc = h
            .service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();
        for _ in 0..throttle::MAX_PASSWORD_CHANGE {
            let r = h
                .service
                .change_password(
                    acc.id,
                    "author",
                    "salah-sekali".into(),
                    "sandi-baru-kuat-9".into(),
                )
                .await;
            assert!(matches!(r, Err(AppError::BadRequest(_))), "{r:?}");
        }
        let r = h
            .service
            .change_password(acc.id, "author", PW.into(), "sandi-baru-kuat-9".into())
            .await;
        assert!(matches!(r, Err(AppError::TooManyRequests(_))), "{r:?}");
    }

    #[rocket::async_test]
    async fn refresh_kedaluwarsa_ditolak() {
        let h = harness();
        h.service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();
        let t = h
            .service
            .login(login_input("budi@contoh.com", PW, None))
            .await
            .unwrap();

        h.advance(168 * 3600 + 1);
        assert!(matches!(
            h.service.refresh(&t.refresh_token).await,
            Err(AppError::Unauthorized(_))
        ));
    }

    #[rocket::async_test]
    async fn refresh_tak_dikenal_atau_aneh_ditolak() {
        let h = harness();
        for bad in ["", "ngawur", &"a".repeat(513)] {
            assert!(
                matches!(h.service.refresh(bad).await, Err(AppError::Unauthorized(_))),
                "{bad}"
            );
        }
        // JWT access tidak bisa ditukar sebagai refresh
        h.service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();
        let t = h
            .service
            .login(login_input("budi@contoh.com", PW, None))
            .await
            .unwrap();
        assert!(h.service.refresh(&t.access_token).await.is_err());
    }

    #[rocket::async_test]
    async fn banned_tidak_bisa_refresh_dan_sesinya_dicabut() {
        let h = harness();
        let acc = h
            .service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();
        let t = h
            .service
            .login(login_input("budi@contoh.com", PW, None))
            .await
            .unwrap();

        h.store.set_status(acc.id, AccountStatus::Banned);
        let err = h.service.refresh(&t.refresh_token).await.unwrap_err();
        assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");

        // diunban pun, sesi lama sudah mati: harus login ulang
        h.store.set_status(acc.id, AccountStatus::Active);
        assert!(h.service.refresh(&t.refresh_token).await.is_err());
    }

    #[rocket::async_test]
    async fn role_yang_dicabut_tidak_bisa_diperpanjang_lewat_refresh() {
        let h = harness();
        let acc = h
            .service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();
        h.store.add_role(acc.id, "customer");
        let t = h
            .service
            .login(login_input("budi@contoh.com", PW, Some("author")))
            .await
            .unwrap();

        h.store.remove_role(acc.id, "author");
        assert!(matches!(
            h.service.refresh(&t.refresh_token).await,
            Err(AppError::Unauthorized(_))
        ));
    }

    #[rocket::async_test]
    async fn logout_mencabut_sesi_dan_idempoten() {
        let h = harness();
        h.service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();
        let first = h
            .service
            .login(login_input("budi@contoh.com", PW, None))
            .await
            .unwrap();
        let second = h.service.refresh(&first.refresh_token).await.unwrap();

        h.service.logout(&second.refresh_token).await.unwrap();
        assert!(h.service.refresh(&second.refresh_token).await.is_err());

        // idempoten, dan token ngawur tidak error (tidak bisa dipakai menebak token)
        h.service.logout(&second.refresh_token).await.unwrap();
        h.service.logout("ngawur").await.unwrap();
        h.service.logout("").await.unwrap();
    }

    #[rocket::async_test]
    async fn logout_hanya_mencabut_sesinya_sendiri() {
        let h = harness();
        h.service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();
        let laptop = h
            .service
            .login(login_input("budi@contoh.com", PW, None))
            .await
            .unwrap();
        let phone = h
            .service
            .login(login_input("budi@contoh.com", PW, None))
            .await
            .unwrap();

        h.service.logout(&laptop.refresh_token).await.unwrap();
        assert!(h.service.refresh(&laptop.refresh_token).await.is_err());
        assert!(h.service.refresh(&phone.refresh_token).await.is_ok());
    }

    #[rocket::async_test]
    async fn refresh_token_disimpan_sebagai_hash_bukan_plaintext() {
        let h = harness();
        h.service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();
        let t = h
            .service
            .login(login_input("budi@contoh.com", PW, None))
            .await
            .unwrap();

        let stored = h.store.stored_refresh_hashes();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].len(), 32); // SHA-256
        assert_ne!(stored[0], t.refresh_token.as_bytes());
        assert_eq!(stored[0], hash_token(&t.refresh_token));
    }

    #[rocket::async_test]
    async fn me_hanya_untuk_akun_aktif() {
        let h = harness();
        let acc = h
            .service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();
        assert_eq!(h.service.me(acc.id).await.unwrap().email, "budi@contoh.com");

        h.store.set_status(acc.id, AccountStatus::Banned);
        assert!(h.service.me(acc.id).await.is_err());
        assert!(h.service.me(999).await.is_err());
    }

    const NEW_PW: &str = "sandi-baru-yang-aman-2";

    async fn login(h: &Harness, email: &str, pw: &str) -> Result<Tokens, AppError> {
        h.service.login(login_input(email, pw, None)).await
    }

    #[rocket::async_test]
    async fn ganti_password_berhasil_dan_mencabut_semua_sesi() {
        let h = harness();
        let acc = h
            .service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();
        let laptop = login(&h, "budi@contoh.com", PW).await.unwrap();
        let phone = login(&h, "budi@contoh.com", PW).await.unwrap();

        let fresh = h
            .service
            .change_password(acc.id, "author", PW.into(), NEW_PW.into())
            .await
            .unwrap();

        // semua sesi lama mati
        assert!(h.service.refresh(&laptop.refresh_token).await.is_err());
        assert!(h.service.refresh(&phone.refresh_token).await.is_err());
        // password lama tak berlaku, baru berlaku
        assert!(matches!(
            login(&h, "budi@contoh.com", PW).await,
            Err(AppError::InvalidCredentials)
        ));
        assert!(login(&h, "budi@contoh.com", NEW_PW).await.is_ok());
        // pemanggil tidak ikut terlempar: token barunya hidup
        assert_eq!(fresh.role, "author");
        assert_eq!(
            h.keys.verify_access(&fresh.access_token).unwrap().uid,
            acc.id
        );
        assert!(h.service.refresh(&fresh.refresh_token).await.is_ok());
        // hash tersimpan Argon2id baru, bukan plaintext
        let stored = h.store.password_hash(acc.id);
        assert!(stored.starts_with("$argon2id$") && !stored.contains(NEW_PW));
    }

    #[rocket::async_test]
    async fn ganti_password_dengan_password_lama_salah_tidak_mengubah_apa_apa() {
        let h = harness();
        let acc = h
            .service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();
        let session = login(&h, "budi@contoh.com", PW).await.unwrap();

        let err = h
            .service
            .change_password(acc.id, "author", "salah-salah-1".into(), NEW_PW.into())
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::BadRequest(_)), "{err:?}");

        assert!(login(&h, "budi@contoh.com", PW).await.is_ok());
        assert!(
            h.service.refresh(&session.refresh_token).await.is_ok(),
            "sesi tidak boleh dicabut bila ganti password gagal"
        );
    }

    #[rocket::async_test]
    async fn ganti_password_menolak_password_baru_yang_buruk() {
        let h = harness();
        let acc = h
            .service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();

        for bad in [PW, "pendek", "password123", "budi@contoh.com", ""] {
            let err = h
                .service
                .change_password(acc.id, "author", PW.into(), bad.into())
                .await
                .unwrap_err();
            assert!(matches!(err, AppError::BadRequest(_)), "{bad}: {err:?}");
        }
        let err = h
            .service
            .change_password(acc.id, "author", "".into(), NEW_PW.into())
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::BadRequest(_)));
        let err = h
            .service
            .change_password(acc.id, "author", "x".repeat(10_000), NEW_PW.into())
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::BadRequest(_)));
        assert!(login(&h, "budi@contoh.com", PW).await.is_ok());
    }

    #[rocket::async_test]
    async fn ganti_password_ditolak_untuk_akun_banned_atau_role_yang_sudah_dicabut() {
        let h = harness();
        let acc = h
            .service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();

        // token masih membawa role author, tetapi role itu sudah dicabut
        h.store.add_role(acc.id, "customer");
        h.store.remove_role(acc.id, "author");
        let err = h
            .service
            .change_password(acc.id, "author", PW.into(), NEW_PW.into())
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Unauthorized(_)), "{err:?}");

        h.store.set_status(acc.id, AccountStatus::Banned);
        let err = h
            .service
            .change_password(acc.id, "customer", PW.into(), NEW_PW.into())
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Unauthorized(_)), "{err:?}");
        let err = h
            .service
            .change_password(999, "customer", PW.into(), NEW_PW.into())
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Unauthorized(_)));
    }

    #[rocket::async_test]
    async fn dua_ganti_password_paralel_tepat_satu_menang() {
        let h = harness();
        let acc = h
            .service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();

        let (a, b) = rocket::tokio::join!(
            h.service
                .change_password(acc.id, "author", PW.into(), "sandi-pertama-aman-1".into()),
            h.service
                .change_password(acc.id, "author", PW.into(), "sandi-kedua-aman-22".into()),
        );
        assert_eq!([a.is_ok(), b.is_ok()].iter().filter(|ok| **ok).count(), 1);
        let loser = a.err().or(b.err()).unwrap();
        assert!(matches!(loser, AppError::Conflict(_)), "{loser:?}");
    }

    #[rocket::async_test]
    async fn logout_all_mencabut_semua_sesi_akun_itu_saja() {
        let h = harness();
        let budi = h
            .service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();
        h.service
            .register(register_input("siti@contoh.com", "customer"))
            .await
            .unwrap();
        let laptop = login(&h, "budi@contoh.com", PW).await.unwrap();
        let phone = login(&h, "budi@contoh.com", PW).await.unwrap();
        let siti = login(&h, "siti@contoh.com", PW).await.unwrap();

        h.service.logout_all(budi.id).await.unwrap();

        assert!(h.service.refresh(&laptop.refresh_token).await.is_err());
        assert!(h.service.refresh(&phone.refresh_token).await.is_err());
        assert!(h.service.refresh(&siti.refresh_token).await.is_ok());
        // idempoten
        h.service.logout_all(budi.id).await.unwrap();
    }

    #[rocket::async_test]
    async fn lookup_akun_dedupe_abaikan_tak_dikenal_dan_dibatasi_100() {
        let h = harness();
        for e in ["a@contoh.com", "b@contoh.com", "c@contoh.com"] {
            h.service
                .register(register_input(e, "author"))
                .await
                .unwrap();
        }

        let found = h
            .service
            .lookup_accounts(vec![3, 1, 1, 999, 0, -5])
            .await
            .unwrap();
        assert_eq!(found.iter().map(|a| a.id).collect::<Vec<_>>(), vec![1, 3]);
        assert!(h.service.lookup_accounts(vec![]).await.unwrap().is_empty());

        let err = h
            .service
            .lookup_accounts((1..=101).collect())
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::BadRequest(_)), "{err:?}");
        assert!(h.service.lookup_accounts((1..=100).collect()).await.is_ok());

        assert_eq!(
            h.service.account_for_internal(2).await.unwrap().email,
            "b@contoh.com"
        );
        assert!(matches!(
            h.service.account_for_internal(999).await,
            Err(AppError::NotFound(_))
        ));
    }
}
