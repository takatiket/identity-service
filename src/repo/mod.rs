use async_trait::async_trait;
use uuid::Uuid;

pub mod postgres;

#[cfg(test)]
pub mod memory;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountStatus {
    Active,
    Banned,
    Pending,
}

impl AccountStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            AccountStatus::Active => "ACTIVE",
            AccountStatus::Banned => "BANNED",
            AccountStatus::Pending => "PENDING",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ACTIVE" => Some(AccountStatus::Active),
            "BANNED" => Some(AccountStatus::Banned),
            "PENDING" => Some(AccountStatus::Pending),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Account {
    pub id: i64,
    pub email: String,
    pub name: String,
    pub status: AccountStatus,
    pub roles: Vec<String>,
}

/// Akun + hash password. Hanya dipakai service saat login; tidak pernah keluar lewat API.
#[derive(Debug, Clone)]
pub struct Credentials {
    pub account: Account,
    pub password_hash: String,
}

#[derive(Debug, Clone)]
pub struct NewRefresh {
    pub id: Uuid,
    pub account_id: i64,
    pub family_id: Uuid,
    pub role: String,
    pub token_hash: Vec<u8>,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Hasil menukar refresh token. Tiap token hanya boleh ditukar sekali.
#[derive(Debug, Clone, PartialEq)]
pub enum Rotation {
    /// Token sah dan baru saja ditandai terpakai.
    Rotated {
        account_id: i64,
        family_id: Uuid,
        role: String,
    },
    /// Token sudah pernah ditukar: indikasi pencurian, seluruh family harus dicabut.
    Reused { family_id: Uuid },
    /// Tidak dikenal, kedaluwarsa, atau sudah dicabut.
    Invalid,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("email sudah terdaftar")]
    DuplicateEmail,
    #[error("store: {0}")]
    Backend(String),
}

impl From<sqlx::Error> for StoreError {
    fn from(e: sqlx::Error) -> Self {
        StoreError::Backend(e.to_string())
    }
}

/// Seluruh akses data identity. Waktu (`now`, detik unix) selalu diberikan
/// pemanggil supaya perilaku kedaluwarsa bisa diuji tanpa menunggu.
#[async_trait]
pub trait Store: Send + Sync {
    async fn create_account(
        &self,
        email: &str,
        name: &str,
        password_hash: &str,
        role: &str,
    ) -> Result<Account, StoreError>;
    async fn credentials_by_email(&self, email: &str) -> Result<Option<Credentials>, StoreError>;
    async fn account_by_id(&self, id: i64) -> Result<Option<Account>, StoreError>;
    async fn credentials_by_id(&self, id: i64) -> Result<Option<Credentials>, StoreError>;
    /// Akun yang ditemukan saja, urut id; id tak dikenal diabaikan.
    async fn accounts_by_ids(&self, ids: &[i64]) -> Result<Vec<Account>, StoreError>;
    async fn touch_last_login(&self, id: i64, now: i64) -> Result<(), StoreError>;

    async fn insert_refresh(&self, new: &NewRefresh) -> Result<(), StoreError>;
    /// Harus atomik: dua penukaran paralel atas token yang sama → tepat satu `Rotated`.
    async fn rotate_refresh(&self, token_hash: &[u8], now: i64) -> Result<Rotation, StoreError>;
    async fn revoke_family(&self, family_id: Uuid, now: i64) -> Result<(), StoreError>;
    async fn revoke_family_of(&self, token_hash: &[u8], now: i64) -> Result<(), StoreError>;
    async fn revoke_all_for_account(&self, account_id: i64, now: i64) -> Result<(), StoreError>;

    /// Mengganti hash hanya bila hash saat ini masih `expected_hash` (mencegah dua
    /// penggantian paralel saling menimpa) dan, dalam transaksi yang sama, mencabut
    /// seluruh refresh token akun. `false` = hash sudah berubah, tidak ada yang diubah.
    async fn change_password(
        &self,
        id: i64,
        expected_hash: &str,
        new_hash: &str,
        now: i64,
    ) -> Result<bool, StoreError>;

    async fn ping(&self) -> Result<(), StoreError>;
}
