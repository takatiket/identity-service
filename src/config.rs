use std::fmt;
use std::fs;
use std::str::FromStr;
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgSslMode};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0} wajib diisi")]
    Missing(&'static str),
    #[error("gagal membaca {name}: {source}")]
    File {
        name: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{0} bukan angka yang valid")]
    NotANumber(&'static str),
    #[error("{0}")]
    Invalid(String),
}

/// Koneksi Postgres dalam bagian terpisah (bukan satu URL), jadi password boleh
/// berisi karakter khusus tanpa di-URL-encode dan tiap bagian bisa diisi dari
/// sumber berbeda (mis. password dari Docker secret).
#[derive(Clone)]
pub struct DatabaseConfig {
    pub host: String,
    pub port: u16,
    pub name: String,
    pub username: String,
    pub password: String,
    pub ssl_mode: PgSslMode,
    pub max_connections: u32,
}

impl DatabaseConfig {
    pub fn connect_options(&self) -> PgConnectOptions {
        // new_without_pgpass: semua bagian sudah eksplisit, jangan diam-diam
        // dipengaruhi ~/.pgpass atau variabel PG* di lingkungan.
        PgConnectOptions::new_without_pgpass()
            .host(&self.host)
            .port(self.port)
            .database(&self.name)
            .username(&self.username)
            .password(&self.password)
            .ssl_mode(self.ssl_mode)
    }
}

// Manual agar password tidak pernah tercetak bila Config di-log dengan `{:?}`.
impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("name", &self.name)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("ssl_mode", &self.ssl_mode)
            .field("max_connections", &self.max_connections)
            .finish()
    }
}

/// Listener internal (`/internal/v1`) dengan mTLS. Aktif hanya bila dikonfigurasi.
#[derive(Debug, Clone)]
pub struct InternalConfig {
    pub address: String,
    pub port: u16,
    pub cert_file: String,
    pub key_file: String,
    /// CA yang menandatangani sertifikat klien (service pemanggil).
    pub ca_file: String,
    /// CN sertifikat klien yang boleh memanggil. Tidak boleh kosong.
    pub allowed_callers: Vec<String>,
}

const INTERNAL_VARS: [&str; 4] = [
    "INTERNAL_TLS_CERT_FILE",
    "INTERNAL_TLS_KEY_FILE",
    "INTERNAL_TLS_CA_FILE",
    "INTERNAL_ALLOWED_CALLERS",
];

#[derive(Debug, Clone)]
pub struct Config {
    pub database: DatabaseConfig,
    pub signing_key_pem: String,
    pub kid: String,
    pub access_ttl: Duration,
    pub refresh_ttl: Duration,
    pub argon2_max_parallel: usize,
    /// `None` = listener internal nonaktif (service lain tidak bisa lookup akun).
    pub internal: Option<InternalConfig>,
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// `lookup` dipisah dari `std::env` supaya bisa diuji tanpa menyentuh env proses.
    ///
    /// Tidak ada default untuk rahasia: service gagal start, bukan diam-diam
    /// memakai key atau kredensial lemah.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let database = database_config(&lookup)?;

        let key_path = lookup("JWT_SIGNING_KEY_FILE")
            .filter(|v| !v.is_empty())
            .ok_or(ConfigError::Missing(
                "JWT_SIGNING_KEY_FILE (path private key RSA PEM)",
            ))?;
        let signing_key_pem =
            fs::read_to_string(&key_path).map_err(|source| ConfigError::File {
                name: "JWT_SIGNING_KEY_FILE".to_string(),
                source,
            })?;

        Ok(Config {
            database,
            signing_key_pem,
            kid: lookup("JWT_KID")
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "eventku".to_string()),
            access_ttl: Duration::from_secs(60 * number(&lookup, "JWT_ACCESS_TTL_MIN", 15)?),
            refresh_ttl: Duration::from_secs(3600 * number(&lookup, "JWT_REFRESH_TTL_HOURS", 168)?),
            argon2_max_parallel: number(&lookup, "ARGON2_MAX_PARALLEL", 4)?.max(1) as usize,
            internal: internal_config(&lookup)?,
        })
    }
}

fn database_config(
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<DatabaseConfig, ConfigError> {
    let plain = |name: &str| lookup(name).filter(|v| !v.trim().is_empty());
    let host = plain("DATABASE_HOST");
    let name = plain("DATABASE_NAME");
    let username = plain("DATABASE_USERNAME");
    let password = secret(lookup, "DATABASE_PASSWORD")?;

    // Laporkan semua yang kurang sekaligus, bukan satu per satu per restart.
    let missing: Vec<&str> = [
        ("DATABASE_HOST", host.is_none()),
        ("DATABASE_NAME", name.is_none()),
        ("DATABASE_USERNAME", username.is_none()),
        ("DATABASE_PASSWORD", password.is_none()),
    ]
    .into_iter()
    .filter_map(|(var, absent)| absent.then_some(var))
    .collect();
    if !missing.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "{} wajib diisi",
            missing.join(", ")
        )));
    }

    let port = u16::try_from(number(lookup, "DATABASE_PORT", 5432)?)
        .map_err(|_| ConfigError::NotANumber("DATABASE_PORT"))?;
    // Build ini tanpa TLS client untuk Postgres; "disable" adalah satu-satunya mode
    // yang bisa tersambung. Mode lain tetap diterima agar gagal jelas saat connect,
    // bukan diam-diam turun ke koneksi polos.
    let ssl_mode = match plain("DATABASE_SSLMODE") {
        None => PgSslMode::Disable,
        Some(v) => PgSslMode::from_str(v.trim()).map_err(|_| {
            ConfigError::Invalid(format!(
                "DATABASE_SSLMODE '{v}' tidak valid (disable, allow, prefer, require, verify-ca, verify-full)"
            ))
        })?,
    };

    Ok(DatabaseConfig {
        host: host.unwrap_or_default(),
        port,
        name: name.unwrap_or_default(),
        username: username.unwrap_or_default(),
        password: password.unwrap_or_default(),
        ssl_mode,
        max_connections: number(lookup, "DATABASE_MAX_CONNECTIONS", 10)?.max(1) as u32,
    })
}

/// Konfigurasi setengah jadi adalah kesalahan, bukan alasan diam-diam menonaktifkan
/// atau (lebih buruk) menjalankan listener internal tanpa pembatasan.
fn internal_config(
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<Option<InternalConfig>, ConfigError> {
    let set = |name: &str| lookup(name).filter(|v| !v.trim().is_empty());
    if INTERNAL_VARS.iter().all(|v| set(v).is_none()) {
        return Ok(None);
    }
    let missing: Vec<&str> = INTERNAL_VARS
        .iter()
        .copied()
        .filter(|v| set(v).is_none())
        .collect();
    if !missing.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "listener internal dikonfigurasi sebagian; kurang: {}",
            missing.join(", ")
        )));
    }

    let allowed_callers: Vec<String> = set("INTERNAL_ALLOWED_CALLERS")
        .unwrap_or_default()
        .split(',')
        .map(|cn| cn.trim().to_string())
        .filter(|cn| !cn.is_empty())
        .collect();
    if allowed_callers.is_empty() {
        return Err(ConfigError::Invalid(
            "INTERNAL_ALLOWED_CALLERS kosong; isi daftar CN dipisah koma".to_string(),
        ));
    }

    let port = number(lookup, "INTERNAL_PORT", 9082)?;
    let port = u16::try_from(port).map_err(|_| ConfigError::NotANumber("INTERNAL_PORT"))?;
    let file = |name: &'static str| -> Result<String, ConfigError> {
        let path = set(name).unwrap_or_default();
        fs::metadata(&path).map_err(|source| ConfigError::File {
            name: name.to_string(),
            source,
        })?;
        Ok(path)
    };

    Ok(Some(InternalConfig {
        address: set("INTERNAL_ADDRESS").unwrap_or_else(|| "127.0.0.1".to_string()),
        port,
        cert_file: file("INTERNAL_TLS_CERT_FILE")?,
        key_file: file("INTERNAL_TLS_KEY_FILE")?,
        ca_file: file("INTERNAL_TLS_CA_FILE")?,
        allowed_callers,
    }))
}

/// Membaca `NAME` atau, bila ada, isi file di `NAME_FILE` (pola Docker secrets).
fn secret(
    lookup: &impl Fn(&str) -> Option<String>,
    name: &'static str,
) -> Result<Option<String>, ConfigError> {
    let file_var = format!("{name}_FILE");
    if let Some(path) = lookup(&file_var).filter(|v| !v.is_empty()) {
        let content = fs::read_to_string(&path).map_err(|source| ConfigError::File {
            name: file_var,
            source,
        })?;
        return Ok(Some(content.trim().to_string()));
    }
    Ok(lookup(name).filter(|v| !v.is_empty()))
}

fn number(
    lookup: &impl Fn(&str) -> Option<String>,
    name: &'static str,
    default: u64,
) -> Result<u64, ConfigError> {
    match lookup(name).filter(|v| !v.is_empty()) {
        None => Ok(default),
        Some(v) => v.parse().map_err(|_| ConfigError::NotANumber(name)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| map.get(k).cloned()
    }

    const KEY: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/test-private.pem"
    );

    const DB: [(&str, &str); 4] = [
        ("DATABASE_HOST", "localhost"),
        ("DATABASE_NAME", "eventku_identity"),
        ("DATABASE_USERNAME", "eventku_identity"),
        ("DATABASE_PASSWORD", "p@ss/w:rd#1"),
    ];

    /// DB lengkap + `extra`; kunci yang sama di `extra` menimpa.
    fn env(extra: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let mut pairs: Vec<(&str, &str)> = DB.to_vec();
        pairs.retain(|(k, _)| !extra.iter().any(|(ek, _)| ek == k));
        pairs.extend_from_slice(extra);
        lookup(&pairs)
    }

    #[test]
    fn tanpa_signing_key_gagal_dengan_pesan_jelas() {
        let err = Config::from_lookup(env(&[])).unwrap_err();
        assert!(err.to_string().contains("JWT_SIGNING_KEY_FILE"), "{err}");
    }

    #[test]
    fn database_kurang_dilaporkan_sekaligus() {
        let err = Config::from_lookup(lookup(&[
            ("JWT_SIGNING_KEY_FILE", KEY),
            ("DATABASE_HOST", "localhost"),
        ]))
        .unwrap_err();
        let msg = err.to_string();
        for needed in ["DATABASE_NAME", "DATABASE_USERNAME", "DATABASE_PASSWORD"] {
            assert!(msg.contains(needed), "{msg}");
        }
        assert!(!msg.contains("DATABASE_HOST"), "{msg}");
    }

    #[test]
    fn database_default_dan_password_karakter_khusus_utuh() {
        let cfg = Config::from_lookup(env(&[("JWT_SIGNING_KEY_FILE", KEY)])).unwrap();
        let db = &cfg.database;
        assert_eq!(
            (db.host.as_str(), db.port, db.max_connections),
            ("localhost", 5432, 10)
        );
        assert!(matches!(db.ssl_mode, PgSslMode::Disable));
        assert_eq!(db.password, "p@ss/w:rd#1");
        // connect_options menerima semua bagian apa adanya (tanpa encoding URL)
        let opts = db.connect_options();
        assert_eq!(opts.get_host(), "localhost");
        assert_eq!(opts.get_port(), 5432);
        assert_eq!(opts.get_database(), Some("eventku_identity"));
        assert_eq!(opts.get_username(), "eventku_identity");
    }

    #[test]
    fn database_port_dan_sslmode_tidak_valid_ditolak() {
        for (var, val) in [
            ("DATABASE_PORT", "99999"),
            ("DATABASE_PORT", "abc"),
            ("DATABASE_SSLMODE", "ngawur"),
        ] {
            let err =
                Config::from_lookup(env(&[("JWT_SIGNING_KEY_FILE", KEY), (var, val)])).unwrap_err();
            assert!(err.to_string().contains(var), "{var}={val}: {err}");
        }
        let cfg = Config::from_lookup(env(&[
            ("JWT_SIGNING_KEY_FILE", KEY),
            ("DATABASE_PORT", "6543"),
            ("DATABASE_SSLMODE", "require"),
        ]))
        .unwrap();
        assert_eq!(cfg.database.port, 6543);
        assert!(matches!(cfg.database.ssl_mode, PgSslMode::Require));
    }

    #[test]
    fn password_dari_file_dan_tidak_bocor_di_debug() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("cfg-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("db_password");
        std::fs::write(&file, "dari-secret-file\n").unwrap();

        let cfg = Config::from_lookup(env(&[
            ("JWT_SIGNING_KEY_FILE", KEY),
            ("DATABASE_PASSWORD", ""),
            ("DATABASE_PASSWORD_FILE", file.to_str().unwrap()),
        ]))
        .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        assert_eq!(
            cfg.database.password, "dari-secret-file",
            "newline di akhir file dibuang"
        );
        let dump = format!("{cfg:?}");
        assert!(
            !dump.contains("dari-secret-file") && dump.contains("<redacted>"),
            "{dump}"
        );
    }

    #[test]
    fn file_key_tidak_ada_gagal() {
        let err =
            Config::from_lookup(env(&[("JWT_SIGNING_KEY_FILE", "/tidak/ada.pem")])).unwrap_err();
        assert!(err.to_string().contains("JWT_SIGNING_KEY_FILE"), "{err}");
    }

    #[test]
    fn default_ttl_sama_dengan_backoffice() {
        let cfg = Config::from_lookup(env(&[("JWT_SIGNING_KEY_FILE", KEY)])).unwrap();
        assert_eq!(cfg.access_ttl, Duration::from_secs(15 * 60));
        assert_eq!(cfg.refresh_ttl, Duration::from_secs(168 * 3600));
        assert_eq!(cfg.kid, "eventku");
    }

    #[test]
    fn angka_tidak_valid_ditolak() {
        let err = Config::from_lookup(env(&[
            ("JWT_SIGNING_KEY_FILE", KEY),
            ("JWT_ACCESS_TTL_MIN", "abc"),
        ]))
        .unwrap_err();
        assert!(err.to_string().contains("JWT_ACCESS_TTL_MIN"), "{err}");
    }

    fn base(extra: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let mut pairs = vec![("JWT_SIGNING_KEY_FILE", KEY)];
        pairs.extend_from_slice(extra);
        env(&pairs)
    }

    #[test]
    fn internal_nonaktif_bila_tidak_dikonfigurasi() {
        assert!(Config::from_lookup(base(&[])).unwrap().internal.is_none());
    }

    #[test]
    fn internal_lengkap_diterima_dengan_default_aman() {
        let cfg = Config::from_lookup(base(&[
            ("INTERNAL_TLS_CERT_FILE", KEY),
            ("INTERNAL_TLS_KEY_FILE", KEY),
            ("INTERNAL_TLS_CA_FILE", KEY),
            (
                "INTERNAL_ALLOWED_CALLERS",
                " backoffice-service , order-service ,",
            ),
        ]))
        .unwrap();
        let i = cfg.internal.unwrap();
        assert_eq!(i.port, 9082);
        assert_eq!(i.address, "127.0.0.1");
        assert_eq!(
            i.allowed_callers,
            vec!["backoffice-service", "order-service"]
        );
    }

    #[test]
    fn internal_setengah_jadi_gagal_dan_menyebut_yang_kurang() {
        let err = Config::from_lookup(base(&[("INTERNAL_TLS_CERT_FILE", KEY)])).unwrap_err();
        let msg = err.to_string();
        for needed in [
            "INTERNAL_TLS_KEY_FILE",
            "INTERNAL_TLS_CA_FILE",
            "INTERNAL_ALLOWED_CALLERS",
        ] {
            assert!(msg.contains(needed), "{msg}");
        }
        // hanya allowlist tanpa cert pun tidak boleh dianggap "nonaktif"
        assert!(
            Config::from_lookup(base(&[("INTERNAL_ALLOWED_CALLERS", "order-service")])).is_err()
        );
    }

    #[test]
    fn internal_allowlist_kosong_atau_file_hilang_gagal() {
        let err = Config::from_lookup(base(&[
            ("INTERNAL_TLS_CERT_FILE", KEY),
            ("INTERNAL_TLS_KEY_FILE", KEY),
            ("INTERNAL_TLS_CA_FILE", KEY),
            ("INTERNAL_ALLOWED_CALLERS", " , "),
        ]))
        .unwrap_err();
        assert!(
            err.to_string().contains("INTERNAL_ALLOWED_CALLERS"),
            "{err}"
        );

        let err = Config::from_lookup(base(&[
            ("INTERNAL_TLS_CERT_FILE", "/tidak/ada.pem"),
            ("INTERNAL_TLS_KEY_FILE", KEY),
            ("INTERNAL_TLS_CA_FILE", KEY),
            ("INTERNAL_ALLOWED_CALLERS", "order-service"),
        ]))
        .unwrap_err();
        assert!(err.to_string().contains("INTERNAL_TLS_CERT_FILE"), "{err}");
    }

    #[test]
    fn internal_port_tidak_valid_ditolak() {
        let err = Config::from_lookup(base(&[
            ("INTERNAL_TLS_CERT_FILE", KEY),
            ("INTERNAL_TLS_KEY_FILE", KEY),
            ("INTERNAL_TLS_CA_FILE", KEY),
            ("INTERNAL_ALLOWED_CALLERS", "order-service"),
            ("INTERNAL_PORT", "99999"),
        ]))
        .unwrap_err();
        assert!(err.to_string().contains("INTERNAL_PORT"), "{err}");
    }
}
