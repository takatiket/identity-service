//! API internal service-to-service (`/internal/v1`), hanya di listener mTLS.
//!
//! Dua lapis: (1) handshake TLS menolak klien tanpa sertifikat yang ditandatangani
//! CA internal (`mandatory`), (2) guard `InternalCaller` hanya menerima CN yang ada
//! di allowlist. Tidak ada endpoint yang mengembalikan hash password.

use std::sync::Arc;

use rocket::config::{MutualTls, TlsConfig};
use rocket::http::Status;
use rocket::mtls::Certificate;
use rocket::request::{FromRequest, Outcome};
use rocket::serde::json::Json;
use rocket::{Build, Request, Rocket, State, catch, catchers, get, post, routes};
use serde::{Deserialize, Serialize};

use super::{Reply, reply};
use crate::config::InternalConfig;
use crate::error::ErrorBody;
use crate::repo::Account;
use crate::service::AuthService;

const API_PREFIX: &str = "/internal/v1";

/// CN sertifikat klien yang boleh memanggil API internal.
pub struct AllowedCallers(pub Vec<String>);

pub fn caller_allowed(common_name: Option<&str>, allowed: &[String]) -> bool {
    common_name.is_some_and(|cn| allowed.iter().any(|a| a == cn))
}

/// Pemanggil terautentikasi: sertifikat valid (dipastikan TLS) + CN di allowlist.
pub struct InternalCaller(#[allow(dead_code)] pub String);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for InternalCaller {
    type Error = ();

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let Some(allowed) = req.rocket().state::<AllowedCallers>() else {
            return Outcome::Error((Status::InternalServerError, ()));
        };
        // Tanpa sertifikat klien (seharusnya sudah ditolak saat handshake) → 401.
        let Outcome::Success(cert) = req.guard::<Certificate<'_>>().await else {
            return Outcome::Error((Status::Unauthorized, ()));
        };
        let cn = cert.subject().common_name();
        if caller_allowed(cn, &allowed.0) {
            Outcome::Success(InternalCaller(cn.unwrap_or_default().to_string()))
        } else {
            tracing::warn!(
                caller = cn.unwrap_or("<tanpa CN>"),
                "caller internal ditolak"
            );
            Outcome::Error((Status::Forbidden, ()))
        }
    }
}

#[derive(Serialize)]
struct AccountView {
    id: i64,
    name: String,
    email: String,
    status: &'static str,
    roles: Vec<String>,
}

impl From<Account> for AccountView {
    fn from(a: Account) -> Self {
        AccountView {
            id: a.id,
            name: a.name,
            email: a.email,
            status: a.status.as_str(),
            roles: a.roles,
        }
    }
}

#[derive(Deserialize)]
struct LookupBody {
    ids: Vec<i64>,
}

#[derive(Serialize)]
struct LookupResult {
    accounts: Vec<AccountView>,
}

#[get("/accounts/<id>")]
async fn get_account(
    svc: &State<Arc<AuthService>>,
    _caller: InternalCaller,
    id: i64,
) -> Reply<AccountView> {
    let account = svc.account_for_internal(id).await?;
    reply(Status::Ok, "OK", Some(AccountView::from(account)))
}

/// Batch maksimal 100 id; id yang tidak ditemukan tidak muncul di hasil.
#[post("/accounts/lookup", data = "<body>")]
async fn lookup(
    svc: &State<Arc<AuthService>>,
    _caller: InternalCaller,
    body: Json<LookupBody>,
) -> Reply<LookupResult> {
    let accounts = svc.lookup_accounts(body.into_inner().ids).await?;
    reply(
        Status::Ok,
        "OK",
        Some(LookupResult {
            accounts: accounts.into_iter().map(AccountView::from).collect(),
        }),
    )
}

fn error_json(status: Status, message: &str) -> (Status, Json<ErrorBody>) {
    (
        status,
        Json(ErrorBody {
            message: message.to_string(),
            status: status.code,
        }),
    )
}

#[catch(401)]
fn unauthorized() -> (Status, Json<ErrorBody>) {
    error_json(Status::Unauthorized, "sertifikat klien diperlukan")
}

#[catch(403)]
fn forbidden() -> (Status, Json<ErrorBody>) {
    error_json(Status::Forbidden, "caller tidak diizinkan")
}

/// Konfigurasi Rocket untuk listener internal: TLS server + sertifikat klien WAJIB
/// dari CA internal. Berasal dari figment standar, lalu alamat/port/TLS ditimpa
/// agar `ROCKET_PORT`/`ROCKET_TLS` milik listener publik tidak bocor ke sini.
pub fn rocket_config(cfg: &InternalConfig) -> Result<rocket::Config, String> {
    let mut config: rocket::Config = rocket::Config::figment()
        .extract()
        .map_err(|e| format!("konfigurasi Rocket tidak valid: {e}"))?;
    config.address = cfg
        .address
        .parse()
        .map_err(|e| format!("INTERNAL_ADDRESS bukan alamat IP: {e}"))?;
    config.port = cfg.port;
    config.tls = Some(
        TlsConfig::from_paths(&cfg.cert_file, &cfg.key_file)
            .with_mutual(MutualTls::from_path(&cfg.ca_file).mandatory(true)),
    );
    Ok(config)
}

/// Memasang rute internal. Sengaja instance Rocket terpisah dari listener publik:
/// rute internal tidak pernah ada di port publik (404 di sana).
pub fn mount(
    rocket: Rocket<Build>,
    service: Arc<AuthService>,
    allowed_callers: Vec<String>,
) -> Rocket<Build> {
    rocket
        .manage(service)
        .manage(AllowedCallers(allowed_callers))
        .mount(API_PREFIX, routes![get_account, lookup])
        .register(
            "/",
            catchers![
                unauthorized,
                forbidden,
                super::bad_request,
                super::not_found,
                super::unprocessable,
                super::default_catcher
            ],
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn allowlist_cocok_persis_dan_tanpa_cn_ditolak() {
        let a = allow(&["backoffice-service", "order-service"]);
        assert!(caller_allowed(Some("order-service"), &a));
        assert!(!caller_allowed(Some("order-service.evil"), &a));
        assert!(!caller_allowed(Some("Order-Service"), &a));
        assert!(!caller_allowed(Some(""), &a));
        assert!(!caller_allowed(None, &a));
        assert!(!caller_allowed(Some("order-service"), &[]));
    }

    // ---- mTLS sungguhan: CA + sertifikat dibuat saat test, listener asli, klien rustls ----

    use std::net::TcpListener as StdListener;
    use std::path::PathBuf;
    use std::time::Duration;

    use rcgen::{
        BasicConstraints, Certificate as RcCert, CertificateParams, DnType,
        ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
    };
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;

    use crate::service::testing::{harness, register_input};

    struct Ca {
        cert: RcCert,
        key: KeyPair,
    }

    impl Ca {
        fn new(cn: &str) -> Ca {
            let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
            p.distinguished_name.push(DnType::CommonName, cn);
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let key = KeyPair::generate().unwrap();
            Ca {
                cert: p.self_signed(&key).unwrap(),
                key,
            }
        }

        /// (cert_pem, key_pem)
        fn leaf(&self, cn: &str, server: bool) -> (String, String) {
            let sans = if server {
                vec!["localhost".to_string()]
            } else {
                vec![]
            };
            let mut p = CertificateParams::new(sans).unwrap();
            p.distinguished_name.push(DnType::CommonName, cn);
            p.extended_key_usages = vec![if server {
                ExtendedKeyUsagePurpose::ServerAuth
            } else {
                ExtendedKeyUsagePurpose::ClientAuth
            }];
            if server {
                p.subject_alt_names
                    .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
            }
            let key = KeyPair::generate().unwrap();
            let cert = p.signed_by(&key, &self.cert, &self.key).unwrap();
            (cert.pem(), key.serialize_pem())
        }
    }

    struct Server {
        port: u16,
        ca_pem: String,
        dir: PathBuf,
        task: rocket::tokio::task::JoinHandle<()>,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.task.abort();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn free_port() -> u16 {
        StdListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    async fn start_internal(ca: &Ca) -> Server {
        let h = harness();
        h.service
            .register(register_input("budi@contoh.com", "author"))
            .await
            .unwrap();
        h.service
            .register(register_input("siti@contoh.com", "customer"))
            .await
            .unwrap();

        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("tls-test-{}-{}", std::process::id(), free_port()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = ca.leaf("identity-service", true);
        let ca_pem = ca.cert.pem();
        for (name, content) in [
            ("server.pem", &cert),
            ("server.key", &key),
            ("ca.pem", &ca_pem),
        ] {
            std::fs::write(dir.join(name), content).unwrap();
        }

        let port = free_port();
        let cfg = InternalConfig {
            address: "127.0.0.1".to_string(),
            port,
            cert_file: dir.join("server.pem").to_string_lossy().into_owned(),
            key_file: dir.join("server.key").to_string_lossy().into_owned(),
            ca_file: dir.join("ca.pem").to_string_lossy().into_owned(),
            allowed_callers: allow(&["backoffice-service", "order-service"]),
        };
        let rocket = mount(
            rocket::custom(rocket_config(&cfg).unwrap()),
            h.service.clone(),
            cfg.allowed_callers.clone(),
        );
        let task = rocket::tokio::spawn(async move {
            let _ = rocket.launch().await;
        });

        for _ in 0..100 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                return Server {
                    port,
                    ca_pem,
                    dir,
                    task,
                };
            }
            rocket::tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("listener internal tidak naik");
    }

    /// Satu request HTTP/1.1 lewat TLS. Segala kegagalan (handshake, penolakan sertifikat
    /// klien yang di TLS 1.3 baru terlihat saat membaca, koneksi ditutup) → `Err`.
    async fn call(
        server: &Server,
        client: Option<&(String, String)>,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<(u16, String), String> {
        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(server.ca_pem.as_bytes()) {
            roots.add(c.unwrap()).unwrap();
        }
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
        let config = match client {
            None => builder.with_no_client_auth(),
            Some((cert, key)) => builder
                .with_client_auth_cert(
                    CertificateDer::pem_slice_iter(cert.as_bytes())
                        .collect::<Result<Vec<_>, _>>()
                        .unwrap(),
                    PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
                )
                .unwrap(),
        };

        let tcp = TcpStream::connect(("127.0.0.1", server.port))
            .await
            .map_err(|e| e.to_string())?;
        let mut tls = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .map_err(|e| format!("handshake: {e}"))?;

        let body = body.unwrap_or("");
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write: {e}"))?;

        let mut raw = Vec::new();
        let read = tls.read_to_end(&mut raw).await;
        let text = String::from_utf8_lossy(&raw).into_owned();
        let status = text
            .strip_prefix("HTTP/1.1 ")
            .and_then(|r| r.get(..3))
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| format!("tidak ada respons HTTP (read: {read:?}): {text:?}"))?;
        let body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        Ok((status, body))
    }

    #[rocket::async_test]
    async fn mtls_caller_sah_bisa_lookup_dan_hash_tidak_pernah_keluar() {
        let ca = Ca::new("eventku-internal-ca");
        let server = start_internal(&ca).await;
        let order = ca.leaf("order-service", false);
        let backoffice = ca.leaf("backoffice-service", false);

        let (status, body) = call(
            &server,
            Some(&order),
            "GET",
            "/internal/v1/accounts/1",
            None,
        )
        .await
        .unwrap();
        assert_eq!(status, 200, "{body}");
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["data"]["email"], "budi@contoh.com");
        assert_eq!(json["data"]["status"], "ACTIVE");
        assert_eq!(json["data"]["roles"], serde_json::json!(["author"]));
        assert!(
            !body.contains("argon2") && !body.contains("password"),
            "{body}"
        );

        let (status, body) = call(
            &server,
            Some(&backoffice),
            "POST",
            "/internal/v1/accounts/lookup",
            Some(r#"{"ids":[2,1,1,999]}"#),
        )
        .await
        .unwrap();
        assert_eq!(status, 200, "{body}");
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        let ids: Vec<i64> = json["data"]["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["id"].as_i64().unwrap())
            .collect();
        assert_eq!(ids, vec![1, 2]);
        assert!(
            !body.contains("argon2") && !body.contains("password"),
            "{body}"
        );
    }

    #[rocket::async_test]
    async fn mtls_batas_100_id_dan_akun_tak_ada_404() {
        let ca = Ca::new("eventku-internal-ca");
        let server = start_internal(&ca).await;
        let order = ca.leaf("order-service", false);

        let ids: Vec<String> = (1..=101).map(|i| i.to_string()).collect();
        let (status, _) = call(
            &server,
            Some(&order),
            "POST",
            "/internal/v1/accounts/lookup",
            Some(&format!(r#"{{"ids":[{}]}}"#, ids.join(","))),
        )
        .await
        .unwrap();
        assert_eq!(status, 400);

        let (status, _) = call(
            &server,
            Some(&order),
            "GET",
            "/internal/v1/accounts/999",
            None,
        )
        .await
        .unwrap();
        assert_eq!(status, 404);
    }

    #[rocket::async_test]
    async fn mtls_tanpa_sertifikat_klien_ditolak_saat_handshake() {
        let ca = Ca::new("eventku-internal-ca");
        let server = start_internal(&ca).await;
        let res = call(&server, None, "GET", "/internal/v1/accounts/1", None).await;
        let err = res.expect_err("klien tanpa sertifikat harus ditolak");
        assert!(err.contains("CertificateRequired"), "{err}");
    }

    #[rocket::async_test]
    async fn mtls_sertifikat_dari_ca_lain_ditolak_walau_cn_cocok() {
        let ca = Ca::new("eventku-internal-ca");
        let server = start_internal(&ca).await;
        let rogue_ca = Ca::new("ca-penyerang");
        let forged = rogue_ca.leaf("order-service", false);
        let res = call(
            &server,
            Some(&forged),
            "GET",
            "/internal/v1/accounts/1",
            None,
        )
        .await;
        let err = res.expect_err("CN cocok tapi CA salah harus ditolak");
        assert!(err.contains("UnknownCA"), "{err}");
    }

    #[rocket::async_test]
    async fn mtls_cn_di_luar_allowlist_403_walau_sertifikat_sah() {
        let ca = Ca::new("eventku-internal-ca");
        let server = start_internal(&ca).await;
        // sertifikat sah dari CA internal, tapi bukan caller terdaftar
        for cn in ["payment-service", "identity-service"] {
            let cert = ca.leaf(cn, false);
            let (status, body) = call(&server, Some(&cert), "GET", "/internal/v1/accounts/1", None)
                .await
                .unwrap();
            assert_eq!(status, 403, "{cn}: {body}");
            assert!(!body.contains("budi@contoh.com"));
        }
    }

    #[rocket::async_test]
    async fn listener_internal_tidak_menyajikan_rute_publik() {
        let ca = Ca::new("eventku-internal-ca");
        let server = start_internal(&ca).await;
        let order = ca.leaf("order-service", false);
        for path in [
            "/health-check",
            "/.well-known/jwks.json",
            "/identity/v1/auth/me",
        ] {
            let (status, _) = call(&server, Some(&order), "GET", path, None)
                .await
                .unwrap();
            assert_eq!(status, 404, "{path}");
        }
    }
}
