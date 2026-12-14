//! Lapisan HTTP: satu-satunya tempat yang mengimpor Rocket. Handler tipis,
//! logika ada di `service/`.

use std::sync::Arc;

pub mod internal;

use rocket::fairing::{Fairing, Info, Kind};
use rocket::http::Status;
use rocket::request::{FromRequest, Outcome};
use rocket::response::{self, Responder};
use rocket::serde::json::Json;
use rocket::{Build, Request, Response, Rocket, State, catch, catchers, get, post, put, routes};
use serde::{Deserialize, Serialize};

use crate::crypto::jwt::Keys;
use crate::error::{AppError, ErrorBody};
use crate::service::{AuthService, LoginInput, RegisterInput, Tokens};

/// Prefix publik; gateway merutekan `/identity/v1/*` ke sini.
const API_PREFIX: &str = "/identity/v1";
const JWKS_CACHE: &str = "public, max-age=300";

/// Bentuk sama dengan `BaseResponse` di service Go: `{message, status, data?}`.
#[derive(Serialize)]
pub struct Envelope<T: Serialize> {
    message: String,
    status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<T>,
}

type Reply<T> = Result<(Status, Json<Envelope<T>>), AppError>;

fn reply<T: Serialize>(status: Status, message: &str, data: Option<T>) -> Reply<T> {
    Ok((
        status,
        Json(Envelope {
            message: message.to_string(),
            status: status.code,
            data,
        }),
    ))
}

#[derive(Deserialize)]
struct RegisterBody {
    name: String,
    email: String,
    password: String,
    /// Tanpa role = `customer` (hak paling kecil).
    role: Option<String>,
}

#[derive(Deserialize)]
struct LoginBody {
    email: String,
    password: String,
    role: Option<String>,
}

#[derive(Deserialize)]
struct PasswordBody {
    old_password: String,
    new_password: String,
}

#[derive(Deserialize)]
struct TokenBody {
    refresh_token: String,
}

#[derive(Serialize)]
struct AccountView {
    id: i64,
    email: String,
    name: String,
    roles: Vec<String>,
}

#[derive(Serialize)]
struct MeView {
    #[serde(flatten)]
    account: AccountView,
    /// Role aktif pada token yang dipakai memanggil endpoint ini.
    role: String,
}

impl From<crate::repo::Account> for AccountView {
    fn from(a: crate::repo::Account) -> Self {
        AccountView {
            id: a.id,
            email: a.email,
            name: a.name,
            roles: a.roles,
        }
    }
}

#[post("/auth/register", data = "<body>")]
async fn register(svc: &State<Arc<AuthService>>, body: Json<RegisterBody>) -> Reply<AccountView> {
    let b = body.into_inner();
    let account = svc
        .register(RegisterInput {
            name: b.name,
            email: b.email,
            password: b.password,
            role: b.role.unwrap_or_else(|| "customer".to_string()),
        })
        .await?;
    reply(
        Status::Created,
        "Account Registered Successfully",
        Some(AccountView::from(account)),
    )
}

#[post("/auth/login", data = "<body>")]
async fn login(
    svc: &State<Arc<AuthService>>,
    ip: ClientIp,
    body: Json<LoginBody>,
) -> Reply<Tokens> {
    let b = body.into_inner();
    let tokens = svc
        .login(LoginInput {
            email: b.email,
            password: b.password,
            role: b.role,
            client_ip: ip.0,
        })
        .await?;
    reply(Status::Ok, "Login Successfully", Some(tokens))
}

#[post("/auth/refresh", data = "<body>")]
async fn refresh(svc: &State<Arc<AuthService>>, body: Json<TokenBody>) -> Reply<Tokens> {
    let tokens = svc.refresh(&body.refresh_token).await?;
    reply(Status::Ok, "Token Refreshed Successfully", Some(tokens))
}

#[post("/auth/logout", data = "<body>")]
async fn logout(svc: &State<Arc<AuthService>>, body: Json<TokenBody>) -> Reply<()> {
    svc.logout(&body.refresh_token).await?;
    reply(Status::Ok, "Logged Out Successfully", None)
}

/// Mencabut semua sesi akun pemanggil. Butuh access token (bukan refresh token),
/// jadi hanya pemilik akun yang bisa memutus seluruh perangkatnya.
#[post("/auth/logout?all=true")]
async fn logout_all(svc: &State<Arc<AuthService>>, user: AuthUser) -> Reply<()> {
    svc.logout_all(user.id).await?;
    reply(Status::Ok, "Logged Out From All Sessions", None)
}

/// Mengganti password. Semua sesi lama dicabut; respons memuat pasangan token baru
/// untuk sesi pemanggil.
#[put("/auth/password", data = "<body>")]
async fn change_password(
    svc: &State<Arc<AuthService>>,
    user: AuthUser,
    body: Json<PasswordBody>,
) -> Reply<Tokens> {
    let b = body.into_inner();
    let tokens = svc
        .change_password(user.id, &user.role, b.old_password, b.new_password)
        .await?;
    reply(Status::Ok, "Password Changed Successfully", Some(tokens))
}

#[get("/auth/me")]
async fn me(svc: &State<Arc<AuthService>>, user: AuthUser) -> Reply<MeView> {
    let account = svc.me(user.id).await?;
    reply(
        Status::Ok,
        "OK",
        Some(MeView {
            account: account.into(),
            role: user.role,
        }),
    )
}

#[get("/.well-known/jwks.json")]
fn jwks(keys: &State<Arc<Keys>>) -> Cached<Json<serde_json::Value>> {
    Cached(Json(keys.jwks()), JWKS_CACHE)
}

#[get("/health-check")]
async fn health(svc: &State<Arc<AuthService>>) -> Result<Json<Envelope<()>>, AppError> {
    svc.ping().await.map_err(|e| match e {
        AppError::Internal(d) => AppError::Internal(format!("health-check: {d}")),
        other => other,
    })?;
    Ok(Json(Envelope {
        message: "OK".to_string(),
        status: 200,
        data: None,
    }))
}

/// Identitas dari access token RS256 yang valid (header `Authorization: Bearer ...`).
pub struct AuthUser {
    pub id: i64,
    pub role: String,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for AuthUser {
    type Error = ();

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let Some(keys) = req.rocket().state::<Arc<Keys>>() else {
            return Outcome::Error((Status::InternalServerError, ()));
        };
        let Some(token) = req
            .headers()
            .get_one("Authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
        else {
            return Outcome::Error((Status::Unauthorized, ()));
        };
        match keys.verify_access(token) {
            Ok(c) => Outcome::Success(AuthUser {
                id: c.uid,
                role: c.role,
            }),
            Err(_) => Outcome::Error((Status::Unauthorized, ())),
        }
    }
}

/// Alamat klien untuk throttling. Di belakang gateway alamat soket adalah milik
/// gateway, jadi dipakai entri TERAKHIR `X-Forwarded-For` (yang ditambahkan proxy
/// terdekat). Nilainya tetap tidak dipercaya penuh: lihat `MAX_PER_EMAIL`.
pub struct ClientIp(pub Option<String>);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ClientIp {
    type Error = ();

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let forwarded = req
            .headers()
            .get("X-Forwarded-For")
            .last()
            .and_then(|v| v.rsplit(',').next())
            .and_then(|v| v.trim().parse::<std::net::IpAddr>().ok());
        Outcome::Success(ClientIp(
            forwarded
                .or_else(|| req.client_ip())
                .map(|ip| ip.to_string()),
        ))
    }
}

/// Menambah `Cache-Control` pada respons.
pub struct Cached<R>(R, &'static str);

impl<'r, 'o: 'r, R: Responder<'r, 'o>> Responder<'r, 'o> for Cached<R> {
    fn respond_to(self, req: &'r Request<'_>) -> response::Result<'o> {
        let mut res = self.0.respond_to(req)?;
        res.set_raw_header("Cache-Control", self.1);
        Ok(res)
    }
}

/// Respons auth membawa token; jangan pernah di-cache proxy atau browser.
struct NoStoreForAuth;

#[rocket::async_trait]
impl Fairing for NoStoreForAuth {
    fn info(&self) -> Info {
        Info {
            name: "Cache-Control: no-store untuk endpoint auth",
            kind: Kind::Response,
        }
    }

    async fn on_response<'r>(&self, req: &'r Request<'_>, res: &mut Response<'r>) {
        if req
            .uri()
            .path()
            .as_str()
            .starts_with(&format!("{API_PREFIX}/auth"))
        {
            res.set_raw_header("Cache-Control", "no-store");
            res.set_raw_header("Pragma", "no-cache");
        }
    }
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

#[catch(400)]
fn bad_request() -> (Status, Json<ErrorBody>) {
    error_json(Status::BadRequest, "request tidak valid")
}

#[catch(401)]
fn unauthorized() -> (Status, Json<ErrorBody>) {
    error_json(
        Status::Unauthorized,
        "token tidak ada, tidak valid, atau kedaluwarsa",
    )
}

#[catch(404)]
fn not_found() -> (Status, Json<ErrorBody>) {
    error_json(Status::NotFound, "endpoint tidak ditemukan")
}

#[catch(422)]
fn unprocessable() -> (Status, Json<ErrorBody>) {
    error_json(
        Status::UnprocessableEntity,
        "body request tidak valid: field wajib hilang atau tipe salah",
    )
}

#[catch(default)]
fn default_catcher(status: Status, _req: &Request<'_>) -> (Status, Json<ErrorBody>) {
    let message = if status.code >= 500 {
        "terjadi kesalahan pada server"
    } else {
        "request ditolak"
    };
    error_json(status, message)
}

/// Memasang rute, state, catcher, dan fairing ke instance Rocket.
pub fn mount(rocket: Rocket<Build>, service: Arc<AuthService>, keys: Arc<Keys>) -> Rocket<Build> {
    rocket
        .manage(service)
        .manage(keys)
        .attach(NoStoreForAuth)
        .mount(
            API_PREFIX,
            routes![
                register,
                login,
                refresh,
                logout,
                logout_all,
                change_password,
                me
            ],
        )
        .mount("/", routes![jwks, health])
        .register(
            "/",
            catchers![
                bad_request,
                unauthorized,
                not_found,
                unprocessable,
                default_catcher
            ],
        )
}

#[cfg(test)]
mod tests {
    use rocket::http::{ContentType, Header};
    use rocket::local::asynchronous::Client;
    use serde_json::{Value, json};

    use super::*;
    use crate::service::testing::{Harness, harness};

    async fn client() -> (Client, Harness) {
        let h = harness();
        let rocket = mount(rocket::build(), h.service.clone(), h.keys.clone());
        (Client::tracked(rocket).await.unwrap(), h)
    }

    async fn post_json(c: &Client, path: &str, body: Value) -> (Status, Value, Option<String>) {
        let res = c
            .post(path.to_string())
            .header(ContentType::JSON)
            .body(body.to_string())
            .dispatch()
            .await;
        let status = res.status();
        let cache = res.headers().get_one("Cache-Control").map(str::to_string);
        (status, res.into_json().await.unwrap_or(Value::Null), cache)
    }

    async fn register_and_login(c: &Client, email: &str, role: &str) -> Value {
        let (s, _, _) = post_json(
            c,
            "/identity/v1/auth/register",
            json!({
                "name": "Budi", "email": email, "password": "kata-sandi-aman-1", "role": role
            }),
        )
        .await;
        assert_eq!(s, Status::Created);
        let (s, body, _) = post_json(
            c,
            "/identity/v1/auth/login",
            json!({"email": email, "password": "kata-sandi-aman-1"}),
        )
        .await;
        assert_eq!(s, Status::Ok);
        body["data"].clone()
    }

    #[rocket::async_test]
    async fn register_201_dengan_bentuk_baseresponse() {
        let (c, _h) = client().await;
        let (s, body, _) = post_json(&c, "/identity/v1/auth/register", json!({
            "name": "Budi", "email": "budi@contoh.com", "password": "kata-sandi-aman-1", "role": "author"
        }))
        .await;
        assert_eq!(s, Status::Created);
        assert_eq!(body["status"], 201);
        assert_eq!(body["message"], "Account Registered Successfully");
        assert_eq!(body["data"]["email"], "budi@contoh.com");
        assert_eq!(body["data"]["roles"], json!(["author"]));
        assert!(
            body["data"].get("password").is_none() && body["data"].get("password_hash").is_none()
        );
    }

    #[rocket::async_test]
    async fn register_tanpa_role_menjadi_customer_dan_admin_ditolak_400() {
        let (c, _h) = client().await;
        let (s, body, _) = post_json(
            &c,
            "/identity/v1/auth/register",
            json!({
                "name": "Siti", "email": "siti@contoh.com", "password": "kata-sandi-aman-1"
            }),
        )
        .await;
        assert_eq!(s, Status::Created);
        assert_eq!(body["data"]["roles"], json!(["customer"]));

        let (s, body, _) = post_json(&c, "/identity/v1/auth/register", json!({
            "name": "Eve", "email": "eve@contoh.com", "password": "kata-sandi-aman-1", "role": "admin"
        }))
        .await;
        assert_eq!(s, Status::BadRequest);
        assert_eq!(body["status"], 400);
    }

    #[rocket::async_test]
    async fn register_email_ganda_409() {
        let (c, _h) = client().await;
        register_and_login(&c, "budi@contoh.com", "author").await;
        let (s, body, _) = post_json(
            &c,
            "/identity/v1/auth/register",
            json!({
                "name": "Lain", "email": "budi@contoh.com", "password": "kata-sandi-aman-1"
            }),
        )
        .await;
        assert_eq!(s, Status::Conflict);
        assert_eq!(body["status"], 409);
    }

    #[rocket::async_test]
    async fn login_mengembalikan_bentuk_authresponse_lama_dan_no_store() {
        let (c, _h) = client().await;
        post_json(&c, "/identity/v1/auth/register", json!({
            "name": "Budi", "email": "budi@contoh.com", "password": "kata-sandi-aman-1", "role": "author"
        }))
        .await;
        let (s, body, cache) = post_json(
            &c,
            "/identity/v1/auth/login",
            json!({"email": "budi@contoh.com", "password": "kata-sandi-aman-1"}),
        )
        .await;
        assert_eq!(s, Status::Ok);
        assert_eq!(body["message"], "Login Successfully");
        let data = &body["data"];
        assert_eq!(data["token_type"], "Bearer");
        assert_eq!(data["role"], "author");
        assert_eq!(data["expires_in"], 900);
        assert!(data["access_token"].as_str().unwrap().split('.').count() == 3);
        assert!(
            !data["refresh_token"].as_str().unwrap().contains('.'),
            "refresh token opaque, bukan JWT"
        );
        assert_eq!(cache.as_deref(), Some("no-store"));
    }

    #[rocket::async_test]
    async fn login_gagal_401_pesan_generik() {
        let (c, _h) = client().await;
        register_and_login(&c, "budi@contoh.com", "author").await;
        let (s1, b1, _) = post_json(
            &c,
            "/identity/v1/auth/login",
            json!({"email": "budi@contoh.com", "password": "salah-salah-1"}),
        )
        .await;
        let (s2, b2, _) = post_json(
            &c,
            "/identity/v1/auth/login",
            json!({"email": "tidak@ada.com", "password": "salah-salah-1"}),
        )
        .await;
        assert_eq!((s1, s2), (Status::Unauthorized, Status::Unauthorized));
        assert_eq!(b1, b2);
        assert_eq!(b1["message"], "email atau password salah");
    }

    #[rocket::async_test]
    async fn login_banned_403() {
        let (c, h) = client().await;
        register_and_login(&c, "budi@contoh.com", "author").await;
        h.store.set_status(1, crate::repo::AccountStatus::Banned);
        let (s, body, _) = post_json(
            &c,
            "/identity/v1/auth/login",
            json!({"email": "budi@contoh.com", "password": "kata-sandi-aman-1"}),
        )
        .await;
        assert_eq!(s, Status::Forbidden);
        assert_eq!(body["status"], 403);
    }

    #[rocket::async_test]
    async fn body_rusak_atau_kurang_field_ditolak_dengan_json_seragam() {
        let (c, _h) = client().await;
        let (s, body, _) =
            post_json(&c, "/identity/v1/auth/login", json!({"email": "a@b.co"})).await;
        assert_eq!(s, Status::UnprocessableEntity);
        assert_eq!(body["status"], 422);

        let res = c
            .post("/identity/v1/auth/login")
            .header(ContentType::JSON)
            .body("{bukan json")
            .dispatch()
            .await;
        assert!(res.status() == Status::BadRequest || res.status() == Status::UnprocessableEntity);
        let body: Value = res.into_json().await.unwrap();
        assert!(body["message"].is_string() && body["status"].is_number());
    }

    #[rocket::async_test]
    async fn refresh_rotasi_lalu_reuse_mencabut_sesi() {
        let (c, _h) = client().await;
        let first = register_and_login(&c, "budi@contoh.com", "author").await;
        let rt1 = first["refresh_token"].as_str().unwrap();

        let (s, body, _) = post_json(
            &c,
            "/identity/v1/auth/refresh",
            json!({"refresh_token": rt1}),
        )
        .await;
        assert_eq!(s, Status::Ok);
        assert_eq!(body["message"], "Token Refreshed Successfully");
        let rt2 = body["data"]["refresh_token"].as_str().unwrap().to_string();
        assert_ne!(rt2, rt1);

        let (s, _, _) = post_json(
            &c,
            "/identity/v1/auth/refresh",
            json!({"refresh_token": rt1}),
        )
        .await;
        assert_eq!(s, Status::Unauthorized);
        let (s, _, _) = post_json(
            &c,
            "/identity/v1/auth/refresh",
            json!({"refresh_token": rt2}),
        )
        .await;
        assert_eq!(
            s,
            Status::Unauthorized,
            "family harus dicabut setelah reuse"
        );
    }

    #[rocket::async_test]
    async fn logout_lalu_refresh_gagal() {
        let (c, _h) = client().await;
        let t = register_and_login(&c, "budi@contoh.com", "author").await;
        let rt = t["refresh_token"].as_str().unwrap();

        let (s, body, _) =
            post_json(&c, "/identity/v1/auth/logout", json!({"refresh_token": rt})).await;
        assert_eq!(s, Status::Ok);
        assert_eq!(body["message"], "Logged Out Successfully");
        let (s, _, _) = post_json(
            &c,
            "/identity/v1/auth/refresh",
            json!({"refresh_token": rt}),
        )
        .await;
        assert_eq!(s, Status::Unauthorized);
    }

    #[rocket::async_test]
    async fn me_butuh_access_token_valid() {
        let (c, _h) = client().await;
        let t = register_and_login(&c, "budi@contoh.com", "author").await;
        let access = t["access_token"].as_str().unwrap();

        let res = c
            .get("/identity/v1/auth/me")
            .header(Header::new("Authorization", format!("Bearer {access}")))
            .dispatch()
            .await;
        assert_eq!(res.status(), Status::Ok);
        let body: Value = res.into_json().await.unwrap();
        assert_eq!(body["data"]["email"], "budi@contoh.com");
        assert_eq!(body["data"]["role"], "author");
        assert_eq!(body["data"]["roles"], json!(["author"]));

        // tanpa header, skema salah, sampah, dan refresh token sebagai access → 401 JSON seragam
        let refresh = t["refresh_token"].as_str().unwrap();
        for header in [
            None,
            Some("Basic abc".to_string()),
            Some("Bearer sampah".to_string()),
            Some(format!("Bearer {refresh}")),
        ] {
            let mut req = c.get("/identity/v1/auth/me");
            if let Some(h) = header {
                req = req.header(Header::new("Authorization", h));
            }
            let res = req.dispatch().await;
            assert_eq!(res.status(), Status::Unauthorized);
            let body: Value = res.into_json().await.unwrap();
            assert_eq!(body["status"], 401);
        }
    }

    #[rocket::async_test]
    async fn jwks_publik_dengan_cache_dan_tanpa_komponen_privat() {
        let (c, h) = client().await;
        let res = c.get("/.well-known/jwks.json").dispatch().await;
        assert_eq!(res.status(), Status::Ok);
        assert_eq!(
            res.headers().get_one("Cache-Control"),
            Some("public, max-age=300")
        );
        let body: Value = res.into_json().await.unwrap();
        assert_eq!(body, h.keys.jwks());
        assert_eq!(body["keys"][0]["kid"], "eventku");
        assert!(body["keys"][0].get("d").is_none());
    }

    #[rocket::async_test]
    async fn health_check_dan_404_seragam() {
        let (c, _h) = client().await;
        assert_eq!(c.get("/health-check").dispatch().await.status(), Status::Ok);

        let res = c.get("/tidak/ada").dispatch().await;
        assert_eq!(res.status(), Status::NotFound);
        let body: Value = res.into_json().await.unwrap();
        assert_eq!(body["status"], 404);
    }

    #[rocket::async_test]
    async fn endpoint_non_auth_tidak_diberi_no_store() {
        let (c, _h) = client().await;
        let res = c.get("/health-check").dispatch().await;
        assert_ne!(res.headers().get_one("Cache-Control"), Some("no-store"));
    }

    fn bearer(token: &str) -> Header<'static> {
        Header::new("Authorization", format!("Bearer {token}"))
    }

    async fn put_json(
        c: &Client,
        path: &str,
        token: Option<&str>,
        body: Value,
    ) -> (Status, Value, Option<String>) {
        let mut req = c
            .put(path.to_string())
            .header(ContentType::JSON)
            .body(body.to_string());
        if let Some(t) = token {
            req = req.header(bearer(t));
        }
        let res = req.dispatch().await;
        let status = res.status();
        let cache = res.headers().get_one("Cache-Control").map(str::to_string);
        (status, res.into_json().await.unwrap_or(Value::Null), cache)
    }

    #[rocket::async_test]
    async fn ganti_password_200_mengembalikan_token_baru_dan_mencabut_sesi_lama() {
        let (c, _h) = client().await;
        let old = register_and_login(&c, "budi@contoh.com", "author").await;
        let access = old["access_token"].as_str().unwrap();
        let old_refresh = old["refresh_token"].as_str().unwrap();

        let (s, body, cache) = put_json(
            &c,
            "/identity/v1/auth/password",
            Some(access),
            json!({"old_password": "kata-sandi-aman-1", "new_password": "sandi-baru-yang-aman-2"}),
        )
        .await;
        assert_eq!(s, Status::Ok, "{body}");
        assert_eq!(body["message"], "Password Changed Successfully");
        assert_eq!(body["data"]["token_type"], "Bearer");
        assert_eq!(body["data"]["role"], "author");
        assert_eq!(cache.as_deref(), Some("no-store"));

        let (s, _, _) = post_json(
            &c,
            "/identity/v1/auth/refresh",
            json!({"refresh_token": old_refresh}),
        )
        .await;
        assert_eq!(s, Status::Unauthorized, "sesi lama harus mati");
        let new_refresh = body["data"]["refresh_token"].as_str().unwrap();
        let (s, _, _) = post_json(
            &c,
            "/identity/v1/auth/refresh",
            json!({"refresh_token": new_refresh}),
        )
        .await;
        assert_eq!(s, Status::Ok, "sesi baru harus hidup");

        let (s, _, _) = post_json(
            &c,
            "/identity/v1/auth/login",
            json!({"email": "budi@contoh.com", "password": "sandi-baru-yang-aman-2"}),
        )
        .await;
        assert_eq!(s, Status::Ok);
    }

    #[rocket::async_test]
    async fn ganti_password_error_dan_butuh_access_token() {
        let (c, _h) = client().await;
        let t = register_and_login(&c, "budi@contoh.com", "author").await;
        let access = t["access_token"].as_str().unwrap();
        let payload =
            json!({"old_password": "salah-salah-1", "new_password": "sandi-baru-yang-aman-2"});

        let (s, body, _) = put_json(
            &c,
            "/identity/v1/auth/password",
            Some(access),
            payload.clone(),
        )
        .await;
        assert_eq!(s, Status::BadRequest);
        assert_eq!(body["message"], "password lama salah");

        let (s, body, _) = put_json(&c, "/identity/v1/auth/password", None, payload.clone()).await;
        assert_eq!(s, Status::Unauthorized);
        assert_eq!(body["status"], 401);

        // refresh token bukan access token
        let refresh = t["refresh_token"].as_str().unwrap();
        let (s, _, _) = put_json(&c, "/identity/v1/auth/password", Some(refresh), payload).await;
        assert_eq!(s, Status::Unauthorized);

        let (s, _, _) = put_json(
            &c,
            "/identity/v1/auth/password",
            Some(access),
            json!({"old_password": "kata-sandi-aman-1"}),
        )
        .await;
        assert_eq!(s, Status::UnprocessableEntity);
    }

    #[rocket::async_test]
    async fn logout_all_butuh_access_token_dan_mencabut_semua_sesi() {
        let (c, _h) = client().await;
        let first = register_and_login(&c, "budi@contoh.com", "author").await;
        let (_, second, _) = post_json(
            &c,
            "/identity/v1/auth/login",
            json!({"email": "budi@contoh.com", "password": "kata-sandi-aman-1"}),
        )
        .await;
        let second = &second["data"];

        // tanpa access token → 401 (refresh token saja tidak cukup untuk ?all=true)
        let res = c.post("/identity/v1/auth/logout?all=true").dispatch().await;
        assert_eq!(res.status(), Status::Unauthorized);
        let res = c
            .post("/identity/v1/auth/logout?all=true")
            .header(bearer(first["refresh_token"].as_str().unwrap()))
            .dispatch()
            .await;
        assert_eq!(res.status(), Status::Unauthorized);

        let res = c
            .post("/identity/v1/auth/logout?all=true")
            .header(bearer(first["access_token"].as_str().unwrap()))
            .dispatch()
            .await;
        assert_eq!(res.status(), Status::Ok);
        assert_eq!(res.headers().get_one("Cache-Control"), Some("no-store"));
        let body: Value = res.into_json().await.unwrap();
        assert_eq!(body["message"], "Logged Out From All Sessions");

        for t in [&first, second] {
            let (s, _, _) = post_json(
                &c,
                "/identity/v1/auth/refresh",
                json!({"refresh_token": t["refresh_token"]}),
            )
            .await;
            assert_eq!(s, Status::Unauthorized);
        }
    }

    #[rocket::async_test]
    async fn logout_biasa_tetap_jalan_dan_tidak_bentrok_dengan_logout_all() {
        let (c, _h) = client().await;
        let t = register_and_login(&c, "budi@contoh.com", "author").await;
        // dengan query lain / tanpa all=true tetap rute logout biasa (butuh body)
        let (s, _, _) = post_json(
            &c,
            "/identity/v1/auth/logout?all=false",
            json!({"refresh_token": t["refresh_token"]}),
        )
        .await;
        assert_eq!(s, Status::Ok);
        let (s, _, _) = post_json(
            &c,
            "/identity/v1/auth/refresh",
            json!({"refresh_token": t["refresh_token"]}),
        )
        .await;
        assert_eq!(s, Status::Unauthorized);
    }

    #[rocket::async_test]
    async fn rute_internal_tidak_ada_di_listener_publik() {
        let (c, _h) = client().await;
        for (method, path) in [
            ("GET", "/internal/v1/accounts/1"),
            ("POST", "/internal/v1/accounts/lookup"),
        ] {
            let res = match method {
                "GET" => c.get(path).dispatch().await,
                _ => {
                    c.post(path)
                        .header(ContentType::JSON)
                        .body(r#"{"ids":[1]}"#)
                        .dispatch()
                        .await
                }
            };
            assert_eq!(res.status(), Status::NotFound, "{path}");
        }
    }

    #[rocket::async_test]
    async fn login_beruntun_gagal_menjadi_429_dengan_retry_after() {
        let (c, _h) = client().await;
        let attempt = |ip: &'static str| {
            c.post("/identity/v1/auth/login")
                .header(ContentType::JSON)
                .header(Header::new("X-Forwarded-For", ip))
                .body(json!({"email": "x@contoh.com", "password": "salah"}).to_string())
                .dispatch()
        };
        for _ in 0..crate::service::throttle::MAX_PER_EMAIL_AND_IP {
            assert_eq!(
                attempt("1.1.1.1, 10.0.0.1").await.status(),
                Status::Unauthorized
            );
        }
        // entri pertama (kiriman klien) berbeda tidak membuka jatah baru
        let res = attempt("9.9.9.9, 10.0.0.1").await;
        assert_eq!(res.status(), Status::TooManyRequests);
        assert!(res.headers().get_one("Retry-After").is_some());
        assert_eq!(attempt("10.0.0.2").await.status(), Status::Unauthorized);
    }
}
