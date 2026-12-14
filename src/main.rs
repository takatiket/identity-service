use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use identity_service::config::Config;
use identity_service::crypto::jwt::Keys;
use identity_service::crypto::password::Passwords;
use identity_service::healthcheck;
use identity_service::http;
use identity_service::repo::postgres::PgStore;
use identity_service::service::AuthService;
use sqlx::postgres::PgPoolOptions;

const DEFAULT_PORT: u16 = 8082;

#[rocket::main]
async fn main() {
    // `healthcheck` jalan di container tanpa env DB/key, jadi diputuskan sebelum
    // memuat Config dan sebelum logging dinyalakan.
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        let port = std::env::var("ROCKET_PORT")
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(DEFAULT_PORT);
        let ok = healthcheck::probe(SocketAddr::from(([127, 0, 0, 1], port))).await;
        std::process::exit(if ok { 0 } else { 1 });
    }

    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    if let Err(e) = run().await {
        // Gagal start harus berisik dan exit != 0 (konfigurasi salah, DB mati, key lemah).
        eprintln!("identity-service gagal start: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    let config = Config::from_env()?;
    let keys = Arc::new(Keys::from_pem(&config.signing_key_pem, config.kid.clone())?);

    let pool = PgPoolOptions::new()
        .max_connections(config.database.max_connections)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(config.database.connect_options())
        .await?;

    // `identity-service migrate` menjalankan migration lalu keluar; start normal tidak memigrasi.
    if std::env::args().nth(1).as_deref() == Some("migrate") {
        sqlx::migrate!("./migrations").run(&pool).await?;
        tracing::info!("migration selesai");
        return Ok(());
    }

    let service = Arc::new(AuthService::new(
        Arc::new(PgStore::new(pool)),
        Passwords::production(config.argon2_max_parallel),
        keys.clone(),
        config.access_ttl,
        config.refresh_ttl,
    ));

    // Alamat bind tetap default Rocket (127.0.0.1) sampai `ROCKET_ADDRESS` diset deployment.
    let mut figment = rocket::Config::figment();
    if std::env::var_os("ROCKET_PORT").is_none() {
        figment = figment.merge(("port", DEFAULT_PORT));
    }
    let public = http::mount(rocket::custom(figment), service.clone(), keys.clone());

    tracing::info!(kid = keys.kid(), "identity-service siap");

    match &config.internal {
        None => {
            tracing::warn!(
                "listener internal nonaktif (INTERNAL_TLS_* tidak diset); \
                 service lain tidak bisa lookup akun"
            );
            public.launch().await?;
        }
        Some(internal) => {
            let internal_config = http::internal::rocket_config(internal)?;
            tracing::info!(
                port = internal.port,
                callers = ?internal.allowed_callers,
                "listener internal mTLS aktif"
            );
            let internal_rocket = http::internal::mount(
                rocket::custom(internal_config),
                service,
                internal.allowed_callers.clone(),
            );
            // Dua instance, satu proses. Bila salah satunya gagal, seluruh proses berhenti
            // (orkestrator akan merestart) dan sinyal TERM menghentikan keduanya.
            rocket::tokio::try_join!(public.launch(), internal_rocket.launch())?;
        }
    }
    Ok(())
}
