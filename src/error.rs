use rocket::Request;
use rocket::http::Status;
use rocket::response::{self, Responder};
use rocket::serde::json::Json;
use serde::Serialize;

/// Satu-satunya tipe error yang keluar dari handler. Bentuk body-nya sama dengan
/// `BaseResponse` di service Go: `{"message": "...", "status": 401}`.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("{0}")]
    BadRequest(String),
    /// Sengaja generik: tidak membedakan email tak dikenal dan password salah.
    #[error("email atau password salah")]
    InvalidCredentials,
    #[error("{0}")]
    Unauthorized(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    /// Isi: detik sampai boleh mencoba lagi (header `Retry-After`).
    #[error("terlalu banyak percobaan, coba lagi nanti")]
    TooManyRequests(u64),
    /// Detail hanya masuk log; klien selalu menerima pesan generik.
    #[error("{0}")]
    Internal(String),
}

#[derive(Serialize)]
pub struct ErrorBody {
    pub message: String,
    pub status: u16,
}

impl AppError {
    pub fn status(&self) -> Status {
        match self {
            AppError::BadRequest(_) => Status::BadRequest,
            AppError::InvalidCredentials | AppError::Unauthorized(_) => Status::Unauthorized,
            AppError::Forbidden(_) => Status::Forbidden,
            AppError::NotFound(_) => Status::NotFound,
            AppError::Conflict(_) => Status::Conflict,
            AppError::TooManyRequests(_) => Status::TooManyRequests,
            AppError::Internal(_) => Status::InternalServerError,
        }
    }

    fn public_message(&self) -> String {
        match self {
            AppError::Internal(_) => "terjadi kesalahan pada server".to_string(),
            other => other.to_string(),
        }
    }
}

impl<'r> Responder<'r, 'static> for AppError {
    fn respond_to(self, req: &'r Request<'_>) -> response::Result<'static> {
        if let AppError::Internal(detail) = &self {
            tracing::error!(%detail, "internal error");
        }
        let status = self.status();
        let body = ErrorBody {
            message: self.public_message(),
            status: status.code,
        };
        let mut res = (status, Json(body)).respond_to(req)?;
        if let AppError::TooManyRequests(retry_after) = self {
            res.set_raw_header("Retry-After", retry_after.to_string());
        }
        Ok(res)
    }
}
