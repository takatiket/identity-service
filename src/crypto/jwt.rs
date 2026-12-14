use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
};
use rsa::RsaPrivateKey;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

/// Satu penerbit untuk seluruh sistem (verifikator mengecek klaim `iss` ini).
pub const ISSUER: &str = "identity-service";
pub const TYPE_ACCESS: &str = "access";

/// Batas bawah RSA untuk RS256 (RFC 7518 §3.3).
const MIN_KEY_BITS: usize = 2048;

/// Nama klaim `uid` dan `role` dipertahankan agar template gateway
/// (`roles_key: role`, `propagate_claims uid→x-user-id`) dan middleware Go
/// tidak berubah.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Claims {
    pub iss: String,
    pub sub: String,
    pub uid: i64,
    pub role: String,
    pub typ: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("signing key bukan RSA PEM yang valid (PKCS#8 / PKCS#1): {0}")]
    Parse(String),
    #[error("signing key RSA {bits} bit, minimal {MIN_KEY_BITS}")]
    TooWeak { bits: usize },
    #[error("signing key tidak bisa dipakai: {0}")]
    Unusable(String),
}

#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error("token tidak valid")]
    Invalid,
    #[error("gagal menandatangani token: {0}")]
    Sign(String),
}

/// Pemegang private key penandatangan + public key untuk JWKS dan verifikasi.
pub struct Keys {
    encoding: EncodingKey,
    decoding: DecodingKey,
    kid: String,
    n: String,
    e: String,
}

impl Keys {
    pub fn from_pem(pem: &str, kid: impl Into<String>) -> Result<Self, KeyError> {
        let key = RsaPrivateKey::from_pkcs8_pem(pem)
            .or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem))
            .map_err(|e| KeyError::Parse(e.to_string()))?;

        let bits = key.size() * 8;
        if bits < MIN_KEY_BITS {
            return Err(KeyError::TooWeak { bits });
        }

        let n = URL_SAFE_NO_PAD.encode(key.n().to_bytes_be());
        let e = URL_SAFE_NO_PAD.encode(key.e().to_bytes_be());

        Ok(Keys {
            encoding: EncodingKey::from_rsa_pem(pem.as_bytes())
                .map_err(|e| KeyError::Unusable(e.to_string()))?,
            decoding: DecodingKey::from_rsa_components(&n, &e)
                .map_err(|e| KeyError::Unusable(e.to_string()))?,
            kid: kid.into(),
            n,
            e,
        })
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Access token RS256 dengan header `kid` (KrakenD mencocokkan key lewat kid).
    pub fn sign_access(
        &self,
        uid: i64,
        role: &str,
        now: i64,
        ttl_secs: i64,
    ) -> Result<String, TokenError> {
        let claims = Claims {
            iss: ISSUER.to_string(),
            sub: uid.to_string(),
            uid,
            role: role.to_string(),
            typ: TYPE_ACCESS.to_string(),
            iat: now,
            exp: now + ttl_secs,
            jti: Uuid::new_v4().to_string(),
        };
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(self.kid.clone());
        encode(&header, &claims, &self.encoding).map_err(|e| TokenError::Sign(e.to_string()))
    }

    /// Hanya menerima RS256 dengan `kid` kita, `iss` yang benar, `exp` yang belum
    /// lewat, dan `typ=access`. HS256 / `alg=none` / key confusion ditolak.
    pub fn verify_access(&self, token: &str) -> Result<Claims, TokenError> {
        let header = decode_header(token).map_err(|_| TokenError::Invalid)?;
        if header.alg != Algorithm::RS256 || header.kid.as_deref() != Some(self.kid.as_str()) {
            return Err(TokenError::Invalid);
        }

        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[ISSUER]);
        validation.set_required_spec_claims(&["exp", "iss", "sub"]);
        validation.leeway = 0;

        let data = decode::<Claims>(token, &self.decoding, &validation)
            .map_err(|_| TokenError::Invalid)?;
        let claims = data.claims;
        if claims.typ != TYPE_ACCESS || claims.uid <= 0 || claims.role.is_empty() {
            return Err(TokenError::Invalid);
        }
        Ok(claims)
    }

    pub fn jwks(&self) -> serde_json::Value {
        json!({
            "keys": [{
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": self.kid,
                "n": self.n,
                "e": self.e,
            }]
        })
    }
}

#[cfg(test)]
pub mod testing {
    use super::*;

    pub const PRIVATE_PEM: &str = include_str!("../../tests/fixtures/test-private.pem");
    pub const PUBLIC_PEM: &str = include_str!("../../tests/fixtures/test-public.pem");

    pub fn keys() -> Keys {
        Keys::from_pem(PRIVATE_PEM, "eventku").unwrap()
    }

    pub fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    fn claims(typ: &str, iss: &str, exp_offset: i64) -> Claims {
        Claims {
            iss: iss.to_string(),
            sub: "7".to_string(),
            uid: 7,
            role: "author".to_string(),
            typ: typ.to_string(),
            iat: now(),
            exp: now() + exp_offset,
            jti: "j".to_string(),
        }
    }

    fn sign_rs256(claims: &Claims, kid: Option<&str>) -> String {
        let mut h = Header::new(Algorithm::RS256);
        h.kid = kid.map(str::to_string);
        encode(
            &h,
            claims,
            &EncodingKey::from_rsa_pem(PRIVATE_PEM.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn token_valid_diverifikasi_dan_membawa_klaim_gateway() {
        let k = keys();
        let tok = k.sign_access(42, "author", now(), 900).unwrap();
        let c = k.verify_access(&tok).unwrap();
        assert_eq!(
            (c.uid, c.role.as_str(), c.typ.as_str(), c.iss.as_str()),
            (42, "author", "access", ISSUER)
        );
        assert_eq!(c.sub, "42");
        assert_eq!(c.exp - c.iat, 900);

        let header = decode_header(&tok).unwrap();
        assert_eq!(header.alg, Algorithm::RS256);
        assert_eq!(header.kid.as_deref(), Some("eventku"));
    }

    #[test]
    fn token_kedaluwarsa_ditolak() {
        let k = keys();
        let tok = k.sign_access(1, "customer", now() - 3600, 900).unwrap();
        assert!(k.verify_access(&tok).is_err());
    }

    #[test]
    fn refresh_atau_typ_lain_tidak_bisa_dipakai_sebagai_access() {
        let k = keys();
        assert!(
            k.verify_access(&sign_rs256(
                &claims("refresh", ISSUER, 600),
                Some("eventku")
            ))
            .is_err()
        );
    }

    #[test]
    fn issuer_salah_ditolak() {
        let k = keys();
        assert!(
            k.verify_access(&sign_rs256(
                &claims("access", "backoffice-service", 600),
                Some("eventku")
            ))
            .is_err()
        );
    }

    #[test]
    fn kid_salah_atau_kosong_ditolak() {
        let k = keys();
        assert!(
            k.verify_access(&sign_rs256(&claims("access", ISSUER, 600), Some("lain")))
                .is_err()
        );
        assert!(
            k.verify_access(&sign_rs256(&claims("access", ISSUER, 600), None))
                .is_err()
        );
    }

    #[test]
    fn uid_nol_atau_role_kosong_ditolak() {
        let k = keys();
        let mut c = claims("access", ISSUER, 600);
        c.uid = 0;
        assert!(k.verify_access(&sign_rs256(&c, Some("eventku"))).is_err());
        let mut c = claims("access", ISSUER, 600);
        c.role.clear();
        assert!(k.verify_access(&sign_rs256(&c, Some("eventku"))).is_err());
    }

    #[test]
    fn key_confusion_hs256_dengan_public_key_sebagai_secret_ditolak() {
        let k = keys();
        let mut h = Header::new(Algorithm::HS256);
        h.kid = Some("eventku".into());
        let forged = encode(
            &h,
            &claims("access", ISSUER, 600),
            &EncodingKey::from_secret(PUBLIC_PEM.as_bytes()),
        )
        .unwrap();
        assert!(k.verify_access(&forged).is_err());
    }

    #[test]
    fn alg_none_ditolak() {
        let k = keys();
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT","kid":"eventku"}"#);
        let payload =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims("access", ISSUER, 600)).unwrap());
        assert!(k.verify_access(&format!("{header}.{payload}.")).is_err());
    }

    #[test]
    fn tanda_tangan_diubah_ditolak() {
        let k = keys();
        let tok = k.sign_access(1, "admin", now(), 900).unwrap();
        let mut parts: Vec<String> = tok.split('.').map(str::to_string).collect();
        let forged = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&Claims {
                role: "admin".into(),
                uid: 999,
                ..claims("access", ISSUER, 600)
            })
            .unwrap(),
        );
        parts[1] = forged;
        assert!(k.verify_access(&parts.join(".")).is_err());
        assert!(k.verify_access("sampah").is_err());
        assert!(k.verify_access("").is_err());
    }

    #[test]
    fn jwks_memuat_kid_alg_dan_modulus() {
        let k = keys();
        let jwks = k.jwks();
        let key = &jwks["keys"][0];
        assert_eq!(key["kty"], "RSA");
        assert_eq!(key["alg"], "RS256");
        assert_eq!(key["use"], "sig");
        assert_eq!(key["kid"], "eventku");
        assert_eq!(key["e"], "AQAB"); // eksponen 65537
        assert!(key["n"].as_str().unwrap().len() >= 340); // 2048 bit ≈ 342 char base64url
        assert!(
            key.get("d").is_none(),
            "JWKS tidak boleh memuat komponen privat"
        );
    }

    #[test]
    fn key_di_bawah_2048_bit_ditolak() {
        use rsa::pkcs8::{EncodePrivateKey, LineEnding};
        let weak = RsaPrivateKey::new(&mut rand::rngs::OsRng, 1024).unwrap();
        let pem = weak.to_pkcs8_pem(LineEnding::LF).unwrap();
        assert!(matches!(
            Keys::from_pem(&pem, "x"),
            Err(KeyError::TooWeak { bits: 1024 })
        ));
    }

    #[test]
    fn bukan_pem_ditolak() {
        assert!(matches!(
            Keys::from_pem("bukan pem", "x"),
            Err(KeyError::Parse(_))
        ));
    }
}
