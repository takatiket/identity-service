# identity-service

Pemilik akun, kredensial, dan penerbitan token untuk Eventku (Rust + Rocket 0.5).
Service lain dan gateway hanya **memverifikasi** token lewat JWKS. Rencana lengkap:
[`../docs/IDENTITY_SERVICE_PLAN.md`](../docs/IDENTITY_SERVICE_PLAN.md).

## Status

Baru sebagian plan: Fase I-B, inti I-C, dan I-E1/E2 (mTLS internal). Yang sudah ada dan yang belum:

| Ada | Belum (fase plan) |
|---|---|
| register, login, refresh (rotasi + deteksi reuse), logout, `logout?all=true`, ganti password, `me`, JWKS, health-check | |
| Argon2id (semaphore + `spawn_blocking`), RS256 + `kid`, refresh opaque (hash di DB) | admin, ban, audit log (I-D) |
| akun + `account_roles` (multi-role, pilih `role` saat login) | klien Go untuk lookup internal + cache (I-E3) |
| listener internal mTLS (`:9082`, allowlist CN) + skrip sertifikat (I-E1/E2) | pembeli belum memakai identity; `authkit` belum verify-only |
| throttling login & ganti password, 429 + `Retry-After` (I-C7, di memori) | throttling lintas instance (Redis) |
| backoffice, order (rute penyelenggara) & gateway memverifikasi token identity | |
| Dockerfile multi-stage, distroless, non-root, healthcheck (I-B6) | compose / CI Rust (I-G3/G4) |

## Menjalankan

```
make jwt-keys                 # sekali; private key hanya untuk service ini
cp .env.example .env          # isi DATABASE_HOST/NAME/USERNAME/PASSWORD
make migrate
make run                      # :8082
```

`make test` tidak butuh Postgres (store in-memory). `make lint` = `fmt --check` + `clippy -D warnings`.

## API (prefix `/identity/v1`)

Bentuk respons sama dengan service Go: `{"message","status","data"?}`; `data` login/refresh sama dengan
`AuthResponse` backoffice (`token_type, access_token, refresh_token, expires_in, role`).

| Method | Path | Catatan |
|---|---|---|
| POST | `/auth/register` | `{name,email,password,role?}`; `role` = `customer` (default) atau `author`; `admin` → 400. Password 10–128 karakter |
| POST | `/auth/login` | `{email,password,role?}`; `role` wajib bila akun punya >1 role. Salah kredensial → 401 generik; `BANNED` → 403 |
| POST | `/auth/refresh` | `{refresh_token}`; token dirotasi, memakai ulang token lama mencabut seluruh sesi |
| POST | `/auth/logout` | `{refresh_token}`; mencabut sesi (family) pemilik token itu; idempoten, token asing tetap 200 |
| POST | `/auth/logout?all=true` | `Authorization: Bearer <access>`, tanpa body; mencabut **semua** sesi akun di semua perangkat |
| PUT | `/auth/password` | Bearer access; `{old_password,new_password}`. Password lama salah → 400. Mencabut **semua** sesi lalu mengembalikan pasangan token baru untuk pemanggil (bentuk sama dengan login) |
| GET | `/auth/me` | `Authorization: Bearer <access>` |
| GET | `/.well-known/jwks.json` | di root (bukan di bawah prefix); jangan didaftarkan di gateway publik |
| GET | `/health-check` | di root; memeriksa koneksi DB |

Access token: RS256, header `kid`, klaim `iss=identity-service, sub, uid, role, typ=access, iat, exp, jti`.

### Logout: apa yang sebenarnya terjadi

Access token adalah JWT stateless yang diverifikasi gateway/service tanpa menghubungi identity, jadi
**logout tidak bisa membatalkannya**; ia tetap berlaku sampai `exp` (default 15 menit). Yang dicabut
adalah refresh token di server: setelah logout / ganti password / `logout?all=true`, sesi itu tidak bisa
diperpanjang. Klien wajib membuang kedua token. Bila 15 menit itu tidak bisa diterima (mis. ban instan),
opsinya denylist `uid` di Redis yang dicek gateway/authkit (risiko #7 di plan), belum dibuat.

## API internal (mTLS, `:9082`, `/internal/v1`)

Hanya hidup bila `INTERNAL_TLS_*` diset; instance Rocket terpisah, jadi rute ini **tidak ada** di `:8082`
(dan sebaliknya). Dua lapis penjagaan: handshake menolak klien tanpa sertifikat dari CA internal, lalu
CN sertifikat harus ada di `INTERNAL_ALLOWED_CALLERS` (selain itu 403). Tidak ada endpoint yang
mengembalikan hash password.

| Method | Path | Catatan |
|---|---|---|
| GET | `/accounts/<id>` | `{id,name,email,status,roles}`; 404 bila tidak ada. `status` apa pun dikembalikan (termasuk `BANNED`); pemanggil yang memutuskan |
| POST | `/accounts/lookup` | `{ids:[...]}` maks 100 (lebih → 400); id tak dikenal diabaikan, hasil urut id |

```
scripts/gen-internal-certs.sh certs/internal backoffice-service order-service   # CA + server + klien (EC P-256)
curl --cacert certs/internal/ca.pem --cert certs/internal/order-service.pem --key certs/internal/order-service.key \
     https://localhost:9082/internal/v1/accounts/1
```

Catatan operasional: sertifikat daun berlaku 90 hari (`DAYS`), belum ada rotasi otomatis; `ca.key`
sebaiknya disimpan offline setelah semua sertifikat terbit; CA ini hanya untuk lalu lintas internal.
Servernya tidak mengecek pencabutan (CRL/OCSP): mencabut akses sebuah caller = keluarkan CN-nya dari
`INTERNAL_ALLOWED_CALLERS` lalu restart.

## Docker

```
docker build -t eventku/identity-service .
docker run --rm --env-file .env eventku/identity-service migrate     # sekali per rilis
docker run -d --env-file .env -p 8082:8082 eventku/identity-service  # JANGAN publish 9082
```

Multi-stage (cargo-chef untuk cache dependensi) → `distroless/cc-debian12:nonroot`. Binary tidak
bergantung pada OpenSSL/libpq. `HEALTHCHECK` memanggil `identity-service healthcheck` (image tidak punya
curl/shell). Secret (`JWT_SIGNING_KEY_FILE`, `INTERNAL_TLS_*`, `DATABASE_PASSWORD_FILE`) di-mount sebagai file
atau Docker secrets, bukan di-bake ke image.

## Catatan desain yang menyimpang dari plan

- Email memakai `TEXT` + `CHECK (email = lower(email))` (service menormalisasi), bukan `CITEXT`, supaya
  migration tidak butuh hak membuat extension.
- Build ini belum membawa TLS client untuk Postgres (`sqlx` tanpa `tls-rustls`).
- `tests/fixtures/test-*.pem` adalah key **khusus uji**, jangan dipakai di luar test. Sertifikat uji mTLS
  dibuat saat test berjalan (`rcgen`), tidak disimpan.
- Ganti password mencabut semua sesi, termasuk milik pemanggil (access token tidak membawa id sesi),
  lalu menerbitkan sesi baru untuk pemanggil.
- Throttling: 5 gagal per (email, IP) dan 50 per email per 15 menit. IP diambil dari
  `X-Forwarded-For`, jadi port `:8082` hanya boleh dijangkau gateway. Hitungan ada di memori:
  hilang saat restart dan tidak dibagi antar-instance.
- `COMMON_PASSWORDS` hanya daftar kecil sebagai placeholder.
