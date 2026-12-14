-- Email disimpan sudah dinormalisasi (lowercase) oleh service; CHECK menjaga agar
-- jalur lain (psql, skrip) tidak bisa menyisipkan duplikat beda huruf besar/kecil.
CREATE TABLE accounts (
    id                BIGSERIAL PRIMARY KEY,
    email             TEXT        NOT NULL UNIQUE CHECK (email = lower(email)),
    name              TEXT        NOT NULL,
    password_hash     TEXT        NOT NULL,
    status            TEXT        NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'BANNED', 'PENDING')),
    email_verified_at TIMESTAMPTZ NULL,
    last_login_at     TIMESTAMPTZ NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
