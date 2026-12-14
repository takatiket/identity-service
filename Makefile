.PHONY: run migrate test lint fmt jwt-keys

## run: jalankan service (butuh .env atau env var; lihat .env.example)
run:
	set -a; [ -f .env ] && . ./.env; set +a; cargo run

## migrate: jalankan migration ke database DATABASE_* lalu keluar
migrate:
	set -a; [ -f .env ] && . ./.env; set +a; cargo run -- migrate

## test: unit + HTTP test (store in-memory, tidak butuh Postgres)
test:
	cargo test

## lint: gerbang CI sesuai plan I-B1
lint:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings

fmt:
	cargo fmt

## jwt-keys: generate pasangan key RSA (RS256) ke keys/. Private key HANYA untuk identity-service.
jwt-keys:
	@test ! -e keys/jwt_private.pem || { echo "keys/jwt_private.pem sudah ada, hapus dulu kalau mau rotasi key"; exit 1; }
	@mkdir -p keys
	(umask 077 && openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out keys/jwt_private.pem)
	openssl pkey -in keys/jwt_private.pem -pubout -out keys/jwt_public.pem
