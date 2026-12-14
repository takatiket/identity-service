# syntax=docker/dockerfile:1

# ---- cache dependensi dengan cargo-chef: layer dependensi hanya dibangun ulang
# ---- bila Cargo.toml / Cargo.lock berubah, bukan tiap perubahan kode.
FROM lukemathwalker/cargo-chef:latest-rust-1-bookworm AS chef
WORKDIR /app

FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --locked --recipe-path recipe.json
COPY Cargo.toml Cargo.lock ./
COPY src ./src
# sqlx::migrate! menanam migration ke binary saat compile.
COPY migrations ./migrations
RUN cargo build --release --locked --bin identity-service

# ---- runtime: distroless (tanpa shell/paket manager), non-root.
FROM gcr.io/distroless/cc-debian12:nonroot AS runtime
COPY --from=builder /app/target/release/identity-service /identity-service

# Bind di semua antarmuka DALAM container. Jangan `publish` port 9082 ke host; listener
# internal hanya boleh dijangkau lewat jaringan docker `backend`, dan tetap dijaga mTLS.
ENV ROCKET_ADDRESS=0.0.0.0 \
    ROCKET_PORT=8082 \
    INTERNAL_ADDRESS=0.0.0.0
EXPOSE 8082 9082

# Image tanpa curl/shell: binary memeriksa dirinya sendiri.
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/identity-service", "healthcheck"]

USER nonroot:nonroot
ENTRYPOINT ["/identity-service"]
# Migrasi (sekali per rilis, bukan tiap start):
#   docker run --rm --env-file .env <image> migrate
