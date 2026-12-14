//! Probe untuk `HEALTHCHECK` Docker. Image runtime distroless tidak punya `curl`
//! atau shell, jadi binary ini memeriksa dirinya sendiri: `identity-service healthcheck`.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// `true` hanya bila `/health-check` menjawab 200 dalam batas waktu.
pub async fn probe(addr: SocketAddr) -> bool {
    timeout(PROBE_TIMEOUT, async {
        let mut stream = TcpStream::connect(addr).await.ok()?;
        stream
            .write_all(
                b"GET /health-check HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .ok()?;
        let mut head = [0u8; 12];
        stream.read_exact(&mut head).await.ok()?;
        // "HTTP/1.x 200"
        Some(head.starts_with(b"HTTP/1.") && &head[8..12] == b" 200")
    })
    .await
    .ok()
    .flatten()
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn serve_once(response: &'static [u8]) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        rocket::tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 256];
            let _ = sock.read(&mut buf).await;
            sock.write_all(response).await.unwrap();
        });
        addr
    }

    #[rocket::async_test]
    async fn sehat_bila_200() {
        let addr = serve_once(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await;
        assert!(probe(addr).await);
    }

    #[rocket::async_test]
    async fn tidak_sehat_bila_bukan_200() {
        let addr = serve_once(b"HTTP/1.1 500 Internal Server Error\r\n\r\n").await;
        assert!(!probe(addr).await);
    }

    #[rocket::async_test]
    async fn tidak_sehat_bila_port_tertutup() {
        let addr = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        assert!(!probe(addr).await);
    }
}
