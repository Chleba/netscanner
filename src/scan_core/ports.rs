//! Headless TCP port scanning.
//!
//! Ported from `src/components/ports.rs` (TUI-only) so both the TUI and the
//! CLI share the same scan logic.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::stream::{self, StreamExt};
use tokio::net::TcpStream;

/// Default concurrency for TCP connect scans (same as the TUI).
pub const POOL_SIZE: usize = 64;

/// Default per-port connect timeout (same as the TUI).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);

/// TCP connect-scan the given ports on `ip`, returning the open ports
/// sorted ascending. Open ports are appended as they are found; pass a
/// channel via `on_open` if you need incremental results.
pub async fn scan_tcp_ports(
  ip: IpAddr,
  ports: &[u16],
  concurrency: usize,
  timeout: Duration,
  on_open: Option<tokio::sync::mpsc::UnboundedSender<u16>>,
) -> Vec<u16> {
  let open: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));

  stream::iter(ports.to_vec())
    .for_each_concurrent(concurrency, |port| {
      let open = open.clone();
      let on_open = on_open.clone();
      async move {
        let soc_addr = SocketAddr::new(ip, port);
        // -- count a port as open only when the connect actually succeeds:
        // Ok(Ok(_)) — the outer Ok means no timeout, the inner Ok means the
        // TCP connection was established (refused/closed ports are filtered out).
        if let Ok(Ok(_)) = tokio::time::timeout(timeout, TcpStream::connect(&soc_addr)).await {
          open.lock().unwrap().push(port);
          if let Some(tx) = on_open {
            let _ = tx.send(port);
          }
        }
      }
    })
    .await;

  let mut found = open.lock().unwrap().clone();
  found.sort_unstable();
  found
}
