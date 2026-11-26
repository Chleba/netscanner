//! Headless TCP port scanning.
//!
//! Ported from `src/components/ports.rs` (TUI-only) so both the TUI and the
//! CLI share the same scan logic.

use std::net::{IpAddr, SocketAddr, SocketAddrV6};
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
    scan_tcp_ports_scoped(ip, None, ports, concurrency, timeout, on_open).await
}

/// TCP connect-scan like `scan_tcp_ports`, but with an IPv6 `scope_id`
/// (an interface index) attached to IPv6 targets so link-local addresses
/// (fe80::/10) become connectable. The scope is ignored for IPv4 targets.
pub async fn scan_tcp_ports_scoped(
    ip: IpAddr,
    scope_id: Option<u32>,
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
                let soc_addr = socket_addr(ip, port, scope_id);
                // -- count a port as open only when the connect actually succeeds:
                // Ok(Ok(_)) — the outer Ok means no timeout, the inner Ok means the
                // TCP connection was established (refused/closed ports are filtered out).
                if let Ok(Ok(_)) =
                    tokio::time::timeout(timeout, TcpStream::connect(&soc_addr)).await
                {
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

/// Target socket address for one port. IPv6 targets carry the interface
/// index as `scope_id` when one is given (needed for link-local scope);
/// IPv4 and scope-less targets keep a plain `SocketAddr`.
fn socket_addr(ip: IpAddr, port: u16, scope_id: Option<u32>) -> SocketAddr {
    match (ip, scope_id) {
        (IpAddr::V6(v6), Some(scope)) => SocketAddr::V6(SocketAddrV6::new(v6, port, 0, scope)),
        _ => SocketAddr::new(ip, port),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bind an ephemeral listener and return it with its port (bind port 0,
    /// read back the assigned port).
    fn ephemeral_listener(host: &str) -> (std::net::TcpListener, u16) {
        let listener = std::net::TcpListener::bind((host, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    }

    /// A port that is currently closed: bind an ephemeral port, read its
    /// number and drop the listener again.
    fn closed_port(host: &str) -> u16 {
        let (_, port) = ephemeral_listener(host);
        port
    }

    #[tokio::test]
    async fn finds_open_and_skips_closed_ports_on_ipv4_loopback() {
        let (listener, open_port) = ephemeral_listener("127.0.0.1");
        let closed = closed_port("127.0.0.1");

        // the unscoped entry point delegates with no scope id
        let found = scan_tcp_ports(
            "127.0.0.1".parse().unwrap(),
            &[open_port, closed],
            8,
            Duration::from_millis(500),
            None,
        )
        .await;
        assert_eq!(found, vec![open_port]);

        // same via the scoped entry point with an explicit None scope
        let found = scan_tcp_ports_scoped(
            "127.0.0.1".parse().unwrap(),
            None,
            &[open_port, closed],
            8,
            Duration::from_millis(500),
            None,
        )
        .await;
        assert_eq!(found, vec![open_port]);

        drop(listener);
    }

    #[tokio::test]
    async fn finds_open_and_skips_closed_ports_on_ipv6_loopback() {
        let (listener, open_port) = ephemeral_listener("::1");
        let closed = closed_port("::1");

        let found = scan_tcp_ports_scoped(
            "::1".parse().unwrap(),
            None,
            &[open_port, closed],
            8,
            Duration::from_millis(500),
            None,
        )
        .await;
        assert_eq!(found, vec![open_port]);

        drop(listener);
    }

    #[test]
    fn scoped_v6_socket_addr_carries_scope_id() {
        let v6: IpAddr = "fe80::1".parse().unwrap();
        match socket_addr(v6, 80, Some(2)) {
            SocketAddr::V6(sa) => {
                assert_eq!(*sa.ip(), "fe80::1".parse::<std::net::Ipv6Addr>().unwrap());
                assert_eq!(sa.port(), 80);
                assert_eq!(sa.scope_id(), 2);
            }
            SocketAddr::V4(_) => panic!("expected v6 socket addr"),
        }
        // without a scope the address stays plain
        assert_eq!(socket_addr(v6, 80, None), "[fe80::1]:80".parse().unwrap());
        // scope is ignored for v4
        let v4: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            socket_addr(v4, 80, Some(2)),
            "127.0.0.1:80".parse().unwrap()
        );
    }
}
