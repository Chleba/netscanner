//! Raw-socket ICMPv6 echo ("ping6").
//!
//! Linux-only: raw IPPROTO_ICMPV6 sockets; BSD/macOS drop these packets
//! (no checksum fixup on raw v6 sends).
//!
//! `surge_ping` 0.8 takes a plain `IpAddr` and sends to
//! `SocketAddr::new(host, 0)` — a link-local destination with scope id 0
//! fails `sendto` with `EINVAL` (verified in `examples/ipv6_ping.rs`), and
//! the crate exposes no way to set `IPV6_PKTINFO`. This module implements
//! ICMPv6 echo over a raw socket (`socket(AF_INET6, SOCK_RAW,
//! IPPROTO_ICMPV6)` — root, consistent with the app's requirement) with
//! `IPV6_PKTINFO` carrying `ipi6_ifindex` for interface scoping. Used for
//! link-local unicast targets and for multicast ping (ff02::1/ff02::2) in
//! neighbor-discovery mode.
//!
//! Note on the checksum: on Linux the kernel recomputes it for
//! IPPROTO_ICMPV6 raw sockets (RFC 3542 §3.1), but we still emit correct
//! bytes — datalink injection (Phase 2 ND) cannot rely on the kernel.

use std::io::ErrorKind;
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

use rand::random;

/// ICMPv6 message types we deal with (RFC 4443).
pub const ECHO_REQUEST: u8 = 128;
pub const ECHO_REPLY: u8 = 129;

/// Multicast groups pinged in neighbor-discovery mode: all nodes (ff02::1)
/// and all routers (ff02::2).
pub const MULTICAST_TARGETS: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1),
    Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2),
];

/// ICMPv6 checksum over the pseudo-header (RFC 4443 §5.2 / RFC 8200 §8.1).
/// The checksum field of `icmp_packet` must already be zeroed.
pub fn icmpv6_checksum(source: Ipv6Addr, destination: Ipv6Addr, icmp_packet: &[u8]) -> u16 {
    fn add_words(mut sum: u32, bytes: &[u8]) -> u32 {
        for chunk in bytes.chunks(2) {
            match chunk {
                [hi, lo] => sum += u16::from_be_bytes([*hi, *lo]) as u32,
                [hi] => sum += (*hi as u32) << 8, // odd tail byte (big-endian)
                _ => {}
            }
        }
        sum
    }

    let mut sum = 0u32;
    sum = add_words(sum, &source.octets());
    sum = add_words(sum, &destination.octets());
    // 4-byte upper-layer packet length (upper 32 bits zero for our sizes)
    sum += (icmp_packet.len() as u32) & 0xffff;
    // 4-byte next-header field: IPPROTO_ICMPV6 (58) followed by three zero bytes
    sum += libc::IPPROTO_ICMPV6 as u32;
    sum = add_words(sum, icmp_packet);

    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build a full ICMPv6 echo request packet (type 128) with a correct
/// pseudo-header checksum.
pub fn build_echo_request(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    ident: u16,
    seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut packet = vec![0u8; 8 + payload.len()];
    packet[0] = ECHO_REQUEST;
    packet[1] = 0; // code
    packet[4..6].copy_from_slice(&ident.to_be_bytes());
    packet[6..8].copy_from_slice(&seq.to_be_bytes());
    packet[8..].copy_from_slice(payload);

    let checksum = icmpv6_checksum(source, destination, &packet);
    packet[2..4].copy_from_slice(&checksum.to_be_bytes());
    packet
}

/// Parse an ICMPv6 echo reply. Returns `(identifier, sequence)` when `buf`
/// is a well-formed Echo Reply (type 129, code 0 per RFC 4443 §4.2),
/// `None` otherwise.
pub fn parse_echo_reply(buf: &[u8]) -> Option<(u16, u16)> {
    if buf.len() < 8 || buf[0] != ECHO_REPLY || buf[1] != 0 {
        return None;
    }
    let ident = u16::from_be_bytes([buf[4], buf[5]]);
    let seq = u16::from_be_bytes([buf[6], buf[7]]);
    Some((ident, seq))
}

/// Raw ICMPv6 socket (AF_INET6, SOCK_RAW, IPPROTO_ICMPV6).
pub struct Icmpv6Socket {
    fd: i32,
}

impl Icmpv6Socket {
    /// Setup-level failures (EPERM without root/CAP_NET_RAW, EMFILE, ...)
    /// surface as `Err` with the OS error kind preserved so callers can
    /// distinguish "no privileges" from "no reply".
    pub fn new() -> std::io::Result<Self> {
        let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_RAW, libc::IPPROTO_ICMPV6) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { fd })
    }

    /// Scope all sends on this socket to the interface with the given index
    /// (IPV6_PKTINFO with ipi6_ifindex, plus IPV6_MULTICAST_IF for the
    /// multicast groups). Required for link-local destinations.
    pub fn scope_to_interface(&self, ifindex: u32) -> std::io::Result<()> {
        let pktinfo = libc::in6_pktinfo {
            ipi6_addr: libc::in6_addr { s6_addr: [0u8; 16] }, // let the kernel pick the source
            ipi6_ifindex: ifindex,
        };
        let rc = unsafe {
            libc::setsockopt(
                self.fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_PKTINFO,
                &pktinfo as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::in6_pktinfo>() as u32,
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let rc = unsafe {
            libc::setsockopt(
                self.fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_MULTICAST_IF,
                &ifindex as *const u32 as *const libc::c_void,
                std::mem::size_of::<u32>() as u32,
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Send an echo request to `destination` (scoped by the pktinfo set
    /// earlier). The kernel recomputes the checksum on raw sockets; we
    /// compute it anyway so the bytes are also valid for datalink injection.
    pub fn send_echo_request(
        &self,
        destination: Ipv6Addr,
        ident: u16,
        seq: u16,
        payload: &[u8],
    ) -> std::io::Result<()> {
        // The pseudo-header source is unspecified — the kernel picks the real
        // source address (and fixes the checksum) when ipi6_addr is "::".
        let packet = build_echo_request(Ipv6Addr::UNSPECIFIED, destination, ident, seq, payload);
        let dest = sockaddr_in6(destination);
        let rc = unsafe {
            libc::sendto(
                self.fd,
                packet.as_ptr() as *const libc::c_void,
                packet.len(),
                0,
                &dest as *const libc::sockaddr_in6 as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in6>() as u32,
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Receive packets until `deadline`, returning the source address of the
    /// first Echo Reply matching `ident`/`seq`. When `expected_source` is
    /// `Some`, only replies from exactly that address count — a unicast ping
    /// must be answered by the pinged host itself. Other ICMPv6 traffic is
    /// skipped (every raw socket receives a copy of all ICMPv6 packets).
    pub fn recv_echo_reply(
        &self,
        deadline: Instant,
        ident: u16,
        seq: u16,
        expected_source: Option<Ipv6Addr>,
    ) -> Option<Ipv6Addr> {
        self.recv_matching(deadline, ident, &[seq], expected_source)
            .map(|(_, source)| source)
    }

    /// Receive packets until `deadline`, returning the sequence and source
    /// address of the first Echo Reply with the given identifier and any of
    /// the requested sequence numbers. When `expected_source` is `Some`,
    /// replies from other addresses are ignored.
    pub fn recv_matching(
        &self,
        deadline: Instant,
        ident: u16,
        seqs: &[u16],
        expected_source: Option<Ipv6Addr>,
    ) -> Option<(u16, Ipv6Addr)> {
        let mut buf = [0u8; 1500];
        loop {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let remaining = deadline - now;
            let mut pfd = libc::pollfd {
                fd: self.fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe {
                libc::poll(
                    &mut pfd as *mut libc::pollfd,
                    1,
                    remaining.as_millis().min(i32::MAX as u128) as i32,
                )
            };
            if rc < 0 {
                // poll can be interrupted by a signal (EINTR) — retry until the
                // deadline instead of treating it as a timeout; any other negative
                // return is a real poll error, handled like a timeout (no reply)
                if std::io::Error::last_os_error().kind() != ErrorKind::Interrupted {
                    return None;
                }
                continue;
            }
            if rc == 0 {
                return None; // timeout
            }

            let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            let mut addr_len = std::mem::size_of::<libc::sockaddr_in6>() as u32;
            let n = unsafe {
                libc::recvfrom(
                    self.fd,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                    &mut addr as *mut libc::sockaddr_in6 as *mut libc::sockaddr,
                    &mut addr_len,
                )
            };
            if n <= 0 {
                continue;
            }
            if let Some((reply_ident, reply_seq)) = parse_echo_reply(&buf[..n as usize])
                && reply_ident == ident
                && seqs.contains(&reply_seq)
            {
                let source = ipv6_from_sockaddr(&addr);
                if expected_source.is_none_or(|expected| source == expected) {
                    return Some((reply_seq, source));
                }
            }
        }
    }
}

impl Drop for Icmpv6Socket {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

fn sockaddr_in6(addr: Ipv6Addr) -> libc::sockaddr_in6 {
    libc::sockaddr_in6 {
        sin6_family: libc::AF_INET6 as u16,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr {
            s6_addr: addr.octets(),
        },
        sin6_scope_id: 0, // scoping is done via IPV6_PKTINFO, not the zone
    }
}

fn ipv6_from_sockaddr(sa: &libc::sockaddr_in6) -> Ipv6Addr {
    Ipv6Addr::from(sa.sin6_addr.s6_addr)
}

/// Single scoped unicast ICMPv6 echo ping. Blocking; `Ok(true)` when the
/// host answered before `timeout` elapsed, `Ok(false)` on a genuine
/// timeout / no reply, `Err` on setup failures (e.g. `Err` with kind
/// [`std::io::ErrorKind::PermissionDenied`] when the raw ICMPv6 socket
/// cannot be created without root/CAP_NET_RAW — never report a host dead
/// because of one of those).
pub fn ping6(
    interface_index: u32,
    destination: Ipv6Addr,
    timeout: Duration,
) -> std::io::Result<bool> {
    let socket = Icmpv6Socket::new()?;
    socket.scope_to_interface(interface_index)?;
    let ident: u16 = random();
    let deadline = Instant::now() + timeout;
    socket.send_echo_request(destination, ident, 1, &[0; 56])?;
    Ok(socket
        .recv_echo_reply(deadline, ident, 1, Some(destination))
        .is_some())
}

/// ICMPv6 multicast echo ping to ff02::1 (all nodes) and ff02::2 (all
/// routers), scoped to `interface_index`. Collects the (distinct) source
/// addresses of matching echo replies until `window` elapses. Blocking —
/// call from a blocking thread. This is the neighbor-discovery seed for
/// large prefixes; ND/NA capture (Phase 2) refines it.
///
/// `Err` on socket/setup failures (e.g. PermissionDenied without
/// root/CAP_NET_RAW); `Ok` carries whatever the collection window caught —
/// per-group send failures stay tolerated inside the window.
pub fn multicast_echo(interface_index: u32, window: Duration) -> std::io::Result<Vec<Ipv6Addr>> {
    let socket = Icmpv6Socket::new()?;
    socket.scope_to_interface(interface_index)?;

    let ident: u16 = random();
    let deadline = Instant::now() + window;
    for (i, group) in MULTICAST_TARGETS.iter().enumerate() {
        // separate sequence per group so replies are attributable
        if socket
            .send_echo_request(*group, ident, i as u16 + 1, &[0; 56])
            .is_err()
        {
            continue;
        }
    }

    let mut found = Vec::new();
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        match socket.recv_matching(deadline, ident, &[1, 2], None) {
            Some((_seq, source)) => {
                if !found.contains(&source) {
                    found.push(source);
                }
            }
            None => break,
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn checksum_known_answer() {
        // Independently computed fixture (RFC 4443 §5.2 pseudo-header):
        // echo request fe80::1 -> ff02::1, ident 0x1234, seq 1, payload 01..08
        let source: Ipv6Addr = "fe80::1".parse().unwrap();
        let destination: Ipv6Addr = "ff02::1".parse().unwrap();
        let payload = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let packet = build_echo_request(source, destination, 0x1234, 1, &payload);
        assert_eq!(packet, hex_str_to_bytes("80005fe6123400010102030405060708"));
    }

    #[test]
    fn echo_reply_parsing_fixture() {
        // echo reply, ident 0xabcd, seq 2, payload "PAYLOAD!"
        let buf = hex_str_to_bytes("81009156abcd00025041594c4f414421");
        assert_eq!(parse_echo_reply(&buf), Some((0xabcd, 2)));

        // echo requests are not replies
        let request = hex_str_to_bytes("80005fe6123400010102030405060708");
        assert_eq!(parse_echo_reply(&request), None);
        // too short
        assert_eq!(parse_echo_reply(&[129, 0, 0, 0, 0xab, 0xcd]), None);
        // different ident
        assert_eq!(parse_echo_reply(&buf), Some((0xabcd, 2)));
        let other = hex_str_to_bytes("81009156ffff00025041594c4f414421");
        assert_eq!(parse_echo_reply(&other), Some((0xffff, 2)));
        // non-zero code field is not a valid Echo Reply (RFC 4443 §4.2)
        let bad_code = hex_str_to_bytes("81019156abcd00025041594c4f414421");
        assert_eq!(parse_echo_reply(&bad_code), None);
    }

    fn hex_str_to_bytes(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Live test against the host's own link-local address on eno1 — needs a
    /// real interface and root/CAP_NET_RAW (raw ICMPv6 socket). Run with:
    ///   cargo test --bin netscanner live_ping6_link_local_eno1 -- --ignored
    #[test]
    #[ignore]
    fn live_ping6_link_local_eno1() {
        let interfaces = pnet::datalink::interfaces();
        let intf = interfaces
            .iter()
            .find(|i| i.name == "eno1")
            .expect("eno1 exists");
        let ll = intf
            .ips
            .iter()
            .filter_map(|net| match net.ip() {
                IpAddr::V6(v6) if v6.is_unicast_link_local() => Some(v6),
                _ => None,
            })
            .next()
            .expect("eno1 has a link-local address");
        match ping6(intf.index, ll, Duration::from_secs(2)) {
            // graceful skip when unprivileged — the raw ICMPv6 socket needs
            // root/CAP_NET_RAW (same pattern as the ndp live test)
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                eprintln!("raw ICMPv6 socket requires root privileges (run with sudo) — skipping");
            }
            Ok(replied) => assert!(replied, "no reply from {ll}"),
            Err(e) => panic!("ping6 setup failed: {e}"),
        }
    }
}
