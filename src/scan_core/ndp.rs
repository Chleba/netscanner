//! IPv6 Neighbor Discovery (ND) over datalink frames — MAC resolution for
//! the IPv6 scan flow.
//!
//! Linux-only; mirrors the v4 ARP machinery in `discovery.rs` (a datalink
//! listener capturing NS/NA + raw solicitation injection). The kernel does
//! **not** fix the ICMPv6 checksum on datalink-injected frames (unlike raw
//! IPPROTO_ICMPV6 sockets, see `ping6.rs`), so the pseudo-header checksum
//! (RFC 4443 §5.2 / RFC 8200 §8.1) is computed here by reusing
//! [`crate::scan_core::ping6::icmpv6_checksum`].
//!
//! pnet findings (0.35): there is **no** top-level `pnet::packet::ndp`
//! module and no `MutableNdpPacket` type — the NDP abstractions live in
//! the nested [`pnet::packet::icmpv6::ndp`] module (`NeighborSolicitPacket`,
//! `NeighborAdvertPacket`, `NdpOptionTypes`, ...). Those are used for the
//! header fields and for building the solicitation, but **not** for option
//! parsing: pnet's generated option iterator panics on option length bytes
//! >= 32 (u8 `len * 8` overflow in `ndp_option_payload_length`,
//! pnet_packet 0.35 `icmpv6.rs`), which hostile frames can easily trigger —
//! options are therefore parsed with a bounds-checked walker below. The
//! checksum comes from `ping6.rs` (pnet's `icmpv6::checksum` would work
//! too, but one shared implementation keeps the known-answer tests
//! consistent).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use color_eyre::eyre::{Result, eyre};
use pnet::datalink::{Channel, NetworkInterface};
use pnet::packet::Packet;
use pnet::packet::ethernet::{EtherTypes, EthernetPacket, MutableEthernetPacket};
use pnet::packet::icmpv6::{Icmpv6Code, Icmpv6Types, ndp};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv6::{Ipv6Packet, MutableIpv6Packet};
use pnet::util::MacAddr;

use crate::scan_core::ping6;

/// Solicited-node multicast address for `target` (RFC 4291 §2.7.1):
/// ff02:0:0:0:0:1:ffXX:XXXX — prefix ff02::1:ff00:0/104 plus the low 24
/// bits of the target address.
pub fn solicited_node_multicast(target: Ipv6Addr) -> Ipv6Addr {
    let octets = target.octets();
    Ipv6Addr::new(
        0xff02,
        0,
        0,
        0,
        0,
        0x1,
        0xff00 | u16::from(octets[13]),
        (u16::from(octets[14]) << 8) | u16::from(octets[15]),
    )
}

/// Multicast MAC for the solicited-node multicast address of `target`
/// (RFC 2464 §3): 33:33:ff:XX:XX:XX with the last 3 bytes of the target.
pub fn solicited_node_multicast_mac(target: Ipv6Addr) -> MacAddr {
    let octets = target.octets();
    MacAddr::new(0x33, 0x33, 0xff, octets[13], octets[14], octets[15])
}

/// Extract an (address, MAC) pair from the IPv6 layer of a captured frame
/// (i.e. the Ethernet payload). Neighbor Advertisements (type 136) yield
/// (target address, TLLA option); Neighbor Solicitations (type 135) yield
/// (IPv6 source address, SLLA option). Everything else (echo, TCP/UDP,
/// other ICMPv6 types, missing/malformed options) returns `None`.
pub fn parse_nd_ipv6(ipv6_payload: &[u8]) -> Option<(Ipv6Addr, MacAddr)> {
    let ipv6 = Ipv6Packet::new(ipv6_payload)?;
    if ipv6.get_next_header() != IpNextHeaderProtocols::Icmpv6 {
        return None;
    }
    let icmp = ipv6.payload();
    if icmp.is_empty() {
        return None;
    }

    if icmp[0] == Icmpv6Types::NeighborAdvert.0 {
        // the advertised address is the ICMPv6 target, its MAC the TLLA
        let na = ndp::NeighborAdvertPacket::new(icmp)?;
        let mac = ndp_option_mac(icmp.get(24..)?, ndp::NdpOptionTypes::TargetLLAddr.0)?;
        Some((na.get_target_addr(), mac))
    } else if icmp[0] == Icmpv6Types::NeighborSolicit.0 {
        // a solicitation carries no address of its own — the sender is the
        // IPv6 source, its MAC the SLLA
        let mac = ndp_option_mac(icmp.get(24..)?, ndp::NdpOptionTypes::SourceLLAddr.0)?;
        Some((ipv6.get_source(), mac))
    } else {
        None
    }
}

/// Extract an (address, MAC) pair from one captured datalink frame.
pub fn parse_nd_frame(frame: &[u8]) -> Option<(Ipv6Addr, MacAddr)> {
    let ethernet = EthernetPacket::new(frame)?;
    if ethernet.get_ethertype() != EtherTypes::Ipv6 {
        return None;
    }
    parse_nd_ipv6(ethernet.payload())
}

/// First 6-byte link-layer address of option type `want` in the NDP
/// options region (the bytes after a message's fixed 24-byte header).
/// Options are walked with full bounds checking — see the module docs for
/// why pnet's iterator is not used: zero-length options, truncated or
/// oversized options and trailing padding all simply end the walk.
fn ndp_option_mac(mut options: &[u8], want: u8) -> Option<MacAddr> {
    while options.len() >= 2 {
        let option_type = options[0];
        let length = options[1] as usize; // option size in 8-octet units
        if length == 0 {
            if option_type == 0 {
                // Pad1 (RFC 4861 §4.6): a single zero byte — skip it
                options = &options[1..];
                continue;
            }
            break; // malformed: length must be >= 1 for real options
        }
        let data_len = length * 8 - 2; // usize arithmetic: no overflow
        if data_len > options.len() - 2 {
            break; // truncated or oversized option — stop parsing
        }
        if option_type == want && data_len == 6 {
            return Some(MacAddr::new(
                options[2], options[3], options[4], options[5], options[6], options[7],
            ));
        }
        options = &options[2 + data_len..];
    }
    None
}

/// Build a full Neighbor Solicitation Ethernet frame for `target`, sourced
/// from `source_addr` (the interface's own address in the target's scope):
/// Ethernet (dst = solicited-node multicast MAC, RFC 2464), IPv6 header
/// (hop limit 255 — receivers MUST verify it, RFC 4861 §7.1.1) and the
/// ICMPv6 NS with a Source Link-Layer Address option. The checksum is
/// computed over the pseudo-header because the kernel does not fix it on
/// datalink-injected frames.
pub fn build_nd_solicitation(
    interface_mac: MacAddr,
    source_addr: Ipv6Addr,
    target: Ipv6Addr,
) -> Vec<u8> {
    const ETHERNET_HEADER_LEN: usize = 14;
    const IPV6_HEADER_LEN: usize = 40;
    const ICMPV6_LEN: usize = 24 + 8; // NS fixed part + SLLA option

    let mut buffer = vec![0u8; ETHERNET_HEADER_LEN + IPV6_HEADER_LEN + ICMPV6_LEN];
    let icmp_start = ETHERNET_HEADER_LEN + IPV6_HEADER_LEN;

    // -- ICMPv6 Neighbor Solicitation + SLLA option, built in its own
    // buffer: the checksum must be computed over the finished message, so
    // the packet wrapper is dropped before reading the bytes back
    let mut icmp_bytes = [0u8; ICMPV6_LEN];
    {
        let mut ns = ndp::MutableNeighborSolicitPacket::new(&mut icmp_bytes)
            .expect("fixed buffer sized for a 32-byte Neighbor Solicitation");
        ns.set_icmpv6_type(Icmpv6Types::NeighborSolicit);
        ns.set_icmpv6_code(Icmpv6Code(0));
        ns.set_reserved(0);
        ns.set_target_addr(target);
        // SLLA option: type 1, length 1 (units of 8 octets *including* the
        // 2 type/length bytes, RFC 4861 §4.6.1) + the 6-byte MAC — exactly
        // 8 bytes, so no padding is needed.
        ns.set_options(&[ndp::NdpOption {
            option_type: ndp::NdpOptionTypes::SourceLLAddr,
            length: 1,
            data: interface_mac.octets().to_vec(),
        }]);
    }
    // checksum field is zero here — compute over the pseudo-header and
    // patch the 2 bytes (the kernel does not fix datalink-injected frames)
    let checksum =
        ping6::icmpv6_checksum(source_addr, solicited_node_multicast(target), &icmp_bytes);
    icmp_bytes[2..4].copy_from_slice(&checksum.to_be_bytes());
    buffer[icmp_start..icmp_start + ICMPV6_LEN].copy_from_slice(&icmp_bytes);

    // -- IPv6 header
    {
        let mut ipv6 = MutableIpv6Packet::new(&mut buffer[ETHERNET_HEADER_LEN..icmp_start])
            .expect("buffer sized for a 40-byte IPv6 header");
        ipv6.set_version(6);
        ipv6.set_traffic_class(0);
        ipv6.set_flow_label(0);
        ipv6.set_payload_length(ICMPV6_LEN as u16);
        ipv6.set_next_header(IpNextHeaderProtocols::Icmpv6);
        ipv6.set_hop_limit(255);
        ipv6.set_source(source_addr);
        ipv6.set_destination(solicited_node_multicast(target));
    }

    // -- Ethernet header
    let mut ethernet = MutableEthernetPacket::new(&mut buffer[..ETHERNET_HEADER_LEN])
        .expect("buffer sized for a 14-byte Ethernet header");
    ethernet.set_destination(solicited_node_multicast_mac(target));
    ethernet.set_source(interface_mac);
    ethernet.set_ethertype(EtherTypes::Ipv6);

    buffer
}

/// Send a single Neighbor Solicitation for `target` on the given interface.
/// This is a blocking I/O operation — call it from a blocking thread.
pub fn send_nd_solicitation(
    active_interface: &NetworkInterface,
    target: Ipv6Addr,
    source_addr: Ipv6Addr,
) {
    let Some(interface_mac) = active_interface.mac else {
        return;
    };

    let (mut sender, _) = match pnet::datalink::channel(active_interface, Default::default()) {
        Ok(Channel::Ethernet(tx, rx)) => (tx, rx),
        Ok(_) => return,
        Err(_) => return,
    };

    let frame = build_nd_solicitation(interface_mac, source_addr, target);
    let _ = sender.send_to(&frame, None);
}

/// Send an NS for `target` now and retry at 1s, 2s and 3s — same schedule
/// as the v4 `send_arp_with_retries` — so slow devices still get resolved.
/// Must be called from a tokio context.
pub fn send_nd_with_retries(interface: &NetworkInterface, target: Ipv6Addr, source_addr: Ipv6Addr) {
    let intf = interface.clone();
    tokio::task::spawn_blocking(move || send_nd_solicitation(&intf, target, source_addr));

    for delay_secs in [1u64, 2, 3] {
        let intf = interface.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(delay_secs)).await;
            tokio::task::spawn_blocking(move || send_nd_solicitation(&intf, target, source_addr));
        });
    }
}

/// Pick the interface's own IPv6 address matching the scope of `target`
/// (link-local targets need a link-local source, everything else prefers
/// a global/ULA address). Returns `None` when the interface has no
/// address in the right scope — no solicitation can then be sent.
pub fn pick_source_v6(interface: &NetworkInterface, target: Ipv6Addr) -> Option<Ipv6Addr> {
    let want_link_local = target.is_unicast_link_local();
    interface
        .ips
        .iter()
        .filter_map(|net| match net.ip() {
            IpAddr::V6(v6) => Some(v6),
            IpAddr::V4(_) => None,
        })
        .find(|v6| v6.is_unicast_link_local() == want_link_local)
}

/// Background listener capturing NDP Neighbor Solicitations and Neighbor
/// Advertisements on an interface into a shared map (ip -> mac). Runs on
/// a blocking thread; stop it with [`Self::stop`]. Mirrors the v4
/// `ArpListener` in `discovery.rs`.
pub struct NdpListener {
    interface_name: String,
    stop_flag: Arc<AtomicBool>,
    map: Arc<Mutex<BTreeMap<Ipv6Addr, MacAddr>>>,
    handle: tokio::task::JoinHandle<()>,
}

impl NdpListener {
    pub fn start(interface: &NetworkInterface) -> Result<Self> {
        let config = pnet::datalink::Config {
            read_timeout: Some(Duration::from_millis(200)),
            ..Default::default()
        };
        let (tx, mut rx) = match pnet::datalink::channel(interface, config) {
            Ok(Channel::Ethernet(tx, rx)) => (tx, rx),
            Ok(_) => return Err(eyre!("Unknown or unsupported datalink channel type")),
            Err(e) => return Err(eyre!("Unable to create datalink channel: {e}")),
        };
        drop(tx); // we only read

        let stop_flag = Arc::new(AtomicBool::new(false));
        let map: Arc<Mutex<BTreeMap<Ipv6Addr, MacAddr>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let interface_name = interface.name.clone();

        let stop_clone = stop_flag.clone();
        let map_clone = map.clone();
        let handle = tokio::task::spawn_blocking(move || {
            loop {
                if stop_clone.load(Ordering::Relaxed) {
                    break;
                }
                match rx.next() {
                    Ok(frame) => {
                        if let Some((ip, mac)) = parse_nd_frame(frame) {
                            map_clone.lock().unwrap().insert(ip, mac);
                        }
                    }
                    Err(_) => continue, // read timeout — check stop flag again
                }
            }
        });

        Ok(Self {
            interface_name,
            stop_flag,
            map,
            handle,
        })
    }

    /// MAC observed for `ip`, if any NDP traffic carrying its link-layer
    /// address has been captured so far.
    pub fn get(&self, ip: Ipv6Addr) -> Option<MacAddr> {
        self.map.lock().unwrap().get(&ip).copied()
    }

    /// Snapshot of all captured (ip, mac) pairs.
    pub fn snapshot(&self) -> BTreeMap<Ipv6Addr, MacAddr> {
        self.map.lock().unwrap().clone()
    }

    /// Signal the listener to stop and wait for its thread to finish.
    pub async fn stop(self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        let _ = self.handle.await;
    }

    pub fn interface_name(&self) -> &str {
        &self.interface_name
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipnetwork::IpNetwork;

    fn hex_str_to_bytes(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Wrap an ICMPv6 message in an Ethernet + IPv6 frame (test helper —
    /// the MACs and checksum are irrelevant for parsing).
    fn wrap_icmpv6(source: Ipv6Addr, destination: Ipv6Addr, icmp: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 40 + icmp.len()];
        {
            let mut ipv6 = MutableIpv6Packet::new(&mut frame[14..]).unwrap();
            ipv6.set_version(6);
            ipv6.set_payload_length(icmp.len() as u16);
            ipv6.set_next_header(IpNextHeaderProtocols::Icmpv6);
            ipv6.set_hop_limit(255);
            ipv6.set_source(source);
            ipv6.set_destination(destination);
        }
        let mut ethernet = MutableEthernetPacket::new(&mut frame[..14]).unwrap();
        ethernet.set_source(MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55));
        ethernet.set_destination(MacAddr::new(0x33, 0x33, 0x00, 0x00, 0x00, 0x01));
        ethernet.set_ethertype(EtherTypes::Ipv6);
        frame[54..].copy_from_slice(icmp);
        frame
    }

    #[test]
    fn solicited_node_multicast_derivation() {
        // RFC 4291 §2.7.1 example: low 24 bits of the target
        let target: Ipv6Addr = "fe80::2".parse().unwrap();
        assert_eq!(
            solicited_node_multicast(target),
            "ff02::1:ff00:2".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(
            solicited_node_multicast_mac(target),
            MacAddr::new(0x33, 0x33, 0xff, 0x00, 0x00, 0x02)
        );

        let target: Ipv6Addr = "2001:db8::ff00:1234".parse().unwrap();
        assert_eq!(
            solicited_node_multicast(target),
            "ff02::1:ff00:1234".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(
            solicited_node_multicast_mac(target),
            MacAddr::new(0x33, 0x33, 0xff, 0x00, 0x12, 0x34)
        );
    }

    #[test]
    fn solicitation_frame_known_answer() {
        // Independently computed fixture (same pseudo-header KAT style as
        // ping6.rs): NS fe80::1 -> solicited-node of fe80::2, interface MAC
        // 70:70:fc:07:85:c2, checksum 0x8a5d over the 32-byte ICMPv6 part.
        let frame = build_nd_solicitation(
            MacAddr::new(0x70, 0x70, 0xfc, 0x07, 0x85, 0xc2),
            "fe80::1".parse().unwrap(),
            "fe80::2".parse().unwrap(),
        );
        assert_eq!(
            frame,
            hex_str_to_bytes(
                "3333ff0000027070fc0785c286dd\
                 6000000000203aff\
                 fe800000000000000000000000000001\
                 ff0200000000000000000001ff000002\
                 87008a5d00000000\
                 fe800000000000000000000000000002\
                 01017070fc0785c2"
            )
        );
    }

    #[test]
    fn solicitation_round_trip_parse() {
        // the frame we build parses back into (source, interface MAC)
        let source: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let target: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let mac = MacAddr::new(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff);
        assert_eq!(
            parse_nd_frame(&build_nd_solicitation(mac, source, target)),
            Some((source, mac))
        );
    }

    #[test]
    fn na_tlla_parsing_fixture() {
        // NA: type 136 (0x88), code 0, checksum, flags R|S|O (0xe0),
        // reserved, target 2001:db8::1, TLLA option aa:bb:cc:dd:ee:ff
        let icmp = hex_str_to_bytes(
            "8800dead\
             e0000000\
             20010db8000000000000000000000001\
             0201aabbccddeeff",
        );
        let frame = wrap_icmpv6(
            "fe80::99".parse().unwrap(),
            "ff02::1".parse().unwrap(),
            &icmp,
        );
        assert_eq!(
            parse_nd_frame(&frame),
            Some((
                "2001:db8::1".parse().unwrap(),
                MacAddr::new(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff)
            ))
        );

        // different flag bytes (solicited-only, none) parse identically —
        // the flags are ignored for MAC learning
        for flags in ["40000000", "00000000"] {
            let icmp = hex_str_to_bytes(
                "8800dead\
                 00000000\
                 20010db8000000000000000000000001\
                 0201aabbccddeeff",
            );
            let mut icmp = icmp;
            icmp[4..8].copy_from_slice(&hex_str_to_bytes(flags));
            let frame = wrap_icmpv6(
                "fe80::99".parse().unwrap(),
                "ff02::1".parse().unwrap(),
                &icmp,
            );
            assert_eq!(
                parse_nd_frame(&frame),
                Some((
                    "2001:db8::1".parse().unwrap(),
                    MacAddr::new(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff)
                ))
            );
        }

        // trailing padding after the TLLA option is tolerated, even when
        // it forms a garbage option with a huge length byte (0xde/0xad —
        // the exact input that panics pnet's option iterator)
        let icmp = hex_str_to_bytes(
            "8800dead\
             e0000000\
             20010db8000000000000000000000001\
             0201aabbccddeeff\
             deadbeef",
        );
        let frame = wrap_icmpv6(
            "fe80::99".parse().unwrap(),
            "ff02::1".parse().unwrap(),
            &icmp,
        );
        assert_eq!(
            parse_nd_frame(&frame),
            Some((
                "2001:db8::1".parse().unwrap(),
                MacAddr::new(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff)
            ))
        );

        // trailing padding after the TLLA option is tolerated
        let icmp = hex_str_to_bytes(
            "8800dead\
             e0000000\
             20010db8000000000000000000000001\
             0201aabbccddeeff\
             000000",
        );
        let frame = wrap_icmpv6(
            "fe80::99".parse().unwrap(),
            "ff02::1".parse().unwrap(),
            &icmp,
        );
        assert!(parse_nd_frame(&frame).is_some());
    }

    #[test]
    fn ns_slla_parsing_fixture() {
        // NS: type 135, code 0, checksum, reserved, target fe80::2,
        // SLLA option 11:22:33:44:55:66 — keyed on the IPv6 SOURCE address
        let icmp = hex_str_to_bytes(
            "8700beef\
             00000000\
             fe800000000000000000000000000002\
             0101112233445566",
        );
        let frame = wrap_icmpv6(
            "fe80::9999".parse().unwrap(),
            "ff02::1:ff00:2".parse().unwrap(),
            &icmp,
        );
        assert_eq!(
            parse_nd_frame(&frame),
            Some((
                "fe80::9999".parse().unwrap(),
                MacAddr::new(0x11, 0x22, 0x33, 0x44, 0x55, 0x66)
            ))
        );
    }

    #[test]
    fn malformed_options_are_rejected() {
        let target = "fe80::2".parse::<Ipv6Addr>().unwrap();

        // option length byte 0 (malformed, RFC 4861 §4.6 requires >= 1)
        let icmp = hex_str_to_bytes(
            "8700beef\
             00000000\
             fe800000000000000000000000000002\
             0100dead",
        );
        let frame = wrap_icmpv6(target, "ff02::1:ff00:2".parse().unwrap(), &icmp);
        assert_eq!(parse_nd_frame(&frame), None);

        // truncated option: declares 6 data bytes, only 2 present
        let icmp = hex_str_to_bytes(
            "8700beef\
             00000000\
             fe800000000000000000000000000002\
             0101aabb",
        );
        let frame = wrap_icmpv6(target, "ff02::1:ff00:2".parse().unwrap(), &icmp);
        assert_eq!(parse_nd_frame(&frame), None);

        // oversized length byte: declares 14 data bytes, 4 present
        let icmp = hex_str_to_bytes(
            "8700beef\
             00000000\
             fe800000000000000000000000000002\
             0102aabbccdd",
        );
        let frame = wrap_icmpv6(target, "ff02::1:ff00:2".parse().unwrap(), &icmp);
        assert_eq!(parse_nd_frame(&frame), None);

        // option length byte >= 32: pnet's iterator would panic on the u8
        // `len * 8` overflow — our walker rejects it instead
        let icmp = hex_str_to_bytes(
            "8700beef\
             00000000\
             fe800000000000000000000000000002\
             0120aabb",
        );
        let frame = wrap_icmpv6(target, "ff02::1:ff00:2".parse().unwrap(), &icmp);
        assert_eq!(parse_nd_frame(&frame), None);

        // wrong option type: NS carrying TLLA (2) instead of SLLA (1)
        let icmp = hex_str_to_bytes(
            "8700beef\
             00000000\
             fe800000000000000000000000000002\
             0201112233445566",
        );
        let frame = wrap_icmpv6(target, "ff02::1:ff00:2".parse().unwrap(), &icmp);
        assert_eq!(parse_nd_frame(&frame), None);

        // no options at all (e.g. duplicate-address-detection NS)
        let icmp = hex_str_to_bytes(
            "8700beef\
             00000000\
             fe800000000000000000000000000002",
        );
        let frame = wrap_icmpv6(target, "ff02::1:ff00:2".parse().unwrap(), &icmp);
        assert_eq!(parse_nd_frame(&frame), None);

        // truncated target address (< 24-byte ICMPv6 minimum)
        let frame = wrap_icmpv6(
            target,
            "ff02::1:ff00:2".parse().unwrap(),
            &[0x87, 0x00, 0, 0],
        );
        assert_eq!(parse_nd_frame(&frame), None);
    }

    #[test]
    fn non_nd_frames_return_none() {
        let source = "fe80::1".parse::<Ipv6Addr>().unwrap();
        let destination = "fe80::2".parse::<Ipv6Addr>().unwrap();

        // ICMPv6 echo request (type 128) — not NDP
        let echo = hex_str_to_bytes("80000000000000000102030405060708");
        let frame = wrap_icmpv6(source, destination, &echo);
        assert_eq!(parse_nd_frame(&frame), None);

        // ICMPv6 router advertisement (type 134) — NDP but carries no
        // learnable (address, MAC) pair of the kinds we track
        let ra = hex_str_to_bytes(
            "86000000\
             40080708\
             000003e8\
             00000000\
             00000000\
             030440c0ffffffff0000000000000000\
             0000000000000000",
        );
        let frame = wrap_icmpv6(source, destination, &ra);
        assert_eq!(parse_nd_frame(&frame), None);

        // TCP over IPv6
        let mut frame = wrap_icmpv6(source, destination, &[0u8; 20]);
        // switch the IPv6 next-header to TCP (6)
        frame[14 + 6] = 6;
        assert_eq!(parse_nd_frame(&frame), None);

        // UDP over IPv6
        let mut frame = wrap_icmpv6(source, destination, &[0u8; 8]);
        frame[14 + 6] = 17;
        assert_eq!(parse_nd_frame(&frame), None);

        // ARP frame (Ethernet, not IPv6)
        let mut arp = [0u8; 42];
        let mut ethernet = MutableEthernetPacket::new(&mut arp).unwrap();
        ethernet.set_destination(MacAddr::broadcast());
        ethernet.set_source(MacAddr::new(1, 2, 3, 4, 5, 6));
        ethernet.set_ethertype(EtherTypes::Arp);
        assert_eq!(parse_nd_frame(&arp), None);

        // garbage / truncated frames
        assert_eq!(parse_nd_frame(&[]), None);
        assert_eq!(parse_nd_frame(&[0xff; 13]), None);
        assert_eq!(parse_nd_frame(&[0u8; 14]), None); // no IPv6 payload
    }

    #[test]
    fn pick_source_v6_matches_target_scope() {
        let interface = NetworkInterface {
            name: "test0".to_string(),
            description: String::new(),
            index: 1,
            mac: Some(MacAddr::new(1, 2, 3, 4, 5, 6)),
            ips: vec![
                IpNetwork::V6("2001:db8::1/64".parse().unwrap()),
                IpNetwork::V6("fe80::1/64".parse().unwrap()),
            ],
            flags: 0,
        };

        // link-local target -> link-local source
        assert_eq!(
            pick_source_v6(&interface, "fe80::99".parse().unwrap()),
            Some("fe80::1".parse().unwrap())
        );
        // global target -> global source
        assert_eq!(
            pick_source_v6(&interface, "2001:db8::99".parse().unwrap()),
            Some("2001:db8::1".parse().unwrap())
        );
        // ULA counts as non-link-local
        assert_eq!(
            pick_source_v6(&interface, "fd00::99".parse().unwrap()),
            Some("2001:db8::1".parse().unwrap())
        );

        // no IPv6 addresses at all -> no source
        let v4_only = NetworkInterface {
            name: "test1".to_string(),
            description: String::new(),
            index: 2,
            mac: None,
            ips: vec![IpNetwork::V4("192.168.1.1/24".parse().unwrap())],
            flags: 0,
        };
        assert_eq!(pick_source_v6(&v4_only, "fe80::99".parse().unwrap()), None);

        // link-local-only interface cannot source a global solicitation
        let ll_only = NetworkInterface {
            name: "test2".to_string(),
            description: String::new(),
            index: 3,
            mac: None,
            ips: vec![IpNetwork::V6("fe80::1/64".parse().unwrap())],
            flags: 0,
        };
        assert_eq!(
            pick_source_v6(&ll_only, "2001:db8::99".parse().unwrap()),
            None
        );
    }

    /// Live test: an `NdpListener` on eno1 must capture NS/NA traffic
    /// (peer solicitations triggered by our multicast echo, plus NAs
    /// elicited by directly soliciting known kernel-cache neighbors).
    /// Needs root/CAP_NET_RAW and a real LAN. Skips gracefully when eno1
    /// is absent, the interface has no link-local v6, we are not root, or
    /// the kernel cache has no neighbors. Run with:
    ///   cargo test --bin netscanner live_ndp_listener_eno1 -- --ignored
    #[test]
    #[ignore]
    fn live_ndp_listener_eno1() {
        use crate::scan_core::discovery::read_ipv6_neighbor_cache;

        let Some(interface) = pnet::datalink::interfaces()
            .into_iter()
            .find(|i| i.name == "eno1")
        else {
            eprintln!("eno1 not found — skipping");
            return;
        };
        let Some(source_addr) = interface
            .ips
            .iter()
            .filter_map(|net| match net.ip() {
                IpAddr::V6(v6) if v6.is_unicast_link_local() => Some(v6),
                _ => None,
            })
            .next()
        else {
            eprintln!("eno1 has no link-local IPv6 — skipping");
            return;
        };
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let Ok(listener) = runtime.block_on(async { NdpListener::start(&interface) }) else {
            eprintln!("cannot open datalink channel (root required) — skipping");
            return;
        };

        // multicast echo to ff02::1/ff02::2 wakes the LAN; peers resolving
        // our source address emit NS (with SLLA) our listener captures
        let interface_index = interface.index;
        let window = Duration::from_secs(2);
        runtime.block_on(async {
            // best-effort wake-up: a setup failure (e.g. EPERM without
            // privileges) is tolerated — the NAs solicited below still
            // exercise the listener
            let _ =
                tokio::task::spawn_blocking(move || ping6::multicast_echo(interface_index, window))
                    .await
                    .unwrap();
        });

        // deterministically elicit NAs: solicit neighbors from the kernel cache
        for (ip, _) in read_ipv6_neighbor_cache("eno1").into_iter().take(3) {
            send_nd_solicitation(&interface, ip, source_addr);
        }
        std::thread::sleep(Duration::from_secs(1));

        let snapshot = listener.snapshot();
        runtime.block_on(listener.stop());
        assert!(
            !snapshot.is_empty(),
            "no NS/NA captured on eno1 — is there NDP traffic on this LAN?"
        );
        for (ip, mac) in snapshot {
            assert!(!ip.is_multicast(), "multicast target learned: {ip}");
            assert_ne!(mac, MacAddr::zero(), "zero MAC learned for {ip}");
        }
    }
}
