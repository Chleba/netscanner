//! Headless host discovery (ping sweep + ARP + reverse DNS + OUI vendor).
//!
//! Extracted from `src/components/discovery.rs` (TUI-only). The TUI drives
//! the primitives through its `Action` loop; the CLI uses the full
//! `scan_hosts` orchestration. Both share the same implementations.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cidr::{IpCidr, Ipv4Cidr, Ipv6Cidr};
use color_eyre::eyre::{Result, eyre};
use futures::future::{BoxFuture, join_all};
use mac_oui::Oui;
use pnet::datalink::{Channel, NetworkInterface};
use pnet::packet::{
    MutablePacket, Packet,
    arp::{ArpHardwareTypes, ArpOperations, ArpPacket, MutableArpPacket},
    ethernet::{EtherTypes, MutableEthernetPacket},
};
use pnet::util::MacAddr;
use rand::random;
use surge_ping::{Client, Config, ICMP, IcmpPacket, PingIdentifier, PingSequence};
use tokio::sync::Semaphore;

use super::HostEntry;
#[cfg(target_os = "linux")]
use crate::scan_core::ndp;
#[cfg(target_os = "linux")]
use crate::scan_core::ping6;
use crate::utils::{get_ips_from_cidr, get_ips4_from_cidr};

/// Default concurrency for the ping sweep (same as the TUI).
pub const POOL_SIZE: usize = 32;

/// Extension trait to load the OUI database from a CSV string
/// (for the embedded/fresh DB in `assets/oui.csv`).
pub trait OuiExt {
    fn from_csv_str(csv_text: &str) -> Result<Oui, String>;
}

impl OuiExt for Oui {
    fn from_csv_str(csv_text: &str) -> Result<Oui, String> {
        // Write CSV to temp file and load via from_csv_file
        let tmp_path = format!("/tmp/netscanner_oui_{}.csv", std::process::id());
        std::fs::write(&tmp_path, csv_text).map_err(|e| e.to_string())?;
        let result = Self::from_csv_file(&tmp_path);
        let _ = std::fs::remove_file(&tmp_path);
        result
    }
}

/// Load the OUI vendor database: embedded fresh CSV first, bundled DB as
/// fallback. Returns `None` if both fail (vendor column stays empty).
pub fn load_oui() -> Option<Oui> {
    let csv_data = include_str!("../../assets/oui.csv");
    match Oui::from_csv_str(csv_data) {
        Ok(s) => Some(s),
        Err(_) => Oui::default().ok(),
    }
}

/// Look up the vendor company name for a MAC address.
pub fn vendor_for_mac(oui: &Oui, mac: &str) -> Option<String> {
    oui.lookup_by_mac(mac)
        .ok()
        .flatten()
        .map(|res| res.company_name.clone())
}

/// Unified reverse hostname resolution without blocking the async runtime:
/// system reverse DNS first, then an mDNS PTR fallback for IPv4 targets on a
/// local interface's subnet (see [`crate::mdns`]). IPv6 targets stay DNS-only.
pub async fn resolve_hostname(ip: IpAddr) -> Option<String> {
    crate::mdns::resolve_hostname(ip).await
}

// ---------------------------------------------------------------------------
// Ping sweep
// ---------------------------------------------------------------------------

/// Event emitted per IP during a ping sweep.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PingEvent {
    /// The host answered the ICMP ping.
    Alive(IpAddr),
    /// The ping for one IP finished (alive or not). Exactly one per IP.
    Done,
}

/// Message of the raw-ICMPv6 privilege abort: sweeping/scanning aborts
/// with this error when the raw socket reports PermissionDenied, instead
/// of reporting every host dead. Shared by the CLI orchestration and the
/// TUI inline scan error so both show the same wording.
pub const RAW_ICMPV6_ROOT_REQUIRED: &str =
    "ICMPv6 raw socket requires root privileges (run netscanner with sudo)";

/// The abort error carried for a raw-socket PermissionDenied: an
/// `std::io::Error` (kind PermissionDenied) wrapped into an eyre report,
/// so [`is_root_required_abort`] can recognize it downstream (TUI).
#[cfg(target_os = "linux")]
fn root_required_abort_error() -> color_eyre::eyre::Report {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        RAW_ICMPV6_ROOT_REQUIRED,
    )
    .into()
}

/// Whether an error from [`ping_sweep_v6`] is the raw-socket privilege
/// abort ([`RAW_ICMPV6_ROOT_REQUIRED`]) — used by the TUI to surface it as
/// an inline scan error instead of the degraded empty result.
pub fn is_root_required_abort(err: &color_eyre::eyre::Report) -> bool {
    err.downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
}

/// ICMP ping-sweep a CIDR range with bounded concurrency.
///
/// Calls `on_event` for every result; returns the number of alive hosts.
pub async fn ping_sweep<F>(cidr: &Ipv4Cidr, timeout: Duration, on_event: F) -> Result<u64>
where
    F: Fn(PingEvent) + Send + Sync + 'static,
{
    let ips = get_ips4_from_cidr(*cidr);
    let semaphore = Arc::new(Semaphore::new(POOL_SIZE));
    let alive_count = Arc::new(AtomicU64::new(0));

    let tasks: Vec<_> = ips
        .iter()
        .map(|&ip| {
            let semaphore = semaphore.clone();
            let alive_count = alive_count.clone();
            let on_event = &on_event;
            async move {
                let _permit = semaphore.acquire().await.unwrap();
                let client = Client::new(&Config::default()).expect("Cannot create client");
                let payload = [0; 56];
                let mut pinger = client
                    .pinger(IpAddr::V4(ip), PingIdentifier(random()))
                    .await;
                pinger.timeout(timeout);

                match pinger.ping(PingSequence(2), &payload).await {
                    Ok((IcmpPacket::V4(packet), _dur)) => {
                        on_event(PingEvent::Alive(IpAddr::V4(packet.get_real_dest())));
                        on_event(PingEvent::Done);
                        alive_count.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(_) => on_event(PingEvent::Done),
                    Err(_) => on_event(PingEvent::Done),
                }
            }
        })
        .collect();

    let _ = join_all(tasks).await;
    Ok(alive_count.load(Ordering::Relaxed))
}

/// Prefix length at or beyond which an IPv6 CIDR is enumerated address by
/// address. Interpretation pinned during implementation: enumeration iff
/// the CIDR holds <= 256 hosts (prefix >= 120, including /128); prefixes
/// /0-/119 always use neighbor discovery in [`scan_hosts_v6`] instead.
pub const V6_ENUM_MAX_PREFIX: u8 = 120;

/// Raw scoped ping used for link-local/multicast targets ([`ping6::ping6`]);
/// a type alias so offline tests can inject failures.
type RawScopedPing = fn(u32, Ipv6Addr, Duration) -> std::io::Result<bool>;

/// ICMPv6 ping-sweep an IPv6 CIDR range with bounded concurrency.
///
/// Global/ULA/loopback targets go through a single shared `surge_ping`
/// `ICMP::V6` client; link-local (and multicast) targets go through the
/// raw scoped socket in [`crate::scan_core::ping6`] (Linux only — other
/// platforms skip scoped targets) because `surge_ping`
/// takes a plain `IpAddr` and cannot express the zone a link-local target
/// needs (see `examples/ipv6_ping.rs`).
pub async fn ping_sweep_v6<F>(
    cidr: &Ipv6Cidr,
    interface: &NetworkInterface,
    timeout: Duration,
    on_event: F,
) -> Result<u64>
where
    F: Fn(PingEvent) + Send + Sync + 'static,
{
    let raw_ping: RawScopedPing = cfg_select! {
        target_os = "linux" => ping6::ping6,
        _ => |_, _, _| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
    };
    ping_sweep_v6_with(cidr, interface, timeout, on_event, raw_ping).await
}

/// Like [`ping_sweep_v6`] with the raw scoped ping injectable for offline
/// tests of the error propagation.
async fn ping_sweep_v6_with<F>(
    cidr: &Ipv6Cidr,
    interface: &NetworkInterface,
    timeout: Duration,
    on_event: F,
    raw_ping: RawScopedPing,
) -> Result<u64>
where
    F: Fn(PingEvent) + Send + Sync + 'static,
{
    #[cfg(not(target_os = "linux"))]
    let _ = raw_ping; // the raw path is Linux-only
    let ips: Vec<Ipv6Addr> = get_ips_from_cidr(IpCidr::V6(*cidr))?
        .into_iter()
        .filter_map(|ip| match ip {
            IpAddr::V6(v6) => Some(v6),
            IpAddr::V4(_) => None,
        })
        .collect();
    #[cfg(target_os = "linux")]
    let interface_index = interface.index;
    let client = Client::new(&Config::builder().kind(ICMP::V6).build())
        .map_err(|e| eyre!("Cannot create ICMPv6 ping client: {e}"))?;
    let semaphore = Arc::new(Semaphore::new(POOL_SIZE));
    let alive_count = Arc::new(AtomicU64::new(0));
    // First raw-socket PermissionDenied, if any: the sweep aborts with the
    // clear root-required error instead of reporting every host dead.
    #[cfg(target_os = "linux")]
    let permission_denied: Arc<Mutex<Option<std::io::Error>>> = Arc::new(Mutex::new(None));

    let tasks: Vec<_> = ips
        .into_iter()
        .map(|ip| {
            let semaphore = semaphore.clone();
            let alive_count = alive_count.clone();
            let on_event = &on_event;
            let client = client.clone();
            #[cfg(target_os = "linux")]
            let permission_denied = permission_denied.clone();
            async move {
                let _permit = semaphore.acquire().await.unwrap();

                // fail fast: once the raw socket told us we lack
                // privileges, skip the remaining targets (abort below)
                #[cfg(target_os = "linux")]
                if permission_denied.lock().unwrap().is_some() {
                    on_event(PingEvent::Done);
                    return;
                }

                let responder: Option<IpAddr> = if ip.is_unicast_link_local() || ip.is_multicast() {
                    // scoped raw ping — surge_ping cannot express the zone; raw
                    // ICMPv6 sockets are Linux-only, other platforms skip these
                    // targets
                    #[cfg(target_os = "linux")]
                    {
                        let index = interface_index;
                        match tokio::task::spawn_blocking(move || raw_ping(index, ip, timeout))
                            .await
                        {
                            Ok(Ok(true)) => Some(IpAddr::V6(ip)),
                            Ok(Ok(false)) => None,
                            Ok(Err(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                                let mut pending = permission_denied.lock().unwrap();
                                if pending.is_none() {
                                    *pending = Some(e);
                                }
                                None
                            }
                            // other io errors (e.g. network unreachable for
                            // one target) and join errors stay tolerated:
                            // treated as no-reply so one bad target does not
                            // kill the sweep
                            _ => None,
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        None
                    }
                } else {
                    let payload = [0; 56];
                    let mut pinger = client
                        .pinger(IpAddr::V6(ip), PingIdentifier(random()))
                        .await;
                    pinger.timeout(timeout);
                    match pinger.ping(PingSequence(2), &payload).await {
                        Ok((IcmpPacket::V6(packet), _dur)) => {
                            Some(IpAddr::V6(packet.get_real_dest()))
                        }
                        Ok(_) | Err(_) => None,
                    }
                };

                if let Some(addr) = responder {
                    on_event(PingEvent::Alive(addr));
                    alive_count.fetch_add(1, Ordering::Relaxed);
                }
                on_event(PingEvent::Done);
            }
        })
        .collect();

    let _ = join_all(tasks).await;

    // abort on the raw-socket privilege failure instead of finishing the
    // sweep with every host reported dead
    #[cfg(target_os = "linux")]
    if permission_denied.lock().unwrap().take().is_some() {
        return Err(root_required_abort_error());
    }
    Ok(alive_count.load(Ordering::Relaxed))
}

// ---------------------------------------------------------------------------
// ARP
// ---------------------------------------------------------------------------

/// Send a single raw ARP request for `target_ip` on the given interface.
/// This is a blocking I/O operation — call it from a blocking thread.
pub fn send_arp_request(active_interface: &NetworkInterface, target_ip: Ipv4Addr) {
    if let Some(interface_mac) = active_interface.mac {
        let Some(ipv4) = active_interface.ips.iter().find(|f| f.is_ipv4()) else {
            return;
        };
        let Ok(source_ip) = ipv4.ip().to_string().parse::<Ipv4Addr>() else {
            return;
        };

        let (mut sender, _) = match pnet::datalink::channel(active_interface, Default::default()) {
            Ok(Channel::Ethernet(tx, rx)) => (tx, rx),
            Ok(_) => return,
            Err(_) => return,
        };

        let mut ethernet_buffer = [0u8; 42];
        let mut ethernet_packet = MutableEthernetPacket::new(&mut ethernet_buffer).unwrap();

        ethernet_packet.set_destination(MacAddr::broadcast());
        ethernet_packet.set_source(interface_mac);
        ethernet_packet.set_ethertype(EtherTypes::Arp);

        let mut arp_buffer = [0u8; 28];
        let mut arp_packet = MutableArpPacket::new(&mut arp_buffer).unwrap();

        arp_packet.set_hardware_type(ArpHardwareTypes::Ethernet);
        arp_packet.set_protocol_type(EtherTypes::Ipv4);
        arp_packet.set_hw_addr_len(6);
        arp_packet.set_proto_addr_len(4);
        arp_packet.set_operation(ArpOperations::Request);
        arp_packet.set_sender_hw_addr(interface_mac);
        arp_packet.set_sender_proto_addr(source_ip);
        arp_packet.set_target_hw_addr(MacAddr::zero());
        arp_packet.set_target_proto_addr(target_ip);

        ethernet_packet.set_payload(arp_packet.packet_mut());

        let _ = sender.send_to(ethernet_packet.packet(), None);
    }
}

/// Read (ip, mac) pairs from the kernel ARP cache (`/proc/net/arp` on
/// Linux). Returns an empty vec when unavailable.
pub fn read_arp_cache() -> Vec<(String, String)> {
    let Ok(content) = std::fs::read_to_string("/proc/net/arp") else {
        return Vec::new();
    };

    let mut entries = Vec::new();
    for line in content.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        // Format: IP address HW type Flags HW address Mask Device
        entries.push((parts[0].to_string(), parts[3].to_string()));
    }
    entries
}

/// Parse the output of `ip -6 neigh show` into (ip, mac) pairs, keeping
/// only entries learned on `interface` (the cache is system-wide).
/// Entries without a link-layer address (e.g. FAILED/INCOMPLETE) are
/// skipped. Link-local addresses may carry a `%zone` on the address
/// itself — kept out of the parsed IP.
fn parse_ipv6_neighbor_cache(content: &str, interface: &str) -> Vec<(Ipv6Addr, String)> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let mut tokens = line.split_whitespace();
        let Some(ip_str) = tokens.next() else {
            continue;
        };
        let ip_str = ip_str.split('%').next().unwrap_or(ip_str);
        let Ok(ip) = ip_str.parse::<Ipv6Addr>() else {
            continue;
        };

        let mut mac = None;
        let mut on_interface = false;
        while let Some(token) = tokens.next() {
            match token {
                // `dev <ifname>` always precedes `lladdr` in iproute2 output
                "dev" => on_interface = tokens.next().is_some_and(|d| d == interface),
                "lladdr" if on_interface => {
                    mac = tokens.next().map(|m| m.to_string());
                    break;
                }
                _ => {}
            }
        }
        if let Some(mac) = mac {
            entries.push((ip, mac));
        }
    }
    entries
}

/// Read the kernel IPv6 neighbor cache (`ip -6 neigh show`, Linux only).
/// Only entries on `interface` are returned — the cache is system-wide and
/// unrelated interfaces would otherwise poison the scan. Returns an empty
/// vec when unavailable or on other OSes.
pub fn read_ipv6_neighbor_cache(interface: &str) -> Vec<(Ipv6Addr, String)> {
    #[cfg(target_os = "linux")]
    {
        let Ok(output) = std::process::Command::new("ip")
            .args(["-6", "neigh", "show"])
            .output()
        else {
            return Vec::new();
        };
        if !output.status.success() {
            return Vec::new();
        }
        parse_ipv6_neighbor_cache(&String::from_utf8_lossy(&output.stdout), interface)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = interface;
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixture shaped like `ip -6 neigh show` output (iproute2).
    const NEIGH_FIXTURE: &str = "\
fe80::b348:5c85:a976:156 dev eno1 lladdr 70:70:fc:07:85:c2 REACHABLE
fe80::1 dev eno1 lladdr 70:70:fc:07:85:c2 router STALE
2001:db8::1 dev eno1  FAILED
ff02::2 dev eno1 lladdr 33:33:00:00:00:02 PERMANENT
fe80::2%eno1 dev eno1 lladdr 00:11:22:33:44:55 STALE
::1 dev lo lladdr 00:00:00:00:00:00 PERMANENT
fe80::3 dev wlan0 lladdr aa:bb:cc:dd:ee:ff STALE
invalid-line-not-an-address dev eno1 lladdr 11:22:33:44:55:66";

    #[test]
    fn neighbor_cache_parser_fixture() {
        let entries = parse_ipv6_neighbor_cache(NEIGH_FIXTURE, "eno1");
        let lookup = |ip: &str| {
            entries
                .iter()
                .find(|(e, _)| e == &ip.parse::<Ipv6Addr>().unwrap())
                .map(|(_, mac)| mac.clone())
        };
        assert_eq!(
            lookup("fe80::b348:5c85:a976:156").as_deref(),
            Some("70:70:fc:07:85:c2")
        );
        // router flag after lladdr is tolerated
        assert_eq!(lookup("fe80::1").as_deref(), Some("70:70:fc:07:85:c2"));
        // FAILED entry has no lladdr — skipped
        assert!(lookup("2001:db8::1").is_none());
        assert_eq!(lookup("ff02::2").as_deref(), Some("33:33:00:00:00:02"));
        // %zone stripped from the address itself
        assert_eq!(lookup("fe80::2").as_deref(), Some("00:11:22:33:44:55"));
        // entries on other interfaces are excluded — the cache is system-wide
        assert!(lookup("::1").is_none());
        assert!(lookup("fe80::3").is_none());
        // unparseable lines skipped
        assert_eq!(entries.len(), 4);

        // the interface filter is the caller's choice
        let lo_entries = parse_ipv6_neighbor_cache(NEIGH_FIXTURE, "lo");
        assert_eq!(
            lo_entries,
            vec![("::1".parse().unwrap(), "00:00:00:00:00:00".to_string())]
        );
    }

    /// Minimal interface for the raw-ping seam tests (only the index is
    /// used by the scoped path).
    #[cfg(target_os = "linux")]
    fn seam_interface() -> NetworkInterface {
        NetworkInterface {
            name: "seam0".to_string(),
            description: String::new(),
            index: 1,
            mac: None,
            ips: vec![],
            flags: 0,
        }
    }

    /// Offline proof of the error propagation: a raw scoped ping failing
    /// with PermissionDenied aborts the whole sweep with the clear
    /// root-required error (instead of reporting every host dead), and
    /// every pinged target still receives exactly one Done event.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn ping_sweep_v6_aborts_on_raw_permission_denied() {
        let interface = seam_interface();
        let cidr: Ipv6Cidr = "fe80::/126".parse().unwrap(); // 4 link-local targets

        let done_events = Arc::new(AtomicU64::new(0));
        let done_counter = done_events.clone();
        let on_event = move |event: PingEvent| {
            if let PingEvent::Done = event {
                done_counter.fetch_add(1, Ordering::Relaxed);
            }
        };
        let raw_ping: RawScopedPing =
            |_, _, _| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));

        let result = ping_sweep_v6_with(
            &cidr,
            &interface,
            Duration::from_millis(5),
            on_event,
            raw_ping,
        )
        .await;

        let err = result.expect_err("sweep must abort on PermissionDenied");
        assert!(is_root_required_abort(&err), "not the abort error: {err}");
        assert_eq!(err.to_string(), RAW_ICMPV6_ROOT_REQUIRED);
        assert_eq!(done_events.load(Ordering::Relaxed), 4);
    }

    /// The tolerance contract: other raw-ping io errors (network
    /// unreachable, ...) are treated as no-reply and do NOT abort the
    /// sweep; successful replies map to alive counts through the same seam.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn ping_sweep_v6_tolerates_other_raw_errors() {
        let interface = seam_interface();
        let cidr: Ipv6Cidr = "fe80::/126".parse().unwrap();

        let done_events = Arc::new(AtomicU64::new(0));
        let done_counter = done_events.clone();
        let on_event = move |event: PingEvent| {
            if let PingEvent::Done = event {
                done_counter.fetch_add(1, Ordering::Relaxed);
            }
        };
        // tolerate: every target errors, but none with PermissionDenied
        let raw_ping: RawScopedPing =
            |_, _, _| Err(std::io::Error::from(std::io::ErrorKind::NetworkUnreachable));
        let alive = ping_sweep_v6_with(
            &cidr,
            &interface,
            Duration::from_millis(5),
            on_event,
            raw_ping,
        )
        .await
        .expect("non-permission raw errors must not abort the sweep");
        assert_eq!(alive, 0);
        assert_eq!(done_events.load(Ordering::Relaxed), 4);

        // sanity through the same seam: exactly one target answers
        let done_events = Arc::new(AtomicU64::new(0));
        let done_counter = done_events.clone();
        let on_event = move |event: PingEvent| {
            if let PingEvent::Done = event {
                done_counter.fetch_add(1, Ordering::Relaxed);
            }
        };
        let raw_ping: RawScopedPing = |_, ip, _| Ok(ip.octets()[15] == 3);
        let alive = ping_sweep_v6_with(
            &cidr,
            &interface,
            Duration::from_millis(5),
            on_event,
            raw_ping,
        )
        .await
        .unwrap();
        assert_eq!(alive, 1);
        assert_eq!(done_events.load(Ordering::Relaxed), 4);
    }

    /// The abort error stays recognizable downstream: it is an eyre-wrapped
    /// io::Error of kind PermissionDenied, while unrelated errors (e.g. the
    /// surge client failure) are not mistaken for it.
    #[cfg(target_os = "linux")]
    #[test]
    fn root_required_abort_is_recognizable() {
        assert!(is_root_required_abort(&root_required_abort_error()));
        assert!(!is_root_required_abort(&eyre!(
            "Cannot create ICMPv6 ping client: boom"
        )));
    }

    /// Stub [`HostnameResolver`]: records every kicked IP, resolves
    /// nothing — the DNS kick is observable without a live network.
    fn recording_resolver(kicked: &Arc<Mutex<Vec<IpAddr>>>) -> HostnameResolver {
        let kicked = kicked.clone();
        Arc::new(move |ip: IpAddr| -> BoxFuture<'static, Option<String>> {
            kicked.lock().unwrap().push(ip);
            Box::pin(async move { None::<String> })
        })
    }

    /// Bounded wait (no real sleeps) until the spawned reverse-DNS task
    /// has performed its first resolver call(s).
    async fn until_kicked(kicked: &Arc<Mutex<Vec<IpAddr>>>, expected: usize) {
        for _ in 0..100 {
            if kicked.lock().unwrap().len() >= expected {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("resolver was not kicked {expected} time(s)");
    }

    /// Direct unit test for `merge_nd_snapshot`: inserts an NDP-only host
    /// with its MAC, fills an empty MAC of a known host, never overwrites
    /// an existing non-empty MAC, and kicks reverse DNS exactly for the
    /// newly inserted host.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn merge_nd_snapshot_inserts_fills_and_kicks_dns() {
        let known_with_mac: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let known_no_mac: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let ndp_only: Ipv6Addr = "fe80::4242".parse().unwrap();

        let hosts: Arc<Mutex<BTreeMap<Ipv6Addr, HostEntry>>> =
            Arc::new(Mutex::new(BTreeMap::from([
                (
                    known_with_mac,
                    HostEntry {
                        ip: known_with_mac.to_string(),
                        mac: "aa:aa:aa:aa:aa:aa".to_string(),
                        hostname: "existing.example".to_string(),
                        vendor: String::new(),
                    },
                ),
                (
                    known_no_mac,
                    HostEntry {
                        ip: known_no_mac.to_string(),
                        mac: String::new(),
                        hostname: String::new(),
                        vendor: String::new(),
                    },
                ),
            ])));

        let kicked = Arc::new(Mutex::new(Vec::<IpAddr>::new()));
        let resolver = recording_resolver(&kicked);

        let snapshot = BTreeMap::from([
            (
                known_no_mac,
                MacAddr::new(0x11, 0x22, 0x33, 0x44, 0x55, 0x66),
            ),
            (ndp_only, MacAddr::new(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff)),
            // must NOT clobber the existing MAC of known_with_mac
            (
                known_with_mac,
                MacAddr::new(0xde, 0xad, 0xbe, 0xef, 0x00, 0x01),
            ),
        ]);

        merge_nd_snapshot(&hosts, snapshot, &resolver);

        // (a) NDP-only host inserted with its MAC
        // (b) empty MAC of a known host filled
        // (c) existing non-empty MAC not overwritten
        {
            let guard = hosts.lock().unwrap();
            assert_eq!(guard[&ndp_only].mac, "aa:bb:cc:dd:ee:ff");
            assert_eq!(guard[&known_no_mac].mac, "11:22:33:44:55:66");
            assert_eq!(guard[&known_with_mac].mac, "aa:aa:aa:aa:aa:aa");
            assert_eq!(guard[&known_with_mac].hostname, "existing.example");
        }

        // (d) reverse DNS kicked exactly for the newly inserted host
        until_kicked(&kicked, 1).await;
        assert_eq!(kicked.lock().unwrap().as_slice(), &[IpAddr::V6(ndp_only)]);
    }

    /// The late-discovery insert path of the final merge: hosts whose
    /// first NS/NA arrived during the settle window (absent from the map
    /// the sweep built) must appear in the result with their MAC, not be
    /// dropped. The kernel neighbor cache fills MACs of known hosts but
    /// must not register cache-only addresses.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn finalize_v6_result_inserts_late_ndp_hosts() {
        let sweep_host: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let cache_host: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let late_host: Ipv6Addr = "fe80::4242".parse().unwrap();
        let cache_only: Ipv6Addr = "2001:db8::3".parse().unwrap();

        let hosts: Arc<Mutex<BTreeMap<Ipv6Addr, HostEntry>>> =
            Arc::new(Mutex::new(BTreeMap::from([
                (
                    sweep_host,
                    HostEntry {
                        ip: sweep_host.to_string(),
                        mac: String::new(),
                        hostname: String::new(),
                        vendor: String::new(),
                    },
                ),
                (
                    cache_host,
                    HostEntry {
                        ip: cache_host.to_string(),
                        mac: String::new(),
                        hostname: String::new(),
                        vendor: String::new(),
                    },
                ),
            ])));

        let kicked = Arc::new(Mutex::new(Vec::<IpAddr>::new()));
        let resolver = recording_resolver(&kicked);

        let nd_snapshot = BTreeMap::from([
            (sweep_host, MacAddr::new(0x11, 0x22, 0x33, 0x44, 0x55, 0x66)),
            (late_host, MacAddr::new(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff)),
        ]);
        let neighbor_cache = vec![
            (cache_host, "22:22:22:22:22:22".to_string()),
            (cache_only, "33:33:33:33:33:33".to_string()),
        ];

        let result = finalize_v6_result(&hosts, nd_snapshot, &neighbor_cache, &resolver);

        // late NDP-only host inserted into the result with its MAC
        let late = result
            .iter()
            .find(|e| e.ip == late_host.to_string())
            .expect("late NDP host must not be dropped");
        assert_eq!(late.mac, "aa:bb:cc:dd:ee:ff");
        // known hosts: MAC filled from the snapshot, respectively the
        // kernel cache (which must not register the cache-only address)
        assert_eq!(
            result
                .iter()
                .find(|e| e.ip == sweep_host.to_string())
                .unwrap()
                .mac,
            "11:22:33:44:55:66"
        );
        assert_eq!(
            result
                .iter()
                .find(|e| e.ip == cache_host.to_string())
                .unwrap()
                .mac,
            "22:22:22:22:22:22"
        );
        assert!(result.iter().all(|e| e.ip != cache_only.to_string()));

        // reverse DNS kicked for the inserted late host only
        until_kicked(&kicked, 1).await;
        assert_eq!(kicked.lock().unwrap().as_slice(), &[IpAddr::V6(late_host)]);
    }

    /// Live test: surge_ping 0.8 ICMP::V6 against ::1. Works unprivileged
    /// here (net.ipv4.ping_group_range = 0 2147483647). Run with:
    ///   cargo test --bin netscanner live_ping_v6_loopback -- --ignored
    #[tokio::test]
    #[ignore]
    async fn live_ping_v6_loopback() {
        let config = Config::builder().kind(ICMP::V6).build();
        let client = Client::new(&config).expect("cannot create v6 client");
        let mut pinger = client
            .pinger(IpAddr::V6(Ipv6Addr::LOCALHOST), PingIdentifier(random()))
            .await;
        pinger.timeout(Duration::from_secs(2));
        let (_packet, dur) = pinger
            .ping(PingSequence(1), &[0; 56])
            .await
            .expect("::1 should answer");
        assert!(dur < Duration::from_secs(1));
    }
}

/// Background listener capturing ARP replies on an interface into a shared
/// map (ip -> mac). Runs on a blocking thread; stop it with [`Self::stop`].
pub struct ArpListener {
    interface_name: String,
    stop_flag: Arc<AtomicBool>,
    map: Arc<Mutex<BTreeMap<Ipv4Addr, MacAddr>>>,
    handle: tokio::task::JoinHandle<()>,
}

impl ArpListener {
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
        let map: Arc<Mutex<BTreeMap<Ipv4Addr, MacAddr>>> = Arc::new(Mutex::new(BTreeMap::new()));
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
                        if let Some(ethernet) = pnet::packet::ethernet::EthernetPacket::new(frame) {
                            if ethernet.get_ethertype() == EtherTypes::Arp {
                                if let Some(arp) = ArpPacket::new(ethernet.payload()) {
                                    if arp.get_operation() == ArpOperations::Reply {
                                        let sender_ip = arp.get_sender_proto_addr();
                                        let sender_mac = arp.get_sender_hw_addr();
                                        map_clone.lock().unwrap().insert(sender_ip, sender_mac);
                                    }
                                }
                            }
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

    /// MAC observed for `ip`, if any reply has been captured so far.
    pub fn get(&self, ip: Ipv4Addr) -> Option<MacAddr> {
        self.map.lock().unwrap().get(&ip).copied()
    }

    /// Snapshot of all captured (ip, mac) pairs.
    pub fn snapshot(&self) -> BTreeMap<Ipv4Addr, MacAddr> {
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

/// Send an ARP request for `ip` now and retry at 1s, 2s and 3s (same
/// schedule as the TUI), so slow devices still get resolved.
fn send_arp_with_retries(interface: &NetworkInterface, ip: Ipv4Addr) {
    let intf = interface.clone();
    tokio::task::spawn_blocking(move || send_arp_request(&intf, ip));

    for delay_secs in [1u64, 2, 3] {
        let intf = interface.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(delay_secs)).await;
            tokio::task::spawn_blocking(move || send_arp_request(&intf, ip));
        });
    }
}

// ---------------------------------------------------------------------------
// Full headless orchestration (used by the CLI)
// ---------------------------------------------------------------------------

/// Options for [`scan_hosts`].
#[derive(Debug, Clone)]
pub struct DiscoveryOptions {
    /// Per-ping timeout. Default: 2s (same as the TUI).
    pub ping_timeout: Duration,
    /// Extra wait after the sweep for ARP/DNS resolution to settle.
    /// Default: 5s.
    pub settle_time: Duration,
}

impl Default for DiscoveryOptions {
    fn default() -> Self {
        Self {
            ping_timeout: Duration::from_secs(2),
            settle_time: Duration::from_secs(5),
        }
    }
}

/// Reverse-DNS resolution seam: resolves `ip` to a hostname, `None` when
/// resolution fails. Production flows pass [`real_hostname_resolver`]
/// ([`resolve_hostname`] on a blocking thread); tests inject a stub so the
/// DNS kick is observable without touching a live network.
type HostnameResolver = Arc<dyn Fn(IpAddr) -> BoxFuture<'static, Option<String>> + Send + Sync>;

/// Production [`HostnameResolver`] — [`resolve_hostname`] boxed for the
/// seam.
fn real_hostname_resolver() -> HostnameResolver {
    Arc::new(|ip: IpAddr| -> BoxFuture<'static, Option<String>> { Box::pin(resolve_hostname(ip)) })
}

/// Kick off reverse-DNS resolution for `ip` (one retry after 3s when the
/// first lookup comes back empty), writing the result into the host map.
/// The resolver arrives through the [`HostnameResolver`] seam so tests can
/// observe kicks without a live network.
fn spawn_dns_resolution<K>(
    hosts: Arc<Mutex<BTreeMap<K, HostEntry>>>,
    ip: K,
    resolve: HostnameResolver,
) where
    K: Ord + Copy + Into<IpAddr> + Send + 'static,
{
    tokio::spawn(async move {
        let mut hostname = (resolve)(ip.into()).await.unwrap_or_default();
        if hostname.is_empty() {
            tokio::time::sleep(Duration::from_secs(3)).await;
            hostname = (resolve)(ip.into()).await.unwrap_or_default();
        }
        if !hostname.is_empty() {
            if let Some(entry) = hosts.lock().unwrap().get_mut(&ip) {
                entry.hostname = hostname;
            }
        }
    });
}

/// Register a live host in the shared host map (if new) and kick off
/// reverse-DNS resolution with one retry at 3s if empty. Shared by the v4
/// and v6 discovery flows.
fn register_alive_host<K>(hosts: Arc<Mutex<BTreeMap<K, HostEntry>>>, ip: K)
where
    K: Ord + Copy + Into<IpAddr> + Send + 'static,
{
    hosts
        .lock()
        .unwrap()
        .entry(ip)
        .or_insert_with(|| HostEntry {
            ip: ip.into().to_string(),
            mac: String::new(),
            hostname: String::new(),
            vendor: String::new(),
        });

    spawn_dns_resolution(hosts, ip, real_hostname_resolver());
}

/// Full host-discovery scan of a CIDR range (v4 or v6). Dispatches to the
/// version-specific flow; both return hosts sorted by IP.
pub async fn scan_hosts(
    cidr: &IpCidr,
    interface: &NetworkInterface,
    options: &DiscoveryOptions,
) -> Result<Vec<HostEntry>> {
    match cidr {
        IpCidr::V4(cidr) => scan_hosts_v4(cidr, interface, options).await,
        IpCidr::V6(cidr) => scan_hosts_v6(cidr, interface, options).await,
    }
}

/// Full host-discovery scan of an IPv4 range:
/// ICMP ping sweep -> ARP resolution (with retries + kernel cache fallback)
/// -> reverse DNS -> OUI vendor lookup. Returns hosts sorted by IP.
pub async fn scan_hosts_v4(
    cidr: &Ipv4Cidr,
    interface: &NetworkInterface,
    options: &DiscoveryOptions,
) -> Result<Vec<HostEntry>> {
    let start = Instant::now();
    let oui = load_oui();

    let listener = ArpListener::start(interface)?;

    let hosts: Arc<Mutex<BTreeMap<Ipv4Addr, HostEntry>>> = Arc::new(Mutex::new(BTreeMap::new()));

    let hosts_for_sweep = hosts.clone();
    let interface_for_sweep = interface.clone();
    ping_sweep(cidr, options.ping_timeout, move |event| match event {
        PingEvent::Alive(IpAddr::V4(ip)) => {
            register_alive_host(hosts_for_sweep.clone(), ip);

            // -- ARP resolution with the usual retry schedule
            send_arp_with_retries(&interface_for_sweep, ip);
        }
        PingEvent::Alive(IpAddr::V6(_)) => {}
        PingEvent::Done => {}
    })
    .await?;

    // -- give ARP retries (up to 3s) and DNS retries a chance to settle
    tokio::time::sleep(options.settle_time).await;

    // -- kernel ARP cache fallback for MACs we did not capture directly
    let arp_cache = read_arp_cache();
    let listener_map = listener.snapshot();

    let mut result: Vec<HostEntry> = hosts.lock().unwrap().values().cloned().collect();
    for entry in &mut result {
        let ip: Ipv4Addr = entry.ip.parse().unwrap();

        if entry.mac.is_empty() {
            if let Some(mac) = listener_map.get(&ip) {
                entry.mac = mac.to_string();
            } else if let Some((_, mac)) =
                arp_cache.iter().find(|(cache_ip, _)| *cache_ip == entry.ip)
            {
                entry.mac = mac.clone();
            }
        }

        if let (Some(oui), false) = (&oui, entry.mac.is_empty()) {
            entry.vendor = vendor_for_mac(oui, &entry.mac).unwrap_or_default();
        }
    }

    listener.stop().await;

    log::debug!(
        "scan_hosts: {} hosts in {} ms",
        result.len(),
        start.elapsed().as_millis()
    );

    result.sort_by(|a, b| {
        let a_ip: IpAddr = a.ip.parse().unwrap();
        let b_ip: IpAddr = b.ip.parse().unwrap();
        a_ip.cmp(&b_ip)
    });

    Ok(result)
}

/// Merge an (ip, mac) snapshot into the v6 host map: fills missing MACs of
/// known hosts and registers hosts only seen via NDP so far (kicking off
/// their reverse-DNS resolution through the [`HostnameResolver`] seam).
/// Used at the mid-scan neighbor-discovery hook and in the final merge
/// ([`finalize_v6_result`]) of [`scan_hosts_v6`]. Linux only — the
/// `NdpListener` is the only source of such snapshots.
#[cfg(target_os = "linux")]
fn merge_nd_snapshot(
    hosts: &Arc<Mutex<BTreeMap<Ipv6Addr, HostEntry>>>,
    snapshot: BTreeMap<Ipv6Addr, MacAddr>,
    resolve: &HostnameResolver,
) {
    let mut new_hosts = Vec::new();
    {
        let mut hosts_guard = hosts.lock().unwrap();
        for (ip, mac) in snapshot {
            match hosts_guard.entry(ip) {
                std::collections::btree_map::Entry::Occupied(mut occupied) => {
                    if occupied.get().mac.is_empty() {
                        occupied.get_mut().mac = mac.to_string();
                    }
                }
                std::collections::btree_map::Entry::Vacant(vacant) => {
                    vacant.insert(HostEntry {
                        ip: ip.to_string(),
                        mac: mac.to_string(),
                        hostname: String::new(),
                        vendor: String::new(),
                    });
                    new_hosts.push(ip);
                }
            }
        }
    }
    for ip in new_hosts {
        spawn_dns_resolution(hosts.clone(), ip, resolve.clone());
    }
}

/// Final merge for [`scan_hosts_v6`]: apply the listener's NS/NA snapshot
/// to the host map — filling missing MACs AND inserting hosts first seen
/// via NDP during the settle window (kicking off their reverse-DNS
/// resolution) — then collect the merged entries. MACs still missing are
/// filled from the kernel neighbor cache, which never registers hosts.
/// Linux only — the `NdpListener` snapshot is the NDP source.
#[cfg(target_os = "linux")]
fn finalize_v6_result(
    hosts: &Arc<Mutex<BTreeMap<Ipv6Addr, HostEntry>>>,
    nd_snapshot: BTreeMap<Ipv6Addr, MacAddr>,
    neighbor_cache: &[(Ipv6Addr, String)],
    resolve: &HostnameResolver,
) -> Vec<HostEntry> {
    merge_nd_snapshot(hosts, nd_snapshot, resolve);

    let mut result: Vec<HostEntry> = hosts.lock().unwrap().values().cloned().collect();
    for entry in &mut result {
        if entry.mac.is_empty()
            && let Ok(ip) = entry.ip.parse::<Ipv6Addr>()
            && let Some((_, mac)) = neighbor_cache.iter().find(|(cache_ip, _)| *cache_ip == ip)
        {
            entry.mac = mac.clone();
        }
    }
    result
}

/// Full host-discovery scan of an IPv6 range. Strategy scales with the
/// prefix length (plan D2):
///
/// - prefix >= [`V6_ENUM_MAX_PREFIX`] (at most 256 hosts): enumerate and
///   ICMPv6-ping every address (see [`ping_sweep_v6`]);
/// - shorter prefixes: neighbor-discovery mode — ICMPv6 multicast echo to
///   ff02::1 (all nodes) and ff02::2 (all routers) scoped to the
///   interface (Linux only), merged with passively captured NS/NA and the
///   kernel IPv6 neighbor cache ([`read_ipv6_neighbor_cache`]); off-Linux
///   the neighbor-cache read is the only source and returns empty.
///
/// MAC resolution mirrors the v4 flow (plan D3): an `NdpListener` (Linux
/// only) captures NS/NA on the datalink channel in both modes, every
/// alive host is ND-solicited with retries, and the kernel neighbor cache
/// is the fallback. Vendors come from the MAC OUI.
pub async fn scan_hosts_v6(
    cidr: &Ipv6Cidr,
    interface: &NetworkInterface,
    options: &DiscoveryOptions,
) -> Result<Vec<HostEntry>> {
    let start = Instant::now();
    let oui = load_oui();

    let hosts: Arc<Mutex<BTreeMap<Ipv6Addr, HostEntry>>> = Arc::new(Mutex::new(BTreeMap::new()));

    // -- NS/NA capture on the datalink channel (Linux only), running
    // alongside the sweep in both modes
    #[cfg(target_os = "linux")]
    let listener = ndp::NdpListener::start(interface)?;

    if cidr.network_length() >= V6_ENUM_MAX_PREFIX {
        // -- small range: unicast ping every address and ND-solicit each
        // alive host (mirrors the v4 ARP retries in `scan_hosts_v4`)
        let hosts_for_sweep = hosts.clone();
        #[cfg(target_os = "linux")]
        let interface_for_sweep = interface.clone();
        ping_sweep_v6(
            cidr,
            interface,
            options.ping_timeout,
            move |event| match event {
                PingEvent::Alive(IpAddr::V6(ip)) => {
                    register_alive_host(hosts_for_sweep.clone(), ip);

                    // -- ND resolution with the usual retry schedule
                    #[cfg(target_os = "linux")]
                    {
                        if let Some(source_addr) = ndp::pick_source_v6(&interface_for_sweep, ip) {
                            ndp::send_nd_with_retries(&interface_for_sweep, ip, source_addr);
                        }
                    }
                }
                PingEvent::Alive(IpAddr::V4(_)) => {}
                PingEvent::Done => {}
            },
        )
        .await?;
    } else {
        // -- large range: ICMPv6 multicast echo scoped to the interface.
        // Raw ICMPv6 multicast ping is Linux-only; off-Linux this mode
        // keeps only the neighbor cache read below (which returns empty
        // there).
        #[cfg(target_os = "linux")]
        {
            let interface_index = interface.index;
            let window = options.ping_timeout;
            let echo_hosts = match tokio::task::spawn_blocking(move || {
                ping6::multicast_echo(interface_index, window)
            })
            .await
            .map_err(|e| eyre!("Multicast ping task failed: {e}"))?
            {
                Ok(found) => found,
                // abort with the clear root-required error, consistent
                // with the NdpListener error path (`?`) above
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    return Err(root_required_abort_error());
                }
                // other setup failures keep the tolerant behavior: the
                // scan continues with NS/NA capture and the kernel
                // neighbor cache as sources
                Err(e) => {
                    log::warn!("ICMPv6 multicast echo setup failed: {e}");
                    Vec::new()
                }
            };
            let hosts_for_nd = hosts.clone();
            for ip in echo_hosts {
                register_alive_host(hosts_for_nd.clone(), ip);
            }

            // -- hook: merge passively captured NS/NA into the host map.
            // Peers resolving our source address (e.g. while answering the
            // multicast echo) emit solicitations carrying their MAC — hosts
            // that never answer multicast pings are discovered this way.
            let nd_map = listener.snapshot();
            merge_nd_snapshot(&hosts, nd_map, &real_hostname_resolver());
        }
    }

    // -- give DNS retries a chance to settle
    tokio::time::sleep(options.settle_time).await;

    // -- final merge. NS/NA captured during the settle window (freshest
    // source) fills missing MACs and must also INSERT hosts first seen via
    // NDP during that window, otherwise late discoveries would be dropped.
    // The kernel IPv6 neighbor cache (system-wide, filtered to the scanned
    // interface at read time) is the fallback and only fills MACs of known
    // hosts.
    #[cfg(target_os = "linux")]
    let mut result = finalize_v6_result(
        &hosts,
        listener.snapshot(),
        &read_ipv6_neighbor_cache(&interface.name),
        &real_hostname_resolver(),
    );
    #[cfg(not(target_os = "linux"))]
    let mut result: Vec<HostEntry> = hosts.lock().unwrap().values().cloned().collect();
    for entry in &mut result {
        if let (Some(oui), false) = (&oui, entry.mac.is_empty()) {
            entry.vendor = vendor_for_mac(oui, &entry.mac).unwrap_or_default();
        }
    }

    #[cfg(target_os = "linux")]
    listener.stop().await;

    log::debug!(
        "scan_hosts_v6: {} hosts in {} ms",
        result.len(),
        start.elapsed().as_millis()
    );

    result.sort_by(|a, b| {
        let a_ip: IpAddr = a.ip.parse().unwrap();
        let b_ip: IpAddr = b.ip.parse().unwrap();
        a_ip.cmp(&b_ip)
    });

    Ok(result)
}
