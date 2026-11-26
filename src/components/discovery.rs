use cidr::{IpCidr, Ipv6Cidr};
use color_eyre::eyre::Result;
use color_eyre::owo_colors::OwoColorize;
use dns_lookup::lookup_addr;

use pnet::datalink::NetworkInterface;
use pnet::util::MacAddr;

use core::str;
use ratatui::layout::Position;
use ratatui::{prelude::*, widgets::*};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::string;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc::{self, UnboundedSender};
use tokio::task::JoinHandle;

use super::Component;
#[cfg(target_os = "linux")]
use crate::scan_core::discovery::read_ipv6_neighbor_cache;
#[cfg(target_os = "linux")]
use crate::scan_core::{ndp, ping6};
use crate::{
    action::Action,
    components::packetdump::ArpPacketData,
    config::DEFAULT_BORDER_STYLE,
    enums::TabsEnum,
    layout::get_vertical_layout,
    mode::Mode,
    scan_core::discovery::{
        PingEvent, RAW_ICMPV6_ROOT_REQUIRED, is_root_required_abort, load_oui, ping_sweep,
        ping_sweep_v6, read_arp_cache, resolve_hostname, send_arp_request, vendor_for_mac,
    },
    tui::Frame,
    utils::{cidr_size_hint, count_ipv4_net_length, get_ips4_from_cidr},
};
use mac_oui::Oui;
use ratatui::crossterm::event::Event;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use tui_input::Input;
use tui_input::backend::crossterm::EventHandler;

static POOL_SIZE: usize = 32;
static INPUT_SIZE: usize = 30;
static DEFAULT_IP: &str = "192.168.1.0/24";
const SPINNER_SYMBOLS: [&str; 6] = ["⠷", "⠯", "⠟", "⠻", "⠽", "⠾"];

/// Status label shown in the table title while a v6 scan of a large prefix
/// runs (there is no per-host progress to count in that mode).
const V6_ND_STATUS: &str = "neighbor discovery (large prefix)";
/// At most this many hosts are enumerated address-by-address in a v6 scan
/// (/120 or longer); shorter prefixes use neighbor discovery — mirrors
/// `scan_core::discovery::V6_ENUM_MAX_PREFIX`.
const V6_ENUM_MAX_HOSTS: u64 = 256;
/// How long the ff02::1 multicast echo collects answers in
/// neighbor-discovery mode.
const V6_MULTICAST_WINDOW: Duration = Duration::from_secs(2);
/// Settle time before the MAC merge at v6 scan end (NS/NA capture and the
/// 1s/2s/3s ND retries need a moment after discovery finishes).
const V6_SETTLE: Duration = Duration::from_secs(3);

#[derive(Clone, Debug, PartialEq)]
pub struct ScannedIp {
    pub ip: String,
    pub mac: String,
    pub hostname: String,
    pub vendor: String,
}

/// Which strategy a v6 scan uses, decided from the host count the CIDR
/// spans (`cidr_size_hint`): enumerated for at most 256 hosts (/120 or
/// longer), neighbor discovery for everything shorter (incl. ::/0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum V6ScanMode {
    Enumerated,
    NeighborDiscovery,
}

fn v6_scan_mode(cidr: &Ipv6Cidr) -> V6ScanMode {
    match cidr_size_hint(IpCidr::V6(*cidr)) {
        Some(hosts) if hosts <= V6_ENUM_MAX_HOSTS => V6ScanMode::Enumerated,
        _ => V6ScanMode::NeighborDiscovery,
    }
}

/// Parse a discovery-tab CIDR input: "192.168.1.0/24", a bare IPv4
/// (treated as /32), "2001:db8::/32", a bare IPv6 (treated as /128), any
/// of those with a trailing `%interface` zone for link-local scope (e.g.
/// "fe80::/64%eno1"). Mirrors the CLI `parse_cidr` semantics: the zone,
/// when present, must name an existing interface and is stripped before
/// the CIDR parse. Returns the CIDR plus the zone (v6 interface
/// selection).
fn parse_cidr_with_zone(input: &str) -> Result<(IpCidr, Option<String>), String> {
    let (addr_part, zone) = match input.split_once('%') {
        None => (input, None),
        Some((addr_part, zone)) => {
            if zone.is_empty() {
                return Err(format!(
                    "Invalid input '{input}': missing interface name after '%'"
                ));
            }
            if !pnet::datalink::interfaces().iter().any(|i| i.name == zone) {
                return Err(format!("Interface '{zone}' (zone of '{input}') not found"));
            }
            (addr_part, Some(zone.to_string()))
        }
    };
    if let Ok(cidr) = addr_part.parse::<IpCidr>() {
        return Ok((cidr, zone));
    }
    if let Ok(ip) = addr_part.parse::<IpAddr>() {
        return Ok((IpCidr::new_host(ip), zone));
    }
    Err(format!("Invalid CIDR or IP address '{input}'"))
}

/// Sort scanned rows by IP — std `Ord` orders IPv4 before IPv6 and
/// numerically within a family, so mixed tables stay grouped.
fn sort_scanned_ips(ips: &mut [ScannedIp]) {
    ips.sort_by(|a, b| {
        let a_ip: IpAddr = a.ip.parse::<IpAddr>().unwrap();
        let b_ip: IpAddr = b.ip.parse::<IpAddr>().unwrap();
        a_ip.cmp(&b_ip)
    });
}

/// Bridge between the spawned v6 scan task and the component. The fixed
/// `Action` set has no v6 variants (and `Action::Error` would quit the
/// app), so the task pushes discovered rows and scan completion into this
/// shared overlay; the component drains it on `Action::Tick`.
#[derive(Default)]
struct ScanOverlay {
    /// Discovered rows (inserted by the component) and captured-NS/NA MAC
    /// fills (merged fill-only).
    rows: Vec<ScannedIp>,
    /// Inline scan error from the task (e.g. raw ICMPv6 needs root),
    /// drained on Tick into the component's `scan_error` — the same inline
    /// mechanism as setup errors (never `Action::Error`, which quits the
    /// app).
    error: Option<String>,
    /// Set by the task when the scan finished — sweep + settle in
    /// enumerated mode, multicast window + settle in ND mode. Completion
    /// is always task-controlled so scan-end always fires.
    done: bool,
}

pub struct Discovery {
    active_tab: TabsEnum,
    active_interface: Option<NetworkInterface>,
    action_tx: Option<UnboundedSender<Action>>,
    scanned_ips: Vec<ScannedIp>,
    ip_num: i32,
    input: Input,
    cidr: Option<IpCidr>,
    /// `%interface` zone parsed from the input — selects the interface a
    /// v6 scan runs on. Mirrors the CLI, where the zone interface is used
    /// when `--interface` is absent: the TUI preselects the active
    /// interface, so an explicit zone naming a different interface wins.
    v6_zone: Option<String>,
    /// Inline error for v6 scan setup problems (e.g. no IPv6 address on
    /// the interface). Rendered like `cidr_error` — `Action::Error` quits
    /// the app and must not be used for this.
    scan_error: Option<String>,
    /// Status label shown in the table title while a v6
    /// neighbor-discovery scan runs.
    scan_status: Option<String>,
    /// Bridge to the spawned v6 scan task (see [`ScanOverlay`]).
    scan_overlay: Arc<Mutex<ScanOverlay>>,
    /// Name of the interface the running v6 scan uses (the settle-time
    /// neighbor-cache read is filtered by it).
    #[cfg(target_os = "linux")]
    v6_scan_interface: Option<String>,
    /// Component-owned NS/NA listener for the running v6 scan. Kept here
    /// instead of inside the task so an aborted scan cannot leak its
    /// blocking thread — the settle merge at scan end reads its snapshot
    /// and stops it.
    #[cfg(target_os = "linux")]
    v6_listener: Option<ndp::NdpListener>,
    cidr_error: bool,
    is_scanning: bool,
    mode: Mode,
    task: JoinHandle<()>,
    oui: Option<Oui>,
    table_state: TableState,
    scrollbar_state: ScrollbarState,
    spinner_index: usize,
}

impl Default for Discovery {
    fn default() -> Self {
        Self::new()
    }
}

impl Discovery {
    pub fn new() -> Self {
        Self {
            active_tab: TabsEnum::Discovery,
            active_interface: None,
            task: tokio::spawn(async {}),
            action_tx: None,
            scanned_ips: Vec::new(),
            ip_num: 0,
            input: Input::default().with_value(String::from(DEFAULT_IP)),
            cidr: None,
            v6_zone: None,
            scan_error: None,
            scan_status: None,
            scan_overlay: Arc::new(Mutex::new(ScanOverlay::default())),
            #[cfg(target_os = "linux")]
            v6_scan_interface: None,
            #[cfg(target_os = "linux")]
            v6_listener: None,
            cidr_error: false,
            is_scanning: false,
            mode: Mode::Normal,
            oui: None,
            table_state: {
                let mut state = TableState::default();
                state.select(Some(0));
                state
            },
            scrollbar_state: ScrollbarState::new(0),
            spinner_index: 0,
        }
    }

    pub fn get_scanned_ips(&self) -> &Vec<ScannedIp> {
        &self.scanned_ips
    }

    fn set_cidr(&mut self, cidr_str: String, scan: bool) {
        match parse_cidr_with_zone(&cidr_str) {
            Ok((ip_cidr, zone)) => {
                self.cidr = Some(ip_cidr);
                self.v6_zone = zone;
                if scan {
                    self.scan();
                }
            }
            Err(_) => {
                if let Some(tx) = &self.action_tx {
                    tx.clone().send(Action::CidrError).unwrap();
                }
            }
        }
    }

    fn reset_scan(&mut self) {
        self.scanned_ips.clear();
        self.ip_num = 0;
    }

    // fn scan(&mut self) {
    //     self.reset_scan();

    //     if let Some(cidr) = self.cidr {
    //         self.is_scanning = true;
    //         let tx = self.action_tx.as_ref().unwrap().clone();
    //         self.task = tokio::spawn(async move {
    //             let ips = get_ips4_from_cidr(cidr);
    //             let chunks: Vec<_> = ips.chunks(POOL_SIZE).collect();
    //             for chunk in chunks {
    //                 let tasks: Vec<_> = chunk
    //                     .iter()
    //                     .map(|&ip| {
    //                         let tx = tx.clone();
    //                         let closure = || async move {
    //                             let client =
    //                                 Client::new(&Config::default()).expect("Cannot create client");
    //                             let payload = [0; 56];
    //                             let mut pinger = client
    //                                 .pinger(IpAddr::V4(ip), PingIdentifier(random()))
    //                                 .await;
    //                             pinger.timeout(Duration::from_secs(2));

    //                             match pinger.ping(PingSequence(2), &payload).await {
    //                                 Ok((IcmpPacket::V4(packet), dur)) => {
    //                                     tx.send(Action::PingIp(packet.get_real_dest().to_string()))
    //                                         .unwrap_or_default();
    //                                     tx.send(Action::CountIp).unwrap_or_default();
    //                                 }
    //                                 Ok(_) => {
    //                                     tx.send(Action::CountIp).unwrap_or_default();
    //                                 }
    //                                 Err(_) => {
    //                                     tx.send(Action::CountIp).unwrap_or_default();
    //                                 }
    //                             }
    //                         };
    //                         task::spawn(closure())
    //                     })
    //                     .collect();

    //                 let _ = join_all(tasks).await;
    //             }
    //         });
    //     };
    // }

    fn scan(&mut self) {
        self.reset_scan();

        // Abort any previously running scan task to prevent stale tasks from
        // sending actions after a new scan starts.
        if !self.task.is_finished() {
            self.task.abort();
        }

        // -- fresh v6 overlay and no lingering NS/NA listener from an
        // aborted v6 scan; clear stale inline errors / status labels
        *self.scan_overlay.lock().unwrap() = ScanOverlay::default();
        #[cfg(target_os = "linux")]
        self.stop_v6_listener();
        self.scan_error = None;
        self.scan_status = None;

        let Some(cidr) = self.cidr.clone() else {
            return;
        };
        match cidr {
            IpCidr::V4(cidr) => {
                self.is_scanning = true;

                let tx = self.action_tx.clone().unwrap();

                // -- ping sweep now lives in scan_core::discovery; the component
                // just translates core events into actions.
                self.task = tokio::spawn(async move {
                    let on_event = move |event: PingEvent| match event {
                        PingEvent::Alive(ip) => {
                            let _ = tx.send(Action::PingIp(ip.to_string()));
                            let _ = tx.send(Action::CountIp);
                        }
                        PingEvent::Done => {
                            let _ = tx.send(Action::CountIp);
                        }
                    };
                    let _ = ping_sweep(&cidr, Duration::from_secs(2), on_event).await;
                });
            }
            IpCidr::V6(cidr) => self.scan_v6(cidr),
        };
    }

    /// IPv6 scan flow. Interface selection mirrors the CLI: the `%zone`
    /// from the input names the interface to scan on (the CLI uses the
    /// zone interface when `--interface` is absent; the TUI preselects the
    /// active interface, so an explicit zone naming a different interface
    /// wins for the v6 scan). The chosen interface must have an IPv6
    /// address — otherwise the scan is skipped with an inline error
    /// (`Action::Error` quits the app, so it is never used here).
    fn scan_v6(&mut self, cidr: Ipv6Cidr) {
        // -- clear stale scanning state from an aborted previous scan; the
        // flag goes back on only once validation passed and the task runs
        self.is_scanning = false;

        let interface = match self.v6_zone.as_deref() {
            Some(zone_name) => {
                match pnet::datalink::interfaces()
                    .into_iter()
                    .find(|i| i.name == zone_name)
                {
                    Some(interface) => interface,
                    None => {
                        self.scan_error =
                            Some(format!("Interface '{zone_name}' not found — scan skipped"));
                        return;
                    }
                }
            }
            None => match self.active_interface.clone() {
                Some(interface) => interface,
                None => {
                    self.scan_error = Some("No active interface — scan skipped".to_string());
                    return;
                }
            },
        };
        if !interface.ips.iter().any(|ip| ip.is_ipv6()) {
            self.scan_error = Some(format!(
                "Interface '{}' has no IPv6 address — scan skipped",
                interface.name
            ));
            return;
        }

        // -- NS/NA capture alongside the scan (Linux only, best-effort:
        // the datalink channel needs root/CAP_NET_RAW)
        #[cfg(target_os = "linux")]
        {
            self.v6_scan_interface = Some(interface.name.clone());
            self.v6_listener = ndp::NdpListener::start(&interface).ok();
        }

        self.is_scanning = true;
        let overlay = self.scan_overlay.clone();
        let tx = self.action_tx.clone().unwrap();

        match v6_scan_mode(&cidr) {
            V6ScanMode::Enumerated => self.spawn_v6_enumerated(cidr, interface, overlay, tx),
            V6ScanMode::NeighborDiscovery => {
                // -- no per-host progress exists in this mode; show what is
                // happening instead of a counter so it doesn't look hung
                self.scan_status = Some(V6_ND_STATUS.to_string());
                self.spawn_v6_neighbor_discovery(interface.index, overlay);
            }
        }
    }

    /// Enumerated v6 scan (prefix /120 or longer, at most 256 hosts):
    /// streams `ping_sweep_v6` events into the same actions the v4 sweep
    /// uses — rows via `PingIp`, progress via `CountIp` (one count per
    /// pinged address) — and ND-solicits each alive host so its MAC lands
    /// in the listener / kernel cache during the settle window.
    /// Completion is task-controlled: sweep + settle, then `overlay.done`.
    fn spawn_v6_enumerated(
        &mut self,
        cidr: Ipv6Cidr,
        interface: NetworkInterface,
        overlay: Arc<Mutex<ScanOverlay>>,
        tx: UnboundedSender<Action>,
    ) {
        self.task = tokio::spawn(async move {
            #[cfg(target_os = "linux")]
            let interface_for_events = interface.clone();
            let on_event = move |event: PingEvent| match event {
                PingEvent::Alive(IpAddr::V6(ip)) => {
                    let _ = tx.send(Action::PingIp(ip.to_string()));
                    // -- ND-solicit the alive host so its MAC shows up in
                    // the NS/NA capture during the settle window
                    #[cfg(target_os = "linux")]
                    if let Some(source_addr) = ndp::pick_source_v6(&interface_for_events, ip) {
                        ndp::send_nd_with_retries(&interface_for_events, ip, source_addr);
                    }
                }
                PingEvent::Alive(IpAddr::V4(_)) => {}
                PingEvent::Done => {
                    let _ = tx.send(Action::CountIp);
                }
            };
            // other errors keep the degraded behavior: the scan
            // completes with whatever the sweep found
            if let Err(e) = ping_sweep_v6(&cidr, &interface, Duration::from_secs(2), on_event).await
                && is_root_required_abort(&e)
            {
                // raw ICMPv6 socket without privileges — surface inline
                // (never Action::Error, which quits the app) and finish
                // immediately; there is nothing to settle
                let mut overlay_guard = overlay.lock().unwrap();
                overlay_guard.error = Some(RAW_ICMPV6_ROOT_REQUIRED.to_string());
                overlay_guard.done = true;
                return;
            }

            // -- give NS/NA capture and the 1s/2s/3s ND retries (plus the
            // component-side settle merge) a chance to settle
            tokio::time::sleep(V6_SETTLE).await;
            overlay.lock().unwrap().done = true;
        });
    }

    /// Neighbor-discovery v6 scan (prefix shorter than /120, incl. ::/0):
    /// never materializes the address list — an ICMPv6 multicast echo to
    /// ff02::1 (Linux) wakes the LAN while the NS/NA listener captures
    /// peers; discovered rows land in the overlay and MACs merge at settle
    /// time (component-side, from the listener + kernel neighbor cache).
    fn spawn_v6_neighbor_discovery(
        &mut self,
        interface_index: u32,
        overlay: Arc<Mutex<ScanOverlay>>,
    ) {
        self.task = tokio::spawn(async move {
            // -- the multicast echo blocks for the window — run it on a
            // blocking thread. Linux only: raw ICMPv6 multicast is not
            // available off-Linux, where the (empty) neighbor-cache read in
            // the settle merge is the only source.
            #[cfg(target_os = "linux")]
            let echo_hosts = {
                let window = V6_MULTICAST_WINDOW;
                match tokio::task::spawn_blocking(move || {
                    ping6::multicast_echo(interface_index, window)
                })
                .await
                {
                    Ok(Ok(found)) => found,
                    Ok(Err(e)) if e.kind() == ErrorKind::PermissionDenied => {
                        // raw ICMPv6 socket without privileges — surface
                        // inline (never Action::Error) and finish
                        // immediately; there is nothing to settle
                        let mut overlay_guard = overlay.lock().unwrap();
                        overlay_guard.error = Some(RAW_ICMPV6_ROOT_REQUIRED.to_string());
                        overlay_guard.done = true;
                        return;
                    }
                    // other setup failures and join errors keep the
                    // degraded behavior: empty result, settle merge still
                    // runs (same as the previous unwrap_or_default)
                    Ok(Err(_)) | Err(_) => Vec::new(),
                }
            };
            #[cfg(not(target_os = "linux"))]
            let echo_hosts: Vec<Ipv6Addr> = Vec::new();

            // -- let peers answering the echo emit NS/NA (captured by the
            // listener) before the settle merge
            tokio::time::sleep(V6_SETTLE).await;

            {
                let mut overlay_guard = overlay.lock().unwrap();
                for ip in echo_hosts {
                    overlay_guard.rows.push(ScannedIp {
                        ip: ip.to_string(),
                        mac: String::new(),
                        hostname: String::new(),
                        vendor: String::new(),
                    });
                }
            }
            overlay.lock().unwrap().done = true;
        });
    }

    fn process_mac(&mut self, arp_data: ArpPacketData) {
        // Only accept ARP responses (not requests)
        if arp_data.operation == pnet::packet::arp::ArpOperations::Reply {
            if let Some(n) = self
                .scanned_ips
                .iter_mut()
                .find(|item| item.ip == arp_data.sender_ip.to_string())
            {
                n.mac = arp_data.sender_mac.to_string();

                if let Some(oui) = &self.oui {
                    let oui_res = oui.lookup_by_mac(&n.mac);
                    if let Ok(Some(oui_res)) = oui_res {
                        let cn = oui_res.company_name.clone();
                        n.vendor = cn;
                    }
                }
            }
        }
    }

    /// Try to get MAC from the system's ARP cache (/proc/net/arp on Linux)
    fn try_arp_cache(&mut self) {
        for (ip_str, hw_addr_str) in read_arp_cache() {
            // Check if this is a known scanned IP
            if let Some(n) = self.scanned_ips.iter_mut().find(|item| item.ip == ip_str) {
                // Only use if we don't have a MAC yet, or it's currently empty
                if n.mac.is_empty() {
                    n.mac = hw_addr_str;

                    if let Some(oui) = &self.oui {
                        let oui_res = oui.lookup_by_mac(&n.mac);
                        if let Ok(Some(oui_res)) = oui_res {
                            let cn = oui_res.company_name.clone();
                            n.vendor = cn;
                        }
                    }
                }
            }
        }
    }

    /// Send ARP request for a specific IP and schedule retries if no response
    fn send_arp_with_retry(&mut self, ip: &str) {
        // Send another ARP request (blocking I/O — run on dedicated thread)
        if let Ok(ipv4) = ip.parse::<Ipv4Addr>() {
            if let Some(intf) = &self.active_interface {
                let intf_clone = intf.clone();
                tokio::task::spawn_blocking(move || {
                    send_arp_request(&intf_clone, ipv4);
                });
            }
        }
        // Try reading from kernel ARP cache as fallback
        self.try_arp_cache();
    }

    /// Send an ARP request for `ip` and schedule ArpRetry actions at 1s, 2s, 3s
    fn start_arp_resolution(&mut self, ip: &str) {
        self.send_arp_with_retry(ip);

        // Schedule retries at 1s, 2s, 3s if no ARP response received
        let ip_clone = ip.to_string();
        let tx = self.action_tx.clone();

        for delay_secs in [1u64, 2, 3] {
            let tx = tx.clone();
            let ip = ip_clone.clone();
            let delay = Duration::from_secs(delay_secs);

            let tx_inner = tx.clone().unwrap();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = tx_inner.send(Action::ArpRetry(ip));
            });
        }
    }

    fn process_hostname_retry(&self, ip: String) {
        let tx = self.action_tx.as_ref().unwrap().clone();

        // Spawn a delayed retry task for reverse DNS lookup.
        // lookup_addr is a blocking syscall — run it on a dedicated thread.
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let hip: IpAddr = ip.parse().unwrap();
            let host = tokio::task::spawn_blocking(move || lookup_addr(&hip).unwrap_or_default())
                .await
                .unwrap_or_default();
            if !host.is_empty() {
                let _ = tx.send(Action::HostnameUpdate(ip, host));
            }
        });
    }

    /// Vendor company name for a MAC via the loaded OUI database (empty
    /// when unknown or no database).
    fn vendor_for(&self, mac: &str) -> String {
        self.oui
            .as_ref()
            .and_then(|oui| vendor_for_mac(oui, mac))
            .unwrap_or_default()
    }

    /// Merge one row coming from the v6 scan overlay: MAC fills never
    /// overwrite (same rule as the ARP path); newly discovered hosts are
    /// inserted, sorted in and get a non-blocking reverse-DNS lookup like
    /// the v4 flow in `process_ip`.
    fn merge_v6_row(&mut self, row: ScannedIp) {
        let vendor = self.vendor_for(&row.mac);
        if let Some(entry) = self.scanned_ips.iter_mut().find(|item| item.ip == row.ip) {
            if !row.mac.is_empty() && entry.mac.is_empty() {
                entry.mac = row.mac.clone();
                entry.vendor = vendor;
            }
            return;
        }

        // -- reverse DNS for the newly discovered host (non-blocking, same
        // shape as the v4 flow)
        let ip = row.ip.clone();
        if let Some(tx) = self.action_tx.clone() {
            tokio::spawn(async move {
                if let Ok(hip) = ip.parse::<IpAddr>()
                    && let Some(host) = resolve_hostname(hip).await
                {
                    let _ = tx.send(Action::HostnameUpdate(ip, host));
                }
            });
        }
        self.scanned_ips.push(row);
        sort_scanned_ips(&mut self.scanned_ips);
        self.set_scrollbar_height();
    }

    /// Kernel neighbor-cache MAC fill from the v6 settle merge: fill-only,
    /// the cache never registers hosts (mirrors the CLI scan).
    fn apply_v6_cache_fill(&mut self, ip: &str, mac: &str) {
        let vendor = self.vendor_for(mac);
        if let Some(entry) = self.scanned_ips.iter_mut().find(|item| item.ip == ip)
            && entry.mac.is_empty()
        {
            entry.mac = mac.to_string();
            entry.vendor = vendor;
        }
    }

    /// Drain the v6 scan overlay (runs on `Action::Tick`, which flows
    /// continuously): merge pushed rows, and on task-controlled completion
    /// run the settle merge (NS/NA listener + kernel neighbor cache), stop
    /// the listener and finish the scan.
    fn apply_scan_overlay(&mut self) {
        let (rows, done, error) = {
            let mut overlay = self.scan_overlay.lock().unwrap();
            let rows = std::mem::take(&mut overlay.rows);
            let error = std::mem::take(&mut overlay.error);
            (rows, std::mem::take(&mut overlay.done), error)
        };

        // -- inline scan error from the task (same mechanism as the setup
        // errors in `scan_v6` — never Action::Error)
        if let Some(message) = error {
            self.scan_error = Some(message);
        }

        for row in rows {
            self.merge_v6_row(row);
        }

        if done {
            #[cfg(target_os = "linux")]
            self.settle_merge_v6();
            self.is_scanning = false;
            self.scan_status = None;
            #[cfg(target_os = "linux")]
            self.stop_v6_listener();
        }
    }

    /// Settle merge at v6 scan end: captured NS/NA (inserts NDP-only
    /// discovered hosts, fills MACs of known ones) + kernel neighbor cache
    /// (fill-only). Mirrors the CLI's final merge.
    #[cfg(target_os = "linux")]
    fn settle_merge_v6(&mut self) {
        let snapshot = self
            .v6_listener
            .as_ref()
            .map(|listener| listener.snapshot())
            .unwrap_or_default();
        for (ip, mac) in snapshot {
            self.merge_v6_row(ScannedIp {
                ip: ip.to_string(),
                mac: mac.to_string(),
                hostname: String::new(),
                vendor: String::new(),
            });
        }
        let interface_name = self
            .v6_scan_interface
            .clone()
            .or_else(|| self.active_interface.as_ref().map(|i| i.name.clone()))
            .unwrap_or_default();
        for (ip, mac) in read_ipv6_neighbor_cache(&interface_name) {
            self.apply_v6_cache_fill(&ip.to_string(), &mac);
        }
    }

    /// Stop the NS/NA listener, if one is running. `stop` awaits the
    /// listener thread (async) — run it detached; the stop flag alone
    /// makes the thread exit at its next read timeout.
    #[cfg(target_os = "linux")]
    fn stop_v6_listener(&mut self) {
        if let Some(listener) = self.v6_listener.take() {
            tokio::spawn(listener.stop());
        }
    }

    fn process_ip(&mut self, ip: &str) {
        // Send ARP request to get MAC address (now runs on blocking thread).
        // ARP is v4-only — v6 rows get their MAC from the NS/NA listener /
        // neighbor-cache merge at settle time.
        if ip.parse::<Ipv4Addr>().is_ok() {
            self.start_arp_resolution(ip);
        }

        // Do the initial DNS lookup asynchronously on a blocking thread.
        // The IP is added immediately with empty hostname; the retry mechanism
        // will fill it in ~3s later. This avoids blocking the event loop.
        let tx = self.action_tx.as_ref().unwrap().clone();
        let ip_clone = ip.to_string();
        tokio::spawn(async move {
            let hip: IpAddr = ip_clone.parse().unwrap();
            let host = tokio::task::spawn_blocking(move || lookup_addr(&hip).unwrap_or_default())
                .await
                .unwrap_or_default();
            if !host.is_empty() {
                let _ = tx.send(Action::HostnameUpdate(ip_clone, host));
            }
        });

        // Add the IP immediately (hostname will be filled in by the async DNS lookup above)
        if let Some(n) = self.scanned_ips.iter_mut().find(|item| item.ip == ip) {
            n.ip = ip.to_string();
        } else {
            self.scanned_ips.push(ScannedIp {
                ip: ip.to_string(),
                mac: String::new(),
                hostname: String::new(),
                vendor: String::new(),
            });

            // -- sorted by IpAddr: std Ord keeps IPv4 before IPv6 (same
            // order as before for v4-only tables)
            sort_scanned_ips(&mut self.scanned_ips);
        }

        self.set_scrollbar_height();
    }

    fn set_active_subnet(&mut self, intf: &NetworkInterface) {
        let ipv4 = intf.ips.iter().find(|ip| ip.is_ipv4());
        if let Some(ip_network) = ipv4 {
            let cidr_str = format!("{}/{}", ip_network.network(), ip_network.prefix());
            self.input = Input::default().with_value(cidr_str.clone());
            self.set_cidr(cidr_str, false);
        }
    }

    fn set_scrollbar_height(&mut self) {
        let mut ip_len = 0;
        if !self.scanned_ips.is_empty() {
            ip_len = self.scanned_ips.len() - 1;
        }
        self.scrollbar_state = self.scrollbar_state.content_length(ip_len);
    }

    fn previous_in_table(&mut self) {
        let index = match self.table_state.selected() {
            Some(index) => {
                if index == 0 {
                    if self.scanned_ips.is_empty() {
                        0
                    } else {
                        self.scanned_ips.len() - 1
                    }
                } else {
                    index - 1
                }
            }
            None => 0,
        };
        self.table_state.select(Some(index));
        self.scrollbar_state = self.scrollbar_state.position(index);
    }

    fn next_in_table(&mut self) {
        let index = match self.table_state.selected() {
            Some(index) => {
                let mut s_ip_len = 0;
                if !self.scanned_ips.is_empty() {
                    s_ip_len = self.scanned_ips.len() - 1;
                }
                if index >= s_ip_len { 0 } else { index + 1 }
            }
            None => 0,
        };
        self.table_state.select(Some(index));
        self.scrollbar_state = self.scrollbar_state.position(index);
    }

    fn make_table<'a>(
        scanned_ips: &'a Vec<ScannedIp>,
        cidr: Option<IpCidr>,
        ip_num: i32,
        is_scanning: bool,
        scan_status: Option<&'a str>,
    ) -> Table<'a> {
        let header = Row::new(vec!["ip", "mac", "hostname", "vendor"])
            .style(Style::default().fg(Color::Yellow))
            .top_margin(1)
            .bottom_margin(1);
        let mut rows = Vec::new();
        let cidr_length: u64 = match cidr {
            Some(IpCidr::V4(c)) => count_ipv4_net_length(c.network_length() as u32) as u64,
            // v6: host-count hint (None for huge prefixes — ND mode shows
            // the status label instead of a counter)
            Some(IpCidr::V6(c)) => cidr_size_hint(IpCidr::V6(c)).unwrap_or(0),
            None => 0,
        };

        for sip in scanned_ips {
            let ip = &sip.ip;
            rows.push(Row::new(vec![
                Cell::from(Span::styled(
                    format!("{ip:<2}"),
                    Style::default().fg(Color::Blue),
                )),
                Cell::from(sip.mac.as_str().green()),
                Cell::from(sip.hostname.as_str()),
                Cell::from(sip.vendor.as_str().yellow()),
            ]));
        }

        let mut scan_title = vec![
            Span::styled("|", Style::default().fg(Color::Yellow)),
            "◉ ".green(),
            Span::styled(
                format!("{}", scanned_ips.len()),
                Style::default().fg(Color::Red),
            ),
            Span::styled("|", Style::default().fg(Color::Yellow)),
        ];
        if is_scanning {
            scan_title.push(" ⣿(".yellow());
            if let Some(status) = scan_status {
                // neighbor-discovery mode has no per-host progress — show
                // what the scan is doing instead so it doesn't look hung
                scan_title.push(format!("{status}").red());
            } else {
                scan_title.push(format!("{}", ip_num).red());
                scan_title.push(format!("/{}", cidr_length).green());
            }
            scan_title.push(")".yellow());
        }

        let table = Table::new(
            rows,
            [
                Constraint::Length(16),
                Constraint::Length(19),
                Constraint::Fill(1),
                Constraint::Fill(1),
            ],
        )
        .header(header)
        .block(
            Block::default()
                .title_top(Line::from("|Discovery|").yellow().right_aligned())
                .title_bottom(
                    Line::from(vec![
                        Span::styled("|", Style::default().fg(Color::Yellow)),
                        Span::styled(
                            "e",
                            Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
                        ),
                        Span::styled("xport data", Style::default().fg(Color::Yellow)),
                        Span::styled("|", Style::default().fg(Color::Yellow)),
                    ])
                    .left_aligned(),
                )
                .title_top(Line::from(scan_title).left_aligned())
                .title_bottom(
                    Line::from(vec![
                        Span::styled("|", Style::default().fg(Color::Yellow)),
                        String::from(char::from_u32(0x25b2).unwrap_or('>')).red(),
                        String::from(char::from_u32(0x25bc).unwrap_or('>')).red(),
                        Span::styled("select|", Style::default().fg(Color::Yellow)),
                    ])
                    .right_aligned(),
                )
                .border_style(Style::default().fg(Color::Rgb(100, 100, 100)))
                .borders(Borders::ALL)
                .border_type(DEFAULT_BORDER_STYLE),
        )
        .highlight_symbol(String::from(char::from_u32(0x25b6).unwrap_or('>')).red())
        .column_spacing(1);
        table
    }

    pub fn make_scrollbar<'a>() -> Scrollbar<'a> {
        let scrollbar = Scrollbar::default()
            .orientation(ScrollbarOrientation::VerticalRight)
            .style(Style::default().fg(Color::Rgb(100, 100, 100)))
            .begin_symbol(None)
            .end_symbol(None);
        scrollbar
    }

    fn make_input(&self, scroll: usize) -> Paragraph<'_> {
        let input = Paragraph::new(self.input.value())
            .style(Style::default().fg(Color::Green))
            .scroll((0, scroll as u16))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(match self.mode {
                        Mode::Input => Style::default().fg(Color::Green),
                        Mode::Normal => Style::default().fg(Color::Rgb(100, 100, 100)),
                    })
                    .border_type(DEFAULT_BORDER_STYLE)
                    .title_bottom(
                        Line::from(vec![
                            Span::raw("|"),
                            Span::styled(
                                "i",
                                Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
                            ),
                            Span::styled("nput", Style::default().fg(Color::Yellow)),
                            Span::raw("/"),
                            Span::styled(
                                "ESC",
                                Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
                            ),
                            Span::raw("|"),
                        ])
                        .right_aligned(),
                    )
                    .title_bottom(
                        Line::from(vec![
                            Span::raw("|"),
                            Span::styled(
                                "s",
                                Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
                            ),
                            Span::styled("can", Style::default().fg(Color::Yellow)),
                            Span::raw("|"),
                        ])
                        .left_aligned(),
                    ),
            );
        input
    }

    fn make_error<'a>(&self, message: &'a str) -> Paragraph<'a> {
        let error = Paragraph::new(message)
            .style(Style::default().fg(Color::Red))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_type(BorderType::Double)
                    .border_style(Style::default().fg(Color::Red)),
            );
        error
    }

    fn make_spinner(&self) -> Span<'_> {
        let spinner = SPINNER_SYMBOLS[self.spinner_index];
        Span::styled(
            format!("{spinner}scanning.."),
            Style::default().fg(Color::Yellow),
        )
    }
}

impl Component for Discovery {
    fn init(&mut self, area: Size) -> Result<()> {
        if self.cidr.is_none() {
            self.set_cidr(String::from(DEFAULT_IP), false);
        }
        // -- init oui with embedded fresh database (via scan_core)
        self.oui = load_oui();
        Ok(())
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn register_action_handler(&mut self, tx: UnboundedSender<Action>) -> Result<()> {
        self.action_tx = Some(tx);
        Ok(())
    }

    fn handle_key_events(&mut self, key: KeyEvent) -> Result<Option<Action>> {
        if self.active_tab == TabsEnum::Discovery {
            let action = match self.mode {
                Mode::Normal => return Ok(None),
                Mode::Input => match key.code {
                    KeyCode::Enter => {
                        if let Some(sender) = &self.action_tx {
                            self.set_cidr(self.input.value().to_string(), true);
                        }
                        Action::ModeChange(Mode::Normal)
                    }
                    _ => {
                        self.input
                            .handle_event(&ratatui::crossterm::event::Event::Key(key));
                        return Ok(None);
                    }
                },
            };
            Ok(Some(action))
        } else {
            Ok(None)
        }
    }

    fn update(&mut self, action: Action) -> Result<Option<Action>> {
        if self.is_scanning {
            if let Action::Tick = action {
                let mut s_index = self.spinner_index + 1;
                s_index %= SPINNER_SYMBOLS.len() - 1;
                self.spinner_index = s_index;
            }
        }

        // -- custom actions
        if let Action::PingIp(ref ip) = action {
            self.process_ip(ip);
        }
        // -- hostname retry update
        if let Action::HostnameUpdate(ref ip, ref host) = action {
            if let Some(n) = self.scanned_ips.iter_mut().find(|item| item.ip == *ip) {
                n.hostname = host.clone();
            }
        }
        // -- v6 scan task → component bridge: discovered rows, MAC fills
        // and completion arrive through the overlay (the fixed Action set
        // has no v6 variants)
        if let Action::Tick = action {
            self.apply_scan_overlay();
        }

        // -- count IPs
        if let Action::CountIp = action {
            self.ip_num += 1;

            // -- expected total for the progress display. v4 keeps the
            // prefix-length formula; for v6 `count_ipv4_net_length`
            // overflows on short prefixes and completion is task-controlled
            // via the scan overlay anyway, so the sentinel just keeps the
            // equality check from firing.
            let ip_count = match self.cidr {
                Some(cidr) => match cidr {
                    IpCidr::V4(cidr) => count_ipv4_net_length(cidr.network_length() as u32) as i32,
                    IpCidr::V6(_) => i32::MAX,
                },
                None => 0,
            };

            if self.ip_num == ip_count {
                self.is_scanning = false;
            }
        }
        // -- CIDR error
        if let Action::CidrError = action {
            self.cidr_error = true;
        }
        // -- ARP packet recieved
        if let Action::ArpRecieve(ref arp_data) = action {
            self.process_mac(arp_data.clone());
        }
        // -- ARP retry: send another ARP request + try /proc/net/arp
        if let Action::ArpRetry(ref ip) = action {
            // Send another ARP request + try /proc/net/arp fallback
            self.send_arp_with_retry(ip);
        }
        // -- Scan CIDR
        if let Action::ScanCidr = action {
            if self.active_interface.is_some()
                && !self.is_scanning
                && self.active_tab == TabsEnum::Discovery
            {
                self.scan();
            }
        }
        // -- active interface
        if let Action::ActiveInterface(ref interface) = action {
            let intf = interface.clone();
            // -- update subnet input and clear old scan results when switching interfaces
            self.set_active_subnet(&intf);
            self.reset_scan();
            self.active_interface = Some(intf);
        }

        if self.active_tab == TabsEnum::Discovery {
            // -- prev & next select item in table
            if let Action::Down = action {
                self.next_in_table();
            }
            if let Action::Up = action {
                self.previous_in_table();
            }

            // -- MODE CHANGE
            if let Action::ModeChange(mode) = action {
                // -- when scanning don't switch to input mode
                if self.is_scanning && mode == Mode::Input {
                    self.action_tx
                        .clone()
                        .unwrap()
                        .send(Action::ModeChange(Mode::Normal))
                        .unwrap();
                    return Ok(None);
                }

                if mode == Mode::Input {
                    // self.input.reset();
                    self.cidr_error = false;
                    self.scan_error = None;
                }
                self.action_tx
                    .clone()
                    .unwrap()
                    .send(Action::AppModeChange(mode))
                    .unwrap();
                self.mode = mode;
            }
        }

        // -- tab change
        if let Action::TabChange(tab) = action {
            self.tab_changed(tab).unwrap();
        }

        Ok(None)
    }

    fn tab_changed(&mut self, tab: TabsEnum) -> Result<()> {
        self.active_tab = tab;
        Ok(())
    }

    fn draw(&mut self, f: &mut Frame<'_>, area: Rect) -> Result<()> {
        if self.active_tab == TabsEnum::Discovery {
            let layout = get_vertical_layout(area);

            // -- TABLE
            let mut table_rect = layout.bottom;
            table_rect.y += 1;
            table_rect.height -= 1;

            let table = Self::make_table(
                &self.scanned_ips,
                self.cidr,
                self.ip_num,
                self.is_scanning,
                self.scan_status.as_deref(),
            );
            f.render_stateful_widget(table, table_rect, &mut self.table_state);

            // -- SCROLLBAR
            let scrollbar = Self::make_scrollbar();
            let mut scroll_rect = table_rect;
            scroll_rect.y += 3;
            scroll_rect.height -= 3;
            f.render_stateful_widget(
                scrollbar,
                scroll_rect.inner(Margin {
                    vertical: 1,
                    horizontal: 1,
                }),
                &mut self.scrollbar_state,
            );

            // -- ERROR
            if self.cidr_error || self.scan_error.is_some() {
                let message = self
                    .scan_error
                    .clone()
                    .unwrap_or_else(|| "CIDR parse error".to_string());
                // same right edge as the fixed parse-error box, grown
                // leftward to fit longer v6 setup messages
                let width = (message.chars().count() as u16 + 2).max(18);
                let right_edge = table_rect.width.saturating_sub(42);
                let error_rect =
                    Rect::new(right_edge.saturating_sub(width), table_rect.y + 1, width, 3);
                let block = self.make_error(&message);
                f.render_widget(block, error_rect);
            }

            // -- INPUT
            let input_size: u16 = INPUT_SIZE as u16;
            let input_rect = Rect::new(
                table_rect.width - (input_size + 1),
                table_rect.y + 1,
                input_size,
                3,
            );

            // -- INPUT_SIZE - 3 is offset for border + 1char for cursor
            let scroll = self.input.visual_scroll(INPUT_SIZE - 3);
            let mut block = self.make_input(scroll);
            if self.is_scanning {
                block = block.add_modifier(Modifier::DIM);
            }
            f.render_widget(block, input_rect);

            // -- cursor
            match self.mode {
                Mode::Input => {
                    f.set_cursor_position(Position {
                        x: input_rect.x
                            + ((self.input.visual_cursor()).max(scroll) - scroll) as u16
                            + 1,
                        y: input_rect.y + 1,
                    });
                }
                Mode::Normal => {}
            }

            // -- THROBBER
            if self.is_scanning {
                let throbber = self.make_spinner();
                let throbber_rect = Rect::new(input_rect.x + 1, input_rect.y, 12, 1);
                f.render_widget(throbber, throbber_rect);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(ip: &str) -> ScannedIp {
        ScannedIp {
            ip: ip.to_string(),
            mac: String::new(),
            hostname: String::new(),
            vendor: String::new(),
        }
    }

    #[test]
    fn parse_cidr_with_zone_accepts_v4_v6_bare_and_zone_forms() {
        // v4 CIDR and bare v4 -> /32
        let (cidr, zone) = parse_cidr_with_zone("192.168.1.0/24").unwrap();
        assert_eq!(cidr, IpCidr::V4("192.168.1.0/24".parse().unwrap()));
        assert_eq!(zone, None);
        let (cidr, _) = parse_cidr_with_zone("192.168.1.1").unwrap();
        assert_eq!(cidr, IpCidr::V4("192.168.1.1/32".parse().unwrap()));

        // v6 CIDR and bare v6 -> /128
        let (cidr, zone) = parse_cidr_with_zone("2001:db8::/32").unwrap();
        assert_eq!(cidr, IpCidr::V6("2001:db8::/32".parse().unwrap()));
        assert_eq!(zone, None);
        let (cidr, _) = parse_cidr_with_zone("2001:db8::1").unwrap();
        assert_eq!(cidr, IpCidr::V6("2001:db8::1/128".parse().unwrap()));

        // zone forms (`lo` always exists) — zone separated from the
        // address and stripped before the CIDR parse
        let (cidr, zone) = parse_cidr_with_zone("fe80::1%lo").unwrap();
        assert_eq!(cidr, IpCidr::V6("fe80::1/128".parse().unwrap()));
        assert_eq!(zone, Some("lo".to_string()));
        let (cidr, zone) = parse_cidr_with_zone("fe80::/10%lo").unwrap();
        assert_eq!(cidr, IpCidr::V6("fe80::/10".parse().unwrap()));
        assert_eq!(zone, Some("lo".to_string()));
        // zone on a v4 CIDR is tolerated (mirrors the CLI parse_cidr)
        let (cidr, zone) = parse_cidr_with_zone("192.168.1.0/24%lo").unwrap();
        assert_eq!(cidr, IpCidr::V4("192.168.1.0/24".parse().unwrap()));
        assert_eq!(zone, Some("lo".to_string()));
    }

    #[test]
    fn parse_cidr_with_zone_rejects_bad_input() {
        // empty zone
        assert!(parse_cidr_with_zone("fe80::1%").is_err());
        // unknown interface name
        assert!(parse_cidr_with_zone("fe80::1%nosuchif0").is_err());
        // garbage / bad prefix lengths / bad hex
        assert!(parse_cidr_with_zone("banana").is_err());
        assert!(parse_cidr_with_zone("192.168.1.0/33").is_err());
        assert!(parse_cidr_with_zone("2001:db8::z").is_err());
    }

    #[test]
    fn v6_scan_mode_enumerates_only_small_prefixes() {
        // /120 and longer: at most 256 hosts -> enumerated
        assert_eq!(
            v6_scan_mode(&"2001:db8::/128".parse().unwrap()),
            V6ScanMode::Enumerated
        );
        // exactly 256 hosts — still enumerated
        assert_eq!(
            v6_scan_mode(&"2001:db8::/120".parse().unwrap()),
            V6ScanMode::Enumerated
        );
        // /119 and shorter -> neighbor discovery (incl. ::/0)
        assert_eq!(
            v6_scan_mode(&"2001:db8::/119".parse().unwrap()),
            V6ScanMode::NeighborDiscovery
        );
        assert_eq!(
            v6_scan_mode(&"2001:db8::/64".parse().unwrap()),
            V6ScanMode::NeighborDiscovery
        );
        assert_eq!(
            v6_scan_mode(&"::/0".parse().unwrap()),
            V6ScanMode::NeighborDiscovery
        );
    }

    #[test]
    fn scanned_ips_sort_v4_before_v6() {
        let mut ips = vec![
            row("2001:db8::1"),
            row("192.168.1.5"),
            row("10.0.0.2"),
            row("fe80::1"),
        ];
        sort_scanned_ips(&mut ips);
        let sorted: Vec<&str> = ips.iter().map(|i| i.ip.as_str()).collect();
        assert_eq!(
            sorted,
            ["10.0.0.2", "192.168.1.5", "2001:db8::1", "fe80::1"]
        );
    }
}
