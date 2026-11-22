//! Headless host discovery (ping sweep + ARP + reverse DNS + OUI vendor).
//!
//! Extracted from `src/components/discovery.rs` (TUI-only). The TUI drives
//! the primitives through its `Action` loop; the CLI uses the full
//! `scan_hosts` orchestration. Both share the same implementations.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cidr::Ipv4Cidr;
use color_eyre::eyre::{Result, eyre};
use dns_lookup::lookup_addr;
use futures::future::join_all;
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
use crate::utils::get_ips4_from_cidr;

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
    std::fs::write(&tmp_path, csv_text)
      .map_err(|e| e.to_string())?;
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
  oui
    .lookup_by_mac(mac)
    .ok()
    .flatten()
    .map(|res| res.company_name.clone())
}

/// Reverse-DNS lookup without blocking the async runtime.
pub async fn resolve_hostname(ip: IpAddr) -> Option<String> {
  let host = tokio::task::spawn_blocking(move || lookup_addr(&ip).unwrap_or_default())
    .await
    .unwrap_or_default();
  if host.is_empty() {
    None
  } else {
    Some(host)
  }
}

// ---------------------------------------------------------------------------
// Ping sweep
// ---------------------------------------------------------------------------

/// Event emitted per IP during a ping sweep.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PingEvent {
  /// The host answered the ICMP ping.
  Alive(Ipv4Addr),
  /// The ping for one IP finished (alive or not). Exactly one per IP.
  Done,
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
            on_event(PingEvent::Alive(packet.get_real_dest()));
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
    let handle = tokio::task::spawn_blocking(move || loop {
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

/// Full host-discovery scan of a CIDR range:
/// ICMP ping sweep -> ARP resolution (with retries + kernel cache fallback)
/// -> reverse DNS -> OUI vendor lookup. Returns hosts sorted by IP.
pub async fn scan_hosts(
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
    PingEvent::Alive(ip) => {
      hosts_for_sweep.lock().unwrap().entry(ip).or_insert_with(|| HostEntry {
        ip: ip.to_string(),
        mac: String::new(),
        hostname: String::new(),
        vendor: String::new(),
      });

      // -- ARP resolution with the usual retry schedule
      send_arp_with_retries(&interface_for_sweep, ip);

      // -- reverse DNS: initial lookup, one retry at 3s if empty
      let hosts = hosts_for_sweep.clone();
      tokio::spawn(async move {
        let mut hostname = resolve_hostname(IpAddr::V4(ip)).await.unwrap_or_default();
        if hostname.is_empty() {
          tokio::time::sleep(Duration::from_secs(3)).await;
          hostname = resolve_hostname(IpAddr::V4(ip)).await.unwrap_or_default();
        }
        if !hostname.is_empty() {
          if let Some(entry) = hosts.lock().unwrap().get_mut(&ip) {
            entry.hostname = hostname;
          }
        }
      });
    }
    PingEvent::Done => {}
  })
  .await?;

  // -- give ARP retries (up to 3s) and DNS retries a chance to settle
  tokio::time::sleep(options.settle_time).await;

  // -- kernel ARP cache fallback for MACs we did not capture directly
  let arp_cache = read_arp_cache();
  let listener_map = listener.snapshot();

  let mut result: Vec<HostEntry> = hosts
    .lock()
    .unwrap()
    .values()
    .cloned()
    .collect();
  for entry in &mut result {
    let ip: Ipv4Addr = entry.ip.parse().unwrap();

    if entry.mac.is_empty() {
      if let Some(mac) = listener_map.get(&ip) {
        entry.mac = mac.to_string();
      } else if let Some((_, mac)) = arp_cache.iter().find(|(cache_ip, _)| *cache_ip == entry.ip) {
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
    let a_ip: Ipv4Addr = a.ip.parse().unwrap();
    let b_ip: Ipv4Addr = b.ip.parse().unwrap();
    a_ip.cmp(&b_ip)
  });

  Ok(result)
}
