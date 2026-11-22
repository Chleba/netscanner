//! Headless network interface discovery.
//!
//! Ported from `src/components/interfaces.rs` (TUI-only) so both the TUI and
//! the CLI share the same "active interface" filter.

use std::net::IpAddr;

use color_eyre::eyre::{Result, eyre};
use ipnetwork::IpNetwork;
use pnet::datalink::{self, NetworkInterface};

use super::InterfaceEntry;

/// True when the interface matches the same filter the TUI uses for
/// "active" interfaces: up (non-Windows) with a private, non-loopback,
/// non-unspecified IPv4 address.
fn is_active_interface(intf: &NetworkInterface) -> bool {
  if !(cfg!(windows) || intf.is_up()) || intf.ips.is_empty() {
    return false;
  }
  intf.ips.iter().any(|ip| match ip.ip() {
    IpAddr::V4(ipv4) => ipv4.is_private() && !ipv4.is_loopback() && !ipv4.is_unspecified(),
    IpAddr::V6(_) => false,
  })
}

/// First private IPv4 of the interface, formatted as "192.168.1.10/24".
fn primary_ipv4(intf: &NetworkInterface) -> Option<String> {
  intf
    .ips
    .iter()
    .filter_map(|ip| match ip {
      IpNetwork::V4(v4) => Some(v4),
      IpNetwork::V6(_) => None,
    })
    .find(|v4| v4.ip().is_private() && !v4.ip().is_loopback() && !v4.ip().is_unspecified())
    .map(|v4| format!("{}/{}", v4.ip(), v4.prefix()))
}

impl From<&NetworkInterface> for InterfaceEntry {
  fn from(intf: &NetworkInterface) -> Self {
    Self {
      name: intf.name.clone(),
      mac: intf.mac.map(|m| m.to_string()),
      ipv4: primary_ipv4(intf),
      is_up: intf.is_up(),
      is_active: is_active_interface(intf),
    }
  }
}

/// List all network interfaces, sorted by name (same order as the TUI).
pub fn list_interfaces() -> Vec<InterfaceEntry> {
  let mut interfaces: Vec<InterfaceEntry> = datalink::interfaces().iter().map(Into::into).collect();
  interfaces.sort_by(|a, b| a.name.cmp(&b.name));
  interfaces
}

/// Pick the first active interface (up + private IPv4), used as the default
/// for scans that need a datalink interface.
pub fn pick_default_interface() -> Result<NetworkInterface> {
  find_interface_by_active()
    .ok_or_else(|| eyre!("No active network interface with a private IPv4 address found. Use --interface <name> to select one (see `netscanner interfaces`)."))
}

fn find_interface_by_active() -> Option<NetworkInterface> {
  datalink::interfaces().into_iter().find(is_active_interface)
}

/// Look up an interface by name. Returns `Ok(None)` when the name doesn't
/// exist, so callers can produce their own error.
pub fn find_interface_by_name(name: &str) -> Result<Option<NetworkInterface>> {
  Ok(datalink::interfaces().into_iter().find(|i| i.name == name))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn list_interfaces_does_not_panic() {
    let entries = list_interfaces();
    // Sorted by name
    let sorted = entries.clone();
    let mut names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    names.sort();
    for (entry, name) in sorted.iter().zip(names.iter()) {
      assert_eq!(entry.name, *name);
    }
  }
}
