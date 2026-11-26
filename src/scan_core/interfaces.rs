//! Headless network interface discovery.
//!
//! Ported from `src/components/interfaces.rs` (TUI-only) so both the TUI and
//! the CLI share the same "active interface" filter.

use std::net::{IpAddr, Ipv6Addr};

use color_eyre::eyre::{Result, eyre};
use ipnetwork::{IpNetwork, Ipv6Network};
use pnet::datalink::{self, NetworkInterface};

use super::InterfaceEntry;

/// Global unicast IPv6: 2000::/3 (the currently routable public range).
pub(crate) fn is_global_unicast_v6(addr: Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xe000) == 0x2000
}

/// Unique-local IPv6: fc00::/7 (RFC 4193 private range, fd00::/8 in practice).
pub(crate) fn is_unique_local_v6(addr: Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xfe00) == 0xfc00
}

/// Link-local IPv6: fe80::/10 — only usable with a `%interface` zone.
pub(crate) fn is_unicast_link_local_v6(addr: Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xffc0) == 0xfe80
}

/// True when the interface matches the same filter the TUI uses for
/// "active" interfaces: up (non-Windows) with a private, non-loopback,
/// non-unspecified IPv4 address **or** a globally usable IPv6 address
/// (global unicast 2000::/3 or unique-local fc00::/7). Link-local IPv6
/// alone does NOT mark the interface active — every interface always has
/// a fe80::/10 address, so LL-only noise interfaces must not become the
/// default scan interface.
fn is_active_interface(intf: &NetworkInterface) -> bool {
    if !(cfg!(windows) || intf.is_up()) || intf.ips.is_empty() {
        return false;
    }
    intf.ips.iter().any(|ip| match ip.ip() {
        IpAddr::V4(ipv4) => ipv4.is_private() && !ipv4.is_loopback() && !ipv4.is_unspecified(),
        IpAddr::V6(ipv6) => is_global_unicast_v6(ipv6) || is_unique_local_v6(ipv6),
    })
}

/// First private IPv4 of the interface, formatted as "192.168.1.10/24".
fn primary_ipv4(intf: &NetworkInterface) -> Option<String> {
    intf.ips
        .iter()
        .filter_map(|ip| match ip {
            IpNetwork::V4(v4) => Some(v4),
            IpNetwork::V6(_) => None,
        })
        .find(|v4| v4.ip().is_private() && !v4.ip().is_loopback() && !v4.ip().is_unspecified())
        .map(|v4| format!("{}/{}", v4.ip(), v4.prefix()))
}

/// First usable IPv6 of the interface, formatted as "addr/prefix" and
/// picked in that order: global unicast (2000::/3), then unique-local
/// (fc00::/7), then link-local (fe80::/10) with a `%ifname` zone suffix
/// (e.g. "fe80::1%eno1/64") — link-local addresses are unusable without a
/// zone. Loopback (::1) and unspecified (::) match none of the ranges and
/// are never selected.
fn primary_ipv6(intf: &NetworkInterface) -> Option<String> {
    let first = first_v6(intf, is_global_unicast_v6)
        .or_else(|| first_v6(intf, is_unique_local_v6))
        .or_else(|| first_v6(intf, is_unicast_link_local_v6))?;
    let zone = if is_unicast_link_local_v6(first.ip()) {
        format!("%{}", intf.name)
    } else {
        String::new()
    };
    Some(format!("{}{}/{}", first.ip(), zone, first.prefix()))
}

/// First IPv6 network of the interface whose address satisfies `class`.
fn first_v6(intf: &NetworkInterface, class: fn(Ipv6Addr) -> bool) -> Option<Ipv6Network> {
    intf.ips.iter().find_map(|ip| match ip {
        IpNetwork::V6(v6) if class(v6.ip()) => Some(*v6),
        _ => None,
    })
}

impl From<&NetworkInterface> for InterfaceEntry {
    fn from(intf: &NetworkInterface) -> Self {
        Self {
            name: intf.name.clone(),
            mac: intf.mac.map(|m| m.to_string()),
            ipv4: primary_ipv4(intf),
            ipv6: primary_ipv6(intf),
            is_up: intf.is_up(),
            is_active: is_active_interface(intf),
        }
    }
}

/// List all network interfaces, sorted by name (same order as the TUI).
pub fn list_interfaces() -> Vec<InterfaceEntry> {
    let mut interfaces: Vec<InterfaceEntry> =
        datalink::interfaces().iter().map(Into::into).collect();
    interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    interfaces
}

/// Pick the first active interface (up + private IPv4 or globally usable
/// IPv6), used as the default for scans that need a datalink interface.
pub fn pick_default_interface() -> Result<NetworkInterface> {
    find_interface_by_active()
    .ok_or_else(|| eyre!("No active network interface with a private IPv4 or globally usable IPv6 address found. Use --interface <name> to select one (see `netscanner interfaces`)."))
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
    use pnet::datalink::MacAddr;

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

    /// Fixture interface. `NetworkInterface` is a plain struct, so tests
    /// build it directly; `flags` carries IFF_UP like the kernel would.
    #[cfg(unix)]
    fn fixture(name: &str, up: bool, ips: &[IpNetwork]) -> NetworkInterface {
        NetworkInterface {
            name: name.to_string(),
            description: String::new(),
            index: 2,
            mac: Some(MacAddr::new(0x70, 0x70, 0xfc, 0x07, 0x85, 0xc2)),
            ips: ips.to_vec(),
            flags: if up { libc::IFF_UP as u32 } else { 0 },
        }
    }

    #[cfg(unix)]
    fn net(s: &str) -> IpNetwork {
        s.parse().unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn v4_only_private_is_active_without_ipv6() {
        let intf = fixture("eth0", true, &[net("192.168.1.10/24")]);
        assert!(is_active_interface(&intf));
        assert_eq!(primary_ipv6(&intf), None);
    }

    #[cfg(unix)]
    #[test]
    fn gua_only_is_active_and_selected() {
        let intf = fixture("eth0", true, &[net("2001:db8::1/64")]);
        assert!(is_active_interface(&intf));
        assert_eq!(primary_ipv6(&intf), Some("2001:db8::1/64".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn ula_only_is_active_and_selected() {
        let intf = fixture("wg0", true, &[net("fd00::1/64")]);
        assert!(is_active_interface(&intf));
        assert_eq!(primary_ipv6(&intf), Some("fd00::1/64".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn link_local_only_is_not_active_but_reported_with_zone() {
        let intf = fixture("eno1", true, &[net("fe80::1/64")]);
        // LL alone must not become the default scan interface...
        assert!(!is_active_interface(&intf));
        // ...but it is still the interface's primary IPv6, scoped by zone
        assert_eq!(primary_ipv6(&intf), Some("fe80::1%eno1/64".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn mixed_v6_prefers_gua_then_ula_then_ll() {
        let ll_ula_gua = fixture(
            "eth0",
            true,
            &[net("fe80::1/64"), net("fd00::1/64"), net("2001:db8::1/64")],
        );
        assert!(is_active_interface(&ll_ula_gua));
        assert_eq!(
            primary_ipv6(&ll_ula_gua),
            Some("2001:db8::1/64".to_string())
        );

        let ll_ula = fixture("eth0", true, &[net("fe80::1/64"), net("fdaa::2/64")]);
        assert_eq!(primary_ipv6(&ll_ula), Some("fdaa::2/64".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn loopback_and_unspecified_v6_are_never_selected() {
        let intf = fixture("lo", true, &[net("::1/128"), net("::/128")]);
        assert!(!is_active_interface(&intf));
        assert_eq!(primary_ipv6(&intf), None);
    }

    #[cfg(unix)]
    #[test]
    fn downed_interface_is_never_active() {
        let intf = fixture(
            "eth9",
            false,
            &[net("192.168.1.10/24"), net("2001:db8::1/64")],
        );
        assert!(!is_active_interface(&intf));
    }
}
