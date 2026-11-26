use std::net::IpAddr;
use std::time::{Duration, Instant};

use cidr::IpCidr;
use clap::{Parser, Subcommand};
use color_eyre::eyre::{Result, eyre};
use dns_lookup::lookup_host;

use crate::scan_core::{
    PortEntry,
    discovery::{DiscoveryOptions, scan_hosts},
    interfaces::{
        find_interface_by_name, is_unicast_link_local_v6, list_interfaces, pick_default_interface,
    },
    ports::{DEFAULT_TIMEOUT, POOL_SIZE, scan_tcp_ports_scoped},
    wifi::scan_wifi,
};
use crate::utils::version;

#[derive(Parser, Debug)]
#[command(
    author,
    version = version(),
    about,
    long_about = "Terminal Network scanner & diagnostic tool with a modern TUI.\n\n\
Run without a subcommand to start the interactive TUI, or use a subcommand for \
one-shot, scriptable scans that print results to stdout — designed to be easy \
to consume for humans and LLM agents alike (use --json for stable machine output)."
)]
pub struct Cli {
    #[arg(
        short,
        long,
        value_name = "FLOAT",
        hide = true,
        help = "Tick rate, i.e. number of ticks per second (TUI only)",
        default_value_t = 1.0
    )]
    pub tick_rate: f64,

    #[arg(
        short,
        long,
        value_name = "FLOAT",
        hide = true,
        help = "Frame rate, i.e. number of frames per second (TUI only)",
        default_value_t = 10.0
    )]
    pub frame_rate: f64,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Discover live hosts on a network (ping sweep + ARP + reverse DNS + vendor lookup)
    #[command(
        long_about = "Discover live hosts on a network.\n\nSends ICMP pings to every address in the CIDR range, then resolves\nMAC addresses (ARP), hostnames (reverse DNS) and hardware vendors (OUI)\nfor each live host. Requires root or a setuid binary for raw sockets.\n\nIPv6 ranges up to /120 are pinged address by address; larger ranges\nfall back to neighbor discovery (multicast ping to ff02::1/ff02::2 plus\nthe kernel neighbor cache). Link-local targets take a %interface zone,\ne.g. fe80::1%eno1.\n\nExamples:\n  netscanner scan 192.168.1.0/24\n  netscanner scan 192.168.1.1 --json\n  netscanner scan 2001:db8::/120 --json\n  netscanner scan fe80::1%eno1 --interface eno1\n  netscanner scan 10.0.0.0/24 --interface eth1 --timeout 3"
    )]
    Scan {
        /// CIDR range or single IP to scan, e.g. 192.168.1.0/24 or 192.168.1.1
        target: String,

        /// Network interface to use (default: first active interface with a private IPv4)
        #[arg(
            short,
            long,
            value_name = "NAME",
            help = "Network interface to scan on"
        )]
        interface: Option<String>,

        /// Per-ping timeout in seconds
        #[arg(
            short = 'T',
            long,
            value_name = "SECONDS",
            default_value_t = 2,
            help = "Per-ping timeout in seconds"
        )]
        timeout: u64,

        /// Output results as JSON (stable schema for scripts and agents)
        #[arg(long, help = "Output results as JSON")]
        json: bool,
    },

    /// Scan for nearby WiFi networks
    #[command(
        long_about = "Scan for nearby WiFi networks using the system's WiFi stack (iw/nmcli on Linux).\n\nExamples:\n  netscanner wifi\n  netscanner wifi --json"
    )]
    Wifi {
        /// Output results as JSON (stable schema for scripts and agents)
        #[arg(long, help = "Output results as JSON")]
        json: bool,
    },

    /// TCP port-scan a host
    #[command(
        long_about = "TCP connect-scan a host for open ports.\n\nBy default the top ~1000 common ports are scanned with 64 concurrent\nconnections and a 2 second timeout per port.\n\nLink-local IPv6 targets take a %interface zone, e.g. fe80::1%eno1.\n\nExamples:\n  netscanner ports 192.168.1.1\n  netscanner ports 192.168.1.1 --ports 22,80,443,8000-8100 --json\n  netscanner ports fe80::1%eno1 --json"
    )]
    Ports {
        /// IP address or hostname of the target host
        target: String,

        /// Ports to scan: comma-separated ports and ranges (default: common ports)
        #[arg(
            short,
            long,
            value_name = "SPEC",
            help = "Ports to scan, e.g. 22,80,443,8000-8100 (default: common ports)"
        )]
        ports: Option<String>,

        /// Per-port connect timeout in seconds
        #[arg(
            long,
            value_name = "SECONDS",
            default_value_t = 2,
            help = "Per-port connect timeout in seconds"
        )]
        timeout: u64,

        /// Output results as JSON (stable schema for scripts and agents)
        #[arg(long, help = "Output results as JSON")]
        json: bool,
    },

    /// List network interfaces
    #[command(
        long_about = "List network interfaces and their addresses.\n\nThe interface marked active is used by default for `netscanner scan`.\n\nExamples:\n  netscanner interfaces\n  netscanner interfaces --json"
    )]
    Interfaces {
        /// Output results as JSON (stable schema for scripts and agents)
        #[arg(long, help = "Output results as JSON")]
        json: bool,
    },
}

/// Execute a CLI subcommand (everything except the TUI).
pub async fn run(command: Command) -> Result<()> {
    use crate::cli_output::*;

    match command {
        Command::Scan {
            target,
            interface,
            timeout,
            json,
        } => {
            let start = Instant::now();
            match run_scan(&target, interface.as_deref(), timeout).await {
                Ok(hosts) => {
                    if json {
                        print_json("scan", start, &hosts)
                    } else {
                        print_hosts_table(&hosts)
                    }
                }
                Err(e) => fail(json, "scan", start, &format!("{e:#}")),
            }
        }
        Command::Wifi { json } => {
            let start = Instant::now();
            match scan_wifi().await {
                Ok(networks) => {
                    if json {
                        print_json("wifi", start, &networks)
                    } else {
                        print_wifi_table(&networks)
                    }
                }
                Err(e) => fail(json, "wifi", start, &format!("{e:#}")),
            }
        }
        Command::Ports {
            target,
            ports,
            timeout,
            json,
        } => {
            let start = Instant::now();
            match run_ports(&target, ports.as_deref(), timeout).await {
                Ok(entry) => {
                    if json {
                        print_json("ports", start, &entry)
                    } else {
                        print_ports_table(&entry)
                    }
                }
                Err(e) => fail(json, "ports", start, &format!("{e:#}")),
            }
        }
        Command::Interfaces { json } => {
            let start = Instant::now();
            let interfaces = list_interfaces();
            if json {
                print_json("interfaces", start, &interfaces)
            } else {
                print_interfaces_table(&interfaces)
            }
        }
    }
    Ok(())
}

async fn run_scan(
    target: &str,
    interface: Option<&str>,
    timeout: u64,
) -> Result<Vec<crate::scan_core::HostEntry>> {
    let cidr = parse_cidr(target)?;

    let resolve_interface = |name: &str| {
        find_interface_by_name(name)?.ok_or_else(|| {
            eyre!("Interface '{name}' not found. Run `netscanner interfaces` to list available interfaces.")
        })
    };
    let interface = match interface {
        Some(name) => resolve_interface(name)?,
        // -- a %zone on the target implies the interface to scan on
        None => match split_zone(target)?.1 {
            Some(zone) => resolve_interface(zone)?,
            None => pick_default_interface()?,
        },
    };

    let options = DiscoveryOptions {
        ping_timeout: Duration::from_secs(timeout),
        ..Default::default()
    };

    scan_hosts(&cidr, &interface, &options).await
}

async fn run_ports(target: &str, ports_spec: Option<&str>, timeout: u64) -> Result<PortEntry> {
    let (ip, scope_id) = parse_target_ip(target)?;

    let ports = match ports_spec {
        Some(spec) => parse_ports_spec(spec)?,
        None => crate::enums::COMMON_PORTS.to_vec(),
    };

    let hostname = crate::scan_core::discovery::resolve_hostname(ip)
        .await
        .unwrap_or_default();

    let open_ports = scan_tcp_ports_scoped(
        ip,
        scope_id,
        &ports,
        POOL_SIZE,
        Duration::from_secs(timeout.max(1)),
        None,
    )
    .await;

    Ok(PortEntry {
        // plain std Display address — no zone
        ip: ip.to_string(),
        hostname,
        ports: open_ports,
    })
}

/// Split an optional trailing `%zone` (interface name) off a scan target.
/// The zone, when present, must name an existing interface; the address
/// part keeps no trace of it.
fn split_zone(target: &str) -> Result<(&str, Option<&str>)> {
    match target.split_once('%') {
        None => Ok((target, None)),
        Some((addr_part, zone)) => {
            if zone.is_empty() {
                return Err(eyre!(
                    "Invalid target '{target}': missing interface name after '%'"
                ));
            }
            if find_interface_by_name(zone)?.is_none() {
                return Err(eyre!(
                    "Interface '{zone}' (zone of '{target}') not found. Run `netscanner interfaces` to list available interfaces."
                ));
            }
            Ok((addr_part, Some(zone)))
        }
    }
}

/// Parse a scan target into a CIDR: "192.168.1.0/24", a bare IPv4 (treated
/// as /32), "2001:db8::/32", a bare IPv6 (treated as /128) or any of those
/// with a trailing `%interface` zone for link-local scope, e.g.
/// "fe80::1%eno1".
fn parse_cidr(target: &str) -> Result<IpCidr> {
    let (addr_part, _) = split_zone(target)?;
    if let Ok(cidr) = addr_part.parse::<IpCidr>() {
        return Ok(cidr);
    }
    if let Ok(ip) = addr_part.parse::<IpAddr>() {
        return Ok(IpCidr::new_host(ip));
    }
    Err(eyre!(
        "Invalid CIDR or IP address '{target}'. Examples: 192.168.1.0/24, 192.168.1.1, 2001:db8::/32, 2001:db8::1, fe80::1%eno1"
    ))
}

/// Parse a `ports` target into `(IpAddr, optional scope id)`: an IP
/// address or hostname, optionally with a trailing `%interface` zone for
/// link-local IPv6 scope, e.g. "fe80::1%eno1". The zone is resolved to an
/// interface index; link-local targets without a zone are rejected.
/// Global IPv6 needs no zone; `PortEntry.ip` keeps the plain address.
fn parse_target_ip(target: &str) -> Result<(IpAddr, Option<u32>)> {
    let (addr_part, zone) = match target.split_once('%') {
        None => (target, None),
        Some((addr_part, zone)) => {
            if zone.is_empty() {
                return Err(eyre!(
                    "Invalid target '{target}': missing interface name after '%'"
                ));
            }
            (addr_part, Some(zone))
        }
    };

    let ip = if let Ok(ip) = addr_part.parse::<IpAddr>() {
        ip
    } else {
        lookup_host(addr_part)
            .map_err(|e| eyre!("Could not resolve hostname '{addr_part}': {e}"))?
            .into_iter()
            .next()
            .ok_or_else(|| eyre!("Hostname '{addr_part}' resolved to no addresses"))?
    };

    let scope_id = match zone {
        Some(zone) => match ip {
            IpAddr::V6(_) => Some(interface_index(zone)?),
            IpAddr::V4(_) => {
                return Err(eyre!(
                    "Zone '%{zone}' is only valid for IPv6 targets, '{addr_part}' is IPv4"
                ));
            }
        },
        // a link-local IPv6 target is unusable without a zone
        None if matches!(ip, IpAddr::V6(v6) if is_unicast_link_local_v6(v6)) => {
            return Err(eyre!(
                "Link-local IPv6 target requires an interface: fe80::1%eth0"
            ));
        }
        None => None,
    };

    Ok((ip, scope_id))
}

/// Resolve an interface name to its index for scoped IPv6 sockets
/// (`if_nametoindex`). Errors when the interface doesn't exist.
fn interface_index(name: &str) -> Result<u32> {
    let c_name =
        std::ffi::CString::new(name).map_err(|_| eyre!("Invalid interface name '{name}'"))?;
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if index == 0 {
        return Err(eyre!(
            "Interface '{name}' not found. Run `netscanner interfaces` to list available interfaces."
        ));
    }
    Ok(index)
}

/// Parse "80,443,8000-8100" into a sorted, deduplicated port list.
fn parse_ports_spec(spec: &str) -> Result<Vec<u16>> {
    let mut ports = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((from, to)) = part.split_once('-') {
            let from: u16 = from
                .trim()
                .parse()
                .map_err(|_| eyre!("Invalid port range '{part}'"))?;
            let to: u16 = to
                .trim()
                .parse()
                .map_err(|_| eyre!("Invalid port range '{part}'"))?;
            if from > to {
                return Err(eyre!("Invalid port range '{part}': start > end"));
            }
            ports.extend(from..=to);
        } else {
            let port: u16 = part.parse().map_err(|_| eyre!("Invalid port '{part}'"))?;
            ports.push(port);
        }
    }
    if ports.is_empty() {
        return Err(eyre!("Empty port specification"));
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

/// Default connect timeout used by the ports subcommand.
pub const PORTS_TIMEOUT: Duration = DEFAULT_TIMEOUT;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn parse_cidr_v4_forms() {
        assert_eq!(
            parse_cidr("192.168.1.0/24").unwrap(),
            IpCidr::V4("192.168.1.0/24".parse().unwrap())
        );
        // bare v4 -> /32
        assert_eq!(
            parse_cidr("192.168.1.1").unwrap(),
            IpCidr::V4("192.168.1.1/32".parse().unwrap())
        );
    }

    #[test]
    fn parse_cidr_v6_forms() {
        // explicit prefix, incl. compressed notation
        assert_eq!(
            parse_cidr("2001:db8::/32").unwrap(),
            IpCidr::V6("2001:db8::/32".parse().unwrap())
        );
        assert_eq!(
            parse_cidr("fe80:0000:0000:0000:0000:0000:0000:0000/10").unwrap(),
            IpCidr::V6("fe80::/10".parse().unwrap())
        );
        // bare v6 -> /128
        assert_eq!(
            parse_cidr("2001:db8::1").unwrap(),
            IpCidr::V6("2001:db8::1/128".parse().unwrap())
        );
    }

    #[test]
    fn parse_cidr_v6_edge_forms() {
        // bare host address parses as /128
        assert_eq!(
            parse_cidr("::1").unwrap(),
            IpCidr::V6("::1/128".parse().unwrap())
        );
        // uppercase hex parses case-insensitively
        assert_eq!(
            parse_cidr("2001:DB8::1").unwrap(),
            IpCidr::V6("2001:db8::1/128".parse().unwrap())
        );
        // trailing-slash form with empty prefix is rejected
        assert!(parse_cidr("2001:db8::/").is_err());
        // prefix beyond /128 is rejected
        assert!(parse_cidr("2001:db8::/129").is_err());
    }

    #[test]
    fn parse_cidr_zone_forms() {
        // zone is separated from the address; `lo` always exists
        let cidr = parse_cidr("fe80::1%lo").unwrap();
        assert_eq!(cidr, IpCidr::V6("fe80::1/128".parse().unwrap()));
        // zone on a CIDR is also accepted
        assert_eq!(
            parse_cidr("fe80::/10%lo").unwrap(),
            IpCidr::V6("fe80::/10".parse().unwrap())
        );
        // unknown interface -> error
        assert!(parse_cidr("fe80::1%nosuchif0").is_err());
        // empty zone -> error
        assert!(parse_cidr("fe80::1%").is_err());
    }

    #[test]
    fn parse_cidr_invalid() {
        assert!(parse_cidr("not-a-address").is_err());
        assert!(parse_cidr("192.168.1.0/33").is_err());
        assert!(parse_cidr("2001:db8::z").is_err());
        // the error message mentions both v4 and v6 examples
        let err = parse_cidr("banana").unwrap_err().to_string();
        assert!(err.contains("192.168.1.0/24") && err.contains("2001:db8::1"));
    }

    #[test]
    fn parse_cidr_v6_display_is_standard() {
        // JSON hosts use std Display; compressed form round-trips
        let cidr = parse_cidr("2001:0db8:0000:0000:0000:0000:0000:0001").unwrap();
        match cidr {
            IpCidr::V6(v6) => assert_eq!(
                v6.first_address(),
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)
            ),
            IpCidr::V4(_) => panic!("expected v6"),
        }
    }

    #[test]
    fn parse_target_ip_v4_and_global_v6_need_no_zone() {
        let (ip, scope) = parse_target_ip("192.168.1.1").unwrap();
        assert_eq!(ip, "192.168.1.1".parse::<IpAddr>().unwrap());
        assert_eq!(scope, None);

        // global v6 needs no zone
        let (ip, scope) = parse_target_ip("2001:db8::1").unwrap();
        assert_eq!(ip, "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!(scope, None);
    }

    #[test]
    fn parse_target_ip_resolves_real_interface_zone() {
        // -- dynamically pick the first non-loopback, up interface that has a
        // link-local IPv6 address (machine-independent: CI hosts may not have
        // a physical interface like eno1)
        let iface = pnet::datalink::interfaces().into_iter().find(|i| {
            !i.is_loopback()
                && i.is_up()
                && i.ips.iter().any(|ip| match ip {
                    ipnetwork::IpNetwork::V6(v6) => is_unicast_link_local_v6(v6.ip()),
                    ipnetwork::IpNetwork::V4(_) => false,
                })
        });
        let Some(iface) = iface else {
            eprintln!(
                "skipping zone-resolution assertions: no non-loopback interface with a \
                 link-local IPv6 address"
            );
            return;
        };

        // -- the found interface name must resolve to a non-zero kernel index
        let ifname = std::ffi::CString::new(iface.name.clone()).unwrap();
        let expected = unsafe { libc::if_nametoindex(ifname.as_ptr()) };
        assert_ne!(
            expected, 0,
            "{} should resolve to a non-zero interface index",
            iface.name
        );
        let target = format!("fe80::1%{}", iface.name);
        let (ip, scope) = parse_target_ip(&target).unwrap();
        assert_eq!(ip, "fe80::1".parse::<IpAddr>().unwrap());
        assert_eq!(scope, Some(expected));

        // -- a bogus name must not resolve to an index and must be rejected
        assert_eq!(
            unsafe { libc::if_nametoindex(c"nosuchif0".as_ptr()) },
            0,
            "bogus interface name should not resolve to an index"
        );
        assert!(parse_target_ip("fe80::1%nosuchif0").is_err());
    }

    #[test]
    fn parse_target_ip_unknown_zone_is_error() {
        let err = parse_target_ip("fe80::1%nosuchif0")
            .unwrap_err()
            .to_string();
        assert!(err.contains("nosuchif0"));
    }

    #[test]
    fn parse_target_ip_link_local_without_zone_is_error() {
        let err = parse_target_ip("fe80::1").unwrap_err().to_string();
        assert!(err.contains("requires an interface") && err.contains("fe80::1%eth0"));
    }

    #[test]
    fn parse_target_ip_zone_edge_cases() {
        // empty zone
        assert!(parse_target_ip("fe80::1%").is_err());
        // a zone on an IPv4 target is rejected
        assert!(parse_target_ip("192.168.1.1%eno1").is_err());
    }
}
