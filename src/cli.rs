use std::net::IpAddr;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use cidr::Ipv4Cidr;
use color_eyre::eyre::{Result, eyre};
use dns_lookup::lookup_host;

use crate::scan_core::{
    PortEntry,
    discovery::{DiscoveryOptions, scan_hosts},
    interfaces::{find_interface_by_name, list_interfaces, pick_default_interface},
    ports::{DEFAULT_TIMEOUT, POOL_SIZE, scan_tcp_ports},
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
        long_about = "Discover live hosts on a network.\n\nSends ICMP pings to every address in the CIDR range, then resolves\nMAC addresses (ARP), hostnames (reverse DNS) and hardware vendors (OUI)\nfor each live host. Requires root or a setuid binary for raw sockets.\n\nExamples:\n  netscanner scan 192.168.1.0/24\n  netscanner scan 192.168.1.1 --json\n  netscanner scan 10.0.0.0/24 --interface eth1 --timeout 3"
    )]
    Scan {
        /// CIDR range or single IP to scan, e.g. 192.168.1.0/24 or 192.168.1.1
        target: String,

        /// Network interface to use (default: first active interface with a private IPv4)
        #[arg(short, long, value_name = "NAME", help = "Network interface to scan on")]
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
        long_about = "TCP connect-scan a host for open ports.\n\nBy default the top ~1000 common ports are scanned with 64 concurrent\nconnections and a 2 second timeout per port.\n\nExamples:\n  netscanner ports 192.168.1.1\n  netscanner ports 192.168.1.1 --ports 22,80,443,8000-8100 --json"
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

async fn run_scan(target: &str, interface: Option<&str>, timeout: u64) -> Result<Vec<crate::scan_core::HostEntry>> {
    let cidr = parse_cidr(target)?;

    let interface = match interface {
        Some(name) => find_interface_by_name(name)?
            .ok_or_else(|| eyre!("Interface '{name}' not found. Run `netscanner interfaces` to list available interfaces."))?,
        None => pick_default_interface()?,
    };

    let options = DiscoveryOptions {
        ping_timeout: Duration::from_secs(timeout),
        ..Default::default()
    };

    scan_hosts(&cidr, &interface, &options).await
}

async fn run_ports(target: &str, ports_spec: Option<&str>, timeout: u64) -> Result<PortEntry> {
    let ip = parse_target_ip(target)?;

    let ports = match ports_spec {
        Some(spec) => parse_ports_spec(spec)?,
        None => crate::enums::COMMON_PORTS.to_vec(),
    };

    let hostname = crate::scan_core::discovery::resolve_hostname(ip)
        .await
        .unwrap_or_default();

    let open_ports = scan_tcp_ports(
        ip,
        &ports,
        POOL_SIZE,
        Duration::from_secs(timeout.max(1)),
        None,
    )
    .await;

    Ok(PortEntry {
        ip: ip.to_string(),
        hostname,
        ports: open_ports,
    })
}

/// Parse "192.168.1.0/24" or a bare IP (treated as /32).
fn parse_cidr(target: &str) -> Result<Ipv4Cidr> {
    if let Ok(cidr) = target.parse::<Ipv4Cidr>() {
        return Ok(cidr);
    }
    if target.parse::<std::net::Ipv4Addr>().is_ok() {
        return Ok(format!("{target}/32")
            .parse::<Ipv4Cidr>()
            .map_err(|e| eyre!("Invalid CIDR '{target}': {e}"))?);
    }
    Err(eyre!(
        "Invalid CIDR or IP address '{target}'. Examples: 192.168.1.0/24 or 192.168.1.1"
    ))
}

/// Parse an IP address or resolve a hostname to one.
fn parse_target_ip(target: &str) -> Result<IpAddr> {
    if let Ok(ip) = target.parse::<IpAddr>() {
        return Ok(ip);
    }
    let resolved = lookup_host(target)
        .map_err(|e| eyre!("Could not resolve hostname '{target}': {e}"))?
        .into_iter()
        .next()
        .ok_or_else(|| eyre!("Hostname '{target}' resolved to no addresses"))?;
    Ok(resolved)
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
            let port: u16 = part
                .parse()
                .map_err(|_| eyre!("Invalid port '{part}'"))?;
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
