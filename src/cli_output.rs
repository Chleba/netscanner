//! CLI output rendering: human-readable tables and the stable JSON envelope.

use std::time::Instant;

use serde::Serialize;

use crate::scan_core::{CliOutput, HostEntry, InterfaceEntry, PortEntry, WifiEntry};

/// Print any result as the stable JSON envelope.
pub fn print_json<T: Serialize>(command: &str, start: Instant, data: &T) {
    let envelope = CliOutput::new(command, start.elapsed().as_millis() as u64, data);
    match serde_json::to_string_pretty(&envelope) {
        Ok(s) => println!("{s}"),
        Err(e) => fail_plain(command, &format!("JSON serialization failed: {e}")),
    }
}

/// Print an error (as JSON envelope with `error` set, or plain stderr) and
/// exit with code 1. Usage errors from clap already exit with code 2.
pub fn fail(json: bool, command: &str, start: Instant, error: &str) -> ! {
    let duration_ms = start.elapsed().as_millis() as u64;
    if json {
        let envelope = CliOutput::<serde_json::Value>::error(command, duration_ms, error);
        println!(
            "{}",
            serde_json::to_string_pretty(&envelope).unwrap_or_default()
        );
    } else {
        fail_plain(command, error);
    }
    std::process::exit(1);
}

fn fail_plain(command: &str, error: &str) {
    eprintln!("netscanner {command} error: {error}");
}

/// Widths for the human-readable tables.
const W_IP: usize = 16;
const W_MAC: usize = 19;
const W_HOSTNAME: usize = 32;
const W_SSID: usize = 24;
const W_CHANNEL: usize = 6;
const W_NAME: usize = 20;
const W_IPV4: usize = 20;
/// Worst-case IPv6 with prefix: 39-char address + "/128".
const W_IPV6: usize = 43;
const W_PORTS: usize = 12;

/// Human-readable table for host discovery results.
/// Plain text, no ANSI colors, so output pipes cleanly.
pub fn print_hosts_table(hosts: &[HostEntry]) {
    if hosts.is_empty() {
        println!("No live hosts found.");
        return;
    }
    println!(
        "{:<W_IP$} {:<W_MAC$} {:<W_HOSTNAME$} {}",
        "IP", "MAC", "HOSTNAME", "VENDOR"
    );
    for h in hosts {
        println!(
            "{:<W_IP$} {:<W_MAC$} {:<W_HOSTNAME$} {}",
            h.ip, h.mac, h.hostname, h.vendor
        );
    }
    println!("\n{} host(s) found.", hosts.len());
}

/// Human-readable table for WiFi scan results.
pub fn print_wifi_table(networks: &[WifiEntry]) {
    if networks.is_empty() {
        println!("No WiFi networks found.");
        return;
    }
    println!(
        "{:<W_SSID$} {:<W_CHANNEL$} {:<W_MAC$} {}",
        "SSID", "CH", "MAC", "SIGNAL (dBm)"
    );
    for w in networks {
        println!(
            "{:<W_SSID$} {:<W_CHANNEL$} {:<W_MAC$} {}",
            w.ssid, w.channel, w.mac, w.signal
        );
    }
    println!("\n{} network(s) found.", networks.len());
}

/// Human-readable output for port scan results.
pub fn print_ports_table(entry: &PortEntry) {
    if entry.hostname.is_empty() {
        println!("Host: {}", entry.ip);
    } else {
        println!("Host: {} ({})", entry.ip, entry.hostname);
    }
    if entry.ports.is_empty() {
        println!("No open TCP ports found.");
        return;
    }
    println!("{:<W_PORTS$} {}", "PORT", "SERVICE");
    for port in &entry.ports {
        println!("{:<W_PORTS$} {}", port, service_name(*port));
    }
    println!("\n{} open port(s).", entry.ports.len());
}

/// Human-readable table for interface listing.
pub fn print_interfaces_table(interfaces: &[InterfaceEntry]) {
    println!(
        "{:<W_NAME$} {:<W_IPV4$} {:<W_IPV6$} {:<W_MAC$} {}",
        "NAME", "IPV4", "IPV6", "MAC", "STATE"
    );
    for i in interfaces {
        let state = if i.is_active {
            "active"
        } else if i.is_up {
            "up"
        } else {
            "down"
        };
        println!(
            "{:<W_NAME$} {:<W_IPV4$} {:<W_IPV6$} {:<W_MAC$} {}",
            i.name,
            i.ipv4.as_deref().unwrap_or(""),
            i.ipv6.as_deref().unwrap_or(""),
            i.mac.as_deref().unwrap_or(""),
            state
        );
    }
}

/// Best-effort well-known service names for the ports table.
fn service_name(port: u16) -> &'static str {
    match port {
        20 => "ftp-data",
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "domain",
        80 => "http",
        110 => "pop3",
        123 => "ntp",
        135 => "msrpc",
        139 => "netbios-ssn",
        143 => "imap",
        443 => "https",
        445 => "microsoft-ds",
        465 => "smtps",
        587 => "submission",
        631 => "ipp",
        993 => "imaps",
        995 => "pop3s",
        1433 => "ms-sql",
        1521 => "oracle",
        2049 => "nfs",
        3306 => "mysql",
        3389 => "ms-wbt",
        5432 => "postgresql",
        5900 => "vnc",
        6379 => "redis",
        8080 => "http-proxy",
        8443 => "https-alt",
        9200 => "elasticsearch",
        27017 => "mongod",
        _ => "",
    }
}
