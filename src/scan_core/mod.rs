//! Headless core scanning logic shared by the TUI and the CLI.
//!
//! Everything in this module is plain async/sync functions and serializable
//! data — no ratatui, no `Action` channels. The TUI components and the CLI
//! subcommands both call into this module.

pub mod discovery;
pub mod interfaces;
/// Linux-only: NDP (NS/NA) datalink capture and solicitation injection for
/// IPv6 MAC resolution — mirrors the v4 ARP machinery in `discovery.rs`.
#[cfg(target_os = "linux")]
pub mod ndp;
/// Linux-only: raw IPPROTO_ICMPV6 sockets; BSD/macOS drop these packets
/// (no checksum fixup on raw v6 sends).
#[cfg(target_os = "linux")]
pub mod ping6;
pub mod ports;
pub mod wifi;

use serde::Serialize;

/// Version of the CLI JSON output schema. Bump on breaking changes.
pub const SCHEMA_VERSION: u32 = 1;

/// Top-level envelope for all CLI JSON output. Stable contract for
/// machine/LLM consumers: parse `error` first, then `data`.
#[derive(Debug, Serialize)]
pub struct CliOutput<T: Serialize> {
    pub schema_version: u32,
    pub command: String,
    pub timestamp: String,
    pub duration_ms: u64,
    pub error: Option<String>,
    pub data: T,
}

impl<T: Serialize> CliOutput<T> {
    pub fn new(command: &str, duration_ms: u64, data: T) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            command: command.to_string(),
            timestamp: chrono::Local::now().to_rfc3339(),
            duration_ms,
            error: None,
            data,
        }
    }

    pub fn error(command: &str, duration_ms: u64, error: &str) -> Self
    where
        T: Default,
    {
        Self {
            schema_version: SCHEMA_VERSION,
            command: command.to_string(),
            timestamp: chrono::Local::now().to_rfc3339(),
            duration_ms,
            error: Some(error.to_string()),
            data: T::default(),
        }
    }
}

/// A discovered host on the local network (host discovery / `netscanner scan`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct HostEntry {
    pub ip: String,
    pub mac: String,
    pub hostname: String,
    pub vendor: String,
}

/// A visible WiFi network (`netscanner wifi`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct WifiEntry {
    pub ssid: String,
    pub channel: u8,
    pub signal: f32,
    pub mac: String,
}

/// Open TCP ports for one host (`netscanner ports`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct PortEntry {
    pub ip: String,
    pub hostname: String,
    pub ports: Vec<u16>,
}

/// A network interface (`netscanner interfaces`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct InterfaceEntry {
    pub name: String,
    pub mac: Option<String>,
    pub ipv4: Option<String>,
    /// First usable IPv6 as "addr/prefix": global unicast (2000::/3) or
    /// unique-local (fc00::/7), falling back to link-local (fe80::/10)
    /// with a `%ifname` zone suffix. Additive JSON field — `schema_version`
    /// stays 1.
    pub ipv6: Option<String>,
    pub is_up: bool,
    pub is_active: bool,
}
