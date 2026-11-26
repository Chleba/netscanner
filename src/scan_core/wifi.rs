//! Headless WiFi scanning.
//!
//! Ported from `src/components/wifi_scan.rs` (TUI-only) so both the TUI and
//! the CLI share the same scan/dedup logic.

use color_eyre::eyre::Result;

use super::WifiEntry;

/// Run one WiFi scan and return deduplicated networks (one entry per SSID,
/// keeping the strongest signal), sorted by signal strength descending.
///
/// Known-RSSI networks (negative dBm values) sort before unknown ones.
pub async fn scan_wifi() -> Result<Vec<WifiEntry>> {
    let networks = tokio_wifiscanner::scan().await?;

    let mut entries: Vec<WifiEntry> = Vec::new();
    for w in networks {
        let signal = w.signal_level.parse::<f32>().unwrap_or(-100.0);
        let channel = w.channel.parse::<u8>().unwrap_or(0);

        if let Some(n) = entries.iter_mut().find(|item| item.ssid == w.ssid) {
            if n.signal < signal {
                n.signal = signal;
                n.mac = w.mac;
                n.channel = channel;
            }
        } else {
            entries.push(WifiEntry {
                ssid: w.ssid,
                channel,
                signal,
                mac: w.mac,
            });
        }
    }

    // -- sort by signal strength (known RSSI first, descending)
    entries.sort_by(|a, b| match (a.signal < 0.0, b.signal < 0.0) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => b
            .signal
            .partial_cmp(&a.signal)
            .unwrap_or(std::cmp::Ordering::Equal),
    });

    Ok(entries)
}
