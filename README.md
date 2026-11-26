```
             _                                       
            | |                                      
  _ __   ___| |_ ___  ___ __ _ _ __  _ __   ___ _ __ 
 | '_ \ / _ \ __/ __|/ __/ _` | '_ \| '_ \ / _ \ '__|
 | | | |  __/ |_\__ \ (_| (_| | | | | | | |  __/ |   
 |_| |_|\___|\__|___/\___\__,_|_| |_|_| |_|\___|_|
```                                                  
***
<img src='./demo.gif' width='550px'/>

[![Arch package](https://repology.org/badge/version-for-repo/arch/netscanner.svg)](https://repology.org/project/netscanner/versions)
[![nixpkgs unstable package](https://repology.org/badge/version-for-repo/nix_unstable/netscanner.svg)](https://repology.org/project/netscanner/versions)
[![Manjaro Stable package](https://repology.org/badge/version-for-repo/manjaro_stable/netscanner.svg)](https://repology.org/project/netscanner/versions)
[![Kali Linux Rolling package](https://repology.org/badge/version-for-repo/kali_rolling/netscanner.svg)](https://repology.org/project/netscanner/versions)

`netscanner` - Network scanner & diagnostic tool.

**FEATURES:**
- [x] List HW Interfaces
- [x] Switching active Interface for scanning & packet-dumping
- [x] WiFi networks scanning
- [x] WiFi signals strength (with charts)
- [x] (IPv4) Pinging CIDR with hostname, oui & mac address
- [x] (IPv6) Pinging CIDR & neighbor discovery with hostname, oui & mac address
- [x] (IPv4) Packetdump (TCP, UDP, ICMP, ARP)
- [x] (IPv6) Packetdump (ICMP6, TCP, UDP)
- [x] start/pause packetdump
- [x] scanning open ports (TCP)
- [x] packet logs filter
- [x] export scanned ips, ports, packets into csv
- [x] traffic counting + DNS records

## CLI usage

Besides the interactive TUI, `netscanner` has one-shot CLI subcommands that print results to stdout — usable in scripts and easy to consume for LLM agents (add `--json` for stable, schema-versioned machine output).

```
netscanner                          # no subcommand: start the interactive TUI
netscanner interfaces [--json]      # list network interfaces
netscanner scan 192.168.1.0/24      # host discovery: ping + ARP + DNS + vendor
netscanner scan 192.168.1.1 --json  # single IP, machine-readable output
netscanner wifi [--json]            # one-shot WiFi scan
netscanner ports 192.168.1.1        # TCP connect-scan (common ports)
netscanner ports 192.168.1.1 --ports 22,80,443,8000-8100
```

Useful flags: `--interface <name>` (scan on a specific interface), `--timeout <seconds>`, `--json`.

Sample JSON output:

```json
{
  "schema_version": 1,
  "command": "scan",
  "timestamp": "2026-11-22T19:46:10.753457398+01:00",
  "duration_ms": 421,
  "error": null,
  "data": [
    { "ip": "192.168.1.1", "mac": "70:70:fc:07:85:c2", "hostname": "router.local", "vendor": "ASUSTek" }
  ]
}
```

Exit codes: `0` success, `1` scan error (with the `error` field set in JSON mode), `2` usage error.

The same scanning engine powers both the TUI and the CLI (`src/scan_core/`), so results are consistent between the two.

## *Notes*:
- Must be run with root privileges. 
- After `cargo install` You may try to change binary file chown & chmod
- Export default path is in the user's `$HOME` directory (linux & macos)
```
sudo chown root:user /home/user/.cargo/bin/netscanner
sudo chmod u+s /home/user/.cargo/bin/netscanner
```

## Install on `Arch Linux`
```
pacman -S netscanner
```

## Install on `Alpine(edge) Linux`
```
apk add netscanner --repository=http://dl-cdn.alpinelinux.org/alpine/edge/testing/
```

## Install with `cargo`
```
cargo install netscanner
```

## Windows Installation

To use `netscanner` on Windows, you need to install [Npcap](https://npcap.com/dist/npcap-1.80.exe), otherwise you may encounter packet.dll error. Npcap is a packet capture library required for network scanning and packet analysis.

## Appreciation
`netscanner` has been made thanks to some awesome libraries that can be found in [Cargo.toml](./Cargo.toml) file.
But mostly I would like to link these two libraries that help me the most:
- Ratatui: [https://github.com/ratatui-org/ratatui](https://github.com/ratatui-org/ratatui)
- libpnet: [https://github.com/libpnet/libpnet](https://github.com/libpnet/libpnet)

> Created by: Lukas Chleba <chlebik@gmail.com>
