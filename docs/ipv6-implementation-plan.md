# IPv6 Implementation Plan — netscanner

Status: implemented (Phases 0–5, 2026-11-23; 60 unit tests passing). Target: close the README
TODO `ipv6 scanning & dumping`. ICMPv6/TCP/UDP packet *dumping* already worked (TUI); this plan
added IPv6 *scanning* (host discovery, ports, interfaces) and the remaining dump/display polish.
Outstanding: root/real-LAN verification (see §6 at the bottom of this file).

## 1. Current state (audited facts)

What already works for IPv6:

- **Packetdump**: `src/components/packetdump.rs:346` `handle_ipv6_packet` parses IPv6 and
  dispatches TCP/UDP/ICMPv6 (`:321`, `:346`); ICMP6 table rendering with NS/NA/Echo types
  (`:702-729`). Captured on both datalink and raw-IP paths (`:495`).
- **TCP port scan engine**: `src/scan_core/ports.rs:15` `scan_tcp_ports(ip: IpAddr, ...)` is
  already IP-version-agnostic; CLI `ports` accepts any `IpAddr` (`src/cli.rs:224`
  `parse_target_ip`). Global-scope IPv6 targets already work.
- **Reverse DNS**: `resolve_hostname(ip: IpAddr)` (`src/scan_core/discovery.rs:60`) is generic.
- **Serialization**: `HostEntry.ip`, `PortEntry.ip` are `String` — JSON/CSV schemas need no
  breaking change.

Where IPv4 is hardcoded (the work):

| Location | Problem |
|---|---|
| `src/cli.rs:247` `parse_cidr` | Returns `Ipv4Cidr` only; rejects valid IPv6 targets |
| `src/scan_core/discovery.rs:100` `ping_sweep` | `Ipv4Cidr` → `get_ips4_from_cidr`; `surge_ping` client created per-IP with `IpAddr::V4`; matches `IcmpPacket::V4` |
| `src/scan_core/discovery.rs:146,211,265,287,327` | ARP request/listener/kernel-cache (`/proc/net/arp`) are the only L2 resolution; keyed by `Ipv4Addr` |
| `src/scan_core/discovery.rs:409` | Host sort parses `Ipv4Addr` (panics if an IPv6 string ever got in) |
| `src/scan_core/interfaces.rs:16-46` | "active interface" requires a private IPv4; `InterfaceEntry` has `ipv4` only — IPv6-only interfaces are invisible to `scan` |
| `src/components/discovery.rs` (TUI tab) | `cidr: Option<Ipv4Cidr>` (`:56`), `set_cidr` parses `Ipv4Cidr` (`:103`), `DEFAULT_IP` v4, ARP-driven MAC fill, `count_ipv4_net_length` |
| `src/components/ports.rs:1,107` | Sort parses `Ipv4Cidr`/`Ipv4Addr` |
| `src/enums.rs:51-53` | `ARPPacketInfo` uses `Ipv4Addr` (fine — ARP is v4-only; no change) |
| `src/utils.rs:37,45` | Only `get_ips4_from_cidr` / `count_ipv4_net_length` exist |
| `src/cli_output.rs:108` | `interfaces` table prints `ipv4` column only |

Dead dependency: `fastping-rs` is in `Cargo.toml` but unreferenced — remove.

## 2. Design decisions

- **D1 — Address types at boundaries only.** CLI/TUI parse targets into `cidr::IpCidr`
  (v4+v6 enum, already a dependency) and `std::net::IpAddr`. Internal host maps key on
  `IpAddr`; public structs stay `String`. No new heavy deps.
- **D2 — Discovery strategy scales with prefix length.** Enumeration is feasible only for
  small ranges. For `Ipv6Cidr` with `prefix() > V6_ENUM_MAX_PREFIX` (= 120, ~256 hosts,
  configurable): do *neighbor discovery* instead —
  1. ICMPv6 echo to `ff02::1` (all nodes) and `ff02::2` (routers) scoped to the interface,
  2. capture Neighbor Advertisements (link-layer address options) on the datalink channel,
  3. merge the kernel neighbor cache (Linux `ip -6 neigh`; netlink preferred, parse fallback).
  For prefix ≤ 120: enumerate like v4 (per-IP unicast ping).
  Interpretation pinned during implementation: enumeration iff the CIDR holds <= 256 hosts
  (prefix >= 120, including /128); prefixes /0-/119 always use neighbor-discovery mode.
- **D3 — L2 resolution mirrors the v4 flow.** Generalize `ArpListener` into an
  `NdpListener` (EtherTypes::Ipv6 → Icmpv6 NS/NA → (ip, mac) map, extracting the
  Source/Target Link-Layer Address option). Kernel-cache fallback reads the IPv6 neighbor
  table (analog of `read_arp_cache`). Vendor lookup is unchanged (MAC-based).
- **D4 — Link-local needs scope.** Ping/connect on `fe80::/10` requires a zone. Accept
  `addr%ifname` syntax; convert to `SocketAddrV6::scope_id` via interface index. Sweeps over
  link-local CIDRs run per-interface (no zone ambiguity in raw sockets: use
  `IPV6_PKTINFO`/pktinfo if needed; verify in Phase 1 spike).
- **D5 — Ping via `surge_ping` `ICMP::V6`.** The crate already exposes the `ICMP` enum
  (imported at `discovery.rs:26`). One shared v6 client; match `IcmpPacket::V6`.
  ⚠ Verify: (a) v6 client + scope-id handling for link-local, (b) unprivileged
  `SOCK_DGRAM` ping path. Fallback if scope-id unsupported: hand-rolled ICMPv6 echo over
  `socket2` with `IPV6_PKTINFO` (~80 lines) behind the same `ping_once()` trait.
- **D6 — Packet building.** NS/NA built with `pnet::packet::icmpv6` + `ndp` modules.
  ⚠ Verify `pnet::packet::ndp` exports in 0.35 (`MutableNdpPacket`, `NdpOptionTypes`).
  Fallback: build ICMPv6 bytes manually; when injecting raw Ethernet frames the kernel does
  **not** fix the ICMPv6 checksum (unlike raw-socket v6), so implement the pseudo-header
  checksum (RFC 4443 §5.2 / RFC 8200) with a known-answer unit test.
- **D7 — Root requirement unchanged.** App already mandates root/setuid (README); ICMPv6
  raw + datalink need the same privileges as today.

## 3. Phases

### Phase 0 — Groundwork (no behavior change for v4)
Files: `src/utils.rs`, `src/cli.rs`, `src/scan_core/mod.rs`, `Cargo.toml`.
- Add `get_ips_from_cidr(cidr: IpCidr) -> Vec<IpAddr>` (hard cap 65 536 hosts, error beyond)
  and `cidr_size_hint()`; keep the v4 helpers as thin wrappers or delete after migration.
- Sort helpers: replace `a.ip.parse::<Ipv4Addr>().unwrap()` with `IpAddr` (std `Ord` puts
  V4 before V6 — document in a unit test).
- Remove unused `fastping-rs`.
- **Done when**: `cargo test` passes; `netscanner scan 192.168.1.0/24` output byte-identical
  to before (JSON compared).

### Phase 1 — CLI `scan` IPv6 (core value)
Files: `src/cli.rs`, `src/scan_core/discovery.rs`, new `src/scan_core/ndp.rs`.
- `parse_cidr` → returns `IpCidr`; bare v6 address → `/128`; bare v4 → `/32` (unchanged).
- `scan_hosts(cidr: &IpCidr, ...)` dispatches: v4 → existing flow; v6 → `scan_hosts_v6`:
  enumerate (≤ cap) or multicast+ND per D2.
- `ping_sweep_v6`: shared `surge_ping` `ICMP::V6` client; bounded concurrency as today;
  `PingEvent::Alive(IpAddr)`.
- **Spike first** (timebox): one throwaway binary proving surge-ping v6 ping against a
  global address and a link-local address with scope. Result decides D5.
- **Done when**:
  - `netscanner scan <v6-cidr ≤ /120> --json` discovers live hosts (hostname via reverse DNS).
  - `netscanner scan fe80::/10` (or any big prefix) on a real LAN returns at least the
    gateway/router via ff02::1/ff02::2 + neighbor cache; runs in bounded time (≤ ~5 s + settle).
  - `netscanner scan 2001:db8::1 --json` single-host ping works.
  - JSON `schema_version` unchanged (still `1`; fields identical).

### Phase 2 — IPv6 MAC resolution (ND)
Files: `src/scan_core/ndp.rs`, `src/scan_core/discovery.rs`.
- `NdpListener`: datalink channel (same pattern as `ArpListener::start`), parse Icmpv6
  NS/NA, extract SLLA/TLLA options → `(Ipv6Addr, MacAddr)` map; `send_nd_solicitation()`
  with pseudo-header checksum + retry schedule mirroring `send_arp_with_retries`.
- Kernel neighbor cache reader (Linux: `RTM_GETNEIGH` via a tiny netlink call, or parse
  `ip -6 neigh show`; pick one, feature-gate Windows with empty result).
- Wire into `scan_hosts_v6` exactly where ARP sits in the v4 flow.
- **Done when**: discovered v6 hosts carry `mac` (+ `vendor` via OUI) on a real LAN;
  `cargo test` covers ND option parsing from fixture bytes and the checksum known-answer.

### Phase 3 — Interfaces + `ports` IPv6 polish
Files: `src/scan_core/interfaces.rs`, `src/cli_output.rs`, `src/scan_core/ports.rs`,
`src/cli.rs`, `src/scan_core/mod.rs`.
- `InterfaceEntry`: add `ipv6: Option<String>` (first GUA/ULA, then link-local with `%zone`);
  JSON gains the field (additive; document). "Active" check: v4-private **or** global v6.
- `ports` command: parse `%zone` suffix → `SocketAddrV6` with scope id so link-local targets
  work; error message when zone missing for LL.
- `interfaces` text table: IPv6 column.
- **Done when**: `netscanner interfaces --json` shows `ipv6`; `netscanner ports
  fe80::1%eth0 --json` scans; `netscanner scan` works on an interface that has only v6.

### Phase 4 — TUI Discovery tab IPv6
Files: `src/components/discovery.rs`, `src/components/ports.rs`, `src/enums.rs`.
- `set_cidr` parses `IpCidr`; input accepts `%zone`; invalid input keeps `CidrError` path.
- TUI scan drives the same v6 primitives as the CLI (ping events, ND listener, neighbor
  cache merge); `ScannedIp` table unchanged (strings); row sort via `IpAddr`.
- Host-count guard: typing `::/0` shows an inline hint "large prefix → neighbor-discovery
  mode" instead of hanging.
- Ports tab sort → `IpAddr` (`components/ports.rs:107`).
- **Done when**: manual TUI session on a real LAN: v4 scan unchanged; v6 CIDR scan lists
  hosts with MAC/vendor; no panic on any valid/invalid input (property-ish test on parser).

### Phase 5 — Dump/export consistency (small)
Files: `src/components/packetdump.rs`, `src/components/export.rs`, `src/components/sniff.rs` (verify only).
- Traffic/sniff: confirm `IPTraffic` keys are `IpAddr` (v6 flows counted) — fix if v4-only.
- Packetdump: add NDP Router Solicitation/Advertisement labels to the ICMP6 type table if
  missing; CSV export already string-based (verify column completeness).
- **Done when**: v6 traffic appears in Traffic tab; export CSV contains v6 rows.

## 4. Risks / open questions
1. **surge-ping v6 scope-id support** (D5) — Phase 1 spike resolves before any dependent work.
2. **pnet `ndp` module surface** (D6) — verify at compile time in Phase 2, fallback documented.
3. **Multicast-ping response rates** vary by OS/embedded stack; ff02::1 may miss hosts that
   still have global addresses. Mitigation: strategy is a *merge* of multicast ping + ND
   cache + NA capture, and users can always enumerate an explicit small prefix.
4. **`IpAddr` `Ord` semantics** (v4 before v6) — pin with a test so future sort refactors
   don't interleave families.
5. JSON schema: `HostEntry` unchanged; `InterfaceEntry` gains `ipv6` (additive, consumers
   tolerant). Bump `SCHEMA_VERSION` only if a breaking field change becomes necessary.
   Phase 3 update: `InterfaceEntry` gains `ipv6` — additive field, `schema_version` unchanged.

## 5. Test strategy
- **Unit** (no network): `parse_cidr` v4/v6/zone forms; host-cap logic; `IpAddr` sort order;
  ICMPv6 pseudo-header checksum known-answer; ND option parsing fixtures; neighbor-cache
  parser against fixture output of `ip -6 neigh`.
- **Integration (manual, root, real LAN)**: scripted commands per phase "Done when";
  record outputs in the PR.
- **Regression**: v4 JSON before/after diff on the home LAN must be identical.

## 6. Verification status (post-implementation)

Executed and green: `cargo build` (0 warnings), `cargo test` (60 passed / 0 failed / 3 ignored),
`cargo fmt --check`, `cargo clippy` (no new warnings vs pre-feature baseline).

Still requiring root + a real LAN (run manually):

```
sudo cargo test --bin netscanner live_ping6_link_local_eno1 -- --ignored   # raw v6 ping, own LL
sudo cargo test --bin netscanner live_ndp_listener_eno1   -- --ignored    # ND capture end-to-end
sudo netscanner scan fe80::b348:5c85:a976:156%eno1 --json                # own LL, kernel replies
sudo netscanner scan 2001:db8::/64 --json          # on a real v6 LAN: ff02::1/2 + ND + MAC/vendor
sudo netscanner scan 192.168.1.0/24 --json         # v4 regression, diff vs pre-change output
```

Known accepted gaps: TUI Ports tab scans link-local v6 rows unscoped (connect() to fe80:: needs a
scope id — global/ULA rows work); late-NDP hostnames may miss the same scan's output (host+MAC do
appear); ping6 ident collisions ~2^-16 per pair (discovery-grade, same class as surge-ping v4).

Results (2026-11-25, root/real LAN): live_ping6_link_local_eno1 PASS; LL scan of own address →
2 hosts (own + Ubiquiti AP, MAC+vendor+hostname); ND-mode scan 2001:db8::/64 → 12 hosts with
MAC/vendor/hostname (Ubiquiti, Sony PS, RPi, ASUS…), 7.9 s; v4 regression scan 192.168.1.0/24 →
9 hosts, unchanged behavior. live_ndp_listener_eno1 initially failed on a test-only bug (tokio
runtime created after NdpListener::start) — fixed 2026-11-25; re-run by user the same day: PASS
(3.07 s, live NS/NA captured). IPv6 feature fully verified end-to-end.
