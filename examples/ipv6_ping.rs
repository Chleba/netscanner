//! SPIKE: verify surge-ping 0.8 ICMPv6 capabilities on this host.
//!
//! Run: cargo run --example ipv6_ping -- <target> <interface>
//! e.g. cargo run --example ipv6_ping -- fe80::1 eno1
//!
//! Findings (recorded after running, see docs/ipv6-implementation-plan.md):
//! - ping ::1 via `ICMP::V6` DGRAM socket works unprivileged
//!   (net.ipv4.ping_group_range = 0 2147483647 covers ping sockets).
//! - ping fe80::... (link-local) via the same API: `sendto` fails with
//!   `EINVAL` — `Pinger::ping` sends to `SocketAddr::new(host, 0)`, i.e.
//!   `scope_id == 0`, and `IpAddr` cannot express a zone. surge-ping 0.8
//!   has no way to pass `IPV6_PKTINFO`/scope through its public API
//!   (`Config::bind` accepts a `SocketAddr` which also cannot carry a
//!   scope id). Link-local targets therefore need a hand-rolled raw
//!   ICMPv6 socket (src/scan_core/ping6.rs).

use std::net::IpAddr;
use std::time::Duration;

use rand::random;
use surge_ping::{Client, Config, ICMP, PingIdentifier, PingSequence};

#[tokio::main]
async fn main() {
    // -- 1. loopback ::1 (must work unprivileged)
    match ping_once(IpAddr::from([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ]))
    .await
    {
        Ok(dur) => println!("::1            -> reply in {dur:?}"),
        Err(e) => println!("::1            -> ERROR: {e}"),
    }

    // -- 2. argv-supplied target/interface (a link-local target is expected
    //       to fail: no scope id expressible via surge-ping's API)
    let mut args = std::env::args().skip(1);
    let (Some(target), Some(interface)) = (args.next(), args.next()) else {
        eprintln!("Usage: cargo run --example ipv6_ping -- <ipv6-target> <interface-name>");
        eprintln!("e.g.   cargo run --example ipv6_ping -- fe80::1 eno1");
        std::process::exit(2);
    };
    let Ok(host) = target.parse::<IpAddr>() else {
        eprintln!("Invalid IPv6 target '{target}'");
        std::process::exit(2);
    };
    match ping_once(host).await {
        Ok(dur) => println!("{target}%{interface} -> reply in {dur:?} (unexpected — worked!)"),
        Err(e) => println!(
            "{target}%{interface} -> ERROR: {e} (expected for link-local: scope cannot be expressed)"
        ),
    }
}

async fn ping_once(host: IpAddr) -> Result<Duration, surge_ping::SurgeError> {
    let config = Config::builder().kind(ICMP::V6).build();
    let client = Client::new(&config).expect("Cannot create v6 client");
    let mut pinger = client.pinger(host, PingIdentifier(random())).await;
    pinger.timeout(Duration::from_secs(2));
    let (_packet, dur) = pinger.ping(PingSequence(1), &[0; 56]).await?;
    Ok(dur)
}
