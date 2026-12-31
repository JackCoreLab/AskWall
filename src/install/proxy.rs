//! A configured local proxy is an outbound destination for the client.
//! Keep ordinary IPC local. Never identify a proxy by an executable name,
//! an open port, or the fact that a process also has external connections.
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, GlobalFree, HGLOBAL};
use windows::Win32::Networking::WinHttp::{
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG, WinHttpGetIEProxyConfigForCurrentUser,
};

use super::{FWP_CONDITION_FLAG_IS_APPCONTAINER_LOOPBACK, FWP_CONDITION_FLAG_IS_LOOPBACK};
use crate::wfp::condition::{FilterCondition as C, IpProto};

pub(crate) type Endpoints = BTreeSet<SocketAddr>;

/// Read only explicit proxies. Do not fetch PAC scripts, run WPAD, resolve
/// names or make test connections. Never retain a URI with credentials.
pub(crate) fn current() -> io::Result<Endpoints> {
    let mut targets = system_proxies()?;
    for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        if let Ok(value) = std::env::var(key) {
            add_server(value.trim(), &mut targets);
        }
    }
    // A malformed setting must not turn a policy rebuild into thousands
    // of filter additions or silently truncate the protected destinations.
    if targets.len() > 64 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Too many local proxy endpoints"));
    }
    Ok(targets)
}

fn system_proxies() -> io::Result<Endpoints> {
    let mut config = WINHTTP_CURRENT_USER_IE_PROXY_CONFIG::default();
    let mut targets = Endpoints::new();
    match unsafe { WinHttpGetIEProxyConfigForCurrentUser(&mut config) } {
        Ok(()) => {
            if !config.lpszProxy.is_null() {
                let raw = String::from_utf16_lossy(unsafe { config.lpszProxy.as_wide() });
                parse_windows(&raw, &mut targets);
            }
            for s in [config.lpszProxy, config.lpszProxyBypass, config.lpszAutoConfigUrl] {
                if !s.is_null() {
                    let _ = unsafe { GlobalFree(HGLOBAL(s.0.cast())) };
                }
            }
        }
        Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => {}
        Err(e) => return Err(io::Error::other(e.to_string())),
    }
    Ok(targets)
}

fn parse_windows(value: &str, targets: &mut Endpoints) {
    for item in value.split(|c: char| c == ';' || c.is_ascii_whitespace()) {
        let entry = match item.split_once('=') {
            Some(("", rest)) => rest,
            Some((scheme, rest)) if proxy_scheme(scheme) => rest,
            _ => item,
        };
        add_server(entry, targets);
    }
}

fn proxy_scheme(scheme: &str) -> bool {
    matches!(scheme.to_ascii_lowercase().as_str(),
        "http" | "https" | "ftp" | "socks" | "socks4" | "socks4a" | "socks5" | "socks5h")
}

fn add_server(server: &str, targets: &mut Endpoints) {
    let authority = match server.split_once("://") {
        Some((scheme, rest)) if proxy_scheme(scheme) => rest,
        Some(_) => return,
        None => server,
    };
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.contains(['/', '\\', '?', '#']) { return; }
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let Some((host, port)) = host_port.rsplit_once(':') else { return };
    let Ok(port @ 1..) = port.parse::<u16>() else { return };
    if host.eq_ignore_ascii_case("localhost") || host.eq_ignore_ascii_case("localhost.") {
        targets.insert(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        targets.insert(SocketAddr::from((Ipv6Addr::LOCALHOST, port)));
    } else if let Ok(addr) = host_port.parse::<SocketAddr>() {
        let ip = addr.ip().to_canonical();
        if ip.is_loopback() {
            targets.insert(SocketAddr::new(ip, port));
        }
    }
}

/// Inclusive gaps between sorted, distinct points. A missing last gap
/// at the top of the IPv6 address space must not wrap back to zero.
fn gaps(points: impl Iterator<Item = u128>, max: u128) -> Vec<(u128, u128)> {
    let mut ranges = Vec::new();
    let mut start = 0;
    for point in points {
        if start < point { ranges.push((start, point - 1)); }
        if point == max { return ranges; }
        start = point + 1;
    }
    ranges.push((start, max));
    ranges
}

/// The old unconditional loopback permit must never also be installed.
/// Partition TCP by port, then by address on just the configured ports.
/// No per-app proxy grants are added. A matching client is evaluated by
/// the normal block, rule, app and default filters, including timed grants.
pub(super) fn permits(targets: &Endpoints, v6: bool, outbound: bool) -> Vec<Vec<C>> {
    let flags = C::FlagsAnySet(
        FWP_CONDITION_FLAG_IS_LOOPBACK | FWP_CONDITION_FLAG_IS_APPCONTAINER_LOOPBACK,
    );
    if !outbound { return vec![vec![flags]]; }
    let mut ports = BTreeMap::<u16, BTreeSet<u128>>::new();
    for endpoint in targets {
        // A dual-stack socket may reach an IPv4 destination at ALE V6
        // only. Both address forms have to leave the IPC exception.
        let addr = match (endpoint.ip(), v6) {
            (IpAddr::V4(ip), false) => u128::from(u32::from(ip)),
            (IpAddr::V4(ip), true) => u128::from(ip.to_ipv6_mapped()),
            (IpAddr::V6(ip), true) => u128::from(ip),
            (IpAddr::V6(_), false) => continue,
        };
        ports.entry(endpoint.port()).or_default().insert(addr);
    }
    if ports.is_empty() { return vec![vec![flags]]; }
    let tcp = C::Protocol(IpProto::Tcp);
    let mut plan = vec![
        vec![flags.clone(), C::ProtocolBelow(IpProto::Tcp)],
        vec![flags.clone(), C::ProtocolAbove(IpProto::Tcp)],
    ];
    for (lo, hi) in gaps(ports.keys().copied().map(u128::from), u16::MAX.into()) {
        let range = if lo == hi { C::RemotePort(lo as u16) }
            else { C::RemotePortRange(lo as u16, hi as u16) };
        plan.push(vec![flags.clone(), tcp.clone(), range]);
    }
    let max = if v6 { u128::MAX } else { u32::MAX.into() };
    for (port, addresses) in ports {
        for (lo, hi) in gaps(addresses.into_iter(), max) {
            let range = match (v6, lo == hi) {
                (true, true) => C::RemoteAddrV6 { addr: lo.into(), prefix: None },
                (false, true) => C::RemoteAddrV4 { addr: (lo as u32).into(), prefix: None },
                (true, false) => C::RemoteAddrV6Range(lo.into(), hi.into()),
                (false, false) => C::RemoteAddrV4Range((lo as u32).into(), (hi as u32).into()),
            };
            plan.push(vec![flags.clone(), tcp.clone(), C::RemotePort(port), range]);
        }
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoints(values: &[&str]) -> Endpoints {
        values.iter().map(|value| value.parse().unwrap()).collect()
    }

    #[test]
    #[ignore = "Requires ASKWALL_EXPECT_SYSTEM_PROXY set to a configured loopback socket"]
    fn current_user_proxy_is_visible_without_environment_hints() {
        let expected = std::env::var("ASKWALL_EXPECT_SYSTEM_PROXY").unwrap().parse().unwrap();
        assert!(system_proxies().unwrap().contains(&expected));
    }

    #[test]
    fn windows_proxy_lists_merge_schemes_and_deduplicate_endpoints() {
        let mut targets = Endpoints::new();
        parse_windows(
            " HTTP = 127.0.0.42:31001 ;https=127.0.0.42:31001; SOCKS5=[::1]:49173; \
             ftp=ftp://LOCALHOST.:5049; http=127.0.0.8:6011 https=127.0.0.9:6011; http=proxy.example:3128",
            &mut targets,
        );
        assert_eq!(targets, endpoints(&[
            "127.0.0.42:31001", "[::1]:49173", "127.0.0.1:5049", "[::1]:5049",
            "127.0.0.8:6011", "127.0.0.9:6011",
        ]));
    }

    #[test]
    fn only_explicit_local_authorities_with_valid_ports_are_targets() {
        let mut targets = Endpoints::new();
        for server in [
            "socks5h://example:abc@127.0.0.9:1/", "http://[::ffff:127.0.0.8]:1",
            "https://localhost:65535", "SOCKS4A://[::1]:28141",
        ] {
            add_server(server, &mut targets);
        }
        assert_eq!(targets, endpoints(&[
            "127.0.0.9:1", "127.0.0.8:1", "127.0.0.1:65535", "[::1]:65535", "[::1]:28141",
        ]));
        targets.clear();
        for server in [
            "", "127.0.0.1", "localhost:0", "localhost:65536", "[::1]:invalid",
            "0.0.0.0:81", "[::]:81", "192.168.0.2:81", "[2001:db8::1]:81",
            "localhost.example:81", "http://localhost:81@proxy.example:81",
            "file://127.0.0.1:81", "http://localhost:81/proxy.pac",
            "http://localhost:81?query", "http://localhost:81#fragment",
        ] {
            add_server(server, &mut targets);
            assert!(targets.is_empty(), "unexpected target from {server}");
        }
    }

    #[test]
    fn inclusive_gaps_keep_singletons_and_do_not_wrap() {
        assert_eq!(gaps(std::iter::empty(), u128::MAX), [(0, u128::MAX)]);
        assert!(gaps([0, 1].into_iter(), 1).is_empty());
        assert_eq!(gaps([1, 2, 4, 65535].into_iter(), 65535), [(0, 0), (3, 3), (5, 65534)]);
        assert_eq!(gaps([0, 1, u128::MAX].into_iter(), u128::MAX), [(2, u128::MAX - 1)]);
    }

    // Evaluate the emitted conditions without a WFP engine. The expected
    // result below uses exact socket membership, independent of gap splitting.
    fn matches_packet(c: &C, flags: u32, protocol: u8, remote: SocketAddr) -> bool {
        match c {
            C::FlagsAnySet(mask) => flags & *mask != 0,
            C::Protocol(IpProto::Tcp) => protocol == 6,
            C::ProtocolBelow(IpProto::Tcp) => protocol < 6,
            C::ProtocolAbove(IpProto::Tcp) => protocol > 6,
            C::RemotePort(port) => remote.port() == *port,
            C::RemotePortRange(lo, hi) => (*lo..=*hi).contains(&remote.port()),
            C::RemoteAddrV4Range(lo, hi) => matches!(remote.ip(), IpAddr::V4(ip) if (*lo..=*hi).contains(&ip)),
            C::RemoteAddrV6Range(lo, hi) => matches!(remote.ip(), IpAddr::V6(ip) if (*lo..=*hi).contains(&ip)),
            C::RemoteAddrV4 { addr, prefix: None } => remote.ip() == IpAddr::V4(*addr),
            C::RemoteAddrV6 { addr, prefix: None } => remote.ip() == IpAddr::V6(*addr),
            _ => panic!("unexpected loopback permit condition {c:?}"),
        }
    }

    #[test]
    fn only_flagged_loopback_is_exempt_except_exact_outbound_tcp_proxy_sockets() {
        let addresses = [
            "127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5",
            "127.255.255.255", "192.0.2.1", "::", "::1", "::2", "2001:db8::1",
            "::ffff:127.0.0.1", "::ffff:127.0.0.2", "::ffff:127.0.0.3",
        ].map(|s| s.parse::<IpAddr>().unwrap());
        let loopback = FWP_CONDITION_FLAG_IS_LOOPBACK;
        let container = FWP_CONDITION_FLAG_IS_APPCONTAINER_LOOPBACK;
        for targets in [
            Endpoints::new(),
            endpoints(&["127.0.0.1:39201"]),
            endpoints(&[
                "127.0.0.4:39201", "127.0.0.2:39201", "127.0.0.1:39201",
                "127.0.0.2:39202", "127.0.0.2:39204", "127.255.255.255:1",
                "[::1]:39201", "[::1]:65535",
            ]),
        ] {
            for outbound in [false, true] {
                let plans = [permits(&targets, false, outbound), permits(&targets, true, outbound)];
                for ip in addresses {
                    let plan = &plans[ip.is_ipv6() as usize];
                    for port in [0, 1, 2, 39200, 39201, 39202, 39203, 39204, 39205, 65534, 65535] {
                        let remote = SocketAddr::new(ip, port);
                        let mask = loopback | container;
                        for flags in [0, !mask, loopback, container, mask] {
                            for protocol in [1, 5, 6, 7, 17, 58] {
                                let exempt = plan.iter().any(|rule| rule.iter().all(|c| {
                                    matches_packet(c, flags, protocol, remote)
                                }));
                                let proxy = outbound && protocol == 6 &&
                                    targets.contains(&SocketAddr::new(ip.to_canonical(), port));
                                assert_eq!(exempt, flags & mask != 0 && !proxy,
                                    "outbound={outbound} {remote} {flags} {protocol} {targets:?}");
                            }
                        }
                    }
                }
            }
        }
    }
}
