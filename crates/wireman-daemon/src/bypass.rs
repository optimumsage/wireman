//! Split tunnelling ("bypass these websites") and "allow LAN" math.
//!
//! Effective bypass = global `Settings.bypass` (if enabled) ∪ profile bypass
//! (if enabled). Domains are resolved to host routes *before* the tunnel
//! comes up so the answers come from the real network.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use wireman_core::cidr;
use wireman_core::ipc::Settings;
use wireman_core::{Bypass, ProfileOptions, WgConfig};

/// Upper bound on resolved addresses kept per tunnel (they accumulate across
/// refreshes so connections to previously returned CDN addresses survive).
pub const MAX_RESOLVED: usize = 4096;
pub const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Merge the global and per-profile bypass lists (only enabled ones).
pub fn effective(settings: &Settings, opts: &ProfileOptions) -> Bypass {
    let mut out = Bypass { enabled: false, domains: vec![], networks: vec![] };
    for b in [&settings.bypass, &opts.bypass] {
        if !b.enabled {
            continue;
        }
        for d in &b.domains {
            if let Some(d) = wireman_core::normalize_domain(d)
                && !out.domains.contains(&d)
            {
                out.domains.push(d);
            }
        }
        out.networks.extend(b.networks.iter().map(IpNet::trunc));
    }
    out.networks = IpNet::aggregate(&out.networks);
    out.enabled = !out.is_empty();
    out
}

/// Resolve every domain (A + AAAA) concurrently on the blocking pool.
/// Failures are logged and skipped.
pub async fn resolve_domains(domains: &[String]) -> BTreeSet<IpAddr> {
    resolve_map(domains).await.into_values().flatten().collect()
}

/// Resolve names concurrently, under one deadline for the whole batch (a
/// dead resolver must not cost RESOLVE_TIMEOUT per name). Names that fail
/// map to an empty list.
pub async fn resolve_map(names: &[String]) -> std::collections::HashMap<String, Vec<IpAddr>> {
    let mut tasks = Vec::with_capacity(names.len());
    for d in names {
        let d = d.clone();
        tasks.push(tokio::task::spawn_blocking(move || {
            let r = (d.as_str(), 0u16).to_socket_addrs().map(|it| it.map(|sa| sa.ip()).collect::<Vec<_>>());
            (d, r)
        }));
    }
    let deadline = tokio::time::Instant::now() + RESOLVE_TIMEOUT;
    let mut out = std::collections::HashMap::new();
    for (name, t) in names.iter().zip(tasks) {
        let ips = match tokio::time::timeout_at(deadline, t).await {
            Ok(Ok((_, Ok(mut ips)))) => {
                ips.sort();
                ips.dedup();
                ips
            }
            Ok(Ok((d, Err(e)))) => {
                log::warn!("cannot resolve {d}: {e}");
                Vec::new()
            }
            Ok(Err(e)) => {
                log::warn!("resolver task failed: {e}");
                Vec::new()
            }
            Err(_) => {
                log::warn!("resolving {name} timed out");
                Vec::new()
            }
        };
        out.insert(name.clone(), ips);
    }
    out
}

/// Literal networks + resolved host addresses, aggregated.
pub fn bypass_nets(networks: &[IpNet], resolved: &BTreeSet<IpAddr>) -> Vec<IpNet> {
    let mut v: Vec<IpNet> = networks.to_vec();
    v.extend(resolved.iter().map(|ip| cidr::host(*ip)));
    IpNet::aggregate(&v)
}

/// LAN ranges to keep outside the tunnel, minus anything the tunnel itself
/// needs (its own subnets and DNS servers — VPNs commonly use 10.x).
pub fn lan_exclusions(iface_nets: &[IpNet], dns: &[IpAddr]) -> Vec<IpNet> {
    let mut keep: Vec<IpNet> = iface_nets.iter().map(IpNet::trunc).collect();
    keep.extend(dns.iter().map(|ip| cidr::host(*ip)));
    cidr::subtract(&cidr::lan_networks(), &keep)
}

/// Replace `0.0.0.0/0` / `::/0` by two `/1` halves so no platform backend
/// switches to its "default route" mode (fwmark tables etc.).
fn split_default(nets: Vec<IpNet>) -> Vec<IpNet> {
    let mut out = Vec::with_capacity(nets.len() + 2);
    for n in nets {
        match n {
            IpNet::V4(v) if v.prefix_len() == 0 => {
                out.push(IpNet::V4(Ipv4Net::new([0, 0, 0, 0].into(), 1).unwrap()));
                out.push(IpNet::V4(Ipv4Net::new([128, 0, 0, 0].into(), 1).unwrap()));
            }
            IpNet::V6(v) if v.prefix_len() == 0 => {
                out.push(IpNet::V6(Ipv6Net::new(0u128.into(), 1).unwrap()));
                out.push(IpNet::V6(Ipv6Net::new((1u128 << 127).into(), 1).unwrap()));
            }
            n => out.push(n),
        }
    }
    out
}

/// Per-peer AllowedIPs after applying bypass / LAN exclusions.
#[derive(Debug, Clone, PartialEq)]
pub struct WgPlan {
    pub allowed: Vec<Vec<IpNet>>,
    /// True when AllowedIPs were rewritten (routes are then managed by us
    /// and peer endpoints are excluded from the tunnel to avoid loops).
    pub managed: bool,
    /// Bypass + LAN networks excluded from the tunnel.
    pub excluded: usize,
}

pub fn plan_wg(
    cfg: &WgConfig,
    endpoints: &[Option<SocketAddr>],
    bypass: &[IpNet],
    allow_lan: bool,
    dns: &[IpAddr],
) -> WgPlan {
    let all_allowed: Vec<IpNet> = cfg.peers.iter().flat_map(|p| p.allowed_ips.iter().copied()).collect();
    let full = cidr::is_full_tunnel_v4(&all_allowed) || cidr::is_full_tunnel_v6(&all_allowed);
    let mut exclude: Vec<IpNet> = bypass.to_vec();
    if allow_lan && full {
        exclude.extend(lan_exclusions(&cfg.interface.addresses, dns));
    }
    let exclude = IpNet::aggregate(&exclude);
    if exclude.is_empty() {
        return WgPlan { allowed: cfg.peers.iter().map(|p| p.allowed_ips.clone()).collect(), managed: false, excluded: 0 };
    }
    let excluded = exclude.len();
    let mut exclude_all = exclude;
    exclude_all.extend(endpoints.iter().flatten().map(|sa| cidr::host(sa.ip())));
    let allowed = cfg.peers.iter().map(|p| split_default(cidr::subtract(&p.allowed_ips, &exclude_all))).collect();
    WgPlan { allowed, managed: true, excluded }
}

/// OpenVPN `--route` arguments (IPv4 only, see module docs) sending the
/// bypass (and LAN) networks via the pre-VPN gateway.
///
/// IPv6: `route-ipv6 … net_gateway` is not reliably supported across
/// OpenVPN 2.4–2.6 builds, so IPv6 bypass entries are not applied for
/// OpenVPN (documented limitation).
pub fn ovpn_route_args(bypass: &[IpNet], allow_lan: bool) -> Vec<String> {
    let mut nets: Vec<IpNet> = bypass.to_vec();
    if allow_lan {
        nets.extend(cidr::lan_networks());
    }
    let mut args = Vec::new();
    for n in IpNet::aggregate(&nets) {
        let IpNet::V4(v4) = n else { continue };
        // Multicast / broadcast cannot be routed via a gateway.
        if v4.network().is_multicast() || v4.network().is_broadcast() {
            continue;
        }
        args.push("--route".into());
        args.push(v4.network().to_string());
        args.push(v4.netmask().to_string());
        args.push("net_gateway".into());
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;
    use wireman_core::{WgInterface, WgPeer};

    fn n(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn cfg(allowed: &[&str]) -> WgConfig {
        WgConfig {
            interface: WgInterface { addresses: vec![n("10.6.0.2/24")], ..Default::default() },
            peers: vec![WgPeer { allowed_ips: allowed.iter().map(|s| n(s)).collect(), ..Default::default() }],
        }
    }

    fn covers(nets: &[IpNet], ip: &str) -> bool {
        let ip: IpAddr = ip.parse().unwrap();
        nets.iter().any(|x| x.contains(&ip))
    }

    #[test]
    fn effective_merges_enabled_lists() {
        let mut s = Settings::default();
        s.bypass.domains = vec!["https://Netflix.com/".into()];
        s.bypass.networks = vec![n("192.0.2.0/24")];
        let mut o = ProfileOptions {
            bypass: Bypass { enabled: true, domains: vec!["netflix.com".into(), "bank.example".into()], networks: vec![n("192.0.2.7/32")] },
            ..Default::default()
        };
        let e = effective(&s, &o);
        assert_eq!(e.domains, vec!["netflix.com", "bank.example"]);
        assert_eq!(e.networks, vec![n("192.0.2.0/24")]);
        assert!(e.enabled);

        o.bypass.enabled = false;
        s.bypass.enabled = false;
        assert!(!effective(&s, &o).enabled);
    }

    #[test]
    fn no_exclusions_keeps_config() {
        let c = cfg(&["0.0.0.0/0", "::/0"]);
        let p = plan_wg(&c, &[], &[], false, &[]);
        assert!(!p.managed);
        assert_eq!(p.allowed[0], c.peers[0].allowed_ips);
    }

    #[test]
    fn bypass_and_endpoint_excluded() {
        let c = cfg(&["0.0.0.0/0", "::/0"]);
        let resolved: BTreeSet<IpAddr> = ["203.0.113.7".parse().unwrap(), "2001:db8::1".parse().unwrap()].into();
        let bypass = bypass_nets(&[n("198.51.100.0/24")], &resolved);
        let ep: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let p = plan_wg(&c, &[Some(ep)], &bypass, false, &[]);
        assert!(p.managed);
        assert_eq!(p.excluded, 3);
        let a = &p.allowed[0];
        assert!(!covers(a, "203.0.113.7"));
        assert!(!covers(a, "198.51.100.20"));
        assert!(!covers(a, "192.0.2.1"), "endpoint must stay outside the tunnel");
        assert!(!covers(a, "2001:db8::1"));
        assert!(covers(a, "8.8.8.8"));
        assert!(covers(a, "2606:4700::1111"));
        // No /0 left: backends never enter default-route mode.
        assert!(a.iter().all(|x| x.prefix_len() > 0));
    }

    #[test]
    fn allow_lan_only_for_full_tunnel_and_keeps_vpn_subnet() {
        let c = cfg(&["0.0.0.0/0"]);
        let dns: IpAddr = "10.2.0.1".parse().unwrap();
        let p = plan_wg(&c, &[], &[], true, &[dns]);
        assert!(p.managed);
        let a = &p.allowed[0];
        assert!(!covers(a, "192.168.1.10"));
        assert!(!covers(a, "172.16.5.5"));
        assert!(covers(a, "10.6.0.1"), "own subnet stays in the tunnel");
        assert!(covers(a, "10.2.0.1"), "tunnel DNS stays in the tunnel");
        assert!(!covers(a, "10.99.0.1"));

        // Split tunnel config: allow_lan must not remove the VPN's routes.
        let c = cfg(&["10.0.0.0/8"]);
        let p = plan_wg(&c, &[], &[], true, &[]);
        assert!(!p.managed);
        assert_eq!(p.allowed[0], vec![n("10.0.0.0/8")]);
    }

    #[test]
    fn ovpn_routes() {
        let args = ovpn_route_args(&[n("203.0.113.7/32"), n("2001:db8::/32")], false);
        assert_eq!(args, vec!["--route", "203.0.113.7", "255.255.255.255", "net_gateway"]);
        let args = ovpn_route_args(&[], true);
        assert!(args.windows(3).any(|w| w[0] == "192.168.0.0" && w[1] == "255.255.0.0"));
        assert!(!args.iter().any(|a| a.starts_with("224.")));
    }
}
