//! CIDR set arithmetic used for split tunnelling ("bypass these sites") and
//! "allow LAN" — computing `AllowedIPs = include - exclude` the same way the
//! official WireGuard Windows client does, but for any list.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

/// Private / local ranges excluded when "allow LAN access" is on.
pub fn lan_networks() -> Vec<IpNet> {
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ]
    .iter()
    .map(|s| s.parse().unwrap())
    .collect()
}

/// Return the minimal set of networks covering `include` minus `exclude`.
pub fn subtract(include: &[IpNet], exclude: &[IpNet]) -> Vec<IpNet> {
    let mut v4: Vec<Ipv4Net> = Vec::new();
    let mut v6: Vec<Ipv6Net> = Vec::new();
    for n in IpNet::aggregate(&include.to_vec()) {
        match n {
            IpNet::V4(n) => v4.push(n),
            IpNet::V6(n) => v6.push(n),
        }
    }
    for ex in IpNet::aggregate(&exclude.to_vec()) {
        match ex {
            IpNet::V4(ex) => v4 = v4.into_iter().flat_map(|n| sub4(n, ex)).collect(),
            IpNet::V6(ex) => v6 = v6.into_iter().flat_map(|n| sub6(n, ex)).collect(),
        }
    }
    let mut out: Vec<IpNet> = v4.into_iter().map(IpNet::V4).chain(v6.into_iter().map(IpNet::V6)).collect();
    out = IpNet::aggregate(&out);
    out
}

fn sub4(n: Ipv4Net, ex: Ipv4Net) -> Vec<Ipv4Net> {
    if ex.contains(&n) {
        return vec![];
    }
    if !n.contains(&ex) {
        return vec![n];
    }
    // Split n into halves repeatedly, keeping the half that doesn't contain ex.
    let mut out = Vec::new();
    let mut cur = n;
    while cur.prefix_len() < ex.prefix_len() {
        let p = cur.prefix_len() + 1;
        let lo = Ipv4Net::new(cur.network(), p).unwrap();
        let hi_addr = Ipv4Addr::from(u32::from(cur.network()) | (1u32 << (32 - p)));
        let hi = Ipv4Net::new(hi_addr, p).unwrap();
        if lo.contains(&ex) {
            out.push(hi);
            cur = lo;
        } else {
            out.push(lo);
            cur = hi;
        }
    }
    out
}

fn sub6(n: Ipv6Net, ex: Ipv6Net) -> Vec<Ipv6Net> {
    if ex.contains(&n) {
        return vec![];
    }
    if !n.contains(&ex) {
        return vec![n];
    }
    let mut out = Vec::new();
    let mut cur = n;
    while cur.prefix_len() < ex.prefix_len() {
        let p = cur.prefix_len() + 1;
        let lo = Ipv6Net::new(cur.network(), p).unwrap();
        let hi_addr = Ipv6Addr::from(u128::from(cur.network()) | (1u128 << (128 - p)));
        let hi = Ipv6Net::new(hi_addr, p).unwrap();
        if lo.contains(&ex) {
            out.push(hi);
            cur = lo;
        } else {
            out.push(lo);
            cur = hi;
        }
    }
    out
}

/// Host network (/32 or /128) for an address.
pub fn host(ip: IpAddr) -> IpNet {
    IpNet::from(ip)
}

/// True if the list routes all IPv4 traffic (contains 0.0.0.0/0 or the
/// 0/1 + 128/1 pair after aggregation).
pub fn is_full_tunnel_v4(nets: &[IpNet]) -> bool {
    IpNet::aggregate(&nets.to_vec()).iter().any(|n| matches!(n, IpNet::V4(n) if n.prefix_len() == 0))
}

pub fn is_full_tunnel_v6(nets: &[IpNet]) -> bool {
    IpNet::aggregate(&nets.to_vec()).iter().any(|n| matches!(n, IpNet::V6(n) if n.prefix_len() == 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn subtract_single_host() {
        let r = subtract(&[n("0.0.0.0/0")], &[n("1.2.3.4/32")]);
        assert_eq!(r.len(), 32);
        assert!(!r.iter().any(|x| x.contains(&"1.2.3.4".parse::<IpAddr>().unwrap())));
        assert!(r.iter().any(|x| x.contains(&"1.2.3.5".parse::<IpAddr>().unwrap())));
        assert!(r.iter().any(|x| x.contains(&"8.8.8.8".parse::<IpAddr>().unwrap())));
    }

    #[test]
    fn subtract_lan_matches_known_list() {
        let r = subtract(&[n("0.0.0.0/0")], &[n("10.0.0.0/8"), n("172.16.0.0/12"), n("192.168.0.0/16")]);
        for ip in ["10.1.1.1", "172.20.0.1", "192.168.1.1"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!r.iter().any(|x| x.contains(&ip)), "{ip}");
        }
        for ip in ["11.0.0.1", "172.32.0.1", "192.169.0.1", "1.1.1.1"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(r.iter().any(|x| x.contains(&ip)), "{ip}");
        }
    }

    #[test]
    fn subtract_v6_and_disjoint() {
        let r = subtract(&[n("::/0"), n("10.0.0.0/24")], &[n("2001:db8::1/128"), n("192.168.0.0/16")]);
        assert!(r.contains(&n("10.0.0.0/24")));
        assert_eq!(r.iter().filter(|x| matches!(x, IpNet::V6(_))).count(), 128);
    }

    #[test]
    fn full_tunnel() {
        assert!(is_full_tunnel_v4(&[n("0.0.0.0/1"), n("128.0.0.0/1")]));
        assert!(!is_full_tunnel_v4(&[n("10.0.0.0/8")]));
    }
}
