//! Kill switch: block everything that does not go through an active tunnel.
//!
//! * Linux: nftables table `inet wireman` loaded atomically with `nft -f -`.
//! * macOS: pf rules in the anchor `com.apple/wireman`. The stock
//!   `/etc/pf.conf` only evaluates `anchor "com.apple/*"`, so a top-level
//!   `com.wireman` anchor would never be consulted without rewriting the
//!   main ruleset; a child of `com.apple` is. pf is enabled with
//!   `pfctl -E` (reference-counted token) and released with `pfctl -X`.
//! * Windows: Windows Filtering Platform filters at the ALE connect /
//!   receive-accept layers in our own sublayer, added through a *dynamic*
//!   WFP session: the kernel deletes them when the engine handle closes,
//!   including when the daemon crashes or is killed, so a dead daemon can
//!   never leave the machine offline. Filters are swapped atomically in
//!   one WFP transaction.
//!
//! The ruleset is the union of every active tunnel that has the kill switch
//! on. Rules are removed when the last such tunnel goes away, on daemon
//! shutdown, and at startup (crash recovery). Rule *generation* is pure and
//! compiled on every platform so it can be unit tested anywhere.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;

use ipnet::IpNet;
use wireman_core::ProfileId;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FwTunnel {
    /// Tunnel interface name (known before the tunnel comes up).
    pub iface: String,
    /// VPN server addresses that must stay reachable.
    pub endpoints: Vec<IpAddr>,
    pub allow_lan: bool,
    /// Bypassed networks (go out the physical interface on purpose).
    pub bypass: Vec<IpNet>,
}

pub const NFT_TABLE: &str = "wireman";
pub const PF_ANCHOR: &str = "com.apple/wireman";

fn split_families(nets: impl IntoIterator<Item = IpNet>) -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for n in IpNet::aggregate(&nets.into_iter().collect::<Vec<_>>()) {
        match n {
            IpNet::V4(_) => v4.push(n.to_string()),
            IpNet::V6(_) => v6.push(n.to_string()),
        }
    }
    (v4, v6)
}

struct Union {
    ifaces: Vec<String>,
    endpoints: Vec<IpNet>,
    lan: Vec<IpNet>,
    bypass: Vec<IpNet>,
}

fn union(tunnels: &[FwTunnel]) -> Union {
    let mut ifaces: Vec<String> = tunnels.iter().map(|t| t.iface.clone()).collect();
    ifaces.sort();
    ifaces.dedup();
    let endpoints = tunnels.iter().flat_map(|t| t.endpoints.iter().map(|ip| IpNet::from(*ip))).collect();
    let lan = if tunnels.iter().any(|t| t.allow_lan) { wireman_core::cidr::lan_networks() } else { vec![] };
    let bypass = tunnels.iter().flat_map(|t| t.bypass.iter().copied()).collect();
    Union { ifaces, endpoints, lan, bypass }
}

fn quote_list(v: &[String]) -> String {
    v.iter().map(|s| format!("\"{s}\"")).collect::<Vec<_>>().join(", ")
}

/// Full `nft -f -` script (idempotent: creates, flushes by deleting, recreates).
pub fn nft_ruleset(tunnels: &[FwTunnel]) -> String {
    let u = union(tunnels);
    let mut s = String::new();
    let _ = writeln!(s, "table inet {NFT_TABLE} {{}}");
    let _ = writeln!(s, "delete table inet {NFT_TABLE}");
    let _ = writeln!(s, "table inet {NFT_TABLE} {{");
    let rules_common = |s: &mut String, dir: &str| {
        let _ = writeln!(s, "    {dir}ifname \"lo\" accept");
        if !u.ifaces.is_empty() {
            let _ = writeln!(s, "    {dir}ifname {{ {} }} accept", quote_list(&u.ifaces));
        }
    };
    let addr_rules = |s: &mut String, field: &str, nets: &[IpNet]| {
        let (v4, v6) = split_families(nets.iter().copied());
        if !v4.is_empty() {
            let _ = writeln!(s, "    ip {field} {{ {} }} accept", v4.join(", "));
        }
        if !v6.is_empty() {
            let _ = writeln!(s, "    ip6 {field} {{ {} }} accept", v6.join(", "));
        }
    };

    // output
    let _ = writeln!(s, "  chain output {{");
    let _ = writeln!(s, "    type filter hook output priority 0; policy drop;");
    rules_common(&mut s, "o");
    addr_rules(&mut s, "daddr", &u.endpoints);
    let _ = writeln!(s, "    udp sport 68 udp dport 67 accept");
    let _ = writeln!(s, "    udp sport 546 udp dport 547 accept");
    let _ = writeln!(s, "    icmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} accept");
    addr_rules(&mut s, "daddr", &u.lan);
    addr_rules(&mut s, "daddr", &u.bypass);
    let _ = writeln!(s, "  }}");

    // input
    let _ = writeln!(s, "  chain input {{");
    let _ = writeln!(s, "    type filter hook input priority 0; policy drop;");
    rules_common(&mut s, "i");
    let _ = writeln!(s, "    ct state established,related accept");
    let _ = writeln!(s, "    udp sport 67 udp dport 68 accept");
    let _ = writeln!(s, "    udp sport 547 udp dport 546 accept");
    let _ = writeln!(s, "    icmpv6 type {{ nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} accept");
    addr_rules(&mut s, "saddr", &u.lan);
    let _ = writeln!(s, "  }}");
    let _ = writeln!(s, "}}");
    s
}

/// pf rules for the anchor (loaded with `pfctl -a com.apple/wireman -f -`).
pub fn pf_ruleset(tunnels: &[FwTunnel]) -> String {
    let u = union(tunnels);
    let mut s = String::new();
    let table = |s: &mut String, name: &str, nets: &[IpNet]| -> bool {
        let (v4, v6) = split_families(nets.iter().copied());
        if v4.is_empty() && v6.is_empty() {
            return false;
        }
        let all: Vec<String> = v4.into_iter().chain(v6).collect();
        let _ = writeln!(s, "table <{name}> const {{ {} }}", all.join(", "));
        true
    };
    let has_ep = table(&mut s, "wm_endpoints", &u.endpoints);
    let has_lan = table(&mut s, "wm_lan", &u.lan);
    let has_bypass = table(&mut s, "wm_bypass", &u.bypass);
    let _ = writeln!(s, "pass quick on lo0 all flags any keep state");
    if !u.ifaces.is_empty() {
        let _ = writeln!(s, "pass quick on {{ {} }} all flags any keep state", u.ifaces.join(" "));
    }
    let _ = writeln!(s, "pass out quick inet proto udp from any port 68 to any port 67 keep state");
    let _ = writeln!(s, "pass in quick inet proto udp from any port 67 to any port 68");
    let _ = writeln!(s, "pass out quick inet6 proto udp from any port 546 to any port 547 keep state");
    let _ = writeln!(s, "pass quick inet6 proto icmp6 all icmp6-type {{ routersol, routeradv, neighbrsol, neighbradv }}");
    if has_ep {
        let _ = writeln!(s, "pass out quick to <wm_endpoints> flags any keep state");
    }
    if has_lan {
        let _ = writeln!(s, "pass out quick to <wm_lan> flags any keep state");
        let _ = writeln!(s, "pass in quick from <wm_lan> flags any keep state");
    }
    if has_bypass {
        let _ = writeln!(s, "pass out quick to <wm_bypass> flags any keep state");
    }
    let _ = writeln!(s, "block drop quick all");
    s
}

/// WFP layer a filter is added at (Windows kill switch).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpLayer {
    ConnectV4,
    ConnectV6,
    RecvV4,
    RecvV6,
}

impl WfpLayer {
    pub const ALL: [WfpLayer; 4] = [WfpLayer::ConnectV4, WfpLayer::ConnectV6, WfpLayer::RecvV4, WfpLayer::RecvV6];

    pub fn is_v6(self) -> bool {
        matches!(self, WfpLayer::ConnectV6 | WfpLayer::RecvV6)
    }

    pub fn is_outbound(self) -> bool {
        matches!(self, WfpLayer::ConnectV4 | WfpLayer::ConnectV6)
    }
}

/// One filter condition. Conditions of a filter are ANDed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WfpCond {
    /// Loopback traffic (FWP_CONDITION_FLAG_IS_LOOPBACK).
    Loopback,
    /// Local interface, by alias; resolved to a LUID when applied.
    Iface(String),
    RemoteNet(IpNet),
    Proto(u8),
    LocalPort(u16),
    RemotePort(u16),
    /// ICMP type (WFP carries it in the local-port field at ALE layers).
    IcmpType(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpFilter {
    pub layer: WfpLayer,
    pub permit: bool,
    /// 0..=15 within our sublayer; the highest matching weight decides.
    pub weight: u8,
    pub conds: Vec<WfpCond>,
}

pub const WFP_PERMIT_WEIGHT: u8 = 12;
pub const WFP_BLOCK_WEIGHT: u8 = 0;

const PROTO_UDP: u8 = 17;
const PROTO_ICMPV6: u8 = 58;

/// Filters for the union of `tunnels`: specific permits, then a block-all
/// per layer at the lowest weight.
pub fn wfp_plan(tunnels: &[FwTunnel]) -> Vec<WfpFilter> {
    let u = union(tunnels);
    let mut out = Vec::new();
    let mut permit = |layer: WfpLayer, conds: Vec<WfpCond>| {
        out.push(WfpFilter { layer, permit: true, weight: WFP_PERMIT_WEIGHT, conds });
    };
    for layer in WfpLayer::ALL {
        permit(layer, vec![WfpCond::Loopback]);
        for i in &u.ifaces {
            permit(layer, vec![WfpCond::Iface(i.clone())]);
        }
        let family = |n: &IpNet| n.addr().is_ipv6() == layer.is_v6();
        // VPN servers (both directions: some servers send first).
        for n in IpNet::aggregate(&u.endpoints).iter().filter(|n| family(n)) {
            permit(layer, vec![WfpCond::RemoteNet(*n)]);
        }
        if layer.is_v6() {
            // DHCPv6 and neighbour discovery.
            permit(layer, vec![WfpCond::Proto(PROTO_UDP), WfpCond::LocalPort(546), WfpCond::RemotePort(547)]);
            let types: &[u16] = if layer.is_outbound() { &[133, 135, 136] } else { &[134, 135, 136] };
            for t in types {
                permit(layer, vec![WfpCond::Proto(PROTO_ICMPV6), WfpCond::IcmpType(*t)]);
            }
        } else {
            permit(layer, vec![WfpCond::Proto(PROTO_UDP), WfpCond::LocalPort(68), WfpCond::RemotePort(67)]);
        }
        for n in IpNet::aggregate(&u.lan).iter().filter(|n| family(n)) {
            permit(layer, vec![WfpCond::RemoteNet(*n)]);
        }
        if layer.is_outbound() {
            for n in IpNet::aggregate(&u.bypass).iter().filter(|n| family(n)) {
                permit(layer, vec![WfpCond::RemoteNet(*n)]);
            }
        }
    }
    for layer in WfpLayer::ALL {
        out.push(WfpFilter { layer, permit: false, weight: WFP_BLOCK_WEIGHT, conds: vec![] });
    }
    out
}

/// Whether the kill switch can be enforced on this machine.
pub fn supported() -> bool {
    if cfg!(target_os = "linux") {
        crate::util::which("nft").is_some() || std::path::Path::new("/usr/sbin/nft").is_file()
    } else {
        cfg!(any(target_os = "macos", windows))
    }
}

/// Owner of the applied kill-switch rules (one per daemon).
pub struct Firewall {
    runtime_dir: PathBuf,
    active: BTreeMap<ProfileId, FwTunnel>,
    applied: bool,
}

impl Firewall {
    pub fn new(runtime_dir: PathBuf) -> Self {
        Self { runtime_dir, active: BTreeMap::new(), applied: false }
    }

    pub fn is_active(&self) -> bool {
        !self.active.is_empty()
    }

    /// Add or replace the rules for one tunnel and apply the union.
    pub async fn set(&mut self, id: &str, spec: FwTunnel) -> Result<(), String> {
        if self.active.get(id) == Some(&spec) && self.applied {
            return Ok(());
        }
        let previous = self.active.insert(id.to_string(), spec);
        let tunnels: Vec<FwTunnel> = self.active.values().cloned().collect();
        let r = self.apply(&tunnels).await;
        if r.is_err() {
            // Keep tracking whatever is still applied, so `remove` can lift it.
            match previous {
                Some(p) => {
                    self.active.insert(id.to_string(), p);
                }
                None => {
                    self.active.remove(id);
                }
            }
        }
        r
    }

    /// Drop one tunnel's rules; removes everything when none are left.
    pub async fn remove(&mut self, id: &str) {
        if self.active.remove(id).is_none() {
            // Nothing tracked, but rules may still be loaded (a failed apply).
            if self.active.is_empty() && self.applied {
                self.clear().await;
            }
            return;
        }
        if self.active.is_empty() {
            self.clear().await;
        } else {
            let tunnels: Vec<FwTunnel> = self.active.values().cloned().collect();
            if let Err(e) = self.apply(&tunnels).await {
                log::error!("kill switch: re-apply failed: {e}");
            }
        }
    }

    /// Change the tunnel interface of an active entry (Windows OpenVPN: the
    /// adapter is only known once connected) and re-apply.
    pub async fn set_iface(&mut self, id: &str, iface: &str) -> Result<(), String> {
        let Some(spec) = self.active.get(id) else { return Ok(()) };
        let mut spec = spec.clone();
        spec.iface = iface.to_string();
        self.set(id, spec).await
    }

    /// Re-apply the current union unchanged. Windows resolves tunnel
    /// interface names when applying, so this is called once an interface
    /// exists (it may not when the tunnel first sets its rules).
    pub async fn reapply(&mut self) -> Result<(), String> {
        if self.active.is_empty() {
            return Ok(());
        }
        let tunnels: Vec<FwTunnel> = self.active.values().cloned().collect();
        self.apply(&tunnels).await
    }

    /// Remove all rules (shutdown and crash recovery).
    pub async fn clear(&mut self) {
        self.active.clear();
        self.applied = false;
        platform::clear(&self.runtime_dir).await;
    }

    async fn apply(&mut self, tunnels: &[FwTunnel]) -> Result<(), String> {
        // Set first: a failed apply may still have loaded some rules.
        self.applied = true;
        platform::apply(&self.runtime_dir, tunnels).await?;
        log::info!("kill switch active for {} tunnel(s)", tunnels.len());
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use crate::util::run_cmd;

    fn nft() -> &'static str {
        if std::path::Path::new("/usr/sbin/nft").is_file() { "/usr/sbin/nft" } else { "nft" }
    }

    pub async fn apply(_rt: &std::path::Path, tunnels: &[FwTunnel]) -> Result<(), String> {
        run_cmd(nft(), &["-f", "-"], Some(&nft_ruleset(tunnels))).await.map(|_| ())
    }

    pub async fn clear(_rt: &std::path::Path) {
        // Fails harmlessly when the table does not exist.
        let _ = run_cmd(nft(), &["delete", "table", "inet", NFT_TABLE], None).await;
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use crate::util::{run_cmd, write_atomic};

    const PFCTL: &str = "/sbin/pfctl";

    fn token_file(rt: &std::path::Path) -> PathBuf {
        rt.join("pf.token")
    }

    pub async fn apply(rt: &std::path::Path, tunnels: &[FwTunnel]) -> Result<(), String> {
        run_cmd(PFCTL, &["-a", PF_ANCHOR, "-f", "-"], Some(&pf_ruleset(tunnels))).await?;
        if !token_file(rt).exists() {
            // `pfctl -E` prints "Token : <n>" on stderr; take a reference so we
            // never disable pf for other users of it.
            let out = tokio::process::Command::new(PFCTL)
                .arg("-E")
                .output()
                .await
                .map_err(|e| format!("pfctl -E: {e}"))?;
            let text = String::from_utf8_lossy(&out.stderr).into_owned() + &String::from_utf8_lossy(&out.stdout);
            match text.lines().find_map(|l| l.strip_prefix("Token : ")).map(str::trim) {
                Some(tok) => {
                    let _ = write_atomic(&token_file(rt), tok.as_bytes());
                }
                None => return Err(format!("pfctl -E did not return a token: {}", text.trim())),
            }
        }
        Ok(())
    }

    pub async fn clear(rt: &std::path::Path) {
        let _ = run_cmd(PFCTL, &["-a", PF_ANCHOR, "-F", "all"], None).await;
        if let Ok(tok) = std::fs::read_to_string(token_file(rt)) {
            let _ = run_cmd(PFCTL, &["-X", tok.trim()], None).await;
            let _ = std::fs::remove_file(token_file(rt));
        }
    }
}

#[cfg(windows)]
// FFI structs are zero-initialised, then filled field by field.
#[allow(clippy::field_reassign_with_default)]
mod platform {
    use std::sync::Mutex;

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid;
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
    use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
    use windows_sys::core::GUID;

    use super::*;

    /// Our sublayer (random, fixed).
    const SUBLAYER: GUID = GUID::from_u128(0x5c3f_9b8e_7a41_4d2c_9e6f_1b2a_3c4d_5e6f);

    struct Engine {
        handle: HANDLE,
        filters: Vec<u64>,
    }
    // SAFETY: the WFP engine handle may be used from any thread; access is
    // serialized by the mutex below.
    unsafe impl Send for Engine {}

    static ENGINE: Mutex<Option<Engine>> = Mutex::new(None);

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn check(what: &str, rc: u32) -> Result<(), String> {
        if rc == 0 { Ok(()) } else { Err(format!("{what} failed: 0x{rc:08x}")) }
    }

    fn luid(alias: &str) -> Option<u64> {
        let w = wide(alias);
        let mut l = NET_LUID_LH { Value: 0 };
        // SAFETY: valid NUL-terminated string and out pointer.
        let rc = unsafe { ConvertInterfaceAliasToLuid(w.as_ptr(), &mut l) };
        // SAFETY: Value is the plain u64 view of the union.
        (rc == 0).then_some(unsafe { l.Value })
    }

    fn open() -> Result<Engine, String> {
        let mut name = wide("Wireman kill switch");
        let mut session = FWPM_SESSION0::default();
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.displayData.name = name.as_mut_ptr();
        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: all pointers valid for the call.
        check("FwpmEngineOpen0", unsafe {
            FwpmEngineOpen0(std::ptr::null(), RPC_C_AUTHN_WINNT, std::ptr::null(), &session, &mut handle)
        })?;
        let mut sub = FWPM_SUBLAYER0::default();
        sub.subLayerKey = SUBLAYER;
        sub.displayData.name = name.as_mut_ptr();
        sub.weight = u16::MAX;
        // SAFETY: valid engine handle and sublayer struct.
        if let Err(e) = check("FwpmSubLayerAdd0", unsafe { FwpmSubLayerAdd0(handle, &sub, std::ptr::null_mut()) }) {
            // SAFETY: handle came from FwpmEngineOpen0.
            unsafe { FwpmEngineClose0(handle) };
            return Err(e);
        }
        Ok(Engine { handle, filters: Vec::new() })
    }

    fn layer_key(l: WfpLayer) -> GUID {
        match l {
            WfpLayer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            WfpLayer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            WfpLayer::RecvV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            WfpLayer::RecvV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        }
    }

    /// Add one filter. Returns Ok(None) when it was skipped (interface not
    /// present yet).
    fn add(handle: HANDLE, f: &WfpFilter, name: &mut [u16]) -> Result<Option<u64>, String> {
        // Owned storage the condition values point into; must outlive the call.
        let mut u64s: Vec<Box<u64>> = Vec::new();
        let mut v4s: Vec<Box<FWP_V4_ADDR_AND_MASK>> = Vec::new();
        let mut v6s: Vec<Box<FWP_V6_ADDR_AND_MASK>> = Vec::new();
        let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
        for c in &f.conds {
            let mut fc = FWPM_FILTER_CONDITION0::default();
            fc.matchType = FWP_MATCH_EQUAL;
            match c {
                WfpCond::Loopback => {
                    fc.fieldKey = FWPM_CONDITION_FLAGS;
                    fc.matchType = FWP_MATCH_FLAGS_ALL_SET;
                    fc.conditionValue.r#type = FWP_UINT32;
                    fc.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
                }
                WfpCond::Iface(alias) => {
                    let Some(l) = luid(alias) else { return Ok(None) };
                    let mut b = Box::new(l);
                    fc.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
                    fc.conditionValue.r#type = FWP_UINT64;
                    fc.conditionValue.Anonymous.uint64 = &mut *b;
                    u64s.push(b);
                }
                WfpCond::RemoteNet(IpNet::V4(n)) => {
                    let mut b = Box::new(FWP_V4_ADDR_AND_MASK {
                        addr: u32::from(n.network()),
                        mask: u32::from(n.netmask()),
                    });
                    fc.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                    fc.conditionValue.r#type = FWP_V4_ADDR_MASK;
                    fc.conditionValue.Anonymous.v4AddrMask = &mut *b;
                    v4s.push(b);
                }
                WfpCond::RemoteNet(IpNet::V6(n)) => {
                    let mut b =
                        Box::new(FWP_V6_ADDR_AND_MASK { addr: n.network().octets(), prefixLength: n.prefix_len() });
                    fc.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                    fc.conditionValue.r#type = FWP_V6_ADDR_MASK;
                    fc.conditionValue.Anonymous.v6AddrMask = &mut *b;
                    v6s.push(b);
                }
                WfpCond::Proto(p) => {
                    fc.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
                    fc.conditionValue.r#type = FWP_UINT8;
                    fc.conditionValue.Anonymous.uint8 = *p;
                }
                WfpCond::LocalPort(p) | WfpCond::IcmpType(p) => {
                    fc.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
                    fc.conditionValue.r#type = FWP_UINT16;
                    fc.conditionValue.Anonymous.uint16 = *p;
                }
                WfpCond::RemotePort(p) => {
                    fc.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                    fc.conditionValue.r#type = FWP_UINT16;
                    fc.conditionValue.Anonymous.uint16 = *p;
                }
            }
            conds.push(fc);
        }
        let mut filter = FWPM_FILTER0::default();
        filter.displayData.name = name.as_mut_ptr();
        filter.layerKey = layer_key(f.layer);
        filter.subLayerKey = SUBLAYER;
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = f.weight;
        filter.numFilterConditions = conds.len() as u32;
        filter.filterCondition = if conds.is_empty() { std::ptr::null_mut() } else { conds.as_mut_ptr() };
        filter.action.r#type = if f.permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
        let mut id = 0u64;
        // SAFETY: filter and everything it points to live until the call returns.
        check("FwpmFilterAdd0", unsafe { FwpmFilterAdd0(handle, &filter, std::ptr::null_mut(), &mut id) })?;
        drop((u64s, v4s, v6s));
        Ok(Some(id))
    }

    fn apply_blocking(plan: Vec<WfpFilter>) -> Result<(), String> {
        let mut g = ENGINE.lock().map_err(|_| "kill switch state poisoned".to_string())?;
        if g.is_none() {
            *g = Some(open()?);
        }
        let eng = g.as_mut().expect("engine just opened");
        let h = eng.handle;
        // SAFETY: valid engine handle.
        check("FwpmTransactionBegin0", unsafe { FwpmTransactionBegin0(h, 0) })?;
        let mut name = wide("Wireman kill switch");
        let result = (|| {
            for id in &eng.filters {
                // SAFETY: ids came from FwpmFilterAdd0 on this engine.
                check("FwpmFilterDeleteById0", unsafe { FwpmFilterDeleteById0(h, *id) })?;
            }
            let mut ids = Vec::with_capacity(plan.len());
            let mut skipped = 0;
            for f in &plan {
                match add(h, f, &mut name)? {
                    Some(id) => ids.push(id),
                    None => skipped += 1,
                }
            }
            Ok::<_, String>((ids, skipped))
        })();
        match result {
            Ok((ids, skipped)) => {
                // SAFETY: valid engine handle with an open transaction.
                check("FwpmTransactionCommit0", unsafe { FwpmTransactionCommit0(h) })?;
                log::debug!("kill switch: {} WFP filters ({skipped} skipped: interface not up yet)", ids.len());
                eng.filters = ids;
                Ok(())
            }
            Err(e) => {
                // SAFETY: valid engine handle with an open transaction.
                unsafe { FwpmTransactionAbort0(h) };
                Err(e)
            }
        }
    }

    pub async fn apply(_rt: &std::path::Path, tunnels: &[FwTunnel]) -> Result<(), String> {
        let plan = wfp_plan(tunnels);
        tokio::task::spawn_blocking(move || apply_blocking(plan)).await.map_err(|e| e.to_string())?
    }

    pub async fn clear(_rt: &std::path::Path) {
        let taken = ENGINE.lock().ok().and_then(|mut g| g.take());
        if let Some(e) = taken {
            // Closing a dynamic session deletes its sublayer and filters.
            // SAFETY: handle came from FwpmEngineOpen0 and is closed once.
            unsafe { FwpmEngineClose0(e.handle) };
            log::debug!("kill switch: WFP session closed");
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod platform {
    use super::*;

    pub async fn apply(_rt: &std::path::Path, _tunnels: &[FwTunnel]) -> Result<(), String> {
        Err("the kill switch is not supported on this platform yet".into())
    }

    pub async fn clear(_rt: &std::path::Path) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(lan: bool) -> FwTunnel {
        FwTunnel {
            iface: "wireman0".into(),
            endpoints: vec!["192.0.2.1".parse().unwrap(), "2001:db8::5".parse().unwrap()],
            allow_lan: lan,
            bypass: vec!["203.0.113.7/32".parse().unwrap()],
        }
    }

    #[test]
    fn nft_rules() {
        let r = nft_ruleset(&[spec(false)]);
        assert!(r.starts_with("table inet wireman {}\ndelete table inet wireman\n"));
        assert!(r.contains("policy drop;"));
        assert!(r.contains("oifname { \"wireman0\" } accept"));
        assert!(r.contains("iifname { \"wireman0\" } accept"));
        assert!(r.contains("ip daddr { 192.0.2.1/32 } accept"));
        assert!(r.contains("ip6 daddr { 2001:db8::5/128 } accept"));
        assert!(r.contains("ip daddr { 203.0.113.7/32 } accept"));
        assert!(r.contains("ct state established,related accept"));
        assert!(!r.contains("192.168.0.0/16"));
        let r = nft_ruleset(&[spec(true)]);
        assert!(r.contains("192.168.0.0/16"));
        assert!(r.contains("ip saddr {"));
        // Balanced braces => parsable structure.
        assert_eq!(r.matches('{').count(), r.matches('}').count());
    }

    #[test]
    fn nft_union_of_tunnels() {
        let mut b = spec(false);
        b.iface = "wiremantun0".into();
        let r = nft_ruleset(&[spec(false), b]);
        assert!(r.contains("oifname { \"wireman0\", \"wiremantun0\" } accept"));
    }

    #[test]
    fn wfp_filters() {
        let plan = wfp_plan(&[spec(false)]);
        // Block-all at the lowest weight, once per layer, at the end.
        let blocks: Vec<&WfpFilter> = plan.iter().filter(|f| !f.permit).collect();
        assert_eq!(blocks.len(), 4);
        assert!(blocks.iter().all(|f| f.conds.is_empty() && f.weight == WFP_BLOCK_WEIGHT));
        assert!(plan[plan.len() - 4..].iter().all(|f| !f.permit));
        assert!(plan.iter().filter(|f| f.permit).all(|f| f.weight > WFP_BLOCK_WEIGHT && !f.conds.is_empty()));
        let has = |layer: WfpLayer, c: &[WfpCond]| plan.iter().any(|f| f.permit && f.layer == layer && f.conds == c);
        for l in WfpLayer::ALL {
            assert!(has(l, &[WfpCond::Loopback]));
            assert!(has(l, &[WfpCond::Iface("wireman0".into())]));
        }
        let ep4 = WfpCond::RemoteNet("192.0.2.1/32".parse().unwrap());
        let ep6 = WfpCond::RemoteNet("2001:db8::5/128".parse().unwrap());
        assert!(has(WfpLayer::ConnectV4, std::slice::from_ref(&ep4)) && has(WfpLayer::RecvV4, std::slice::from_ref(&ep4)));
        assert!(has(WfpLayer::ConnectV6, std::slice::from_ref(&ep6)));
        // Families never mix.
        assert!(!has(WfpLayer::ConnectV6, std::slice::from_ref(&ep4)) && !has(WfpLayer::ConnectV4, &[ep6]));
        // DHCP / DHCPv6 / NDP.
        assert!(has(WfpLayer::ConnectV4, &[WfpCond::Proto(17), WfpCond::LocalPort(68), WfpCond::RemotePort(67)]));
        assert!(has(WfpLayer::RecvV6, &[WfpCond::Proto(17), WfpCond::LocalPort(546), WfpCond::RemotePort(547)]));
        assert!(has(WfpLayer::ConnectV6, &[WfpCond::Proto(58), WfpCond::IcmpType(135)]));
        assert!(has(WfpLayer::RecvV6, &[WfpCond::Proto(58), WfpCond::IcmpType(134)]));
        assert!(!has(WfpLayer::ConnectV6, &[WfpCond::Proto(58), WfpCond::IcmpType(134)]));
        // Bypass: outbound only. No LAN without allow_lan.
        let byp = WfpCond::RemoteNet("203.0.113.7/32".parse().unwrap());
        assert!(has(WfpLayer::ConnectV4, std::slice::from_ref(&byp)) && !has(WfpLayer::RecvV4, &[byp]));
        let lan = WfpCond::RemoteNet("192.168.0.0/16".parse().unwrap());
        assert!(!has(WfpLayer::ConnectV4, std::slice::from_ref(&lan)));
        let plan_lan = wfp_plan(&[spec(true)]);
        for l in [WfpLayer::ConnectV4, WfpLayer::RecvV4] {
            assert!(plan_lan.iter().any(|f| f.permit && f.layer == l && f.conds == std::slice::from_ref(&lan)));
        }
        assert!(plan_lan.iter().any(|f| f.layer == WfpLayer::RecvV6 && f.conds == [WfpCond::RemoteNet("fe80::/10".parse().unwrap())]));
        // Empty union (no tunnel yet) still blocks everything but the basics.
        let empty = wfp_plan(&[]);
        assert!(empty.iter().all(|f| !f.conds.iter().any(|c| matches!(c, WfpCond::Iface(_)))));
    }

    #[test]
    fn pf_rules() {
        let mut s = spec(true);
        s.iface = "utun7".into();
        let r = pf_ruleset(&[s]);
        assert!(r.contains("table <wm_endpoints> const { 192.0.2.1/32, 2001:db8::5/128 }"));
        assert!(r.contains("pass quick on { utun7 } all flags any keep state"));
        assert!(r.contains("pass out quick to <wm_bypass>"));
        assert!(r.contains("pass in quick from <wm_lan>"));
        assert!(r.trim_end().ends_with("block drop quick all"));
        // Tables must come before rules in pf syntax.
        let first_rule = r.find("pass").unwrap();
        assert!(r.rfind("table <").unwrap() < first_rule);
    }
}
