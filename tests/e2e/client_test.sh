#!/bin/bash
# Runs inside the client container (root). Drives wireman-daemon through
# wiremanctl against real WireGuard / OpenVPN servers and checks the
# kernel state (links, routes, rules, nftables, processes).
set -u

WEB=172.30.0.20      # web.e2e.test  (bypass target)
WEB2=172.31.0.21     # "internet" host, only reachable through a VPN server
WGS=172.31.0.10      # WireGuard server's internet-side address (NAT source)
OVS=172.31.0.11      # OpenVPN server's internet-side address (NAT source)
OVS_LAN=172.30.0.11  # OpenVPN server on the client network (kill-switch probe)
ME=172.30.0.100      # this container
SOCK=/run/wireman.sock
LOG=/tmp/daemon.log
PASS=()
FAIL=()
DPID=

ok() { PASS+=("$1"); echo "  PASS  $1"; }
ko() { FAIL+=("$1"); echo "  FAIL  $1"; [ -n "${2:-}" ] && printf '        %s\n' "$2"; }
# check NAME CMD...: pass if CMD succeeds
check() {
    local name=$1; shift
    if out=$("$@" 2>&1); then ok "$name"; else ko "$name" "$(echo "$out" | tail -3 | tr '\n' ' ')"; fi
}
# check_not NAME CMD...: pass if CMD fails
check_not() {
    local name=$1; shift
    if out=$("$@" 2>&1); then ko "$name" "unexpectedly succeeded: $(echo "$out" | tail -2 | tr '\n' ' ')"; else ok "$name"; fi
}
eq() { [ "$1" = "$2" ] || { echo "expected '$2', got '$1'"; return 1; }; }
section() { echo; echo "== $*"; }

ctl() { wiremanctl "$@"; }
pid_of() { ctl show "$1" --json | jq -r .id; }
st() { # field of a profile's status ("" when not active)
    ctl status --json | jq -r --arg id "$1" --arg f "$2" '.[] | select(.id == $id) | .[$f] // empty'
}
state() { local s; s=$(st "$1" state); echo "${s:-disconnected}"; }
wait_state() { # id state timeout
    local i
    for ((i = 0; i < $3 * 2; i++)); do
        [ "$(state "$1")" = "$2" ] && return 0
        sleep 0.5
    done
    echo "state of $1 is $(state "$1") (error: $(st "$1" error)), wanted $2"
    return 1
}
src_ip() { curl -s --max-time 5 "http://$1/" | tr -d '\n'; }
unreachable() { ! curl -s --max-time 3 "http://$1/" >/dev/null; }
wait_handshake() { # id timeout
    local i
    for ((i = 0; i < $2 * 2; i++)); do [ -n "$(st "$1" last_handshake)" ] && return 0; sleep 0.5; done
    echo "no handshake after $2s"; return 1
}
via_dev() { ip route get "$1" | grep -o 'dev [^ ]*' | head -1 | cut -d' ' -f2; }
no_link() { ! ip link show "$1" >/dev/null 2>&1; }
no_nft() { ! nft list table inet wireman >/dev/null 2>&1; }
no_wg_rules() { ! ip rule | grep -q 'lookup 51820'; }
no_openvpn() { ! pgrep -x openvpn >/dev/null; }

start_daemon() {
    wireman-daemon run --log-level debug >>"$LOG" 2>&1 &
    DPID=$!
    for _ in $(seq 50); do [ -S "$SOCK" ] && ctl list >/dev/null 2>&1 && return 0; sleep 0.1; done
    echo "daemon did not start"; tail -20 "$LOG"; return 1
}
stop_daemon() { kill -TERM "$DPID" 2>/dev/null; wait "$DPID" 2>/dev/null; DPID=; }
cpu_ticks() { awk '{print $14 + $15}' "/proc/$1/stat"; }
ctxsw() { awk '/ctxt_switches/ {s += $2} END {print s}' "/proc/$1/status"; }

# ------------------------------------------------------------------ setup
section "daemon start"
start_daemon
check "daemon starts as root and serves IPC" ctl list
check "daemon reports privileged mode" grep -q "starting (privileged" "$LOG"
ctl settings set allow_lan false >/dev/null
ctl settings set allow_multiple false >/dev/null
check "import WireGuard profile" ctl import /work/wg_client.conf --name e2e-wg
check "import OpenVPN cert profile" ctl import /work/e2e-ovpn.ovpn --name e2e-ovpn
check "import OpenVPN user/pass profile" ctl import /work/e2e-ovpn-auth.ovpn --name e2e-ovpn-auth
check "list shows 3 profiles" eq "$(ctl list | grep -c e2e-)" 3
WG=$(pid_of e2e-wg)
OV=$(pid_of e2e-ovpn)
OA=$(pid_of e2e-ovpn-auth)
check "before VPN: web reachable directly" eq "$(src_ip $WEB)" $ME
check "before VPN: internet host unreachable without a tunnel" unreachable $WEB2

# ------------------------------------------------------------------ WireGuard
section "WireGuard full tunnel"
ctl up e2e-wg >/dev/null
check "wg: state connected" wait_state "$WG" connected 20
check "wg: interface wireman0 exists" ip link show wireman0
check "wg: handshake within 3s of connect" wait_handshake "$WG" 3
check "wg: ping server tunnel IP 10.99.0.1" ping -c 3 -W 2 10.99.0.1
RX1=$(st "$WG" rx_bytes); TX1=$(st "$WG" tx_bytes)
ping -c 5 -i 0.2 -W 2 10.99.0.1 >/dev/null
sleep 0.6
RX2=$(st "$WG" rx_bytes); TX2=$(st "$WG" tx_bytes)
check "wg: rx/tx counters increase ($RX1->$RX2, $TX1->$TX2)" test "$RX2" -gt "$RX1" -a "$TX2" -gt "$TX1"
check "wg: web2 traffic goes through the tunnel (NAT src $WGS)" eq "$(src_ip $WEB2)" $WGS
check "wg: default route lookup uses the tunnel" eq "$(via_dev 1.1.1.1)" wireman0

section "bypass (IP, global)"
ctl bypass add $WEB >/dev/null
check "bypass-ip: tunnel back to connected after change" wait_state "$WG" connected 20
sleep 1
check "bypass-ip: route to $WEB via eth0" eq "$(via_dev $WEB)" eth0
check "bypass-ip: route to $WEB2 via wireman0" eq "$(via_dev $WEB2)" wireman0
check "bypass-ip: other client-subnet hosts tunnelled (allow_lan off)" eq "$(via_dev $OVS_LAN)" wireman0
check "bypass-ip: web sees real client IP" eq "$(src_ip $WEB)" $ME
check "bypass-ip: web2 still tunnelled" eq "$(src_ip $WEB2)" $WGS
check "bypass-ip: status bypass_routes >= 1" test "$(st "$WG" bypass_routes)" -ge 1

section "bypass (domain via docker DNS)"
ctl bypass remove $WEB >/dev/null
check "bypass-dom: IP removed -> tunnel reconnects" wait_state "$WG" connected 20
check "bypass-dom: route to $WEB no longer forced via eth0 rule set" bash -c "sleep 1; ! ip route | grep -q '^$WEB '"
ctl bypass add web.e2e.test >/dev/null
check "bypass-dom: connected" wait_state "$WG" connected 20
sleep 2
check "bypass-dom: route to web.e2e.test ($WEB) via eth0" eq "$(via_dev $WEB)" eth0
check "bypass-dom: web sees real client IP" eq "$(src_ip $WEB)" $ME
check "bypass-dom: web2 still tunnelled" eq "$(src_ip $WEB2)" $WGS

section "WireGuard disconnect cleanup"
ctl down e2e-wg >/dev/null
check "wg-down: state disconnected" wait_state "$WG" disconnected 10
check "wg-down: wireman0 removed" no_link wireman0
check "wg-down: no routes left on wireman0" bash -c "! ip route | grep -q wireman0"
check "wg-down: no fwmark rules left" no_wg_rules
check "wg-down: back to direct (internet unreachable, web direct)" bash -c "! curl -s --max-time 3 http://$WEB2/ >/dev/null && [ \"\$(curl -s --max-time 3 http://$WEB/)\" = $ME ]"

# ------------------------------------------------------------------ kill switch
section "kill switch"
check "ks: control - direct eth0 ping to $OVS_LAN works without kill switch" ping -c 1 -W 2 -I eth0 $OVS_LAN
ctl settings set kill_switch true >/dev/null
ctl up e2e-wg >/dev/null
check "ks: wg connected with kill switch" wait_state "$WG" connected 20
check "ks: nft table inet wireman present" nft list table inet wireman
check "ks: tunnel traffic still works" eq "$(src_ip $WEB2)" $WGS
check "ks: bypassed destination still reachable" eq "$(src_ip $WEB)" $ME
check_not "ks: non-tunnel traffic out eth0 is dropped" ping -c 1 -W 2 -I eth0 $OVS_LAN
check "ks: eth0 traffic to bypass IP allowed" ping -c 1 -W 2 -I eth0 $WEB
check "ks: DNS (docker resolver) still works" getent hosts ovpn.e2e.test
ctl down e2e-wg >/dev/null
check "ks: disconnected" wait_state "$WG" disconnected 10
check "ks: nft table removed on disconnect" no_nft
check "ks: eth0 traffic works again" ping -c 1 -W 2 -I eth0 $OVS_LAN
ctl settings set kill_switch false >/dev/null

# ------------------------------------------------------------------ OpenVPN
section "OpenVPN (certificate)"
ctl up e2e-ovpn >/dev/null
check "ovpn: state connected" wait_state "$OV" connected 30
check "ovpn: interface wiremantun0 exists" ip link show wiremantun0
check "ovpn: ping server tunnel IP 10.98.0.1" ping -c 3 -W 2 10.98.0.1
check "ovpn: web2 tunnelled (NAT src $OVS)" eq "$(src_ip $WEB2)" $OVS
check "ovpn: bypass domain routed via net_gateway (eth0)" eq "$(via_dev $WEB)" eth0
check "ovpn: bypassed web sees real client IP" eq "$(src_ip $WEB)" $ME
ctl status --json >/dev/null; sleep 1.5
RX1=$(st "$OV" rx_bytes)
ping -c 5 -i 0.2 -W 2 10.98.0.1 >/dev/null; sleep 1.5
RX2=$(st "$OV" rx_bytes)
check "ovpn: byte counters reported and increasing ($RX1->$RX2)" test "$RX2" -gt "$RX1"
check "ovpn: assigned address reported" bash -c "ctl() { wiremanctl \"\$@\"; }; wiremanctl status --json | jq -e '.[] | select(.addresses[0] | startswith(\"10.98.0.\"))' >/dev/null"
check "ovpn: no credentials file left on disk" bash -c "! ls /run/wireman/ | grep -qi auth"

section "single tunnel (allow_multiple=false)"
ctl up e2e-wg >/dev/null
check "switch: wg connected" wait_state "$WG" connected 20
check "switch: openvpn tunnel was disconnected" wait_state "$OV" disconnected 10
check "switch: openvpn process gone" no_openvpn
check "switch: wiremantun0 gone" no_link wiremantun0
ctl down --all >/dev/null
wait_state "$WG" disconnected 10 >/dev/null

section "OpenVPN credentials flow"
ctl up e2e-ovpn-auth >/dev/null
check "auth: state needs_credentials" wait_state "$OA" needs_credentials 30
printf 'wrong\n' | ctl login e2e-ovpn-auth --user alice --password-stdin >/dev/null
check "auth: wrong password -> needs_credentials again" bash -c "sleep 3; for i in \$(seq 30); do s=\$(wiremanctl status --json | jq -r '.[] | select(.id==\"$OA\") | .state + \"/\" + (.error // \"\")'); [ \"\$s\" = 'needs_credentials/Authentication failed' ] && exit 0; sleep 0.5; done; echo \$s; exit 1"
printf '%s\n' 's3cret!"pw' | ctl login e2e-ovpn-auth --user alice --password-stdin >/dev/null
check "auth: correct password -> connected" wait_state "$OA" connected 30
check "auth: ping 10.98.1.1" ping -c 2 -W 2 10.98.1.1
check "auth: password not returned by show" bash -c "wiremanctl show e2e-ovpn-auth --json --show-secrets | jq -e '.kind.password == null' >/dev/null"
ctl down --all >/dev/null
wait_state "$OA" disconnected 10 >/dev/null

section "auto-reconnect (OpenVPN process killed)"
ctl up e2e-ovpn >/dev/null
check "reconnect: connected" wait_state "$OV" connected 30
pkill -9 -x openvpn
check "reconnect: daemon notices the drop" bash -c "for i in \$(seq 20); do s=\$(wiremanctl status --json | jq -r '.[] | select(.id==\"$OV\") | .state'); [ \"\$s\" != connected ] && exit 0; sleep 0.25; done; exit 1"
check "reconnect: connected again" wait_state "$OV" connected 40
check "reconnect: tunnel works" ping -c 2 -W 2 10.98.0.1
ctl down --all >/dev/null
wait_state "$OV" disconnected 10 >/dev/null

# ------------------------------------------------------------------ lifecycle
section "SIGTERM tears everything down"
ctl settings set kill_switch true >/dev/null
ctl settings set allow_multiple true >/dev/null
ctl up e2e-wg >/dev/null; ctl up e2e-ovpn >/dev/null
check "term: wg connected" wait_state "$WG" connected 20
check "term: ovpn connected" wait_state "$OV" connected 30
check "term: nft table present" nft list table inet wireman
stop_daemon
check "term: wireman0 removed" no_link wireman0
check "term: wiremantun0 removed" no_link wiremantun0
check "term: nft table removed" no_nft
check "term: fwmark rules removed" no_wg_rules
check "term: openvpn stopped" no_openvpn
check "term: socket removed" test ! -e $SOCK
check "term: direct path restored" bash -c "! curl -s --max-time 3 http://$WEB2/ >/dev/null && [ \"\$(curl -s --max-time 3 http://$WEB/)\" = $ME ]"

section "crash (kill -9) recovery"
start_daemon >/dev/null
ctl up e2e-wg >/dev/null; ctl up e2e-ovpn >/dev/null
wait_state "$WG" connected 20 >/dev/null
check "crash: ovpn connected before crash" wait_state "$OV" connected 30
kill -9 "$DPID"; wait "$DPID" 2>/dev/null; DPID=
sleep 1
check "crash: leftovers exist after kill -9 (wireman0 + nft)" bash -c "ip link show wireman0 >/dev/null && nft list table inet wireman >/dev/null"
check "crash: orphaned openvpn exits when management drops" bash -c "for i in \$(seq 20); do pgrep -x openvpn >/dev/null || exit 0; sleep 0.5; done; exit 1"
start_daemon
check "crash: daemon restarts" ctl list
check "crash: stale wireman0 removed" no_link wireman0
check "crash: stale nft table removed" no_nft
check "crash: stale fwmark rules removed" no_wg_rules
check "crash: no stale files in runtime dir" bash -c "! ls /run/wireman | grep -q ovpn-"
check "crash: direct path restored" bash -c "! curl -s --max-time 3 http://$WEB2/ >/dev/null && [ \"\$(curl -s --max-time 3 http://$WEB/)\" = $ME ]"
ctl settings set kill_switch false >/dev/null
ctl settings set allow_multiple false >/dev/null

# ------------------------------------------------------------------ performance
section "performance"
C0=$(ctxsw "$DPID"); sleep 10; C1=$(ctxsw "$DPID")
IDLE_WAKE=$((C1 - C0))
check "perf: idle daemon (no tunnel) has ~0 wakeups in 10s ($IDLE_WAKE ctx switches)" test "$IDLE_WAKE" -le 2
ctl up e2e-wg >/dev/null
wait_state "$WG" connected 20 >/dev/null
sleep 2
read -r RSS_UP CPU_UP < <(ps -o rss=,pcpu= -p "$DPID")
C0=$(ctxsw "$DPID"); sleep 20; C1=$(ctxsw "$DPID")
UP_WAKE=$((C1 - C0))
T0=$(cpu_ticks "$DPID")
IPERF_WM=$(iperf3 -c 10.99.0.1 -t 10 -J | jq '.end.sum_received.bits_per_second / 1e6 | floor')
T1=$(cpu_ticks "$DPID")
read -r RSS_IPERF _ < <(ps -o rss=,pcpu= -p "$DPID")
ctl down e2e-wg >/dev/null
wait_state "$WG" disconnected 10 >/dev/null
stop_daemon
check "perf: iperf3 through wireman WireGuard (${IPERF_WM} Mbit/s)" test "${IPERF_WM:-0}" -gt 0
check "perf: daemon used ~0 CPU during iperf ($((T1 - T0)) ticks)" test $((T1 - T0)) -le 5

mkdir -p /etc/wireguard
sed 's/^# Name.*//' /work/wg_client.conf > /etc/wireguard/wgq.conf
if wg-quick up wgq >/tmp/wgq.log 2>&1; then
    IPERF_WQ=$(iperf3 -c 10.99.0.1 -t 10 -J | jq '.end.sum_received.bits_per_second / 1e6 | floor')
    wg-quick down wgq >/dev/null 2>&1
    ok "perf: iperf3 through plain wg-quick (${IPERF_WQ} Mbit/s)"
else
    IPERF_WQ=n/a
    ko "perf: wg-quick baseline" "$(tail -3 /tmp/wgq.log | tr '\n' ' ')"
fi

echo
echo "== metrics"
echo "daemon RSS with WG tunnel up: ${RSS_UP} KiB (cpu ${CPU_UP}%), during iperf: ${RSS_IPERF} KiB"
echo "daemon context switches: idle ${IDLE_WAKE}/10s, tunnel up ${UP_WAKE}/20s"
echo "daemon CPU during 10s iperf: $((T1 - T0)) ticks (1 tick = 10ms)"
echo "iperf3: wireman ${IPERF_WM} Mbit/s vs wg-quick ${IPERF_WQ} Mbit/s"
echo "binary sizes: $(du -k /usr/local/bin/wireman-daemon | cut -f1) KiB daemon, $(du -k /usr/local/bin/wiremanctl | cut -f1) KiB ctl"

echo
echo "== summary: ${#PASS[@]} passed, ${#FAIL[@]} failed"
for f in "${FAIL[@]}"; do echo "  FAILED: $f"; done
if [ ${#FAIL[@]} -gt 0 ]; then
    echo; echo "== daemon log (tail)"; tail -60 "$LOG"
    exit 1
fi
