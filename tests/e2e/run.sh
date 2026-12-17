#!/bin/sh
# Wireman end-to-end test with real WireGuard / OpenVPN tunnels in Docker.
#
#   tests/e2e/run.sh            build, run, clean up
#   KEEP=1 tests/e2e/run.sh     leave the containers running for debugging
#
# Needs Docker with a kernel that has the WireGuard module (Docker Desktop
# linuxkit kernels do). Cargo registry + target dir are cached in volumes.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
WORK="$HERE/.work"
NET=wm-e2e
INET=wm-e2e-inet   # "internet": only reachable through the VPN servers
IMG=wireman-e2e-node
P=wm-e2e   # container name prefix
RUST_IMG=${RUST_IMG:-rust:1-bookworm}

cleanup() {
    [ "${KEEP:-0}" = 1 ] && return
    docker rm -f $P-wgserver $P-ovpnserver $P-web $P-web2 $P-client >/dev/null 2>&1 || true
    docker network rm $NET $INET >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

echo "== building wireman-daemon + wiremanctl for Linux ($RUST_IMG)"
mkdir -p "$WORK/bin"
docker run --rm \
    -v "$ROOT":/src:ro \
    -v wm-e2e-cargo-registry:/usr/local/cargo/registry \
    -v wm-e2e-target:/target \
    -v "$WORK/bin":/out \
    -e CARGO_TARGET_DIR=/target \
    -w /src "$RUST_IMG" \
    sh -c 'rustc --version && cargo build --release --locked -p wireman-daemon -p wireman-cli \
           && cp /target/release/wireman-daemon /target/release/wiremanctl /out/'

echo "== building node image"
docker build -q -t $IMG -f "$HERE/Dockerfile.node" "$HERE" >/dev/null

echo "== generating keys, PKI and client profiles"
mkdir -p "$WORK/gen"
docker run --rm -v "$WORK/gen":/work -v "$HERE/gen.sh":/gen.sh:ro $IMG sh /gen.sh

echo "== starting servers"
docker network create --subnet 172.30.0.0/24 $NET >/dev/null
docker network create --subnet 172.31.0.0/24 $INET >/dev/null
common="--network $NET -v $WORK/gen:/work:ro -v $HERE:/e2e:ro"
# shellcheck disable=SC2086
docker run -d --name $P-web $common --ip 172.30.0.20 --network-alias web.e2e.test $IMG python3 /e2e/web.py >/dev/null
# shellcheck disable=SC2086
docker run -d --name $P-web2 --network $INET --ip 172.31.0.21 -v $HERE:/e2e:ro $IMG python3 /e2e/web.py >/dev/null
# shellcheck disable=SC2086
docker run -d --name $P-wgserver $common --ip 172.30.0.10 --network-alias wgserver.e2e.test \
    --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 $IMG sh /e2e/wgserver.sh >/dev/null
docker network connect --ip 172.31.0.10 $INET $P-wgserver
# shellcheck disable=SC2086
docker run -d --name $P-ovpnserver $common --ip 172.30.0.11 --network-alias ovpn.e2e.test \
    --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 $IMG sh /e2e/ovpnserver.sh >/dev/null
docker network connect --ip 172.31.0.11 $INET $P-ovpnserver
for c in wgserver ovpnserver; do
    i=0
    until docker logs $P-$c 2>&1 | grep -q ready; do
        i=$((i + 1))
        if [ $i -gt 50 ]; then docker logs $P-$c; exit 1; fi
        sleep 0.2
    done
done

echo "== running client tests"
# Linux hosts have a writable /proc/sys (defguard and wg-quick set
# src_valid_mark); systempaths=unconfined gives the container the same.
status=0
# shellcheck disable=SC2086
docker run --name $P-client $common --ip 172.30.0.100 \
    --cap-add NET_ADMIN --device /dev/net/tun --security-opt systempaths=unconfined \
    -v "$WORK/bin/wireman-daemon":/usr/local/bin/wireman-daemon:ro \
    -v "$WORK/bin/wiremanctl":/usr/local/bin/wiremanctl:ro \
    $IMG ${CLIENT_CMD:-bash /e2e/client_test.sh} || status=$?
if [ $status -ne 0 ]; then
    echo "== server logs"
    docker exec $P-ovpnserver sh -c 'tail -20 /tmp/ovpn1194.log /tmp/ovpn1195.log' 2>/dev/null || true
    docker exec $P-wgserver wg show 2>/dev/null || true
fi
exit $status
