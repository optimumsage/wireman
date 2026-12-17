#!/bin/sh
# WireGuard server: wg0 10.99.0.1/24, NAT to the docker network, iperf3.
set -eu
ip link add wg0 type wireguard
wg set wg0 listen-port 51820 private-key /work/wg_server.key \
  peer "$(cat /work/wg_client.pub)" allowed-ips 10.99.0.2/32
ip addr add 10.99.0.1/24 dev wg0
ip link set wg0 up
iptables -t nat -A POSTROUTING -s 10.99.0.0/24 -j MASQUERADE
iperf3 -s -D -B 10.99.0.1
echo wgserver ready
exec sleep infinity
