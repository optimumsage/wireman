#!/bin/sh
# Two OpenVPN servers: 1194 certificate-only, 1195 certificate + user/pass
# (checked by a server-side auth-user-pass-verify script).
set -eu
D=/work/ovpn
cat > /etc/openvpn/check.sh <<'S'
#!/bin/sh
# via-file: line 1 user, line 2 password
u=$(sed -n 1p "$1"); p=$(sed -n 2p "$1")
[ "$u" = alice ] && [ "$p" = 's3cret!"pw' ]
S
chmod +x /etc/openvpn/check.sh
common="--dev-type tun --proto udp --topology subnet --keepalive 5 20
  --ca $D/ca.crt --cert $D/server.crt --key $D/server.key --dh none --tls-crypt $D/ta.key
  --verb 3 --daemon"
# shellcheck disable=SC2086
openvpn --port 1194 --dev tun0 --server 10.98.0.0 255.255.255.0 $common --log /tmp/ovpn1194.log --push "redirect-gateway def1"
openvpn --port 1195 --dev tun1 --server 10.98.1.0 255.255.255.0 $common --log /tmp/ovpn1195.log --push "redirect-gateway def1" \
  --script-security 2 --auth-user-pass-verify /etc/openvpn/check.sh via-file
iptables -t nat -A POSTROUTING -s 10.98.0.0/16 -j MASQUERADE
echo ovpnserver ready
exec sleep infinity
