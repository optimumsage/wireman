#!/bin/sh
# Generate WireGuard keys, an OpenVPN PKI and client profiles into /work.
set -eu
W=/work
rm -rf "$W"/*; mkdir -p "$W/ovpn"
cd "$W"

# ---- WireGuard
wg genkey > wg_server.key; wg pubkey < wg_server.key > wg_server.pub
wg genkey > wg_client.key; wg pubkey < wg_client.key > wg_client.pub
cat > wg_client.conf <<CONF
# Name = e2e-wg
[Interface]
PrivateKey = $(cat wg_client.key)
Address = 10.99.0.2/32

[Peer]
PublicKey = $(cat wg_server.pub)
Endpoint = wgserver.e2e.test:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
CONF

# ---- OpenVPN PKI (openssl only)
cd ovpn
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
  -subj "/CN=wireman-e2e-ca" -keyout ca.key -out ca.crt 2>/dev/null
mk() { # name, extfile-section
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$1" \
    -keyout "$1.key" -out "$1.csr" 2>/dev/null
  printf '%s\n' "$2" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 \
    -extfile "$1.ext" -out "$1.crt" 2>/dev/null
}
mk server "basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyAgreement
extendedKeyUsage=serverAuth"
mk client "basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyAgreement
extendedKeyUsage=clientAuth"
openvpn --genkey secret ta.key 2>/dev/null || openvpn --genkey --secret ta.key

profile() { # port, extra-line
  cat <<CONF
client
dev tun
proto udp
remote ovpn.e2e.test $1
nobind
persist-key
persist-tun
remote-cert-tls server
verb 3
$2
<ca>
$(cat ca.crt)
</ca>
<cert>
$(cat client.crt)
</cert>
<key>
$(cat client.key)
</key>
<tls-crypt>
$(cat ta.key)
</tls-crypt>
CONF
}
profile 1194 "" > ../e2e-ovpn.ovpn
profile 1195 "auth-user-pass" > ../e2e-ovpn-auth.ovpn
chmod -R a+r "$W"
echo "generated in $W"
