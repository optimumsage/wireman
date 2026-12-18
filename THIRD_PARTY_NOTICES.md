# Third-party notices

Wireman itself is licensed under the PolyForm Noncommercial License 1.0.0 (see `LICENSE`).
It includes or redistributes the following third-party components, which remain under their own
licenses.

| Component | Where | License |
|---|---|---|
| Inter typeface (Rasmus Andersson) | `crates/wireman-gui/fonts/` (subset, embedded in the app) | SIL Open Font License 1.1: `crates/wireman-gui/fonts/OFL.txt` |
| WireGuard-NT (WireGuard LLC) | `wireguard.dll` shipped with the Windows build, unmodified | WireGuard-NT prebuilt binaries license (redistribution of the unmodified, signed DLL permitted): <https://git.zx2c4.com/wireguard-nt/about/> |
| OpenVPN 2.6 (OpenVPN Inc.) | `openvpn` in the macOS app (`Wireman.app/Contents/MacOS/openvpn`), a separate program run by the service | GPL-2.0 with the OpenSSL linking exception: <https://github.com/OpenVPN/openvpn/blob/master/COPYING>. Unmodified source: <https://github.com/OpenVPN/openvpn/releases> (exact versions, URLs and SHA-256 sums in `packaging/macos/build-openvpn.sh`, which builds it) |
| OpenSSL 3.5 | statically linked into the macOS `openvpn` | Apache-2.0: <https://www.openssl.org/source/license.html> |
| LZO 2.10 (Markus F.X.J. Oberhumer) | statically linked into the macOS `openvpn` | GPL-2.0: <https://www.oberhumer.com/opensource/lzo/> |
| LZ4 (Yann Collet) | statically linked into the macOS `openvpn` | BSD-2-Clause: <https://github.com/lz4/lz4/blob/dev/lib/LICENSE> |
| Rust crates | compiled into the binaries | MIT, Apache-2.0, BSD, ISC, Zlib, Unicode-3.0, MPL-2.0 and similar permissive licenses; run `cargo tree` or `cargo about` for the exact list |

On Linux and Windows OpenVPN is not bundled: Wireman runs the `openvpn` binary installed on the system.
The macOS `openvpn` is built from the unmodified upstream sources listed above; the corresponding
source code is available from those URLs, or on request from the Wireman maintainers.
