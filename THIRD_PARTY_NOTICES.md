# Third-party notices

Wireman itself is licensed under the PolyForm Noncommercial License 1.0.0 (see `LICENSE`).
It includes or redistributes the following third-party components, which remain under their own
licenses.

| Component | Where | License |
|---|---|---|
| Inter typeface (Rasmus Andersson) | `crates/wireman-gui/fonts/` (subset, embedded in the app) | SIL Open Font License 1.1: `crates/wireman-gui/fonts/OFL.txt` |
| WireGuard-NT (WireGuard LLC) | `wireguard.dll` shipped with the Windows build, unmodified | WireGuard-NT prebuilt binaries license (redistribution of the unmodified, signed DLL permitted): <https://git.zx2c4.com/wireguard-nt/about/> |
| Rust crates | compiled into the binaries | MIT, Apache-2.0, BSD, ISC, Zlib, Unicode-3.0, MPL-2.0 and similar permissive licenses; run `cargo tree` or `cargo about` for the exact list |

OpenVPN is not bundled: Wireman runs the `openvpn` binary already installed on the system.
