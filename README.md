# Wireman

A fast, lightweight desktop VPN manager for **WireGuard** and **OpenVPN** on
**macOS, Linux and Windows**, written in Rust.

- Native UI built with [iced](https://iced.rs). No webview, no Electron. The CPU renderer is the default.
- Tunnels run in a small privileged background service, so the app window can be
  closed without dropping the VPN.
- Imports every common format. Defaults suit most users, and every option is there for advanced users.
- Split tunnelling: chosen **websites and networks bypass the VPN**.
- **System tray / menu bar icon.** Connect or disconnect any profile, use Disconnect all, open the window or quit, and see the connection state at a glance. Closing the window keeps the tray running; "Start at login" launches straight into the tray.

## Features

| | |
|---|---|
| **Protocols** | WireGuard (Linux kernel module, Windows wireguard-nt, macOS boringtun userspace), OpenVPN 2.5+ |
| **Import** | `.conf` (WireGuard and OpenVPN), `.ovpn` (inline or referenced certificates), wg-easy `wg0.json` backups and exports, `.zip` provider bundles, Tunnelblick `.tblk`, NetworkManager `.nmconnection`, WireGuard QR-code images, pasted text, drag and drop |
| **Export** | Native `.conf` / `.ovpn` |
| **Website bypass** | Per tunnel and global lists of domains, URLs, IPs or CIDRs. Domains are resolved before connecting and re-resolved on an interval. WireGuard uses `AllowedIPs` subtraction; OpenVPN uses `net_gateway` routes |
| **Kill switch** | Linux (nftables), macOS (pf anchor), Windows (dynamic WFP session: filters vanish if the service dies) |
| **Other options** | Allow LAN access, auto-connect at boot, auto-reconnect, DNS override, MTU, extra OpenVPN directives, one or several tunnels at a time, raw config editor, per-tunnel logs |
| **Tray** | Tray menu with per-profile connect/disconnect checkboxes, live status, Disconnect all, Open, Quit. Linux uses StatusNotifierItem over D-Bus (no GTK) |
| **CLI** | `wiremanctl` covers everything the GUI does, for scripting |

## Architecture

```
┌──────────────┐  JSON lines over a local socket   ┌────────────────────────┐
│ wireman (UI) │ ───────────────────────────────▶  │ wireman-daemon (root)  │
│ wiremanctl   │   /run/wireman.sock               │  WireGuard: defguard   │
└──────────────┘   \\.\pipe\wireman                │  OpenVPN: openvpn +    │
                                                   │    management iface    │
        wireman-core: model, importers,            │  bypass routes, kill   │
        CIDR maths, IPC protocol                   │  switch, profile store │
                                                   └────────────────────────┘
```

| Crate | Purpose |
|---|---|
| `wireman-core` | Profile model, importers and exporters, split-tunnel CIDR maths, IPC protocol and blocking client. The daemon builds it without the importer dependencies. |
| `wireman-daemon` | Privileged service with a single-threaded tokio runtime. It owns the tunnels, firewall rules and the profile store. |
| `wireman-gui` | Desktop app (binary `wireman`). |
| `wireman-cli` | `wiremanctl`. |

### Why it is light

- **The UI only runs when you need it.** Tunnels live in the service. Closing the window frees the renderer and leaves only a tray icon of about 13 MB. Turn the tray off and closing the window exits completely.
- **No busy polling.**
  - The UI asks for status once a second while focused, every 5 s otherwise, and redraws only on change.
  - The idle daemon has no timers. Health checks run only while a tunnel is up.
- **Kernel data paths where the OS has them:** the Linux kernel module and Windows wireguard-nt. On macOS, boringtun runs in the service process; there is no extra helper process.
- **Small dependency set.**
  - No webview, no tracing stack, no regex, no clap.
  - The importer dependencies (zip, QR) are kept out of the daemon.
  - Release builds use LTO with `panic=abort`.

Measured with release builds. The GUI and app bundle figures are from an Apple M4. The daemon and throughput figures are from the Linux e2e suite.

| | Wireman |
|---|---|
| macOS app bundle (GUI + service + CLI) | 7.3 MB (3.9 MB zipped) |
| GUI memory, window open | ~31 MB |
| GUI memory, tray only (window closed) | ~13 MB |
| GUI idle CPU | ~0 % |
| Daemon memory, idle / tunnel up | ~1.5 MB / ~3.5 MB RSS |
| Daemon wakeups, idle | 0 |
| Daemon CPU during a 1.4 Gbit/s transfer | 0 ticks (the kernel does the work) |
| WireGuard throughput, Wireman vs plain `wg-quick` | 1454 vs 1422 Mbit/s (same within noise) |

The wgpu renderer is available behind the `gpu` feature, but it raised the GUI footprint to about 234 MB in testing. That is why the CPU renderer is the default.

## Building

Requires Rust 1.95 or newer.

```sh
cargo build --release
# binaries: target/release/{wireman,wireman-daemon,wiremanctl}
```

Linux build dependencies: `libxkbcommon-dev libwayland-dev libx11-dev`.
Runtime dependencies:

- `iproute2` on Linux.
- `openvpn` for OpenVPN profiles.
- `nft` for the Linux kernel-module kill switch.

Optional cargo features for `wireman-gui`:

- `gpu`: use the wgpu renderer instead of the CPU renderer.
- `dev`: screenshot automation for UI work.

### Packaging

- macOS: `packaging/macos/bundle.sh target/release dist` builds `Wireman.app` and a zip.
- Linux: `packaging/linux/package.sh target/release dist` builds a tarball, and a `.deb` if `dpkg-deb` is installed.
- Windows: `packaging/windows/package.ps1`. This bundles the wireguard-nt DLL as `resources-windows/binaries/wireguard-amd64.dll`, next to `wireman-daemon.exe`.

## Testing

```sh
cargo test --workspace        # unit and IPC integration tests
tests/e2e/run.sh              # real tunnels in Docker: kernel WireGuard and OpenVPN servers
```

The e2e suite runs 89 checks:

- Connect and disconnect, handshakes and traffic.
- Bypass by IP and by domain.
- Kill switch.
- OpenVPN certificate and username/password authentication.
- Single-tunnel switching and auto-reconnect.
- SIGTERM teardown and crash recovery.
- iperf3 throughput compared with `wg-quick`.

### Verified on real hardware

| Platform | What was verified |
|---|---|
| **Windows 11** (x86_64) | A wireguard-nt tunnel to a LAN WireGuard server: `Wireman0` adapter, handshake, ping through the tunnel, clean teardown. GUI connects the tunnel with live stats. Tray icon created; tray-only mode uses 2.2 MB private memory. Daemon uses 2.7 MB private memory with a tunnel up. WFP kill switch (24 checks: no leak via a forced physical route or with the server down, LAN/SSH kept, filters gone on disconnect and on `Stop-Process -Force`). OpenVPN 2.6 with DCO (36 checks: cert and user/pass profiles, byte counters, `net_gateway` bypass, kill switch). |
| **Ubuntu 26.04** (GNOME, Wayland) | GUI rendering. Tray registered with GNOME's StatusNotifierWatcher. Tray menu driven over D-Bus: profile toggle reaches the daemon, Open shows the window, Quit exits. Daemon uses 4.4 MB RSS on one thread. |
| **Linux kernel 6.10** (Docker) | The full 89-check e2e suite with real kernel WireGuard and OpenVPN servers. |
| **macOS 26** (Apple Silicon) | Root daemon with a real userspace (utun) tunnel: handshake, ping, 250–303 Mbit/s HTTP download, bypass route moved to `en0`, MTU applied, pf kill switch (internet blocked, tunnel and LAN allowed, restored on disconnect), GUI connects the tunnel. Daemon: ~2.4 MB RSS, 10 ms CPU and 0 idle wakeups in 30 s with a tunnel up. |

### Against the official WireGuard client (Windows 11)

Same machine, same server, same profile; three runs each, one after the other. Both use the
wireguard-nt kernel driver, so throughput is the driver's: the difference is the software around it.

| | Official WireGuard 1.1.1 | Wireman |
|---|---|---|
| Service-side memory, tunnel up | ~101 MB private (manager + tunnel service) | **2.8 MB private** (one service) |
| Service-side memory, no tunnel | 50 MB private | **1.5 MB private** |
| UI, window open | 53.7 MB private / 64.8 MB working set | **24.1 MB private / 43.0 MB working set** |
| UI, tray only | (no tray-only mode) | **2.2 MB private** |
| Upload / download | 289–354 / 158–166 Mbit/s | 335–336 / 160–161 Mbit/s |
| Connect to first ping | 0.9–1.3 s | 0.86–1.1 s |
| Install size | 10.1 MB | 10.3 MB (GUI + service + CLI + wireguard.dll) |

## Installing the service

The app offers an **Install service** button the first time it runs. It uses the
platform's own elevation prompt: osascript on macOS, pkexec on Linux, UAC on Windows.
To install from a terminal instead:

```sh
sudo wireman-daemon install      # macOS / Linux
wireman-daemon.exe install       # Windows, elevated prompt
```

This sets up a systemd unit, a launchd daemon or a Windows service.
`wireman-daemon uninstall` removes it.

## Security model

- The service runs as root or SYSTEM. Local users talk to it over the socket.
- **No request can run code as root.**
  - OpenVPN configs are sanitized before every connect: `up`/`down`/`*-verify` scripts,
    `plugin`, `script-security`, `management`, `config` includes, `log`/`writepid`/`cd`/`chroot`,
    and directives that read host files are stripped.
  - WireGuard `PreUp`/`PostUp`/`PreDown`/`PostDown` hooks are kept in the profile but never run.
  - An administrator can allow scripts by setting `allow_scripts: true` in the root-owned
    `daemon.json`:
    - Linux: `/etc/wireman/`
    - macOS: `/Library/Application Support/Wireman/`
    - Windows: `%ProgramData%\Wireman\`
- Profiles are stored in a root-only directory with mode `0700`/`0600` and written atomically.
- OpenVPN passwords are never sent back to clients.

## CLI

```sh
wiremanctl list
wiremanctl import ~/Downloads/mullvad-se.conf provider-bundle.zip
wiremanctl up mullvad-se
wiremanctl status
wiremanctl bypass add netflix.com mybank.com 192.168.50.0/24
wiremanctl bypass add --profile work intranet.example.com
wiremanctl settings set kill_switch true
wiremanctl down --all
```

## macOS and OpenVPN

The service runs `openvpn` as root, so it refuses binaries that a normal user can modify. That includes the usual Homebrew install under `/opt/homebrew`. Use OpenVPN from a root-owned location, such as a package-installed build. Or set `"openvpn_path"` in the root-owned `daemon.json`, pointing to a binary whose file and parent directories are root-owned. WireGuard needs nothing extra.

## License

Wireman is **source-available** under the [PolyForm Noncommercial License 1.0.0](LICENSE).

- **Free** for personal use, study, research, hobby projects, and use by charities, schools,
  public research organizations and government institutions.
- **Not allowed without a separate license:** any commercial use, including use inside a
  business or selling, bundling or hosting it for profit. For a commercial license, open an
  issue at <https://github.com/optimumsage/wireman/issues>.

Because commercial use is restricted, this is not an OSI-approved open-source license.
Third-party components keep their own licenses: see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
