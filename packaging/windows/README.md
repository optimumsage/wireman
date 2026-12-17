# Windows packaging

The release installer is an MSI built from `wireman.wxs` by `package.ps1`
(WiX Toolset 5). It installs everything to `%ProgramFiles%\Wireman\`, registers
the `Wireman` service itself, adds a Start-menu shortcut and puts `wiremanctl`
on the PATH. Upgrades and self-updates replace older versions in place; the
`UpgradeCode` in `wireman.wxs` must never change.

Without the MSI, `wireman-daemon.exe install` (run elevated) copies the executable to
`%ProgramFiles%\Wireman\` and registers the `Wireman` service (LocalSystem,
automatic start, arguments `run`).

## Required: wireguard-nt DLL

`defguard_wireguard_rs` loads the WireGuard driver DLL from a path that is
*relative to the working directory*:

    resources-windows\binaries\wireguard-amd64.dll   (x86_64)
    resources-windows\binaries\wireguard-arm64.dll   (aarch64)

The daemon switches its working directory to the folder containing
`wireman-daemon.exe` at startup, so ship the DLL as

    %ProgramFiles%\Wireman\resources-windows\binaries\wireguard-amd64.dll

`install` copies `resources-windows\` from next to the running executable if
present. Get the signed DLL from https://download.wireguard.com/wireguard-nt/
(`bin\amd64\wireguard.dll`, renamed). Without it WireGuard connects fail with
a clear error (OpenVPN still works).

## OpenVPN

Install OpenVPN 2.5+ (`C:\Program Files\OpenVPN\bin\openvpn.exe` is detected
automatically) including its TAP/wintun/DCO driver.

## Not yet supported on Windows

* `daemon.json` / `allow_scripts` (ignored until the file ACL is verified).
