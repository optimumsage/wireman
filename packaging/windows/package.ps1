# Package Wireman for Windows: zip with the app, service and wireguard-nt DLL.
param([string]$Release = "target/release", [string]$Out = "dist")
$ErrorActionPreference = "Stop"
$version = (Select-String -Path "Cargo.toml" -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
$stage = Join-Path $env:TEMP "wireman-stage"
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force "$stage/resources-windows/binaries" | Out-Null
Copy-Item "$Release/wireman.exe", "$Release/wireman-daemon.exe", "$Release/wiremanctl.exe" $stage
# wireguard-nt kernel driver DLL (signed by WireGuard LLC).
$nt = Join-Path $env:TEMP "wireguard-nt.zip"
Invoke-WebRequest "https://download.wireguard.com/wireguard-nt/wireguard-nt-0.10.1.zip" -OutFile $nt
Expand-Archive $nt -DestinationPath "$env:TEMP/wgnt" -Force
# defguard_wireguard_rs expects an arch-suffixed name (see packaging/windows/README.md).
Copy-Item "$env:TEMP/wgnt/wireguard-nt/bin/amd64/wireguard.dll" "$stage/resources-windows/binaries/wireguard-amd64.dll"
New-Item -ItemType Directory -Force $Out | Out-Null
Compress-Archive -Path "$stage/*" -DestinationPath "$Out/wireman-$version-windows-x64.zip" -Force
