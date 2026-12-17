# Package Wireman for Windows: an MSI installer and a portable zip.
#   package.ps1 -Release target/x86_64-pc-windows-msvc/release -Out dist
# Optional code signing (self-signed or real): set WINDOWS_CERT_PFX (base64 of a
# .pfx) and WINDOWS_CERT_PASSWORD. Requires the WiX v5 CLI (`wix`) on PATH.
param([string]$Release = "target/release", [string]$Out = "dist")
$ErrorActionPreference = "Stop"
$root = Resolve-Path "$PSScriptRoot/../.."
$version = (Select-String -Path "$root/Cargo.toml" -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
New-Item -ItemType Directory -Force $Out | Out-Null
$Out = Resolve-Path $Out

$tmp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }
$stage = Join-Path $tmp "wireman-stage"
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force "$stage/resources-windows/binaries" | Out-Null
Copy-Item "$Release/wireman.exe", "$Release/wireman-daemon.exe", "$Release/wiremanctl.exe" $stage

# wireguard-nt (signed by WireGuard LLC), pinned to the version Wireman was tested with.
$ntZip = Join-Path $stage "..\wireguard-nt.zip"
Invoke-WebRequest "https://download.wireguard.com/wireguard-nt/wireguard-nt-0.10.1.zip" -OutFile $ntZip
$ntHash = (Get-FileHash $ntZip -Algorithm SHA256).Hash
if ($ntHash -ne "772C0B1463D8D2212716F43F06F4594D880DEA4F735165BD68E388FC41B81605") { throw "wireguard-nt checksum mismatch: $ntHash" }
Expand-Archive $ntZip -DestinationPath "$stage/../wgnt" -Force
# defguard_wireguard_rs expects an arch-suffixed name (see packaging/windows/README.md).
Copy-Item "$stage/../wgnt/wireguard-nt/bin/amd64/wireguard.dll" "$stage/resources-windows/binaries/wireguard-amd64.dll"

Copy-Item "$root/assets/icons/wireman.ico" $stage
Copy-Item "$root/LICENSE" "$stage/LICENSE.txt"
Copy-Item "$root/THIRD_PARTY_NOTICES.md" "$stage/THIRD_PARTY_NOTICES.txt"

# License page for the installer: plain text wrapped in minimal RTF.
$lic = (Get-Content "$root/LICENSE" -Raw) -replace '\\', '\\' -replace '\{', '\{' -replace '\}', '\}'
$lic = $lic -replace "`r?`n", "\par`r`n"
Set-Content -Path "$stage/LICENSE.rtf" -Encoding Ascii -Value "{\rtf1\ansi\deff0{\fonttbl{\f0 Segoe UI;}}\f0\fs18 $lic}"

# --- optional signing
$signtool = $null
$pfx = $null
if ($env:WINDOWS_CERT_PFX) {
  $pfx = Join-Path $stage "..\codesign.pfx"
  [IO.File]::WriteAllBytes($pfx, [Convert]::FromBase64String($env:WINDOWS_CERT_PFX))
  $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" | Sort-Object FullName -Descending | Select-Object -First 1
  if (-not $signtool) { throw "signtool.exe not found" }
}
function Sign($files) {
  if (-not $signtool) { return }
  & $signtool.FullName sign /f $pfx /p $env:WINDOWS_CERT_PASSWORD /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /d "Wireman" $files
  if ($LASTEXITCODE -ne 0) { throw "signtool failed" }
}
Sign @("$stage/wireman.exe", "$stage/wireman-daemon.exe", "$stage/wiremanctl.exe")

# --- MSI
$msi = Join-Path $Out "Wireman-$version-windows-x64.msi"
wix build -arch x64 -ext WixToolset.UI.wixext -d "Version=$version" -d "Stage=$stage" -o $msi "$PSScriptRoot/wireman.wxs"
if ($LASTEXITCODE -ne 0) { throw "wix build failed" }
Remove-Item (Join-Path $Out "Wireman-$version-windows-x64.wixpdb") -ErrorAction SilentlyContinue
Sign @($msi)

# --- portable zip (no installer, no self-update)
$zipStage = Join-Path $stage "..\zip"
Remove-Item -Recurse -Force $zipStage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force "$zipStage/resources-windows/binaries" | Out-Null
Copy-Item "$stage/wireman.exe", "$stage/wireman-daemon.exe", "$stage/wiremanctl.exe", "$stage/LICENSE.txt", "$stage/THIRD_PARTY_NOTICES.txt" $zipStage
Copy-Item "$stage/resources-windows/binaries/wireguard-amd64.dll" "$zipStage/resources-windows/binaries/"
Compress-Archive -Path "$zipStage/*" -DestinationPath (Join-Path $Out "Wireman-$version-windows-x64-portable.zip") -Force

if ($pfx) { Remove-Item $pfx -Force }
Get-ChildItem $Out
