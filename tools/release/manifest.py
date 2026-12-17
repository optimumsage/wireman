#!/usr/bin/env python3
"""Write the update manifest (latest.json) for a release.

    python3 tools/release/manifest.py <version> <dist-dir> <owner/repo>

The release workflow signs the result with minisign; the app checks that
signature (wireman_core::update) and then each installer's SHA-256.
"""
import datetime, hashlib, json, os, sys

version, dist, repo = sys.argv[1].lstrip("v"), sys.argv[2], sys.argv[3]
base = f"https://github.com/{repo}/releases/download/v{version}/"
# Manifest key (wireman_core::update::platform_key) -> installer file name.
installers = {
    "windows-x86_64": f"Wireman-{version}-windows-x64.msi",
    "macos-universal": f"Wireman-{version}-macos-universal.dmg",
    "linux-x86_64-deb": f"wireman_{version}_amd64.deb",
}
assets = {}
for key, name in installers.items():
    path = os.path.join(dist, name)
    if not os.path.exists(path):
        sys.exit(f"missing installer: {name}")
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    assets[key] = {"url": base + name, "sha256": h.hexdigest(), "size": os.path.getsize(path)}

manifest = {
    "version": version,
    "notes_url": f"https://github.com/{repo}/releases/tag/v{version}",
    "pub_date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "assets": assets,
}
with open(os.path.join(dist, "latest.json"), "w") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")
print(json.dumps(manifest, indent=2))
