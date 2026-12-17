//! Installing / starting the privileged background service from the GUI,
//! using each platform's native elevation prompt.

use std::path::PathBuf;
use std::process::Command;

/// Locate the `wireman-daemon` binary shipped next to the GUI executable.
pub fn daemon_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let name = if cfg!(windows) { "wireman-daemon.exe" } else { "wireman-daemon" };
    let candidates = [
        dir.join(name),
        // macOS bundle: Wireman.app/Contents/MacOS/ or Resources/
        dir.join("../Resources").join(name),
        PathBuf::from("/usr/local/bin").join(name),
        PathBuf::from("/usr/bin").join(name),
    ];
    candidates.into_iter().find(|p| p.exists())
}

/// Run `wireman-daemon install` with administrator rights. Blocking.
pub fn install() -> Result<(), String> {
    let bin = daemon_binary().ok_or("wireman-daemon binary not found next to the app")?;
    let bin = bin.to_string_lossy().to_string();
    let status = if cfg!(target_os = "macos") {
        let script = format!(
            "do shell script \"{} install\" with administrator privileges with prompt \"Wireman needs to install its VPN service.\"",
            shell_quote(&bin).replace('\\', "\\\\").replace('"', "\\\"")
        );
        Command::new("osascript").arg("-e").arg(script).status()
    } else if cfg!(windows) {
        let ps = format!("Start-Process -FilePath '{}' -ArgumentList 'install' -Verb RunAs -Wait -WindowStyle Hidden", bin.replace('\'', "''"));
        Command::new("powershell").args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps]).status()
    } else {
        Command::new("pkexec").arg(&bin).arg("install").status()
    };
    match status {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("installer exited with {s}")),
        Err(e) => Err(format!("could not start installer: {e}")),
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}
