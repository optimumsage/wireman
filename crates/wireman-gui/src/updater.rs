//! Update checks and one-click self-update.
//!
//! Detection and verification live in `wireman_core::update` (signed manifest,
//! SHA-256 of the installer). This module runs them off the UI thread and then
//! hands the verified installer to the platform's own installer, elevated with
//! the same native prompts as `service.rs`.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use iced::Task;
use iced::futures::channel::{mpsc, oneshot};
use wireman_core::update::{self, Update};

use crate::app::Message;

#[derive(Debug, Clone, PartialEq)]
pub enum State {
    Idle,
    Checking,
    UpToDate,
    Available(Update),
    /// Download progress in percent (None while the size is unknown).
    Downloading(Option<u8>),
    Installing,
    Failed(String),
}

/// How this copy was installed decides whether it can replace itself.
pub fn can_self_install() -> bool {
    let Ok(exe) = std::env::current_exe() else { return false };
    if cfg!(target_os = "macos") {
        bundle_root(&exe).is_some()
    } else if cfg!(windows) {
        // Installed by the MSI (Program Files), not a portable copy.
        exe.parent().map(|d| d.join("wireman-daemon.exe").exists()).unwrap_or(false)
            && exe.to_string_lossy().to_ascii_lowercase().contains("program files")
    } else {
        exe == Path::new("/usr/bin/wireman")
            && Command::new("dpkg-query").args(["-W", "wireman"]).output().map(|o| o.status.success()).unwrap_or(false)
            && which("pkexec")
    }
}

#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
fn which(cmd: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(cmd).is_file()))
        .unwrap_or(false)
}

/// `…/Wireman.app` for an executable inside a macOS bundle.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn bundle_root(exe: &Path) -> Option<PathBuf> {
    let macos = exe.parent()?;
    let contents = macos.parent()?;
    let app = contents.parent()?;
    (macos.ends_with("MacOS") && contents.ends_with("Contents") && app.extension().is_some_and(|e| e == "app"))
        .then(|| app.to_path_buf())
}

/// Check for a newer release in the background. `delay` lets startup settle first.
pub fn check(delay: Duration, manual: bool) -> Task<Message> {
    let (tx, rx) = oneshot::channel();
    std::thread::spawn(move || {
        std::thread::sleep(delay);
        let _ = tx.send(update::check());
    });
    Task::perform(rx, move |r| {
        Message::UpdateChecked(r.unwrap_or_else(|_| Err("update check stopped".into())), manual)
    })
}

/// Download, verify and install `u`. Emits progress, then `UpdateFinished`.
pub fn install(u: Update, relaunch_hidden: bool) -> Task<Message> {
    let (tx, rx) = mpsc::unbounded::<Message>();
    std::thread::spawn(move || {
        let result = (|| -> Result<(), String> {
            let asset = u.asset.as_ref().ok_or("this release has no installer for your system")?;
            let dir = download_dir();
            let mut last = None;
            let path = update::download(asset, &dir, |done, total| {
                let pct = (total > 0).then(|| ((done * 100) / total).min(100) as u8);
                if pct != last {
                    last = pct;
                    let _ = tx.unbounded_send(Message::UpdateProgress(pct));
                }
            })?;
            let _ = tx.unbounded_send(Message::UpdateProgress(Some(100)));
            run_installer(&path, relaunch_hidden)
        })();
        let _ = tx.unbounded_send(Message::UpdateFinished(result));
    });
    Task::run(rx, |m| m)
}

/// Per-user download folder. Linux's temp dir is shared (/tmp), so use the
/// private runtime or cache folder there; macOS and Windows temp dirs are
/// already per user.
fn download_dir() -> PathBuf {
    #[cfg(all(unix, not(target_os = "macos")))]
    if let Some(base) = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
    {
        return base.join("wireman-update");
    }
    std::env::temp_dir().join("wireman-update")
}

/// Hand off to the platform installer. On success the caller exits; the new
/// version is started by the installer step (Windows) or by `relaunch`.
fn run_installer(path: &Path, hidden: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        // A running .exe cannot be replaced, so a helper waits for this process
        // to exit, runs the MSI elevated (UAC prompt), then starts the app again.
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let helper = download_dir().join("install-update.ps1");
        let q = |p: &Path| p.to_string_lossy().replace('\'', "''");
        let args = if hidden { "-ArgumentList '--hidden'" } else { "" };
        let script = format!(
            "Wait-Process -Id {pid} -ErrorAction SilentlyContinue\r\n\
             Start-Process msiexec.exe -ArgumentList '/i \"{msi}\" /passive /norestart' -Verb RunAs -Wait\r\n\
             Start-Process -FilePath '{exe}' {args}\r\n",
            pid = std::process::id(),
            msi = q(path).replace('"', ""),
            exe = q(&exe),
        );
        std::fs::write(&helper, script).map_err(|e| format!("{}: {e}", helper.display()))?;
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        Command::new("powershell.exe")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File"])
            .arg(&helper)
            .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
            .spawn()
            .map_err(|e| format!("could not start the installer: {e}"))?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        use crate::service::shell_quote;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let target = bundle_root(&exe).ok_or("not running from an app bundle")?;
        let mnt = download_dir().join("mnt");
        let _ = Command::new("hdiutil").arg("detach").arg(&mnt).arg("-force").output();
        std::fs::create_dir_all(&mnt).map_err(|e| e.to_string())?;
        let out = Command::new("hdiutil")
            .args(["attach", "-nobrowse", "-readonly", "-noautoopen", "-mountpoint"])
            .arg(&mnt)
            .arg(path)
            .output()
            .map_err(|e| format!("hdiutil: {e}"))?;
        if !out.status.success() {
            return Err(format!("could not open the update: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        let src = mnt.join("Wireman.app");
        let t = target.to_string_lossy().to_string();
        let new = format!("{t}.new");
        // Copy beside the old app, swap, then refresh the service if one is installed.
        let sh = format!(
            "rm -rf {new} && ditto {src} {new} && rm -rf {t} && mv {new} {t} && \
             if [ -f /Library/LaunchDaemons/com.wireman.daemon.plist ]; then {t}/Contents/MacOS/wireman-daemon install; fi",
            new = shell_quote(&new),
            src = shell_quote(&src.to_string_lossy()),
            t = shell_quote(&t),
        );
        let script = format!(
            "do shell script \"{}\" with administrator privileges with prompt \"Wireman needs your password to install the update.\"",
            sh.replace('\\', "\\\\").replace('"', "\\\"")
        );
        let status = Command::new("osascript").arg("-e").arg(script).status();
        let _ = Command::new("hdiutil").arg("detach").arg(&mnt).arg("-force").output();
        match status {
            Ok(s) if s.success() => {}
            Ok(_) => return Err("the update was cancelled".into()),
            Err(e) => return Err(format!("osascript: {e}")),
        }
        let hidden = if hidden { " --args --hidden" } else { "" };
        relaunch(&format!("sleep 1; open -n {}{hidden}", shell_quote(&t)))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let status = Command::new("pkexec")
            .args(["apt-get", "install", "-y"])
            .arg(path)
            .status()
            .map_err(|e| format!("pkexec: {e}"))?;
        if !status.success() {
            return Err("the update was cancelled or failed".into());
        }
        let hidden = if hidden { " --hidden" } else { "" };
        relaunch(&format!("sleep 1; exec /usr/bin/wireman{hidden}"))
    }
}

/// Start the new version once this process has exited.
#[cfg(unix)]
fn relaunch(sh: &str) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    Command::new("/bin/sh")
        .arg("-c")
        .arg(sh)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("could not restart Wireman: {e}"))
}

/// Open a web page in the default browser.
pub fn open_url(url: &str) {
    let r = if cfg!(target_os = "macos") {
        Command::new("open").arg(url).spawn()
    } else if cfg!(windows) {
        Command::new("rundll32.exe").args(["url.dll,FileProtocolHandler", url]).spawn()
    } else {
        Command::new("xdg-open").arg(url).spawn()
    };
    let _ = r;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_bundle_root() {
        let p = Path::new("/Applications/Wireman.app/Contents/MacOS/Wireman");
        assert_eq!(bundle_root(p), Some(PathBuf::from("/Applications/Wireman.app")));
        assert_eq!(bundle_root(Path::new("/usr/bin/wireman")), None);
    }
}
