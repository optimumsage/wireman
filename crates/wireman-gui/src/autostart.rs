//! "Start at login" using each platform's per-user mechanism. The app starts
//! with `--hidden`, i.e. only the tray icon, so it costs nothing visible.

#[cfg(unix)]
use std::path::PathBuf;

fn exe() -> Option<String> {
    std::env::current_exe().ok().map(|p| p.to_string_lossy().into_owned())
}

#[cfg(target_os = "macos")]
fn file() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/LaunchAgents/com.wireman.app.plist"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn file() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("autostart/wireman.desktop"))
}

pub fn is_enabled() -> bool {
    #[cfg(unix)]
    {
        file().is_some_and(|f| f.exists())
    }
    #[cfg(windows)]
    {
        std::process::Command::new("reg")
            .args(["query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "Wireman"])
            .output()
            .is_ok_and(|o| o.status.success())
    }
}

pub fn set(enabled: bool) -> Result<(), String> {
    let exe = exe().ok_or("cannot locate the Wireman executable")?;
    #[cfg(unix)]
    {
        let f = file().ok_or("cannot determine the autostart location")?;
        if !enabled {
            return match std::fs::remove_file(&f) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
                _ => Ok(()),
            };
        }
        if let Some(d) = f.parent() {
            std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
        }
        #[cfg(target_os = "macos")]
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>com.wireman.app</string>\n<key>ProgramArguments</key><array><string>{}</string><string>--hidden</string></array>\n<key>RunAtLoad</key><true/>\n<key>ProcessType</key><string>Interactive</string>\n</dict></plist>\n",
            xml_escape(&exe)
        );
        #[cfg(not(target_os = "macos"))]
        let body = format!(
            "[Desktop Entry]\nType=Application\nName=Wireman\nComment=WireGuard and OpenVPN manager\nExec=\"{}\" --hidden\nIcon=wireman\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
            exe.replace('"', "\\\"")
        );
        std::fs::write(&f, body).map_err(|e| e.to_string())
    }
    #[cfg(windows)]
    {
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        let mut cmd = std::process::Command::new("reg");
        if enabled {
            cmd.args(["add", key, "/v", "Wireman", "/t", "REG_SZ", "/d", &format!("\"{exe}\" --hidden"), "/f"]);
        } else {
            cmd.args(["delete", key, "/v", "Wireman", "/f"]);
        }
        match cmd.output() {
            Ok(o) if o.status.success() || !enabled => Ok(()),
            Ok(o) => Err(String::from_utf8_lossy(&o.stderr).into_owned()),
            Err(e) => Err(e.to_string()),
        }
    }
}

#[cfg(target_os = "macos")]
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}
