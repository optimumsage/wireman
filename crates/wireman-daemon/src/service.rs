//! `wireman-daemon install` / `uninstall` and the Windows service entry.
//!
//! * Linux: `/etc/systemd/system/wireman.service`, `systemctl enable --now`.
//! * macOS: `/Library/LaunchDaemons/com.wireman.daemon.plist`,
//!   `launchctl bootstrap system`.
//! * Windows: SCM service `Wireman` via the `windows-service` crate.
//!
//! The binary is first copied to a stable, root-owned location
//! (`/usr/local/bin` on Linux, `/Library/PrivilegedHelperTools` on macOS,
//! `%ProgramFiles%\Wireman`). On macOS the OpenVPN binary shipped in the app
//! bundle is installed beside it. Templates live in `/packaging`.

use std::path::{Path, PathBuf};

#[cfg(unix)]
use crate::util::run_cmd_blocking;

#[cfg(target_os = "linux")]
const UNIT: &str = include_str!("../../../packaging/linux/wireman.service");
#[cfg(target_os = "linux")]
const UNIT_PATH: &str = "/etc/systemd/system/wireman.service";

#[cfg(target_os = "macos")]
const PLIST: &str = include_str!("../../../packaging/macos/com.wireman.daemon.plist");
#[cfg(target_os = "macos")]
const PLIST_PATH: &str = "/Library/LaunchDaemons/com.wireman.daemon.plist";
#[cfg(target_os = "macos")]
const LABEL: &str = "com.wireman.daemon";

#[cfg(unix)]
const TEMPLATE_BIN: &str = "/usr/local/bin/wireman-daemon";

pub fn install_dir() -> PathBuf {
    if cfg!(windows) {
        std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
            .join("Wireman")
    } else if cfg!(target_os = "macos") {
        PathBuf::from(crate::paths::MACOS_HELPER_DIR)
    } else {
        PathBuf::from("/usr/local/bin")
    }
}

/// Where versions before 0.1.2 installed the macOS service binary.
#[cfg(target_os = "macos")]
const LEGACY_BIN: &str = "/usr/local/bin/wireman-daemon";

fn installed_binary() -> PathBuf {
    install_dir().join(if cfg!(windows) { "wireman-daemon.exe" } else { "wireman-daemon" })
}

fn require_privileges() -> Result<(), String> {
    if crate::util::is_privileged() {
        Ok(())
    } else {
        Err("installing the service requires root / Administrator (try sudo)".into())
    }
}

/// Copy the running executable to the stable install location.
fn copy_self() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let dest = installed_binary();
    std::fs::create_dir_all(install_dir()).map_err(|e| format!("{}: {e}", install_dir().display()))?;
    let same = std::fs::canonicalize(&exe).ok() == std::fs::canonicalize(&dest).ok();
    if !same {
        install_file(&exe, &dest)?;
    }
    #[cfg(target_os = "macos")]
    install_bundled_openvpn(&exe)?;
    #[cfg(windows)]
    copy_dir_if_exists(&exe.parent().unwrap_or(Path::new(".")).join("resources-windows"), &install_dir().join("resources-windows"));
    Ok(dest)
}

/// Copy `src` to `dest` through a temp name and rename, so a running
/// instance is not corrupted. On Unix the result is root-owned and 0755:
/// `std::fs::copy` clones the file on macOS, which keeps the *source*
/// owner (the user who owns the app bundle), and root must never run a
/// file another user can replace.
fn install_file(src: &Path, dest: &Path) -> Result<(), String> {
    let tmp = dest.with_extension("new");
    let _ = std::fs::remove_file(&tmp);
    std::fs::copy(src, &tmp).map_err(|e| format!("copy to {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::os::unix::fs::chown(&tmp, Some(0), Some(0)).map_err(|e| format!("chown {}: {e}", tmp.display()))?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod {}: {e}", tmp.display()))?;
    }
    std::fs::rename(&tmp, dest).map_err(|e| format!("install {}: {e}", dest.display()))
}

/// macOS: install the `openvpn` shipped next to the service binary in the
/// app bundle (Contents/MacOS) as a root-owned copy the daemon will run.
#[cfg(target_os = "macos")]
fn install_bundled_openvpn(exe: &Path) -> Result<(), String> {
    let Some(dest) = crate::paths::bundled_openvpn() else { return Ok(()) };
    let src = exe.parent().unwrap_or(Path::new(".")).join("openvpn");
    if !src.is_file() {
        return Ok(()); // development build without a bundled copy
    }
    if std::fs::canonicalize(&src).ok() == std::fs::canonicalize(&dest).ok() {
        return Ok(());
    }
    install_file(&src, &dest)?;
    println!("installed {}", dest.display());
    Ok(())
}

#[cfg(windows)]
fn copy_dir_if_exists(src: &Path, dst: &Path) {
    let Ok(rd) = std::fs::read_dir(src) else { return };
    let _ = std::fs::create_dir_all(dst);
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            copy_dir_if_exists(&p, &dst.join(e.file_name()));
        } else {
            let _ = std::fs::copy(&p, dst.join(e.file_name()));
        }
    }
}

#[allow(dead_code)]
fn write_file(path: &Path, text: &str) -> Result<(), String> {
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn install() -> Result<(), String> {
    require_privileges()?;
    let bin = copy_self()?;
    write_file(Path::new(UNIT_PATH), &UNIT.replace(TEMPLATE_BIN, &bin.display().to_string()))?;
    run_cmd_blocking("systemctl", &["daemon-reload"])?;
    run_cmd_blocking("systemctl", &["enable", "--now", "wireman.service"])?;
    println!("installed {} and enabled wireman.service", bin.display());
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn uninstall() -> Result<(), String> {
    require_privileges()?;
    let _ = run_cmd_blocking("systemctl", &["disable", "--now", "wireman.service"]);
    let _ = std::fs::remove_file(UNIT_PATH);
    let _ = run_cmd_blocking("systemctl", &["daemon-reload"]);
    let _ = std::fs::remove_file(installed_binary());
    println!("removed wireman.service (profiles kept in {})", crate::paths::default_data_dir().display());
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn install() -> Result<(), String> {
    require_privileges()?;
    let bin = copy_self()?;
    let _ = run_cmd_blocking("/bin/launchctl", &["bootout", &format!("system/{LABEL}")]);
    if Path::new(LEGACY_BIN) != bin && std::fs::remove_file(LEGACY_BIN).is_ok() {
        println!("removed the old service binary {LEGACY_BIN}");
    }
    write_file(Path::new(PLIST_PATH), &PLIST.replace(TEMPLATE_BIN, &bin.display().to_string()))?;
    let _ = run_cmd_blocking("/usr/sbin/chown", &["root:wheel", PLIST_PATH]);
    // `bootout` returns before launchd has finished unloading the old job
    // (it waits for the running daemon to drop its tunnels); bootstrapping
    // meanwhile fails with "5: Input/output error". Wait, then retry.
    wait_unloaded(std::time::Duration::from_secs(20));
    let mut attempt = 0;
    loop {
        match run_cmd_blocking("/bin/launchctl", &["bootstrap", "system", PLIST_PATH]) {
            Ok(_) => break,
            Err(e) if attempt < 5 => {
                attempt += 1;
                log::debug!("bootstrap attempt {attempt}: {e}");
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            Err(e) => return Err(e),
        }
    }
    let _ = run_cmd_blocking("/bin/launchctl", &["enable", &format!("system/{LABEL}")]);
    println!("installed {} and loaded {LABEL}", bin.display());
    Ok(())
}

/// Wait until launchd no longer knows the service (after `bootout`).
#[cfg(target_os = "macos")]
fn wait_unloaded(max: std::time::Duration) {
    let end = std::time::Instant::now() + max;
    while std::time::Instant::now() < end {
        if run_cmd_blocking("/bin/launchctl", &["print", &format!("system/{LABEL}")]).is_err() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

#[cfg(target_os = "macos")]
pub fn uninstall() -> Result<(), String> {
    require_privileges()?;
    let _ = run_cmd_blocking("/bin/launchctl", &["bootout", &format!("system/{LABEL}")]);
    let _ = std::fs::remove_file(PLIST_PATH);
    let _ = std::fs::remove_file(installed_binary());
    let _ = std::fs::remove_file(LEGACY_BIN);
    if let Some(ovpn) = crate::paths::bundled_openvpn() {
        let _ = std::fs::remove_file(ovpn);
    }
    println!("removed {LABEL} (profiles kept in {})", crate::paths::default_data_dir().display());
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn install() -> Result<(), String> {
    Err("service installation is not supported on this platform".into())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn uninstall() -> Result<(), String> {
    Err("service installation is not supported on this platform".into())
}

// ---------------------------------------------------------------- Windows

#[cfg(windows)]
pub const SERVICE_NAME: &str = "Wireman";

#[cfg(windows)]
pub fn install() -> Result<(), String> {
    use std::ffi::OsString;
    use windows_service::service::{
        ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceType,
    };
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    require_privileges()?;
    let bin = copy_self()?;
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
        .map_err(|e| format!("service manager: {e}"))?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from("Wireman VPN Service"),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: bin.clone(),
        launch_arguments: vec![OsString::from("run")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let svc = match mgr.open_service(SERVICE_NAME, ServiceAccess::START | ServiceAccess::QUERY_STATUS) {
        Ok(s) => s,
        Err(_) => mgr
            .create_service(&info, ServiceAccess::START | ServiceAccess::QUERY_STATUS | ServiceAccess::CHANGE_CONFIG)
            .map_err(|e| format!("create service: {e}"))?,
    };
    let _ = svc.set_description("Manages WireGuard and OpenVPN tunnels for Wireman");
    svc.start::<&str>(&[]).map_err(|e| format!("start service: {e}"))?;
    println!("installed {} and started the {SERVICE_NAME} service", bin.display());
    Ok(())
}

#[cfg(windows)]
pub fn uninstall() -> Result<(), String> {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    require_privileges()?;
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("service manager: {e}"))?;
    let svc = mgr
        .open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE)
        .map_err(|e| format!("open service: {e}"))?;
    if svc.query_status().map(|s| s.current_state != ServiceState::Stopped).unwrap_or(false) {
        let _ = svc.stop();
        for _ in 0..50 {
            if svc.query_status().map(|s| s.current_state == ServiceState::Stopped).unwrap_or(true) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }
    svc.delete().map_err(|e| format!("delete service: {e}"))?;
    println!("removed the {SERVICE_NAME} service (profiles kept in {})", crate::paths::default_data_dir().display());
    Ok(())
}

#[cfg(windows)]
pub mod winsvc {
    //! SCM dispatch: `run` first tries to start as a service; when not
    //! launched by the SCM it falls back to running in the foreground.

    use std::ffi::OsString;
    use std::sync::OnceLock;
    use std::time::Duration;

    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    use crate::daemon::Options;

    static OPTS: OnceLock<Options> = OnceLock::new();

    define_windows_service!(ffi_service_main, service_main);

    /// Ok(true) = ran as a service; Ok(false) = not started by the SCM.
    pub fn try_dispatch(opts: Options) -> Result<bool, String> {
        let _ = OPTS.set(opts);
        match service_dispatcher::start(super::SERVICE_NAME, ffi_service_main) {
            Ok(()) => Ok(true),
            // ERROR_FAILED_SERVICE_CONTROLLER_CONNECT (1063): console launch.
            Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1063) => Ok(false),
            Err(e) => Err(format!("service dispatcher: {e}")),
        }
    }

    fn service_main(_args: Vec<OsString>) {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let tx = std::sync::Mutex::new(Some(tx));
        let handler = move |ev| match ev {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                if let Some(t) = tx.lock().ok().and_then(|mut g| g.take()) {
                    let _ = t.send(());
                }
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let Ok(status) = service_control_handler::register(super::SERVICE_NAME, handler) else { return };
        let set = |state, accept| {
            let _ = status.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: accept,
                exit_code: ServiceExitCode::Win32(0),
                checkpoint: 0,
                wait_hint: Duration::from_secs(10),
                process_id: None,
            });
        };
        set(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN);
        let opts = OPTS.get().cloned().unwrap_or_default();
        if let Err(e) = crate::run_blocking(opts, async move {
            let _ = rx.await;
        }) {
            log::error!("{e}");
        }
        set(ServiceState::Stopped, ServiceControlAccept::empty());
    }
}
