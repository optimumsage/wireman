//! Windows security helpers: protected directory DACLs, owner checks and
//! identifying the process behind a loopback TCP connection.

use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, LocalFree, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
    SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};

/// SYSTEM and Administrators: full control, inherited by children; no
/// inheritance from %ProgramData% (protected).
const DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Owners we trust: LocalSystem, Administrators, TrustedInstaller.
const TRUSTED_OWNERS: &[&str] =
    &["S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"];

fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// Apply the protected SYSTEM/Administrators DACL to a directory (existing
/// children are re-propagated by the API).
pub fn protect_dir(path: &Path) -> std::io::Result<()> {
    let sddl = wide(DIR_SDDL);
    let p = wide(path.as_os_str());
    // SAFETY: valid NUL-terminated strings and out-pointers; the descriptor
    // is freed with LocalFree.
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut())
            == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
        let rc = SetNamedSecurityInfoW(
            p.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null(),
        );
        LocalFree(sd);
        if rc != NO_ERROR {
            return Err(std::io::Error::from_raw_os_error(rc as i32));
        }
    }
    Ok(())
}

/// String SID of the owner of a file or directory.
pub fn owner_sid(path: &Path) -> Option<String> {
    let p = wide(path.as_os_str());
    // SAFETY: out-pointers are valid; `sd` owns `owner` and is freed.
    unsafe {
        let mut owner: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let rc = GetNamedSecurityInfoW(
            p.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        );
        if rc != NO_ERROR || owner.is_null() {
            return None;
        }
        let mut s: *mut u16 = std::ptr::null_mut();
        let out = if ConvertSidToStringSidW(owner, &mut s) != 0 {
            let len = (0..).take_while(|&i| *s.add(i) != 0).count();
            let v = String::from_utf16_lossy(std::slice::from_raw_parts(s, len));
            LocalFree(s.cast());
            Some(v)
        } else {
            None
        };
        LocalFree(sd);
        out
    }
}

pub fn owner_is_admin(path: &Path) -> bool {
    owner_sid(path).is_some_and(|s| TRUSTED_OWNERS.contains(&s.as_str()))
}

/// PID owning the local end `127.0.0.1:local_port` of a TCP connection to
/// `127.0.0.1:remote_port`.
pub fn tcp_owner_pid(local_port: u16, remote_port: u16) -> Option<u32> {
    // SAFETY: the buffer is sized as requested by the API and read within
    // the reported entry count.
    unsafe {
        let mut size = 0u32;
        let af_inet = 2u32;
        let rc = GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, af_inet, TCP_TABLE_OWNER_PID_ALL, 0);
        if rc != ERROR_INSUFFICIENT_BUFFER && rc != NO_ERROR {
            return None;
        }
        let mut buf = vec![0u8; size as usize + 4096];
        size = buf.len() as u32;
        if GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut size, 0, af_inet, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR {
            return None;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        let port = |p: u32| u16::from_be((p & 0xffff) as u16);
        let loopback = u32::from_ne_bytes([127, 0, 0, 1]);
        rows.iter()
            .find(|r| {
                port(r.dwLocalPort) == local_port && port(r.dwRemotePort) == remote_port && r.dwLocalAddr == loopback
            })
            .map(|r| r.dwOwningPid)
    }
}

/// Alias of the interface that holds the unicast address `ip` (e.g. the
/// adapter openvpn configured), if any.
pub fn iface_alias_for_ip(ip: std::net::IpAddr) -> Option<String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceLuidToAlias, FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};
    // SAFETY: the table is allocated by the API, read within its reported
    // entry count and freed with FreeMibTable; SOCKADDR_INET is read
    // according to its family tag.
    unsafe {
        let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        if GetUnicastIpAddressTable(AF_UNSPEC, &mut table) != NO_ERROR || table.is_null() {
            return None;
        }
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let luid = rows.iter().find_map(|r| {
            let a = &r.Address;
            let addr: Option<std::net::IpAddr> = match a.si_family {
                AF_INET => Some(std::net::Ipv4Addr::from(u32::from_be(a.Ipv4.sin_addr.S_un.S_addr)).into()),
                AF_INET6 => Some(std::net::Ipv6Addr::from(a.Ipv6.sin6_addr.u.Byte).into()),
                _ => None,
            };
            (addr == Some(ip)).then_some(r.InterfaceLuid)
        });
        FreeMibTable(table.cast());
        let luid = luid?;
        let mut buf = [0u16; 257];
        if ConvertInterfaceLuidToAlias(&luid, buf.as_mut_ptr(), buf.len()) != NO_ERROR {
            return None;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..len]))
    }
}
