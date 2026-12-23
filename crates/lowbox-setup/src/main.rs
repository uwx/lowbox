//! lowbox-setup: installs lowbox-priv as a LocalSystem service, creates the
//! data directory ACLs and grants ALL APPLICATION PACKAGES read/execute on the
//! hook DLL folder.

use clap::{Parser, Subcommand};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
    ERROR_SUCCESS, WIN32_ERROR,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSidToSidW,
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W,
    GRANT_ACCESS, REVOKE_ACCESS, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACL, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE, PSID,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceStatus, StartServiceW, SC_MANAGER_ALL_ACCESS,
    SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL,
    SERVICE_NO_CHANGE, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_WIN32_OWN_PROCESS,
};

const SERVICE_NAME: &str = "lowbox-priv";
const ALL_APP_PACKAGES_SID: &str = "S-1-15-2-1";
const ALL_RESTRICTED_PACKAGES_SID: &str = "S-1-15-2-2";
const USERS_SID: &str = "S-1-5-32-545";

const SE_FILE_OBJECT: i32 = 1;
const DELETE: u32 = 0x0001_0000;
const MASK_AAC_RX: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
const MASK_USERS_DATA: u32 = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;

#[derive(Parser, Debug)]
#[command(name = "lowbox-setup", version, about = "Install or remove lowbox components")]
struct Args {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    /// Path to lowbox-priv.exe (default: next to lowbox-setup.exe)
    #[arg(long, global = true)]
    priv_exe: Option<PathBuf>,
    /// Folder containing lowbox_hook.dll that gets ALL APPLICATION PACKAGES RX
    #[arg(long, global = true)]
    hook_dir: Option<PathBuf>,
    /// Data directory (default %ProgramData%\lowbox or LOWBOX_DATA_DIR)
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Install lowbox-priv service, directories, ACLs (default)
    Install {
        #[arg(long)]
        no_start: bool,
    },
    /// Stop and remove the lowbox-priv service and uninstall ACL grants
    Uninstall {
        #[arg(long)]
        purge_data: bool,
        #[arg(long)]
        no_stop: bool,
    },
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn data_dir(args: &Args) -> PathBuf {
    args.data_dir.clone().unwrap_or_else(|| {
        if let Ok(d) = std::env::var("LOWBOX_DATA_DIR") {
            if !d.is_empty() {
                return PathBuf::from(d);
            }
        }
        let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        PathBuf::from(pd).join("lowbox")
    })
}

fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// conhost only interprets ANSI colours once virtual terminal processing is on.
/// False when stdout is not a console, so redirected logs stay plain.
fn enable_ansi() -> bool {
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
        STD_OUTPUT_HANDLE,
    };
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut mode = 0;
        GetConsoleMode(handle, &mut mode) != 0
            && SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_ansi(enable_ansi() && std::env::var_os("NO_COLOR").is_none())
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();
    let args = Args::parse();
    let dir = data_dir(&args);
    let result = match args.cmd.as_ref().unwrap_or(&Cmd::Install { no_start: false }) {
        Cmd::Install { no_start } => install(&args, &dir, *no_start),
        Cmd::Uninstall {
            purge_data,
            no_stop,
        } => uninstall(&args, &dir, *purge_data, *no_stop),
    };
    if let Err(e) = result {
        eprintln!("lowbox-setup: {e}");
        std::process::exit(1);
    }
}

fn install(args: &Args, data_dir: &Path, no_start: bool) -> Result<(), String> {
    let priv_exe = args
        .priv_exe
        .clone()
        .unwrap_or_else(|| exe_dir().join("lowbox-priv.exe"));
    if !priv_exe.is_file() {
        return Err(format!("lowbox-priv.exe not found at {}", priv_exe.display()));
    }
    let hook_dir = args.hook_dir.clone().unwrap_or_else(exe_dir);
    if !hook_dir.join("lowbox_hook.dll").is_file() {
        tracing::warn!(
            "lowbox_hook.dll not found in {} (install the hook DLL before sandboxed runs)",
            hook_dir.display()
        );
    }

    // Data directories with Users modify ACL.
    let profiles = data_dir.join("profiles");
    std::fs::create_dir_all(&profiles)
        .map_err(|e| format!("create {}: {e}", profiles.display()))?;
    let data_s = data_dir.to_string_lossy().to_string();
    merge_ace(&data_s, USERS_SID, MASK_USERS_DATA, true, false)?;
    let clients = data_dir.join("clients.toml");
    if !clients.exists() {
        std::fs::write(
            &clients,
            "# Extra SIDs allowed to connect to the lowboxd client pipe.\n# Each entry must be a valid string SID.\nsids = []\n",
        )
        .map_err(|e| format!("write clients.toml: {e}"))?;
    }

    // Hook folder: ALL APPLICATION PACKAGES (AppContainer) and ALL RESTRICTED
    // APPLICATION PACKAGES (LPAC) read+execute so every container can load it.
    let hook_s = hook_dir.to_string_lossy().to_string();
    merge_ace(&hook_s, ALL_APP_PACKAGES_SID, MASK_AAC_RX, true, false)?;
    merge_ace(&hook_s, ALL_RESTRICTED_PACKAGES_SID, MASK_AAC_RX, true, false)?;
    tracing::info!("granted ALL APPLICATION/RESTRICTED PACKAGES RX on {}", hook_dir.display());

    // Install the service.
    let service_cmd = format!("\"{}\"", priv_exe.display());
    install_service(&service_cmd, !no_start)?;
    tracing::info!("lowbox-priv service installed ({service_cmd})");
    Ok(())
}

fn uninstall(args: &Args, data_dir: &Path, purge_data: bool, no_stop: bool) -> Result<(), String> {
    let hook_dir = args.hook_dir.clone().unwrap_or_else(exe_dir);
    uninstall_service(!no_stop)?;
    let hook_s = hook_dir.to_string_lossy().to_string();
    for sid in [ALL_APP_PACKAGES_SID, ALL_RESTRICTED_PACKAGES_SID] {
        match merge_ace(&hook_s, sid, MASK_AAC_RX, true, true) {
            Ok(()) => tracing::info!("removed {sid} RX from {}", hook_dir.display()),
            Err(e) => tracing::warn!("hook folder ACL cleanup for {sid}: {e}"),
        }
    }
    if purge_data {
        let data_s = data_dir.to_string_lossy().to_string();
        merge_ace(&data_s, USERS_SID, MASK_USERS_DATA, true, true).ok();
        std::fs::remove_dir_all(data_dir)
            .map_err(|e| format!("remove {}: {e}", data_dir.display()))?;
        tracing::info!("purged {}", data_dir.display());
    }
    Ok(())
}

/// Merge (or revoke) an ACE for `sid` on `path`. Matches by SID, so unrelated
/// ACEs are preserved.
fn merge_ace(path: &str, sid_str: &str, mask: u32, inherit: bool, revoke: bool) -> Result<(), String> {
    if !Path::new(path).exists() {
        if revoke {
            return Ok(());
        }
        return Err(format!("path does not exist: {path}"));
    }
    let wsid = wide(sid_str);
    unsafe {
        let mut psid: PSID = null_mut();
        if ConvertStringSidToSidW(wsid.as_ptr(), &mut psid) == 0 {
            return Err(format!("invalid SID {sid_str}"));
        }
        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: if revoke { 0 } else { mask },
            grfAccessMode: if revoke { REVOKE_ACCESS } else { GRANT_ACCESS },
            grfInheritance: if inherit {
                OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
            } else {
                0
            },
            Trustee: TRUSTEE_W {
                pMultipleTrustee: null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: psid as *mut u16,
            },
        };
        let wpath = wide(path);
        let mut pdacl: *mut ACL = null_mut();
        let mut psd: *mut c_void = null_mut();
        let err: WIN32_ERROR = GetNamedSecurityInfoW(
            wpath.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut pdacl,
            null_mut(),
            &mut psd,
        );
        if err != ERROR_SUCCESS {
            LocalFree(psid as *mut c_void);
            return Err(format!(
                "GetNamedSecurityInfoW({path}): {}",
                std::io::Error::from_raw_os_error(err as i32)
            ));
        }
        let mut new_dacl: *mut ACL = null_mut();
        let err = SetEntriesInAclW(1, &ea, pdacl, &mut new_dacl);
        if err == ERROR_SUCCESS {
            let set_err = SetNamedSecurityInfoW(
                wpath.as_ptr() as *mut u16,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                new_dacl,
                null(),
            );
            if set_err != ERROR_SUCCESS {
                if !new_dacl.is_null() {
                    LocalFree(new_dacl as *mut c_void);
                }
                LocalFree(psd);
                LocalFree(psid as *mut c_void);
                return Err(format!(
                    "SetNamedSecurityInfoW({path}): {}",
                    std::io::Error::from_raw_os_error(set_err as i32)
                ));
            }
            LocalFree(new_dacl as *mut c_void);
        } else {
            LocalFree(psd);
            LocalFree(psid as *mut c_void);
            return Err(format!(
                "SetEntriesInAclW({path}): {}",
                std::io::Error::from_raw_os_error(err as i32)
            ));
        }
        LocalFree(psd);
        LocalFree(psid as *mut c_void);
        Ok(())
    }
}

fn install_service(cmd: &str, start: bool) -> Result<(), String> {
    let wcmd = wide(cmd);
    let wname = wide(SERVICE_NAME);
    let wdisplay = wide("lowbox privileged WFP helper");
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS);
        if scm.is_null() {
            return Err(format!(
                "OpenSCManagerW failed (run elevated): {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut svc = CreateServiceW(
            scm,
            wname.as_ptr(),
            wdisplay.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            wcmd.as_ptr(),
            null(),
            null_mut(),
            null(),
            null(),
            null(),
        );
        if svc.is_null() {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_SERVICE_EXISTS as i32) {
                svc = OpenServiceW(scm, wname.as_ptr(), SERVICE_ALL_ACCESS);
                if svc.is_null() {
                    CloseServiceHandle(scm);
                    return Err(format!(
                        "OpenServiceW failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                if ChangeServiceConfigW(
                    svc,
                    SERVICE_NO_CHANGE,
                    SERVICE_AUTO_START,
                    SERVICE_NO_CHANGE,
                    wcmd.as_ptr(),
                    null(),
                    null_mut(),
                    null(),
                    null(),
                    null(),
                    wdisplay.as_ptr(),
                ) == 0
                {
                    let e = std::io::Error::last_os_error();
                    CloseServiceHandle(svc);
                    CloseServiceHandle(scm);
                    return Err(format!("ChangeServiceConfigW failed: {e}"));
                }
            } else {
                CloseServiceHandle(scm);
                return Err(format!("CreateServiceW failed: {err}"));
            }
        }
        if start {
            if StartServiceW(svc, 0, null_mut()) == 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
                    CloseServiceHandle(svc);
                    CloseServiceHandle(scm);
                    return Err(format!("StartServiceW failed: {err}"));
                }
            } else {
                // Wait briefly for running state.
                for _ in 0..50 {
                    let mut status: SERVICE_STATUS = std::mem::zeroed();
                    if QueryServiceStatus(svc, &mut status) != 0
                        && status.dwCurrentState == SERVICE_RUNNING
                    {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        }
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    Ok(())
}

fn uninstall_service(stop: bool) -> Result<(), String> {
    let wname = wide(SERVICE_NAME);
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS);
        if scm.is_null() {
            return Err(format!(
                "OpenSCManagerW failed (run elevated): {}",
                std::io::Error::last_os_error()
            ));
        }
        let svc = OpenServiceW(scm, wname.as_ptr(), SERVICE_ALL_ACCESS);
        if svc.is_null() {
            let err = std::io::Error::last_os_error();
            CloseServiceHandle(scm);
            if err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
                tracing::info!("service {SERVICE_NAME} is not installed");
                return Ok(());
            }
            return Err(format!("OpenServiceW failed: {err}"));
        }
        if stop {
            let mut status: SERVICE_STATUS = std::mem::zeroed();
            if ControlService(svc, SERVICE_CONTROL_STOP, &mut status) != 0 {
                for _ in 0..100 {
                    let mut status: SERVICE_STATUS = std::mem::zeroed();
                    if QueryServiceStatus(svc, &mut status) == 0
                        || status.dwCurrentState == 1 /* SERVICE_STOPPED */
                    {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        }
        let del = DeleteService(svc);
        let err = std::io::Error::last_os_error();
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if del == 0 {
            return Err(format!("DeleteService failed: {err}"));
        }
    }
    tracing::info!("service {SERVICE_NAME} removed");
    Ok(())
}
