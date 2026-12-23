//! lowbox-priv: tiny LocalSystem service that installs WFP filters for
//! lowboxd. It accepts only add/remove-filter requests for a package SID, from
//! processes whose image is lowboxd.exe and either sits next to this service
//! binary or carries a valid Authenticode signature.

use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use lowbox_proto::priv_ipc::{PrivRequest, PrivResponse};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_PIPE_CONNECTED,
    HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0,
    FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
    FWPM_ACTION0, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_CONDITION_ALE_PACKAGE_ID,
    FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_ADDRESS, FWPM_CONDITION_IP_LOCAL_PORT,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
    FWP_BYTE_ARRAY16, FWP_BYTE_ARRAY16_TYPE, FWP_CONDITION_FLAG_IS_LOOPBACK,
    FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET,
    FWP_SID, FWP_UINT16, FWP_UINT32, FWP_UINT8, FWP_VALUE0, FWP_VALUE0_0,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{
    PSID, SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

const RPC_C_AUTHN_WINNT: u32 = 10;
const SDDL_REVISION_1: u32 = 1;
const SERVICE_NAME: &str = "lowbox-priv";
const FILE_GENERIC_READ_WRITE: u32 = 0xC010_0000;

static STOP: AtomicBool = AtomicBool::new(false);

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let console = args.iter().any(|a| a == "--console");
    let pipe_name = args
        .iter()
        .position(|a| a == "--pipe")
        .and_then(|i| args.get(i + 1))
        .cloned()
        .unwrap_or_else(|| lowbox_proto::PRIV_PIPE.to_string());
    if console {
        tracing::info!("running lowbox-priv in console mode on {pipe_name}");
        run_server(pipe_name, Arc::new(AtomicBool::new(false)));
    } else {
        run_service();
    }
}

// ---------------------------------------------------------------------------
// service plumbing

unsafe extern "system" fn service_ctrl(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    if control == SERVICE_CONTROL_STOP {
        STOP.store(true, Ordering::SeqCst);
        // Wake the accept loop by connecting to the pipe.
        let w = lowboxd_util_wide(lowbox_proto::PRIV_PIPE);
        unsafe {
            let h = CreateFileW(
                w.as_ptr(),
                FILE_GENERIC_READ_WRITE,
                0,
                null(),
                windows_sys::Win32::Storage::FileSystem::OPEN_EXISTING,
                0,
                null_mut(),
            );
            if h != INVALID_HANDLE_VALUE {
                CloseHandle(h);
            }
        }
        0
    } else {
        0
    }
}

fn lowboxd_util_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct SvcStatus {
    handle: windows_sys::Win32::System::Services::SERVICE_STATUS_HANDLE,
}
fn set_status(
    handle: &SvcStatus,
    state: u32,
    controls: u32,
    exit_code: u32,
    wait_hint: u32,
) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls,
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint,
    };
    unsafe {
        SetServiceStatus(handle.handle, &status);
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name_w = lowboxd_util_wide(SERVICE_NAME);
    let handle = RegisterServiceCtrlHandlerExW(name_w.as_ptr(), Some(service_ctrl), null_mut());
    let status = SvcStatus { handle };
    set_status(&status, SERVICE_START_PENDING, 0, 0, 5000);
    set_status(&status, SERVICE_RUNNING, SERVICE_ACCEPT_STOP, 0, 0);
    run_server(lowbox_proto::PRIV_PIPE.to_string(), Arc::new(AtomicBool::new(false)));
    set_status(&status, SERVICE_STOPPED, 0, 0, 0);
}

fn run_service() {
    let name_w = lowboxd_util_wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name_w.as_ptr() as *mut u16,
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: null_mut(),
            lpServiceProc: None,
        },
    ];
    unsafe {
        if StartServiceCtrlDispatcherW(table.as_ptr()) == 0 {
            eprintln!(
                "lowbox-priv: StartServiceCtrlDispatcherW failed: {}",
                std::io::Error::last_os_error()
            );
            std::process::exit(1);
        }
    }
}

// ---------------------------------------------------------------------------
// pipe server

fn run_server(pipe_name: String, stop: Arc<AtomicBool>) {
    let sddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)";
    let wsddl = lowboxd_util_wide(sddl);
    let wname = lowboxd_util_wide(&pipe_name);
    unsafe {
        let mut psd: *mut c_void = null_mut();
        if windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wsddl.as_ptr(),
            SDDL_REVISION_1,
            &mut psd,
            null_mut(),
        ) == 0
        {
            tracing::error!("failed to build pipe security descriptor");
            return;
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: psd,
            bInheritHandle: 0,
        };
        let mut first = true;
        loop {
            if stop.load(Ordering::SeqCst) || STOP.load(Ordering::SeqCst) {
                break;
            }
            let mut open_mode = PIPE_ACCESS_DUPLEX;
            if first {
                open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
            }
            let h = CreateNamedPipeW(
                wname.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                &sa,
            );
            if h == INVALID_HANDLE_VALUE {
                tracing::error!("CreateNamedPipeW failed: {}", std::io::Error::last_os_error());
                break;
            }
            first = false;
            // Blocking ConnectNamedPipe.
            let ok = windows_sys::Win32::System::Pipes::ConnectNamedPipe(h, null_mut());
            let err = if ok == 0 {
                std::io::Error::last_os_error().raw_os_error()
            } else {
                None
            };
            if stop.load(Ordering::SeqCst) || STOP.load(Ordering::SeqCst) {
                CloseHandle(h);
                break;
            }
            if ok == 0 && err != Some(ERROR_PIPE_CONNECTED as i32) {
                CloseHandle(h);
                continue;
            }
            let stop2 = stop.clone();
            let h_raw = h as usize;
            std::thread::spawn(move || {
                handle_connection(h_raw as HANDLE);
                let _ = stop2;
            });
            // Small yield so the loop can observe stop.
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        LocalFree(psd);
    }
}

fn handle_connection(h: HANDLE) {
    unsafe {
        let mut pid = 0u32;
        if GetNamedPipeClientProcessId(h, &mut pid) == 0 || !client_allowed(pid) {
            tracing::warn!(pid, "rejecting lowbox-priv client");
            CloseHandle(h);
            return;
        }
        let mut session = Session::new();
        let mut reader = LineReader::new(h);
        loop {
            match reader.read_line() {
                Ok(Some(line)) => {
                    let resp = match serde_json::from_str::<PrivRequest>(&line) {
                        Ok(req) => session.handle(req),
                        Err(e) => PrivResponse::err(format!("malformed request: {e}")),
                    };
                    let mut out = serde_json::to_string(&resp).unwrap_or_default();
                    out.push('\n');
                    let mut written = 0u32;
                    if windows_sys::Win32::Storage::FileSystem::WriteFile(
                        h,
                        out.as_bytes().as_ptr(),
                        out.len() as u32,
                        &mut written,
                        null_mut(),
                    ) == 0
                    {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
        drop(session);
        CloseHandle(h);
    }
}

fn client_allowed(pid: u32) -> bool {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        if ok == 0 {
            return false;
        }
        let path = String::from_utf16_lossy(&buf[..len as usize]);
        let base = path
            .rsplit(|c| c == '\\' || c == '/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if base != "lowboxd.exe" {
            return false;
        }
        // Accept a valid Authenticode signature or a binary sitting next to the
        // service executable (development builds).
        if verify_signature(&path) {
            return true;
        }
        let priv_exe = std::env::current_exe().ok();
        let client_dir = std::path::Path::new(&path).parent().map(|p| p.to_path_buf());
        match (priv_exe.and_then(|p| p.parent().map(|d| d.to_path_buf())), client_dir) {
            (Some(a), Some(b)) => {
                let a = a.to_string_lossy().trim_end_matches('\\').to_ascii_lowercase();
                let b = b.to_string_lossy().trim_end_matches('\\').to_ascii_lowercase();
                a == b
            }
            _ => false,
        }
    }
}

fn verify_signature(path: &str) -> bool {
    unsafe {
        let wpath = lowboxd_util_wide(path);
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: wpath.as_ptr(),
            hFile: null_mut(),
            pgKnownSubject: null_mut(),
        };
        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = 1; // WTD_CHOICE_FILE
        data.Anonymous = WINTRUST_DATA_0 {
            pFile: &mut file_info,
        };
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_REVOCATION_CHECK_NONE;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(null_mut(), &mut action, &mut data as *mut _ as *mut c_void);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(null_mut(), &mut action, &mut data as *mut _ as *mut c_void);
        status == 0
    }
}

struct LineReader {
    handle: HANDLE,
    buf: Vec<u8>,
    pos: usize,
}

impl LineReader {
    fn new(handle: HANDLE) -> Self {
        Self {
            handle,
            buf: Vec::new(),
            pos: 0,
        }
    }
    fn read_line(&mut self) -> Result<Option<String>, std::io::Error> {
        loop {
            if let Some(rel) = self.buf[self.pos..].iter().position(|&b| b == b'\n') {
                let line_end = self.pos + rel;
                let line = String::from_utf8_lossy(&self.buf[self.pos..line_end]).to_string();
                self.pos = line_end + 1;
                if self.pos > 8192 {
                    self.buf.drain(..self.pos);
                    self.pos = 0;
                }
                return Ok(Some(line));
            }
            let mut chunk = [0u8; 4096];
            let mut n = 0u32;
            let ok = unsafe {
                windows_sys::Win32::Storage::FileSystem::ReadFile(
                    self.handle,
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    &mut n,
                    null_mut(),
                )
            };
            if ok == 0 {
                let e = std::io::Error::last_os_error();
                if n == 0 {
                    return if self.pos < self.buf.len() || !self.buf.is_empty() && self.pos < self.buf.len() {
                        Err(e)
                    } else {
                        let _ = ERROR_BROKEN_PIPE;
                        let _ = ERROR_MORE_DATA;
                        let _ = ERROR_IO_PENDING;
                        Ok(None)
                    };
                }
            }
            if n == 0 {
                return Ok(None);
            }
            self.buf.extend_from_slice(&chunk[..n as usize]);
            if self.buf.len() > 1024 * 1024 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "request too large",
                ));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// per-connection WFP session

struct FilterRec {
    package_sid: String,
    layer: &'static str,
    action: &'static str,
    description: String,
    id: u64,
}

struct Session {
    engine: Option<HANDLE>,
    sublayer_key: GUID,
    filters: Vec<FilterRec>,
    sublayer_added: bool,
}

impl Session {
    fn new() -> Self {
        Self {
            engine: None,
            sublayer_key: new_guid(),
            filters: Vec::new(),
            sublayer_added: false,
        }
    }

    fn engine(&mut self) -> Result<HANDLE, String> {
        if let Some(e) = self.engine {
            return Ok(e);
        }
        unsafe {
            let mut session: FWPM_SESSION0 = std::mem::zeroed();
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            let mut engine: HANDLE = null_mut();
            let err = FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_WINNT,
                null(),
                &session,
                &mut engine,
            );
            if err != 0 {
                return Err(format!(
                    "FwpmEngineOpen0 failed: {}",
                    std::io::Error::from_raw_os_error(err as i32)
                ));
            }
            self.engine = Some(engine);
            let name = lowboxd_util_wide("lowbox");
            let desc = lowboxd_util_wide("lowbox sandbox filters");
            let mut sublayer: FWPM_SUBLAYER0 = std::mem::zeroed();
            sublayer.subLayerKey = self.sublayer_key;
            sublayer.displayData = FWPM_DISPLAY_DATA0 {
                name: name.as_ptr() as *mut u16,
                description: desc.as_ptr() as *mut u16,
            };
            // Must rank above the built-in Windows Firewall and AppContainer
            // isolation sublayers (MPSSVC_WF=2, MPSSVC_APP_ISOLATION=7) so the
            // package block and proxy loopback permits below take precedence.
            sublayer.weight = 100;
            let err = FwpmSubLayerAdd0(engine, &sublayer, null_mut());
            if err != 0 {
                FwpmEngineClose0(engine);
                self.engine = None;
                return Err(format!(
                    "FwpmSubLayerAdd0 failed: {}",
                    std::io::Error::from_raw_os_error(err as i32)
                ));
            }
            self.sublayer_added = true;
            Ok(engine)
        }
    }

    fn handle(&mut self, req: PrivRequest) -> PrivResponse {
        match req {
            PrivRequest::Ping => PrivResponse::ok(),
            PrivRequest::ListFilters => PrivResponse {
                ok: true,
                error: None,
                filters: self
                    .filters
                    .iter()
                    .map(|f| format!("{} {} {} {} id={}", f.package_sid, f.layer, f.action, f.description, f.id))
                    .collect(),
            },
            PrivRequest::RemoveFilters { package_sid } => {
                if self.engine.is_none() {
                    return PrivResponse::ok();
                }
                let engine = self.engine.unwrap();
                let mut first_err = None;
                let mut remaining = Vec::new();
                for f in self.filters.drain(..) {
                    if f.package_sid.eq_ignore_ascii_case(&package_sid) {
                        let err = unsafe { FwpmFilterDeleteById0(engine, f.id) };
                        if err != 0 && first_err.is_none() {
                            first_err = Some(err);
                        }
                    } else {
                        remaining.push(f);
                    }
                }
                self.filters = remaining;
                match first_err {
                    Some(e) => PrivResponse::err(format!(
                        "FwpmFilterDeleteById0 failed: {}",
                        std::io::Error::from_raw_os_error(e as i32)
                    )),
                    None => PrivResponse::ok(),
                }
            }
            PrivRequest::AddFilters {
                package_sid,
                proxy_port,
                loopback_ports,
            } => self.add_filters(&package_sid, proxy_port, &loopback_ports),
        }
    }

    fn add_filters(
        &mut self,
        package_sid: &str,
        proxy_port: u16,
        loopback_ports: &[u16],
    ) -> PrivResponse {
        if proxy_port == 0 {
            return PrivResponse::err("proxy_port must be non-zero");
        }
        // Remove any existing filters for this package SID first.
        let _ = self.remove_sid(package_sid);
        let engine = match self.engine() {
            Ok(e) => e,
            Err(e) => return PrivResponse::err(e),
        };
        let sid_w = lowboxd_util_wide(package_sid);
        let mut psid: PSID = null_mut();
        if unsafe { ConvertStringSidToSidW(sid_w.as_ptr(), &mut psid) } == 0 {
            return PrivResponse::err(format!("invalid package SID {package_sid:?}"));
        }
        let result = unsafe { self.install(engine, package_sid, psid, proxy_port, loopback_ports) };
        unsafe { LocalFree(psid as *mut c_void) };
        match result {
            Ok(ids) => {
                let mut ports: Vec<u16> = vec![proxy_port];
                for p in loopback_ports {
                    if *p != 0 && !ports.contains(p) {
                        ports.push(*p);
                    }
                }
                for id in ids {
                    self.filters.push(FilterRec {
                        package_sid: package_sid.to_string(),
                        layer: "ALE_AUTH_CONNECT/RECV_ACCEPT_V4/V6",
                        action: "block/permit-loopback",
                        description: format!("proxy_port={proxy_port} loopback={ports:?}"),
                        id,
                    });
                }
                PrivResponse::ok()
            }
            Err(e) => PrivResponse::err(e),
        }
    }

    fn remove_sid(&mut self, package_sid: &str) -> Result<(), String> {
        let Some(engine) = self.engine else {
            return Ok(());
        };
        let mut remaining = Vec::new();
        let mut first_err = None;
        for f in self.filters.drain(..) {
            if f.package_sid.eq_ignore_ascii_case(package_sid) {
                let err = unsafe { FwpmFilterDeleteById0(engine, f.id) };
                if err != 0 && first_err.is_none() {
                    first_err = Some(err);
                }
            } else {
                remaining.push(f);
            }
        }
        self.filters = remaining;
        match first_err {
            Some(e) => Err(format!("FwpmFilterDeleteById0: {e}")),
            None => Ok(()),
        }
    }

    unsafe fn install(
        &self,
        engine: HANDLE,
        package_sid_str: &str,
        psid: PSID,
        proxy_port: u16,
        loopback_ports: &[u16],
    ) -> Result<Vec<u64>, String> {
        let mut ports: Vec<u16> = vec![proxy_port];
        for p in loopback_ports {
            if *p != 0 && !ports.contains(p) {
                ports.push(*p);
            }
        }
        let err = FwpmTransactionBegin0(engine, 0);
        if err != 0 {
            return Err(format!("FwpmTransactionBegin0: {err}"));
        }
        let mut ids = Vec::new();
        let outcome = (|| -> Result<(), String> {
            // Block all outbound traffic for the package SID, then hard-permit
            // loopback to the per-sandbox proxy port (and explicitly allowed
            // ports) on both the connect and receive-accept layers. The
            // receive-accept permit is required because AppContainer loopback
            // isolation blocks the accepted loopback connection after connect.
            for (layer_key, layer_name, v4) in [
                (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "v4", true),
                (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "v6", false),
            ] {
                let cond = package_condition(psid);
                let id = add_filter(
                    engine,
                    layer_key,
                    &self.sublayer_key,
                    &[cond],
                    FWP_ACTION_BLOCK,
                    1,
                    0,
                    &format!("lowbox block {package_sid_str} {layer_name}"),
                    &format!("block outbound {package_sid_str}"),
                )?;
                ids.push(id);
                for port in &ports {
                    let conds = vec![
                        package_condition(psid),
                        remote_addr_condition(v4),
                        remote_port_condition(*port),
                    ];
                    let id = add_filter(
                        engine,
                        layer_key,
                        &self.sublayer_key,
                        &conds,
                        FWP_ACTION_PERMIT,
                        15,
                        FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                        &format!("lowbox permit loopback {package_sid_str}:{port} {layer_name}"),
                        &format!("permit loopback {package_sid_str}:{port}"),
                    )?;
                    ids.push(id);
                }
            }
            for (layer_key, layer_name, v4) in [
                (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "v4", true),
                (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "v6", false),
            ] {
                for port in &ports {
                    // On RECV_ACCEPT the ALE_PACKAGE_ID condition describes the
                    // local listener (the broker), not the connecting sandbox,
                    // so match the loopback flag plus the broker's loopback
                    // proxy endpoint and hard-permit it over the built-in
                    // AppContainerLoopback block.
                    let conds = vec![
                        flags_condition(FWP_CONDITION_FLAG_IS_LOOPBACK),
                        local_addr_condition(v4),
                        local_port_condition(*port),
                    ];
                    let id = add_filter(
                        engine,
                        layer_key,
                        &self.sublayer_key,
                        &conds,
                        FWP_ACTION_PERMIT,
                        15,
                        FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                        &format!("lowbox permit loopback recv {package_sid_str}:{port} {layer_name}"),
                        &format!("permit loopback recv {package_sid_str}:{port}"),
                    )?;
                    ids.push(id);
                }
            }
            Ok(())
        })();
        match outcome {
            Ok(()) => {
                let err = FwpmTransactionCommit0(engine);
                if err != 0 {
                    FwpmTransactionAbort0(engine);
                    Err(format!("FwpmTransactionCommit0: {err}"))
                } else {
                    Ok(ids)
                }
            }
            Err(e) => {
                FwpmTransactionAbort0(engine);
                Err(e)
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(engine) = self.engine.take() {
            unsafe {
                FwpmEngineClose0(engine);
            }
        }
        self.filters.clear();
        let _ = self.sublayer_added;
    }
}

fn package_condition(psid: PSID) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_PACKAGE_ID,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_SID,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                sid: psid as *mut _,
            },
        },
    }
}

fn remote_addr_condition(v4: bool) -> FWPM_FILTER_CONDITION0 {
    // FWP_UINT32 IPv4 addresses use host-order octets: 127.0.0.1 is 0x7F000001.
    // For IPv6, ::1 is a 16-byte network-order array.
    remote_addr_condition_for(v4, FWPM_CONDITION_IP_REMOTE_ADDRESS)
}

fn local_addr_condition(v4: bool) -> FWPM_FILTER_CONDITION0 {
    remote_addr_condition_for(v4, FWPM_CONDITION_IP_LOCAL_ADDRESS)
}

fn remote_addr_condition_for(v4: bool, field: GUID) -> FWPM_FILTER_CONDITION0 {
    if v4 {
        FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint32: 0x7F00_0001 },
            },
        }
    } else {
        static LOOPBACK_V6: FWP_BYTE_ARRAY16 = FWP_BYTE_ARRAY16 {
            byteArray16: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        };
        FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_ARRAY16_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    byteArray16: &LOOPBACK_V6 as *const FWP_BYTE_ARRAY16 as *mut FWP_BYTE_ARRAY16,
                },
            },
        }
    }
}

fn remote_port_condition(port: u16) -> FWPM_FILTER_CONDITION0 {
    port_condition(FWPM_CONDITION_IP_REMOTE_PORT, port)
}

fn local_port_condition(port: u16) -> FWPM_FILTER_CONDITION0 {
    port_condition(FWPM_CONDITION_IP_LOCAL_PORT, port)
}

fn port_condition(field: GUID, port: u16) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
        },
    }
}

fn flags_condition(flag: u32) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_FLAGS,
        matchType: FWP_MATCH_FLAGS_ALL_SET,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint32: flag },
        },
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn add_filter(
    engine: HANDLE,
    layer: GUID,
    sublayer: &GUID,
    conditions: &[FWPM_FILTER_CONDITION0],
    action_type: u32,
    weight: u8,
    flags: u32,
    name: &str,
    desc: &str,
) -> Result<u64, String> {
    let wname = lowboxd_util_wide(name);
    let wdesc = lowboxd_util_wide(desc);
    let mut conds = conditions.to_vec();
    let mut filter: FWPM_FILTER0 = std::mem::zeroed();
    filter.filterKey = new_guid();
    filter.displayData = FWPM_DISPLAY_DATA0 {
        name: wname.as_ptr() as *mut u16,
        description: wdesc.as_ptr() as *mut u16,
    };
    filter.flags = flags;
    filter.layerKey = layer;
    filter.subLayerKey = *sublayer;
    filter.weight = FWP_VALUE0 {
        r#type: FWP_UINT8,
        Anonymous: FWP_VALUE0_0 { uint8: weight },
    };
    filter.numFilterConditions = conds.len() as u32;
    filter.filterCondition = if conds.is_empty() {
        null_mut()
    } else {
        conds.as_mut_ptr()
    };
    filter.action = FWPM_ACTION0 {
        r#type: action_type,
        Anonymous: std::mem::zeroed(),
    };
    let mut id: u64 = 0;
    let err = FwpmFilterAdd0(engine, &filter, null_mut(), &mut id);
    if err != 0 {
        return Err(format!(
            "FwpmFilterAdd0({name}): {}",
            std::io::Error::from_raw_os_error(err as i32)
        ));
    }
    Ok(id)
}

fn new_guid() -> GUID {
    let a = rand_u64();
    let b = rand_u64();
    GUID::from_u128(((a as u128) << 64) | b as u128)
}

fn rand_u64() -> u64 {
    use std::sync::atomic::AtomicU64;
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    COUNTER.fetch_add(1, Ordering::Relaxed)
        ^ (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0))
        ^ std::process::id() as u64
}
