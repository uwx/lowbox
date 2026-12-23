//! lowboxd entry point: per-user broker process.

use clap::Parser;
use lowboxd::broker::Broker;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser, Debug)]
#[command(name = "lowboxd", version, about = "Brokered AppContainer sandbox broker")]
struct Args {
    /// Named pipe to listen on (default \\.\pipe\lowbox-<user SID>)
    #[arg(long)]
    pipe: Option<String>,
    /// Data directory (default %ProgramData%\lowbox, or LOWBOX_DATA_DIR)
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Path to lowbox_hook.dll
    #[arg(long)]
    hook_dll: Option<PathBuf>,
    /// Inner broker mode (serve one relayed client over stdio or --relay-dir)
    #[arg(long)]
    inner: bool,
    /// Shared directory for file-based JSON-RPC relay (used inside Windows Sandbox)
    #[arg(long)]
    relay_dir: Option<PathBuf>,
}

/// conhost only interprets ANSI colours once virtual terminal processing is on.
/// False when stderr is not a console, so redirected logs stay plain.
fn enable_ansi() -> bool {
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
        STD_ERROR_HANDLE,
    };
    unsafe {
        let handle = GetStdHandle(STD_ERROR_HANDLE);
        let mut mode = 0;
        GetConsoleMode(handle, &mut mode) != 0
            && SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

/// The session host starts the inner broker under a console window, which would
/// sit on the agent's screen; its stdio is redirected, so nothing is lost.
fn hide_console() {
    use windows_sys::Win32::System::Console::GetConsoleWindow;
    use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_HIDE};
    unsafe {
        let window = GetConsoleWindow();
        if !window.is_null() {
            ShowWindow(window, SW_HIDE);
        }
    }
}

/// Holds the data directory for as long as the returned file is open.
fn lock_data_dir(data_dir: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::create_dir_all(data_dir)?;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(data_dir.join("lowboxd.lock"))
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(enable_ansi() && std::env::var_os("NO_COLOR").is_none())
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    // Never let sandboxed children inherit the broker's own stdio handles
    // (notably relevant for ConPTY children, which should get console handles).
    unsafe {
        use windows_sys::Win32::Foundation::{SetHandleInformation, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Console::GetStdHandle;
        for id in [0xFFFF_FFF6u32, 0xFFFF_FFF5u32, 0xFFFF_FFF4u32] {
            let h = GetStdHandle(id);
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                SetHandleInformation(h, 1, 0);
            }
        }
    }

    let args = Args::parse();
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let data_dir = args.data_dir.unwrap_or_else(lowboxd::util::data_dir);
    std::env::set_var("LOWBOX_DATA_DIR", &data_dir);
    let hook_dll = args
        .hook_dll
        .or_else(|| std::env::var_os("LOWBOX_HOOK_DLL").map(PathBuf::from))
        .unwrap_or_else(|| exe_dir.join("lowbox_hook.dll"));
    if args.inner {
        tracing::info!("starting lowboxd in inner (relayed) mode");
    }

    // Recovery in `Broker::new` reverts journalled ACL changes, so it must never
    // run beside the broker that made them. Inner brokers of one session host
    // share their directory and are not locked.
    let _lock = match (!args.inner).then(|| lock_data_dir(&data_dir)).transpose() {
        Ok(lock) => lock,
        Err(e) => {
            eprintln!(
                "lowboxd: cannot lock {}: {e} (is another lowboxd running?)",
                data_dir.display()
            );
            std::process::exit(1);
        }
    };

    let broker = match Broker::new(data_dir, hook_dll) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("lowboxd: {e}");
            std::process::exit(1);
        }
    };
    tracing::info!(user_sid = %broker.user_sid, "lowboxd started");

    if args.inner {
        broker.inner.store(true, std::sync::atomic::Ordering::SeqCst);
        hide_console();
        tracing::info!(relay = ?args.relay_dir, "inner broker mode");
        let res = if let Some(dir) = args.relay_dir.clone() {
            lowboxd::server::run_file_relay(broker.clone(), dir).await
        } else {
            lowboxd::server::run_stdio(broker.clone()).await
        };
        if let Err(e) = res {
            tracing::error!("inner server: {e}");
            broker.shutdown().await;
            std::process::exit(1);
        }
        broker.shutdown().await;
        return;
    }

    let server_broker: Arc<Broker> = broker.clone();
    let mut server = tokio::spawn(async move {
        lowboxd::server::run_pipe_server(server_broker, args.pipe).await
    });

    let mut exit_code = 0;
    tokio::select! {
        res = &mut server => {
            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::error!("pipe server: {e}");
                    exit_code = 1;
                }
                Err(e) => {
                    tracing::error!("pipe server task failed: {e}");
                    exit_code = 1;
                }
            }
        }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("shutting down");
            server.abort();
        }
    }
    broker.shutdown().await;
    std::process::exit(exit_code);
}
