//! lowbox CLI: manual testing and scripts over the same JSON-RPC API.

use clap::{Parser, Subcommand};
use lowbox_client::Client;
use lowbox_proto::rpc::*;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser, Debug)]
#[command(name = "lowbox", version, about = "lowbox sandbox CLI")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Run a command inside a sandbox
    Exec(ExecArgs),
    /// Manage sandboxes
    Sandbox {
        #[command(subcommand)]
        cmd: SandboxCmd,
    },
    /// Manage grants
    Grants {
        #[command(subcommand)]
        cmd: GrantsCmd,
    },
    /// Profile utilities
    Profile {
        #[command(subcommand)]
        cmd: ProfileCmd,
    },
    /// List and remove unused temporary MXC users
    Users {
        #[command(subcommand)]
        cmd: UsersCmd,
    },
    /// Act as an approving client (harness-style)
    Approve(ApproveArgs),
    /// Print broker version and features
    Ping,
}

#[derive(Parser, Debug)]
struct ExecArgs {
    /// Profile name (from %ProgramData%\lowbox\profiles) or path
    #[arg(long)]
    profile: Option<String>,
    /// Inline policy file (TOML or JSON) passed as sandbox.create policy
    #[arg(long)]
    policy_file: Option<PathBuf>,
    /// Workspace root (default: current directory)
    #[arg(long)]
    workspace: Option<String>,
    /// Sandbox name (default: profile's sandbox.name)
    #[arg(long)]
    name: Option<String>,
    /// Execution host: local, mxc-session, windows-sandbox or windows-container (overrides [host] kind)
    #[arg(long)]
    host: Option<String>,
    /// Keep the sandbox and its home after the command exits
    #[arg(long)]
    keep: bool,
    /// Learning mode: allow non-denied accesses and emit a suggested profile diff
    #[arg(long)]
    learn: bool,
    /// stdin mode: pipe (default) or null
    #[arg(long, default_value = "pipe")]
    stdin: String,
    /// Allocate a ConPTY: COLSxROWS (e.g. 120x30)
    #[arg(long)]
    pty: Option<String>,
    /// Command timeout in milliseconds
    #[arg(long)]
    timeout_ms: Option<u64>,
    /// Working directory inside the sandbox
    #[arg(long)]
    cwd: Option<String>,
    /// Extra environment variable KEY=VALUE (repeatable)
    #[arg(long = "env")]
    env: Vec<String>,
    /// Auto-approve approval requests with this decision
    /// (deny|deny_session|allow_once|allow_session|allow_always)
    #[arg(long)]
    approve: Option<String>,
    /// Command line (put after --)
    #[arg(value_name = "COMMAND", required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

#[derive(Subcommand, Debug)]
enum SandboxCmd {
    List,
    Destroy {
        sandbox_id: String,
        #[arg(long)]
        keep_home: bool,
    },
}

#[derive(Subcommand, Debug)]
enum GrantsCmd {
    List {
        sandbox_id: String,
    },
    Add {
        sandbox_id: String,
        #[arg(long)]
        kind: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        access: String,
        #[arg(long, default_value = "session")]
        scope: String,
    },
    Revoke {
        grant_id: String,
    },
}

#[derive(Subcommand, Debug)]
enum ProfileCmd {
    Check { path: PathBuf },
}

#[derive(Subcommand, Debug)]
enum UsersCmd {
    /// List temporary MXC agent accounts
    List,
    /// Sign out and remove unused temporary MXC accounts
    Prune {
        /// Only report what would be removed
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Parser, Debug)]
struct ApproveArgs {
    /// Decide every request with this decision instead of prompting
    #[arg(long)]
    decision: Option<String>,
}

#[tokio::main]
async fn main() {
    let code = match run().await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("lowbox: {e}");
            1
        }
    };
    std::process::exit(code);
}

async fn run() -> Result<i32, String> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Exec(args) => exec_cmd(args).await,
        Cmd::Sandbox { cmd } => sandbox_cmd(cmd).await,
        Cmd::Grants { cmd } => grants_cmd(cmd).await,
        Cmd::Profile { cmd } => profile_cmd(cmd),
        Cmd::Users { cmd } => users_cmd(cmd).await,
        Cmd::Approve(args) => approve_cmd(args).await,
        Cmd::Ping => {
            let mut c = Client::connect_default().await.map_err(|e| e.to_string())?;
            let h = c.hello("lowbox-cli", 1, &[]).await.map_err(|e| e.to_string())?;
            println!("server_version: {}", h.server_version);
            println!("features: {}", h.features.join(", "));
            Ok(0)
        }
    }
}


/// Puts an interactive Windows console into raw VT input mode for ConPTY
/// sessions and restores it on drop.
struct ConsoleGuard {
    in_handle: windows_sys::Win32::Foundation::HANDLE,
    in_mode: u32,
    out_handle: windows_sys::Win32::Foundation::HANDLE,
    out_mode: u32,
    active: bool,
}

impl ConsoleGuard {
    fn new() -> Option<Self> {
        use windows_sys::Win32::System::Console::{
            GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT,
            ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, ENABLE_VIRTUAL_TERMINAL_INPUT,
            ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
        };
        unsafe {
            let in_handle = GetStdHandle(STD_INPUT_HANDLE);
            let out_handle = GetStdHandle(STD_OUTPUT_HANDLE);
            let mut in_mode = 0u32;
            let mut out_mode = 0u32;
            if GetConsoleMode(in_handle, &mut in_mode) == 0
                || GetConsoleMode(out_handle, &mut out_mode) == 0
            {
                return None;
            }
            let new_in = (in_mode & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT))
                | ENABLE_VIRTUAL_TERMINAL_INPUT;
            let new_out = out_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
            SetConsoleMode(in_handle, new_in);
            SetConsoleMode(out_handle, new_out);
            Some(Self {
                in_handle,
                in_mode,
                out_handle,
                out_mode,
                active: true,
            })
        }
    }
}

impl Drop for ConsoleGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        use windows_sys::Win32::System::Console::SetConsoleMode;
        unsafe {
            SetConsoleMode(self.in_handle, self.in_mode);
            SetConsoleMode(self.out_handle, self.out_mode);
        }
    }
}

fn console_size() -> Option<(u16, u16)> {
    use windows_sys::Win32::System::Console::{
        GetConsoleScreenBufferInfo, GetStdHandle, CONSOLE_SCREEN_BUFFER_INFO, STD_OUTPUT_HANDLE,
    };
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut info: CONSOLE_SCREEN_BUFFER_INFO = std::mem::zeroed();
        if GetConsoleScreenBufferInfo(h, &mut info) == 0 {
            return None;
        }
        let cols = (info.srWindow.Right - info.srWindow.Left + 1) as u16;
        let rows = (info.srWindow.Bottom - info.srWindow.Top + 1) as u16;
        if cols == 0 || rows == 0 {
            None
        } else {
            Some((cols, rows))
        }
    }
}
async fn exec_cmd(args: ExecArgs) -> Result<i32, String> {
    if args.command.is_empty() {
        return Err("no command given (use: lowbox exec --profile NAME -- program args)".into());
    }
    let policy = match &args.policy_file {
        Some(p) => Some(std::fs::read_to_string(p).map_err(|e| format!("read {}: {e}", p.display()))?),
        None => None,
    };
    if policy.is_none() && args.profile.is_none() {
        return Err("one of --profile or --policy-file is required".into());
    }
    let auto = match &args.approve {
        Some(s) => Some(Decision::parse(s).ok_or_else(|| format!("invalid --approve {s:?}"))?),
        None => None,
    };
    let mut c = Client::connect_default().await.map_err(|e| e.to_string())?;
    let wants: Vec<&str> = if auto.is_some() { vec!["approve"] } else { vec![] };
    c.hello("lowbox-cli", lowbox_proto::PROTOCOL_VERSION, &wants)
        .await
        .map_err(|e| e.to_string())?;
    let mut events = c.subscribe();
    let client = Arc::new(c);

    let created = client
        .sandbox_create(SandboxCreateParams {
            profile: args.profile.clone(),
            policy,
            workspace: args.workspace.clone(),
            name: args.name.clone(),
            host: args.host.clone(),
        })
        .await
        .map_err(|e| format!("sandbox.create: {e}"))?;

    let pty = match &args.pty {
        Some(s) => {
            let (cols, rows) = s
                .split_once('x')
                .or_else(|| s.split_once('X'))
                .ok_or_else(|| format!("invalid --pty {s:?} (expected COLSxROWS)"))?;
            Some(PtySpec {
                cols: cols.parse().map_err(|_| "invalid pty cols")?,
                rows: rows.parse().map_err(|_| "invalid pty rows")?,
            })
        }
        None => None,
    };
    let mut env = std::collections::BTreeMap::new();
    for kv in &args.env {
        let (k, v) = kv
            .split_once('=')
            .ok_or_else(|| format!("invalid --env {kv:?} (expected KEY=VALUE)"))?;
        env.insert(k.to_string(), v.to_string());
    }

    let has_pty = pty.is_some();
    let _console_guard = if has_pty {
        ConsoleGuard::new()
    } else {
        None
    };
    let mut last_console_size = if has_pty { console_size() } else { None };
    let mut resize_tick = tokio::time::interval(std::time::Duration::from_millis(250));
    resize_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let started = client
        .exec_start(ExecStartParams {
            sandbox_id: created.sandbox_id.clone(),
            argv: Some(args.command.clone()),
            command_line: None,
            cwd: args.cwd.clone(),
            env,
            stdin: Some(args.stdin.clone()),
            pty,
            timeout_ms: args.timeout_ms,
            tag: None,
            learn: args.learn,
        })
        .await;
    let started = match started {
        Ok(s) => s,
        Err(e) => {
            if !args.keep {
                let _ = client
                    .sandbox_destroy(SandboxDestroyParams {
                        sandbox_id: created.sandbox_id.clone(),
                        keep_home: false,
                    })
                    .await;
            }
            return Err(format!("exec.start: {e}"));
        }
    };
    let exec_id = started.exec_id.clone();

    // Forward process stdin when a pipe was requested.
    if args.stdin != "null" {
        let c2 = client.clone();
        let eid = exec_id.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut stdin = tokio::io::stdin();
            let mut buf = [0u8; 4096];
            loop {
                match stdin.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if c2.exec_write(&eid, &buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = c2.exec_close_stdin(&eid).await;
        });
    }

    let mut exit: Option<ExecExit> = None;
    loop {
        tokio::select! {
            ev = events.recv() => {
                match ev {
                    Ok(n) => {
                        match n.method.as_str() {
                            N_EXEC_OUTPUT => {
                                if let Ok(e) = serde_json::from_value::<ExecOutputEvent>(n.params.clone()) {
                                    if e.exec_id == exec_id {
                                        if let Ok(bytes) = lowboxd::util::decode_b64(&e.data) {
                                            match e.stream.as_str() {
                                                "stderr" => {
                                                    let _ = std::io::stderr().write_all(&bytes);
                                                    let _ = std::io::stderr().flush();
                                                }
                                                _ => {
                                                    let _ = std::io::stdout().write_all(&bytes);
                                                    let _ = std::io::stdout().flush();
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            N_EXEC_EXIT => {
                                if let Ok(e) = serde_json::from_value::<ExecExitEvent>(n.params.clone()) {
                                    if e.exec_id == exec_id {
                                        exit = Some(ExecExit {
                                            exec_id: e.exec_id,
                                            code: e.code,
                                            reason: e.reason,
                                            cpu_ms: e.cpu_ms,
                                            peak_mem_mb: e.peak_mem_mb,
                                        });
                                        break;
                                    }
                                }
                            }
                            N_APPROVAL_REQUEST => {
                                if let Ok(req) = serde_json::from_value::<ApprovalRequestEvent>(n.params.clone()) {
                                    eprintln!(
                                        "[approval] {} wants {} {} ({})",
                                        req.image, req.access, req.target, req.kind
                                    );
                                    if let Some(d) = auto {
                                        let resp = client
                                            .approval_respond(ApprovalRespondParams {
                                                request_id: req.request_id.clone(),
                                                decision: d,
                                                widen_to: None,
                                            })
                                            .await;
                                        if let Err(e) = resp {
                                            eprintln!("[approval] respond failed: {e}");
                                        }
                                    }
                                }
                            }
                            N_ACCESS_DENIED => {
                                if let Ok(d) = serde_json::from_value::<AccessDeniedEvent>(n.params.clone()) {
                                    if d.sandbox_id == created.sandbox_id {
                                        eprintln!("[denied] {} {} {} ({})", d.reason, d.access, d.target, d.image);
                                    }
                                }
                            }
                            N_SANDBOX_EVENT => {
                                if let Ok(ev) = serde_json::from_value::<SandboxEvent>(n.params.clone()) {
                                    if ev.sandbox_id == created.sandbox_id && ev.kind == "profile_suggested" {
                                        if let Some(s) = ev.data.get("suggested").and_then(|v| v.as_str()) {
                                            eprintln!("[learn] suggested profile:\n{s}");
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
            _ = resize_tick.tick(), if has_pty => {
                let size = console_size();
                if size.is_some() && size != last_console_size {
                    last_console_size = size;
                    if let Some((cols, rows)) = size {
                        let _ = client.exec_resize(&exec_id, cols, rows).await;
                    }
                }
            }
            _ = tokio::signal::ctrl_c() => {
                eprintln!("[lowbox] interrupted, killing exec");
                let _ = client.exec_kill(&exec_id, true).await;
                break;
            }
        }
    }
    if exit.is_none() {
        // Fallback: ask the broker directly.
        if let Ok(e) = client.exec_wait(&exec_id, Some(2000)).await {
            exit = Some(e);
        }
    }
    if !args.keep {
        let _ = client
            .sandbox_destroy(SandboxDestroyParams {
                sandbox_id: created.sandbox_id.clone(),
                keep_home: false,
            })
            .await;
    }
    match exit {
        Some(e) => Ok(e.code),
        None => Ok(1),
    }
}

async fn sandbox_cmd(cmd: SandboxCmd) -> Result<i32, String> {
    let mut c = Client::connect_default().await.map_err(|e| e.to_string())?;
    let wants: &[&str] = match &cmd {
        SandboxCmd::List => &["observe"],
        SandboxCmd::Destroy { .. } => &[],
    };
    c.hello("lowbox-cli", lowbox_proto::PROTOCOL_VERSION, wants)
        .await
        .map_err(|e| e.to_string())?;
    match cmd {
        SandboxCmd::List => {
            let list = c.sandbox_list().await.map_err(|e| e.to_string())?;
            if list.sandboxes.is_empty() {
                println!("(no sandboxes)");
            }
            for s in list.sandboxes {
                println!(
                    "{}  name={} profile={} tier={} host={} state={} execs={} workspace={}",
                    s.sandbox_id, s.name, s.profile, s.tier, s.host, s.state, s.exec_count, s.workspace
                );
            }
        }
        SandboxCmd::Destroy {
            sandbox_id,
            keep_home,
        } => {
            c.sandbox_destroy(SandboxDestroyParams {
                sandbox_id,
                keep_home,
            })
            .await
            .map_err(|e| e.to_string())?;
            println!("destroyed");
        }
    }
    Ok(0)
}

async fn grants_cmd(cmd: GrantsCmd) -> Result<i32, String> {
    let mut c = Client::connect_default().await.map_err(|e| e.to_string())?;
    let wants: &[&str] = match &cmd {
        GrantsCmd::List { .. } => &["observe"],
        GrantsCmd::Add { .. } | GrantsCmd::Revoke { .. } => &[],
    };
    c.hello("lowbox-cli", lowbox_proto::PROTOCOL_VERSION, wants)
        .await
        .map_err(|e| e.to_string())?;
    match cmd {
        GrantsCmd::List { sandbox_id } => {
            let list = c.grant_list(&sandbox_id).await.map_err(|e| e.to_string())?;
            for g in list.session.iter().chain(list.always.iter()) {
                println!(
                    "{}  scope={} kind={} target={} access={} by={}",
                    g.grant_id, g.scope, g.kind, g.target, g.access, g.created_by
                );
            }
            if list.session.is_empty() && list.always.is_empty() {
                println!("(no grants)");
            }
        }
        GrantsCmd::Add {
            sandbox_id,
            kind,
            target,
            access,
            scope,
        } => {
            let r = c
                .grant_add(GrantAddParams {
                    sandbox_id,
                    kind,
                    target,
                    access,
                    scope,
                })
                .await
                .map_err(|e| e.to_string())?;
            println!("{}", r.grant_id);
        }
        GrantsCmd::Revoke { grant_id } => {
            c.grant_revoke(&grant_id).await.map_err(|e| e.to_string())?;
            println!("revoked");
        }
    }
    Ok(0)
}

async fn users_cmd(cmd: UsersCmd) -> Result<i32, String> {
    let data_dir = lowboxd::util::data_dir();
    let host_cfg = lowboxd::hosts::HostConfig::from_env();
    let timeout = std::time::Duration::from_millis(host_cfg.op_timeout_ms);
    let exe = host_cfg.mxc_exec.clone();
    let mut client = match Client::connect_default().await {
        Ok(mut c) => {
            c.hello("lowbox-cli", lowbox_proto::PROTOCOL_VERSION, &[])
                .await
                .map_err(|e| e.to_string())?;
            Some(c)
        }
        Err(_) => None,
    };
    let broker_connected = client.is_some();
    match cmd {
        UsersCmd::List => {
            let users: Vec<EphemeralUserInfo> = if let Some(c) = client.as_mut() {
                match c.request::<UsersListResult>(M_USERS_LIST, serde_json::json!({})).await {
                    Ok(r) => r.users,
                    Err(lowbox_client::ClientError::Rpc(e))
                        if e.code == lowbox_proto::rpc::err::METHOD_NOT_FOUND =>
                    {
                        let live = std::collections::BTreeSet::new();
                        lowboxd::users::list_ephemeral_users(
                            &data_dir,
                            if broker_connected { Some(&live) } else { None },
                        )
                        .map_err(|e| e.to_string())?
                    }
                    Err(e) => return Err(e.to_string()),
                }
            } else {
                lowboxd::users::list_ephemeral_users(&data_dir, None)
                    .map_err(|e| e.to_string())?
            };
            if users.is_empty() {
                println!("(no temporary MXC users)");
            } else {
                for u in users {
                    let status = if u.in_use {
                        format!(
                            "in use ({})",
                            u.reason.as_deref().unwrap_or("busy")
                        )
                    } else {
                        "unused".to_string()
                    };
                    println!(
                        "{}  sid={}  disabled={}  {}  {}",
                        u.name, u.sid, u.disabled, status, u.profile
                    );
                }
            }
            Ok(0)
        }
        UsersCmd::Prune { dry_run } => {
            let report: UsersPruneResult = if let Some(c) = client.as_mut() {
                match c
                    .request::<UsersPruneResult>(
                        M_USERS_PRUNE,
                        UsersPruneParams { dry_run },
                    )
                    .await
                {
                    Ok(r) => r,
                    Err(lowbox_client::ClientError::Rpc(e))
                        if e.code == lowbox_proto::rpc::err::METHOD_NOT_FOUND =>
                    {
                        return Err(
                            "the running lowboxd is too old for users.prune; restart lowboxd and retry"
                                .into(),
                        );
                    }
                    Err(e) => return Err(e.to_string()),
                }
            } else {
                lowboxd::users::prune_unused_users(
                    exe.as_deref(),
                    &data_dir,
                    None,
                    dry_run,
                    timeout,
                )
                .await
                .map_err(|e| e.to_string())?
            };
            if report.outcomes.is_empty() {
                println!("(no temporary MXC users)");
            }
            for o in &report.outcomes {
                match o.action.as_str() {
                    "removed" => println!("removed {} ({})", o.name, o.sid),
                    "would_remove" => println!("would remove {} ({})", o.name, o.sid),
                    "skipped" => println!(
                        "skipped {} ({})",
                        o.name,
                        o.detail.as_deref().unwrap_or("in use")
                    ),
                    _ => println!(
                        "error {}: {}",
                        o.name,
                        o.detail.as_deref().unwrap_or("unknown error")
                    ),
                }
            }
            println!(
                "{} removed, {} skipped, {} errors",
                report.removed, report.skipped, report.errors
            );
            Ok(if report.errors > 0 { 1 } else { 0 })
        }
    }
}

fn profile_cmd(cmd: ProfileCmd) -> Result<i32, String> {
    match cmd {
        ProfileCmd::Check { path } => {
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            let p = lowboxd::profile::parse_profile(&text)?;
            let cwd = std::env::current_dir()
                .map(|p| lowboxd::paths::normalize_nt_path(&p.to_string_lossy()).unwrap_or_else(|_| r"C:\work".into()))
                .unwrap_or_else(|_| r"C:\work".into());
            let home = std::env::var("LOCALAPPDATA")
                .map(|d| format!(r"{}\Packages\lowbox.{}\AC", d, p.sandbox.name))
                .unwrap_or_else(|_| r"C:\home".into());
            let pol = lowboxd::profile::Policy::compile(
                p.clone(),
                p.sandbox.name.clone(),
                &cwd,
                &home,
            )?;
            println!(
                "ok: name={} tier={} read={} write={} deny={} registry_read={} registry_write={} registry_deny={} network={:?} inject_rules={}",
                p.sandbox.name,
                p.sandbox.tier.as_str(),
                pol.expanded_read.len(),
                pol.expanded_write.len(),
                pol.expanded_deny.len(),
                pol.expanded_registry_read.len(),
                pol.expanded_registry_write.len(),
                pol.expanded_registry_deny.len(),
                p.network.mode,
                p.inject.len()
            );
            for r in &pol.expanded_read {
                println!("  read  {r}");
            }
            for r in &pol.expanded_write {
                println!("  write {r}");
            }
            for r in &pol.expanded_deny {
                println!("  deny  {r}");
            }
        }
    }
    Ok(0)
}

async fn approve_cmd(args: ApproveArgs) -> Result<i32, String> {
    let fixed = match &args.decision {
        Some(s) => Some(Decision::parse(s).ok_or_else(|| format!("invalid --decision {s:?}"))?),
        None => None,
    };
    let mut c = Client::connect_default().await.map_err(|e| e.to_string())?;
    // Subscribe before hello so pending approval requests replayed by the
    // broker after hello are not lost.
    let mut events = c.subscribe();
    c.hello(
        "lowbox-cli-approver",
        lowbox_proto::PROTOCOL_VERSION,
        &["approve", "observe"],
    )
    .await
    .map_err(|e| e.to_string())?;
    eprintln!("approver connected; waiting for approval requests (Ctrl-C to stop)");
    loop {
        tokio::select! {
            ev = events.recv() => {
                match ev {
                    Ok(n) => match n.method.as_str() {
                        N_APPROVAL_REQUEST => {
                            if let Ok(req) = serde_json::from_value::<ApprovalRequestEvent>(n.params.clone()) {
                                eprintln!(
                                    "\n[approval] {} {} {} {} {}\n  sandbox={} pid={} deadline={}{}",
                                    req.image,
                                    req.access,
                                    req.kind,
                                    req.target,
                                    if req.summary {
                                        format!("(summary of {} requests)", req.count.unwrap_or(0))
                                    } else {
                                        String::new()
                                    },
                                    req.sandbox_id,
                                    req.pid,
                                    req.deadline,
                                    ""
                                );
                                let decision = match fixed {
                                    Some(d) => d,
                                    None => {
                                        eprint!("  decision [o]nce/[s]ession/[a]lways/[d]eny/[n]ever: ");
                                        let _ = std::io::stderr().flush();
                                        let mut line = String::new();
                                        if std::io::stdin().read_line(&mut line).is_err() {
                                            Decision::Deny
                                        } else {
                                            match line.trim().to_ascii_lowercase().as_str() {
                                                "o" | "once" => Decision::AllowOnce,
                                                "s" | "session" => Decision::AllowSession,
                                                "a" | "always" => Decision::AllowAlways,
                                                "n" | "never" | "deny_session" => Decision::DenySession,
                                                _ => Decision::Deny,
                                            }
                                        }
                                    }
                                };
                                if let Err(e) = c
                                    .approval_respond(ApprovalRespondParams {
                                        request_id: req.request_id.clone(),
                                        decision,
                                        widen_to: None,
                                    })
                                    .await
                                {
                                    eprintln!("[approval] respond failed: {e}");
                                }
                            }
                        }
                        N_APPROVAL_RESOLVED => {
                            if let Ok(r) = serde_json::from_value::<ApprovalResolvedEvent>(n.params.clone()) {
                                eprintln!("[resolved] {} -> {} by {}", r.request_id, r.decision, r.by);
                            }
                        }
                        _ => {}
                    },
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    Ok(0)
}
