//! End-to-end broker tests: JSON-RPC over the real named pipe, sandbox
//! lifecycle, exec (stdio, ConPTY, timeout, kill), approvals and grants.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use lowbox_client::Client;
use lowbox_proto::rpc::*;
use lowboxd::approvals::{self, ApprovalSpec};
use lowboxd::broker::Broker;
use lowboxd::paths;
use tokio::sync::broadcast;

static SEQ: AtomicU64 = AtomicU64::new(1);

fn unique(tag: &str) -> String {
    format!("{}-{}-{}", tag, std::process::id(), SEQ.fetch_add(1, Ordering::SeqCst))
}

struct Env {
    broker: Arc<Broker>,
    client: Client,
    data_dir: PathBuf,
    workspace: PathBuf,
    sandbox_name: String,
    pipe: String,
    server_task: tokio::task::JoinHandle<()>,
}

impl Env {
    async fn new(tag: &str, wants: &[&str]) -> Self {
        let base = std::env::temp_dir();
        let data_dir = base.join(unique(&format!("lowbox-it-data-{tag}")));
        let workspace = base.join(unique(&format!("lowbox-it-ws-{tag}")));
        let _ = std::fs::remove_dir_all(&data_dir);
        let _ = std::fs::remove_dir_all(&workspace);
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();
        let exe_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target")
            .join("debug");
        let hook_dll = exe_dir.join("lowbox_hook.dll");
        let broker = Broker::new_with_exe(
            data_dir.clone(),
            hook_dll,
            PathBuf::from(env!("CARGO_BIN_EXE_lowboxd")),
        )
        .unwrap();
        let pipe = format!(r"\\.\pipe\lowbox-it-{}", unique(tag));
        let server_broker = broker.clone();
        let pipe2 = pipe.clone();
        let server_task = tokio::spawn(async move {
            let _ = lowboxd::server::run_pipe_server(server_broker, Some(pipe2)).await;
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        let mut client = Client::connect(&pipe).await.unwrap();
        client
            .hello("integration-test", lowbox_proto::PROTOCOL_VERSION, wants)
            .await
            .unwrap();
        let sandbox_name = unique(&format!("it-{tag}")).replace(':', "-");
        Self {
            broker,
            client,
            data_dir,
            workspace,
            sandbox_name,
            pipe,
            server_task,
        }
    }

    fn workspace_s(&self) -> String {
        self.workspace.to_string_lossy().to_string()
    }

    fn inline_profile(&self, extra: &str) -> String {
        let ws = self.workspace_s().replace('\\', "/");
        let name = &self.sandbox_name;
        format!(
            r#"schema = 1
{extra}
[sandbox]
name = "{name}"
tier = "appcontainer"
[filesystem]
read  = ["{ws}/**"]
write = ["{ws}/**", "${{SANDBOX_HOME}}/**"]
deny  = ["**/.env"]
on_denied = "prompt"
[network]
mode = "none"
[ui]
desktop = "private"
[[inject]]
image = ["cmd.exe"]
mode = "skip"
"#
        )
    }

    async fn create(&self, extra: &str) -> SandboxCreateResult {
        self.client
            .sandbox_create(SandboxCreateParams {
                profile: None,
                policy: Some(self.inline_profile(extra)),
                workspace: Some(self.workspace_s()),
                name: None,
                host: None,
            })
            .await
            .unwrap()
    }

    async fn destroy(&self, id: &str) {
        let _ = self
            .client
            .sandbox_destroy(SandboxDestroyParams {
                sandbox_id: id.to_string(),
                keep_home: false,
            })
            .await;
    }

    async fn shutdown(self) {
        let Env {
            broker,
            client,
            data_dir,
            workspace,
            server_task,
            ..
        } = self;
        let ids: Vec<String> = broker
            .sandboxes
            .lock()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        for id in ids {
            let _ = client
                .sandbox_destroy(SandboxDestroyParams {
                    sandbox_id: id,
                    keep_home: false,
                })
                .await;
        }
        broker.shutdown().await;
        server_task.abort();
        let _ = server_task.await;
        drop(client);
        drop(broker);
        let _ = std::fs::remove_dir_all(&data_dir);
        let _ = std::fs::remove_dir_all(&workspace);
    }
}

async fn collect_until_exit(
    client: &Client,
    rx: &mut broadcast::Receiver<Notification>,
    exec_id: &str,
    auto_approve: Option<Decision>,
    mut on_denied: impl FnMut(AccessDeniedEvent),
) -> (Vec<u8>, Vec<u8>, ExecExit) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        tokio::select! {
            ev = rx.recv() => {
                let Ok(n) = ev else { continue };
                match n.method.as_str() {
                    N_EXEC_OUTPUT => {
                        if let Ok(e) = serde_json::from_value::<ExecOutputEvent>(n.params.clone()) {
                            if e.exec_id == exec_id {
                                let bytes = lowboxd::util::decode_b64(&e.data).unwrap_or_default();
                                if e.stream == "stderr" { err.extend(bytes); } else { out.extend(bytes); }
                            }
                        }
                    }
                    N_EXEC_EXIT => {
                        if let Ok(e) = serde_json::from_value::<ExecExitEvent>(n.params.clone()) {
                            if e.exec_id == exec_id {
                                return (out, err, ExecExit {
                                    exec_id: e.exec_id, code: e.code, reason: e.reason,
                                    cpu_ms: e.cpu_ms, peak_mem_mb: e.peak_mem_mb,
                                });
                            }
                        }
                    }
                    N_APPROVAL_REQUEST => {
                        if let Ok(r) = serde_json::from_value::<ApprovalRequestEvent>(n.params.clone()) {
                            if let Some(d) = auto_approve {
                                let _ = client.approval_respond(ApprovalRespondParams {
                                    request_id: r.request_id, decision: d, widen_to: None,
                                }).await;
                            }
                        }
                    }
                    N_ACCESS_DENIED => {
                        if let Ok(d) = serde_json::from_value::<AccessDeniedEvent>(n.params.clone()) {
                            on_denied(d);
                        }
                    }
                    _ => {}
                }
            }
            _ = tokio::time::sleep_until(deadline) => panic!("timed out waiting for exec {exec_id}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sandbox_exec_stdio_pty_timeout_kill_and_cleanup() {
    let env = Env::new("exec", &[]).await;
    let created = env.create("").await;
    assert!(created.container_sid.starts_with("S-1-15-2-"));
    let sb = created.sandbox_id.clone();
    let mut rx = env.client.subscribe();

    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb.clone(),
            argv: Some(vec!["cmd".into(), "/c".into(), "echo integration-ok".into()]),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let (out, _err, exit) =
        collect_until_exit(&env.client, &mut rx, &started.exec_id, None, |_| {}).await;
    assert_eq!(exit.code, 0);
    assert_eq!(exit.reason, "exited");
    assert!(String::from_utf8_lossy(&out).contains("integration-ok"));

    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb.clone(),
            argv: Some(vec!["cmd".into(), "/c".into(), "findstr .*".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    env.client.exec_write(&started.exec_id, b"stdin-integration\r\n").await.unwrap();
    env.client.exec_close_stdin(&started.exec_id).await.unwrap();
    let (out, _err, exit) =
        collect_until_exit(&env.client, &mut rx, &started.exec_id, None, |_| {}).await;
    assert_eq!(exit.code, 0);
    assert!(String::from_utf8_lossy(&out).contains("stdin-integration"));

    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb.clone(),
            argv: Some(vec!["cmd".into(), "/c".into(), "echo pty-integration".into()]),
            stdin: Some("null".into()),
            pty: Some(PtySpec { cols: 80, rows: 25 }),
            cwd: None,
            env: Default::default(),
            command_line: None,
            timeout_ms: None,
            tag: None,
            learn: false,
        })
        .await
        .unwrap();
    env.client.exec_resize(&started.exec_id, 100, 30).await.unwrap();
    let (out, _err, exit) =
        collect_until_exit(&env.client, &mut rx, &started.exec_id, None, |_| {}).await;
    assert_eq!(exit.code, 0);
    assert!(String::from_utf8_lossy(&out).contains("pty-integration"));

    // Interactive cmd with stdin left open blocks until the timeout.
    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb.clone(),
            argv: Some(vec!["cmd".into()]),
            timeout_ms: Some(400),
            ..Default::default()
        })
        .await
        .unwrap();
    let (_o, _e, exit) =
        collect_until_exit(&env.client, &mut rx, &started.exec_id, None, |_| {}).await;
    assert_eq!(exit.reason, "timeout");

    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb.clone(),
            argv: Some(vec!["cmd".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    env.client.exec_kill(&started.exec_id, true).await.unwrap();
    let (_o, _e, exit) =
        collect_until_exit(&env.client, &mut rx, &started.exec_id, None, |_| {}).await;
    assert_eq!(exit.reason, "killed");

    assert!(!env
        .broker
        .acl
        .journal
        .intents_for_sandbox(&sb)
        .unwrap()
        .is_empty());
    env.destroy(&sb).await;
    assert!(env
        .broker
        .acl
        .journal
        .intents_for_sandbox(&sb)
        .unwrap()
        .is_empty());
    let list = env.client.sandbox_list().await.unwrap();
    assert!(list.sandboxes.is_empty());
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restricted_tier_and_profile_validation() {
    let env = Env::new("restricted", &[]).await;
    let ws = env.workspace_s().replace('\\', "/");
    let bad = "schema = 1\n[sandbox]\nname = \"bad\"\n[filesystem]\nwrite = [\"C:/\"]\n".to_string();
    let err = env
        .client
        .sandbox_create(SandboxCreateParams {
            profile: None,
            policy: Some(bad),
            workspace: Some(env.workspace_s()),
            name: None,
            host: None,
        })
        .await
        .unwrap_err();
    assert!(format!("{err:?}").contains("refusing"), "{err:?}");

    let policy = format!(
        r#"schema = 1
[sandbox]
name = "rest"
tier = "restricted"
[filesystem]
read  = ["{ws}/**"]
write = ["{ws}/**"]
[network]
mode = "none"
[ui]
desktop = "inherit"
"#
    );
    let created = env
        .client
        .sandbox_create(SandboxCreateParams {
            profile: None,
            policy: Some(policy),
            workspace: Some(env.workspace_s()),
            name: None,
            host: None,
        })
        .await
        .unwrap();
    let mut rx = env.client.subscribe();
    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: created.sandbox_id.clone(),
            argv: Some(vec![
                "cmd".into(),
                "/c".into(),
                "echo restricted-ok > out.txt & type out.txt".into(),
            ]),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let (out, _err, exit) =
        collect_until_exit(&env.client, &mut rx, &started.exec_id, None, |_| {}).await;
    assert_eq!(exit.code, 0);
    assert!(String::from_utf8_lossy(&out).contains("restricted-ok"));
    assert!(env.workspace.join("out.txt").is_file());

    let outside = std::env::temp_dir().join(unique("lowbox-it-outside.txt"));
    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: created.sandbox_id.clone(),
            argv: Some(vec![
                "cmd".into(),
                "/c".into(),
                format!("echo nope > {}", outside.display()),
            ]),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let (_o, _e, exit) =
        collect_until_exit(&env.client, &mut rx, &started.exec_id, None, |_| {}).await;
    assert_ne!(exit.code, 0);
    assert!(!outside.exists());
    env.shutdown().await;
}

/// Builds look up every folder above the project many times.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_about_a_folder_above_the_workspace_holds_and_covers_only_its_listing() {
    let env = Env::new("above", &["approve"]).await;
    let created = env.create("approval_timeout_ms = 300").await;
    let sb = env.broker.sandbox(&created.sandbox_id).unwrap();
    let parent = env.workspace.parent().unwrap().to_string_lossy().to_string();
    let root = parent[..3].to_string();
    let spec = |target: &str| ApprovalSpec {
        sandbox_id: created.sandbox_id.clone(),
        exec_id: None,
        pid: 1234,
        image: "dotnet.exe".into(),
        kind: "file".into(),
        target: target.to_string(),
        target_key: paths::match_key(target),
        access: "read".into(),
        need_write: false,
    };

    // Unanswered once: denied, and not asked (or waited for) again.
    let first = approvals::request_approval(&env.broker, &sb, spec(&root)).await;
    assert_eq!((first.decision, first.reason.as_str()), (Decision::Deny, "timeout"));
    let started = std::time::Instant::now();
    let again = approvals::request_approval(&env.broker, &sb, spec(&root)).await;
    assert_eq!(again.decision, Decision::Deny);
    assert!(started.elapsed() < Duration::from_millis(200));

    // Allowed: the folder can be listed, its other contents are still closed.
    let mut rx = env.client.subscribe();
    let (broker, sandbox, request) = (env.broker.clone(), sb.clone(), spec(&parent));
    let waiting = tokio::spawn(async move { approvals::request_approval(&broker, &sandbox, request).await });
    let event = loop {
        let n = rx.recv().await.unwrap();
        if n.method == N_APPROVAL_REQUEST {
            break serde_json::from_value::<ApprovalRequestEvent>(n.params).unwrap();
        }
    };
    approvals::resolve_approval(&env.broker, &event.request_id, Decision::AllowSession, None, "test", None).unwrap();
    assert_eq!(waiting.await.unwrap().decision, Decision::AllowSession);
    assert!(sb.grants.may_list(&paths::match_key(&parent)));
    assert!(sb.grants.match_file(&format!(r"{parent}\other-project\secret.txt"), false).is_none());
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approvals_coalesce_summary_widen_denysession_timeout() {
    let env = Env::new("approvals", &["approve"]).await;
    let created = env.create("approval_timeout_ms = 500").await;
    let sb = env.broker.sandbox(&created.sandbox_id).unwrap();
    let mut events = env.client.subscribe();
    fn mk_spec(sandbox_id: &str, target: &str) -> ApprovalSpec {
        ApprovalSpec {
            sandbox_id: sandbox_id.to_string(),
            exec_id: None,
            pid: 1234,
            image: "cargo.exe".into(),
            kind: "file".into(),
            target: target.to_string(),
            target_key: paths::match_key(target),
            access: "read".into(),
            need_write: false,
        }
    }
    let sid = created.sandbox_id.clone();

    // Two identical concurrent requests coalesce into one prompt.
    let target = env.workspace.join("coalesce.txt").to_string_lossy().to_string();
    let b1 = env.broker.clone();
    let s1 = sb.clone();
    let t1 = target.clone();
    let sid1 = sid.clone();
    let f1 = tokio::spawn(async move { approvals::request_approval(&b1, &s1, mk_spec(&sid1, &t1)).await });
    let b2 = env.broker.clone();
    let s2 = sb.clone();
    let t2 = target.clone();
    let sid2 = sid.clone();
    let f2 = tokio::spawn(async move { approvals::request_approval(&b2, &s2, mk_spec(&sid2, &t2)).await });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let ev = loop {
        if let Ok(n) = events.recv().await {
            if n.method == N_APPROVAL_REQUEST {
                let e: ApprovalRequestEvent = serde_json::from_value(n.params).unwrap();
                if e.target.contains("coalesce.txt") {
                    break e;
                }
            }
        }
        assert!(tokio::time::Instant::now() < deadline);
    };
    env.client
        .approval_respond(ApprovalRespondParams {
            request_id: ev.request_id.clone(),
            decision: Decision::AllowOnce,
            widen_to: None,
        })
        .await
        .unwrap();
    let (r1, r2) = (f1.await.unwrap(), f2.await.unwrap());
    assert_eq!(r1.decision, Decision::AllowOnce);
    assert_eq!(r2.decision, Decision::AllowOnce);

    // widen_to allow_always: grant the folder, not just the file.
    let widen_dir = env.workspace.join("widened");
    std::fs::create_dir_all(widen_dir.join("sub")).unwrap();
    let widen_file = widen_dir.join("sub").join("f.txt");
    std::fs::write(&widen_file, b"x").unwrap();
    let b = env.broker.clone();
    let s = sb.clone();
    let target_w = widen_file.to_string_lossy().to_string();
    let sid_w = sid.clone();
    let f = tokio::spawn(async move { approvals::request_approval(&b, &s, mk_spec(&sid_w, &target_w)).await });
    loop {
        if let Ok(n) = events.recv().await {
            if n.method == N_APPROVAL_REQUEST {
                let ev: ApprovalRequestEvent = serde_json::from_value(n.params).unwrap();
                if ev.target.contains("f.txt") {
                    env.client
                        .approval_respond(ApprovalRespondParams {
                            request_id: ev.request_id,
                            decision: Decision::AllowAlways,
                            widen_to: Some(widen_dir.to_string_lossy().to_string()),
                        })
                        .await
                        .unwrap();
                    break;
                }
            }
        }
    }
    let outcome = f.await.unwrap();
    assert_eq!(outcome.decision, Decision::AllowAlways);
    assert!(outcome.acl_applied, "widen should apply an ACL on the folder");
    let always = sb.grants.always_grants();
    assert!(always.iter().any(|g| g.target.to_ascii_lowercase().ends_with("/widened/**")));
    let grants_file = env
        .data_dir
        .join("profiles")
        .join(format!("{}.grants.toml", env.sandbox_name));
    assert!(grants_file.is_file());
    let gid = always.last().unwrap().grant_id.clone();
    env.client.grant_revoke(&gid).await.unwrap();
    assert!(sb.grants.always_grants().is_empty());

    // DenySession adds to the negative cache (no second prompt).
    let target_d = env.workspace.join("deny-session.txt").to_string_lossy().to_string();
    let b = env.broker.clone();
    let s = sb.clone();
    let td = target_d.clone();
    let sid_d = sid.clone();
    let f = tokio::spawn(async move { approvals::request_approval(&b, &s, mk_spec(&sid_d, &td)).await });
    loop {
        if let Ok(n) = events.recv().await {
            if n.method == N_APPROVAL_REQUEST {
                let ev: ApprovalRequestEvent = serde_json::from_value(n.params).unwrap();
                if ev.target.contains("deny-session.txt") {
                    env.client
                        .approval_respond(ApprovalRespondParams {
                            request_id: ev.request_id,
                            decision: Decision::DenySession,
                            widen_to: None,
                        })
                        .await
                        .unwrap();
                    break;
                }
            }
        }
    }
    assert_eq!(f.await.unwrap().decision, Decision::DenySession);
    let key = paths::match_key(&target_d);
    assert!(sb.grants.is_negative("file", &key));
    let again = approvals::request_approval(&env.broker, &sb, mk_spec(&sid, &target_d)).await;
    assert_eq!(again.decision, Decision::Deny);
    assert!(again.by.is_empty());

    // Timeout denies with reason=timeout.
    let target_t = env.workspace.join("timeout.txt").to_string_lossy().to_string();
    let b = env.broker.clone();
    let s = sb.clone();
    let tt = target_t.clone();
    let sid_t = sid.clone();
    let f = tokio::spawn(async move { approvals::request_approval(&b, &s, mk_spec(&sid_t, &tt)).await });
    loop {
        if let Ok(n) = events.recv().await {
            if n.method == N_APPROVAL_REQUEST {
                let ev: ApprovalRequestEvent = serde_json::from_value(n.params).unwrap();
                if ev.target.contains("timeout.txt") {
                    break;
                }
            }
        }
    }
    let timed_out = tokio::time::timeout(Duration::from_secs(3), f).await.unwrap().unwrap();
    assert_eq!(timed_out.decision, Decision::Deny);
    assert_eq!(timed_out.reason, "timeout");
    assert_eq!(timed_out.by, "timeout");

    // Rate cap: 20 open requests, then one summary for the rest.
    let many_dir = env.workspace.join("many");
    std::fs::create_dir_all(&many_dir).unwrap();
    let mut tasks = Vec::new();
    for i in 0..21 {
        let b = env.broker.clone();
        let s = sb.clone();
        let sid_i = sid.clone();
        let target_i = many_dir.join(format!("file{i}.txt")).to_string_lossy().to_string();
        tasks.push(tokio::spawn(async move {
            approvals::request_approval(&b, &s, mk_spec(&sid_i, &target_i)).await
        }));
    }
    let mut requests = Vec::new();
    let mut summary: Option<ApprovalRequestEvent> = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while requests.len() < 20 || summary.is_none() {
        tokio::select! {
            ev = events.recv() => {
                if let Ok(n) = ev {
                    if n.method == N_APPROVAL_REQUEST {
                        let e: ApprovalRequestEvent = serde_json::from_value(n.params).unwrap();
                        if e.target.contains("many") {
                            if e.summary { summary = Some(e); } else { requests.push(e); }
                        }
                    }
                }
            }
            _ = tokio::time::sleep_until(deadline) => panic!("rate cap events missing: {} requests, summary={}", requests.len(), summary.is_some()),
        }
    }
    let summary = summary.unwrap();
    assert!(summary.count.unwrap_or(0) >= 1);
    env.client
        .approval_respond(ApprovalRespondParams {
            request_id: summary.request_id.clone(),
            decision: Decision::AllowSession,
            widen_to: None,
        })
        .await
        .unwrap();
    for r in &requests {
        env.client
            .approval_respond(ApprovalRespondParams {
                request_id: r.request_id.clone(),
                decision: Decision::AllowOnce,
                widen_to: None,
            })
            .await
            .unwrap();
    }
    for t in tasks {
        let o = tokio::time::timeout(Duration::from_secs(5), t).await.unwrap().unwrap();
        assert!(matches!(o.decision, Decision::AllowOnce | Decision::AllowSession));
    }
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hook_end_to_end_approval_and_deny_rule() {
    let env = Env::new("hook", &["approve"]).await;
    let exe_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("target")
        .join("debug");
    let hook_dll = exe_dir.join("lowbox_hook.dll");
    if !hook_dll.is_file() {
        eprintln!("skipping hook e2e: {} not built", hook_dll.display());
        env.shutdown().await;
        return;
    }
    let ws = env.workspace_s().replace('\\', "/");
    let policy = format!(
        r#"schema = 1
[sandbox]
name = "hookit"
tier = "appcontainer"
[filesystem]
read  = ["{ws}/**"]
write = ["{ws}/**", "${{SANDBOX_HOME}}/**"]
deny  = ["**/.env"]
on_denied = "prompt"
[network]
mode = "none"
[ui]
desktop = "inherit"
"#
    );
    let created = env
        .client
        .sandbox_create(SandboxCreateParams {
            profile: None,
            policy: Some(policy),
            workspace: Some(env.workspace_s()),
            name: None,
            host: None,
        })
        .await
        .unwrap();
    let secret = std::env::temp_dir().join(unique("lowbox-it-secret.txt"));
    std::fs::write(&secret, b"hook-secret-content").unwrap();
    let mut rx = env.client.subscribe();
    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: created.sandbox_id.clone(),
            argv: Some(vec![
                "cmd".into(),
                "/c".into(),
                format!("type {}", secret.display()),
            ]),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let (out, _err, exit) = collect_until_exit(
        &env.client,
        &mut rx,
        &started.exec_id,
        Some(Decision::AllowSession),
        |_| {},
    )
    .await;
    assert_eq!(
        exit.code,
        0,
        "out={:?} err={:?}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&_err)
    );
    assert!(String::from_utf8_lossy(&out).contains("hook-secret-content"));

    std::fs::write(env.workspace.join(".env"), b"SECRET=1").unwrap();
    let mut denied = Vec::new();
    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: created.sandbox_id.clone(),
            argv: Some(vec![
                "cmd".into(),
                "/c".into(),
                format!("type {}", env.workspace.join(".env").display()),
            ]),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let (out, _err, exit) = collect_until_exit(
        &env.client,
        &mut rx,
        &started.exec_id,
        Some(Decision::AllowSession),
        |d| denied.push(d),
    )
    .await;
    assert_ne!(exit.code, 0);
    assert!(!String::from_utf8_lossy(&out).contains("SECRET=1"));
    assert!(denied
        .iter()
        .any(|d| d.reason == "deny_rule" && d.target.ends_with(".env")));
    let _ = std::fs::remove_file(&secret);
    env.shutdown().await;
}

/// cmd reads the volume behind a path before `dir` and `del`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cmd_dir_and_del_work_without_reading_the_drive_root() {
    let env = Env::new("volume", &["approve"]).await;
    let hook_dll = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/lowbox_hook.dll");
    if !hook_dll.is_file() {
        eprintln!("skipping volume test: {} not built", hook_dll.display());
        env.shutdown().await;
        return;
    }
    let policy = env.inline_profile("").replace("mode = \"skip\"", "mode = \"hook\"");
    let created = env
        .client
        .sandbox_create(SandboxCreateParams {
            profile: None,
            policy: Some(policy),
            workspace: Some(env.workspace_s()),
            name: None,
            host: None,
        })
        .await
        .unwrap();
    std::fs::write(env.workspace.join("keep.txt"), b"k").unwrap();
    std::fs::write(env.workspace.join("gone.txt"), b"g").unwrap();
    let mut rx = env.client.subscribe();
    for (command, works) in [("del gone.txt & dir", true), (r"dir C:\", false)] {
        let started = env
            .client
            .exec_start(ExecStartParams {
                sandbox_id: created.sandbox_id.clone(),
                argv: Some(vec!["cmd".into(), "/c".into(), command.into()]),
                cwd: Some(env.workspace_s()),
                stdin: Some("null".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        let (out, err, exit) =
            collect_until_exit(&env.client, &mut rx, &started.exec_id, Some(Decision::Deny), |_| {}).await;
        let text = format!("{}{}", String::from_utf8_lossy(&out), String::from_utf8_lossy(&err));
        assert_eq!(exit.code == 0, works, "{command}: {text}");
        assert_eq!(text.contains("keep.txt"), works, "{command}: {text}");
        assert!(!text.contains("Windows"), "{command}: {text}");
    }
    assert!(!env.workspace.join("gone.txt").exists());

    // `mkdir -p` starts at the drive: it must hear that this exists, not wait
    // for someone to allow creating it.
    let mut requests = env.client.subscribe();
    let root = env.workspace_s()[..3].to_string();
    let (_, _, exit) =
        exec_simple(&env, &created.sandbox_id, vec!["cmd".into(), "/c".into(), "mkdir".into(), root]).await;
    assert_ne!(exit.code, 0);
    while let Ok(n) = requests.try_recv() {
        if n.method == N_APPROVAL_REQUEST {
            assert_ne!(n.params["access"], "write", "{}", n.params);
        }
    }
    env.shutdown().await;
}

// ---------------------------------------------------------------------------
// Additional end-to-end coverage: observer read-only, keep_home, desktop=none,
// network proxy (SOCKS5 / HTTP absolute-form / CONNECT), RPC approval
// list/respond/deny/widen, and registry hooks.
// ---------------------------------------------------------------------------

async fn exec_simple(env: &Env, sandbox_id: &str, argv: Vec<String>) -> (Vec<u8>, Vec<u8>, ExecExit) {
    let mut rx = env.client.subscribe();
    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sandbox_id.to_string(),
            argv: Some(argv),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    collect_until_exit(&env.client, &mut rx, &started.exec_id, None, |_| {}).await
}

/// A pending `exec.wait` must not hold back other requests on its connection:
/// the waited-on process may be blocked on this client's `approval.respond`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_wait_does_not_block_the_connection() {
    let env = Env::new("waitconc", &[]).await;
    let sb = env.create("").await.sandbox_id;
    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb.clone(),
            argv: Some(vec!["cmd".into(), "/c".into(), "findstr .*".into()]),
            stdin: Some("pipe".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let wait = env.client.exec_wait(&started.exec_id, None);
    let release = async {
        // `join!` polls `wait` first, so the server has read it before this.
        let list = env.client.sandbox_list().await.unwrap();
        assert!(list.sandboxes.iter().any(|s| s.sandbox_id == sb));
        env.client.exec_close_stdin(&started.exec_id).await.unwrap();
    };
    let joined = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        tokio::join!(wait, release)
    })
    .await
    .expect("requests behind exec.wait were not served");
    assert_eq!(joined.0.unwrap().reason, "exited");
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn observer_read_only() {
    let env = Env::new("observer", &[]).await;
    let created = env.create("").await;
    let sb = created.sandbox_id.clone();

    let mut obs = Client::connect(&env.pipe).await.unwrap();
    obs.hello("observer", lowbox_proto::PROTOCOL_VERSION, &["observe"])
        .await
        .unwrap();

    let list = obs.sandbox_list().await.unwrap();
    assert!(list.sandboxes.iter().any(|s| s.sandbox_id == sb));
    assert!(obs.grant_list(&sb).await.is_ok());

    let err = obs
        .exec_start(ExecStartParams {
            sandbox_id: sb.clone(),
            argv: Some(vec!["cmd".into(), "/c".into(), "echo no".into()]),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    match err {
        lowbox_client::ClientError::Rpc(e) => assert_eq!(e.code, lowbox_proto::rpc::err::UNAUTHORIZED),
        other => panic!("expected UNAUTHORIZED, got {other:?}"),
    }

    let err = obs
        .grant_add(GrantAddParams {
            sandbox_id: sb.clone(),
            kind: "file".into(),
            target: env.workspace_s().replace('\\', "/"),
            access: "read".into(),
            scope: "session".into(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        lowbox_client::ClientError::Rpc(e) if e.code == lowbox_proto::rpc::err::UNAUTHORIZED
    ));

    let err = obs
        .grant_revoke("g-any")
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        lowbox_client::ClientError::Rpc(e) if e.code == lowbox_proto::rpc::err::UNAUTHORIZED
    ));

    let err = obs
        .sandbox_destroy(SandboxDestroyParams {
            sandbox_id: sb.clone(),
            keep_home: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        lowbox_client::ClientError::Rpc(e) if e.code == lowbox_proto::rpc::err::UNAUTHORIZED
    ));

    // Owner still sees it.
    assert!(env.client.sandbox_list().await.unwrap().sandboxes.iter().any(|s| s.sandbox_id == sb));
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keep_home_exports_before_deleting_profile() {
    let env = Env::new("keephome", &[]).await;
    let created = env.create("").await;
    let sb = created.sandbox_id.clone();
    let mut rx = env.client.subscribe();
    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb.clone(),
            argv: Some(vec![
                "cmd".into(),
                "/c".into(),
                "echo kept-home-data > kept.txt".into(),
            ]),
            cwd: Some(created.home.clone()),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let (out, err, exit) =
        collect_until_exit(&env.client, &mut rx, &started.exec_id, None, |_| {}).await;
    assert_eq!(
        exit.code,
        0,
        "out={} err={}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&err)
    );

    let result = env
        .client
        .sandbox_destroy(SandboxDestroyParams {
            sandbox_id: sb.clone(),
            keep_home: true,
        })
        .await
        .unwrap();
    let kept = PathBuf::from(result["kept_home"].as_str().expect("kept_home path"));
    assert!(kept.exists());
    assert_eq!(kept, env.data_dir.join("kept_homes").join(&sb).join("AC"));
    let kept_file = kept.join("kept.txt");
    assert!(kept_file.is_file(), "missing {}", kept_file.display());
    let text = std::fs::read_to_string(&kept_file).unwrap();
    assert!(text.contains("kept-home-data"));
    // Original profile home is gone after cleanup.
    assert!(!Path::new(&created.home).exists());
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desktop_none_uses_separate_window_station() {
    let env = Env::new("desktopnone", &[]).await;
    let ws = env.workspace_s().replace('\\', "/");
    let policy = format!(
        r#"schema = 1
[sandbox]
name = "{}"
tier = "appcontainer"
[filesystem]
read  = ["{ws}/**"]
write = ["{ws}/**", "${{SANDBOX_HOME}}/**"]
[network]
mode = "none"
[ui]
desktop = "none"
[[inject]]
image = ["cmd.exe"]
mode = "skip"
"#,
        env.sandbox_name
    );
    let created = env
        .client
        .sandbox_create(SandboxCreateParams {
            profile: None,
            policy: Some(policy),
            workspace: Some(env.workspace_s()),
            name: None,
            host: None,
        })
        .await
        .unwrap();
    let sb = created.sandbox_id.clone();
    let sandbox = env.broker.sandbox(&sb).unwrap();
    assert!(
        sandbox.winsta.lock().unwrap().is_some(),
        "expected a dedicated window station for desktop=none"
    );
    assert!(sandbox
        .desktop_name
        .as_deref()
        .map(|n| n.contains('\\'))
        .unwrap_or(false));
    let (out, err, exit) = exec_simple(
        &env,
        &sb,
        vec!["cmd".into(), "/c".into(), "echo desktop-none-ok".into()],
    )
    .await;
    assert_eq!(
        exit.code,
        0,
        "out={} err={}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&err)
    );
    assert!(String::from_utf8_lossy(&out).contains("desktop-none-ok"));
    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn network_proxy_socks5_http_connect() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Local echo/HTTP origin.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = listener.local_addr().unwrap().port();
    let origin = tokio::spawn(async move {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = conn.read(&mut buf).await else { return };
                if n == 0 {
                    return;
                }
                if buf[..n].starts_with(b"GET ") {
                    let _ = conn
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                        .await;
                    let _ = conn.shutdown().await;
                } else {
                    let _ = conn.write_all(&buf[..n]).await;
                    let _ = conn.shutdown().await;
                }
            });
        }
    });

    let env = Env::new("proxy", &[]).await;
    let ws = env.workspace_s().replace('\\', "/");
    let policy = format!(
        r#"schema = 1
[sandbox]
name = "{}"
tier = "restricted"
[filesystem]
read  = ["{ws}/**"]
write = ["{ws}/**", "${{SANDBOX_HOME}}/**"]
[network]
mode = "filtered"
allow = ["127.0.0.1:{origin_port}"]
on_unknown = "deny"
[ui]
desktop = "inherit"
"#,
        env.sandbox_name
    );
    let created = env
        .client
        .sandbox_create(SandboxCreateParams {
            profile: None,
            policy: Some(policy),
            workspace: Some(env.workspace_s()),
            name: None,
            host: None,
        })
        .await
        .unwrap();
    let sb = created.sandbox_id.clone();
    let proxy_port = env
        .broker
        .sandbox(&sb)
        .unwrap()
        .proxy_port_opt()
        .expect("proxy port");

    // 1) Plain HTTP absolute-form.
    let mut client = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .unwrap();
    client
        .write_all(
            format!(
                "GET http://127.0.0.1:{origin_port}/hello HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    let resp = String::from_utf8_lossy(&resp);
    assert!(resp.contains("200 OK"), "proxy HTTP response: {resp}");
    assert!(resp.ends_with("ok"), "proxy HTTP body: {resp}");

    // 2) SOCKS5 handshake + tunneled echo.
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0u8; 2];
    s.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&origin_port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut sreply = [0u8; 10];
    s.read_exact(&mut sreply).await.unwrap();
    assert_eq!(&sreply[..2], &[5, 0], "socks reply {sreply:?}");
    s.write_all(b"echo-socks").await.unwrap();
    let mut echoed = [0u8; 10];
    s.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"echo-socks");

    // 3) HTTP CONNECT tunnel (the HTTPS path).
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .unwrap();
    c.write_all(
        format!(
            "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        c.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    let head_s = String::from_utf8_lossy(&head);
    assert!(head_s.contains("200"), "CONNECT response: {head_s}");
    c.write_all(b"tunnel-ping").await.unwrap();
    let mut tun = [0u8; 11];
    c.read_exact(&mut tun).await.unwrap();
    assert_eq!(&tun, b"tunnel-ping");

    env.shutdown().await;
    origin.abort();
}

// RPC-only approval flow: requests wait for approvers, late approvers receive
// pending requests on hello and via approval.list, and allow/deny/widen are all
// driven through approval.respond.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approval_rpc_late_approver_list_widen_and_deny() {
    fn mk_spec(sandbox_id: &str, target: &str) -> ApprovalSpec {
        ApprovalSpec {
            sandbox_id: sandbox_id.to_string(),
            exec_id: None,
            pid: 4321,
            image: "cargo.exe".into(),
            kind: "file".into(),
            target: target.to_string(),
            target_key: paths::match_key(target),
            access: "read".into(),
            need_write: false,
        }
    }

    async fn wait_event(
        rx: &mut broadcast::Receiver<Notification>,
        target: &str,
    ) -> ApprovalRequestEvent {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            tokio::select! {
                ev = rx.recv() => {
                    if let Ok(n) = ev {
                        if n.method == N_APPROVAL_REQUEST {
                            if let Ok(r) =
                                serde_json::from_value::<ApprovalRequestEvent>(n.params.clone())
                            {
                                if r.target.eq_ignore_ascii_case(target) {
                                    return r;
                                }
                            }
                        }
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    panic!("timed out waiting for approval request {target}")
                }
            }
        }
    }

    async fn wait_resolved(rx: &mut broadcast::Receiver<Notification>, request_id: &str) -> ApprovalResolvedEvent {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            tokio::select! {
                ev = rx.recv() => {
                    if let Ok(n) = ev {
                        if n.method == N_APPROVAL_RESOLVED {
                            if let Ok(r) =
                                serde_json::from_value::<ApprovalResolvedEvent>(n.params.clone())
                            {
                                if r.request_id == request_id {
                                    return r;
                                }
                            }
                        }
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    panic!("timed out waiting for approval.resolved {request_id}")
                }
            }
        }
    }

    async fn wait_pending(broker: &Arc<Broker>) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if !broker.approvals.lock().unwrap().pending.is_empty() {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "approval request never became pending"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    let env = Env::new("approvalrpc", &[]).await;
    let created = env.create("approval_timeout_ms = 5000").await;
    let sid = created.sandbox_id.clone();
    let sb = env.broker.sandbox(&sid).unwrap();

    // 1) Request starts with no approver connected; a late approver receives
    // it on hello and via approval.list, then allows it.
    let target = env.workspace.join("rpc-pending.txt").to_string_lossy().to_string();
    let b = env.broker.clone();
    let s = sb.clone();
    let t = target.clone();
    let sid1 = sid.clone();
    let task = tokio::spawn(async move {
        approvals::request_approval(&b, &s, mk_spec(&sid1, &t)).await
    });
    wait_pending(&env.broker).await;

    let mut approver = Client::connect(&env.pipe).await.unwrap();
    let mut arx = approver.subscribe();
    approver
        .hello("late-approver", lowbox_proto::PROTOCOL_VERSION, &["approve", "observe"])
        .await
        .unwrap();
    let ev = wait_event(&mut arx, &target).await;
    assert_eq!(ev.sandbox_id, sid);
    let listed = approver.approval_list(Some(sid.clone())).await.unwrap();
    assert!(
        listed.requests.iter().any(|r| r.request_id == ev.request_id),
        "approval.list did not include pending request: {:?}",
        listed.requests
    );
    let other = approver
        .approval_list(Some("sb_missing".into()))
        .await
        .unwrap();
    assert!(other.requests.is_empty());
    approver
        .approval_respond(ApprovalRespondParams {
            request_id: ev.request_id.clone(),
            decision: Decision::AllowOnce,
            widen_to: None,
        })
        .await
        .unwrap();
    let resolved = wait_resolved(&mut arx, &ev.request_id).await;
    assert_eq!(resolved.decision, "allow_once");
    let outcome = task.await.unwrap();
    assert_eq!(outcome.decision, Decision::AllowOnce);
    assert_eq!(outcome.by, "late-approver");

    // 2) An observer without approve rights cannot list or answer; the
    // approver denies the request through RPC.
    let target2 = env.workspace.join("rpc-deny.txt").to_string_lossy().to_string();
    let b = env.broker.clone();
    let s = sb.clone();
    let t = target2.clone();
    let sid2 = sid.clone();
    let task2 = tokio::spawn(async move {
        approvals::request_approval(&b, &s, mk_spec(&sid2, &t)).await
    });
    let ev2 = wait_event(&mut arx, &target2).await;
    let mut observer = Client::connect(&env.pipe).await.unwrap();
    observer
        .hello("observer-only", lowbox_proto::PROTOCOL_VERSION, &["observe"])
        .await
        .unwrap();
    let err = observer
        .approval_respond(ApprovalRespondParams {
            request_id: ev2.request_id.clone(),
            decision: Decision::AllowOnce,
            widen_to: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        lowbox_client::ClientError::Rpc(e) if e.code == lowbox_proto::rpc::err::UNAUTHORIZED
    ));
    let err = observer.approval_list(None).await.unwrap_err();
    assert!(matches!(
        err,
        lowbox_client::ClientError::Rpc(e) if e.code == lowbox_proto::rpc::err::UNAUTHORIZED
    ));
    approver
        .approval_respond(ApprovalRespondParams {
            request_id: ev2.request_id.clone(),
            decision: Decision::Deny,
            widen_to: None,
        })
        .await
        .unwrap();
    let outcome2 = task2.await.unwrap();
    assert_eq!(outcome2.decision, Decision::Deny);
    assert_eq!(outcome2.reason, "declined");

    // 3) allow_always + widen_to through RPC grants the parent folder tree.
    let widen_dir = env.workspace.join("rpc-widened");
    std::fs::create_dir_all(widen_dir.join("sub")).unwrap();
    let widen_file = widen_dir.join("sub").join("f.txt");
    std::fs::write(&widen_file, b"x").unwrap();
    let target3 = widen_file.to_string_lossy().to_string();
    let b = env.broker.clone();
    let s = sb.clone();
    let t = target3.clone();
    let sid3 = sid.clone();
    let task3 = tokio::spawn(async move {
        approvals::request_approval(&b, &s, mk_spec(&sid3, &t)).await
    });
    let ev3 = wait_event(&mut arx, &target3).await;
    approver
        .approval_respond(ApprovalRespondParams {
            request_id: ev3.request_id,
            decision: Decision::AllowAlways,
            widen_to: Some(widen_dir.to_string_lossy().to_string()),
        })
        .await
        .unwrap();
    let outcome3 = task3.await.unwrap();
    assert_eq!(outcome3.decision, Decision::AllowAlways);
    assert!(outcome3.acl_applied, "widen should apply an ACL on the folder");
    let always = sb.grants.always_grants();
    assert!(
        always.iter().any(|g| {
            g.kind == "file" && g.target.to_ascii_lowercase().ends_with("/rpc-widened/**")
        }),
        "expected widened parent grant, got {:?}",
        always
    );

    env.shutdown().await;
}

fn reg_query_contains(key: &str, value: &str, needle: &str) -> bool {
    let out = std::process::Command::new("reg.exe")
        .args(["query", key, "/v", value])
        .output();
    match out {
        Ok(o) => o.status.success() && String::from_utf8_lossy(&o.stdout).contains(needle),
        Err(_) => false,
    }
}

fn reg_delete_key(key: &str) {
    let _ = std::process::Command::new("reg.exe")
        .args(["delete", key, "/f"])
        .output();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registry_hooks_approval_standing_and_deny() {
    let env = Env::new("registry", &["approve"]).await;
    let exe_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("target")
        .join("debug");
    let hook_dll = exe_dir.join("lowbox_hook.dll");
    if !hook_dll.is_file() {
        eprintln!("skipping registry e2e: hook dll not built");
        env.shutdown().await;
        return;
    }
    let ws = env.workspace_s().replace('\\', "/");
    let base = format!(
        r#"schema = 1
approval_timeout_ms = 1500
[sandbox]
name = "{}"
tier = "appcontainer"
[filesystem]
read  = ["{ws}/**"]
write = ["{ws}/**", "${{SANDBOX_HOME}}/**"]
on_denied = "prompt"
[network]
mode = "none"
[ui]
desktop = "inherit"
"#,
        env.sandbox_name
    );
    let suffix = format!("{}_{}", std::process::id(), SEQ.fetch_add(1, Ordering::SeqCst));
    let approval_key = format!("Software\\LowboxIt\\Approval{suffix}");
    let standing_key = format!("Software\\LowboxIt\\Standing{suffix}");
    let deny_key = format!("Software\\LowboxIt\\Deny{suffix}");
    let approval_full = format!("HKCU\\{approval_key}");
    let standing_full = format!("HKCU\\{standing_key}");
    let deny_full = format!("HKCU\\{deny_key}");

    // 1) Approval path: prompt approved as AllowSession, broker duplicates handle.
    let policy = format!("{base}[registry]\non_denied = \"prompt\"\n");
    let created = env
        .client
        .sandbox_create(SandboxCreateParams {
            profile: None,
            policy: Some(policy),
            workspace: Some(env.workspace_s()),
            name: None,
            host: None,
        })
        .await
        .unwrap();
    let sb = created.sandbox_id.clone();
    let mut rx = env.client.subscribe();
    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb.clone(),
            argv: Some(vec![
                "reg.exe".into(),
                "add".into(),
                approval_full.clone(),
                "/v".into(),
                "Val".into(),
                "/d".into(),
                "Data".into(),
                "/f".into(),
            ]),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut denied_events = Vec::new();
    let (out, err, exit) = collect_until_exit(
        &env.client,
        &mut rx,
        &started.exec_id,
        Some(Decision::AllowAlways),
        |d| denied_events.push(d),
    )
    .await;
    assert_eq!(
        exit.code,
        0,
        "reg add failed out={} err={} denied={denied_events:?}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&err)
    );
    assert!(
        reg_query_contains(&approval_full, "Val", "Data"),
        "real HKCU key was not created at {approval_full}"
    );
    let grants = env.client.grant_list(&sb).await.unwrap();
    assert!(
        grants.always.iter().any(|g| g.kind == "registry"),
        "expected an always registry grant, got {:?}",
        grants.always
    );
    // The persisted always grant covers a second run without any approver.
    let started_again = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb.clone(),
            argv: Some(vec![
                "reg.exe".into(),
                "add".into(),
                approval_full.clone(),
                "/v".into(),
                "Val".into(),
                "/d".into(),
                "Data2".into(),
                "/f".into(),
            ]),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let (out_again, err_again, exit_again) = collect_until_exit(
        &env.client,
        &mut rx,
        &started_again.exec_id,
        None,
        |_| {},
    )
    .await;
    assert_eq!(
        exit_again.code,
        0,
        "second reg add (always grant) failed out={} err={}",
        String::from_utf8_lossy(&out_again),
        String::from_utf8_lossy(&err_again)
    );
    assert!(reg_query_contains(&approval_full, "Val", "Data2"));
    // Read back inside the sandbox (hook read path / always grant).
    let started_query = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb.clone(),
            argv: Some(vec![
                "reg.exe".into(),
                "query".into(),
                approval_full.clone(),
                "/v".into(),
                "Val".into(),
            ]),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let (out_q, err_q, exit_q) =
        collect_until_exit(&env.client, &mut rx, &started_query.exec_id, None, |_| {}).await;
    assert_eq!(
        exit_q.code,
        0,
        "in-sandbox reg query failed out={} err={}",
        String::from_utf8_lossy(&out_q),
        String::from_utf8_lossy(&err_q)
    );
    assert!(String::from_utf8_lossy(&out_q).contains("Data2"));

    // Explicit session registry grant added via RPC.
    let session_full = format!("HKCU\\Software\\LowboxIt\\Session{suffix}");
    env.client
        .grant_add(GrantAddParams {
            sandbox_id: sb.clone(),
            kind: "registry".into(),
            target: session_full.clone(),
            access: "write".into(),
            scope: "session".into(),
        })
        .await
        .unwrap();
    let started_session = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb.clone(),
            argv: Some(vec![
                "reg.exe".into(),
                "add".into(),
                session_full.clone(),
                "/v".into(),
                "Val".into(),
                "/d".into(),
                "Session".into(),
                "/f".into(),
            ]),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let (out_s, err_s, exit_s) = collect_until_exit(
        &env.client,
        &mut rx,
        &started_session.exec_id,
        None,
        |_| {},
    )
    .await;
    assert_eq!(
        exit_s.code,
        0,
        "session-grant reg add failed out={} err={}",
        String::from_utf8_lossy(&out_s),
        String::from_utf8_lossy(&err_s)
    );
    assert!(reg_query_contains(&session_full, "Val", "Session"));
    reg_delete_key(&session_full);
    reg_delete_key(&approval_full);
    let _ = env
        .client
        .sandbox_destroy(SandboxDestroyParams {
            sandbox_id: sb,
            keep_home: false,
        })
        .await;

    // 2) Standing write + deny rule: no approval needed for standing key;
    //    deny wins and emits access.denied.
    let policy2 = format!(
        "{base}[registry]\nwrite = ['HKCU\\{standing_key}']\ndeny = ['HKCU\\{deny_key}']\non_denied = \"deny\"\n"
    );
    let created2 = env
        .client
        .sandbox_create(SandboxCreateParams {
            profile: None,
            policy: Some(policy2),
            workspace: Some(env.workspace_s()),
            name: None,
            host: None,
        })
        .await
        .unwrap();
    let sb2 = created2.sandbox_id.clone();
    let mut rx2 = env.client.subscribe();
    let started2 = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb2.clone(),
            argv: Some(vec![
                "reg.exe".into(),
                "add".into(),
                standing_full.clone(),
                "/v".into(),
                "Val".into(),
                "/d".into(),
                "Standing".into(),
                "/f".into(),
            ]),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut denied2 = Vec::new();
    let (out2, err2, exit2) = collect_until_exit(
        &env.client,
        &mut rx2,
        &started2.exec_id,
        None,
        |d| denied2.push(d),
    )
    .await;
    assert_eq!(
        exit2.code,
        0,
        "standing reg add failed out={} err={} denied={denied2:?}",
        String::from_utf8_lossy(&out2),
        String::from_utf8_lossy(&err2)
    );
    assert!(reg_query_contains(&standing_full, "Val", "Standing"));
    reg_delete_key(&standing_full);

    let started3 = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb2.clone(),
            argv: Some(vec![
                "reg.exe".into(),
                "add".into(),
                deny_full.clone(),
                "/v".into(),
                "Val".into(),
                "/d".into(),
                "Denied".into(),
                "/f".into(),
            ]),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut denied3 = Vec::new();
    let (_out3, _err3, exit3) = collect_until_exit(
        &env.client,
        &mut rx2,
        &started3.exec_id,
        None,
        |d| denied3.push(d),
    )
    .await;
    assert_ne!(exit3.code, 0, "deny rule should block reg add");
    assert!(
        denied3.iter().any(|d| d.kind == "registry" && d.reason == "deny_rule"),
        "expected registry deny_rule event, got {denied3:?}"
    );
    assert!(!reg_query_contains(&deny_full, "Val", "Denied"));
    env.shutdown().await;
}

// ---------------------------------------------------------------------------
// Session host relays (MXC / Windows Sandbox)

const FAKE_HOST_TOOL_SRC: &str = r###"
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn json_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

fn arg_after(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn nanos() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--operation") {
        mxc(&args);
    } else if matches!(args.first().map(String::as_str), Some("run") | Some("rm")) {
        docker(&args);
    } else {
        wsb(&args);
    }
}

fn docker(args: &[String]) {
    match args.first().map(String::as_str).unwrap_or("") {
        "rm" => {}
        "run" => {
            let mut relay: Option<PathBuf> = None;
            let mut install: Option<PathBuf> = None;
            let mut i = 0;
            while i < args.len() {
                if args[i] == "--mount" && i + 1 < args.len() {
                    let spec = &args[i + 1];
                    let mut source: Option<String> = None;
                    let mut target: Option<String> = None;
                    for part in spec.split(',') {
                        if let Some(v) = part.strip_prefix("source=") {
                            source = Some(v.to_string());
                        } else if let Some(v) = part.strip_prefix("target=") {
                            target = Some(v.to_string());
                        }
                    }
                    if let (Some(src), Some(tgt)) = (source, target) {
                        let t = tgt.trim_end_matches('\\').to_ascii_lowercase();
                        if t == "c:\\lowboxrelay" {
                            relay = Some(PathBuf::from(src));
                        } else if t == "c:\\lowboxinstall0" {
                            install = Some(PathBuf::from(src));
                        }
                    }
                    i += 2;
                    continue;
                }
                i += 1;
            }
            let relay = relay.expect("fake docker: relay mount");
            let install = install.expect("fake docker: install mount");
            let data = relay.join("inner-data");
            let _ = fs::create_dir_all(&data);
            let kept = relay.join("kept");
            let _ = fs::create_dir_all(&kept);
            let st = Command::new(install.join("lowboxd.exe"))
                .env("LOWBOX_KEPT_HOMES_DIR", &kept)
                .env("LOWBOX_HOST_FORCE_ROOTS", "1")
                .arg("--inner")
                .arg("--data-dir")
                .arg(&data)
                .arg("--hook-dll")
                .arg(install.join("lowbox_hook.dll"))
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .status()
                .unwrap();
            std::process::exit(st.code().unwrap_or(1));
        }
        other => {
            eprintln!("fake docker: unknown subcommand {other}");
            std::process::exit(2);
        }
    }
}

fn mxc(args: &[String]) {
    let op = arg_after(args, "--operation").unwrap_or_default();
    let cfg = arg_after(args, "--config").unwrap_or_default();
    if let Some(log) = env::var_os("LOWBOX_FAKE_MXC_LOG") {
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(log) {
            let _ = writeln!(f, "{op}");
        }
    }
    match op.as_str() {
        "provision" => {
            let parent = Path::new(&cfg).parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
            let ephem = parent.join("ephemeral");
            fs::create_dir_all(&ephem).unwrap();
            let id = format!("iso:fake-{}-{}", std::process::id(), nanos());
            println!(
                "{{\"result\":{{\"sandboxId\":\"{}\",\"metadata\":{{\"agentUserName\":\"lowbox-fake\",\"agentUserSid\":\"S-1-5-21-1-2-3-9999\",\"ephemeralWorkspacePath\":\"{}\"}}}}}}",
                id,
                json_escape(&ephem.to_string_lossy())
            );
        }
        "start" | "stop" | "deprovision" => {
            println!("{{\"result\":{{}}}}");
        }
        "exec" => {
            let text = fs::read_to_string(&cfg).unwrap();
            let Some(line) = json_string(&text, "commandLine") else {
                eprintln!("fake mxc exec: missing process.commandLine");
                std::process::exit(2);
            };
            // Like the real executor, so the caller's quoting is exercised.
            let st = Command::new("cmd.exe")
                .raw_arg("/c")
                .raw_arg(&line)
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .status()
                .unwrap();
            std::process::exit(st.code().unwrap_or(1));
        }
        other => {
            eprintln!("fake mxc: unknown operation {other}");
            std::process::exit(2);
        }
    }
}

fn json_string(text: &str, key: &str) -> Option<String> {
    let rest = text.split_once(&format!("\"{key}\":"))?.1.trim_start();
    let mut chars = rest.strip_prefix('"')?.chars();
    let mut out = String::new();
    loop {
        match chars.next()? {
            '"' => return Some(out),
            '\\' => out.push(chars.next()?),
            c => out.push(c),
        }
    }
}

fn extract_tag(s: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let i = s.find(&open)? + open.len();
    let j = s[i..].find(&close)?;
    Some(s[i..i + j].to_string())
}

fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn parse_mappings(xml: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find("<MappedFolder>") {
        rest = &rest[i + "<MappedFolder>".len()..];
        let Some(j) = rest.find("</MappedFolder>") else { break };
        let block = &rest[..j];
        rest = &rest[j + "</MappedFolder>".len()..];
        if let (Some(h), Some(g)) = (extract_tag(block, "HostFolder"), extract_tag(block, "SandboxFolder")) {
            out.push((xml_unescape(&h), xml_unescape(&g)));
        }
    }
    out
}

fn wsb(args: &[String]) {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let state_dir = env::var_os("LOWBOX_FAKE_WSB_STATE")
        .map(PathBuf::from)
        .unwrap_or_else(|| env::temp_dir().join("lowbox-fake-wsb-state"));
    let _ = fs::create_dir_all(&state_dir);
    match sub {
        "start" => {
            let xml = arg_after(args, "--config").unwrap_or_default();
            let mappings = parse_mappings(&xml);
            let id = format!("fake-{:x}-{}", std::process::id(), nanos());
            let mut text = String::new();
            for (h, g) in &mappings {
                text.push_str(&format!("{h}\t{g}\n"));
            }
            fs::write(state_dir.join(format!("{id}.state")), text).unwrap();
            println!("{{\"Id\":\"{id}\"}}");
        }
        "list" => {
            println!("{{\"WindowsSandboxEnvironments\":[]}}");
        }
        "stop" => {
            if let Some(id) = arg_after(args, "--id") {
                let _ = fs::remove_file(state_dir.join(format!("{id}.state")));
            }
            println!("{{}}");
        }
        "exec" => {
            let id = arg_after(args, "--id").unwrap_or_default();
            let cmd = arg_after(args, "-c").unwrap_or_default();
            if cmd.trim() == "cmd /c exit 0" {
                println!("{{\"ExitCode\": 0}}");
                return;
            }
            if cmd.contains("launch.cmd") {
                let state = fs::read_to_string(state_dir.join(format!("{id}.state"))).unwrap_or_default();
                let mut relay: Option<PathBuf> = None;
                let mut install: Option<PathBuf> = None;
                for line in state.lines() {
                    let Some((host, guest)) = line.split_once('\t') else { continue };
                    let g = guest.trim_end_matches('\\').to_ascii_lowercase();
                    if g == "c:\\lowboxrelay" {
                        relay = Some(PathBuf::from(host));
                    } else if g == "c:\\lowboxinstall0" {
                        install = Some(PathBuf::from(host));
                    }
                }
                let relay = relay.expect("fake wsb: relay mapping");
                let install = install.expect("fake wsb: install mapping");
                let exe = install.join("lowboxd.exe");
                let hook = install.join("lowbox_hook.dll");
                let data = relay.join("inner-data");
                let _ = fs::create_dir_all(&data);
                let kept = relay.join("kept");
                let _ = fs::create_dir_all(&kept);
                let st = Command::new(&exe)
                    .env("LOWBOX_KEPT_HOMES_DIR", &kept)
                    .arg("--inner")
                    .arg("--relay-dir")
                    .arg(&relay)
                    .arg("--data-dir")
                    .arg(&data)
                    .arg("--hook-dll")
                    .arg(&hook)
                    .stdin(Stdio::inherit())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit())
                    .status()
                    .unwrap();
                std::process::exit(st.code().unwrap_or(1));
            }
            println!("{{\"ExitCode\": 1}}");
        }
        other => {
            eprintln!("fake wsb: unknown subcommand {other}");
            std::process::exit(2);
        }
    }
}
"###;

fn fake_host_tool() -> PathBuf {
    use std::sync::OnceLock;
    static TOOL: OnceLock<PathBuf> = OnceLock::new();
    TOOL.get_or_init(|| {
        let dir = std::env::temp_dir().join("lowbox-fake-host-tool");
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("fake-host-tool.exe");
        let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
        let mut child = std::process::Command::new(rustc)
            .args(["--edition=2021", "-O", "-o"])
            .arg(&exe)
            .arg("-")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn rustc for fake host tool");
        {
            use std::io::Write as _;
            child
                .stdin
                .take()
                .unwrap()
                .write_all(FAKE_HOST_TOOL_SRC.as_bytes())
                .unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "fake host tool compile failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        exe
    })
    .clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn windows_sandbox_host_relay_exec_grants_and_approval() {
    let tool = fake_host_tool();
    let state_dir = std::env::temp_dir().join(unique("lowbox-fake-wsb-state"));
    let _ = std::fs::remove_dir_all(&state_dir);
    std::fs::create_dir_all(&state_dir).unwrap();
    std::env::set_var("LOWBOX_WSB", &tool);
    std::env::set_var("LOWBOX_FAKE_WSB_STATE", &state_dir);
    std::env::set_var("LOWBOX_HOST_OP_TIMEOUT_MS", "20000");
    std::env::set_var("LOWBOX_HOST_BOOT_TIMEOUT_MS", "20000");

    let env = Env::new("wsbhost", &["approve"]).await;
    // Let the inner AppContainer load the staged hook DLL from the data dir.
    let grant = std::process::Command::new("icacls")
        .arg(&env.data_dir)
        .args(["/grant", "*S-1-15-2-1:(OI)(CI)RX"])
        .output()
        .unwrap();
    assert!(
        grant.status.success(),
        "icacls data dir failed: {}",
        String::from_utf8_lossy(&grant.stderr)
    );

    let ws = env.workspace_s().replace('\\', "/");
    let name = &env.sandbox_name;
    let policy = format!(
        r#"schema = 1
[host]
kind = "windows-sandbox"
[sandbox]
name = "{name}"
tier = "appcontainer"
[filesystem]
read  = ["{ws}/**"]
write = ["{ws}/**", "${{SANDBOX_HOME}}/**"]
on_denied = "prompt"
[registry]
on_denied = "deny"
[network]
mode = "none"
[ui]
desktop = "private"
"#
    );
    let created = env
        .client
        .sandbox_create(SandboxCreateParams {
            profile: None,
            policy: Some(policy.clone()),
            workspace: Some(env.workspace_s()),
            name: None,
            host: None,
        })
        .await
        .unwrap();
    let sb = created.sandbox_id.clone();
    assert!(sb.starts_with("wsb_sb_"), "outer id should be host-prefixed: {sb}");
    assert!(created.container_sid.starts_with("S-1-15-2-"));
    let listed = env.client.sandbox_list().await.unwrap();
    assert_eq!(listed.sandboxes.len(), 1);
    assert_eq!(listed.sandboxes[0].host, "windows-sandbox");
    assert_eq!(listed.sandboxes[0].workspace, env.workspace_s());

    let mut rx = env.client.subscribe();
    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb.clone(),
            argv: Some(vec![
                "cmd.exe".into(),
                "/c".into(),
                "echo wsb-fake-ok & echo file-data> remote.txt".into(),
            ]),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(started.exec_id.starts_with("wsb_ex_"));
    let (out, err, exit) = collect_until_exit(
        &env.client,
        &mut rx,
        &started.exec_id,
        Some(Decision::AllowOnce),
        |_| {},
    )
    .await;
    assert_eq!(
        exit.code,
        0,
        "out={} err={}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&err)
    );
    assert!(String::from_utf8_lossy(&out).contains("wsb-fake-ok"));
    let remote_txt = env.workspace.join("remote.txt");
    assert_eq!(
        std::fs::read_to_string(&remote_txt).unwrap().trim(),
        "file-data"
    );
    let waited = env
        .client
        .exec_wait(&started.exec_id, Some(2000))
        .await
        .unwrap();
    assert_eq!(waited.exec_id, started.exec_id);
    assert_eq!(waited.code, 0);

    // Grant RPC relay.
    let target = remote_txt.to_string_lossy().replace('\\', "/");
    let g = env
        .client
        .grant_add(GrantAddParams {
            sandbox_id: sb.clone(),
            kind: "file".into(),
            target: target.clone(),
            access: "read".into(),
            scope: "session".into(),
        })
        .await
        .unwrap();
    assert!(g.grant_id.starts_with("wsb_gr_"), "grant id {}", g.grant_id);
    let gl = env.client.grant_list(&sb).await.unwrap();
    assert!(gl.session.iter().any(|x| x.grant_id == g.grant_id));
    env.client.grant_revoke(&g.grant_id).await.unwrap();
    let gl = env.client.grant_list(&sb).await.unwrap();
    assert!(!gl.session.iter().any(|x| x.grant_id == g.grant_id));

    // Only one Windows Sandbox instance at a time.
    let err = env
        .client
        .sandbox_create(SandboxCreateParams {
            profile: None,
            policy: Some(policy.clone()),
            workspace: Some(env.workspace_s()),
            name: None,
            host: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(&err, lowbox_client::ClientError::Rpc(e) if e.code == lowbox_proto::rpc::err::CONFLICT),
        "expected CONFLICT for second WSB, got {err:?}"
    );

    // Approval relay through the inner hook.
    let secret = std::env::temp_dir().join(unique("lowbox-it-wsb-secret"));
    std::fs::write(&secret, b"remote-approval-secret").unwrap();
    let secret_s = secret.to_string_lossy().to_string();
    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb.clone(),
            argv: Some(vec![
                "cmd.exe".into(),
                "/c".into(),
                format!("type {secret_s}"),
            ]),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let (out, err, exit) = collect_until_exit(
        &env.client,
        &mut rx,
        &started.exec_id,
        Some(Decision::AllowOnce),
        |_| {},
    )
    .await;
    assert_eq!(
        exit.code,
        0,
        "approved read failed out={} err={}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&err)
    );
    assert!(
        String::from_utf8_lossy(&out).contains("remote-approval-secret"),
        "approved read output {:?}",
        String::from_utf8_lossy(&out)
    );
    let _ = std::fs::remove_file(&secret);

    // Write inside the sandbox home, then keep_home must export it back to
    // the outer data directory even though the host VM is torn down.
    let keep_path = PathBuf::from(&created.home)
        .join("localappdata")
        .join("keep.txt");
    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb.clone(),
            argv: Some(vec![
                "cmd.exe".into(),
                "/c".into(),
                format!("echo keep-data> {}", keep_path.display()),
            ]),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let (_out, _err, exit) = collect_until_exit(
        &env.client,
        &mut rx,
        &started.exec_id,
        Some(Decision::AllowOnce),
        |_| {},
    )
    .await;
    assert_eq!(exit.code, 0, "writing sandbox home failed");

    let destroyed = env
        .client
        .sandbox_destroy(SandboxDestroyParams {
            sandbox_id: sb.clone(),
            keep_home: true,
        })
        .await
        .unwrap();
    assert_eq!(destroyed["ok"], true);
    let kept = destroyed
        .get("kept_home")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("missing kept_home in {destroyed}"));
    let kept_file = PathBuf::from(kept).join("localappdata").join("keep.txt");
    assert!(
        kept_file.is_file(),
        "kept home file missing: {} (kept={kept})",
        kept_file.display()
    );
    assert!(std::fs::read_to_string(&kept_file)
        .unwrap()
        .contains("keep-data"));
    let leftovers: Vec<_> = std::fs::read_dir(&state_dir).unwrap().collect();
    assert!(leftovers.is_empty(), "fake wsb state not cleaned: {leftovers:?}");
    assert!(env.client.sandbox_list().await.unwrap().sandboxes.is_empty());

    env.shutdown().await;
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn windows_container_host_relay_exec_grants_and_approval() {
    let tool = fake_host_tool();
    std::env::set_var("LOWBOX_DOCKER", &tool);
    std::env::set_var("LOWBOX_HOST_OP_TIMEOUT_MS", "20000");
    std::env::set_var("LOWBOX_HOST_BOOT_TIMEOUT_MS", "20000");

    let env = Env::new("ctrhost", &["approve"]).await;
    let grant = std::process::Command::new("icacls")
        .arg(&env.data_dir)
        .args(["/grant", "*S-1-15-2-1:(OI)(CI)RX"])
        .output()
        .unwrap();
    assert!(
        grant.status.success(),
        "icacls data dir failed: {}",
        String::from_utf8_lossy(&grant.stderr)
    );

    let ws = env.workspace_s().replace('\\', "/");
    let name = &env.sandbox_name;
    let policy = format!(
        r#"schema = 1
[host]
kind = "windows-container"
isolation = "hyperv"
[sandbox]
name = "{name}"
tier = "appcontainer"
[filesystem]
read  = ["{ws}/**"]
write = ["{ws}/**", "${{SANDBOX_HOME}}/**"]
on_denied = "prompt"
[registry]
on_denied = "deny"
[network]
mode = "none"
[ui]
desktop = "private"
"#
    );
    let created = env
        .client
        .sandbox_create(SandboxCreateParams {
            profile: None,
            policy: Some(policy.clone()),
            workspace: Some(env.workspace_s()),
            name: None,
            host: None,
        })
        .await
        .unwrap();
    let sb = created.sandbox_id.clone();
    assert!(sb.starts_with("ctr_sb_"), "outer id should be host-prefixed: {sb}");
    assert!(created.container_sid.starts_with("S-1-15-2-"));
    let listed = env.client.sandbox_list().await.unwrap();
    assert_eq!(listed.sandboxes.len(), 1);
    assert_eq!(listed.sandboxes[0].host, "windows-container");
    assert_eq!(listed.sandboxes[0].workspace, env.workspace_s());

    let mut rx = env.client.subscribe();
    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb.clone(),
            argv: Some(vec![
                "cmd.exe".into(),
                "/c".into(),
                "echo ctr-fake-ok & echo file-data> remote.txt".into(),
            ]),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(started.exec_id.starts_with("ctr_ex_"));
    let (out, err, exit) = collect_until_exit(
        &env.client,
        &mut rx,
        &started.exec_id,
        Some(Decision::AllowOnce),
        |_| {},
    )
    .await;
    assert_eq!(
        exit.code,
        0,
        "out={} err={}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&err)
    );
    assert!(String::from_utf8_lossy(&out).contains("ctr-fake-ok"));
    let remote_txt = env.workspace.join("remote.txt");
    assert_eq!(
        std::fs::read_to_string(&remote_txt).unwrap().trim(),
        "file-data"
    );
    let waited = env
        .client
        .exec_wait(&started.exec_id, Some(2000))
        .await
        .unwrap();
    assert_eq!(waited.exec_id, started.exec_id);
    assert_eq!(waited.code, 0);

    let target = remote_txt.to_string_lossy().replace('\\', "/");
    let g = env
        .client
        .grant_add(GrantAddParams {
            sandbox_id: sb.clone(),
            kind: "file".into(),
            target: target.clone(),
            access: "read".into(),
            scope: "session".into(),
        })
        .await
        .unwrap();
    assert!(g.grant_id.starts_with("ctr_gr_"), "grant id {}", g.grant_id);
    let gl = env.client.grant_list(&sb).await.unwrap();
    assert!(gl.session.iter().any(|x| x.grant_id == g.grant_id));
    env.client.grant_revoke(&g.grant_id).await.unwrap();
    let gl = env.client.grant_list(&sb).await.unwrap();
    assert!(!gl.session.iter().any(|x| x.grant_id == g.grant_id));

    // Approval relay through the inner hook for a file outside the workspace.
    let secret = std::env::temp_dir().join(unique("lowbox-it-ctr-secret"));
    std::fs::write(&secret, b"container-approval-secret").unwrap();
    let secret_s = secret.to_string_lossy().to_string();
    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb.clone(),
            argv: Some(vec![
                "cmd.exe".into(),
                "/c".into(),
                format!("type {secret_s}"),
            ]),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let (out, err, exit) = collect_until_exit(
        &env.client,
        &mut rx,
        &started.exec_id,
        Some(Decision::AllowOnce),
        |_| {},
    )
    .await;
    assert_eq!(
        exit.code,
        0,
        "approved read failed out={} err={}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&err)
    );
    assert!(
        String::from_utf8_lossy(&out).contains("container-approval-secret"),
        "approved read output {:?}",
        String::from_utf8_lossy(&out)
    );
    let _ = std::fs::remove_file(&secret);

    let keep_path = PathBuf::from(&created.home)
        .join("localappdata")
        .join("keep.txt");
    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb.clone(),
            argv: Some(vec![
                "cmd.exe".into(),
                "/c".into(),
                format!("echo keep-data> {}", keep_path.display()),
            ]),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let (_out, _err, exit) = collect_until_exit(
        &env.client,
        &mut rx,
        &started.exec_id,
        Some(Decision::AllowOnce),
        |_| {},
    )
    .await;
    assert_eq!(exit.code, 0, "writing sandbox home failed");

    let destroyed = env
        .client
        .sandbox_destroy(SandboxDestroyParams {
            sandbox_id: sb.clone(),
            keep_home: true,
        })
        .await
        .unwrap();
    assert_eq!(destroyed["ok"], true);
    let kept = destroyed
        .get("kept_home")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("missing kept_home in {destroyed}"));
    let kept_file = PathBuf::from(kept).join("localappdata").join("keep.txt");
    assert!(
        kept_file.is_file(),
        "kept home file missing: {} (kept={kept})",
        kept_file.display()
    );
    assert!(std::fs::read_to_string(&kept_file)
        .unwrap()
        .contains("keep-data"));
    assert!(env.client.sandbox_list().await.unwrap().sandboxes.is_empty());

    env.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mxc_session_host_relay_lifecycle_and_always_persistence() {
    let tool = fake_host_tool();
    let ops_log = std::env::temp_dir().join(unique("lowbox-fake-mxc-ops"));
    let _ = std::fs::remove_file(&ops_log);
    std::env::set_var("LOWBOX_MXC_EXEC", &tool);
    std::env::set_var("LOWBOX_FAKE_MXC_LOG", &ops_log);
    std::env::set_var("LOWBOX_HOST_OP_TIMEOUT_MS", "20000");
    std::env::set_var("LOWBOX_HOST_BOOT_TIMEOUT_MS", "20000");

    let env = Env::new("mxchost", &[]).await;
    let policy = env.inline_profile("");
    let created = env
        .client
        .sandbox_create(SandboxCreateParams {
            profile: None,
            policy: Some(policy.clone()),
            workspace: Some(env.workspace_s()),
            name: None,
            host: Some("mxc-session".into()),
        })
        .await
        .unwrap();
    let sb = created.sandbox_id.clone();
    assert!(sb.starts_with("mxc_sb_"), "outer id should be host-prefixed: {sb}");
    assert!(created.container_sid.starts_with("S-1-15-2-"));
    let listed = env.client.sandbox_list().await.unwrap();
    assert_eq!(listed.sandboxes.len(), 1);
    assert_eq!(listed.sandboxes[0].host, "mxc-session");

    let mut rx = env.client.subscribe();
    let started = env
        .client
        .exec_start(ExecStartParams {
            sandbox_id: sb.clone(),
            argv: Some(vec!["cmd.exe".into(), "/c".into(), "echo mxc-fake-ok".into()]),
            stdin: Some("null".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(started.exec_id.starts_with("mxc_ex_"));
    let (out, err, exit) =
        collect_until_exit(&env.client, &mut rx, &started.exec_id, None, |_| {}).await;
    assert_eq!(
        exit.code,
        0,
        "out={} err={}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&err)
    );
    assert!(String::from_utf8_lossy(&out).contains("mxc-fake-ok"));

    let persist_file = env.workspace.join("persist.txt");
    std::fs::write(&persist_file, b"persist-me").unwrap();
    let target = persist_file.to_string_lossy().replace('\\', "/");
    let g = env
        .client
        .grant_add(GrantAddParams {
            sandbox_id: sb.clone(),
            kind: "file".into(),
            target: target.clone(),
            access: "read".into(),
            scope: "always".into(),
        })
        .await
        .unwrap();
    assert!(g.grant_id.starts_with("mxc_gr_"), "grant id {}", g.grant_id);
    let gl = env.client.grant_list(&sb).await.unwrap();
    assert!(
        gl.always.iter().any(|x| x.kind == "file" && x.access == "read"),
        "always grant missing: {:?}",
        gl.always
    );

    env.client
        .sandbox_destroy(SandboxDestroyParams {
            sandbox_id: sb.clone(),
            keep_home: false,
        })
        .await
        .unwrap();
    let ops = std::fs::read_to_string(&ops_log).unwrap_or_default();
    assert!(
        ops.lines().any(|l| l == "stop") && !ops.lines().any(|l| l == "deprovision"),
        "the MXC session should be signed out but kept for reuse: {ops:?}"
    );

    // A new MXC sandbox on the same workspace reuses the session and its user,
    // and replays the persisted always grant into the inner broker.
    let created2 = env
        .client
        .sandbox_create(SandboxCreateParams {
            profile: None,
            policy: Some(policy),
            workspace: Some(env.workspace_s()),
            name: None,
            host: Some("mxc-session".into()),
        })
        .await
        .unwrap();
    assert_ne!(created2.sandbox_id, sb);
    let ops = std::fs::read_to_string(&ops_log).unwrap_or_default();
    assert_eq!(
        ops.lines().filter(|l| *l == "provision").count(),
        1,
        "second sandbox should reuse the provisioned session: {ops:?}"
    );
    assert_eq!(
        ops.lines().filter(|l| *l == "start").count(),
        2,
        "the stopped session should be started again: {ops:?}"
    );
    let gl2 = env.client.grant_list(&created2.sandbox_id).await.unwrap();
    assert!(
        gl2.always
            .iter()
            .any(|g| g.kind == "file" && g.access == "read" && g.target.to_ascii_lowercase().contains("persist.txt")),
        "persisted always grant was not replayed: {:?}",
        gl2.always
    );
    env.client
        .sandbox_destroy(SandboxDestroyParams {
            sandbox_id: created2.sandbox_id,
            keep_home: false,
        })
        .await
        .unwrap();
    let ops = std::fs::read_to_string(&ops_log).unwrap_or_default();
    assert!(
        !ops.lines().any(|l| l == "deprovision"),
        "destroy should keep the account for reuse: {ops:?}"
    );
    env.shutdown().await;
    let ops = std::fs::read_to_string(&ops_log).unwrap_or_default();
    assert!(
        ops.lines().any(|l| l == "deprovision"),
        "shutdown should deprovision the idle session: {ops:?}"
    );
    let _ = std::fs::remove_file(&ops_log);
}
