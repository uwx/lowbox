//! Per-sandbox loopback proxy: HTTP CONNECT and SOCKS5, allowlist matching,
//! approval for unknown destinations, DNS resolved by the broker.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};

use lowbox_proto::rpc::{AccessDeniedEvent, N_ACCESS_DENIED};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::approvals;
use crate::broker::Broker;
use crate::profile::NetworkUnknown;
use crate::sandbox::Sandbox;

/// Start the per-sandbox proxy on an ephemeral loopback port.
pub async fn start_sandbox_proxy(
    broker: Arc<Broker>,
    sandbox: Arc<Sandbox>,
) -> Result<(u16, tokio::task::AbortHandle), String> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| format!("bind proxy: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("proxy local_addr: {e}"))?
        .port();
    let b = Arc::downgrade(&broker);
    let s = Arc::downgrade(&sandbox);
    let task = tokio::spawn(async move {
        proxy_accept_loop(listener, b, s).await;
    });
    Ok((port, task.abort_handle()))
}

async fn proxy_accept_loop(
    listener: TcpListener,
    broker: Weak<Broker>,
    sandbox: Weak<Sandbox>,
) {
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let b = broker.clone();
                let s = sandbox.clone();
                tokio::spawn(async move {
                    let _ = handle_client(stream, b, s).await;
                });
            }
            Err(_) => break,
        }
    }
}

async fn handle_client(
    stream: TcpStream,
    broker: Weak<Broker>,
    sandbox: Weak<Sandbox>,
) -> Result<(), String> {
    let _ = stream.set_nodelay(true);
    let mut peek = [0u8; 1];
    if stream.peek(&mut peek).await.map_err(|e| e.to_string())? == 0 {
        return Ok(());
    }
    let (broker, sandbox) = match (broker.upgrade(), sandbox.upgrade()) {
        (Some(b), Some(s)) => (b, s),
        _ => return Ok(()),
    };
    if peek[0] == 0x05 {
        handle_socks5(stream, &broker, &sandbox).await
    } else {
        handle_http(stream, &broker, &sandbox).await
    }
}

/// Returns Ok(()) if allowed, Err(reason) otherwise. Prompts when unknown.
async fn authorize(
    broker: &Arc<Broker>,
    sandbox: &Arc<Sandbox>,
    host: &str,
    port: u16,
) -> Result<(), String> {
    let host_l = host.trim_matches(['[', ']']).to_ascii_lowercase();
    let hp = format!("{}:{}", host_l, port);
    if sandbox.grants.match_network(&host_l, port).is_some() {
        broker.audit(
            Some(&sandbox.id),
            Some("proxy"),
            "network_connect",
            Some(&hp),
            Some("connect"),
            Some("allow"),
            Some("grant"),
            None,
        );
        return Ok(());
    }
    if let Some(rule) = sandbox.policy.network_allow_rule(&host_l, port) {
        broker.audit(
            Some(&sandbox.id),
            Some("proxy"),
            "network_connect",
            Some(&hp),
            Some("connect"),
            Some("allow"),
            Some("profile"),
            Some(&rule),
        );
        return Ok(());
    }
    let (pid, image) = network_actor(broker, sandbox);
    if sandbox.grants.is_negative("network", &hp) {
        return Err("declined".into());
    }
    if sandbox.policy.profile.network.on_unknown == NetworkUnknown::Deny {
        broker.emit(
            N_ACCESS_DENIED,
            AccessDeniedEvent {
                request_id: format!("net_{}", crate::util::random_id("x")),
                sandbox_id: sandbox.id.clone(),
                exec_id: None,
                pid,
                image: image.clone(),
                kind: "network".into(),
                target: hp.clone(),
                access: "connect".into(),
                reason: "deny_rule".into(),
                rule: Some("on_unknown=deny".into()),
            },
        );
        broker.audit(
            Some(&sandbox.id),
            Some("proxy"),
            "network_connect",
            Some(&hp),
            Some("connect"),
            Some("deny"),
            Some("deny_rule"),
            Some("on_unknown=deny"),
        );
        return Err("deny_rule".into());
    }
    let outcome =
        approvals::request_network_approval(broker, sandbox, &host_l, port, pid, &image).await;
    match outcome.decision {
        lowbox_proto::rpc::Decision::AllowOnce
        | lowbox_proto::rpc::Decision::AllowSession
        | lowbox_proto::rpc::Decision::AllowAlways => Ok(()),
        _ => {
            if outcome.by.is_empty() {
                broker.emit(
                    N_ACCESS_DENIED,
                    AccessDeniedEvent {
                        request_id: format!("net_{}", crate::util::random_id("x")),
                        sandbox_id: sandbox.id.clone(),
                        exec_id: None,
                        pid,
                        image: image.clone(),
                        kind: "network".into(),
                        target: hp.clone(),
                        access: "connect".into(),
                        reason: outcome.reason.clone(),
                        rule: None,
                    },
                );
            }
            Err(outcome.reason)
        }
    }
}

fn network_actor(broker: &Arc<Broker>, sandbox: &Arc<Sandbox>) -> (u32, String) {
    let execs = broker.execs.lock().unwrap();
    let found = execs
        .values()
        .filter(|e| e.sandbox_id == sandbox.id && !e.exited.load(Ordering::SeqCst))
        .max_by_key(|e| e.start)
        .cloned();
    match found {
        Some(e) => (e.pid, e.image.clone()),
        None => (0, "proxy".into()),
    }
}

async fn connect_target(host: &str, port: u16) -> Result<TcpStream, String> {
    let host = host.trim_matches(['[', ']']);
    // The proxy resolves DNS itself using the broker's resolver.
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("resolve {host}:{port}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("resolve {host}:{port}: no addresses"));
    }
    let mut last_err = None;
    for a in addrs {
        match TcpStream::connect(a).await {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(format!(
        "connect {host}:{port}: {}",
        last_err.map(|e| e.to_string()).unwrap_or_default()
    ))
}

async fn handle_socks5(
    mut stream: TcpStream,
    broker: &Arc<Broker>,
    sandbox: &Arc<Sandbox>,
) -> Result<(), String> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
    if hdr[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    stream.read_exact(&mut methods).await.map_err(|e| e.to_string())?;
    // No authentication.
    stream.write_all(&[5, 0]).await.map_err(|e| e.to_string())?;
    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await.map_err(|e| e.to_string())?;
    if req[0] != 5 {
        return Ok(());
    }
    let cmd = req[1];
    let atyp = req[3];
    let host = match atyp {
        1 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            std::net::Ipv4Addr::from(b).to_string()
        }
        3 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await.map_err(|e| e.to_string())?;
            let mut d = vec![0u8; l[0] as usize];
            stream.read_exact(&mut d).await.map_err(|e| e.to_string())?;
            String::from_utf8_lossy(&d).to_string()
        }
        4 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            std::net::Ipv6Addr::from(b).to_string()
        }
        _ => {
            let _ = stream.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Ok(());
        }
    };
    let mut pb = [0u8; 2];
    stream.read_exact(&mut pb).await.map_err(|e| e.to_string())?;
    let port = u16::from_be_bytes(pb);
    if cmd != 1 {
        let _ = stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Ok(());
    }
    if let Err(reason) = authorize(broker, sandbox, &host, port).await {
        let code: u8 = if reason == "declined" || reason == "timeout" {
            2
        } else if reason == "deny_rule" {
            2
        } else {
            5
        };
        let _ = stream.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Ok(());
    }
    let target = match connect_target(&host, port).await {
        Ok(t) => t,
        Err(_) => {
            let _ = stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Ok(());
        }
    };
    stream
        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| e.to_string())?;
    let (mut cr, mut cw) = stream.into_split();
    let (mut tr, mut tw) = target.into_split();
    let a = async {
        let _ = tokio::io::copy(&mut cr, &mut tw).await;
        let _ = tw.shutdown().await;
    };
    let b = async {
        let _ = tokio::io::copy(&mut tr, &mut cw).await;
        let _ = cw.shutdown().await;
    };
    tokio::join!(a, b);
    Ok(())
}

async fn handle_http(
    mut stream: TcpStream,
    broker: &Arc<Broker>,
    sandbox: &Arc<Sandbox>,
) -> Result<(), String> {
    let (head, leftover) = read_http_head(&mut stream).await?;
    let text = String::from_utf8_lossy(&head).to_string();
    let mut lines = text.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");
    if method.is_empty() || target.is_empty() {
        let _ = write_http_error(&mut stream, 400, "Bad Request").await;
        return Ok(());
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = match split_host_port(target, 443) {
            Some(x) => x,
            None => {
                let _ = write_http_error(&mut stream, 400, "Bad Request").await;
                return Ok(());
            }
        };
        if let Err(_reason) = authorize(broker, sandbox, &host, port).await {
            let _ = write_http_error(&mut stream, 403, "Forbidden").await;
            return Ok(());
        }
        let upstream = match connect_target(&host, port).await {
            Ok(s) => s,
            Err(_) => {
                let _ = write_http_error(&mut stream, 502, "Bad Gateway").await;
                return Ok(());
            }
        };
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        let (mut cr, mut cw) = stream.into_split();
        let (mut ur, mut uw) = upstream.into_split();
        let a = async {
            let _ = tokio::io::copy(&mut cr, &mut uw).await;
            let _ = uw.shutdown().await;
        };
        let b = async {
            let _ = tokio::io::copy(&mut ur, &mut cw).await;
            let _ = cw.shutdown().await;
        };
        tokio::join!(a, b);
        return Ok(());
    }

    // Plain HTTP proxy request: absolute-form or Host header.
    let (host, port, origin_target) = if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("HTTP://"))
    {
        let (hp, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (h, p) = match split_host_port(hp, 80) {
            Some(x) => x,
            None => {
                let _ = write_http_error(&mut stream, 400, "Bad Request").await;
                return Ok(());
            }
        };
        (h, p, path.to_string())
    } else {
        let host_header = lines
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("host") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        if host_header.is_empty() {
            let _ = write_http_error(&mut stream, 400, "Bad Request").await;
            return Ok(());
        }
        let (h, p) = match split_host_port(&host_header, 80) {
            Some(x) => x,
            None => {
                let _ = write_http_error(&mut stream, 400, "Bad Request").await;
                return Ok(());
            }
        };
        (h, p, target.to_string())
    };
    if let Err(_reason) = authorize(broker, sandbox, &host, port).await {
        let _ = write_http_error(&mut stream, 403, "Forbidden").await;
        return Ok(());
    }
    let mut upstream = match connect_target(&host, port).await {
        Ok(s) => s,
        Err(_) => {
            let _ = write_http_error(&mut stream, 502, "Bad Gateway").await;
            return Ok(());
        }
    };
    // Rebuild head with origin-form request line.
    let first_line_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(head.len());
    let rest_of_head = &head[first_line_end..];
    let new_line = format!("{method} {origin_target} {version}");
    upstream
        .write_all(new_line.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    upstream
        .write_all(rest_of_head)
        .await
        .map_err(|e| e.to_string())?;
    if !leftover.is_empty() {
        upstream
            .write_all(&leftover)
            .await
            .map_err(|e| e.to_string())?;
    }
    let (mut cr, mut cw) = stream.into_split();
    let (mut ur, mut uw) = upstream.into_split();
    let a = async {
        let _ = tokio::io::copy(&mut cr, &mut uw).await;
        let _ = uw.shutdown().await;
    };
    let b = async {
        let _ = tokio::io::copy(&mut ur, &mut cw).await;
        let _ = cw.shutdown().await;
    };
    tokio::join!(a, b);
    Ok(())
}

async fn read_http_head(stream: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("eof before http head".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_end = pos + 4;
            let leftover = buf[head_end..].to_vec();
            buf.truncate(head_end);
            return Ok((buf, leftover));
        }
        if buf.len() > 64 * 1024 {
            return Err("http head too large".into());
        }
    }
}

async fn write_http_error(stream: &mut TcpStream, code: u16, text: &str) -> Result<(), String> {
    let msg = format!(
        "HTTP/1.1 {code} {text}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(msg.as_bytes())
        .await
        .map_err(|e| e.to_string())
}

fn split_host_port(s: &str, default_port: u16) -> Option<(String, u16)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = rest[..end].to_string();
        let after = &rest[end + 1..];
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse().ok()?
        } else {
            default_port
        };
        return Some((host, port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => Some((h.to_string(), p.parse().ok()?)),
        _ => Some((s.to_string(), default_port)),
    }
}

#[cfg(test)]
mod tests {
    use super::split_host_port;

    #[test]
    fn host_port_parsing() {
        assert_eq!(split_host_port("github.com:443", 80), Some(("github.com".into(), 443)));
        assert_eq!(split_host_port("github.com", 80), Some(("github.com".into(), 80)));
        assert_eq!(split_host_port("[::1]:8080", 80), Some(("::1".into(), 8080)));
        assert_eq!(split_host_port("127.0.0.1:5000", 80), Some(("127.0.0.1".into(), 5000)));
        assert_eq!(split_host_port("", 80), None);
    }
}
