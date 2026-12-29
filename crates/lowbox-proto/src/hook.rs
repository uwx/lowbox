//! Binary hook protocol on the per-sandbox hook pipe.
//!
//! Fixed header: u32 length, u16 kind, u64 request id (little-endian), followed by
//! `length` payload bytes. Paths are UTF-16 code units without a NUL terminator.
//!
//! This module deliberately uses only core/std slices and fixed buffers so the
//! hook DLL can use it without allocation on the hot path.

pub const HEADER_LEN: usize = 14;
pub const MAX_PATH_UNITS: usize = 32767;
pub const MAX_PAYLOAD: usize = 4 + 4 + 4 + 4 + 4 + 4 + 4 + MAX_PATH_UNITS * 2;

pub const KIND_REQUEST: u16 = 1;
pub const KIND_HANDLE: u16 = 2;
pub const KIND_RETRY: u16 = 3;
pub const KIND_DENY: u16 = 4;
pub const KIND_PING: u16 = 5;
pub const KIND_PONG: u16 = 6;
/// Hook -> broker: should this child process get the hook DLL injected?
pub const KIND_CHILD_QUERY: u16 = 7;
/// Broker -> hook: inject / do not inject.
pub const KIND_CHILD_HOOK: u16 = 8;
pub const KIND_CHILD_SKIP: u16 = 9;
/// Hook -> broker: fire-and-forget sandbox event line (no reply).
pub const KIND_EVENT: u16 = 10;
/// Hook -> broker: a shared section that receives a window's presented frames
/// (no reply). Payload: window handle u64, section handle value u64.
pub const KIND_FRAME_BUFFER: u16 = 11;

/// Frame section layout: a header of `u32` words followed by tightly packed,
/// top-down, 4 byte pixels. The sequence word is odd while a frame is written.
pub const FRAME_HEADER_LEN: usize = 32;
pub const FRAME_SEQUENCE: usize = 0;
pub const FRAME_WIDTH: usize = 1;
pub const FRAME_HEIGHT: usize = 2;
pub const FRAME_FORMAT: usize = 3;
pub const FRAME_API: usize = 4;
pub const PIXEL_RGBA8: u32 = 0;
pub const PIXEL_BGRA8: u32 = 1;
/// 10 bit red in the low bits, 2 bit alpha in the high bits.
pub const PIXEL_RGB10A2: u32 = 2;
pub const API_OPENGL: u32 = 1;
pub const API_D3D11: u32 = 2;
pub const API_D3D12: u32 = 3;
pub const API_VULKAN: u32 = 4;
pub const API_D3D9: u32 = 5;

pub fn encode_frame_buffer(request_id: u64, window: u64, section: u64) -> [u8; HEADER_LEN + 16] {
    let mut out = [0u8; HEADER_LEN + 16];
    out[..HEADER_LEN].copy_from_slice(
        &Header {
            len: 16,
            kind: KIND_FRAME_BUFFER,
            request_id,
        }
        .to_bytes(),
    );
    out[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&window.to_le_bytes());
    out[HEADER_LEN + 8..].copy_from_slice(&section.to_le_bytes());
    out
}

/// Returns (window handle, section handle value).
pub fn decode_frame_buffer(payload: &[u8]) -> Option<(u64, u64)> {
    Some((
        u64::from_le_bytes(payload.get(0..8)?.try_into().ok()?),
        u64::from_le_bytes(payload.get(8..16)?.try_into().ok()?),
    ))
}

pub const FLAG_PROBE: u32 = 1 << 0;
/// Request path is a registry key path (`\REGISTRY\...`) rather than a file.
pub const FLAG_REGISTRY: u32 = 1 << 1;
/// The open only lists a folder, and the hook can work with a handle that reads
/// attributes only: it answers queries for one name, and asks again to list.
pub const FLAG_LOOKUP: u32 = 1 << 2;

pub const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
pub const STATUS_SUCCESS: i32 = 0;
pub const STATUS_UNSUCCESSFUL: i32 = 0xC000_0001u32 as i32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub len: u32,
    pub kind: u16,
    pub request_id: u64,
}

impl Header {
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..4].copy_from_slice(&self.len.to_le_bytes());
        b[4..6].copy_from_slice(&self.kind.to_le_bytes());
        b[6..14].copy_from_slice(&self.request_id.to_le_bytes());
        b
    }
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < HEADER_LEN {
            return None;
        }
        Some(Self {
            len: u32::from_le_bytes(b[0..4].try_into().ok()?),
            kind: u16::from_le_bytes(b[4..6].try_into().ok()?),
            request_id: u64::from_le_bytes(b[6..14].try_into().ok()?),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestMeta {
    pub pid: u32,
    pub desired_access: u32,
    pub share_access: u32,
    pub disposition: u32,
    pub options: u32,
    pub flags: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    Handle(u64),
    Retry,
    Deny(i32),
    Ping,
    Pong,
    ChildHook,
    ChildSkip,
}

/// Child-query payload: pid u32, image_len u16 (UTF-16 units), image bytes,
/// cmdline_len u16, cmdline bytes.
pub fn encode_child_query(
    request_id: u64,
    pid: u32,
    image: &[u16],
    cmdline: &[u16],
    out: &mut [u8],
) -> Option<usize> {
    if image.len() > 32767 || cmdline.len() > 32767 {
        return None;
    }
    let payload_len = 4 + 2 + image.len() * 2 + 2 + cmdline.len() * 2;
    if out.len() < HEADER_LEN + payload_len {
        return None;
    }
    out[..HEADER_LEN].copy_from_slice(
        &Header {
            len: payload_len as u32,
            kind: KIND_CHILD_QUERY,
            request_id,
        }
        .to_bytes(),
    );
    let p = &mut out[HEADER_LEN..HEADER_LEN + payload_len];
    p[0..4].copy_from_slice(&pid.to_le_bytes());
    p[4..6].copy_from_slice(&(image.len() as u16).to_le_bytes());
    let mut off = 6;
    for u in image {
        p[off..off + 2].copy_from_slice(&u.to_le_bytes());
        off += 2;
    }
    p[off..off + 2].copy_from_slice(&(cmdline.len() as u16).to_le_bytes());
    off += 2;
    for u in cmdline {
        p[off..off + 2].copy_from_slice(&u.to_le_bytes());
        off += 2;
    }
    Some(HEADER_LEN + payload_len)
}

/// Decode a child query into (pid, image, cmdline).
pub fn decode_child_query(payload: &[u8]) -> Option<(u32, String, String)> {
    if payload.len() < 6 {
        return None;
    }
    let pid = u32::from_le_bytes(payload[0..4].try_into().ok()?);
    let mut off = 4;
    let ilen = u16::from_le_bytes(payload[off..off + 2].try_into().ok()?) as usize;
    off += 2;
    if payload.len() < off + ilen * 2 + 2 {
        return None;
    }
    let image = utf16le_bytes_to_string(&payload[off..off + ilen * 2]);
    off += ilen * 2;
    let clen = u16::from_le_bytes(payload[off..off + 2].try_into().ok()?) as usize;
    off += 2;
    if payload.len() < off + clen * 2 {
        return None;
    }
    let cmdline = utf16le_bytes_to_string(&payload[off..off + clen * 2]);
    Some((pid, image, cmdline))
}

/// Event payload: UTF-16 line "name|detail..." (no newlines).
pub fn encode_event(request_id: u64, message: &[u16], out: &mut [u8]) -> Option<usize> {
    if message.len() > 32767 {
        return None;
    }
    let payload_len = 2 + message.len() * 2;
    if out.len() < HEADER_LEN + payload_len {
        return None;
    }
    out[..HEADER_LEN].copy_from_slice(
        &Header {
            len: payload_len as u32,
            kind: KIND_EVENT,
            request_id,
        }
        .to_bytes(),
    );
    let p = &mut out[HEADER_LEN..HEADER_LEN + payload_len];
    p[0..2].copy_from_slice(&(message.len() as u16).to_le_bytes());
    for (i, u) in message.iter().enumerate() {
        p[2 + i * 2..4 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    Some(HEADER_LEN + payload_len)
}

pub fn decode_event(payload: &[u8]) -> Option<String> {
    if payload.len() < 2 {
        return None;
    }
    let len = u16::from_le_bytes(payload[0..2].try_into().ok()?) as usize;
    if payload.len() < 2 + len * 2 {
        return None;
    }
    Some(utf16le_bytes_to_string(&payload[2..2 + len * 2]))
}

/// Encode a request frame (header + payload) into `out`. Returns total bytes written.
pub fn encode_request(
    request_id: u64,
    meta: &RequestMeta,
    path: &[u16],
    out: &mut [u8],
) -> Option<usize> {
    if path.len() > MAX_PATH_UNITS {
        return None;
    }
    let payload_len = 28 + path.len() * 2;
    if out.len() < HEADER_LEN + payload_len {
        return None;
    }
    let h = Header {
        len: payload_len as u32,
        kind: KIND_REQUEST,
        request_id,
    };
    out[..HEADER_LEN].copy_from_slice(&h.to_bytes());
    let p = &mut out[HEADER_LEN..HEADER_LEN + payload_len];
    p[0..4].copy_from_slice(&meta.pid.to_le_bytes());
    p[4..8].copy_from_slice(&meta.desired_access.to_le_bytes());
    p[8..12].copy_from_slice(&meta.share_access.to_le_bytes());
    p[12..16].copy_from_slice(&meta.disposition.to_le_bytes());
    p[16..20].copy_from_slice(&meta.options.to_le_bytes());
    p[20..24].copy_from_slice(&meta.flags.to_le_bytes());
    p[24..28].copy_from_slice(&(path.len() as u32).to_le_bytes());
    for (i, u) in path.iter().enumerate() {
        p[28 + i * 2..30 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    Some(HEADER_LEN + payload_len)
}

/// Decode the payload of a request frame into metadata + path range inside `payload`.
pub fn decode_request_payload(payload: &[u8]) -> Option<(RequestMeta, &[u16])> {
    if payload.len() < 28 {
        return None;
    }
    let meta = RequestMeta {
        pid: u32::from_le_bytes(payload[0..4].try_into().ok()?),
        desired_access: u32::from_le_bytes(payload[4..8].try_into().ok()?),
        share_access: u32::from_le_bytes(payload[8..12].try_into().ok()?),
        disposition: u32::from_le_bytes(payload[12..16].try_into().ok()?),
        options: u32::from_le_bytes(payload[16..20].try_into().ok()?),
        flags: u32::from_le_bytes(payload[20..24].try_into().ok()?),
    };
    let units = u32::from_le_bytes(payload[24..28].try_into().ok()?) as usize;
    if units > MAX_PATH_UNITS || payload.len() < 28 + units * 2 {
        return None;
    }
    let bytes = &payload[28..28 + units * 2];
    // SAFETY: alignment is 1 for u16; copy into a caller buffer via helper.
    // Return a &[u16] only if the slice happens to be aligned; otherwise callers
    // should use decode_request_payload_units.
    if (bytes.as_ptr() as usize) % 2 == 0 {
        // SAFETY: length is a multiple of 2 and alignment checked.
        Some((meta, unsafe { std::slice::from_raw_parts(bytes.as_ptr() as *const u16, units) }))
    } else {
        None
    }
}

/// Alignment-safe decode: fills `path_buf` with UTF-16 units and returns meta + count.
pub fn decode_request_payload_units(payload: &[u8], path_buf: &mut [u16]) -> Option<(RequestMeta, usize)> {
    if payload.len() < 28 {
        return None;
    }
    let units = u32::from_le_bytes(payload[24..28].try_into().ok()?) as usize;
    if units > path_buf.len() || payload.len() < 28 + units * 2 {
        return None;
    }
    let meta = RequestMeta {
        pid: u32::from_le_bytes(payload[0..4].try_into().ok()?),
        desired_access: u32::from_le_bytes(payload[4..8].try_into().ok()?),
        share_access: u32::from_le_bytes(payload[8..12].try_into().ok()?),
        disposition: u32::from_le_bytes(payload[12..16].try_into().ok()?),
        options: u32::from_le_bytes(payload[16..20].try_into().ok()?),
        flags: u32::from_le_bytes(payload[20..24].try_into().ok()?),
    };
    for i in 0..units {
        let off = 28 + i * 2;
        path_buf[i] = u16::from_le_bytes([payload[off], payload[off + 1]]);
    }
    Some((meta, units))
}

/// Encode a reply frame into `out`. Returns bytes written.
pub fn encode_reply(request_id: u64, reply: Reply, out: &mut [u8]) -> Option<usize> {
    match reply {
        Reply::Handle(h) => {
            if out.len() < HEADER_LEN + 8 {
                return None;
            }
            out[..HEADER_LEN].copy_from_slice(
                &Header {
                    len: 8,
                    kind: KIND_HANDLE,
                    request_id,
                }
                .to_bytes(),
            );
            out[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&h.to_le_bytes());
            Some(HEADER_LEN + 8)
        }
        Reply::Deny(status) => {
            if out.len() < HEADER_LEN + 4 {
                return None;
            }
            out[..HEADER_LEN].copy_from_slice(
                &Header {
                    len: 4,
                    kind: KIND_DENY,
                    request_id,
                }
                .to_bytes(),
            );
            out[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&status.to_le_bytes());
            Some(HEADER_LEN + 4)
        }
        Reply::Retry | Reply::Ping | Reply::Pong | Reply::ChildHook | Reply::ChildSkip => {
            let kind = match reply {
                Reply::Retry => KIND_RETRY,
                Reply::Ping => KIND_PING,
                Reply::Pong => KIND_PONG,
                Reply::ChildHook => KIND_CHILD_HOOK,
                Reply::ChildSkip => KIND_CHILD_SKIP,
                _ => unreachable!(),
            };
            if out.len() < HEADER_LEN {
                return None;
            }
            out[..HEADER_LEN].copy_from_slice(
                &Header {
                    len: 0,
                    kind,
                    request_id,
                }
                .to_bytes(),
            );
            Some(HEADER_LEN)
        }
    }
}

pub fn decode_reply(header: Header, payload: &[u8]) -> Option<Reply> {
    match header.kind {
        KIND_HANDLE if payload.len() >= 8 => {
            Some(Reply::Handle(u64::from_le_bytes(payload[0..8].try_into().ok()?)))
        }
        KIND_DENY if payload.len() >= 4 => Some(Reply::Deny(i32::from_le_bytes(
            payload[0..4].try_into().ok()?,
        ))),
        KIND_RETRY => Some(Reply::Retry),
        KIND_PING => Some(Reply::Ping),
        KIND_PONG => Some(Reply::Pong),
        KIND_CHILD_HOOK => Some(Reply::ChildHook),
        KIND_CHILD_SKIP => Some(Reply::ChildSkip),
        _ => None,
    }
}

/// Parse a UTF-16LE byte buffer into a String (for paths in the broker).
pub fn utf16le_bytes_to_string(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Startup block format written into the target process (UTF-16, NUL
/// terminated): line 1 sandbox id, line 2 hook pipe name, remaining lines are
/// normalized deny patterns the hook pre-checks before the original syscall.
/// No secrets are included.
pub const STARTUP_ENV: &str = "LOWBOX_STARTUP_BLOCK";

/// GUID identifying the Detours payload that carries the startup block into the
/// target process (constructed in each crate as a Win32 GUID struct).
pub const PAYLOAD_GUID: (u32, u16, u16, [u8; 8]) =
    (0x6c6f7762, 0x6f78, 0x1234, [0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44]);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupBlock {
    pub sandbox_id: String,
    pub pipe_name: String,
    /// Current user SID, used to canonicalize `\REGISTRY\USER\<sid>` paths in
    /// the hook's deny pre-check.
    pub user_sid: String,
    pub deny_patterns: Vec<String>,
    pub registry_deny_patterns: Vec<String>,
    /// Paths whose opens must be mediated by the broker even when the kernel
    /// ACL would allow them. Used by VM/container hosts where bind-mounted
    /// folders do not preserve guest ACL changes.
    pub enforce_roots: Vec<String>,
    /// Copy every presented GPU frame for the sandbox's screenshots.
    pub capture_frames: bool,
}

pub fn encode_startup_block(
    sandbox_id: &str,
    pipe_name: &str,
    user_sid: &str,
    deny_patterns: &[String],
    registry_deny_patterns: &[String],
    enforce_roots: &[String],
    capture_frames: bool,
) -> Vec<u16> {
    let mut s = format!("{}\n{}\n", sandbox_id, pipe_name);
    if !user_sid.is_empty() {
        s.push_str("U|");
        s.push_str(&user_sid.replace(['\r', '\n', '|'], ""));
        s.push('\n');
    }
    if capture_frames {
        s.push_str("C|\n");
    }
    for p in deny_patterns {
        let cleaned = p.replace(['\r', '\n'], "");
        if !cleaned.is_empty() {
            s.push_str("F|");
            s.push_str(&cleaned);
            s.push('\n');
        }
    }
    for p in registry_deny_patterns {
        let cleaned = p.replace(['\r', '\n'], "");
        if !cleaned.is_empty() {
            s.push_str("R|");
            s.push_str(&cleaned);
            s.push('\n');
        }
    }
    for p in enforce_roots {
        let cleaned = p.replace(['\r', '\n'], "");
        if !cleaned.is_empty() {
            s.push_str("E|");
            s.push_str(&cleaned);
            s.push('\n');
        }
    }
    let mut out: Vec<u16> = s.encode_utf16().collect();
    out.push(0);
    out
}

pub fn decode_startup_block(units: &[u16]) -> Option<StartupBlock> {
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    let s = String::from_utf16_lossy(&units[..end]);
    let mut it = s.lines();
    let sandbox_id = it.next()?.trim().to_string();
    let pipe_name = it.next()?.trim().to_string();
    if sandbox_id.is_empty() || pipe_name.is_empty() {
        return None;
    }
    let mut user_sid = String::new();
    let mut deny_patterns = Vec::new();
    let mut registry_deny_patterns = Vec::new();
    let mut enforce_roots = Vec::new();
    let mut capture_frames = false;
    for raw in it {
        let l = raw.trim();
        if l.is_empty() {
            continue;
        }
        if l == "C|" {
            capture_frames = true;
        } else if let Some(rest) = l.strip_prefix("U|") {
            user_sid = rest.to_string();
        } else if let Some(rest) = l.strip_prefix("F|") {
            deny_patterns.push(rest.to_string());
        } else if let Some(rest) = l.strip_prefix("R|") {
            registry_deny_patterns.push(rest.to_string());
        } else if let Some(rest) = l.strip_prefix("E|") {
            enforce_roots.push(rest.to_string());
        } else {
            // Legacy startup blocks contained bare file deny patterns.
            deny_patterns.push(l.to_string());
        }
    }
    Some(StartupBlock {
        sandbox_id,
        pipe_name,
        user_sid,
        deny_patterns,
        registry_deny_patterns,
        enforce_roots,
        capture_frames,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_roundtrip() {
        let meta = RequestMeta {
            pid: 42,
            desired_access: 0x8000_0000,
            share_access: 7,
            disposition: 1,
            options: 0x60,
            flags: 0,
        };
        let path: Vec<u16> = r"\??\C:\Users\maxine\.ssh\id_rsa".encode_utf16().collect();
        let mut buf = vec![0u8; HEADER_LEN + 28 + path.len() * 2];
        let n = encode_request(99, &meta, &path, &mut buf).unwrap();
        assert_eq!(n, buf.len());
        let h = Header::from_bytes(&buf).unwrap();
        assert_eq!(h.kind, KIND_REQUEST);
        assert_eq!(h.request_id, 99);
        let (m2, p2) = decode_request_payload(&buf[HEADER_LEN..n]).unwrap();
        assert_eq!(m2, meta);
        assert_eq!(p2, path.as_slice());
        let mut units = [0u16; MAX_PATH_UNITS];
        let (m3, len) = decode_request_payload_units(&buf[HEADER_LEN..n], &mut units).unwrap();
        assert_eq!(m3, meta);
        assert_eq!(&units[..len], path.as_slice());
    }

    #[test]
    fn rejects_truncated_and_oversize() {
        let mut small = [0u8; 16];
        let meta = RequestMeta {
            pid: 1,
            desired_access: 0,
            share_access: 0,
            disposition: 0,
            options: 0,
            flags: 0,
        };
        assert!(encode_request(1, &meta, &[b'a' as u16], &mut small).is_none());
        let payload = [0u8; 27];
        assert!(decode_request_payload(&payload).is_none());
        let mut bad = vec![0u8; 28 + 4];
        bad[24..28].copy_from_slice(&1000u32.to_le_bytes());
        assert!(decode_request_payload(&bad).is_none());
    }

    #[test]
    fn replies_roundtrip() {
        let mut buf = [0u8; 64];
        for reply in [
            Reply::Handle(0x1234),
            Reply::Retry,
            Reply::Deny(STATUS_ACCESS_DENIED),
            Reply::Ping,
            Reply::Pong,
            Reply::ChildHook,
            Reply::ChildSkip,
        ] {
            let n = encode_reply(7, reply, &mut buf).unwrap();
            let h = Header::from_bytes(&buf[..n]).unwrap();
            assert_eq!(h.request_id, 7);
            assert_eq!(h.len as usize, n - HEADER_LEN);
            let decoded = decode_reply(h, &buf[HEADER_LEN..n]).unwrap();
            assert_eq!(decoded, reply);
        }
    }

    #[test]
    fn child_query_roundtrip() {
        let image: Vec<u16> = r"C:\Program Files\Electron\app.exe".encode_utf16().collect();
        let cmd: Vec<u16> = r"app.exe --type=renderer --foo".encode_utf16().collect();
        let mut buf = vec![0u8; HEADER_LEN + 8 + (image.len() + cmd.len()) * 2];
        let n = encode_child_query(55, 1234, &image, &cmd, &mut buf).unwrap();
        let h = Header::from_bytes(&buf[..n]).unwrap();
        assert_eq!(h.kind, KIND_CHILD_QUERY);
        let (pid, img, cl) = decode_child_query(&buf[HEADER_LEN..n]).unwrap();
        assert_eq!(pid, 1234);
        assert_eq!(img, r"C:\Program Files\Electron\app.exe");
        assert_eq!(cl, "app.exe --type=renderer --foo");
    }

    #[test]
    fn event_roundtrip() {
        let msg: Vec<u16> = "inject.skipped|C:/x/chrome.exe".encode_utf16().collect();
        let mut buf = vec![0u8; HEADER_LEN + 2 + msg.len() * 2];
        let n = encode_event(9, &msg, &mut buf).unwrap();
        let h = Header::from_bytes(&buf[..n]).unwrap();
        assert_eq!(h.kind, KIND_EVENT);
        assert_eq!(decode_event(&buf[HEADER_LEN..n]).unwrap(), "inject.skipped|C:/x/chrome.exe");
    }

    #[test]
    fn startup_block_roundtrip() {
        let deny = vec!["**/.env".to_string(), "C:/Users/x/.ssh/**".to_string()];
        let reg = vec![r"HKLM\SOFTWARE\**".to_string()];
        let enforce = vec![r"C:\work\ws".to_string()];
        let b = encode_startup_block(
            "sb_7f3a",
            r"\\.\pipe\lowbox-hook-sb_7f3a",
            "S-1-5-21-1-2-3-1000",
            &deny,
            &reg,
            &enforce,
            true,
        );
        let block = decode_startup_block(&b).unwrap();
        assert_eq!(block.sandbox_id, "sb_7f3a");
        assert_eq!(block.pipe_name, r"\\.\pipe\lowbox-hook-sb_7f3a");
        assert_eq!(block.user_sid, "S-1-5-21-1-2-3-1000");
        assert_eq!(block.deny_patterns, deny);
        assert_eq!(block.registry_deny_patterns, reg);
        assert_eq!(block.enforce_roots, enforce);
    }
}
