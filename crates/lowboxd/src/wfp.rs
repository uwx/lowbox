//! Broker-side client for lowbox-priv. Each guard holds one named-pipe
//! connection whose dynamic WFP session owns the sandbox's filters; closing the
//! guard (or broker death) removes them.

use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::time::Duration;

use lowbox_proto::priv_ipc::{PrivRequest, PrivResponse};

pub struct WfpClient {
    pub pipe_name: String,
}

pub struct WfpGuard {
    _file: File,
    pub package_sid: String,
    pub proxy_port: u16,
}

impl Drop for WfpGuard {
    fn drop(&mut self) {
        // Filters live in a dynamic WFP session tied to the pipe connection, so
        // closing the handle removes them. Nothing else to do.
    }
}

impl WfpClient {
    pub fn new() -> Self {
        let pipe_name = std::env::var("LOWBOX_PRIV_PIPE")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| lowbox_proto::PRIV_PIPE.to_string());
        Self { pipe_name }
    }

    fn connect(&self) -> Result<File, String> {
        // Opening a named pipe synchronously can block during pipe busy; retry
        // briefly with WaitNamedPipe-like behaviour via repeated open.
        let mut last = None;
        for _ in 0..10 {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.pipe_name)
            {
                Ok(f) => return Ok(f),
                Err(e) => {
                    last = Some(e);
                    std::thread::sleep(Duration::from_millis(30));
                }
            }
        }
        if last.as_ref().is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
            return Err("the service is not running. As administrator, run `Start-Service lowbox-priv`, or \
                 `lowbox-setup.exe install` if it was never installed"
                .into());
        }
        Err(format!(
            "cannot connect to lowbox-priv at {}: {}",
            self.pipe_name,
            last.map(|e| e.to_string()).unwrap_or_default()
        ))
    }

    pub fn add_filters(
        &self,
        package_sid: &str,
        proxy_port: u16,
        loopback_ports: &[u16],
    ) -> Result<WfpGuard, String> {
        let mut file = self.connect()?;
        let req = PrivRequest::AddFilters {
            package_sid: package_sid.to_string(),
            proxy_port,
            loopback_ports: loopback_ports.to_vec(),
        };
        let mut line = serde_json::to_string(&req).map_err(|e| e.to_string())?;
        line.push('\n');
        file.write_all(line.as_bytes())
            .map_err(|e| format!("write to lowbox-priv: {e}"))?;
        file.flush().map_err(|e| e.to_string())?;
        let resp = read_response(&mut file)?;
        if !resp.ok {
            return Err(resp
                .error
                .unwrap_or_else(|| "lowbox-priv rejected AddFilters".into()));
        }
        Ok(WfpGuard {
            _file: file,
            package_sid: package_sid.to_string(),
            proxy_port,
        })
    }

    #[allow(dead_code)]
    pub fn ping(&self) -> Result<(), String> {
        let mut file = self.connect()?;
        let mut line = serde_json::to_string(&PrivRequest::Ping).unwrap();
        line.push('\n');
        file.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
        let resp = read_response(&mut file)?;
        if resp.ok {
            Ok(())
        } else {
            Err(resp.error.unwrap_or_else(|| "ping failed".into()))
        }
    }
}

fn read_response(file: &mut File) -> Result<PrivResponse, String> {
    let mut reader = BufReader::new(file.try_clone().map_err(|e| e.to_string())?);
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = reader.read(&mut byte).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
        if line.len() > 64 * 1024 {
            return Err("lowbox-priv response too large".into());
        }
    }
    if line.is_empty() {
        return Err("the service refused this lowboxd. Run the lowboxd.exe in the service's own folder".into());
    }
    serde_json::from_slice::<PrivResponse>(&line)
        .map_err(|e| format!("malformed lowbox-priv response: {e}"))
}
