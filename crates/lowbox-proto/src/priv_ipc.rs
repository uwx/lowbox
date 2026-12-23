//! Line protocol between lowboxd and lowbox-priv (the LocalSystem WFP helper).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PrivRequest {
    Ping,
    /// Install the filtered-mode WFP rules for one AppContainer package SID.
    /// The rules live in a dynamic WFP session owned by the client connection,
    /// so they vanish if lowboxd disconnects or dies.
    AddFilters {
        package_sid: String,
        proxy_port: u16,
        #[serde(default)]
        loopback_ports: Vec<u16>,
    },
    RemoveFilters { package_sid: String },
    ListFilters,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrivResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filters: Vec<String>,
}

impl PrivResponse {
    pub fn ok() -> Self {
        Self {
            ok: true,
            error: None,
            filters: Vec::new(),
        }
    }
    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            filters: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_shape() {
        let r = PrivRequest::AddFilters {
            package_sid: "S-1-15-2-1".into(),
            proxy_port: 5000,
            loopback_ports: vec![8080],
        };
        let s = serde_json::to_string(&r).unwrap();
        assert!(s.contains("\"op\":\"add_filters\""));
        let back: PrivRequest = serde_json::from_str(&s).unwrap();
        assert!(matches!(back, PrivRequest::AddFilters { proxy_port: 5000, .. }));
    }
}
