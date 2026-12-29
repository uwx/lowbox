//! Session and "always" grants, persisted in `<profile>.grants.toml` next to
//! the profile so profiles themselves stay reviewable.

use globset::{GlobBuilder, GlobMatcher};
use lowbox_proto::rpc::{Grant, GrantListResult};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::util;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoredGrant {
    pub grant_id: String,
    /// file | network
    pub kind: String,
    /// DOS path (optionally with globs) or host:port pattern
    pub target: String,
    /// read | write | connect
    pub access: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub journal_ids: Vec<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct GrantsFile {
    #[serde(default, rename = "grant")]
    grants: Vec<StoredGrant>,
}

impl StoredGrant {
    pub fn to_rpc(&self) -> Grant {
        Grant {
            grant_id: self.grant_id.clone(),
            kind: self.kind.clone(),
            target: self.target.clone(),
            access: self.access.clone(),
            scope: self.scope.clone(),
            created_at: self.created_at.clone(),
            created_by: self.created_by.clone(),
        }
    }
}

pub fn grants_path_for(profile_path: &Path) -> PathBuf {
    let stem = profile_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("profile");
    profile_path.with_file_name(format!("{stem}.grants.toml"))
}

#[derive(Debug)]
pub struct Grants {
    pub grants_path: Option<PathBuf>,
    session: Mutex<Vec<StoredGrant>>,
    always: Mutex<Vec<StoredGrant>>,
    negative: Mutex<HashSet<String>>,
    /// Folders that may be listed, without access to anything below them.
    listings: Mutex<HashSet<String>>,
}

impl Grants {
    pub fn load(profile_path: Option<&Path>) -> Self {
        let grants_path = profile_path.map(grants_path_for);
        let always = grants_path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|text| match toml::from_str::<GrantsFile>(&text) {
                Ok(f) => Some(f.grants),
                Err(e) => {
                    tracing::warn!("ignoring malformed grants file: {e}");
                    None
                }
            })
            .unwrap_or_default();
        Self {
            grants_path,
            session: Mutex::new(Vec::new()),
            always: Mutex::new(always),
            negative: Mutex::new(HashSet::new()),
            listings: Mutex::new(HashSet::new()),
        }
    }

    pub fn add_listing(&self, target_key: &str) {
        self.listings.lock().unwrap().insert(target_key.to_string());
    }

    pub fn may_list(&self, target_key: &str) -> bool {
        self.listings.lock().unwrap().contains(target_key)
    }

    pub fn list_rpc(&self) -> GrantListResult {
        let session = self.session.lock().unwrap().iter().map(|g| g.to_rpc()).collect();
        let always = self.always.lock().unwrap().iter().map(|g| g.to_rpc()).collect();
        GrantListResult { session, always }
    }

    pub fn always_grants(&self) -> Vec<StoredGrant> {
        self.always.lock().unwrap().clone()
    }

    fn persist_always(&self) -> Result<(), String> {
        let Some(path) = &self.grants_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create grants dir {}: {e}", parent.display()))?;
        }
        let always = self.always.lock().unwrap().clone();
        let text = if always.is_empty() {
            String::new()
        } else {
            let file = GrantsFile { grants: always };
            toml::to_string_pretty(&file).map_err(|e| format!("serialize grants: {e}"))?
        };
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, text).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
        Ok(())
    }

    pub fn add_session(
        &self,
        kind: &str,
        target: &str,
        access: &str,
        by: &str,
    ) -> StoredGrant {
        let g = StoredGrant {
            grant_id: util::random_id("gr"),
            kind: kind.into(),
            target: target.into(),
            access: access.into(),
            created_at: util::now_rfc3339(),
            created_by: by.into(),
            scope: "session".into(),
            journal_ids: Vec::new(),
        };
        self.session.lock().unwrap().push(g.clone());
        g
    }

    pub fn add_always(
        &self,
        kind: &str,
        target: &str,
        access: &str,
        by: &str,
        journal_ids: Vec<i64>,
    ) -> Result<StoredGrant, String> {
        let g = StoredGrant {
            grant_id: util::random_id("gr"),
            kind: kind.into(),
            target: target.into(),
            access: access.into(),
            created_at: util::now_rfc3339(),
            created_by: by.into(),
            scope: "always".into(),
            journal_ids,
        };
        self.always.lock().unwrap().push(g.clone());
        if let Err(e) = self.persist_always() {
            self.always.lock().unwrap().retain(|x| x.grant_id != g.grant_id);
            return Err(e);
        }
        Ok(g)
    }

    /// Replace the persisted `always` grant list (used to mirror grants from a
    /// session-host inner broker into the outer profile's grants file).
    pub fn replace_always(&self, entries: Vec<StoredGrant>) -> Result<(), String> {
        let previous = {
            let mut always = self.always.lock().unwrap();
            std::mem::replace(&mut *always, entries)
        };
        if let Err(e) = self.persist_always() {
            *self.always.lock().unwrap() = previous;
            return Err(e);
        }
        Ok(())
    }

    pub fn set_journal_ids(&self, grant_id: &str, ids: Vec<i64>) -> Result<(), String> {
        {
            let mut always = self.always.lock().unwrap();
            if let Some(g) = always.iter_mut().find(|g| g.grant_id == grant_id) {
                g.journal_ids = ids;
            } else {
                return Ok(());
            }
        }
        self.persist_always()
    }

    pub fn revoke(&self, grant_id: &str) -> Option<StoredGrant> {
        let session_pos = self
            .session
            .lock()
            .unwrap()
            .iter()
            .position(|g| g.grant_id == grant_id);
        if let Some(pos) = session_pos {
            return Some(self.session.lock().unwrap().remove(pos));
        }
        let removed = {
            let mut always = self.always.lock().unwrap();
            let pos = always.iter().position(|g| g.grant_id == grant_id)?;
            always.remove(pos)
        };
        if let Err(e) = self.persist_always() {
            tracing::warn!("failed to persist grants after revoke: {e}");
        }
        Some(removed)
    }

    pub fn add_negative(&self, kind: &str, target_key: &str) {
        self.negative
            .lock()
            .unwrap()
            .insert(format!("{}|{}", kind, target_key));
    }

    pub fn is_negative(&self, kind: &str, target_key: &str) -> bool {
        self.negative
            .lock()
            .unwrap()
            .contains(&format!("{}|{}", kind, target_key))
    }

    /// True if a file grant covers `dos_path` with the required access.
    pub fn match_file(&self, dos_path: &str, need_write: bool) -> Option<StoredGrant> {
        let key = crate::paths::match_key(dos_path);
        let glob_path = crate::paths::glob_path(dos_path);
        let check = |list: &[StoredGrant]| -> Option<StoredGrant> {
            for g in list {
                if g.kind != "file" {
                    continue;
                }
                let access_ok = match g.access.as_str() {
                    "write" => true,
                    "read" => !need_write,
                    _ => false,
                };
                if !access_ok {
                    continue;
                }
                if grant_target_matches(&g.target, &key, &glob_path) {
                    return Some(g.clone());
                }
            }
            None
        };
        if let Some(g) = check(&self.always.lock().unwrap()) {
            return Some(g);
        }
        check(&self.session.lock().unwrap())
    }

    pub fn match_registry(&self, canonical: &str, need_write: bool) -> Option<StoredGrant> {
        let key = crate::paths::match_key(canonical);
        let glob_path = canonical.replace('\\', "/");
        let check = |list: &[StoredGrant]| -> Option<StoredGrant> {
            list.iter()
                .find(|g| {
                    g.kind == "registry"
                        && (g.access == "write" || (!need_write && g.access == "read"))
                        && grant_target_matches(&g.target, &key, &glob_path)
                })
                .cloned()
        };
        if let Some(g) = check(&self.always.lock().unwrap()) {
            return Some(g);
        }
        check(&self.session.lock().unwrap())
    }

    pub fn match_network(&self, host: &str, port: u16) -> Option<StoredGrant> {
        let hp = format!("{}:{}", host.to_ascii_lowercase(), port);
        let check = |list: &[StoredGrant]| -> Option<StoredGrant> {
            list.iter()
                .find(|g| g.kind == "network" && g.access == "connect" && network_match(&g.target, &hp))
                .cloned()
        };
        if let Some(g) = check(&self.always.lock().unwrap()) {
            return Some(g);
        }
        check(&self.session.lock().unwrap())
    }
}

/// Does a stored file grant target cover this path?
pub fn grant_target_matches(target: &str, key: &str, glob_path: &str) -> bool {
    if target.contains(['*', '?', '[', '{']) {
        match compile_target_glob(target) {
            Some(m) => m.is_match(glob_path) || m.is_match(format!("{glob_path}/")),
            None => false,
        }
    } else {
        let tkey = crate::paths::match_key(target).trim_end_matches('\\').to_string();
        key == tkey
            || key.starts_with(&format!("{}\\", tkey))
            || (key.ends_with(":\\") && tkey == key.trim_end_matches('\\'))
    }
}

fn compile_target_glob(target: &str) -> Option<GlobMatcher> {
    let pat = target.replace('\\', "/");
    GlobBuilder::new(&pat)
        .case_insensitive(true)
        .literal_separator(true)
        .backslash_escape(false)
        .build()
        .ok()
        .map(|g| g.compile_matcher())
}

pub fn network_match(target: &str, hostport: &str) -> bool {
    let pat = target.to_ascii_lowercase();
    if pat.contains(['*', '?', '[', '{']) {
        GlobBuilder::new(&pat)
            .case_insensitive(true)
            .literal_separator(false)
            .backslash_escape(false)
            .build()
            .map(|g| g.compile_matcher().is_match(hostport))
            .unwrap_or(false)
    } else {
        pat == hostport
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_and_always_matching() {
        let dir = std::env::temp_dir().join(format!("lowbox-grants-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let profile = dir.join("p.toml");
        std::fs::write(&profile, "schema = 1\n").unwrap();
        let g = Grants::load(Some(&profile));
        let s = g.add_session("file", r"C:\ws\file.txt", "read", "tester");
        assert!(g.match_file(r"C:\ws\file.txt", false).is_some());
        assert!(g.match_file(r"C:\ws\file.txt", true).is_none());
        assert!(g.match_file(r"C:\ws\file.txt", false).unwrap().grant_id == s.grant_id);
        let a = g
            .add_always("file", r"C:\Users\x\.cargo\**", "write", "tester", vec![1, 2])
            .unwrap();
        assert!(g.match_file(r"C:\Users\x\.cargo\config.toml", true).is_some());
        assert!(g.match_file(r"C:\Users\x\hat.txt", true).is_none());
        // Persisted and reloaded.
        let g2 = Grants::load(Some(&profile));
        assert_eq!(g2.always_grants().len(), 1);
        assert_eq!(g2.always_grants()[0].grant_id, a.grant_id);
        let removed = g2.revoke(&a.grant_id).unwrap();
        assert_eq!(removed.journal_ids, vec![1, 2]);
        assert!(Grants::load(Some(&profile)).always_grants().is_empty());
        // Network grants.
        let _n = g.add_session("network", "github.com:443", "connect", "t");
        assert!(g.match_network("github.com", 443).is_some());
        assert!(g.match_network("GitHub.com", 443).is_some());
        assert!(g.match_network("github.com", 80).is_none());
        g.add_negative("file", r"c:\secret");
        assert!(g.is_negative("file", r"c:\secret"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn registry_matching() {
        let dir = std::env::temp_dir().join(format!("lowbox-grants-reg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let profile = dir.join("p.toml");
        std::fs::write(&profile, "schema = 1\n").unwrap();
        let g = Grants::load(Some(&profile));
        g.add_session("registry", r"HKCU\Software\LowboxTest", "write", "t");
        assert!(g.match_registry(r"HKCU\Software\LowboxTest", true).is_some());
        assert!(g.match_registry(r"HKCU\Software\LowboxTest\SubKey", true).is_some());
        assert!(g.match_registry(r"HKCU\Software\LowboxOther", true).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn network_wildcard() {
        assert!(network_match("*.nuget.org:443", "api.nuget.org:443"));
        assert!(!network_match("*.nuget.org:443", "evil.com:443"));
        assert!(network_match("github.com:443", "github.com:443"));
    }
}
