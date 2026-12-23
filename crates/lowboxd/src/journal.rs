//! SQLite state journal for ACL/label intents and the audit log.

use rusqlite::{params, Connection};
use std::path::Path;
use std::sync::Mutex;

use crate::util;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intent {
    pub id: i64,
    pub sandbox_id: String,
    /// "ace" or "label"
    pub kind: String,
    pub path: String,
    pub sid: String,
    pub mask: u32,
    /// "allow" or "deny"
    pub ace_type: String,
    pub inherit: bool,
    /// -2 unknown, -1 none, >=0 previous label RID
    pub prev_label: i32,
    pub grant_id: Option<String>,
    pub state: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct NewIntent {
    pub sandbox_id: String,
    pub kind: String,
    pub path: String,
    pub sid: String,
    pub mask: u32,
    pub ace_type: String,
    pub inherit: bool,
    pub prev_label: i32,
    pub grant_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct AuditEntry {
    pub sandbox_id: Option<String>,
    pub actor: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub access: Option<String>,
    pub decision: Option<String>,
    pub reason: Option<String>,
    pub detail: Option<String>,
}

pub struct Journal {
    conn: Mutex<Connection>,
}

impl Journal {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create journal dir {}: {e}", parent.display()))?;
        }
        let conn = Connection::open(path).map_err(|e| format!("open journal: {e}"))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| format!("journal WAL: {e}"))?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(|e| format!("journal sync: {e}"))?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS intents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sandbox_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                sid TEXT NOT NULL DEFAULT '',
                mask INTEGER NOT NULL DEFAULT 0,
                ace_type TEXT NOT NULL DEFAULT 'allow',
                inherit INTEGER NOT NULL DEFAULT 0,
                prev_label INTEGER NOT NULL DEFAULT -2,
                grant_id TEXT,
                state TEXT NOT NULL DEFAULT 'intent',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_intents_sandbox ON intents(sandbox_id);
            CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                sandbox_id TEXT,
                actor TEXT,
                action TEXT NOT NULL,
                target TEXT,
                access TEXT,
                decision TEXT,
                reason TEXT,
                detail TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_audit_sandbox ON audit(sandbox_id);
            "#,
        )
        .map_err(|e| format!("journal schema: {e}"))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn insert_intent(&self, ni: &NewIntent) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO intents (sandbox_id, kind, path, sid, mask, ace_type, inherit, prev_label, grant_id, state, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'intent', ?10)",
            params![
                ni.sandbox_id,
                ni.kind,
                ni.path,
                ni.sid,
                ni.mask as i64,
                ni.ace_type,
                if ni.inherit { 1 } else { 0 },
                ni.prev_label,
                ni.grant_id,
                util::now_rfc3339(),
            ],
        )
        .map_err(|e| format!("journal insert intent: {e}"))?;
        Ok(conn.last_insert_rowid())
    }

    pub fn set_state(&self, id: i64, state: &str) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE intents SET state = ?2 WHERE id = ?1",
            params![id, state],
        )
        .map_err(|e| format!("journal set state: {e}"))?;
        Ok(())
    }

    pub fn set_prev_label(&self, id: i64, prev_label: i32) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE intents SET prev_label = ?2 WHERE id = ?1",
            params![id, prev_label],
        )
        .map_err(|e| format!("journal set prev label: {e}"))?;
        Ok(())
    }

    pub fn set_grant_id(&self, id: i64, grant_id: &str) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE intents SET grant_id = ?2 WHERE id = ?1",
            params![id, grant_id],
        )
        .map_err(|e| format!("journal set grant id: {e}"))?;
        Ok(())
    }

    pub fn delete_intent(&self, id: i64) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM intents WHERE id = ?1", params![id])
            .map_err(|e| format!("journal delete intent: {e}"))?;
        Ok(())
    }

    pub fn intents_for_sandbox(&self, sandbox_id: &str) -> Result<Vec<Intent>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT id, sandbox_id, kind, path, sid, mask, ace_type, inherit, prev_label, grant_id, state, created_at FROM intents WHERE sandbox_id = ?1 ORDER BY id ASC")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![sandbox_id], row_to_intent)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn all_intents(&self) -> Result<Vec<Intent>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT id, sandbox_id, kind, path, sid, mask, ace_type, inherit, prev_label, grant_id, state, created_at FROM intents ORDER BY id ASC")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], row_to_intent)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn intents_for_grant(&self, grant_id: &str) -> Result<Vec<Intent>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT id, sandbox_id, kind, path, sid, mask, ace_type, inherit, prev_label, grant_id, state, created_at FROM intents WHERE grant_id = ?1 ORDER BY id ASC")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![grant_id], row_to_intent)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn audit(&self, e: &AuditEntry) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO audit (ts, sandbox_id, actor, action, target, access, decision, reason, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                util::now_rfc3339(),
                e.sandbox_id,
                e.actor,
                e.action,
                e.target,
                e.access,
                e.decision,
                e.reason,
                e.detail,
            ],
        )
        .map_err(|e| format!("journal audit: {e}"))?;
        Ok(())
    }

    pub fn audit_count(&self) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row("SELECT COUNT(*) FROM audit", [], |r| r.get(0))
            .map_err(|e| e.to_string())
    }
}

fn row_to_intent(r: &rusqlite::Row<'_>) -> rusqlite::Result<Intent> {
    Ok(Intent {
        id: r.get(0)?,
        sandbox_id: r.get(1)?,
        kind: r.get(2)?,
        path: r.get(3)?,
        sid: r.get(4)?,
        mask: r.get::<_, i64>(5)? as u32,
        ace_type: r.get(6)?,
        inherit: r.get::<_, i64>(7)? != 0,
        prev_label: r.get(8)?,
        grant_id: r.get(9)?,
        state: r.get(10)?,
        created_at: r.get(11)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intent_lifecycle_and_audit() {
        let dir = std::env::temp_dir().join(format!("lowbox-journal-test-{}", std::process::id()));
        let _ = std::fs::remove_file(dir.join("state.db"));
        let _ = std::fs::remove_dir_all(&dir);
        let j = Journal::open(&dir.join("state.db")).unwrap();
        let id1 = j
            .insert_intent(&NewIntent {
                sandbox_id: "sb_1".into(),
                kind: "ace".into(),
                path: r"C:\ws".into(),
                sid: "S-1-15-2-1".into(),
                mask: 0x1200a9,
                ace_type: "allow".into(),
                inherit: true,
                prev_label: -2,
                grant_id: None,
            })
            .unwrap();
        let id2 = j
            .insert_intent(&NewIntent {
                sandbox_id: "sb_1".into(),
                kind: "label".into(),
                path: r"C:\ws".into(),
                sid: String::new(),
                mask: 0,
                ace_type: String::new(),
                inherit: true,
                prev_label: 0,
                grant_id: None,
            })
            .unwrap();
        j.set_state(id1, "applied").unwrap();
        j.set_grant_id(id1, "gr_1").unwrap();
        let list = j.intents_for_sandbox("sb_1").unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].state, "applied");
        assert_eq!(list[0].grant_id.as_deref(), Some("gr_1"));
        assert_eq!(list[1].kind, "label");
        assert_eq!(j.intents_for_grant("gr_1").unwrap().len(), 1);
        j.delete_intent(id1).unwrap();
        assert_eq!(j.intents_for_sandbox("sb_1").unwrap().len(), 1);
        j.audit(&AuditEntry {
            sandbox_id: Some("sb_1".into()),
            actor: Some("test".into()),
            action: "deny".into(),
            target: Some(r"C:\Users\x\.ssh".into()),
            access: Some("read".into()),
            decision: Some("deny".into()),
            reason: Some("deny_rule".into()),
            detail: None,
        })
        .unwrap();
        assert_eq!(j.audit_count().unwrap(), 1);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = id2;
    }
}
