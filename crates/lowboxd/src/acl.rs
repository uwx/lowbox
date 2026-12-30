//! Standing and approved filesystem grants: ACL ACEs, Low mandatory labels,
//! and the journal-backed cleanup/recovery logic.

use std::ffi::c_void;

use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS, WIN32_ERROR};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, DENY_ACCESS,
    EXPLICIT_ACCESS_W, GRANT_ACCESS, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, AddAce, EqualSid, GetAce, GetAclInformation, GetLengthSid,
    GetSidSubAuthority, GetSidSubAuthorityCount, InitializeAcl, InitializeSecurityDescriptor,
    SetFileSecurityW, SetSecurityDescriptorDacl, ACCESS_ALLOWED_ACE, ACE_FLAGS, ACL,
    ACL_REVISION, ACL_SIZE_INFORMATION, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION,
    LABEL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE, PSID, SECURITY_DESCRIPTOR,
    SYSTEM_MANDATORY_LABEL_ACE,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
    READ_CONTROL, SYNCHRONIZE, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::SystemServices::SYSTEM_MANDATORY_LABEL_NO_WRITE_UP;

use crate::journal::{Intent, Journal, NewIntent};
use crate::util::{string_to_sid, wide_null};

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const SYSTEM_MANDATORY_LABEL_ACE_TYPE: u8 = 0x11;

/// Tells that a file exists and of what kind, not what it holds.
pub const MASK_ATTRIBUTES: u32 = FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
pub const MASK_READ: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
pub const MASK_WRITE: u32 =
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;
pub const MASK_DENY: u32 = MASK_WRITE;
/// Temporary rights for a session-host identity that runs the inner broker:
/// read/write/delete the workspace and manage its DACL/labels inside the host.
pub const MASK_SESSION_HOST: u32 =
    MASK_WRITE | READ_CONTROL | WRITE_DAC | WRITE_OWNER;
/// Minimal rights for an ancestor directory the session identity must traverse
/// to reach an approved target: traverse, read attributes, read control and
/// synchronize, without list/read-data.
pub const MASK_SESSION_TRAVERSE: u32 = 0x20 | 0x80 | READ_CONTROL | 0x0010_0000;

const SE_FILE_OBJECT: i32 = 1;
const LOW_INTEGRITY_RID: u32 = 0x1000;

pub struct AclManager {
    pub journal: Journal,
}

impl AclManager {
    pub fn new(journal: Journal) -> Self {
        Self { journal }
    }

    /// Journal then add an allow/deny ACE for `sid` on `path`.
    pub fn apply_ace(
        &self,
        sandbox_id: &str,
        path: &str,
        sid: &str,
        mask: u32,
        deny: bool,
        inherit: bool,
        grant_id: Option<&str>,
    ) -> Result<i64, String> {
        self.apply_ace_kind("ace", sandbox_id, path, sid, mask, deny, inherit, grant_id)
    }

    /// Like `apply_ace`, but the ACE belongs to the session host and is kept
    /// while the host is idle between sandboxes. Removed when the host shuts
    /// down. Does nothing when the ACE is already present.
    pub fn apply_ace_standing(
        &self,
        sandbox_id: &str,
        path: &str,
        sid: &str,
        mask: u32,
        deny: bool,
        inherit: bool,
    ) -> Result<(), String> {
        if !deny && already_allows(path, &[sid], mask, inherit) {
            return Ok(());
        }
        self.apply_ace_kind("ace_standing", sandbox_id, path, sid, mask, deny, inherit, None)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_ace_kind(
        &self,
        kind: &str,
        sandbox_id: &str,
        path: &str,
        sid: &str,
        mask: u32,
        deny: bool,
        inherit: bool,
        grant_id: Option<&str>,
    ) -> Result<i64, String> {
        let path = paths_norm(path)?;
        let id = self.journal.insert_intent(&NewIntent {
            sandbox_id: sandbox_id.to_string(),
            kind: kind.into(),
            path: path.clone(),
            sid: sid.to_string(),
            mask,
            ace_type: if deny { "deny".into() } else { "allow".into() },
            inherit,
            prev_label: -2,
            grant_id: grant_id.map(|s| s.to_string()),
        })?;
        match modify_dacl(&path, Some((sid, mask, deny, inherit)), None, inherit) {
            Ok(()) => {
                self.journal.set_state(id, "applied")?;
                Ok(id)
            }
            Err(e) => {
                let _ = self.journal.set_state(id, "failed");
                Err(e)
            }
        }
    }

    /// Journal then lower the mandatory label of `path` to Low (no-write-up).
    pub fn apply_low_label(
        &self,
        sandbox_id: &str,
        path: &str,
        inherit: bool,
        grant_id: Option<&str>,
    ) -> Result<i64, String> {
        let path = paths_norm(path)?;
        let prev = get_label_rid(&path)?; // -1 none
        let id = self.journal.insert_intent(&NewIntent {
            sandbox_id: sandbox_id.to_string(),
            kind: "label".into(),
            path: path.clone(),
            sid: String::new(),
            mask: 0,
            ace_type: String::new(),
            inherit,
            prev_label: prev,
            grant_id: grant_id.map(|s| s.to_string()),
        })?;
        match set_label_rid(&path, LOW_INTEGRITY_RID, inherit) {
            Ok(()) => {
                self.journal.set_state(id, "applied")?;
                Ok(id)
            }
            Err(e) => {
                let _ = self.journal.set_state(id, "failed");
                Err(e)
            }
        }
    }

    pub fn remove_intent(&self, intent: &Intent) -> Result<(), String> {
        // A change that was refused (no WRITE_DAC/WRITE_OWNER on the object)
        // has nothing to undo, and undoing it would be refused as well.
        if intent.state == "failed" {
            return self.journal.delete_intent(intent.id);
        }
        let res = match intent.kind.as_str() {
            "ace" | "ace_standing" => {
                let deny = intent.ace_type == "deny";
                modify_dacl(
                    &intent.path,
                    None,
                    Some((&intent.sid, intent.mask, deny)),
                    intent.inherit,
                )
            }
            "label" | "label_standing" => {
                if intent.prev_label == -1 || intent.prev_label == -2 {
                    remove_label(&intent.path)
                } else {
                    set_label_rid(&intent.path, intent.prev_label as u32, intent.inherit)
                }
            }
            other => Err(format!("unknown intent kind {other}")),
        };
        // Missing paths make the intent moot; drop the journal row either way
        // once the operation succeeded or the path is gone.
        match res {
            Ok(()) => {
                let _ = self.journal.delete_intent(intent.id);
                Ok(())
            }
            Err(e) => {
                if !std::path::Path::new(&intent.path).exists() {
                    let _ = self.journal.delete_intent(intent.id);
                    Ok(())
                } else {
                    Err(e)
                }
            }
        }
    }

    /// Walk a sandbox's journal in reverse and remove everything it added.
    pub fn remove_sandbox(&self, sandbox_id: &str) -> Result<(), String> {
        let mut intents = self.journal.intents_for_sandbox(sandbox_id)?;
        intents.reverse();
        let mut first_err = None;
        for i in &intents {
            if let Err(e) = self.remove_intent(i) {
                tracing::warn!(sandbox = %sandbox_id, intent = i.id, error = %e, "failed to remove journal intent");
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Remove a sandbox's own intents but keep standing host ACEs for a
    /// session that will host another sandbox.
    pub fn remove_sandbox_except_standing(&self, sandbox_id: &str) -> Result<(), String> {
        let mut intents = self.journal.intents_for_sandbox(sandbox_id)?;
        intents.retain(|i| !i.kind.ends_with("_standing"));
        intents.reverse();
        let mut first_err = None;
        for i in &intents {
            if let Err(e) = self.remove_intent(i) {
                tracing::warn!(sandbox = %sandbox_id, intent = i.id, error = %e, "failed to remove journal intent");
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn remove_grant(&self, grant_id: &str) -> Result<(), String> {
        let mut intents = self.journal.intents_for_grant(grant_id)?;
        intents.reverse();
        for i in &intents {
            self.remove_intent(i)?;
        }
        Ok(())
    }

    /// Broker startup recovery: remove every journaled ACE/label in reverse.
    pub fn recover_startup(&self) -> Result<usize, String> {
        let mut intents = self.journal.all_intents()?;
        let n = intents.len();
        intents.reverse();
        for i in &intents {
            if let Err(e) = self.remove_intent(i) {
                tracing::warn!(intent = i.id, path = %i.path, error = %e, "recovery: failed to remove intent");
            }
        }
        Ok(n)
    }
}

/// Whether `path` already grants `mask` to one of `sids`, for its whole tree if
/// `inherit`, so that adding an ACE (and walking the tree) would change nothing.
pub fn already_allows(path: &str, sids: &[&str], mask: u32, inherit: bool) -> bool {
    let Ok(sids) = sids.iter().map(|s| string_to_sid(s)).collect::<Result<Vec<_>, _>>() else {
        return false;
    };
    let wpath = wide_null(&crate::paths::to_long_path(path));
    let needed = (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) as u8;
    unsafe {
        let mut pdacl: *mut ACL = std::ptr::null_mut();
        let mut psd: *mut c_void = std::ptr::null_mut();
        let err = GetNamedSecurityInfoW(
            wpath.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut pdacl,
            std::ptr::null_mut(),
            &mut psd,
        );
        if err != ERROR_SUCCESS {
            return false;
        }
        let mut allowed = false;
        let count = if pdacl.is_null() { 0 } else { (*pdacl).AceCount as u32 };
        for i in 0..count {
            let mut pace: *mut c_void = std::ptr::null_mut();
            if GetAce(pdacl, i, &mut pace) == 0 {
                continue;
            }
            let ace = pace as *const ACCESS_ALLOWED_ACE;
            let header = (*ace).Header;
            if header.AceType == ACCESS_DENIED_ACE_TYPE {
                // Whom it hits is not worth working out; grant explicitly.
                allowed = false;
                break;
            }
            let flags = header.AceFlags;
            let sid = &(*ace).SidStart as *const u32 as PSID;
            allowed |= header.AceType == ACCESS_ALLOWED_ACE_TYPE
                && flags & windows_sys::Win32::Security::INHERIT_ONLY_ACE as u8 == 0
                && (!inherit || flags & needed == needed)
                && (*ace).Mask & mask == mask
                && sids.iter().any(|s| sid_eq_ptr(sid, s.as_psid()));
        }
        LocalFree(psd);
        allowed
    }
}

fn paths_norm(path: &str) -> Result<String, String> {
    // Paths here are already normalized DOS paths; normalize separators only.
    let p = crate::paths::normalize_dos_lexical(path)?;
    Ok(p)
}

fn sid_eq_ptr(a: PSID, b: PSID) -> bool {
    unsafe { EqualSid(a, b) != 0 }
}

/// Add or remove an ACE for `sid` on `path`. Removal matches ACEs by SID, mask
/// and allow/deny type, never by position.
pub fn modify_dacl(
    path: &str,
    add: Option<(&str, u32, bool, bool)>,
    remove: Option<(&str, u32, bool)>,
    propagate: bool,
) -> Result<(), String> {
    unsafe { modify_dacl_impl(path, add, remove, propagate) }
}

unsafe fn set_dacl_with_flag(
    wpath: *const u16,
    path: &str,
    new_dacl: *mut ACL,
    propagate: bool,
) -> Result<(), String> {
    if propagate {
        // Inheritable ACEs must reach existing children; this API performs the
        // automatic inheritance propagation (and can be slow on large trees).
        let err = SetNamedSecurityInfoW(
            wpath,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            new_dacl,
            std::ptr::null(),
        );
        if err != ERROR_SUCCESS {
            return Err(format!(
                "SetNamedSecurityInfoW({path}): {}",
                std::io::Error::from_raw_os_error(err as i32)
            ));
        }
    } else {
        // SetFileSecurityW does not walk the subtree. Use it for
        // non-inheritable ACEs so touching a large directory such as Temp or
        // the user profile is O(1).
        let mut sd: SECURITY_DESCRIPTOR = std::mem::zeroed();
        if InitializeSecurityDescriptor(&mut sd as *mut _ as *mut c_void, 1) == 0 {
            return Err(format!(
                "InitializeSecurityDescriptor({path}): {}",
                std::io::Error::last_os_error()
            ));
        }
        if SetSecurityDescriptorDacl(&mut sd as *mut _ as *mut c_void, 1, new_dacl, 0) == 0 {
            return Err(format!(
                "SetSecurityDescriptorDacl({path}): {}",
                std::io::Error::last_os_error()
            ));
        }
        if SetFileSecurityW(
            wpath,
            DACL_SECURITY_INFORMATION,
            &mut sd as *mut _ as *mut c_void,
        ) == 0
        {
            return Err(format!(
                "SetFileSecurityW({path}): {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

unsafe fn modify_dacl_impl(
    path: &str,
    add: Option<(&str, u32, bool, bool)>,
    remove: Option<(&str, u32, bool)>,
    propagate: bool,
) -> Result<(), String> {
    // Split out to keep the outer function free of unsafe blocks.
    let wpath = wide_null(&crate::paths::to_long_path(path));
    let mut pdacl: *mut ACL = std::ptr::null_mut();
    let mut psd: *mut c_void = std::ptr::null_mut();
    let err = GetNamedSecurityInfoW(
        wpath.as_ptr(),
        SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        &mut pdacl,
        std::ptr::null_mut(),
        &mut psd,
    );
    if err != ERROR_SUCCESS {
        return Err(format!(
            "GetNamedSecurityInfoW({path}): {}",
            std::io::Error::from_raw_os_error(err as i32)
        ));
    }
    let mut result: Result<(), String> = Ok(());
    if let Some((sid_str, mask, deny, inherit)) = add {
        result = (|| -> Result<(), String> {
            let sid = string_to_sid(sid_str)?;
            let ea = EXPLICIT_ACCESS_W {
                grfAccessPermissions: mask,
                grfAccessMode: if deny { DENY_ACCESS } else { GRANT_ACCESS },
                grfInheritance: if inherit {
                    OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
                } else {
                    0
                } as ACE_FLAGS,
                Trustee: TRUSTEE_W {
                    pMultipleTrustee: std::ptr::null_mut(),
                    MultipleTrusteeOperation: 0,
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: TRUSTEE_IS_UNKNOWN,
                    ptstrName: sid.as_psid() as *mut u16,
                },
            };
            let mut new_dacl: *mut ACL = std::ptr::null_mut();
            let err = SetEntriesInAclW(1, &ea, pdacl, &mut new_dacl);
            if err != ERROR_SUCCESS {
                return Err(format!(
                    "SetEntriesInAclW({path}): {}",
                    std::io::Error::from_raw_os_error(err as i32)
                ));
            }
            let set_res = set_dacl_with_flag(wpath.as_ptr(), path, new_dacl, propagate);
            if !new_dacl.is_null() {
                LocalFree(new_dacl as *mut c_void);
            }
            set_res
        })();
    }
    if result.is_ok() {
        if let Some((sid_str, mask, deny)) = remove {
            result = (|| -> Result<(), String> {
                let sid = string_to_sid(sid_str)?;
                if pdacl.is_null() {
                    return Ok(());
                }
                let mut size_info: ACL_SIZE_INFORMATION = std::mem::zeroed();
                if GetAclInformation(
                    pdacl,
                    &mut size_info as *mut _ as *mut c_void,
                    std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                ) == 0
                {
                    return Err(format!("GetAclInformation({path}) failed"));
                }
                let words = (size_info.AclBytesInUse as usize + 4 + 64) / 4 + 4;
                let mut new_buf = vec![0u32; words];
                let new_acl = new_buf.as_mut_ptr() as *mut ACL;
                if InitializeAcl(new_acl, (new_buf.len() * 4) as u32, ACL_REVISION) == 0 {
                    return Err(format!("InitializeAcl({path}) failed"));
                }
                let mut changed = false;
                for i in 0..size_info.AceCount {
                    let mut pace: *mut c_void = std::ptr::null_mut();
                    if GetAce(pdacl, i, &mut pace) == 0 {
                        continue;
                    }
                    let ace = pace as *const ACCESS_ALLOWED_ACE;
                    let header = (*ace).Header;
                    let ace_type = header.AceType;
                    let ace_size = header.AceSize as u32;
                    let is_allow = ace_type == ACCESS_ALLOWED_ACE_TYPE;
                    let is_deny = ace_type == ACCESS_DENIED_ACE_TYPE;
                    let mut should_remove = false;
                    if (is_allow && !deny) || (is_deny && deny) {
                        let ace_mask = (*ace).Mask;
                        let ace_sid = &(*ace).SidStart as *const u32 as PSID;
                        if ace_mask == mask && sid_eq_ptr(ace_sid, sid.as_psid()) {
                            should_remove = true;
                            changed = true;
                        }
                    }
                    if !should_remove
                        && AddAce(new_acl, ACL_REVISION, u32::MAX, pace as *const c_void, ace_size) == 0
                    {
                        return Err(format!("AddAce({path}) failed"));
                    }
                }
                if changed {
                    set_dacl_with_flag(wpath.as_ptr(), path, new_acl, propagate)?;
                }
                Ok(())
            })();
        }
    }
    if !psd.is_null() {
        LocalFree(psd);
    }
    result
}

/// Return the object's current mandatory label RID, or -1 if it has none.
pub fn get_label_rid(path: &str) -> Result<i32, String> {
    unsafe {
        let wpath = wide_null(&crate::paths::to_long_path(path));
        let mut psacl: *mut ACL = std::ptr::null_mut();
        let mut psd: *mut c_void = std::ptr::null_mut();
        let err = GetNamedSecurityInfoW(
            wpath.as_ptr(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut psacl,
            &mut psd,
        );
        if err != ERROR_SUCCESS {
            return Err(format!(
                "GetNamedSecurityInfoW(label {path}): {}",
                std::io::Error::from_raw_os_error(err as i32)
            ));
        }
        let out = if psacl.is_null() {
            -1
        } else {
            let mut rid = -1;
            let mut size_info: ACL_SIZE_INFORMATION = std::mem::zeroed();
            if GetAclInformation(
                psacl,
                &mut size_info as *mut _ as *mut c_void,
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            ) != 0
            {
                for i in 0..size_info.AceCount {
                    let mut pace: *mut c_void = std::ptr::null_mut();
                    if GetAce(psacl, i, &mut pace) == 0 {
                        continue;
                    }
                    let ace = pace as *const SYSTEM_MANDATORY_LABEL_ACE;
                    if (*ace).Header.AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE {
                        let sid = &(*ace).SidStart as *const u32 as PSID;
                        let cnt = *GetSidSubAuthorityCount(sid);
                        if cnt > 0 {
                            rid = *GetSidSubAuthority(sid, cnt as u32 - 1) as i32;
                        }
                    }
                }
            }
            rid
        };
        if !psd.is_null() {
            LocalFree(psd);
        }
        Ok(out)
    }
}

/// Set the mandatory label to the given RID (e.g. 0x1000 Low), inheritable when
/// `inherit` is set.
pub fn set_label_rid(path: &str, rid: u32, inherit: bool) -> Result<(), String> {
    let sid = string_to_sid(&format!("S-1-16-{rid}"))?;
    unsafe {
        let sid_len = GetLengthSid(sid.as_psid()) as usize;
        let ace_size = 8 + sid_len;
        let aligned_ace = (ace_size + 3) & !3;
        let acl_len = 8 + aligned_ace;
        let mut acl_buf = vec![0u32; (acl_len + 3) / 4];
        let acl = acl_buf.as_mut_ptr() as *mut ACL;
        if InitializeAcl(acl, (acl_buf.len() * 4) as u32, ACL_REVISION) == 0 {
            return Err("InitializeAcl(label) failed".into());
        }
        let mut ace_bytes = vec![0u8; aligned_ace];
        ace_bytes[0] = SYSTEM_MANDATORY_LABEL_ACE_TYPE;
        ace_bytes[1] = if inherit {
            (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) as u8
        } else {
            0
        };
        ace_bytes[2..4].copy_from_slice(&(ace_size as u16).to_le_bytes());
        ace_bytes[4..8].copy_from_slice(&SYSTEM_MANDATORY_LABEL_NO_WRITE_UP.to_le_bytes());
        std::ptr::copy_nonoverlapping(
            sid.0.as_ptr(),
            ace_bytes.as_mut_ptr().add(8),
            sid_len,
        );
        if AddAce(
            acl,
            ACL_REVISION,
            u32::MAX,
            ace_bytes.as_ptr() as *const c_void,
            aligned_ace as u32,
        ) == 0
        {
            return Err("AddAce(label) failed".into());
        }
        let wpath = wide_null(&crate::paths::to_long_path(path));
        let err: WIN32_ERROR = SetNamedSecurityInfoW(
            wpath.as_ptr(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
            acl,
        );
        if err != ERROR_SUCCESS {
            return Err(format!(
                "SetNamedSecurityInfoW(label {path}): {}",
                std::io::Error::from_raw_os_error(err as i32)
            ));
        }
    }
    Ok(())
}

/// Remove any mandatory label from the object (returns it to Medium default).
pub fn remove_label(path: &str) -> Result<(), String> {
    unsafe {
        let mut acl_buf = [0u32; 2];
        let acl = acl_buf.as_mut_ptr() as *mut ACL;
        if InitializeAcl(acl, 8, ACL_REVISION) == 0 {
            return Err("InitializeAcl(empty label) failed".into());
        }
        let wpath = wide_null(&crate::paths::to_long_path(path));
        let err = SetNamedSecurityInfoW(
            wpath.as_ptr(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
            acl,
        );
        if err != ERROR_SUCCESS {
            return Err(format!(
                "SetNamedSecurityInfoW(remove label {path}): {}",
                std::io::Error::from_raw_os_error(err as i32)
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("lowbox-acl-test-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn temp_journal(tag: &str) -> (PathBuf, Journal) {
        let d = temp_dir(tag);
        let j = Journal::open(&d.join("state.db")).unwrap();
        (d, j)
    }

    #[test]
    fn refused_changes_are_forgotten_without_being_undone() {
        let dir = temp_dir("refused");
        let (_, journal) = temp_journal("refused");
        let acl = AclManager::new(journal);
        let id = acl
            .journal
            .insert_intent(&NewIntent {
                sandbox_id: "sb".into(),
                kind: "ace".into(),
                path: dir.to_string_lossy().into_owned(),
                sid: "not-a-sid".into(),
                mask: MASK_READ,
                ace_type: "allow".into(),
                inherit: true,
                prev_label: -2,
                grant_id: None,
            })
            .unwrap();
        acl.journal.set_state(id, "failed").unwrap();
        acl.remove_sandbox("sb").unwrap();
        assert!(acl.journal.intents_for_sandbox("sb").unwrap().is_empty());
    }

    #[test]
    fn ace_grant_and_revoke_preserve_other_aces() {
        let (dir, journal) = temp_journal("ace");
        let am = AclManager::new(journal);
        let f = dir.join("file.txt");
        std::fs::write(&f, b"hi").unwrap();
        let path = f.to_string_lossy().to_string();
        let sid = "S-1-15-2-1";
        // Grant to ALL APPLICATION PACKAGES (valid SID not otherwise present).
        let id = am
            .apply_ace("sb_t", &path, sid, MASK_READ, false, false, None)
            .unwrap();
        assert!(id > 0);
        assert_eq!(am.journal.intents_for_sandbox("sb_t").unwrap().len(), 1);
        am.remove_sandbox("sb_t").unwrap();
        assert_eq!(am.journal.intents_for_sandbox("sb_t").unwrap().len(), 0);
        // File still exists and is readable.
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "hi");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn existing_access_is_recognized_only_when_it_covers_the_grant() {
        let dir = temp_dir("allows");
        let path = dir.to_string_lossy().to_string();
        let sid = "S-1-15-2-1";
        assert!(!already_allows(&path, &[sid], MASK_READ, true));
        modify_dacl(&path, Some((sid, MASK_READ, false, false)), None, false).unwrap();
        assert!(already_allows(&path, &[sid], MASK_READ, false));
        assert!(!already_allows(&path, &[sid], MASK_READ, true), "not inherited by children");
        modify_dacl(&path, Some((sid, MASK_READ, false, true)), None, true).unwrap();
        assert!(already_allows(&path, &["S-1-5-7", sid], MASK_READ, true));
        assert!(!already_allows(&path, &[sid], MASK_WRITE, true));
        assert!(!already_allows(&path, &["S-1-5-7"], MASK_READ, true));
        modify_dacl(&path, Some(("S-1-5-7", MASK_WRITE, true, true)), None, true).unwrap();
        assert!(!already_allows(&path, &[sid], MASK_READ, true), "a deny ACE may override it");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn label_set_and_restore() {
        let (dir, journal) = temp_journal("label");
        let am = AclManager::new(journal);
        let f = dir.join("label.txt");
        std::fs::write(&f, b"hi").unwrap();
        let path = f.to_string_lossy().to_string();
        let before = get_label_rid(&path).unwrap();
        let res = am.apply_low_label("sb_l", &path, false, None);
        match res {
            Ok(_) => {
                assert_eq!(get_label_rid(&path).unwrap(), LOW_INTEGRITY_RID as i32);
                am.remove_sandbox("sb_l").unwrap();
                assert_eq!(get_label_rid(&path).unwrap(), before);
            }
            Err(e) => {
                // Non-elevated accounts can own files but label changes may be
                // blocked by policy in some environments; don't fail the suite then.
                eprintln!("label test skipped: {e}");
                let _ = am.journal.intents_for_sandbox("sb_l");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
