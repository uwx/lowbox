//! Policy profile parsing, validation, glob matching and inject rules.

use globset::{GlobBuilder, GlobMatcher};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::paths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Appcontainer,
    Lpac,
    Restricted,
}

impl Tier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Tier::Appcontainer => "appcontainer",
            Tier::Lpac => "lpac",
            Tier::Restricted => "restricted",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnDenied {
    Prompt,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbePolicy {
    DenyQuietly,
    Prompt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UncPolicy {
    Deny,
    Prompt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    None,
    Filtered,
    Full,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkUnknown {
    Prompt,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopMode {
    Inherit,
    Private,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardPolicy {
    None,
    Read,
    Write,
    Both,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InjectMode {
    Hook,
    Skip,
}

fn default_tier() -> Tier {
    Tier::Appcontainer
}
fn default_on_denied() -> OnDenied {
    OnDenied::Prompt
}
fn default_probe() -> ProbePolicy {
    ProbePolicy::DenyQuietly
}
fn default_unc() -> UncPolicy {
    UncPolicy::Deny
}
fn default_max_tree_entries() -> u64 {
    200_000
}
fn default_network_mode() -> NetworkMode {
    NetworkMode::None
}
fn default_network_unknown() -> NetworkUnknown {
    NetworkUnknown::Prompt
}
fn default_desktop() -> DesktopMode {
    DesktopMode::Private
}
fn default_clipboard() -> ClipboardPolicy {
    ClipboardPolicy::None
}
fn default_max_processes() -> u32 {
    64
}
fn default_memory_limit_mb() -> u64 {
    8192
}
fn default_cpu_rate() -> u32 {
    80
}
fn default_timeout_ms() -> u64 {
    600_000
}
fn default_true() -> bool {
    true
}
fn default_inherit() -> Vec<String> {
    vec![
        "PATH".into(),
        "SystemRoot".into(),
        "PATHEXT".into(),
        "ComSpec".into(),
    ]
}
fn default_env_set() -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert("TEMP".into(), "${SANDBOX_HOME}/tmp".into());
    m.insert("TMP".into(), "${SANDBOX_HOME}/tmp".into());
    m.insert("APPDATA".into(), "${SANDBOX_HOME}/appdata".into());
    m.insert("LOCALAPPDATA".into(), "${SANDBOX_HOME}/localappdata".into());
    m.insert("CARGO_HOME".into(), "${SANDBOX_HOME}/cargo".into());
    m.insert("npm_config_cache".into(), "${SANDBOX_HOME}/npm".into());
    m
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    #[serde(default = "default_schema")]
    pub schema: u32,
    #[serde(default)]
    pub sandbox: SandboxSection,
    #[serde(default)]
    pub host: HostSection,
    #[serde(default)]
    pub filesystem: FilesystemSection,
    #[serde(default)]
    pub registry: RegistrySection,
    #[serde(default)]
    pub network: NetworkSection,
    #[serde(default)]
    pub process: ProcessSection,
    #[serde(default)]
    pub ui: UiSection,
    #[serde(default)]
    pub env: EnvSection,
    #[serde(default)]
    pub inject: Vec<InjectRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_timeout_ms: Option<u64>,
    #[serde(default)]
    pub approvals: ApprovalsSection,
}

fn default_schema() -> u32 {
    1
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            schema: 1,
            sandbox: Default::default(),
            host: Default::default(),
            filesystem: Default::default(),
            registry: Default::default(),
            network: Default::default(),
            process: Default::default(),
            ui: Default::default(),
            env: Default::default(),
            inject: Vec::new(),
            approval_timeout_ms: None,
            approvals: Default::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxSection {
    #[serde(default = "default_profile_name")]
    pub name: String,
    #[serde(default = "default_tier")]
    pub tier: Tier,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

fn default_profile_name() -> String {
    "default".into()
}

impl Default for SandboxSection {
    fn default() -> Self {
        Self {
            name: default_profile_name(),
            tier: default_tier(),
            capabilities: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostSection {
    /// local | mxc-session | windows-sandbox | windows-container
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Windows container image (windows-container only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Windows container isolation: default | process | hyperv.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilesystemSection {
    #[serde(default)]
    pub read: Vec<String>,
    #[serde(default)]
    pub write: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default = "default_on_denied")]
    pub on_denied: OnDenied,
    #[serde(default = "default_probe")]
    pub probe: ProbePolicy,
    #[serde(default = "default_unc")]
    pub unc: UncPolicy,
    /// Refuse roots holding more files and folders than this in total, since
    /// granting one rewrites the ACL of everything below it. 0 means no limit.
    #[serde(default = "default_max_tree_entries")]
    pub max_tree_entries: u64,
}

impl Default for FilesystemSection {
    fn default() -> Self {
        Self {
            read: Vec::new(),
            write: Vec::new(),
            deny: Vec::new(),
            on_denied: default_on_denied(),
            probe: default_probe(),
            unc: default_unc(),
            max_tree_entries: default_max_tree_entries(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrySection {
    #[serde(default)]
    pub read: Vec<String>,
    #[serde(default)]
    pub write: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default = "default_on_denied")]
    pub on_denied: OnDenied,
}

impl Default for RegistrySection {
    fn default() -> Self {
        Self {
            read: Vec::new(),
            write: Vec::new(),
            deny: Vec::new(),
            on_denied: default_on_denied(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSection {
    #[serde(default = "default_network_mode")]
    pub mode: NetworkMode,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default = "default_network_unknown")]
    pub on_unknown: NetworkUnknown,
    /// Explicit loopback ports to permit through WFP (besides the broker proxy).
    #[serde(default)]
    pub loopback_ports: Vec<u16>,
}

impl Default for NetworkSection {
    fn default() -> Self {
        Self {
            mode: default_network_mode(),
            allow: Vec::new(),
            on_unknown: default_network_unknown(),
            loopback_ports: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessSection {
    #[serde(default = "default_max_processes")]
    pub max_processes: u32,
    #[serde(default = "default_memory_limit_mb")]
    pub memory_limit_mb: u64,
    #[serde(default = "default_cpu_rate")]
    pub cpu_rate_percent: u32,
    #[serde(default = "default_timeout_ms")]
    pub default_timeout_ms: u64,
    #[serde(default = "default_true")]
    pub inject_children: bool,
    /// Block every Win32k system call (appcontainer/lpac). Programs that load
    /// `user32` (git, shells, GUI tools) cannot start when set.
    #[serde(default)]
    pub disable_win32k: bool,
}

impl Default for ProcessSection {
    fn default() -> Self {
        Self {
            max_processes: default_max_processes(),
            memory_limit_mb: default_memory_limit_mb(),
            cpu_rate_percent: default_cpu_rate(),
            default_timeout_ms: default_timeout_ms(),
            inject_children: default_true(),
            disable_win32k: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiSection {
    #[serde(default = "default_desktop")]
    pub desktop: DesktopMode,
    #[serde(default = "default_clipboard")]
    pub clipboard: ClipboardPolicy,
}

impl Default for UiSection {
    fn default() -> Self {
        Self {
            desktop: default_desktop(),
            clipboard: default_clipboard(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvSection {
    #[serde(default = "default_inherit")]
    pub inherit: Vec<String>,
    #[serde(default = "default_env_set")]
    pub set: BTreeMap<String, String>,
}

impl Default for EnvSection {
    fn default() -> Self {
        Self {
            inherit: default_inherit(),
            set: default_env_set(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApprovalsSection {
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InjectRule {
    #[serde(default)]
    pub image: Vec<String>,
    #[serde(default)]
    pub args_exclude: Vec<String>,
    #[serde(default = "default_inject_mode")]
    pub mode: InjectMode,
}

fn default_inject_mode() -> InjectMode {
    InjectMode::Hook
}

pub fn parse_profile(text: &str) -> Result<Profile, String> {
    let trimmed = text.trim_start();
    let p: Profile = if trimmed.starts_with('{') {
        serde_json::from_str(text).map_err(|e| format!("profile JSON: {e}"))?
    } else {
        toml::from_str(text).map_err(|e| format!("profile TOML: {e}"))?
    };
    validate_profile(&p)?;
    Ok(p)
}

pub fn validate_profile(p: &Profile) -> Result<(), String> {
    if p.schema != 1 {
        return Err(format!("unsupported profile schema {} (expected 1)", p.schema));
    }
    if p.sandbox.name.trim().is_empty() {
        return Err("sandbox.name must not be empty".into());
    }
    if p.process.max_processes == 0 {
        return Err("process.max_processes must be > 0".into());
    }
    if p.process.cpu_rate_percent == 0 || p.process.cpu_rate_percent > 100 {
        return Err("process.cpu_rate_percent must be in 1..=100".into());
    }
    if p.process.default_timeout_ms == 0 {
        return Err("process.default_timeout_ms must be > 0".into());
    }
    if let Some(kind) = &p.host.kind {
        match kind.as_str() {
            "local" | "mxc-session" | "windows-sandbox" | "windows-container" => {}
            other => {
                return Err(format!(
                    "host.kind must be local, mxc-session, windows-sandbox or windows-container, got {other:?}"
                ))
            }
        }
    }
    if let Some(isolation) = &p.host.isolation {
        match isolation.as_str() {
            "default" | "process" | "hyperv" => {}
            other => {
                return Err(format!(
                    "host.isolation must be default, process or hyperv, got {other:?}"
                ))
            }
        }
    }
    if let Some(image) = &p.host.image {
        if image.trim().is_empty() {
            return Err("host.image must not be empty".into());
        }
    }
    for rule in &p.inject {
        if rule.image.is_empty() {
            return Err("inject rule needs at least one image".into());
        }
        for pat in &rule.args_exclude {
            compile_glob(pat)?;
        }
    }
    for entry in &p.network.allow {
        validate_host_port_pattern(entry)?;
    }
    for entry in p
        .registry
        .read
        .iter()
        .chain(p.registry.write.iter())
        .chain(p.registry.deny.iter())
    {
        validate_registry_pattern(entry)?;
    }
    Ok(())
}

pub fn validate_registry_pattern(entry: &str) -> Result<(), String> {
    let norm = entry.trim().replace('\\', "/");
    let upper = norm.to_ascii_uppercase();
    let hive_ok = upper == "HKLM"
        || upper.starts_with("HKLM/")
        || upper == "HKCU"
        || upper.starts_with("HKCU/")
        || upper == "HKU"
        || upper.starts_with("HKU/");
    if !hive_ok {
        return Err(format!(
            "registry pattern {entry:?} must start with HKLM\\, HKCU\\ or HKU\\"
        ));
    }
    if norm.contains("//") || norm.ends_with('/') {
        return Err(format!("registry pattern {entry:?} has empty segment"));
    }
    Ok(())
}

fn validate_host_port_pattern(entry: &str) -> Result<(), String> {
    let (host, port) = entry
        .rsplit_once(':')
        .ok_or_else(|| format!("network allow entry {entry:?} must be host:port"))?;
    if host.is_empty() {
        return Err(format!("network allow entry {entry:?} has empty host"));
    }
    port.parse::<u16>()
        .map_err(|_| format!("network allow entry {entry:?} has invalid port"))?;
    Ok(())
}

/// Forward-slash path used for registry glob matching.
pub fn registry_match_path(canonical: &str) -> String {
    canonical.replace('\\', "/")
}

/// Compile a case-insensitive glob where `*` does not cross `/` and `**` does.
pub fn compile_glob(pattern: &str) -> Result<GlobMatcher, String> {
    let pat = normalize_pattern_syntax(pattern);
    GlobBuilder::new(&pat)
        .case_insensitive(true)
        .literal_separator(true)
        .backslash_escape(false)
        .build()
        .map(|g| g.compile_matcher())
        .map_err(|e| format!("invalid glob {pattern:?}: {e}"))
}

fn normalize_pattern_syntax(pattern: &str) -> String {
    pattern.replace('\\', "/")
}

#[derive(Debug, Clone)]
struct CompiledRule {
    source: String,
    matcher: GlobMatcher,
}

impl CompiledRule {
    fn matches_path(&self, glob_path: &str) -> bool {
        self.matcher.is_match(glob_path)
            || self.matcher.is_match(format!("{glob_path}/"))
    }
}

#[derive(Debug, Clone)]
struct CompiledInjectRule {
    image: Vec<String>,
    args_exclude: Vec<GlobMatcher>,
    mode: InjectMode,
}

/// A profile expanded for one sandbox (workspace and home substituted).
#[derive(Debug, Clone)]
pub struct Policy {
    pub profile: Profile,
    pub profile_name: String,
    pub workspace: String,
    pub home: String,
    read: Vec<CompiledRule>,
    write: Vec<CompiledRule>,
    deny: Vec<CompiledRule>,
    registry_read: Vec<CompiledRule>,
    registry_write: Vec<CompiledRule>,
    registry_deny: Vec<CompiledRule>,
    network_allow: Vec<CompiledRule>,
    inject_rules: Vec<CompiledInjectRule>,
    pub expanded_read: Vec<String>,
    pub expanded_write: Vec<String>,
    pub expanded_deny: Vec<String>,
    pub expanded_registry_read: Vec<String>,
    pub expanded_registry_write: Vec<String>,
    pub expanded_registry_deny: Vec<String>,
    pub expanded_network_allow: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileRule {
    Deny(String),
    Allow { write: bool, rule: String },
    None,
}

impl Policy {
    pub fn compile(profile: Profile, profile_name: String, workspace: &str, home: &str) -> Result<Self, String> {
        let mut vars = BTreeMap::new();
        vars.insert("WORKSPACE".to_string(), workspace.to_string());
        vars.insert("SANDBOX_HOME".to_string(), home.to_string());

        let expand = |pat: &str| expand_pattern(pat, workspace, &vars);
        let build = |pats: &[String], out: &mut Vec<String>| -> Result<Vec<CompiledRule>, String> {
            let mut rules = Vec::new();
            for pat in pats {
                let expanded = expand(pat)?;
                let matcher = compile_glob(&expanded)?;
                out.push(expanded.clone());
                rules.push(CompiledRule {
                    source: expanded,
                    matcher,
                });
            }
            Ok(rules)
        };
        let build_network = |pats: &[String], out: &mut Vec<String>| -> Result<Vec<CompiledRule>, String> {
            let mut rules = Vec::new();
            for pat in pats {
                let expanded = expand_variables(pat, &vars)?;
                let matcher = compile_glob(&expanded)?;
                out.push(expanded.clone());
                rules.push(CompiledRule {
                    source: expanded,
                    matcher,
                });
            }
            Ok(rules)
        };

        let mut expanded_read = Vec::new();
        let mut expanded_write = Vec::new();
        let mut expanded_deny = Vec::new();
        let mut expanded_network_allow = Vec::new();
        let read = build(&profile.filesystem.read, &mut expanded_read)?;
        let write = build(&profile.filesystem.write, &mut expanded_write)?;
        let deny = build(&profile.filesystem.deny, &mut expanded_deny)?;
        let network_allow = build_network(&profile.network.allow, &mut expanded_network_allow)?;

        let mut expanded_registry_read = Vec::new();
        let mut expanded_registry_write = Vec::new();
        let mut expanded_registry_deny = Vec::new();
        let build_registry = |pats: &[String], out: &mut Vec<String>| -> Result<Vec<CompiledRule>, String> {
            let mut rules = Vec::new();
            for pat in pats {
                validate_registry_pattern(pat)?;
                let expanded = expand_variables(pat, &vars)?.replace('\\', "/");
                let matcher = compile_glob(&expanded)?;
                out.push(expanded.clone());
                rules.push(CompiledRule {
                    source: expanded,
                    matcher,
                });
            }
            Ok(rules)
        };
        let registry_read = build_registry(&profile.registry.read, &mut expanded_registry_read)?;
        let registry_write = build_registry(&profile.registry.write, &mut expanded_registry_write)?;
        let registry_deny = build_registry(&profile.registry.deny, &mut expanded_registry_deny)?;
        for pat in expanded_registry_read.iter().chain(expanded_registry_write.iter()) {
            if paths::registry_grant_is_protected(pat) {
                return Err(format!(
                    "standing registry rule {pat:?} targets a protected hive root; use a specific key"
                ));
            }
        }

        // Refuse standing grants on protected roots.
        for p in &expanded_read {
            check_not_protected(p)?;
        }
        for p in &expanded_write {
            check_not_protected(p)?;
        }

        let mut inject_rules = Vec::new();
        for r in &profile.inject {
            let mut ex = Vec::new();
            for pat in &r.args_exclude {
                ex.push(compile_glob(pat)?);
            }
            inject_rules.push(CompiledInjectRule {
                image: r.image.clone(),
                args_exclude: ex,
                mode: r.mode.clone(),
            });
        }

        Ok(Self {
            profile,
            profile_name,
            workspace: workspace.to_string(),
            home: home.to_string(),
            read,
            write,
            deny,
            registry_read,
            registry_write,
            registry_deny,
            network_allow,
            inject_rules,
            expanded_read,
            expanded_write,
            expanded_deny,
            expanded_registry_read,
            expanded_registry_write,
            expanded_registry_deny,
            expanded_network_allow,
        })
    }

    pub fn approval_timeout_ms(&self) -> u64 {
        self.profile
            .approval_timeout_ms
            .or(self.profile.approvals.timeout_ms)
            .unwrap_or(lowbox_proto::DEFAULT_APPROVAL_TIMEOUT_MS)
    }

    /// Evaluate deny + standing read/write rules for a normalized DOS path.
    pub fn check_file(&self, dos_path: &str, need_write: bool) -> FileRule {
        let gp = paths::glob_path(dos_path);
        for r in &self.deny {
            if r.matches_path(&gp) {
                return FileRule::Deny(r.source.clone());
            }
        }
        for r in &self.write {
            if r.matches_path(&gp) {
                return FileRule::Allow {
                    write: true,
                    rule: r.source.clone(),
                };
            }
        }
        if !need_write {
            for r in &self.read {
                if r.matches_path(&gp) {
                    return FileRule::Allow {
                        write: false,
                        rule: r.source.clone(),
                    };
                }
            }
        }
        FileRule::None
    }

    /// True if the path is denied by a deny rule (wins over everything).
    pub fn deny_rule(&self, dos_path: &str) -> Option<String> {
        let gp = paths::glob_path(dos_path);
        self.deny
            .iter()
            .find(|r| r.matches_path(&gp))
            .map(|r| r.source.clone())
    }

    /// Evaluate deny + standing rules for a canonical registry key path
    /// (`HKLM\\...`, `HKCU\\...`, `HKU\\<sid>\\...`).
    pub fn check_registry(&self, canonical: &str, need_write: bool) -> FileRule {
        let gp = registry_match_path(canonical);
        for r in &self.registry_deny {
            if r.matches_path(&gp) {
                return FileRule::Deny(r.source.clone());
            }
        }
        for r in &self.registry_write {
            if r.matches_path(&gp) {
                return FileRule::Allow {
                    write: true,
                    rule: r.source.clone(),
                };
            }
        }
        if !need_write {
            for r in &self.registry_read {
                if r.matches_path(&gp) {
                    return FileRule::Allow {
                        write: false,
                        rule: r.source.clone(),
                    };
                }
            }
        }
        FileRule::None
    }

    pub fn registry_deny_rule(&self, canonical: &str) -> Option<String> {
        let gp = registry_match_path(canonical);
        self.registry_deny
            .iter()
            .find(|r| r.matches_path(&gp))
            .map(|r| r.source.clone())
    }

    /// Standing write/read coverage (no deny check).
    pub fn standing(&self, dos_path: &str, need_write: bool) -> FileRule {
        let gp = paths::glob_path(dos_path);
        for r in &self.write {
            if r.matches_path(&gp) {
                return FileRule::Allow {
                    write: true,
                    rule: r.source.clone(),
                };
            }
        }
        if !need_write {
            for r in &self.read {
                if r.matches_path(&gp) {
                    return FileRule::Allow {
                        write: false,
                        rule: r.source.clone(),
                    };
                }
            }
        }
        FileRule::None
    }

    pub fn network_allowed(&self, host: &str, port: u16) -> bool {
        let hp = format!("{}:{}", host.to_ascii_lowercase(), port);
        self.network_allow.iter().any(|r| r.matcher.is_match(&hp))
    }

    pub fn network_allow_rule(&self, host: &str, port: u16) -> Option<String> {
        let hp = format!("{}:{}", host.to_ascii_lowercase(), port);
        self.network_allow
            .iter()
            .find(|r| r.matcher.is_match(&hp))
            .map(|r| r.source.clone())
    }

    /// Whether `folder` lies above the workspace or a folder the profile grants.
    /// Programs list those to look up the case or existence of their own path.
    pub fn is_above_granted(&self, folder: &str) -> bool {
        let key = format!("{}\\", paths::match_key(folder).trim_end_matches('\\'));
        self.expanded_read
            .iter()
            .chain(&self.expanded_write)
            .filter_map(|pattern| paths::static_root(pattern))
            .any(|root| paths::match_key(&root).trim_end_matches('\\').starts_with(&key))
    }

    /// Every folder for which `is_above_granted` holds, without the drive roots.
    pub fn folders_above_granted(&self) -> std::collections::BTreeSet<String> {
        self.expanded_read
            .iter()
            .chain(&self.expanded_write)
            .filter_map(|pattern| paths::static_root(pattern))
            .flat_map(|root| {
                let above = std::path::Path::new(&root).ancestors().skip(1);
                above.filter(|p| p.parent().is_some()).map(|p| p.display().to_string()).collect::<Vec<_>>()
            })
            .collect()
    }

    /// First matching inject rule for an image/args pair. Default is Hook.
    pub fn inject_mode(&self, image_path: &str, args: &[String]) -> InjectMode {
        let base = image_path
            .rsplit(|c| c == '\\' || c == '/')
            .next()
            .unwrap_or(image_path)
            .to_ascii_lowercase();
        let full = image_path.replace('/', "\\").to_ascii_lowercase();
        for r in &self.inject_rules {
            let image_match = r.image.iter().any(|pat| {
                let p = pat.replace('/', "\\").to_ascii_lowercase();
                if p.contains('\\') {
                    full == p || full.ends_with(&format!("\\{p}"))
                } else {
                    base == p
                }
            });
            if !image_match {
                continue;
            }
            let excluded = r.args_exclude.iter().any(|m| args.iter().any(|a| m.is_match(a)));
            if excluded {
                continue;
            }
            return r.mode.clone();
        }
        InjectMode::Hook
    }
}

fn check_not_protected(pattern: &str) -> Result<(), String> {
    if let Some(root) = paths::static_root(pattern) {
        if let Some(name) = paths::protected_root_name(&root) {
            return Err(format!(
                "refusing standing grant on {} root ({}) for pattern {:?}; grant a narrower path",
                name, root, pattern
            ));
        }
    }
    Ok(())
}

/// Expand `${VAR}` and `%VAR%` references and normalize separators.
fn expand_variables(pat: &str, vars: &BTreeMap<String, String>) -> Result<String, String> {
    let mut out = String::new();
    let bytes = pat.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 2 < bytes.len() && bytes[i] == b'$' && bytes[i + 1] == b'{' {
            if let Some(end) = pat[i + 2..].find('}') {
                let name = &pat[i + 2..i + 2 + end];
                out.push_str(&lookup_var(name, vars)?);
                i = i + 2 + end + 1;
                continue;
            }
        }
        if bytes[i] == b'%' {
            if let Some(end) = pat[i + 1..].find('%') {
                if end > 0 {
                    let name = &pat[i + 1..i + 1 + end];
                    if let Ok(v) = lookup_var(name, vars) {
                        out.push_str(&v);
                        i = i + 1 + end + 1;
                        continue;
                    }
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    Ok(out)
}

pub fn expand_pattern(
    pat: &str,
    workspace: &str,
    vars: &BTreeMap<String, String>,
) -> Result<String, String> {
    let out = expand_variables(pat, vars)?;
    let mut p = out.replace('\\', "/");
    while p.contains("//") && !p.starts_with("//") {
        p = p.replace("//", "/");
    }
    // Uppercase drive letter.
    if p.len() >= 2 && p.as_bytes()[1] == b':' && p.as_bytes()[0].is_ascii_alphabetic() {
        let mut c = p.as_bytes().to_vec();
        c[0] = c[0].to_ascii_uppercase();
        p = String::from_utf8(c).unwrap_or(p);
    }
    // Relative patterns: `**/...` stays a suffix matcher; others are workspace-relative.
    let absolute = (p.len() >= 3
        && p.as_bytes()[1] == b':'
        && p.as_bytes()[2] == b'/')
        || p.starts_with("//");
    if !absolute && !p.starts_with("**") {
        let ws = workspace.replace('\\', "/");
        p = format!("{}/{}", ws.trim_end_matches('/'), p.trim_start_matches('/'));
    }
    Ok(p)
}

fn lookup_var(name: &str, vars: &BTreeMap<String, String>) -> Result<String, String> {
    if let Some(v) = vars.get(name) {
        return Ok(v.clone());
    }
    if let Ok(v) = std::env::var(name) {
        return Ok(v);
    }
    let upper = name.to_ascii_uppercase();
    if let Some(v) = vars.get(&upper) {
        return Ok(v.clone());
    }
    Err(format!(
        "unknown variable ${{{name}}} in profile (use ${{WORKSPACE}} or ${{SANDBOX_HOME}})"
    ))
}

/// Expand env values like `${WORKSPACE}` / `${SANDBOX_HOME}` without glob checks.
pub fn expand_value(value: &str, workspace: &str, home: &str) -> String {
    let mut vars = BTreeMap::new();
    vars.insert("WORKSPACE".to_string(), workspace.to_string());
    vars.insert("SANDBOX_HOME".to_string(), home.to_string());
    let mut out = String::new();
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 2 < bytes.len() && bytes[i] == b'$' && bytes[i + 1] == b'{' {
            if let Some(end) = value[i + 2..].find('}') {
                let name = &value[i + 2..i + 2 + end];
                if let Ok(v) = lookup_var(name, &vars) {
                    out.push_str(&v);
                    i = i + 2 + end + 1;
                    continue;
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// Resolve profile source: either inline policy or a profile name/path.
/// Returns (profile, profile_name, profile_path_for_grants).
pub fn load_profile(
    profiles_dir: &Path,
    profile_arg: Option<&str>,
    inline_policy: Option<&str>,
) -> Result<(Profile, String, Option<PathBuf>), String> {
    if let Some(text) = inline_policy {
        let p = parse_profile(text)?;
        let name = profile_arg
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty() && !s.contains(['/', '\\']) && !s.ends_with(".toml"))
            .unwrap_or_else(|| p.sandbox.name.clone());
        let name = sanitize_profile_name(&name);
        let path = profiles_dir.join(format!("{name}.toml"));
        return Ok((p, name, Some(path)));
    }
    let arg = profile_arg.ok_or("one of profile or policy is required")?;
    let direct = PathBuf::from(arg);
    let path = if direct.is_file() {
        direct
    } else {
        profiles_dir.join(format!("{arg}.toml"))
    };
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read profile {}: {e}", path.display()))?;
    let p = parse_profile(&text)?;
    let name = sanitize_profile_name(
        path.file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&p.sandbox.name),
    );
    Ok((p, name, Some(path)))
}

/// Sanitize a profile/sandbox name for use in `lowbox.<name>`.
pub fn sanitize_profile_name(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    if out.is_empty() {
        out = "default".into();
    }
    out.truncate(48);
    out
}

/// The AppContainer profile name: `lowbox.<name>`.
pub fn appcontainer_name(profile_name: &str) -> String {
    let suffix = sanitize_profile_name(profile_name);
    let max_suffix = 64usize.saturating_sub("lowbox.".len());
    format!("lowbox.{}", &suffix[..suffix.len().min(max_suffix)])
}

pub fn profile_file_for_grants(path: &Path) -> PathBuf {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("profile");
    path.with_file_name(format!("{stem}.grants.toml"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
schema = 1

[sandbox]
name = "godot-dev"
tier = "appcontainer"
capabilities = []

[filesystem]
read  = ["C:/Program Files/Godot/**", "${WORKSPACE}/**"]
write = ["${WORKSPACE}/**", "${SANDBOX_HOME}/**"]
deny  = ["${USERPROFILE}/.ssh/**", "**/.env", "**/*.pfx"]
on_denied = "prompt"
probe = "deny_quietly"
unc = "deny"

[network]
mode = "filtered"
allow = ["github.com:443", "*.nuget.org:443", "crates.io:443"]
on_unknown = "prompt"

[process]
max_processes = 64
memory_limit_mb = 8192
cpu_rate_percent = 80
default_timeout_ms = 600000
inject_children = true

[ui]
desktop = "private"
clipboard = "none"

[env]
inherit = ["PATH", "SystemRoot", "PATHEXT", "ComSpec"]
set = { TEMP = "${SANDBOX_HOME}/tmp", TMP = "${SANDBOX_HOME}/tmp", APPDATA = "${SANDBOX_HOME}/appdata", LOCALAPPDATA = "${SANDBOX_HOME}/localappdata", CARGO_HOME = "${SANDBOX_HOME}/cargo", npm_config_cache = "${SANDBOX_HOME}/npm" }

[[inject]]
image = ["chrome.exe", "msedge.exe", "electron.exe"]
args_exclude = ["--type=*"]
mode = "hook"

[[inject]]
image = ["chrome.exe", "msedge.exe", "electron.exe"]
mode = "skip"
"#;

    fn policy() -> Policy {
        let p = parse_profile(SAMPLE).unwrap();
        Policy::compile(p, "godot-dev".into(), r"C:\work\ws", r"C:\Users\maxine\AppData\Local\Packages\lowbox.godot-dev\AC").unwrap()
    }

    #[test]
    fn parses_sample_profile() {
        let p = parse_profile(SAMPLE).unwrap();
        assert_eq!(p.sandbox.name, "godot-dev");
        assert_eq!(p.sandbox.tier, Tier::Appcontainer);
        assert_eq!(p.filesystem.read.len(), 2);
        assert_eq!(p.network.mode, NetworkMode::Filtered);
        assert_eq!(p.ui.desktop, DesktopMode::Private);
        assert_eq!(p.process.max_processes, 64);
        assert_eq!(p.inject.len(), 2);
    }

    #[test]
    fn parses_json_profile() {
        let p = parse_profile(r#"{"schema":1,"sandbox":{"name":"j"},"network":{"mode":"none"}}"#).unwrap();
        assert_eq!(p.sandbox.name, "j");
    }

    #[test]
    fn write_implies_read_and_deny_wins() {
        let pol = policy();
        assert_eq!(
            pol.check_file(r"C:\work\ws\src\main.rs", false),
            FileRule::Allow { write: true, rule: r"C:/work/ws/**".into() }
        );
        assert!(matches!(pol.check_file(r"C:\work\ws\src\main.rs", true), FileRule::Allow { write: true, .. }));
        assert!(matches!(pol.check_file(r"C:\Program Files\Godot\godot.exe", false), FileRule::Allow { write: false, .. }));
        assert!(matches!(pol.check_file(r"C:\Program Files\Godot\godot.exe", true), FileRule::None));
        assert!(matches!(pol.check_file(r"C:\Users\maxine\.ssh\id_rsa", false), FileRule::Deny(_)));
        assert!(matches!(pol.check_file(r"C:\work\ws\.env", false), FileRule::Deny(_)));
        assert!(matches!(pol.check_file(r"C:\work\ws\certs\a.pfx", false), FileRule::Deny(_)));
        assert!(matches!(pol.check_file(r"C:\Users\maxine\.cargo\config.toml", false), FileRule::None));
    }

    #[test]
    fn rejects_protected_roots() {
        let mut p = parse_profile(SAMPLE).unwrap();
        p.filesystem.read.push("C:/".into());
        let err = Policy::compile(p.clone(), "x".into(), r"C:\ws", r"C:\home").unwrap_err();
        assert!(err.contains("refusing"));
        p.filesystem.read.pop();
        p.filesystem.write.push("${USERPROFILE}/**".into());
        let err = Policy::compile(p, "x".into(), r"C:\ws", r"C:\home").unwrap_err();
        assert!(err.contains("USERPROFILE") || err.contains("refusing"));
    }

    #[test]
    fn network_patterns() {
        let pol = policy();
        assert!(pol.network_allowed("github.com", 443));
        assert!(pol.network_allowed("api.nuget.org", 443));
        assert!(!pol.network_allowed("evil.com", 443));
        assert!(!pol.network_allowed("github.com", 80));
    }

    #[test]
    fn inject_rules_first_match_wins() {
        let pol = policy();
        let main = vec!["chrome.exe".to_string(), "--user-data-dir=x".to_string()];
        assert_eq!(pol.inject_mode(r"C:\Program Files\Chrome\chrome.exe", &main), InjectMode::Hook);
        let renderer = vec!["chrome.exe".to_string(), "--type=renderer".to_string()];
        assert_eq!(pol.inject_mode(r"C:\Program Files\Chrome\chrome.exe", &renderer), InjectMode::Skip);
        assert_eq!(pol.inject_mode(r"C:\Windows\notepad.exe", &[]), InjectMode::Hook);
    }

    #[test]
    fn env_defaults_and_expansion() {
        let p = Profile::default();
        assert_eq!(p.env.inherit, vec!["PATH", "SystemRoot", "PATHEXT", "ComSpec"]);
        assert_eq!(p.env.set["TEMP"], "${SANDBOX_HOME}/tmp");
        assert_eq!(expand_value("${SANDBOX_HOME}/tmp", r"C:\ws", r"C:\home"), r"C:\home/tmp");
    }

    #[test]
    fn invalid_profiles_rejected() {
        assert!(parse_profile("schema = 2").is_err());
        assert!(parse_profile("[network]\nmode = \"bogus\"").is_err());
        assert!(parse_profile("[[inject]]\nimage=[]\nmode=\"hook\"\n").is_err());
        assert!(parse_profile("[host]\nkind = \"bogus\"").is_err());
        let hp = parse_profile("[host]\nkind = \"windows-sandbox\"\n").unwrap();
        assert_eq!(hp.host.kind.as_deref(), Some("windows-sandbox"));
        let cp = parse_profile(
            "[host]\nkind = \"windows-container\"\nimage = \"example/image:tag\"\nisolation = \"hyperv\"\n",
        )
        .unwrap();
        assert_eq!(cp.host.kind.as_deref(), Some("windows-container"));
        assert_eq!(cp.host.image.as_deref(), Some("example/image:tag"));
        assert_eq!(cp.host.isolation.as_deref(), Some("hyperv"));
        assert!(parse_profile("[host]\nkind = \"windows-container\"\nisolation = \"bogus\"\n").is_err());
    }
}
