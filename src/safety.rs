//! 安全校验：规则/运行时都会经过这里，避免误删系统组件、用户资料或注册表关键键。
//!
//! 这些函数是纯字符串逻辑，可在非 Windows 上测试。

use crate::glob::{has_wildcard, literal_char_count};
use crate::model::FindingKind;

pub type EnvResolver<'a> = &'a dyn Fn(&str) -> Option<String>;

/// 用于规则校验的示例环境变量（与真实机器无关）。
pub fn sample_env(name: &str) -> Option<String> {
    match name.to_ascii_lowercase().as_str() {
        "programfiles" => Some(r"C:\Program Files".to_string()),
        "programfiles(x86)" => Some(r"C:\Program Files (x86)".to_string()),
        "programdata" | "allusersprofile" => Some(r"C:\ProgramData".to_string()),
        "localappdata" => Some(r"C:\Users\alice\AppData\Local".to_string()),
        "appdata" => Some(r"C:\Users\alice\AppData\Roaming".to_string()),
        "userprofile" => Some(r"C:\Users\alice".to_string()),
        "systemroot" | "windir" => Some(r"C:\Windows".to_string()),
        "systemdrive" => Some("C:".to_string()),
        "temp" | "tmp" => Some(r"C:\Users\alice\AppData\Local\Temp".to_string()),
        "public" => Some(r"C:\Users\Public".to_string()),
        _ => None,
    }
}

/// 展开规则中的 `%VAR%` 占位符；变量未设置或占位符不完整时报错。
pub fn expand_env(pattern: &str, resolver: EnvResolver) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = pattern;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            return Err(format!("环境变量占位符未闭合: {pattern}"));
        };
        let name = &after[..end];
        if name.is_empty() {
            return Err(format!("环境变量占位符为空: {pattern}"));
        }
        let value = resolver(name)
            .ok_or_else(|| format!("无法展开环境变量 %{name}%（未设置或拼写错误）"))?;
        out.push_str(&value);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// 展开失败时保留原始字符串（展示用，例如服务 ImagePath 含环境变量）。
pub fn expand_env_or_original(s: &str) -> String {
    match expand_env(s, &|name| std::env::var(name).ok()) {
        Ok(v) => v,
        Err(_) => s.to_string(),
    }
}

/// 解析并规范化 Windows 绝对路径（仅支持 `X:\...` 盘符路径）。
///
/// - `/` 统一为 `\`，去掉重复的 `\`、`.` 与末尾的 `\`；
/// - 拒绝 `..`、UNC 路径、相对路径、通配符与非法字符；
/// - 每段末尾的点和空格会被去掉（Windows 会忽略它们，去掉可避免 `Windows.` 绕过保护）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WinPath {
    pub drive: String,
    pub components: Vec<String>,
}

impl WinPath {
    fn dirs_lower(&self) -> Vec<String> {
        self.components.iter().map(|c| c.to_lowercase()).collect()
    }

    pub fn starts_with(&self, other: &WinPath) -> bool {
        self.drive == other.drive && self.dirs_lower().starts_with(&other.dirs_lower())
    }

    pub fn dirs_eq(&self, other: &WinPath) -> bool {
        self.drive == other.drive && self.dirs_lower() == other.dirs_lower()
    }

    pub fn display(&self) -> String {
        if self.components.is_empty() {
            format!("{}\\", self.drive)
        } else {
            format!("{}\\{}", self.drive, self.components.join("\\"))
        }
    }
}

pub fn parse_win_path(raw: &str) -> Result<WinPath, String> {
    let trimmed = raw.trim().trim_matches('"');
    let unified = trimmed.replace('/', "\\");
    let s = unified
        .strip_prefix("\\\\?\\")
        .unwrap_or(&unified)
        .to_string();

    if s.starts_with("\\\\") {
        return Err(format!("不支持 UNC 网络路径: {raw}"));
    }
    let bytes = s.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return Err(format!("不是带盘符的绝对路径: {raw}"));
    }
    let drive = format!("{}:", (bytes[0] as char).to_ascii_uppercase());
    let rest = &s[2..];
    if !rest.is_empty() && !rest.starts_with('\\') {
        return Err(format!("不是绝对路径（缺少盘符后的反斜杠）: {raw}"));
    }

    let mut components = Vec::new();
    for seg in rest.split('\\') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(format!("路径包含 ..，已拒绝: {raw}"));
        }
        let cleaned = seg.trim_end_matches(['.', ' ']);
        if cleaned.trim().is_empty() {
            return Err(format!("路径段为空: {raw}"));
        }
        if cleaned.contains('*') || cleaned.contains('?') {
            return Err(format!("路径包含通配符，不是具体路径: {raw}"));
        }
        if cleaned
            .chars()
            .any(|c| matches!(c, ':' | '"' | '<' | '>' | '|' | '\0'))
        {
            return Err(format!("路径包含非法字符: {raw}"));
        }
        components.push(cleaned.to_string());
    }

    Ok(WinPath { drive, components })
}

const FORBIDDEN_SEGMENTS: &[&str] = &[
    "windows",
    "system32",
    "syswow64",
    "winsxs",
    "microsoft",
    "windowsapps",
    "windows defender",
    "common files",
    "internet explorer",
    "boot",
    "recovery",
    "system volume information",
    "$recycle.bin",
    "perflogs",
    "msocache",
    "documents and settings",
];

/// 这些目录（以及它们内部的全部内容）一律不通过路径清理删除。
const HARD_DIR_NAMES: &[&str] = &[
    "desktop",
    "documents",
    "downloads",
    "pictures",
    "music",
    "videos",
    "onedrive",
    "favorites",
    "contacts",
    "links",
    "saved games",
    "searches",
    "start menu",
];

const STATIC_PROTECTED_ROOTS: &[&str] = &[
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "users",
    "perflogs",
    "$recycle.bin",
    "system volume information",
    "recovery",
    "boot",
    "msocache",
];

fn parse_env_path(resolver: EnvResolver, var: &str) -> Option<WinPath> {
    resolver(var).and_then(|v| parse_win_path(&v).ok())
}

fn protected_roots(resolver: EnvResolver) -> Vec<WinPath> {
    let mut roots = Vec::new();
    for var in [
        "SystemRoot",
        "windir",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "PUBLIC",
    ] {
        if let Some(p) = parse_env_path(resolver, var) {
            roots.push(p);
        }
    }
    roots
}

fn hard_roots(resolver: EnvResolver) -> Vec<WinPath> {
    let mut roots = Vec::new();
    if let Some(profile) = parse_env_path(resolver, "USERPROFILE") {
        for sub in HARD_DIR_NAMES {
            // "Start Menu" 位于 AppData\Roaming\Microsoft\Windows 下，另行处理
            if sub.eq_ignore_ascii_case("start menu") {
                continue;
            }
            let mut p = profile.clone();
            p.components.push((*sub).to_string());
            roots.push(p);
        }
    }
    for var in ["APPDATA", "ProgramData"] {
        if let Some(base) = parse_env_path(resolver, var) {
            let mut p = base;
            for part in ["Microsoft", "Windows", "Start Menu"] {
                p.components.push(part.to_string());
            }
            roots.push(p);
        }
    }
    if let Some(public) = parse_env_path(resolver, "PUBLIC") {
        roots.push(public);
    }
    roots
}

fn candidate_is_protected(candidate: &WinPath, resolver: EnvResolver) -> bool {
    let dirs = candidate.dirs_lower();

    // 1) 任何受保护段（无论在哪一层）都不允许被路径清理命中。
    if dirs
        .iter()
        .any(|d| FORBIDDEN_SEGMENTS.contains(&d.as_str()))
    {
        return true;
    }

    // 2) 盘符根目录下的系统顶层目录本身一律保护（任意盘符）。
    for rel in STATIC_PROTECTED_ROOTS {
        if dirs.len() == 1 && dirs[0] == *rel {
            return true;
        }
    }
    if dirs.is_empty() {
        return true;
    }

    // 3) 常规保护根：目标等于根，或目标是根的祖先 → 拒绝；根以下的具体子项允许。
    for root in protected_roots(resolver) {
        let root_dirs = root.dirs_lower();
        // 同盘符比较；同时忽略盘符的差异（例如 C:\Windows 保护 D:\Windows 由禁用段兜底）
        let candidate_is_same_or_ancestor =
            root_dirs.len() >= dirs.len() && root_dirs[..dirs.len()] == dirs[..];
        if candidate.drive == root.drive && candidate_is_same_or_ancestor {
            return true;
        }
    }

    // 4) 用户资料/开始菜单等硬保护目录：自身、内部、祖先全部拒绝。
    for root in hard_roots(resolver) {
        let root_dirs = root.dirs_lower();
        let candidate_inside =
            dirs.len() >= root_dirs.len() && dirs[..root_dirs.len()] == root_dirs[..];
        let candidate_is_ancestor =
            root_dirs.len() >= dirs.len() && root_dirs[..dirs.len()] == dirs[..];
        if candidate.drive == root.drive && (candidate_inside || candidate_is_ancestor) {
            return true;
        }
    }

    // 5) 至少要在盘符下两级目录（C:\Program Files\X 可以，C:\X 不行）。
    candidate.components.len() < 2
}

/// 具体路径是否受保护（运行时删除目录/文件前调用；解析失败时按受保护处理）。
pub fn is_protected_win_path(path: &str, resolver: EnvResolver) -> bool {
    match parse_win_path(path) {
        Ok(candidate) => candidate_is_protected(&candidate, resolver),
        Err(_) => true,
    }
}

const FORBIDDEN_PREFIXES: &[&str] = &[
    "microsoft",
    "windows",
    "system32",
    "syswow64",
    "winsxs",
    "windowsapps",
    "windows defender",
    "common files",
    "system volume",
    "$recycle",
    "boot",
    "recovery",
    "perflogs",
    "documents and settings",
];

/// 校验规则中的路径清理模式：
/// - 只允许通配符出现在最后一段；最后一段在通配符前至少 2 个固定字符；
/// - 展开后必须是具体盘符路径，至少有盘符下两级目录；
/// - 不能命中系统组件、用户资料目录。
pub fn validate_path_pattern(pattern: &str) -> Result<(), String> {
    let resolver = |name: &str| sample_env(name);
    let expanded = expand_env(pattern, &resolver)?;
    let normalized = expanded.replace('/', "\\");
    let (base, last) = normalized
        .rsplit_once('\\')
        .ok_or_else(|| format!("路径过短: {pattern}"))?;
    let last = last.trim();
    if last.is_empty() {
        return Err(format!("路径最后一段为空: {pattern}"));
    }
    if has_wildcard(base) {
        return Err(format!("通配符只能出现在最后一段: {pattern}"));
    }
    let literal_prefix: String = last
        .chars()
        .take_while(|c| *c != '*' && *c != '?')
        .collect();
    if literal_prefix.chars().count() < 2 {
        return Err(format!(
            "最后一段通配符前至少需要 2 个固定字符（不能用 * 清空整个目录）: {pattern}"
        ));
    }
    if last
        .chars()
        .any(|c| matches!(c, ':' | '"' | '<' | '>' | '|' | '\0'))
    {
        return Err(format!("路径包含非法字符: {pattern}"));
    }
    let prefix_lower = literal_prefix.to_lowercase();
    if FORBIDDEN_PREFIXES
        .iter()
        .any(|p| prefix_lower.starts_with(p))
    {
        return Err(format!("规则试图命中受保护的系统组件/目录: {pattern}"));
    }

    let base_path = parse_win_path(base)?;
    let probe_last = if has_wildcard(last) {
        format!("{literal_prefix}__probe__")
    } else {
        last.to_string()
    };
    let mut components = base_path.components.clone();
    components.push(probe_last);
    let probe = WinPath {
        drive: base_path.drive,
        components,
    };
    if candidate_is_protected(&probe, &resolver) {
        return Err(format!("规则会命中受保护路径: {pattern}"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 注册表
// ---------------------------------------------------------------------------

/// 规范化注册表键：返回 (HKLM|HKCU, 路径各段)。
pub fn parse_registry_key(key: &str) -> Option<(String, Vec<String>)> {
    let s = key.trim().replace('/', "\\");
    let (hive, rest) = s.split_once('\\')?;
    let hive_short = match hive.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => "HKLM",
        "HKCU" | "HKEY_CURRENT_USER" => "HKCU",
        _ => return None,
    };
    let parts: Vec<String> = rest
        .split('\\')
        .filter(|p| !p.is_empty())
        .map(|p| p.trim().to_string())
        .collect();
    if parts.is_empty() {
        return None;
    }
    Some((hive_short.to_string(), parts))
}

/// 是否是运行时可以删除的、位于 SOFTWARE 下且不含受保护段的**具体**注册表键。
pub fn registry_key_is_protected(key: &str) -> bool {
    let Some((_, parts)) = parse_registry_key(key) else {
        return true;
    };
    if parts.len() < 2 {
        return true;
    }
    if !parts[0].eq_ignore_ascii_case("software") {
        return true;
    }
    for (i, p) in parts.iter().enumerate() {
        if p.contains('*') || p.contains('?') {
            return true;
        }
        let l = p.to_lowercase();
        if l == "microsoft" || l == "policies" || l == "windows" {
            return true;
        }
        if i == 1 && l == "classes" {
            return true;
        }
    }
    false
}

/// 校验规则中的注册表清理模式（可含最后一段通配符）。
pub fn validate_registry_pattern(pattern: &str) -> Result<(), String> {
    let s = pattern.trim().replace('/', "\\");
    let (hive, rest) = s
        .split_once('\\')
        .ok_or_else(|| format!("注册表路径格式错误: {pattern}"))?;
    if !hive.eq_ignore_ascii_case("HKLM") && !hive.eq_ignore_ascii_case("HKCU") {
        return Err(format!("仅支持 HKLM / HKCU 下的注册表键: {pattern}"));
    }
    let parts: Vec<&str> = rest.split('\\').filter(|p| !p.is_empty()).collect();
    if parts.len() < 2 {
        return Err(format!("注册表路径过浅: {pattern}"));
    }
    if !parts[0].eq_ignore_ascii_case("software") {
        return Err(format!("仅允许清理 SOFTWARE 下的键: {pattern}"));
    }
    for (i, part) in parts.iter().enumerate() {
        let is_last = i == parts.len() - 1;
        if (part.contains('*') || part.contains('?')) && !is_last {
            return Err(format!("通配符只能出现在注册表路径最后一段: {pattern}"));
        }
        let l = part.to_lowercase();
        if l == "microsoft" || l == "policies" || l == "windows" {
            return Err(format!("规则试图命中受保护的注册表键: {pattern}"));
        }
        if i == 1 && l == "classes" {
            return Err(format!("不允许清理 Classes 键: {pattern}"));
        }
    }
    let last = parts[parts.len() - 1];
    let literal: String = last
        .chars()
        .take_while(|c| *c != '*' && *c != '?')
        .collect();
    if literal.chars().count() < 2 {
        return Err(format!(
            "注册表最后一段通配符前至少需要 2 个固定字符: {pattern}"
        ));
    }
    let l = literal.to_lowercase();
    if l.starts_with("microsoft") || l.starts_with("windows") || l.starts_with("policies") {
        return Err(format!("规则试图命中受保护的注册表键: {pattern}"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 系统关键进程 / 服务 / 计划任务白名单
// ---------------------------------------------------------------------------

const CRITICAL_NAME_PREFIXES: &[&str] = &[
    "microsoft",
    "windows",
    "win32",
    "winlogon",
    "wininit",
    "lsass",
    "csrss",
    "smss",
    "services.exe",
    "svchost",
    "system",
    "registry",
    "dwm",
    "fontdrvhost",
    "explorer.exe",
    "ctfmon",
    "taskhostw",
    "sihost",
    "runtimebroker",
    "search",
    "startmenu",
    "shellexperience",
    "textinputhost",
    "applicationframehost",
    "securityhealth",
    "windefend",
    "trustedinstaller",
    "wuauserv",
    "usosvc",
    "waasmedic",
    "msiserver",
    "comsurrogate",
    "spoolsv",
    "spooler",
    "winmgmt",
    "wscsvc",
    "mpssvc",
    "bfe",
    "dnscache",
    "dhcp",
    "nlasvc",
    "netman",
    "rpcss",
    "dcomlaunch",
    "plugplay",
    "eventlog",
    "schedule",
    "profsvc",
    "themes",
    "audiosrv",
    "audiodg",
    "lanman",
    "gpsvc",
    "iphlpsvc",
    "cryptsvc",
    "usermanager",
    "staterepository",
    "tokenbroker",
    "systemeventsbroker",
    "brokerinfrastructure",
    "coremessaging",
    "textinputframework",
    "wpnservice",
    "wpnuserservice",
    "cdpsvc",
    "cdpusersvc",
    "onesyncsvc",
    "unistoresvc",
    "userdatasvc",
    "wsearch",
    "dosvc",
    "clipsvc",
    "licensemanager",
    "appxsvc",
    "bthserv",
    "power",
    "msmpeng",
    "nissrv",
    "mssense",
    "wmiprvse",
    "dllhost",
    "conhost",
    "winsweeper",
    "lockapp",
    "logonui",
    "userinit",
    "sppsvc",
    "taskmgr",
    "dismhost",
    "tiworker",
    "wudfhost",
    "wisvc",
    "sedsvc",
    "wsappx",
    "unsecapp",
    "backgroundtaskhost",
    "widgets",
    "widgetservice",
    "phoneexperiencehost",
    "yourphone",
];

/// 系统关键进程/服务/计划任务白名单：即使规则误配了较宽的模式，也不动它们。
pub fn is_whitelisted(kind: FindingKind, name: &str) -> bool {
    let raw = name.trim();
    if raw.is_empty() {
        return true;
    }
    let lower_full = raw.to_lowercase();
    let stripped = raw.trim_start_matches('\\').to_lowercase();
    match kind {
        FindingKind::Task => {
            if raw.starts_with("\\Microsoft\\")
                || raw.starts_with("\\Windows\\")
                || stripped.starts_with("microsoft\\")
                || stripped.starts_with("windows\\")
                || stripped == "microsoft"
                || stripped == "windows"
            {
                return true;
            }
            if stripped.starts_with("microsoft") || stripped.starts_with("windows") {
                return true;
            }
            CRITICAL_NAME_PREFIXES
                .iter()
                .any(|p| stripped.starts_with(p))
        }
        FindingKind::Service => CRITICAL_NAME_PREFIXES
            .iter()
            .any(|p| stripped.starts_with(p) || lower_full.starts_with(p)),
        FindingKind::Process => {
            let image = lower_full.trim_end_matches(".exe");
            CRITICAL_NAME_PREFIXES.iter().any(|p| {
                let p = p.trim_end_matches(".exe");
                image == p || image.starts_with(&format!("{p}.")) || lower_full.starts_with(p)
            }) || lower_full.starts_with("winsweeper")
        }
        _ => false,
    }
}

/// 按 Windows 命令行规则给单个参数加引号（用于提权重启自身）。
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '"' | '\n' | '\r'))
    {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                if backslashes > 0 {
                    out.push_str(&"\\".repeat(backslashes));
                    backslashes = 0;
                }
                out.push(c);
            }
        }
    }
    if backslashes > 0 {
        out.push_str(&"\\".repeat(backslashes * 2));
    }
    out.push('"');
    out
}

/// 规则中的匹配模式至少要有 2 个固定字符，避免 `*` / `?` 这类通配全盘的规则。
pub fn validate_match_pattern(pattern: &str, field: &str) -> Result<(), String> {
    if pattern.trim().is_empty() {
        return Err(format!("{field} 中存在空模式"));
    }
    if literal_char_count(pattern) < 2 {
        return Err(format!(
            "{field} 的模式 {pattern:?} 过于宽泛（至少需要 2 个固定字符）"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn real_resolver(name: &str) -> Option<String> {
        sample_env(name)
    }

    #[test]
    fn expands_known_env_and_rejects_unknown() {
        let r = |n: &str| sample_env(n);
        assert_eq!(
            expand_env(r"%ProgramFiles(x86)%\2345*", &r).unwrap(),
            r"C:\Program Files (x86)\2345*"
        );
        assert!(expand_env(r"%NOT_A_REAL_VAR%\x", &r).is_err());
        assert!(expand_env("%ProgramFiles%\\x", &r).is_ok());
        assert!(expand_env(r"%ProgramFiles%\x%", &r).is_err());
    }

    #[test]
    fn parses_and_normalizes_paths() {
        let p = parse_win_path(r"C:/Program Files/2345/./Cache/").unwrap();
        assert_eq!(p.drive, "C:");
        assert_eq!(p.components, vec!["Program Files", "2345", "Cache"]);
        assert!(parse_win_path(r"C:\Program Files\..\Windows").is_err());
        assert!(parse_win_path(r"\\server\share\foo").is_err());
        assert!(parse_win_path(r"relative\path").is_err());
        assert!(parse_win_path(r"C:\Windows.").unwrap().components[0] == "Windows");
    }

    #[test]
    fn protects_system_and_user_paths() {
        let r = real_resolver;
        assert!(is_protected_win_path(r"C:\Windows\System32\foo", &r));
        assert!(is_protected_win_path(r"C:\Windows", &r));
        assert!(is_protected_win_path(r"C:\Program Files", &r));
        assert!(is_protected_win_path(
            r"C:\Program Files\Common Files\foo",
            &r
        ));
        assert!(is_protected_win_path(r"C:\Program Files\Microsoft\foo", &r));
        assert!(is_protected_win_path(r"C:\ProgramData", &r));
        assert!(is_protected_win_path(r"C:\Users", &r));
        assert!(is_protected_win_path(r"C:\Users\alice", &r));
        assert!(is_protected_win_path(r"C:\Users\alice\AppData", &r));
        assert!(is_protected_win_path(r"C:\Users\alice\Desktop\foo", &r));
        assert!(is_protected_win_path(r"C:\Users\alice\Documents", &r));
        assert!(is_protected_win_path(r"C:\Users\alice\Downloads\a.txt", &r));
        assert!(is_protected_win_path(
            r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.lnk",
            &r
        ));
        assert!(is_protected_win_path(r"C:\2345", &r));
        assert!(is_protected_win_path(r"D:\2345", &r));
        assert!(is_protected_win_path(r"C:\Users\Public\foo", &r));
    }

    #[test]
    fn allows_rogue_software_locations() {
        let r = real_resolver;
        assert!(!is_protected_win_path(
            r"C:\Program Files\2345\2345Explorer",
            &r
        ));
        assert!(!is_protected_win_path(r"C:\Program Files (x86)\2345", &r));
        assert!(!is_protected_win_path(r"C:\ProgramData\2345\Cache", &r));
        assert!(!is_protected_win_path(
            r"C:\Users\alice\AppData\Local\2345",
            &r
        ));
        assert!(!is_protected_win_path(
            r"C:\Users\alice\AppData\Roaming\KuaiZip",
            &r
        ));
        // 盘符不同亦按目录段判断
        assert!(!is_protected_win_path(r"D:\Program Files\2345", &r));
    }

    #[test]
    fn validates_cleanup_path_patterns() {
        assert!(validate_path_pattern(r"%ProgramFiles(x86)%\2345*").is_ok());
        assert!(validate_path_pattern(r"%ProgramFiles%\KuaiZip").is_ok());
        assert!(validate_path_pattern(r"%LOCALAPPDATA%\2345*").is_ok());
        assert!(validate_path_pattern(r"%ProgramFiles%\*").is_err());
        assert!(validate_path_pattern(r"%ProgramFiles%\Microsoft*").is_err());
        assert!(validate_path_pattern(r"%USERPROFILE%\Documents\*").is_err());
        assert!(validate_path_pattern(r"%USERPROFILE%\Desktop\foo*").is_err());
        assert!(validate_path_pattern(r"%ProgramFiles%\2345*\sub").is_err());
        assert!(validate_path_pattern(r"*").is_err());
        assert!(validate_path_pattern(r"%ProgramFiles%\a*").is_err());
        assert!(validate_path_pattern(r"C:\Windows\Temp\foo*").is_err());
    }

    #[test]
    fn validates_registry_patterns() {
        assert!(validate_registry_pattern(r"HKLM\SOFTWARE\WOW6432Node\2345*").is_ok());
        assert!(validate_registry_pattern(r"HKCU\Software\Liebao*").is_ok());
        assert!(validate_registry_pattern(r"HKLM\SOFTWARE\Microsoft\*").is_err());
        assert!(
            validate_registry_pattern(r"HKLM\SYSTEM\CurrentControlSet\Services\2345*").is_err()
        );
        assert!(validate_registry_pattern(r"HKCU\Software\Classes\2345*").is_err());
        assert!(validate_registry_pattern(r"HKLM\SOFTWARE\2345*\Sub").is_err());
        assert!(validate_registry_pattern(r"HKLM\SOFTWARE\*").is_err());
        assert!(validate_registry_pattern(r"HKLM\SOFTWARE\Windows*").is_err());
        assert!(!registry_key_is_protected(
            r"HKLM\SOFTWARE\WOW6432Node\2345\Foo"
        ));
        assert!(registry_key_is_protected(
            r"HKLM\SOFTWARE\Microsoft\Windows\Foo"
        ));
        assert!(registry_key_is_protected(r"HKLM\SYSTEM\Foo"));
    }

    #[test]
    fn whitelists_system_names() {
        assert!(is_whitelisted(
            FindingKind::Task,
            r"\Microsoft\Windows\Update"
        ));
        assert!(is_whitelisted(FindingKind::Service, "WinDefend"));
        assert!(is_whitelisted(FindingKind::Service, "Windows Update"));
        assert!(is_whitelisted(FindingKind::Process, "explorer.exe"));
        assert!(is_whitelisted(FindingKind::Process, "svchost.exe"));
        assert!(is_whitelisted(FindingKind::Process, "WinSweeper.exe"));
        assert!(!is_whitelisted(FindingKind::Service, "2345Service"));
        assert!(!is_whitelisted(FindingKind::Process, "2345Explorer.exe"));
        assert!(!is_whitelisted(FindingKind::Task, r"\2345\Updater"));
    }

    #[test]
    fn quotes_windows_arguments() {
        assert_eq!(quote_windows_arg("--apply"), "--apply");
        assert_eq!(
            quote_windows_arg(r"C:\Program Files\x"),
            r#""C:\Program Files\x""#
        );
        assert_eq!(quote_windows_arg(""), r#""""#);
        assert_eq!(quote_windows_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote_windows_arg(r"a b\"), r#""a b\\""#);
    }
}
