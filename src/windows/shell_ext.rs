//! 查找并返回“服务器文件位于本次已清理目录内”的 Shell 扩展/右键菜单注册项。
//! 规则校验仍禁止 `Software\Classes`；这里只在运行时按已清理的具体规则目录做精确删除，
//! 每个键先 reg export 备份，并且只处理标准 Shell 扩展处理程序容器下的子键。

use std::collections::HashSet;

use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_SZ,
};
use winreg::RegKey;

use crate::shellmatch::match_cleanup_root;

const READ_FLAGS: u32 = KEY_READ | KEY_WOW64_64KEY;

const HIVE_CLASSES: &[(&str, &str)] = &[
    ("HKCU", r"Software\Classes"),
    ("HKLM", r"SOFTWARE\Classes"),
    ("HKLM", r"SOFTWARE\WOW6432Node\Classes"),
];

const SHELL_TARGETS: &[&str] = &[
    "*",
    "AllFilesystemObjects",
    "Directory",
    r"Directory\Background",
    "Folder",
    r"Folder\Background",
    "Drive",
    "DesktopBackground",
    "LibraryFolder",
];

const HANDLER_KINDS: &[&str] = &[
    "ContextMenuHandlers",
    "PropertySheetHandlers",
    "DragDropHandlers",
    "CopyHookHandlers",
    "ColumnHandlers",
];

#[derive(Debug, Clone)]
pub struct ShellExtMatch {
    /// 规范化的注册表键路径（如 `HKCU\Software\Classes\*\shellex\ContextMenuHandlers\Foo`）
    pub key_path: String,
    pub rule_id: String,
    pub handler: String,
    pub server_path: String,
}

fn root_for_hive(hive: &str) -> RegKey {
    match hive {
        "HKCU" => RegKey::predef(HKEY_CURRENT_USER),
        _ => RegKey::predef(HKEY_LOCAL_MACHINE),
    }
}

fn bytes_to_wide_string(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|u| *u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn get_string(key: &RegKey, name: &str) -> String {
    if let Ok(s) = key.get_value::<String, _>(name) {
        return s;
    }
    match key.get_raw_value(name) {
        Ok(raw) if raw.vtype == REG_SZ || raw.vtype == REG_EXPAND_SZ => {
            bytes_to_wide_string(&raw.bytes)
        }
        _ => String::new(),
    }
}

fn normalize_clsid(raw: &str) -> Option<String> {
    let t = raw.trim();
    let bytes = t.as_bytes();
    if bytes.len() != 38 || bytes[0] != b'{' || bytes[37] != b'}' {
        return None;
    }
    for (idx, ch) in bytes.iter().enumerate().skip(1).take(36) {
        let allowed_dash = matches!(idx, 9 | 14 | 19 | 24);
        if allowed_dash {
            if *ch != b'-' {
                return None;
            }
        } else if !ch.is_ascii_hexdigit() {
            return None;
        }
    }
    Some(t.to_string())
}

fn read_clsid_server(clsid: &str, value_names: &[&str]) -> Option<String> {
    let bases = [
        ("HKCU", format!(r"Software\Classes\CLSID\{clsid}")),
        ("HKLM", format!(r"SOFTWARE\Classes\CLSID\{clsid}")),
        (
            "HKLM",
            format!(r"SOFTWARE\WOW6432Node\Classes\CLSID\{clsid}"),
        ),
    ];
    for (hive, base) in bases {
        let root = root_for_hive(hive);
        for value_name in value_names {
            let path = format!(r"{base}\{value_name}");
            let Ok(key) = root.open_subkey_with_flags(&path, READ_FLAGS) else {
                continue;
            };
            let value = get_string(&key, "");
            if !value.trim().is_empty() {
                return Some(value);
            }
        }
    }
    None
}

/// 枚举标准 Shell 扩展容器，返回服务器路径落在 `roots` 内的注册项。
/// `roots` 为 `(规范化的目录, 规则 ID)`；调用方已过滤受保护路径。
pub fn find_shell_extensions(roots: &[(String, String)]) -> Vec<ShellExtMatch> {
    let mut out: Vec<ShellExtMatch> = Vec::new();
    if roots.is_empty() {
        return out;
    }
    let mut seen: HashSet<String> = HashSet::new();
    for (hive, classes) in HIVE_CLASSES {
        let root = root_for_hive(hive);
        if root.open_subkey_with_flags(classes, READ_FLAGS).is_err() {
            continue;
        }
        for target in SHELL_TARGETS {
            let shellex_path = format!(r"{classes}\{target}\shellex");
            let Ok(shellex_key) = root.open_subkey_with_flags(&shellex_path, READ_FLAGS) else {
                continue;
            };
            for kind in HANDLER_KINDS {
                let Ok(kind_key) = shellex_key.open_subkey_with_flags(kind, READ_FLAGS) else {
                    continue;
                };
                let mut handlers: Vec<String> = kind_key.enum_keys().flatten().collect();
                handlers.sort();
                for handler in handlers {
                    if handler.is_empty() || handler.contains('\\') {
                        continue;
                    }
                    let Ok(handler_key) = kind_key.open_subkey_with_flags(&handler, READ_FLAGS)
                    else {
                        continue;
                    };
                    let mut clsid_raw = get_string(&handler_key, "");
                    if clsid_raw.trim().is_empty() && handler.starts_with('{') {
                        clsid_raw = handler.clone();
                    }
                    let Some(clsid) = normalize_clsid(&clsid_raw) else {
                        continue;
                    };
                    let Some(server_raw) =
                        read_clsid_server(&clsid, &["InprocServer32", "LocalServer32"])
                    else {
                        continue;
                    };
                    let Some(rule_id) = match_cleanup_root(&server_raw, roots) else {
                        continue;
                    };
                    let key_path = format!(r"{hive}\{shellex_path}\{kind}\{handler}");
                    let dedup = key_path.to_lowercase();
                    if !seen.insert(dedup) {
                        continue;
                    }
                    let server_path = crate::shellmatch::server_executable_path(&server_raw)
                        .unwrap_or(server_raw);
                    out.push(ShellExtMatch {
                        key_path,
                        rule_id,
                        handler,
                        server_path,
                    });
                }
            }
        }
    }
    out.sort_by(|a, b| a.key_path.cmp(&b.key_path));
    out
}
