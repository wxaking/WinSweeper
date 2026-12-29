//! 注册表读取与收集（使用 winreg 安全封装）。

use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_EXPAND_SZ,
    REG_SZ,
};
use winreg::RegKey;

use crate::glob::glob_match;
use crate::model::{
    Finding, FindingKind, InstalledApp, Rule, ServiceItem, StartupItem, StartupLocation, Target,
};
use crate::safety::{expand_env_or_original, parse_registry_key, registry_key_is_protected};

const READ_FLAGS: u32 = KEY_READ | KEY_WOW64_64KEY;

fn root(hive: &str) -> Option<RegKey> {
    match hive.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => Some(RegKey::predef(HKEY_LOCAL_MACHINE)),
        "HKCU" | "HKEY_CURRENT_USER" => Some(RegKey::predef(HKEY_CURRENT_USER)),
        _ => None,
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

/// 读取字符串值，兼容 REG_SZ 与 REG_EXPAND_SZ；失败时返回空串。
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

/// 注册表键是否存在（64 位视图，路径需为具体键，可含 WOW6432Node）。
pub fn key_present(key_path: &str) -> bool {
    let Some((hive, parts)) = parse_registry_key(key_path) else {
        return false;
    };
    let Some(root) = root(&hive) else {
        return false;
    };
    root.open_subkey_with_flags(parts.join("\\"), READ_FLAGS)
        .is_ok()
}

/// 删除注册表值；打开键或删除失败返回 io::Error。
pub fn delete_value(key_path: &str, value_name: &str) -> std::io::Result<()> {
    let (hive, parts) = parse_registry_key(key_path).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "无法解析注册表键路径")
    })?;
    let root = root(&hive).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "不支持的注册表根键")
    })?;
    let sub = root.open_subkey_with_flags(parts.join("\\"), READ_FLAGS | KEY_SET_VALUE)?;
    sub.delete_value(value_name)
}

// ---------------------------------------------------------------------------
// 已安装程序（卸载注册表项）
// ---------------------------------------------------------------------------

const APP_ROOTS: &[(&str, &str)] = &[
    (
        "HKLM",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (
        "HKLM",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (
        "HKCU",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (
        "HKCU",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
];

pub fn collect_apps() -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    for (hive, path) in APP_ROOTS {
        let Some(root) = root(hive) else {
            continue;
        };
        let Ok(uninstall_root) = root.open_subkey_with_flags(path, READ_FLAGS) else {
            continue;
        };
        for sub_name in uninstall_root.enum_keys().flatten() {
            let Ok(sub) = uninstall_root.open_subkey_with_flags(&sub_name, READ_FLAGS) else {
                continue;
            };
            let display_name = get_string(&sub, "DisplayName");
            if display_name.trim().is_empty() {
                continue;
            }
            let publisher = get_string(&sub, "Publisher");
            let install_location = expand_env_or_original(&get_string(&sub, "InstallLocation"));
            let uninstall_string = get_string(&sub, "UninstallString");
            let quiet_uninstall_string = get_string(&sub, "QuietUninstallString");
            let key_path = format!("{hive}\\{path}\\{sub_name}");
            apps.push(InstalledApp {
                key_path,
                display_name: display_name.trim().to_string(),
                publisher: publisher.trim().to_string(),
                install_location,
                uninstall_string,
                quiet_uninstall_string,
            });
        }
    }
    apps.sort_by(|a, b| {
        a.display_name
            .cmp(&b.display_name)
            .then(a.key_path.cmp(&b.key_path))
    });
    apps.dedup_by(|a, b| a.key_path == b.key_path);
    apps
}

// ---------------------------------------------------------------------------
// 注册表启动项
// ---------------------------------------------------------------------------

const RUN_KEYS: &[(&str, &str)] = &[
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (
        "HKCU",
        r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    ),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    (
        "HKLM",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    ),
    (
        "HKLM",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    ),
];

pub fn collect_startup_registry() -> Vec<StartupItem> {
    let mut items = Vec::new();
    for (hive, path) in RUN_KEYS {
        let Some(root) = root(hive) else {
            continue;
        };
        let Ok(key) = root.open_subkey_with_flags(path, READ_FLAGS) else {
            continue;
        };
        for value_name in key.enum_values().flatten().map(|(name, _)| name) {
            let command = get_string(&key, &value_name);
            if command.trim().is_empty() {
                continue;
            }
            let display_name = if value_name.is_empty() {
                "(默认)".to_string()
            } else {
                value_name.clone()
            };
            items.push(StartupItem {
                location: StartupLocation::Registry,
                key_path: format!("{hive}\\{path}"),
                value_name,
                name: display_name,
                command: expand_env_or_original(command.trim()),
                file_path: None,
            });
        }
    }
    items
}

// ---------------------------------------------------------------------------
// 服务
// ---------------------------------------------------------------------------

pub fn collect_services() -> Vec<ServiceItem> {
    let Some(root) = root("HKLM") else {
        return Vec::new();
    };
    let Ok(services_root) =
        root.open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services", READ_FLAGS)
    else {
        return Vec::new();
    };
    let mut services = Vec::new();
    for name in services_root.enum_keys().flatten() {
        let Ok(sub) = services_root.open_subkey_with_flags(&name, READ_FLAGS) else {
            continue;
        };
        let image_path = expand_env_or_original(&get_string(&sub, "ImagePath"));
        let display_name = get_string(&sub, "DisplayName");
        services.push(ServiceItem {
            name,
            display_name: display_name.trim().to_string(),
            image_path: image_path.trim().to_string(),
        });
    }
    services.sort_by(|a, b| a.name.cmp(&b.name));
    services
}

// ---------------------------------------------------------------------------
// 规则中的残留注册表键
// ---------------------------------------------------------------------------

/// 根据规则的 `cleanup.registry_keys` 模式查找实际存在的注册表键。
pub fn collect_registry_findings(rules: &[Rule], warnings: &mut Vec<String>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for rule in rules {
        for pattern in &rule.cleanup.registry_keys {
            let normalized = pattern.trim().replace('/', "\\");
            let Some((hive_raw, rest)) = normalized.split_once('\\') else {
                continue;
            };
            let hive = match hive_raw.to_ascii_uppercase().as_str() {
                "HKLM" | "HKEY_LOCAL_MACHINE" => "HKLM",
                "HKCU" | "HKEY_CURRENT_USER" => "HKCU",
                _ => continue,
            };
            let Some((parent, last)) = rest.rsplit_once('\\') else {
                continue;
            };
            let Some(root) = root(hive) else {
                continue;
            };
            let Ok(parent_key) = root.open_subkey_with_flags(parent, READ_FLAGS) else {
                // 父键不存在是正常情况（软件未安装）
                continue;
            };
            let mut names: Vec<String> = Vec::new();
            for res in parent_key.enum_keys() {
                match res {
                    Ok(n) => names.push(n),
                    Err(e) => warnings.push(format!("枚举注册表键失败（{hive}\\{parent}）: {e}")),
                }
            }
            names.sort();
            for name in names {
                if !glob_match(last, &name) {
                    continue;
                }
                let key_path = format!("{hive}\\{parent}\\{name}");
                if registry_key_is_protected(&key_path) {
                    warnings.push(format!("已跳过受保护的注册表键: {key_path}"));
                    continue;
                }
                findings.push(Finding {
                    rule_id: rule.id.clone(),
                    rule_name: rule.name.clone(),
                    category: rule.category,
                    severity: rule.severity,
                    kind: FindingKind::RegistryKey,
                    title: key_path.clone(),
                    detail: "规则命中的残留注册表键".to_string(),
                    caution: rule.caution.clone(),
                    target: Target::RegistryKey { key: key_path },
                });
            }
        }
    }
    findings
}
