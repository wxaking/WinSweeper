//! 重启后补删 / 下次扫描补删：PendingFileRenameOperations 与持久化清单。
//!
//! 纯字符串/JSON 逻辑可在任意平台单元测试；只有 `register_pending_delete`
//! 与 `pending_manifest_path` 走 Windows 注册表/ProgramData。

use std::path::{Path, PathBuf};

use crate::model::PendingEntry;

/// 待补删清单的默认位置：`%ProgramData%\WinSweeper\pending-cleanup.json`。
pub fn pending_manifest_path() -> PathBuf {
    let program_data = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    program_data.join("WinSweeper").join("pending-cleanup.json")
}

/// 读取清单；文件不存在或内容损坏时返回空列表（并保留原文件不覆盖）。
pub fn load_manifest(path: &Path) -> Vec<PendingEntry> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<PendingEntry>>(&text).unwrap_or_default()
}

/// 写入清单（自动创建父目录）。
pub fn save_manifest(path: &Path, entries: &[PendingEntry]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("无法创建待补删清单目录 {}: {e}", parent.display()))?;
    }
    let text =
        serde_json::to_string_pretty(entries).map_err(|e| format!("无法序列化待补删清单: {e}"))?;
    std::fs::write(path, text).map_err(|e| format!("无法写入待补删清单: {e}"))
}

/// 合并清单：同一路径（不区分大小写）只保留一条；新条目覆盖旧条目的原因/标记。
pub fn merge_manifest(
    existing: &[PendingEntry],
    new_entries: &[PendingEntry],
) -> Vec<PendingEntry> {
    let mut out: Vec<PendingEntry> = existing.to_vec();
    for entry in new_entries {
        let key = entry.path.to_lowercase();
        if let Some(slot) = out.iter_mut().find(|e| e.path.to_lowercase() == key) {
            *slot = entry.clone();
        } else {
            out.push(entry.clone());
        }
    }
    out
}

// ---------------------------------------------------------------------------
// PendingFileRenameOperations（REG_MULTI_SZ）
// ---------------------------------------------------------------------------

/// 解析 REG_MULTI_SZ 原始字节（UTF-16LE、以 NUL 分隔字符串、双 NUL 结束）。
/// 保留成对的空目标字符串（删除操作的第二项为空串）。
pub fn decode_multi_sz(bytes: &[u8]) -> Vec<String> {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let mut tokens: Vec<String> = Vec::new();
    let mut current: Vec<u16> = Vec::new();
    for unit in units {
        if unit == 0 {
            tokens.push(String::from_utf16_lossy(&current));
            current.clear();
        } else {
            current.push(unit);
        }
    }
    if !current.is_empty() {
        tokens.push(String::from_utf16_lossy(&current));
    }
    // 末尾的终止 NUL 会产生一个多余的空串；只去掉一个，保留删除对里的空目标。
    if tokens.last().is_some_and(|t| t.is_empty()) {
        tokens.pop();
    }
    if tokens.last().is_some_and(|t| t.is_empty()) && tokens.len() == 1 {
        tokens.clear();
    }
    tokens
}

/// 编码为 REG_MULTI_SZ 原始字节（每个字符串以 NUL 结尾，末尾再加一个 NUL）。
pub fn encode_multi_sz(tokens: &[String]) -> Vec<u8> {
    let mut units: Vec<u16> = Vec::new();
    for token in tokens {
        units.extend(token.encode_utf16());
        units.push(0);
    }
    units.push(0);
    let mut bytes = Vec::with_capacity(units.len() * 2);
    for unit in units {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// 把待删除路径合并进 PendingFileRenameOperations 的字符串序列。
/// 已存在的同一路径（不区分大小写）不会重复登记；既有其它操作原样保留。
pub fn merge_pending_file_rename(
    existing_tokens: &[String],
    paths_to_delete: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = existing_tokens.to_vec();
    if out.len() % 2 == 1 {
        out.push(String::new());
    }
    let mut existing_sources: Vec<String> = Vec::new();
    for pair in out.chunks_exact(2) {
        existing_sources.push(pair[0].to_lowercase());
    }
    for path in paths_to_delete {
        let source = format!(r"\??\{}", path);
        if existing_sources.contains(&source.to_lowercase()) {
            continue;
        }
        existing_sources.push(source.to_lowercase());
        out.push(source);
        out.push(String::new());
    }
    out
}

/// Windows：把待删除文件登记到 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations`。
/// 返回本次新增登记数量；需要管理员权限（调用方应已提权）。
#[cfg(windows)]
pub fn register_pending_delete(paths: &[String]) -> Result<usize, String> {
    use winreg::enums::{
        HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_MULTI_SZ,
    };
    use winreg::{RegKey, RegValue};

    if paths.is_empty() {
        return Ok(0);
    }
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm
        .open_subkey_with_flags(
            r"SYSTEM\CurrentControlSet\Control\Session Manager",
            KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY,
        )
        .map_err(|e| format!("无法打开 Session Manager 注册表键: {e}"))?;
    let existing = match key.get_raw_value("PendingFileRenameOperations") {
        Ok(raw) => decode_multi_sz(&raw.bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("读取 PendingFileRenameOperations 失败: {e}")),
    };
    let before = existing.len() / 2;
    let merged = merge_pending_file_rename(&existing, paths);
    let added = merged.len() / 2 - before;
    if added == 0 {
        return Ok(0);
    }
    let value = RegValue {
        bytes: encode_multi_sz(&merged),
        vtype: REG_MULTI_SZ,
    };
    key.set_raw_value("PendingFileRenameOperations", &value)
        .map_err(|e| format!("写入 PendingFileRenameOperations 失败: {e}"))?;
    Ok(added)
}

/// 把本次清理失败/被占用的路径登记到重启删除与持久化清单。
/// 返回 (新增的待补删条目, 需要追加的警告)。仅应在 Windows 清理流程中调用。
#[cfg(windows)]
pub fn record_pending_failures(
    rule_id: &str,
    failed_paths: &[PathBuf],
    reason: &str,
) -> (Vec<PendingEntry>, Vec<String>) {
    let mut warnings = Vec::new();
    if failed_paths.is_empty() {
        return (Vec::new(), warnings);
    }
    let mut files: Vec<String> = Vec::new();
    let mut entries: Vec<PendingEntry> = Vec::new();
    let now = chrono::Utc::now()
        .format("%Y-%m-%d %H:%M:%S UTC")
        .to_string();
    for path in failed_paths {
        let path_str = path.to_string_lossy().to_string();
        // 再次做安全校验，绝不把受保护路径写进重启删除/清单。
        if crate::safety::is_protected_win_path(&path_str, &|name| std::env::var(name).ok()) {
            warnings.push(format!("拒绝登记受保护路径为待补删项: {path_str}"));
            continue;
        }
        let is_file = std::fs::symlink_metadata(path)
            .map(|m| !m.is_dir())
            .unwrap_or(true);
        entries.push(PendingEntry {
            path: path_str.clone(),
            rule_id: rule_id.to_string(),
            recorded_at: now.clone(),
            reason: reason.to_string(),
            reboot_delete_registered: false,
        });
        if is_file {
            files.push(path_str);
        }
    }

    if !files.is_empty() {
        match register_pending_delete(&files) {
            Ok(added) => {
                for entry in entries.iter_mut() {
                    if files.iter().any(|f| f.eq_ignore_ascii_case(&entry.path)) {
                        entry.reboot_delete_registered = true;
                    }
                }
                if added > 0 {
                    warnings.push(format!(
                        "已登记 {added} 个待删除文件到 PendingFileRenameOperations，将在重启后删除"
                    ));
                }
            }
            Err(e) => warnings.push(format!(
                "无法写入 PendingFileRenameOperations，相关文件已写入下次扫描补删清单: {e}"
            )),
        }
    }

    let manifest_path = pending_manifest_path();
    let existing = load_manifest(&manifest_path);
    let merged = merge_manifest(&existing, &entries);
    if let Err(e) = save_manifest(&manifest_path, &merged) {
        warnings.push(format!("无法保存待补删清单: {e}"));
    }
    (entries, warnings)
}

/// 读取清单中路径仍然存在的条目；用于报告与下次扫描。
pub fn existing_pending(path: &Path) -> Vec<PendingEntry> {
    load_manifest(path)
        .into_iter()
        .filter(|e| {
            let exists = std::fs::symlink_metadata(&e.path).is_ok();
            let protected = cfg!(windows)
                && crate::safety::is_protected_win_path(&e.path, &|name| std::env::var(name).ok());
            exists && !protected
        })
        .collect()
}

/// 移除清单中已经不存在（或已变为受保护路径）的条目，写回并返回保留下来的条目。
pub fn prune_manifest(path: &Path) -> Vec<PendingEntry> {
    let all = load_manifest(path);
    let kept = existing_pending(path);
    if kept.len() != all.len() {
        let _ = save_manifest(path, &kept);
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, rule: &str, reboot: bool) -> PendingEntry {
        PendingEntry {
            path: path.into(),
            rule_id: rule.into(),
            recorded_at: "t".into(),
            reason: "被占用".into(),
            reboot_delete_registered: reboot,
        }
    }

    #[test]
    fn multi_sz_roundtrip_preserves_empty_delete_target() {
        let tokens = vec![
            r"\??\C:\Program Files (x86)\360\a.exe".to_string(),
            String::new(),
            r"\??\C:\ProgramData\2345\b.exe".to_string(),
            String::new(),
        ];
        let bytes = encode_multi_sz(&tokens);
        assert_eq!(decode_multi_sz(&bytes), tokens);
        assert_eq!(decode_multi_sz(&[]), Vec::<String>::new());
        assert_eq!(decode_multi_sz(&encode_multi_sz(&[])), Vec::<String>::new());
    }

    #[test]
    fn merges_pfro_without_dropping_existing_or_duplicating() {
        let existing = vec![
            r"\??\C:\Temp\old.exe".to_string(),
            String::new(),
            r"\??\C:\Temp\move-src.txt".to_string(),
            r"\??\C:\Temp\move-dst.txt".to_string(),
        ];
        let merged = merge_pending_file_rename(
            &existing,
            &[
                r"C:\Temp\old.exe".to_string(),
                r"C:\ProgramData\360\locked.dll".to_string(),
            ],
        );
        assert_eq!(merged.len(), 6);
        assert_eq!(merged[0], r"\??\C:\Temp\old.exe");
        assert_eq!(merged[2], r"\??\C:\Temp\move-src.txt");
        assert_eq!(merged[3], r"\??\C:\Temp\move-dst.txt");
        assert_eq!(merged[4], r"\??\C:\ProgramData\360\locked.dll");
        assert_eq!(merged[5], "");
    }

    #[test]
    fn manifest_merge_dedups_case_insensitively_and_persists() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pending-cleanup.json");
        let first = vec![entry(r"C:\ProgramData\360\locked.exe", "360-suite", false)];
        save_manifest(&path, &first).unwrap();
        assert_eq!(load_manifest(&path), first);

        let updated = vec![entry(r"c:\programdata\360\LOCKED.exe", "360-suite", true)];
        let merged = merge_manifest(&load_manifest(&path), &updated);
        save_manifest(&path, &merged).unwrap();
        let loaded = load_manifest(&path);
        assert_eq!(loaded.len(), 1);
        assert!(loaded[0].reboot_delete_registered);
        assert_eq!(loaded[0].path, r"c:\programdata\360\LOCKED.exe");
    }

    #[test]
    fn existing_pending_ignores_missing_and_protected_paths() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("pending.json");
        let existing = dir.path().join("locked.tmp");
        std::fs::write(&existing, b"x").unwrap();
        let entries = vec![
            entry(&existing.to_string_lossy(), "r", true),
            entry(
                &dir.path().join("missing.tmp").to_string_lossy(),
                "r",
                false,
            ),
            entry(r"C:\Windows\System32\kernel32.dll", "r", false),
        ];
        save_manifest(&manifest, &entries).unwrap();
        let kept = existing_pending(&manifest);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].path, existing.to_string_lossy());
    }
}
