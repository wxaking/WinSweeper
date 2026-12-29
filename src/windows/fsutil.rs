//! 文件系统辅助：删除前不跟随符号链接/联接点、清除只读属性、备份文件名清洗。

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::safety::parse_win_path;

#[allow(clippy::permissions_set_readonly_false)] // 仅 Windows：清除 FILE_ATTRIBUTE_READONLY 位
fn clear_readonly(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.permissions().readonly() {
        let mut perms = meta.permissions();
        perms.set_readonly(false);
        fs::set_permissions(path, perms)?;
    }
    Ok(())
}

fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn remove_inner(path: &Path, depth: usize) -> io::Result<()> {
    if depth > 64 {
        return Err(io::Error::other("目录层级超过 64 层，已停止删除"));
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let ft = meta.file_type();
    if ft.is_symlink() || is_reparse_point(&meta) {
        // 符号链接 / 目录联接（junction）/ 其他重解析点：只删除链接本身，绝不跟随到目标。
        return match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(_) => fs::remove_dir(path),
        };
    }
    if ft.is_dir() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            remove_inner(&entry.path(), depth + 1)?;
        }
        clear_readonly(path)?;
        fs::remove_dir(path)
    } else {
        clear_readonly(path)?;
        fs::remove_file(path)
    }
}

/// 删除文件/目录（不跟随符号链接与联接点）。返回 `Ok(false)` 表示目标已不存在。
pub fn remove_path(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            remove_inner(path, 0)?;
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// 把任意键名/路径变成安全的文件名片段。
pub fn sanitize_file_name(input: &str) -> String {
    let mut out = String::new();
    for c in input.chars() {
        if c.is_alphanumeric() || c == '-' || c == '_' || c == '.' {
            out.push(c);
        } else {
            out.push('_');
        }
        if out.chars().count() >= 72 {
            break;
        }
    }
    let trimmed = out.trim_matches(|c| c == '.' || c == '_');
    if trimmed.is_empty() {
        "item".to_string()
    } else {
        trimmed.to_string()
    }
}

/// 启动文件夹（当前用户与所有用户）。
pub fn startup_folders() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(appdata) = std::env::var_os("APPDATA") {
        dirs.push(
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        );
    }
    if let Some(pd) = std::env::var_os("ProgramData") {
        dirs.push(
            PathBuf::from(pd)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        );
    }
    dirs
}

/// 路径是否直接位于某个“启动”文件夹内（用于删除前校验）。
pub fn is_direct_child_of_startup(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let Ok(parent_p) = parse_win_path(&parent.to_string_lossy()) else {
        return false;
    };
    startup_folders().iter().any(|dir| {
        parse_win_path(&dir.to_string_lossy())
            .map(|d| d.drive == parent_p.drive && d.dirs_eq(&parent_p))
            .unwrap_or(false)
    })
}
