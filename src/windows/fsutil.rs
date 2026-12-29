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

/// 单个删除失败项：路径与原因（用于报告并登记重启补删）。
#[derive(Debug, Clone)]
pub struct RemoveFailure {
    pub path: PathBuf,
    pub error: String,
}

/// 删除结果：继续删完其它条目，不因单个被占用文件而中断。
#[derive(Debug, Clone, Default)]
pub struct RemoveOutcome {
    /// 调用前目标是否存在
    pub existed: bool,
    /// 失败项（可能包含失败文件及其父目录）
    pub failures: Vec<RemoveFailure>,
}

impl RemoveOutcome {
    pub fn fully_removed(&self) -> bool {
        self.existed && self.failures.is_empty()
    }
}

fn remove_inner(path: &Path, depth: usize, failures: &mut Vec<RemoveFailure>) {
    if depth > 64 {
        failures.push(RemoveFailure {
            path: path.to_path_buf(),
            error: "目录层级超过 64 层，已停止删除".to_string(),
        });
        return;
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            failures.push(RemoveFailure {
                path: path.to_path_buf(),
                error: e.to_string(),
            });
            return;
        }
    };
    let ft = meta.file_type();
    if ft.is_symlink() || is_reparse_point(&meta) {
        // 符号链接 / 目录联接（junction）/ 其他重解析点：只删除链接本身，绝不跟随到目标。
        let res = match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(_) => fs::remove_dir(path),
        };
        if let Err(e) = res {
            if e.kind() != io::ErrorKind::NotFound {
                failures.push(RemoveFailure {
                    path: path.to_path_buf(),
                    error: e.to_string(),
                });
            }
        }
        return;
    }
    if ft.is_dir() {
        match fs::read_dir(path) {
            Ok(entries) => {
                for entry in entries {
                    match entry {
                        Ok(entry) => remove_inner(&entry.path(), depth + 1, failures),
                        Err(e) => failures.push(RemoveFailure {
                            path: path.to_path_buf(),
                            error: e.to_string(),
                        }),
                    }
                }
            }
            Err(e) => failures.push(RemoveFailure {
                path: path.to_path_buf(),
                error: e.to_string(),
            }),
        }
        let res = clear_readonly(path).and_then(|()| fs::remove_dir(path));
        if let Err(e) = res {
            if e.kind() != io::ErrorKind::NotFound {
                failures.push(RemoveFailure {
                    path: path.to_path_buf(),
                    error: e.to_string(),
                });
            }
        }
    } else {
        let res = clear_readonly(path).and_then(|()| fs::remove_file(path));
        if let Err(e) = res {
            if e.kind() != io::ErrorKind::NotFound {
                failures.push(RemoveFailure {
                    path: path.to_path_buf(),
                    error: e.to_string(),
                });
            }
        }
    }
}

/// 删除文件/目录（不跟随符号链接与联接点），并返回失败项列表。
pub fn remove_path_collect(path: &Path) -> RemoveOutcome {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            let mut failures = Vec::new();
            remove_inner(path, 0, &mut failures);
            // 若递归结束时目标已消失，则去掉“父目录因非空而失败”的连带项。
            if fs::symlink_metadata(path).is_err() {
                failures.retain(|f| !is_same_or_ancestor(&f.path, path));
            }
            RemoveOutcome {
                existed: true,
                failures,
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => RemoveOutcome::default(),
        Err(e) => RemoveOutcome {
            existed: true,
            failures: vec![RemoveFailure {
                path: path.to_path_buf(),
                error: e.to_string(),
            }],
        },
    }
}

fn is_same_or_ancestor(candidate: &Path, target: &Path) -> bool {
    target.starts_with(candidate)
}

/// 删除文件/目录（不跟随符号链接与联接点）。返回 `Ok(false)` 表示目标已不存在。
pub fn remove_path(path: &Path) -> io::Result<bool> {
    let outcome = remove_path_collect(path);
    if let Some(first) = outcome.failures.first() {
        return Err(io::Error::other(format!(
            "{}: {}",
            first.path.display(),
            first.error
        )));
    }
    Ok(outcome.existed)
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
