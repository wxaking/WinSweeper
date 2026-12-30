//! 启动模式判定、控制台句柄辅助与启动诊断日志。
//!
//! 这里的判定/格式化/日志回退逻辑保持跨平台，方便 Linux 与 Windows 单元测试共同覆盖。

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use chrono::Utc;
use clap::Parser;

use crate::cli::{Cli, Command};
use crate::model::TOOL_VERSION;

/// Windows `winsweeper.exe`（GUI 子系统）的启动模式。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchDecision {
    /// 默认无参数启动，或显式 `ui` 子命令（保留 `--rules` / `--exclude`）。
    Gui {
        rules: Option<PathBuf>,
        exclude: Vec<String>,
    },
    /// 命令行模式：由 GUI 可执行文件附加父控制台后执行，或由 `winsweeper-cli.exe` 执行。
    Cli,
}

/// 根据原始参数判定 `winsweeper.exe` 进入 GUI 还是 CLI。
///
/// - 只有程序名（无参数）：Windows 默认双击场景，进入 GUI；
/// - 能解析为 `ui` 子命令：进入 GUI，并透传全局参数；
/// - 其他任何参数（包括 `scan`、`--help`、参数错误）：进入 CLI，由 clap 输出错误并保留退出码。
pub fn decide_launch(args: &[OsString]) -> LaunchDecision {
    if args.len() <= 1 {
        return LaunchDecision::Gui {
            rules: None,
            exclude: Vec::new(),
        };
    }
    match Cli::try_parse_from(args) {
        Ok(cli) if matches!(cli.command, Some(Command::Ui)) => LaunchDecision::Gui {
            rules: cli.rules,
            exclude: cli.exclude,
        },
        _ => LaunchDecision::Cli,
    }
}

/// `GetStdHandle` 返回 NULL（0）或 INVALID_HANDLE_VALUE（-1）时都视为未重定向且需要补齐。
pub fn handle_is_missing(raw: isize) -> bool {
    raw == 0 || raw == -1
}

/// CLI 是否有可用的输出出口：已附加父控制台，或 stdout/stderr 至少有一个有效句柄（重定向/管道）。
pub fn console_io_available(attached: bool, stdout_raw: isize, stderr_raw: isize) -> bool {
    attached || !handle_is_missing(stdout_raw) || !handle_is_missing(stderr_raw)
}

/// 启动日志候选路径：优先 `%ProgramData%\WinSweeper\logs\startup.log`，
/// 其次 `%LOCALAPPDATA%\WinSweeper\startup.log`，最后 `%TEMP%\WinSweeper\startup.log`。
pub fn startup_log_candidates(
    program_data: Option<&Path>,
    local_app_data: Option<&Path>,
    temp: Option<&Path>,
) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push = |path: PathBuf| {
        if !out.contains(&path) {
            out.push(path);
        }
    };
    if let Some(pd) = program_data {
        push(pd.join("WinSweeper").join("logs").join("startup.log"));
    }
    if let Some(local) = local_app_data {
        push(local.join("WinSweeper").join("startup.log"));
    }
    if let Some(tmp) = temp {
        push(tmp.join("WinSweeper").join("startup.log"));
    }
    out
}

fn current_startup_log_candidates() -> Vec<PathBuf> {
    let program_data = std::env::var_os("ProgramData").map(PathBuf::from);
    let local_app_data = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let temp = std::env::var_os("TEMP")
        .or_else(|| std::env::var_os("TMP"))
        .map(PathBuf::from)
        .or_else(|| Some(std::env::temp_dir()));
    startup_log_candidates(
        program_data.as_deref(),
        local_app_data.as_deref(),
        temp.as_deref(),
    )
}

/// 诊断日志单行格式：`[UTC 时间] [v版本] 事件`。
pub fn format_startup_log_line(timestamp: &str, version: &str, event: &str) -> String {
    format!("[{timestamp}] [v{version}] {event}\n")
}

/// 启动失败弹窗文本（纯函数，便于测试）。
pub fn format_startup_error(
    step: &str,
    api: &str,
    error_code: Option<u32>,
    log_path: Option<&Path>,
) -> String {
    let mut text = format!("WinSweeper 启动失败：{step}\n");
    if !api.is_empty() {
        text.push_str(&format!("失败调用：{api}\n"));
    }
    if let Some(code) = error_code {
        text.push_str(&format!("Windows 错误码：{code}\n"));
    }
    match log_path {
        Some(path) => {
            text.push_str(&format!("启动诊断日志：{}\n", path.display()));
        }
        None => {
            text.push_str("启动诊断日志：未能写入（ProgramData / LOCALAPPDATA / TEMP 均不可写）\n");
        }
    }
    text.push_str("\n请把启动诊断日志发给开发者，或重新下载最新版本后再试。");
    text
}

/// Panic 弹窗文本（纯函数，便于测试）。
pub fn format_panic_message(payload: &str, location: &str, log_path: Option<&Path>) -> String {
    let mut text = format!(
        "WinSweeper 发生内部错误，程序即将退出。\n\n错误信息：{payload}\n位置：{location}\n"
    );
    match log_path {
        Some(path) => text.push_str(&format!("启动诊断日志：{}\n", path.display())),
        None => text.push_str("启动诊断日志：未能写入\n"),
    }
    text.push_str("\n请把诊断日志发给开发者，或重新下载最新版本后再试。");
    text
}

/// 简易启动诊断日志：打开时按候选顺序尝试，任何一步失败就回退下一处；每次写入都重新打开，避免句柄长期占用。
pub struct StartupLog {
    path: Option<PathBuf>,
}

impl StartupLog {
    pub fn open(candidates: &[PathBuf]) -> Self {
        for candidate in candidates {
            if let Some(parent) = candidate.parent() {
                if std::fs::create_dir_all(parent).is_err() {
                    continue;
                }
            }
            match OpenOptions::new().create(true).append(true).open(candidate) {
                Ok(_) => {
                    return Self {
                        path: Some(candidate.clone()),
                    }
                }
                Err(_) => continue,
            }
        }
        Self { path: None }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn log(&self, event: &str) {
        let Some(path) = &self.path else {
            return;
        };
        let now = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
        let line = format_startup_log_line(&now, TOOL_VERSION, event);
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = file.write_all(line.as_bytes());
        }
    }
}

static GLOBAL_STARTUP_LOG: OnceLock<Mutex<StartupLog>> = OnceLock::new();

fn global_log_cell() -> &'static Mutex<StartupLog> {
    GLOBAL_STARTUP_LOG.get_or_init(|| Mutex::new(StartupLog { path: None }))
}

/// 初始化全局启动日志，返回实际使用的日志路径（全部不可写时为 `None`）。
pub fn init_startup_log() -> Option<PathBuf> {
    let log = StartupLog::open(&current_startup_log_candidates());
    let path = log.path().map(Path::to_path_buf);
    if let Ok(mut cell) = global_log_cell().lock() {
        *cell = log;
    }
    path
}

/// 写入一条全局启动诊断日志（未初始化或不可写时静默忽略）。
pub fn log_startup(event: &str) {
    if let Ok(cell) = global_log_cell().lock() {
        cell.log(event);
    }
}

/// 当前全局启动日志路径。
pub fn startup_log_path() -> Option<PathBuf> {
    global_log_cell()
        .lock()
        .ok()
        .and_then(|cell| cell.path().map(Path::to_path_buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn decide_launch_no_args_is_gui() {
        assert_eq!(
            decide_launch(&args(&["winsweeper"])),
            LaunchDecision::Gui {
                rules: None,
                exclude: Vec::new(),
            }
        );
    }

    #[test]
    fn decide_launch_ui_is_gui_and_keeps_global_options() {
        assert_eq!(
            decide_launch(&args(&["winsweeper", "ui"])),
            LaunchDecision::Gui {
                rules: None,
                exclude: Vec::new(),
            }
        );
        let decision = decide_launch(&args(&[
            "winsweeper",
            "--rules",
            "custom.toml",
            "--exclude",
            "360-suite",
            "ui",
        ]));
        assert_eq!(
            decision,
            LaunchDecision::Gui {
                rules: Some(PathBuf::from("custom.toml")),
                exclude: vec!["360-suite".to_string()],
            }
        );
    }

    #[test]
    fn decide_launch_other_args_are_cli() {
        for case in [
            vec!["winsweeper", "scan"],
            vec!["winsweeper", "list-rules", "--json"],
            vec!["winsweeper", "clean", "--apply", "--yes"],
            vec!["winsweeper", "--help"],
            vec!["winsweeper", "--version"],
            vec!["winsweeper", "--rules", "custom.toml"],
            vec!["winsweeper", "--rules", "ui"],
            vec!["winsweeper", "not-a-command"],
        ] {
            assert_eq!(
                decide_launch(&args(&case)),
                LaunchDecision::Cli,
                "case: {case:?}"
            );
        }
    }

    #[test]
    fn console_subsystem_helpers_cover_redirect_and_attach() {
        assert!(handle_is_missing(0));
        assert!(handle_is_missing(-1));
        assert!(!handle_is_missing(123));
        assert!(!console_io_available(false, 0, 0));
        assert!(console_io_available(true, 0, 0));
        assert!(console_io_available(false, 123, 0));
        assert!(console_io_available(false, 0, 456));
        assert!(console_io_available(false, -1, 789));
    }

    #[test]
    fn startup_error_formatting_includes_step_code_and_log() {
        let msg = format_startup_error(
            "无法创建主窗口",
            "CreateWindowExW",
            Some(1400),
            Some(Path::new(r"C:\ProgramData\WinSweeper\logs\startup.log")),
        );
        assert!(msg.contains("无法创建主窗口"));
        assert!(msg.contains("CreateWindowExW"));
        assert!(msg.contains("1400"));
        assert!(msg.contains(r"C:\ProgramData\WinSweeper\logs\startup.log"));

        let msg = format_startup_error("步骤X", "", None, None);
        assert!(msg.contains("步骤X"));
        assert!(!msg.contains("失败调用"));
        assert!(!msg.contains("Windows 错误码"));
        assert!(msg.contains("未能写入"));
    }

    #[test]
    fn panic_message_formatting_contains_payload_location_and_log() {
        let msg = format_panic_message(
            "boom",
            "src/windows/gui.rs:100:5",
            Some(Path::new(r"C:\Temp\WinSweeper\startup.log")),
        );
        assert!(msg.contains("boom"));
        assert!(msg.contains("src/windows/gui.rs:100:5"));
        assert!(msg.contains(r"C:\Temp\WinSweeper\startup.log"));
    }

    #[test]
    fn startup_log_candidates_order_and_dedup() {
        let list = startup_log_candidates(
            Some(Path::new("/ProgramData")),
            Some(Path::new("/Users/u/AppData/Local")),
            Some(Path::new("/Users/u/AppData/Local/Temp")),
        );
        assert_eq!(
            list,
            vec![
                PathBuf::from("/ProgramData").join("WinSweeper/logs/startup.log"),
                PathBuf::from("/Users/u/AppData/Local").join("WinSweeper/startup.log"),
                PathBuf::from("/Users/u/AppData/Local/Temp").join("WinSweeper/startup.log"),
            ]
        );
        let same_temp = PathBuf::from("/tmp");
        let deduped = startup_log_candidates(None, Some(&same_temp), Some(&same_temp));
        assert_eq!(deduped, vec![same_temp.join("WinSweeper/startup.log")]);
    }

    #[test]
    fn startup_log_falls_back_and_writes_versioned_line() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("blocked");
        std::fs::write(&blocker, b"not a directory").unwrap();
        let blocked = blocker.join("logs").join("startup.log");
        let fallback = dir.path().join("fallback").join("startup.log");
        let log = StartupLog::open(&[blocked, fallback.clone()]);
        assert_eq!(log.path(), Some(fallback.as_path()));
        log.log("startup-begin: test");
        let content = std::fs::read_to_string(&fallback).unwrap();
        assert!(content.contains(&format!("[v{TOOL_VERSION}]")));
        assert!(content.contains("startup-begin: test"));
        assert!(content.starts_with('['));
    }
}
