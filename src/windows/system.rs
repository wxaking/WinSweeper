//! 进程、计划任务、启动文件夹、提权、还原点与系统版本。

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};
use windows_sys::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use crate::csv::{parse_csv_line, parse_task_row};
use crate::model::{
    shorten, ProcessItem, RestorePointResult, StartupItem, StartupLocation, TaskItem,
};

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

// ---------------------------------------------------------------------------
// 进程
// ---------------------------------------------------------------------------

pub fn list_processes(warnings: &mut Vec<String>) -> Vec<ProcessItem> {
    let mut items = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            warnings.push("无法创建进程快照（Toolhelp32），本次扫描未包含运行中进程".to_string());
            return items;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let image = String::from_utf16_lossy(&entry.szExeFile[..end]);
                if !image.is_empty() {
                    items.push(ProcessItem {
                        pid: entry.th32ProcessID,
                        image,
                    });
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    items
}

pub fn kill_process(pid: u32) -> Result<(), String> {
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if handle.is_null() {
            return Err(format!("无法打开进程（错误码 {}）", GetLastError()));
        }
        let ok = TerminateProcess(handle, 1);
        let err = GetLastError();
        CloseHandle(handle);
        if ok == 0 {
            Err(format!("终止进程失败（错误码 {err}）"))
        } else {
            Ok(())
        }
    }
}

struct ProcNode {
    pid: u32,
    ppid: u32,
    image: String,
}

fn process_table() -> Vec<ProcNode> {
    let mut items = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return items;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let image = String::from_utf16_lossy(&entry.szExeFile[..end]);
                if !image.is_empty() && entry.th32ProcessID != 0 {
                    items.push(ProcNode {
                        pid: entry.th32ProcessID,
                        ppid: entry.th32ParentProcessID,
                        image,
                    });
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    items
}

fn process_alive(pid: u32) -> bool {
    unsafe {
        let handle = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        );
        if handle.is_null() {
            return false;
        }
        let wait = WaitForSingleObject(handle, 0);
        CloseHandle(handle);
        // WAIT_TIMEOUT (258) 表示仍在运行；WAIT_OBJECT_0 (0) 表示已退出。
        wait != 0
    }
}

/// 结束整棵进程树（先子进程后父进程），跳过系统关键白名单进程。
/// 返回 (成功结束的进程数, 因白名单跳过的进程数)。必要时用 taskkill 兜底根进程。
pub fn kill_process_tree(
    root_pid: u32,
    protected: &dyn Fn(&str) -> bool,
) -> Result<(usize, usize), String> {
    let table = process_table();
    let own_pid = std::process::id();
    // 收集 root 的所有后代及 root 自己，附带深度（深度大的是子进程，先杀）。
    let mut found: Vec<(u32, String, usize)> = Vec::new();
    let mut frontier: Vec<(u32, usize)> = vec![(root_pid, 0)];
    let mut seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
    seen.insert(root_pid);
    while let Some((pid, depth)) = frontier.pop() {
        if let Some(node) = table.iter().find(|n| n.pid == pid) {
            found.push((pid, node.image.clone(), depth));
        } else if pid == root_pid {
            // root 可能刚退出，仍然尝试结束一次（无 image 可查白名单）
            found.push((pid, String::new(), depth));
        }
        if depth >= 32 {
            continue;
        }
        for node in &table {
            if node.ppid == pid && seen.insert(node.pid) {
                frontier.push((node.pid, depth + 1));
            }
        }
    }
    found.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));

    let mut killed = 0usize;
    let mut skipped = 0usize;
    let mut root_skipped = false;
    for (pid, image, _) in &found {
        if *pid == own_pid {
            skipped += 1;
            if *pid == root_pid {
                root_skipped = true;
            }
            continue;
        }
        if !image.is_empty() && protected(image) {
            skipped += 1;
            if *pid == root_pid {
                root_skipped = true;
            }
            continue;
        }
        if !process_alive(*pid) {
            continue;
        }
        if kill_process(*pid).is_ok() {
            killed += 1;
        }
    }
    // 等待子进程退出；若根进程仍存活，用 taskkill 单 PID 兜底（不用 /T，避免波及白名单子进程）。
    std::thread::sleep(Duration::from_millis(150));
    if process_alive(root_pid) && !root_skipped {
        let pid_str = root_pid.to_string();
        let _ = run_helper("taskkill.exe", &["/PID", &pid_str, "/F"]);
        std::thread::sleep(Duration::from_millis(200));
    }
    if process_alive(root_pid) {
        return Err(format!(
            "进程树中的根进程 PID {root_pid} 未能结束（可能受保护或无权限）"
        ));
    }
    Ok((killed, skipped))
}

// ---------------------------------------------------------------------------
// 计划任务 / 启动文件夹
// ---------------------------------------------------------------------------

/// 导出任务计划为 CSV 并解析每一行。输出通过 `chcp 65001` 切到 UTF-8，兼容中文任务名。
pub fn collect_tasks(warnings: &mut Vec<String>) -> Vec<TaskItem> {
    let mut tasks = Vec::new();
    let output = Command::new("cmd.exe")
        .args(["/C", "chcp 65001>nul & schtasks.exe /Query /FO CSV /NH /V"])
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let output = match output {
        Ok(o) => o,
        Err(e) => {
            warnings.push(format!("无法运行 schtasks 查询计划任务: {e}"));
            return tasks;
        }
    };
    if !output.status.success() {
        warnings.push(format!(
            "schtasks 查询失败（退出码 {:?}）: {}",
            output.status.code(),
            output_text(&output)
        ));
        return tasks;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut seen = std::collections::HashSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let fields = parse_csv_line(line);
        if let Some((name, command)) = parse_task_row(&fields) {
            if seen.insert(name.to_lowercase()) {
                tasks.push(TaskItem { name, command });
            }
        }
    }
    tasks.sort_by(|a, b| a.name.cmp(&b.name));
    tasks
}

pub fn collect_startup_folders(warnings: &mut Vec<String>) -> Vec<StartupItem> {
    let mut items = Vec::new();
    for dir in crate::windows::fsutil::startup_folders() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                warnings.push(format!("无法读取启动文件夹 {}: {e}", dir.display()));
                continue;
            }
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let path = entry.path();
            match entry.file_type() {
                Ok(ft) if ft.is_dir() => continue,
                Err(_) => continue,
                _ => {}
            }
            let path_str = path.to_string_lossy().to_string();
            items.push(StartupItem {
                location: StartupLocation::StartupFolder,
                key_path: String::new(),
                value_name: name.clone(),
                name,
                command: path_str.clone(),
                file_path: Some(path_str),
            });
        }
    }
    items
}

// ---------------------------------------------------------------------------
// 命令执行
// ---------------------------------------------------------------------------

pub fn run_helper(program: &str, args: &[&str]) -> std::io::Result<Output> {
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
}

pub fn output_text(output: &Output) -> String {
    let mut text = String::new();
    text.push_str(&String::from_utf8_lossy(&output.stdout));
    if !output.stderr.is_empty() {
        if !text.is_empty() {
            text.push(' ');
        }
        text.push_str(&String::from_utf8_lossy(&output.stderr));
    }
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    shorten(&collapsed, 280)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitOutcome {
    Exited(Option<i32>),
    TimedOut,
    SpawnFailed(String),
}

pub fn run_child_with_timeout(mut cmd: Command, timeout_secs: u64) -> WaitOutcome {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return WaitOutcome::SpawnFailed(e.to_string()),
    };
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return WaitOutcome::Exited(status.code()),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let pid = child.id().to_string();
                    // 尝试结束整个进程树，再兜底 kill 自身
                    let _ = run_helper("taskkill.exe", &["/PID", &pid, "/T", "/F"]);
                    let _ = child.kill();
                    let _ = child.wait();
                    return WaitOutcome::TimedOut;
                }
                std::thread::sleep(Duration::from_millis(150));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return WaitOutcome::SpawnFailed(e.to_string());
            }
        }
    }
}

pub fn run_cmd_with_timeout(cmd_line: &str, timeout_secs: u64) -> WaitOutcome {
    let mut cmd = Command::new("cmd.exe");
    cmd.arg("/C").arg(cmd_line);
    run_child_with_timeout(cmd, timeout_secs)
}

pub fn run_program_with_timeout(program: &str, args: &[&str], timeout_secs: u64) -> WaitOutcome {
    let mut cmd = Command::new(program);
    cmd.args(args);
    run_child_with_timeout(cmd, timeout_secs)
}

// ---------------------------------------------------------------------------
// 提权 / 权限
// ---------------------------------------------------------------------------

pub fn is_elevated() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevationOutcome {
    Launched,
    Cancelled,
    Failed(String),
}

/// 用 UAC（ShellExecuteW + runas）以管理员身份启动指定程序并传入参数。
fn shell_execute_runas(exe: &std::path::Path, params: &str) -> ElevationOutcome {
    let verb = wide("runas");
    let file = wide(&exe.to_string_lossy());
    let params_w = wide(params);
    // 保留当前工作目录，避免提权后的新进程无法解析相对路径参数（--rules / --report）。
    let cwd = std::env::current_dir().unwrap_or_default();
    let cwd_w = wide(&cwd.to_string_lossy());
    let cwd_ptr = if cwd.as_os_str().is_empty() {
        std::ptr::null()
    } else {
        cwd_w.as_ptr()
    };
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params_w.as_ptr(),
            cwd_ptr,
            SW_SHOWNORMAL,
        )
    };
    let code = result as isize;
    if code > 32 {
        return ElevationOutcome::Launched;
    }
    let err = unsafe { GetLastError() };
    if err == 1223 {
        ElevationOutcome::Cancelled
    } else {
        ElevationOutcome::Failed(format!("ShellExecuteW 返回 {code}，错误码 {err}"))
    }
}

/// 用 UAC（ShellExecuteW + runas）重启自身，并追加 `--no-elevate` 避免提权失败时循环。
pub fn relaunch_elevated() -> ElevationOutcome {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return ElevationOutcome::Failed(format!("无法获取当前程序路径: {e}")),
    };
    let mut args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    args.push(std::ffi::OsString::from("--no-elevate"));
    let params = args
        .iter()
        .map(|a| crate::safety::quote_windows_arg(&a.to_string_lossy()))
        .collect::<Vec<_>>()
        .join(" ");
    shell_execute_runas(&exe, &params)
}

/// GUI 模式 UAC 提权：保留当前参数重新启动自身（无参数时新进程也无参数，直接进入 GUI）。
pub fn relaunch_gui_elevated() -> ElevationOutcome {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return ElevationOutcome::Failed(format!("无法获取当前程序路径: {e}")),
    };
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let params = args
        .iter()
        .map(|a| crate::safety::quote_windows_arg(&a.to_string_lossy()))
        .collect::<Vec<_>>()
        .join(" ");
    shell_execute_runas(&exe, &params)
}

// ---------------------------------------------------------------------------
// 系统还原点 / 目录 / 版本
// ---------------------------------------------------------------------------

pub fn create_restore_point() -> RestorePointResult {
    let script = "Checkpoint-Computer -Description 'WinSweeper pre-clean restore point' -RestorePointType 'MODIFY_SETTINGS'";
    let output = run_helper(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
    );
    match output {
        Ok(o) if o.status.success() => RestorePointResult {
            attempted: true,
            ok: true,
            message: "已创建系统还原点".to_string(),
        },
        Ok(o) => RestorePointResult {
            attempted: true,
            ok: false,
            message: format!(
                "Checkpoint-Computer 失败（可能是系统保护未开启，或 24 小时内已创建过还原点）{}",
                {
                    let t = output_text(&o);
                    if t.is_empty() {
                        String::new()
                    } else {
                        format!(": {t}")
                    }
                }
            ),
        },
        Err(e) => RestorePointResult {
            attempted: true,
            ok: false,
            message: format!("无法运行 PowerShell 创建还原点: {e}"),
        },
    }
}

pub fn program_data() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

pub fn backups_root() -> PathBuf {
    program_data().join("WinSweeper").join("backups")
}

pub fn reports_root() -> PathBuf {
    program_data().join("WinSweeper").join("reports")
}

pub fn timestamp() -> String {
    chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string()
}

pub fn create_backup_dir() -> Result<PathBuf, String> {
    let dir = backups_root().join(format!("{}-{}", timestamp(), std::process::id() % 100000));
    for sub in ["registry", "startup"] {
        std::fs::create_dir_all(dir.join(sub))
            .map_err(|e| format!("无法创建备份目录 {}: {e}", dir.join(sub).display()))?;
    }
    Ok(dir)
}

pub fn default_report_path(prefix: &str) -> PathBuf {
    reports_root().join(format!("{prefix}-{}.json", timestamp()))
}

/// 读取注册表拼出系统版本，例如 `Windows 11 专业版 (24H2, build 26100)`。
pub fn os_version() -> String {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(key) = hklm.open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        KEY_READ | KEY_WOW64_64KEY,
    ) else {
        return format!("Windows ({})", std::env::consts::OS);
    };
    let product: String = key
        .get_value("ProductName")
        .unwrap_or_else(|_| "Windows".to_string());
    let display_version: String = key
        .get_value("DisplayVersion")
        .or_else(|_| key.get_value("ReleaseId"))
        .unwrap_or_default();
    let build: String = key
        .get_value("CurrentBuildNumber")
        .or_else(|_| key.get_value("CurrentBuild"))
        .unwrap_or_default();

    let build_num: u32 = build.parse().unwrap_or(0);
    let product = if build_num >= 22000 && product.starts_with("Windows 10") {
        format!("Windows 11{}", &product["Windows 10".len()..])
    } else {
        product
    };
    let mut extra: Vec<String> = Vec::new();
    if !display_version.trim().is_empty() {
        extra.push(display_version.trim().to_string());
    }
    if !build.trim().is_empty() {
        extra.push(format!("build {}", build.trim()));
    }
    if extra.is_empty() {
        product
    } else {
        format!("{product} ({})", extra.join(", "))
    }
}
