//! GUI 子系统 `winsweeper.exe` 带参数运行时的控制台兼容层。
//!
//! 默认双击（无参数）不会调用这里，因此不会创建任何控制台窗口；
//! 仅当显式传入 CLI 参数时才附加父控制台，并补齐被重定向或缺失的标准句柄。

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{
    AttachConsole, GetStdHandle, SetConsoleOutputCP, SetStdHandle, ATTACH_PARENT_PROCESS,
    STD_ERROR_HANDLE, STD_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, MB_ICONINFORMATION, MB_OK, MB_TOPMOST,
};

use crate::startup::{console_io_available, handle_is_missing};

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn open_console_device(name: &str, access: u32) -> HANDLE {
    let name_w = wide(name);
    unsafe {
        CreateFileW(
            name_w.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    }
}

/// 保留已重定向/继承的有效句柄；只有缺失（NULL / INVALID_HANDLE_VALUE）时才打开 CONOUT$/CONIN$。
unsafe fn ensure_std_handle(id: STD_HANDLE, device: &str, access: u32) -> bool {
    let current = GetStdHandle(id);
    if !handle_is_missing(current as isize) {
        return true;
    }
    let opened = open_console_device(device, access);
    if handle_is_missing(opened as isize) {
        return false;
    }
    SetStdHandle(id, opened) != 0
}

/// 为 GUI 可执行文件的 CLI 模式准备控制台；返回是否存在可用的控制台/重定向输出。
pub fn prepare_for_cli() -> bool {
    unsafe {
        // GUI 子系统进程默认没有控制台；从 cmd/PowerShell 启动时附加到父控制台。
        let attached = AttachConsole(ATTACH_PARENT_PROCESS) != 0;
        if attached {
            // Rust 以 UTF-8 输出；统一切到 UTF-8 代码页避免中文乱码。只改输出代码页，不影响输入。
            let _ = SetConsoleOutputCP(65001);
        }
        let stdout_ok =
            ensure_std_handle(STD_OUTPUT_HANDLE, "CONOUT$", GENERIC_READ | GENERIC_WRITE);
        let stderr_ok =
            ensure_std_handle(STD_ERROR_HANDLE, "CONOUT$", GENERIC_READ | GENERIC_WRITE);
        // stdin 仅在未重定向/未继承时补 CONIN$，保证交互确认（clean --apply）可读取输入。
        let _ = ensure_std_handle(STD_INPUT_HANDLE, "CONIN$", GENERIC_READ | GENERIC_WRITE);
        console_io_available(
            attached,
            if stdout_ok { 1 } else { 0 },
            if stderr_ok { 1 } else { 0 },
        )
    }
}

/// 从资源管理器等无父控制台环境运行 `winsweeper.exe scan` 时的提示（不阻塞脚本：有重定向时不会调用）。
pub fn show_cli_hint() {
    let text =
        "winsweeper.exe 是图形界面程序，带命令行参数运行时需要从 cmd 或 PowerShell 启动。\n\n\
日常使用请直接双击 winsweeper.exe 打开图形界面；\n\
批处理 / 脚本 / CI 请使用 winsweeper-cli.exe。\n\n\
示例：\n  winsweeper-cli.exe scan\n  winsweeper-cli.exe clean --apply";
    let t = wide(text);
    let c = wide("WinSweeper 命令行模式");
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            t.as_ptr(),
            c.as_ptr(),
            MB_OK | MB_ICONINFORMATION | MB_TOPMOST,
        );
    }
}
