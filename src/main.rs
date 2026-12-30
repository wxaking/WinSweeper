#![cfg_attr(windows, windows_subsystem = "windows")]

use clap::Parser;

fn main() {
    #[cfg(windows)]
    {
        use std::ffi::OsString;

        let args: Vec<OsString> = std::env::args_os().collect();
        match winsweeper::startup::decide_launch(&args) {
            winsweeper::startup::LaunchDecision::Gui { rules, exclude } => {
                // GUI 子系统程序从启动起就没有控制台，不再需要 ShowWindow / FreeConsole。
                std::process::exit(winsweeper::windows::gui::run_gui(rules, exclude));
            }
            winsweeper::startup::LaunchDecision::Cli => {
                // 带参数运行：附加父控制台并补齐标准句柄，保留 cmd/PowerShell 重定向与交互输入。
                if !winsweeper::windows::console::prepare_for_cli() {
                    winsweeper::windows::console::show_cli_hint();
                    std::process::exit(1);
                }
                let cli = winsweeper::cli::Cli::parse_from(args);
                std::process::exit(winsweeper::runner::execute_cli(cli));
            }
        }
    }
    #[cfg(not(windows))]
    {
        let cli = winsweeper::cli::Cli::parse();
        std::process::exit(winsweeper::runner::execute_cli(cli));
    }
}
