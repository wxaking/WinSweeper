//! CLI 命令执行逻辑（`winsweeper.exe` 带参数与 `winsweeper-cli.exe` 共用）。

use crate::clean::{run_clean, CleanOptions};
use crate::cli::{Cli, Command};
use crate::report::{format_rules_table, format_scan_report};
use crate::rules::load_ruleset;
use crate::scan::{run_scan, ScanOptions};

/// 执行已解析的命令行，返回进程退出码；错误按 CLI 约定打印到 stderr。
pub fn execute_cli(cli: Cli) -> i32 {
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("错误: {e:#}");
            1
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<i32> {
    let rules = cli.rules.clone();
    let exclude = cli.exclude.clone();
    match cli.command.unwrap_or(Command::Scan {
        json: false,
        report: None,
    }) {
        Command::Ui => {
            #[cfg(windows)]
            {
                Ok(crate::windows::gui::run_gui(rules, exclude))
            }
            #[cfg(not(windows))]
            {
                let _ = (rules, exclude);
                anyhow::bail!(
                    "图形界面仅支持 Windows 10/11。当前系统为 {}；可在任意系统用 `winsweeper list-rules` 查看规则库。",
                    std::env::consts::OS
                );
            }
        }
        Command::Scan { json, report } => {
            let result = run_scan(&ScanOptions {
                rules: cli.rules.clone(),
                exclude: cli.exclude.clone(),
                report: report.clone(),
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                print!("{}", format_scan_report(&result));
                if let Some(p) = &report {
                    println!("\nJSON 报告已写入: {}", p.display());
                }
            }
            Ok(0)
        }
        Command::ListRules { json } => {
            let (set, source) = load_ruleset(cli.rules.as_deref()).map_err(anyhow::Error::msg)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&set)?);
            } else {
                println!("规则库来源: {source}\n");
                print!("{}", format_rules_table(&set));
            }
            Ok(0)
        }
        Command::Clean {
            apply,
            verify,
            yes,
            no_restore_point,
            require_restore_point,
            no_backup,
            no_elevate,
            only,
            report,
            timeout,
        } => run_clean(&CleanOptions {
            rules: cli.rules.clone(),
            exclude: cli.exclude.clone(),
            only,
            apply,
            verify,
            yes,
            no_restore_point,
            require_restore_point,
            no_backup,
            no_elevate,
            report,
            timeout_secs: timeout,
        }),
    }
}
