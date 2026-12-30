use clap::Parser;

use winsweeper::clean::{run_clean, CleanOptions};
use winsweeper::cli::{Cli, Command};
use winsweeper::report::{format_rules_table, format_scan_report};
use winsweeper::rules::load_ruleset;
use winsweeper::scan::{run_scan, ScanOptions};

fn main() {
    #[cfg(windows)]
    {
        // 无参数启动（双击或直接运行 winsweeper.exe）：进入图形界面，并释放多余的独立控制台窗口。
        if std::env::args_os().len() == 1 {
            winsweeper::windows::gui::prepare_console_for_gui();
            let code = winsweeper::windows::gui::run_gui(None, Vec::new());
            std::process::exit(code);
        }
    }
    let cli = Cli::parse();
    let code = match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("错误: {e:#}");
            1
        }
    };
    std::process::exit(code);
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
                winsweeper::windows::gui::prepare_console_for_gui();
                Ok(winsweeper::windows::gui::run_gui(rules, exclude))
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
