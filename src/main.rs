use clap::Parser;

use winsweeper::clean::{run_clean, CleanOptions};
use winsweeper::cli::{Cli, Command};
use winsweeper::report::{format_rules_table, format_scan_report};
use winsweeper::rules::load_ruleset;
use winsweeper::scan::{run_scan, ScanOptions};

fn main() {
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
    match cli.command.unwrap_or(Command::Scan {
        json: false,
        report: None,
    }) {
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
