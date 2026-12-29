//! 清理流程：默认演练；`--apply` 时先确认、提权、创建还原点、备份，再按安全顺序执行。

use std::path::PathBuf;

#[cfg(windows)]
use crate::model::{CleanReport, Rule, Summary, TOOL_NAME, TOOL_VERSION};
#[cfg(windows)]
use crate::plan::{dry_run_actions, sort_for_cleanup, sort_for_report};
#[cfg(windows)]
use crate::report::{format_clean_report, now_string};
use crate::rules::load_ruleset;
#[cfg(windows)]
use crate::scan::match_snapshot;
use crate::scan::select_rules;
#[cfg(windows)]
use std::io::Write;

#[derive(Debug, Clone, Default)]
pub struct CleanOptions {
    pub rules: Option<PathBuf>,
    pub exclude: Vec<String>,
    pub only: Vec<String>,
    pub apply: bool,
    pub yes: bool,
    pub no_restore_point: bool,
    pub require_restore_point: bool,
    pub no_backup: bool,
    pub no_elevate: bool,
    pub report: Option<PathBuf>,
    pub timeout_secs: u64,
}

/// 清理入口；返回进程退出码（0 成功/演练/取消，3 有动作失败）。
pub fn run_clean(opts: &CleanOptions) -> anyhow::Result<i32> {
    let (ruleset, _source) = load_ruleset(opts.rules.as_deref()).map_err(anyhow::Error::msg)?;
    let rules = select_rules(&ruleset, &opts.only, &opts.exclude).map_err(anyhow::Error::msg)?;

    #[cfg(not(windows))]
    {
        let _ = (opts, &rules);
        anyhow::bail!(
            "清理仅支持 Windows 10/11。当前系统为 {}；可在任意系统用 `winsweeper list-rules` 查看规则库。",
            std::env::consts::OS
        );
    }

    #[cfg(windows)]
    {
        run_clean_windows(opts, &rules)
    }
}

#[cfg(windows)]
fn run_clean_windows(opts: &CleanOptions, rules: &[Rule]) -> anyhow::Result<i32> {
    use crate::windows;
    use crate::windows::ElevationOutcome;

    // 1) 只读扫描，得到本次的命中项
    let platform = windows::scan(rules).map_err(anyhow::Error::msg)?;
    let mut findings = match_snapshot(rules, &platform.snapshot, Some(std::process::id()));
    findings.extend(platform.path_findings);
    findings.extend(platform.registry_findings);
    sort_for_report(&mut findings);

    let mut warnings = platform.warnings.clone();
    let elevated = platform.elevated;
    let selected_rules: Vec<String> = {
        let mut v: Vec<String> = findings.iter().map(|f| f.rule_id.clone()).collect();
        v.sort();
        v.dedup();
        v
    };

    // 2) --apply 且不是管理员：自动请求 UAC 提权，在新窗口继续（尽量保留原参数）
    if opts.apply && !elevated && !opts.no_elevate {
        match windows::relaunch_elevated() {
            ElevationOutcome::Launched => {
                println!("已请求管理员权限。请在弹出的 UAC 窗口中确认，清理会在新窗口继续。");
                return Ok(0);
            }
            ElevationOutcome::Cancelled => {
                println!("未获得管理员权限（UAC 已取消），清理未执行。");
                return Ok(0);
            }
            ElevationOutcome::Failed(e) => {
                anyhow::bail!("无法自动请求管理员权限: {e}。请右键“以管理员身份运行”终端后重试。");
            }
        }
    }

    // 3) 没有命中：直接给出空报告
    if findings.is_empty() {
        let report = CleanReport {
            tool: TOOL_NAME.to_string(),
            version: TOOL_VERSION.to_string(),
            generated_at: now_string(),
            dry_run: !opts.apply,
            elevated,
            selected_rules: Vec::new(),
            restore_point: None,
            backup_dir: None,
            actions: Vec::new(),
            summary: Summary::default(),
            warnings,
            report_path: opts.report.as_ref().map(|p| p.display().to_string()),
        };
        if let Some(p) = &opts.report {
            crate::report::write_json(p, &report).map_err(anyhow::Error::msg)?;
        }
        print!("{}", format_clean_report(&report));
        return Ok(0);
    }

    // 4) 演练：不改动系统，输出计划
    if !opts.apply {
        let actions = dry_run_actions(&findings);
        let report = CleanReport {
            tool: TOOL_NAME.to_string(),
            version: TOOL_VERSION.to_string(),
            generated_at: now_string(),
            dry_run: true,
            elevated,
            selected_rules,
            restore_point: None,
            backup_dir: None,
            summary: Summary::from_actions(&actions),
            actions,
            warnings,
            report_path: opts.report.as_ref().map(|p| p.display().to_string()),
        };
        if let Some(p) = &opts.report {
            crate::report::write_json(p, &report).map_err(anyhow::Error::msg)?;
        }
        print!("{}", format_clean_report(&report));
        return Ok(0);
    }

    // 5) 真正执行前需要管理员权限
    if !elevated {
        anyhow::bail!(
            "执行清理需要管理员权限。请右键“以管理员身份运行”终端后重试，或去掉 --no-elevate 让程序自动请求 UAC 提权。"
        );
    }

    // 6) 展示计划并确认（--yes 可跳过）
    let plan = dry_run_actions(&findings);
    println!("即将执行以下 {} 项清理操作：", plan.len());
    for (i, a) in plan.iter().enumerate() {
        println!("  {:>2}. [{}] {}", i + 1, a.action, a.target);
    }
    if !opts.yes {
        print!("输入 yes 继续，其他任意输入取消: ");
        std::io::stdout().flush().ok();
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        let answer = line.trim().to_lowercase();
        if !matches!(answer.as_str(), "yes" | "y" | "是") {
            println!("已取消，未改动系统。");
            return Ok(0);
        }
    }

    // 7) 系统还原点（尽力而为；--require-restore-point 时失败即中止）
    let restore_point = if opts.no_restore_point {
        crate::model::RestorePointResult {
            attempted: false,
            ok: false,
            message: "已按 --no-restore-point 跳过".to_string(),
        }
    } else {
        let rp = windows::create_restore_point();
        if rp.attempted && !rp.ok {
            if opts.require_restore_point {
                anyhow::bail!(
                    "系统还原点创建失败，已按 --require-restore-point 中止清理: {}",
                    rp.message
                );
            }
            warnings.push(format!("系统还原点未创建: {}", rp.message));
        }
        rp
    };

    // 8) 备份目录（默认强制要求可写；--no-backup 才跳过）
    let backup_dir = if opts.no_backup {
        warnings.push("已按 --no-backup 跳过注册表/启动项备份".to_string());
        None
    } else {
        match windows::create_backup_dir() {
            Ok(p) => Some(p),
            Err(e) => anyhow::bail!(
                "无法创建备份目录，已中止清理（确认需要跳过备份时可加 --no-backup）: {e}"
            ),
        }
    };

    // 9) 执行
    sort_for_cleanup(&mut findings);
    let mut ctx = windows::ExecCtx {
        backup_dir: backup_dir.clone(),
        exported: std::collections::HashSet::new(),
        timeout_secs: opts.timeout_secs.max(1),
        elevated,
    };
    let mut actions = Vec::new();
    for f in &findings {
        actions.push(windows::execute(f, &mut ctx));
    }
    let report_target: Option<PathBuf> = opts
        .report
        .clone()
        .or_else(|| Some(windows::default_report_path("clean")));
    let report_path = report_target.as_ref().map(|p| p.display().to_string());
    let summary = Summary::from_actions(&actions);
    let report = CleanReport {
        tool: TOOL_NAME.to_string(),
        version: TOOL_VERSION.to_string(),
        generated_at: now_string(),
        dry_run: false,
        elevated,
        selected_rules,
        restore_point: Some(restore_point),
        backup_dir: backup_dir.map(|p| p.display().to_string()),
        summary,
        actions,
        warnings,
        report_path: report_path.clone(),
    };

    if let Some(p) = &report_target {
        if let Err(e) = crate::report::write_json(p, &report) {
            if opts.report.is_some() {
                return Err(anyhow::anyhow!(e));
            }
            eprintln!("警告: 无法写入默认报告 {}: {e}", p.display());
        }
    }
    print!("{}", format_clean_report(&report));
    Ok(if report.summary.failed > 0 { 3 } else { 0 })
}
