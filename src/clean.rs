//! 清理流程：默认演练；`--apply` 时先确认、提权、创建还原点、备份，再按安全顺序执行。
//! 执行结束后自动复扫；`--verify` 提供只读校验入口（重启后可直接再次运行）。
//!
//! CLI 与 GUI 共用 [`clean_selected_windows`] 执行核心：输入全量扫描命中项与
//! 已勾选的 `rule_id` 集合，执行前先筛选命中项，只有勾选项的 target 会进入
//! 执行、Shell 扩展清理与待重启补删登记；清理后按全量规则只读复扫。

use std::path::PathBuf;

use crate::rules::load_ruleset;
use crate::scan::select_rules;

#[cfg(windows)]
use std::collections::BTreeSet;

#[cfg(windows)]
use crate::model::{
    shorten, CleanReport, Finding, Rule, Summary, VerifyReport, TOOL_NAME, TOOL_VERSION,
};
#[cfg(windows)]
use crate::pending;
#[cfg(windows)]
use crate::plan::{describe_action, dry_run_actions, sort_for_cleanup, sort_for_report};
#[cfg(windows)]
use crate::report::{format_clean_report, format_verify_report, now_string};
#[cfg(windows)]
use crate::scan::match_snapshot;
#[cfg(windows)]
use crate::selection::{filter_findings_by_rules, shell_roots_for_findings};
#[cfg(windows)]
use std::io::Write;

#[derive(Debug, Clone, Default)]
pub struct CleanOptions {
    pub rules: Option<PathBuf>,
    pub exclude: Vec<String>,
    pub only: Vec<String>,
    pub apply: bool,
    /// 只读校验：重新扫描并检查是否仍有残留 / 待重启补删项
    pub verify: bool,
    pub yes: bool,
    pub no_restore_point: bool,
    pub require_restore_point: bool,
    pub no_backup: bool,
    pub no_elevate: bool,
    pub report: Option<PathBuf>,
    pub timeout_secs: u64,
}

/// 清理执行阶段（供 GUI 进度显示；纯数据类型，跨平台可测试）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanPhase {
    Preparing,
    RestorePoint,
    Backup,
    Executing,
    ShellExtensions,
    Rescanning,
    WritingReport,
    Completed,
}

impl CleanPhase {
    pub fn label(self) -> &'static str {
        match self {
            CleanPhase::Preparing => "准备",
            CleanPhase::RestorePoint => "创建还原点",
            CleanPhase::Backup => "备份",
            CleanPhase::Executing => "清理",
            CleanPhase::ShellExtensions => "清理 Shell 扩展",
            CleanPhase::Rescanning => "复扫",
            CleanPhase::WritingReport => "写报告",
            CleanPhase::Completed => "完成",
        }
    }
}

/// 清理进度事件。
#[derive(Debug, Clone)]
pub struct CleanProgress {
    pub phase: CleanPhase,
    /// 当前阶段已完成数（Executing 阶段为已处理动作数）
    pub done: usize,
    /// 当前阶段总数（Executing 阶段为待清理命中项总数）
    pub total: usize,
    pub message: String,
}

impl CleanProgress {
    /// 映射为 0..=100 的总体进度百分比。
    pub fn percent(&self) -> u16 {
        match self.phase {
            CleanPhase::Preparing => 3,
            CleanPhase::RestorePoint => 8,
            CleanPhase::Backup => 12,
            CleanPhase::Executing => {
                if self.total == 0 {
                    15
                } else {
                    let done = self.done.min(self.total) as u32;
                    let total = self.total as u32;
                    15 + ((done * 70) / total) as u16
                }
            }
            CleanPhase::ShellExtensions => 88,
            CleanPhase::Rescanning => 93,
            CleanPhase::WritingReport => 98,
            CleanPhase::Completed => 100,
        }
    }
}

/// 清理入口；返回进程退出码：
/// 0 成功/演练/取消；3 有动作失败或待重启补删；4 `--verify` 或清理后复扫仍有残留。
pub fn run_clean(opts: &CleanOptions) -> anyhow::Result<i32> {
    let (ruleset, source) = load_ruleset(opts.rules.as_deref()).map_err(anyhow::Error::msg)?;
    let rules = select_rules(&ruleset, &opts.only, &opts.exclude).map_err(anyhow::Error::msg)?;

    #[cfg(not(windows))]
    {
        let _ = (opts, &rules, &source);
        anyhow::bail!(
            "清理与校验仅支持 Windows 10/11。当前系统为 {}；可在任意系统用 `winsweeper list-rules` 查看规则库。",
            std::env::consts::OS
        );
    }

    #[cfg(windows)]
    {
        if opts.verify {
            run_verify_windows(opts, &rules, &source)
        } else {
            run_clean_windows(opts, &rules, &source)
        }
    }
}

#[cfg(windows)]
fn scan_findings(rules: &[Rule]) -> Result<crate::windows::PlatformScan, anyhow::Error> {
    let platform = crate::windows::scan(rules).map_err(anyhow::Error::msg)?;
    Ok(platform)
}

#[cfg(windows)]
fn collect_findings(rules: &[Rule], platform: &crate::windows::PlatformScan) -> Vec<Finding> {
    let mut findings = match_snapshot(rules, &platform.snapshot, Some(std::process::id()));
    findings.extend(platform.path_findings.clone());
    findings.extend(platform.registry_findings.clone());
    sort_for_report(&mut findings);
    findings
}

#[cfg(windows)]
fn build_verify_report(
    rules: &[Rule],
    source: &str,
    platform: &crate::windows::PlatformScan,
    report_path: Option<String>,
) -> VerifyReport {
    let remaining_findings = collect_findings(rules, platform);
    let manifest_path = pending::pending_manifest_path();
    // 规则命中里已包含仍存在的待补删路径；这里只保留仍存在的清单项并顺带清理已解决的条目。
    let pending_reboot = pending::prune_manifest(&manifest_path);
    let remaining_count = remaining_findings.len();
    let clean = remaining_count == 0 && pending_reboot.is_empty();
    VerifyReport {
        tool: TOOL_NAME.to_string(),
        version: TOOL_VERSION.to_string(),
        generated_at: now_string(),
        platform: platform.platform.clone(),
        elevated: platform.elevated,
        rules_source: source.to_string(),
        rule_count: rules.len(),
        remaining_findings,
        remaining_count,
        pending_reboot,
        clean,
        warnings: platform.warnings.clone(),
        report_path,
    }
}

/// 只读校验入口：重新扫描并检查残留、待重启补删项；不改动系统，只修剪已解决的清单项。
#[cfg(windows)]
fn run_verify_windows(opts: &CleanOptions, rules: &[Rule], source: &str) -> anyhow::Result<i32> {
    let platform = scan_findings(rules)?;
    let report_target = opts
        .report
        .clone()
        .or_else(|| Some(crate::windows::default_report_path("verify")));
    let report = build_verify_report(
        rules,
        source,
        &platform,
        report_target.as_ref().map(|p| p.display().to_string()),
    );
    if let Some(p) = &report_target {
        if let Err(e) = crate::report::write_json(p, &report) {
            if opts.report.is_some() {
                return Err(anyhow::anyhow!(e));
            }
            eprintln!("警告: 无法写入默认校验报告 {}: {e}", p.display());
        }
    }
    print!("{}", format_verify_report(&report));
    Ok(if report.clean { 0 } else { 4 })
}

/// 共享清理核心的输入：全量扫描命中项 + 已勾选规则 ID 集合。
#[cfg(windows)]
pub struct SelectedClean<'a> {
    pub rules: &'a [Rule],
    pub source: &'a str,
    /// 使用当前规则集完整扫描得到的全部命中项（包含未勾选规则）。
    pub all_findings: &'a [Finding],
    pub scan_warnings: &'a [String],
    pub elevated: bool,
    /// 用户勾选的规则 ID（UI）或本次规则集内全部规则 ID（CLI）。
    pub selected_rule_ids: &'a BTreeSet<String>,
    pub opts: &'a CleanOptions,
}

/// 共享清理核心的输出：报告 + 默认报告写入警告（显式报告写入失败会返回 Err）。
#[cfg(windows)]
pub struct CleanExecution {
    pub report: CleanReport,
    pub report_write_warning: Option<String>,
}

/// 按勾选执行清理：只处理 `selected_rule_ids` 对应命中项，未勾选项绝不执行任何清理，
/// 清理后按全量规则复扫得到剩余项。CLI 与 GUI 共用，不直接打印终端文本。
#[cfg(windows)]
pub fn clean_selected_windows(
    input: SelectedClean<'_>,
    progress: &mut dyn FnMut(CleanProgress),
) -> anyhow::Result<CleanExecution> {
    let SelectedClean {
        rules,
        source,
        all_findings,
        scan_warnings,
        elevated,
        selected_rule_ids,
        opts,
    } = input;

    let mut warnings = scan_warnings.to_vec();
    let mut report_progress = |phase: CleanPhase, done: usize, total: usize, message: &str| {
        progress(CleanProgress {
            phase,
            done,
            total,
            message: message.to_string(),
        });
    };
    report_progress(CleanPhase::Preparing, 0, 0, "正在准备清理…");

    // 关键安全边界：执行前先筛选命中项；未勾选规则的任何 target 都不会进入后续步骤。
    let mut selected_findings = filter_findings_by_rules(all_findings, selected_rule_ids);
    let selected_rules: Vec<String> = {
        let mut v: Vec<String> = selected_findings
            .iter()
            .map(|f| f.rule_id.clone())
            .collect();
        v.sort();
        v.dedup();
        v
    };

    // 全不选：不创建还原点、不建备份、不登记待补删、不写清理报告，直接返回空操作报告。
    if selected_findings.is_empty() {
        warnings.push("未选择任何软件，未执行清理".to_string());
        report_progress(CleanPhase::Completed, 0, 0, "未选择任何软件，未执行清理");
        return Ok(CleanExecution {
            report: CleanReport {
                tool: TOOL_NAME.to_string(),
                version: TOOL_VERSION.to_string(),
                generated_at: now_string(),
                dry_run: false,
                elevated,
                selected_rules: Vec::new(),
                restore_point: None,
                backup_dir: None,
                actions: Vec::new(),
                summary: Summary::default(),
                pending_reboot: Vec::new(),
                post_clean_rescan: None,
                warnings,
                report_path: None,
            },
            report_write_warning: None,
        });
    }

    // 系统还原点（尽力而为；--require-restore-point 时失败即中止）
    report_progress(CleanPhase::RestorePoint, 0, 0, "正在创建系统还原点…");
    let restore_point = if opts.no_restore_point {
        crate::model::RestorePointResult {
            attempted: false,
            ok: false,
            message: "已按 --no-restore-point 跳过".to_string(),
        }
    } else {
        let rp = crate::windows::create_restore_point();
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

    // 备份目录（默认强制要求可写；--no-backup 才跳过）
    report_progress(CleanPhase::Backup, 0, 0, "正在创建备份目录…");
    let backup_dir = if opts.no_backup {
        warnings.push("已按 --no-backup 跳过注册表/启动项备份".to_string());
        None
    } else {
        match crate::windows::create_backup_dir() {
            Ok(p) => Some(p),
            Err(e) => anyhow::bail!(
                "无法创建备份目录，已中止清理（确认需要跳过备份时可加 --no-backup）: {e}"
            ),
        }
    };

    // 仅用已筛选（已勾选）命中项构建 Shell 扩展清理根，未勾选规则目录绝不参与。
    let shell_roots =
        shell_roots_for_findings(&selected_findings, &|name| std::env::var(name).ok());
    sort_for_cleanup(&mut selected_findings);
    let mut ctx = crate::windows::ExecCtx {
        backup_dir: backup_dir.clone(),
        exported: std::collections::HashSet::new(),
        timeout_secs: opts.timeout_secs.max(1),
        elevated,
        pending: Vec::new(),
        warnings: Vec::new(),
    };
    let mut actions = Vec::new();
    let total = selected_findings.len();
    for (i, f) in selected_findings.iter().enumerate() {
        report_progress(
            CleanPhase::Executing,
            i,
            total,
            &format!(
                "正在清理 {}/{}：{} — {}",
                i + 1,
                total,
                describe_action(f),
                shorten(&f.target_label(), 56)
            ),
        );
        actions.push(crate::windows::execute(f, &mut ctx));
    }
    report_progress(
        CleanPhase::Executing,
        total,
        total,
        "正在清理指向已勾选软件目录的 Shell 扩展/右键菜单…",
    );
    actions.extend(crate::windows::cleanup_shell_extensions(
        &shell_roots,
        &mut ctx,
    ));
    warnings.append(&mut ctx.warnings);
    let recorded_pending = std::mem::take(&mut ctx.pending);
    let manifest_path = pending::pending_manifest_path();
    let existing = pending::existing_pending(&manifest_path);
    let pending_reboot = pending::merge_manifest(&existing, &recorded_pending);

    // 清理后自动复扫（使用全量规则，只读）：未勾选项会如实留在复扫结果中但未被触碰。
    report_progress(CleanPhase::Rescanning, 0, 0, "正在重新扫描系统…");
    let verify_platform = scan_findings(rules)?;
    let post_clean_rescan = Some(build_verify_report(rules, source, &verify_platform, None));

    report_progress(CleanPhase::WritingReport, 0, 0, "正在写入清理报告…");
    let report_target: Option<PathBuf> = opts
        .report
        .clone()
        .or_else(|| Some(crate::windows::default_report_path("clean")));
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
        pending_reboot,
        post_clean_rescan,
        warnings,
        report_path: report_path.clone(),
    };
    let mut report_write_warning = None;
    if let Some(p) = &report_target {
        if let Err(e) = crate::report::write_json(p, &report) {
            if opts.report.is_some() {
                return Err(anyhow::anyhow!(e));
            }
            report_write_warning = Some(format!("警告: 无法写入默认报告 {}: {e}", p.display()));
        }
    }
    report_progress(CleanPhase::Completed, 0, 0, "清理完成");
    Ok(CleanExecution {
        report,
        report_write_warning,
    })
}

#[cfg(windows)]
fn run_clean_windows(opts: &CleanOptions, rules: &[Rule], source: &str) -> anyhow::Result<i32> {
    use crate::windows;
    use crate::windows::ElevationOutcome;

    // 1) 只读扫描，得到本次的命中项
    let platform = scan_findings(rules)?;
    let findings = collect_findings(rules, &platform);
    let warnings = platform.warnings.clone();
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

    // 3) 没有命中：直接给出空报告（apply 时仍做一次清理后复扫）
    if findings.is_empty() {
        let post_clean_rescan = if opts.apply {
            let verify_platform = scan_findings(rules)?;
            Some(build_verify_report(rules, source, &verify_platform, None))
        } else {
            None
        };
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
            pending_reboot: Vec::new(),
            post_clean_rescan,
            warnings,
            report_path: opts.report.as_ref().map(|p| p.display().to_string()),
        };
        if let Some(p) = &opts.report {
            crate::report::write_json(p, &report).map_err(anyhow::Error::msg)?;
        }
        print!("{}", format_clean_report(&report));
        let leftover = report.post_clean_rescan.as_ref().is_some_and(|v| !v.clean);
        return Ok(if leftover { 4 } else { 0 });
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
            pending_reboot: Vec::new(),
            post_clean_rescan: None,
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

    // 7) 共享执行核心：CLI 默认清理本次规则集内扫描到的全部命中项。
    let selected_rule_ids: BTreeSet<String> = rules.iter().map(|r| r.id.clone()).collect();
    let execution = clean_selected_windows(
        SelectedClean {
            rules,
            source,
            all_findings: &findings,
            scan_warnings: &warnings,
            elevated,
            selected_rule_ids: &selected_rule_ids,
            opts,
        },
        &mut |_| {},
    )?;
    let report = execution.report;
    if let Some(w) = execution.report_write_warning {
        eprintln!("{w}");
    }
    print!("{}", format_clean_report(&report));
    let leftover = report.post_clean_rescan.as_ref().is_some_and(|v| !v.clean);
    Ok(
        if report.summary.failed > 0 || !report.pending_reboot.is_empty() {
            3
        } else if leftover {
            4
        } else {
            0
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_percent_is_monotonic_across_phases() {
        let samples = [
            CleanProgress {
                phase: CleanPhase::Preparing,
                done: 0,
                total: 0,
                message: String::new(),
            },
            CleanProgress {
                phase: CleanPhase::RestorePoint,
                done: 0,
                total: 0,
                message: String::new(),
            },
            CleanProgress {
                phase: CleanPhase::Backup,
                done: 0,
                total: 0,
                message: String::new(),
            },
            CleanProgress {
                phase: CleanPhase::Executing,
                done: 0,
                total: 4,
                message: String::new(),
            },
            CleanProgress {
                phase: CleanPhase::Executing,
                done: 2,
                total: 4,
                message: String::new(),
            },
            CleanProgress {
                phase: CleanPhase::Executing,
                done: 4,
                total: 4,
                message: String::new(),
            },
            CleanProgress {
                phase: CleanPhase::ShellExtensions,
                done: 0,
                total: 0,
                message: String::new(),
            },
            CleanProgress {
                phase: CleanPhase::Rescanning,
                done: 0,
                total: 0,
                message: String::new(),
            },
            CleanProgress {
                phase: CleanPhase::WritingReport,
                done: 0,
                total: 0,
                message: String::new(),
            },
            CleanProgress {
                phase: CleanPhase::Completed,
                done: 0,
                total: 0,
                message: String::new(),
            },
        ];
        let mut last = 0;
        for p in samples {
            let pct = p.percent();
            assert!(pct >= last, "进度不应回退: {last} -> {pct}");
            assert!(pct <= 100);
            last = pct;
        }
        assert_eq!(last, 100);
        assert_eq!(CleanPhase::Executing.label(), "清理");
    }
}
