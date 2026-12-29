//! 只读扫描：把系统快照按规则库匹配成命中项，并生成扫描报告。

use std::collections::BTreeSet;
use std::path::PathBuf;

use crate::glob::glob_match;
use crate::model::{
    shorten, Finding, FindingKind, InstalledApp, Rule, RuleSet, ScanReport, ServiceItem, Snapshot,
    StartupLocation, Target,
};
#[cfg(windows)]
use crate::model::{TOOL_NAME, TOOL_VERSION};
#[cfg(windows)]
use crate::plan::sort_for_report;
#[cfg(windows)]
use crate::report::now_string;
use crate::rules::load_ruleset;
use crate::safety::is_whitelisted;

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    /// 外部规则文件；None 使用内置规则库
    pub rules: Option<PathBuf>,
    /// 排除的规则 ID
    pub exclude: Vec<String>,
    /// 把 JSON 扫描报告写入该文件（可选）
    pub report: Option<PathBuf>,
}

/// 根据 `--only` / `--exclude` 选出本次要使用的规则；未知 ID 直接报错。
pub fn select_rules(
    ruleset: &RuleSet,
    only: &[String],
    exclude: &[String],
) -> Result<Vec<Rule>, String> {
    let known: Vec<&str> = ruleset.rules.iter().map(|r| r.id.as_str()).collect();
    for id in only.iter().chain(exclude.iter()) {
        if !known.iter().any(|k| k == id) {
            return Err(format!(
                "未知的规则 ID: {id}。可用规则: {}",
                known.join(", ")
            ));
        }
    }
    let chosen: Vec<Rule> = ruleset
        .rules
        .iter()
        .filter(|r| only.is_empty() || only.iter().any(|id| id == &r.id))
        .filter(|r| !exclude.iter().any(|id| id == &r.id))
        .cloned()
        .collect();
    if chosen.is_empty() {
        return Err("筛选后没有可用的规则，请检查 --only / --exclude".to_string());
    }
    Ok(chosen)
}

fn any_match(patterns: &[String], field: &str) -> bool {
    patterns.iter().any(|p| glob_match(p, field))
}

pub fn rule_matches_app(rule: &Rule, app: &InstalledApp) -> bool {
    any_match(&rule.matcher.display_name, &app.display_name)
        || any_match(&rule.matcher.publisher, &app.publisher)
        || any_match(&rule.matcher.install_location, &app.install_location)
        || any_match(&rule.matcher.uninstall_string, &app.uninstall_string)
}

fn none_if_empty(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn finding_for_app(rule: &Rule, app: &InstalledApp) -> Finding {
    let publisher = if app.publisher.trim().is_empty() {
        "未知".to_string()
    } else {
        app.publisher.trim().to_string()
    };
    Finding {
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        category: rule.category,
        severity: rule.severity,
        kind: FindingKind::InstalledApp,
        title: app.display_name.clone(),
        detail: format!(
            "发布者: {} · 卸载项: {}",
            shorten(&publisher, 48),
            shorten(&app.key_path, 96)
        ),
        caution: rule.caution.clone(),
        target: Target::App {
            key_path: app.key_path.clone(),
            display_name: app.display_name.clone(),
            publisher: app.publisher.clone(),
            uninstall_string: none_if_empty(&app.uninstall_string),
            quiet_uninstall_string: none_if_empty(&app.quiet_uninstall_string),
            install_location: none_if_empty(&app.install_location),
        },
    }
}

fn finding_for_startup(rule: &Rule, item: &crate::model::StartupItem) -> Finding {
    match item.location {
        StartupLocation::Registry => Finding {
            rule_id: rule.id.clone(),
            rule_name: rule.name.clone(),
            category: rule.category,
            severity: rule.severity,
            kind: FindingKind::Startup,
            title: item.value_name.clone(),
            detail: format!(
                "启动项 · {} · 命令行: {}",
                item.key_path,
                shorten(&item.command, 110)
            ),
            caution: rule.caution.clone(),
            target: Target::StartupRegistry {
                key_path: item.key_path.clone(),
                value_name: item.value_name.clone(),
                command: item.command.clone(),
            },
        },
        StartupLocation::StartupFolder => {
            let path = item
                .file_path
                .clone()
                .unwrap_or_else(|| item.command.clone());
            Finding {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                category: rule.category,
                severity: rule.severity,
                kind: FindingKind::Startup,
                title: item.name.clone(),
                detail: format!("启动文件夹项目 · {}", shorten(&path, 120)),
                caution: rule.caution.clone(),
                target: Target::StartupFile { path },
            }
        }
    }
}

fn finding_for_task(rule: &Rule, task: &crate::model::TaskItem) -> Finding {
    Finding {
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        category: rule.category,
        severity: rule.severity,
        kind: FindingKind::Task,
        title: task.name.clone(),
        detail: format!("计划任务 · {}", shorten(&task.command, 160)),
        caution: rule.caution.clone(),
        target: Target::Task {
            name: task.name.clone(),
            command: shorten(&task.command, 600),
        },
    }
}

fn finding_for_service(rule: &Rule, svc: &ServiceItem) -> Finding {
    let mut detail = format!("映像: {}", shorten(&svc.image_path, 140));
    if !svc.display_name.trim().is_empty() && svc.display_name != svc.name {
        detail = format!("{} · {detail}", shorten(&svc.display_name, 48));
    }
    Finding {
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        category: rule.category,
        severity: rule.severity,
        kind: FindingKind::Service,
        title: svc.name.clone(),
        detail,
        caution: rule.caution.clone(),
        target: Target::Service {
            name: svc.name.clone(),
            display_name: svc.display_name.clone(),
            image_path: svc.image_path.clone(),
        },
    }
}

fn finding_for_process(rule: &Rule, proc: &crate::model::ProcessItem) -> Finding {
    Finding {
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        category: rule.category,
        severity: rule.severity,
        kind: FindingKind::Process,
        title: proc.image.clone(),
        detail: format!("PID {}", proc.pid),
        caution: rule.caution.clone(),
        target: Target::Process {
            pid: proc.pid,
            image: proc.image.clone(),
        },
    }
}

/// 按规则匹配系统快照，返回命中项（未排序；调用方随后排序）。
/// 每个对象只归属第一条命中的规则，避免同一对象被重复清理。
pub fn match_snapshot(rules: &[Rule], snapshot: &Snapshot, own_pid: Option<u32>) -> Vec<Finding> {
    let mut findings = Vec::new();

    // 已安装程序
    for app in &snapshot.apps {
        if app.display_name.trim().is_empty() {
            continue;
        }
        if let Some(rule) = rules.iter().find(|r| rule_matches_app(r, app)) {
            findings.push(finding_for_app(rule, app));
        }
    }

    // 启动项（注册表 + 启动文件夹）
    for item in &snapshot.startups {
        let rule = rules.iter().find(|r| {
            any_match(&r.cleanup.startup, &item.name)
                || any_match(&r.cleanup.startup, &item.value_name)
                || any_match(&r.cleanup.startup, &item.command)
        });
        if let Some(rule) = rule {
            findings.push(finding_for_startup(rule, item));
        }
    }

    // 计划任务
    for task in &snapshot.tasks {
        if is_whitelisted(FindingKind::Task, &task.name) {
            continue;
        }
        let rule = rules.iter().find(|r| {
            any_match(&r.cleanup.tasks, &task.name) || any_match(&r.cleanup.tasks, &task.command)
        });
        if let Some(rule) = rule {
            findings.push(finding_for_task(rule, task));
        }
    }

    // 系统服务
    for svc in &snapshot.services {
        if is_whitelisted(FindingKind::Service, &svc.name) {
            continue;
        }
        let rule = rules.iter().find(|r| {
            any_match(&r.cleanup.services, &svc.name)
                || any_match(&r.cleanup.services, &svc.display_name)
                || any_match(&r.cleanup.services, &svc.image_path)
        });
        if let Some(rule) = rule {
            findings.push(finding_for_service(rule, svc));
        }
    }

    // 运行中的进程
    for proc in &snapshot.processes {
        if Some(proc.pid) == own_pid {
            continue;
        }
        if is_whitelisted(FindingKind::Process, &proc.image) {
            continue;
        }
        let rule = rules
            .iter()
            .find(|r| any_match(&r.cleanup.processes, &proc.image));
        if let Some(rule) = rule {
            findings.push(finding_for_process(rule, proc));
        }
    }

    findings
}

/// 汇总“被命中的规则数量”。
pub fn matched_rule_count(findings: &[Finding]) -> usize {
    findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect::<BTreeSet<_>>()
        .len()
}

/// 只读扫描入口。仅 Windows 上可执行实时扫描。
pub fn run_scan(opts: &ScanOptions) -> anyhow::Result<ScanReport> {
    let (ruleset, source) = load_ruleset(opts.rules.as_deref()).map_err(anyhow::Error::msg)?;
    let rules = select_rules(&ruleset, &[], &opts.exclude).map_err(anyhow::Error::msg)?;

    #[cfg(not(windows))]
    {
        let _ = (&rules, &source);
        anyhow::bail!(
            "扫描仅支持 Windows 10/11。当前系统为 {}；你仍可在任意系统用 `winsweeper list-rules` 查看规则库。",
            std::env::consts::OS
        );
    }

    #[cfg(windows)]
    {
        let platform = crate::windows::scan(&rules).map_err(anyhow::Error::msg)?;
        let mut findings = match_snapshot(&rules, &platform.snapshot, None);
        findings.extend(platform.path_findings);
        findings.extend(platform.registry_findings);
        sort_for_report(&mut findings);

        let report = ScanReport {
            tool: TOOL_NAME.to_string(),
            version: TOOL_VERSION.to_string(),
            generated_at: now_string(),
            platform: platform.platform,
            elevated: platform.elevated,
            rules_source: source,
            rule_count: rules.len(),
            matched_rules: matched_rule_count(&findings),
            findings,
            pending_reboot: platform.pending_reboot,
            warnings: platform.warnings,
        };

        if let Some(path) = &opts.report {
            crate::report::write_json(path, &report).map_err(anyhow::Error::msg)?;
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ProcessItem, RuleCleanup, RuleMatch, Severity, TaskItem};
    use crate::rules::load_ruleset;

    fn rules() -> Vec<Rule> {
        load_ruleset(None).unwrap().0.rules
    }

    fn sample_snapshot() -> Snapshot {
        Snapshot {
            apps: vec![
                InstalledApp {
                    key_path: r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\2345Pic".into(),
                    display_name: "2345看图王".into(),
                    publisher: "上海二三四五网络科技有限公司".into(),
                    install_location: r"C:\Program Files (x86)\2345\2345Pic".into(),
                    uninstall_string: r#""C:\Program Files (x86)\2345\2345Pic\uninst.exe""#.into(),
                    quiet_uninstall_string: String::new(),
                },
                InstalledApp {
                    key_path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WPSOffice".into(),
                    display_name: "WPS Office".into(),
                    publisher: "珠海金山办公软件有限公司".into(),
                    install_location: r"C:\Users\alice\AppData\Local\Kingsoft\WPS Office".into(),
                    uninstall_string: r"C:\WPS\uninst.exe".into(),
                    quiet_uninstall_string: String::new(),
                },
                InstalledApp {
                    key_path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Edge".into(),
                    display_name: "Microsoft Edge".into(),
                    publisher: "Microsoft Corporation".into(),
                    install_location: r"C:\Program Files (x86)\Microsoft\Edge\Application".into(),
                    uninstall_string: String::new(),
                    quiet_uninstall_string: String::new(),
                },
            ],
            startups: vec![crate::model::StartupItem {
                location: StartupLocation::Registry,
                key_path: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
                value_name: "2345PicTray".into(),
                name: "2345PicTray".into(),
                command: r"C:\Program Files (x86)\2345\2345Pic\2345PicTray.exe -autorun".into(),
                file_path: None,
            }],
            tasks: vec![
                TaskItem {
                    name: r"\2345\Updater".into(),
                    command: r#""C:\Program Files (x86)\2345\up.exe" /silent"#.into(),
                },
                TaskItem {
                    name: r"\Microsoft\Windows\Update".into(),
                    command: r"C:\Windows\System32\svchost.exe".into(),
                },
            ],
            services: vec![
                ServiceItem {
                    name: "2345Service".into(),
                    display_name: "2345 Service".into(),
                    image_path: r"C:\Program Files (x86)\2345\svc.exe".into(),
                },
                ServiceItem {
                    name: "WinDefend".into(),
                    display_name: "Windows Defender".into(),
                    image_path: r"C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe".into(),
                },
            ],
            processes: vec![
                ProcessItem { pid: 4321, image: "2345Explorer.exe".into() },
                ProcessItem { pid: 4, image: "System".into() },
            ],
        }
    }

    #[test]
    fn matches_expected_rogue_items_and_ignores_legit() {
        let snapshot = sample_snapshot();
        let findings = match_snapshot(&rules(), &snapshot, Some(9999));
        let titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
        assert!(titles.contains(&"2345看图王"));
        assert!(titles.contains(&"2345PicTray"));
        assert!(titles.contains(&r"\2345\Updater"));
        assert!(titles.contains(&"2345Service"));
        assert!(titles.contains(&"2345Explorer.exe"));
        assert!(!titles.contains(&"WPS Office"), "WPS Office 不应被误伤");
        assert!(!titles.contains(&"Microsoft Edge"));
        assert!(!titles.iter().any(|t| t.contains("Microsoft\\Windows")));
        assert!(!titles.contains(&"WinDefend"));
        assert!(!titles.contains(&"System"));
        assert_eq!(matched_rule_count(&findings), 1);
        assert_eq!(findings.len(), 5);
    }

    #[test]
    fn respects_exclude_and_only() {
        let (set, _) = load_ruleset(None).unwrap();
        let all = select_rules(&set, &[], &[]).unwrap();
        assert_eq!(all.len(), set.rules.len());
        let only = select_rules(&set, &["2345-suite".into()], &[]).unwrap();
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].id, "2345-suite");
        let none = select_rules(&set, &[], &["2345-suite".into()]).unwrap();
        assert!(!none.iter().any(|r| r.id == "2345-suite"));
        assert!(select_rules(&set, &["no-such-rule".into()], &[]).is_err());
        assert!(select_rules(&set, &["2345-suite".into()], &["2345-suite".into()]).is_err());
    }

    #[test]
    fn whitelist_protects_even_with_broad_custom_rule() {
        let custom = Rule {
            id: "custom-broad".into(),
            name: "自定义宽规则".into(),
            vendor: String::new(),
            category: crate::model::Category::Other,
            severity: Severity::Low,
            description: "test".into(),
            caution: None,
            matcher: RuleMatch {
                display_name: vec!["*".into()],
                ..Default::default()
            },
            cleanup: RuleCleanup {
                services: vec!["*".into()],
                tasks: vec!["*".into()],
                processes: vec!["*".into()],
                ..Default::default()
            },
        };
        let snapshot = sample_snapshot();
        let findings = match_snapshot(&[custom], &snapshot, None);
        let titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
        // 非白名单的 2345 对象会被宽规则命中，但系统对象仍被保护
        assert!(titles.contains(&"2345Service"));
        assert!(!titles.contains(&"WinDefend"));
        assert!(!titles.iter().any(|t| t.contains("Microsoft\\Windows")));
        assert!(!titles.contains(&"System"));
    }
}
