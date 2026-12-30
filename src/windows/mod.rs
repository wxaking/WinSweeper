//! Windows 平台实现：系统快照收集与清理执行。

pub mod console;
pub mod exec;
pub mod fsutil;
pub mod gui;
pub mod paths;
pub mod registry;
pub mod shell_ext;
pub mod system;

use std::collections::HashSet;

use crate::model::{
    Category, Finding, FindingKind, PendingEntry, Rule, Severity, Snapshot, Target,
};
use crate::pending::existing_pending;
use crate::safety::is_protected_win_path;

pub use exec::{cleanup_shell_extensions, execute, ExecCtx};
pub use system::{
    create_backup_dir, create_restore_point, default_report_path, relaunch_elevated,
    relaunch_gui_elevated, ElevationOutcome,
};

pub struct PlatformScan {
    pub snapshot: Snapshot,
    pub path_findings: Vec<Finding>,
    pub registry_findings: Vec<Finding>,
    pub pending_reboot: Vec<PendingEntry>,
    pub warnings: Vec<String>,
    pub platform: String,
    pub elevated: bool,
}

/// 收集当前系统的只读快照与路径/注册表命中项。任何单个子项失败都只记入 warnings。
pub fn scan(rules: &[Rule]) -> Result<PlatformScan, String> {
    let mut warnings: Vec<String> = Vec::new();

    let apps = registry::collect_apps();

    let mut startups = registry::collect_startup_registry();
    startups.extend(system::collect_startup_folders(&mut warnings));

    let tasks = system::collect_tasks(&mut warnings);
    let services = registry::collect_services();
    let processes = system::list_processes(&mut warnings);

    let mut path_findings = paths::collect_path_findings(rules, &mut warnings);
    let registry_findings = registry::collect_registry_findings(rules, &mut warnings);
    let pending_reboot = existing_pending(&crate::pending::pending_manifest_path());
    // 上次清理失败并登记到补删清单的路径：即使规则模式因版本变化不再匹配，也要在下次扫描中重新列出。
    let mut seen_paths: HashSet<String> = path_findings
        .iter()
        .filter_map(|f| match &f.target {
            Target::Path { path } => Some(path.to_lowercase()),
            _ => None,
        })
        .collect();
    for entry in &pending_reboot {
        let key = entry.path.to_lowercase();
        if seen_paths.contains(&key) {
            continue;
        }
        if is_protected_win_path(&entry.path, &|name| std::env::var(name).ok()) {
            warnings.push(format!("待补删清单中的受保护路径已忽略: {}", entry.path));
            continue;
        }
        let rule = rules.iter().find(|r| r.id == entry.rule_id);
        let (rule_name, category, severity, caution) = match rule {
            Some(r) => (r.name.clone(), r.category, r.severity, r.caution.clone()),
            None => (
                "待重启清理残留".to_string(),
                Category::Other,
                Severity::Low,
                None,
            ),
        };
        path_findings.push(Finding {
            rule_id: entry.rule_id.clone(),
            rule_name,
            category,
            severity,
            kind: FindingKind::Path,
            title: entry.path.clone(),
            detail: format!(
                "上次清理未删除，已登记重启后删除/下次扫描补删（{}）",
                entry.reason
            ),
            caution,
            target: Target::Path {
                path: entry.path.clone(),
            },
        });
        seen_paths.insert(key);
    }

    Ok(PlatformScan {
        snapshot: Snapshot {
            apps,
            startups,
            tasks,
            services,
            processes,
        },
        path_findings,
        registry_findings,
        pending_reboot,
        warnings,
        platform: system::os_version(),
        elevated: system::is_elevated(),
    })
}
