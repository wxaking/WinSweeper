//! Windows 平台实现：系统快照收集与清理执行。

pub mod exec;
pub mod fsutil;
pub mod paths;
pub mod registry;
pub mod system;

use crate::model::{Finding, Rule, Snapshot};

pub use exec::{execute, ExecCtx};
pub use system::{
    create_backup_dir, create_restore_point, default_report_path, relaunch_elevated,
    ElevationOutcome,
};

pub struct PlatformScan {
    pub snapshot: Snapshot,
    pub path_findings: Vec<Finding>,
    pub registry_findings: Vec<Finding>,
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

    let path_findings = paths::collect_path_findings(rules, &mut warnings);
    let registry_findings = registry::collect_registry_findings(rules, &mut warnings);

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
        warnings,
        platform: system::os_version(),
        elevated: system::is_elevated(),
    })
}
