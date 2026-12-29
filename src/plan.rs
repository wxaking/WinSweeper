//! 清理计划：把命中项翻译成动作描述；解析卸载命令行（MSI / 普通卸载器 / 孤立项）。

use crate::model::{shorten, ActionResult, ActionStatus, Finding, FindingKind, Target};

/// 按清理顺序排序：进程树 → 服务 → 计划任务 → 启动项 → 官方卸载器 → 注册表键 → 残留文件。
pub fn sort_for_cleanup(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        a.kind
            .cleanup_order()
            .cmp(&b.kind.cleanup_order())
            .then(a.severity.order().cmp(&b.severity.order()))
            .then(a.rule_id.cmp(&b.rule_id))
            .then(a.target_label().cmp(&b.target_label()))
    });
}

/// 扫描报告的展示顺序：高严重度在前，再按规则、类型、名称。
pub fn sort_for_report(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        a.severity
            .order()
            .cmp(&b.severity.order())
            .then(a.rule_id.cmp(&b.rule_id))
            .then(a.kind.cmp(&b.kind))
            .then(a.target_label().cmp(&b.target_label()))
    });
}

/// 从 `sc.exe queryex <service>` 的输出中提取服务进程 PID。
/// 兼容英文/中文系统：查找包含 `PID` 且带冒号的行，取冒号后的十进制数字。
pub fn parse_service_pid(text: &str) -> Option<u32> {
    for line in text.lines() {
        let trimmed = line.trim();
        let upper = trimmed.to_uppercase();
        if !upper.starts_with("PID") {
            continue;
        }
        let Some((_, rest)) = trimmed.split_once(':') else {
            continue;
        };
        let digits: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
        if let Ok(pid) = digits.parse::<u32>() {
            if pid > 0 {
                return Some(pid);
            }
        }
    }
    None
}

/// 正在运行、需要结束的进程（每个 PID 一条）。
pub fn is_process_finding(finding: &Finding) -> bool {
    finding.kind == FindingKind::Process
}

/// 动作的中文描述。
pub fn describe_action(finding: &Finding) -> &'static str {
    match &finding.target {
        Target::App {
            uninstall_string,
            quiet_uninstall_string,
            ..
        } => {
            if quiet_uninstall_string
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
                || uninstall_string
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
            {
                "运行卸载程序"
            } else {
                "删除孤立的卸载注册表项"
            }
        }
        Target::StartupRegistry { .. } => "删除注册表启动项",
        Target::StartupFile { .. } => "删除启动文件夹项目",
        Target::Task { .. } => "删除计划任务",
        Target::Service { .. } => "停止并删除服务",
        Target::Process { .. } => "终止进程",
        Target::Path { .. } => "删除残留目录/文件",
        Target::RegistryKey { .. } => "备份并删除注册表键",
    }
}

/// 生成演练（不执行）的动作列表，并按清理顺序排列。
pub fn dry_run_actions(findings: &[Finding]) -> Vec<ActionResult> {
    let mut ordered: Vec<&Finding> = findings.iter().collect();
    ordered.sort_by(|a, b| {
        a.kind
            .cleanup_order()
            .cmp(&b.kind.cleanup_order())
            .then(a.severity.order().cmp(&b.severity.order()))
            .then(a.rule_id.cmp(&b.rule_id))
            .then(a.target_label().cmp(&b.target_label()))
    });
    ordered
        .into_iter()
        .map(|f| ActionResult {
            rule_id: f.rule_id.clone(),
            action: describe_action(f).to_string(),
            target: f.target_label(),
            status: ActionStatus::WouldDo,
            message: dry_run_note(f),
        })
        .collect()
}

fn dry_run_note(finding: &Finding) -> String {
    match &finding.target {
        Target::App {
            uninstall_string,
            quiet_uninstall_string,
            ..
        } => match plan_uninstall(
            quiet_uninstall_string.as_deref(),
            uninstall_string.as_deref(),
        ) {
            UninstallPlan::Msi(code) => {
                format!("将执行 msiexec /x {code} /qn /norestart（静默卸载）")
            }
            UninstallPlan::Command(cmd) => format!("将运行卸载命令: {}", shorten(&cmd, 160)),
            UninstallPlan::OrphanEntry => "未找到卸载命令，将只删除残留的卸载注册表项".to_string(),
        },
        Target::StartupRegistry { command, .. } => {
            format!("将删除启动项值，命令行: {}", shorten(command, 120))
        }
        Target::StartupFile { path } => format!("将删除启动文件夹文件并备份: {path}"),
        Target::Task { name, .. } => format!("将执行 schtasks /delete /tn {name} /f"),
        Target::Service { name, .. } => {
            format!("将先禁用服务并清除失败重启恢复动作，再停止进程树并执行 sc delete {name}")
        }
        Target::Process { pid, image } => format!("将结束进程 {image}（PID {pid}）"),
        Target::Path { path } => format!("将在安全校验通过后删除: {path}"),
        Target::RegistryKey { key } => format!("将先用 reg export 备份，再删除: {key}"),
    }
}

// ---------------------------------------------------------------------------
// 卸载命令行解析
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UninstallPlan {
    /// MSI 产品：使用 `msiexec /x {GUID} /qn /norestart`。
    Msi(String),
    /// 普通卸载命令行（通过 cmd /C 执行）。
    Command(String),
    /// 没有卸载程序：只删除孤立的注册表卸载项。
    OrphanEntry,
}

pub fn is_msi_command(cmd: &str) -> bool {
    cmd.to_lowercase().contains("msiexec")
}

/// 从命令行中提取 `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` 形式的 MSI 产品码。
pub fn extract_msi_product_code(cmd: &str) -> Option<String> {
    let bytes = cmd.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if *b != b'{' {
            continue;
        }
        let Some(candidate) = cmd.get(i..i + 38) else {
            continue;
        };
        if is_guid_braced(candidate) {
            return Some(candidate.to_string());
        }
    }
    None
}

fn is_guid_braced(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 38 || b[0] != b'{' || b[37] != b'}' {
        return false;
    }
    for (idx, ch) in b.iter().enumerate().skip(1).take(36) {
        let allowed_dash = matches!(idx, 9 | 14 | 19 | 24);
        if allowed_dash {
            if *ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// 选择如何卸载：优先静默卸载串，其次普通卸载串；MSI 命令一律转成 `/x GUID /qn`。
pub fn plan_uninstall(quiet: Option<&str>, uninstall: Option<&str>) -> UninstallPlan {
    if let Some(q) = quiet.map(str::trim).filter(|s| !s.is_empty()) {
        if is_msi_command(q) {
            if let Some(code) = extract_msi_product_code(q) {
                return UninstallPlan::Msi(code);
            }
        }
        return UninstallPlan::Command(q.to_string());
    }
    if let Some(u) = uninstall.map(str::trim).filter(|s| !s.is_empty()) {
        if is_msi_command(u) {
            if let Some(code) = extract_msi_product_code(u) {
                return UninstallPlan::Msi(code);
            }
        }
        return UninstallPlan::Command(u.to_string());
    }
    UninstallPlan::OrphanEntry
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_msi_guid() {
        let cmd = r"MsiExec.exe /I{AC76BA86-7AD7-1033-0000-000000000001}";
        assert_eq!(
            extract_msi_product_code(cmd).as_deref(),
            Some("{AC76BA86-7AD7-1033-0000-000000000001}")
        );
        assert_eq!(extract_msi_product_code("no guid here"), None);
        assert_eq!(
            extract_msi_product_code("MsiExec.exe /X{BAD-GUID-0000-0000-0000-000000000000}"),
            None
        );
        // 非 ASCII 字符不应导致 panic
        assert_eq!(extract_msi_product_code("中文{1234"), None);
    }

    #[test]
    fn picks_quiet_then_uninstall_then_orphan() {
        assert_eq!(
            plan_uninstall(
                Some(r"MsiExec.exe /X{11111111-2222-3333-4444-555555555555} /qn"),
                Some(r"C:\uninst.exe")
            ),
            UninstallPlan::Msi("{11111111-2222-3333-4444-555555555555}".into())
        );
        assert_eq!(
            plan_uninstall(
                None,
                Some(r"MsiExec.exe /I{11111111-2222-3333-4444-555555555555}")
            ),
            UninstallPlan::Msi("{11111111-2222-3333-4444-555555555555}".into())
        );
        assert_eq!(
            plan_uninstall(Some("  "), Some(r#""C:\Program Files\X\uninst.exe" /S"#)),
            UninstallPlan::Command(r#""C:\Program Files\X\uninst.exe" /S"#.into())
        );
        assert_eq!(plan_uninstall(None, None), UninstallPlan::OrphanEntry);
        assert_eq!(plan_uninstall(None, Some("  ")), UninstallPlan::OrphanEntry);
    }

    #[test]
    fn cleanup_order_prevents_resurrection_before_uninstall() {
        let order = [
            FindingKind::Process,
            FindingKind::Service,
            FindingKind::Task,
            FindingKind::Startup,
            FindingKind::InstalledApp,
            FindingKind::RegistryKey,
            FindingKind::Path,
        ];
        for pair in order.windows(2) {
            assert!(
                pair[0].cleanup_order() < pair[1].cleanup_order(),
                "清理顺序错误: {:?} 应在 {:?} 之前",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn parses_service_pid_from_queryex_output() {
        let en =
            "SERVICE_NAME: FlashHelperService\nPID                : 4321\nFLAGS              : 0\n";
        assert_eq!(parse_service_pid(en), Some(4321));
        let zh = "服务名: PDService\r\nPID                : 0\r\n";
        assert_eq!(parse_service_pid(zh), None);
        let multi = "PID : 123\nPID : 456\n";
        assert_eq!(parse_service_pid(multi), Some(123));
        assert_eq!(parse_service_pid("SERVICE_NAME: x"), None);
    }

    #[test]
    fn dry_run_actions_are_ordered() {
        use crate::model::{Category, Severity, Target};
        let mk = |rule: &str, kind: FindingKind, target: Target, title: &str| Finding {
            rule_id: rule.into(),
            rule_name: rule.into(),
            category: Category::Adware,
            severity: Severity::High,
            kind,
            title: title.into(),
            detail: String::new(),
            caution: None,
            target,
        };
        let findings = vec![
            mk(
                "r",
                FindingKind::Path,
                Target::Path {
                    path: r"C:\Program Files\X".into(),
                },
                "X",
            ),
            mk(
                "r",
                FindingKind::Service,
                Target::Service {
                    name: "x".into(),
                    display_name: "x".into(),
                    image_path: "x".into(),
                },
                "x",
            ),
            mk(
                "r",
                FindingKind::Process,
                Target::Process {
                    pid: 1,
                    image: "x.exe".into(),
                },
                "x.exe",
            ),
            mk(
                "r",
                FindingKind::InstalledApp,
                Target::App {
                    key_path: "k".into(),
                    display_name: "X".into(),
                    publisher: "p".into(),
                    uninstall_string: Some("u".into()),
                    quiet_uninstall_string: None,
                    install_location: None,
                },
                "X",
            ),
        ];
        let actions = dry_run_actions(&findings);
        // 防复活顺序：进程树 → 服务 → 任务 → 启动项 → 卸载器 → 注册表 → 残留
        assert_eq!(actions[0].action, "终止进程");
        assert_eq!(actions[1].action, "停止并删除服务");
        assert_eq!(actions[2].action, "运行卸载程序");
        assert_eq!(actions[3].action, "删除残留目录/文件");
        assert!(actions.iter().all(|a| a.status == ActionStatus::WouldDo));
    }
}
