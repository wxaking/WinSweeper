//! 报告输出：中文终端文本与 JSON 文件。

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;

use crate::model::{shorten, CleanReport, Finding, RuleSet, ScanReport, TOOL_NAME};

pub fn now_string() -> String {
    chrono::Utc::now()
        .format("%Y-%m-%d %H:%M:%S UTC")
        .to_string()
}

/// 写 JSON 文件（自动创建父目录）。
pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("无法创建报告目录 {}: {e}", parent.display()))?;
        }
    }
    let text = serde_json::to_string_pretty(value).map_err(|e| format!("序列化报告失败: {e}"))?;
    std::fs::write(path, text).map_err(|e| format!("无法写入报告 {}: {e}", path.display()))
}

fn finding_lines(f: &Finding) -> String {
    let mut out = format!("  - [{}] {}\n", f.kind.label(), f.title);
    if !f.detail.trim().is_empty() {
        out.push_str(&format!("      {}\n", shorten(f.detail.trim(), 170)));
    }
    out
}

/// 把扫描结果按规则分组，生成终端报告文本。
pub fn format_scan_report(r: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("{TOOL_NAME} {} · 扫描报告（只读）\n", r.version));
    out.push_str(&format!("生成时间: {}\n", r.generated_at));
    out.push_str(&format!("系统: {}\n", r.platform));
    out.push_str(&format!(
        "当前权限: {}\n",
        if r.elevated {
            "管理员"
        } else {
            "普通用户（清理时需要管理员权限）"
        }
    ));
    out.push_str(&format!(
        "规则库: {}（本次启用 {} 条）\n",
        r.rules_source, r.rule_count
    ));
    if r.findings.is_empty() {
        out.push_str("\n未发现与当前规则库匹配的项目。\n");
    } else {
        out.push_str(&format!(
            "命中: {} 条规则，共 {} 项\n",
            r.matched_rules,
            r.findings.len()
        ));
        // 按规则分组，保持 findings 的顺序（已按严重度排序）
        let mut groups: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
        let mut order: Vec<&str> = Vec::new();
        for f in &r.findings {
            if !groups.contains_key(f.rule_id.as_str()) {
                order.push(f.rule_id.as_str());
            }
            groups.entry(f.rule_id.as_str()).or_default().push(f);
        }
        for rule_id in order {
            let Some(items) = groups.get(rule_id) else {
                continue;
            };
            let first = items[0];
            out.push('\n');
            out.push_str(&format!(
                "【{}】{}（{}）· {} · {} 项\n",
                first.severity.label(),
                first.rule_name,
                first.rule_id,
                first.category.label(),
                items.len()
            ));
            if !first.detail.trim().is_empty() {
                // 分组标题行不重复第一条的 detail，只列各命中项
            }
            for f in items {
                out.push_str(&finding_lines(f));
            }
            if let Some(note) = items.iter().find_map(|f| f.caution.as_deref()) {
                out.push_str(&format!("  注意: {}\n", note));
            }
        }
        out.push_str("\n提示: 这是只读扫描，未改动系统。运行 `winsweeper clean` 查看清理计划（默认演练），确认后加 `--apply` 执行。\n");
    }
    if !r.warnings.is_empty() {
        out.push_str("\n警告:\n");
        for w in &r.warnings {
            out.push_str(&format!("  - {w}\n"));
        }
    }
    out
}

/// 打印规则库表格。
pub fn format_rules_table(set: &RuleSet) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{TOOL_NAME} 规则库（schema v{}，共 {} 条）\n\n",
        set.schema_version,
        set.rules.len()
    ));
    out.push_str(&format!(
        "{:<20} {:<4} {:<8} {}\n",
        "ID", "级别", "类别", "名称 / 厂商"
    ));
    out.push_str(&format!("{}\n", "-".repeat(78)));
    for rule in &set.rules {
        let name = if rule.vendor.trim().is_empty() {
            rule.name.clone()
        } else {
            format!("{} — {}", rule.name, rule.vendor)
        };
        out.push_str(&format!(
            "{:<20} {:<4} {:<8} {}\n",
            rule.id,
            rule.severity.label(),
            rule.category.label(),
            name
        ));
        if !rule.description.trim().is_empty() {
            out.push_str(&format!("  {}\n", shorten(rule.description.trim(), 110)));
        }
        if let Some(c) = &rule.caution {
            out.push_str(&format!("  注意: {}\n", shorten(c.trim(), 110)));
        }
    }
    out.push_str("\n使用 --exclude <ID> 可跳过某条规则；用 `winsweeper scan --json` 获取机器可读的扫描结果。\n");
    out
}

/// 清理报告（终端文本）。
pub fn format_clean_report(r: &CleanReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{TOOL_NAME} {} · 清理报告（{}）\n",
        r.version,
        if r.dry_run {
            "演练模式，未改动系统"
        } else {
            "已执行"
        }
    ));
    out.push_str(&format!("生成时间: {}\n", r.generated_at));
    out.push_str(&format!(
        "当前权限: {}\n",
        if r.elevated {
            "管理员"
        } else {
            "普通用户"
        }
    ));
    if !r.selected_rules.is_empty() {
        out.push_str(&format!("使用规则: {}\n", r.selected_rules.join(", ")));
    }
    if let Some(rp) = &r.restore_point {
        let status = if rp.attempted && rp.ok {
            "已创建"
        } else if !rp.attempted {
            "未请求"
        } else if rp.ok {
            "已创建"
        } else {
            "创建失败"
        };
        out.push_str(&format!("系统还原点: {status} — {}\n", rp.message));
    }
    if let Some(dir) = &r.backup_dir {
        out.push_str(&format!("备份目录: {dir}\n"));
    }

    if r.actions.is_empty() {
        out.push_str("\n没有需要执行的清理动作。\n");
    } else {
        out.push('\n');
        for a in &r.actions {
            out.push_str(&format!(
                "[{}] {} — {}\n",
                a.status.label(),
                a.action,
                a.target
            ));
            if !a.message.trim().is_empty() {
                out.push_str(&format!("      {}\n", shorten(a.message.trim(), 220)));
            }
        }
    }

    out.push_str(&format!(
        "\n汇总: 完成 {} · 跳过 {} · 失败 {} · 计划 {}\n",
        r.summary.done, r.summary.skipped, r.summary.failed, r.summary.would_do
    ));
    if r.dry_run {
        out.push_str("提示: 当前是演练模式，未改动系统。确认后运行 `winsweeper clean --apply` 执行；可先用 `--only <规则ID>` 只清理某一组。\n");
    } else if r.summary.failed > 0 {
        out.push_str("提示: 有动作未完成（可能是卸载器弹窗/超时或文件被占用）。请查看上面的失败原因或 JSON 报告，重启后可再次扫描。\n");
    }
    if !r.warnings.is_empty() {
        out.push_str("\n警告:\n");
        for w in &r.warnings {
            out.push_str(&format!("  - {w}\n"));
        }
    }
    if let Some(p) = &r.report_path {
        out.push_str(&format!("\nJSON 报告: {p}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Finding, FindingKind, Severity, Target, TOOL_VERSION};

    #[test]
    fn formats_scan_report_with_groups() {
        let r = ScanReport {
            tool: TOOL_NAME.into(),
            version: TOOL_VERSION.into(),
            generated_at: "2026-12-29 00:00:00 UTC".into(),
            platform: "Windows 11 专业版 (build 26100)".into(),
            elevated: false,
            rules_source: "内置规则库".into(),
            rule_count: 8,
            matched_rules: 1,
            findings: vec![Finding {
                rule_id: "2345-suite".into(),
                rule_name: "2345 软件全家桶".into(),
                category: Category::Adware,
                severity: Severity::High,
                kind: FindingKind::InstalledApp,
                title: "2345看图王".into(),
                detail: "发布者: 上海二三四五网络科技有限公司".into(),
                caution: None,
                target: Target::App {
                    key_path: "HKLM\\...".into(),
                    display_name: "2345看图王".into(),
                    publisher: "上海二三四五网络科技有限公司".into(),
                    uninstall_string: None,
                    quiet_uninstall_string: None,
                    install_location: None,
                },
            }],
            warnings: vec![],
        };
        let text = format_scan_report(&r);
        assert!(text.contains("命中: 1 条规则，共 1 项"));
        assert!(text.contains("【高】2345 软件全家桶（2345-suite）"));
        assert!(text.contains("[已安装程序] 2345看图王"));
        assert!(text.contains("只读扫描"));
    }

    #[test]
    fn clean_report_summary_line() {
        let r = CleanReport {
            tool: TOOL_NAME.into(),
            version: TOOL_VERSION.into(),
            generated_at: "t".into(),
            dry_run: true,
            elevated: false,
            selected_rules: vec!["2345-suite".into()],
            restore_point: None,
            backup_dir: None,
            actions: vec![],
            summary: Default::default(),
            warnings: vec![],
            report_path: None,
        };
        let text = format_clean_report(&r);
        assert!(text.contains("演练模式"));
        assert!(text.contains("没有需要执行的清理动作"));
        assert!(text.contains("汇总: 完成 0 · 跳过 0 · 失败 0 · 计划 0"));
    }
}
