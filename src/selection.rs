//! 勾选筛选、按规则分组、展示摘要与复扫后的勾选状态：跨平台纯函数，便于单元测试。
//!
//! UI 与 CLI 共用同一套“已勾选 rule_id → 命中项”映射：只有出现在执行集合中的
//! rule_id 对应的命中项才会进入清理流程；未勾选规则的全部 target 都被排除。

use std::collections::{BTreeMap, BTreeSet};

use crate::model::{Category, Finding, FindingKind, Severity, Target};
use crate::safety::{is_protected_win_path, EnvResolver};

/// 一条规则（软件家族）对应的全部命中项。
#[derive(Debug, Clone)]
pub struct RuleGroup {
    pub rule_id: String,
    pub rule_name: String,
    pub category: Category,
    pub severity: Severity,
    pub caution: Option<String>,
    pub findings: Vec<Finding>,
}

impl RuleGroup {
    pub fn count(&self) -> usize {
        self.findings.len()
    }

    /// 各命中类型数量，按固定顺序返回（只包含数量大于 0 的类型）。
    pub fn kind_counts(&self) -> Vec<(FindingKind, usize)> {
        const ORDER: [FindingKind; 7] = [
            FindingKind::InstalledApp,
            FindingKind::Startup,
            FindingKind::Task,
            FindingKind::Service,
            FindingKind::Process,
            FindingKind::Path,
            FindingKind::RegistryKey,
        ];
        let mut out = Vec::new();
        for kind in ORDER {
            let n = self.findings.iter().filter(|f| f.kind == kind).count();
            if n > 0 {
                out.push((kind, n));
            }
        }
        out
    }

    /// 列表行里的“命中对象数量/摘要”：类型计数 + 已安装程序安装位置。
    pub fn summary(&self) -> String {
        let counts = self.kind_counts();
        let parts: Vec<String> = counts
            .iter()
            .map(|(kind, n)| format!("{} {}", kind.label(), n))
            .collect();
        let mut out = format!("{} 项：{}", self.count(), parts.join("、"));
        let mut locations: Vec<String> = Vec::new();
        for f in &self.findings {
            if let Target::App {
                install_location: Some(loc),
                ..
            } = &f.target
            {
                let loc = loc.trim();
                if !loc.is_empty() && !locations.iter().any(|l| l.eq_ignore_ascii_case(loc)) {
                    locations.push(loc.to_string());
                }
            }
        }
        if !locations.is_empty() {
            let shown: Vec<String> = locations.iter().take(2).cloned().collect();
            out.push_str(&format!("；安装位置 {}", shown.join("；")));
            if locations.len() > 2 {
                out.push_str(" 等");
            }
        }
        out
    }

    /// 去重后的 caution 提示；没有提示时返回 “—”。
    pub fn caution_text(&self) -> String {
        let mut notes: Vec<String> = Vec::new();
        if let Some(c) = &self.caution {
            let t = c.trim();
            if !t.is_empty() {
                notes.push(t.to_string());
            }
        }
        for f in &self.findings {
            if let Some(c) = &f.caution {
                let t = c.trim();
                if !t.is_empty() && !notes.iter().any(|n| n == t) {
                    notes.push(t.to_string());
                }
            }
        }
        if notes.is_empty() {
            "—".to_string()
        } else {
            notes.join("；")
        }
    }

    /// 选中某行时在详情区展示的完整命中项说明。
    pub fn detail_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("软件：{}（{}）\n", self.rule_name, self.rule_id));
        out.push_str(&format!(
            "类别：{} · 严重度：{} · 命中 {} 项\n",
            self.category.label(),
            self.severity.label(),
            self.count()
        ));
        let caution = self.caution_text();
        if caution != "—" {
            out.push_str(&format!("提示：{caution}\n"));
        }
        out.push('\n');
        for f in &self.findings {
            out.push_str(&format!("- [{}] {}\n", f.kind.label(), f.title));
            if !f.detail.trim().is_empty() {
                out.push_str(&format!("    {}\n", f.detail.trim()));
            }
        }
        out
    }
}

/// 列表排序方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortMode {
    SeverityDesc,
    SeverityAsc,
    RuleAsc,
    RuleDesc,
}

impl SortMode {
    pub fn label(self) -> &'static str {
        match self {
            SortMode::SeverityDesc => "严重度（高→低）",
            SortMode::SeverityAsc => "严重度（低→高）",
            SortMode::RuleAsc => "规则名（A→Z）",
            SortMode::RuleDesc => "规则名（Z→A）",
        }
    }
}

/// 按 `rule_id` 归组，并默认按严重度从高到低、规则 ID 升序排列。
pub fn group_findings(findings: &[Finding]) -> Vec<RuleGroup> {
    let mut map: BTreeMap<String, RuleGroup> = BTreeMap::new();
    for f in findings {
        let entry = map.entry(f.rule_id.clone()).or_insert_with(|| RuleGroup {
            rule_id: f.rule_id.clone(),
            rule_name: f.rule_name.clone(),
            category: f.category,
            severity: f.severity,
            caution: f.caution.clone(),
            findings: Vec::new(),
        });
        entry.findings.push(f.clone());
    }
    let mut groups: Vec<RuleGroup> = map.into_values().collect();
    for g in &mut groups {
        g.findings.sort_by(|a, b| {
            a.kind
                .cmp(&b.kind)
                .then_with(|| a.target_label().cmp(&b.target_label()))
        });
    }
    sort_groups(&mut groups, SortMode::SeverityDesc);
    groups
}

pub fn sort_groups(groups: &mut [RuleGroup], mode: SortMode) {
    groups.sort_by(|a, b| {
        let by_severity = a.severity.order().cmp(&b.severity.order());
        let by_rule = a.rule_id.cmp(&b.rule_id);
        match mode {
            SortMode::SeverityDesc => by_severity.then(by_rule),
            SortMode::SeverityAsc => by_severity.reverse().then(by_rule),
            SortMode::RuleAsc => by_rule,
            SortMode::RuleDesc => by_rule.reverse(),
        }
    });
}

/// 只保留 `selected_rule_ids` 中规则的命中项；未勾选规则的任何 target 都不会出现。
pub fn filter_findings_by_rules(
    findings: &[Finding],
    selected_rule_ids: &BTreeSet<String>,
) -> Vec<Finding> {
    findings
        .iter()
        .filter(|f| selected_rule_ids.contains(&f.rule_id))
        .cloned()
        .collect()
}

/// 复扫刷新后保留的勾选集合：只保留仍然可见的规则；未勾选项绝不会被自动勾选。
pub fn refresh_checked_after_rescan(
    checked: &BTreeSet<String>,
    groups: &[RuleGroup],
) -> BTreeSet<String> {
    let visible: BTreeSet<&str> = groups.iter().map(|g| g.rule_id.as_str()).collect();
    checked
        .iter()
        .filter(|id| visible.contains(id.as_str()))
        .cloned()
        .collect()
}

/// 为已筛选的命中项收集需要清理 Shell 扩展的目录根（仅来自传入的命中项）。
pub fn shell_roots_for_findings(
    findings: &[Finding],
    resolver: EnvResolver,
) -> Vec<(String, String)> {
    let mut shell_roots: Vec<(String, String)> = Vec::new();
    for f in findings {
        let target_path = match &f.target {
            Target::Path { path } => Some(path.clone()),
            Target::App {
                install_location: Some(loc),
                ..
            } => Some(loc.clone()),
            _ => None,
        };
        let Some(path) = target_path else {
            continue;
        };
        let trimmed = path.trim().trim_end_matches(['\\', '/']);
        if trimmed.is_empty() || is_protected_win_path(trimmed, resolver) {
            continue;
        }
        let key = trimmed.to_lowercase();
        if !shell_roots
            .iter()
            .any(|(root, _)| root.to_lowercase() == key)
        {
            shell_roots.push((trimmed.to_string(), f.rule_id.clone()));
        }
    }
    shell_roots
}

/// 清理后（复扫）界面状态文案的分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostCleanStatus {
    AllClean,
    UncheckedRemain,
    CheckedRemain,
    CheckedAndUncheckedRemain,
}

impl PostCleanStatus {
    pub fn message(self) -> &'static str {
        match self {
            PostCleanStatus::AllClean => "清理完成：全部干净",
            PostCleanStatus::UncheckedRemain => "已清理勾选项，仍有未勾选项",
            PostCleanStatus::CheckedRemain => "清理已执行，仍有勾选项未清理成功或待重启",
            PostCleanStatus::CheckedAndUncheckedRemain => {
                "已清理勾选项，仍有未勾选项（部分勾选项未清理成功或待重启）"
            }
        }
    }
}

/// 根据复扫剩余命中项与本次已勾选规则集合，判断最终状态文案。
pub fn post_clean_status(
    remaining: &[Finding],
    selected_rule_ids: &BTreeSet<String>,
) -> PostCleanStatus {
    if remaining.is_empty() {
        return PostCleanStatus::AllClean;
    }
    let unchecked_remain = remaining
        .iter()
        .any(|f| !selected_rule_ids.contains(&f.rule_id));
    let checked_remain = remaining
        .iter()
        .any(|f| selected_rule_ids.contains(&f.rule_id));
    match (checked_remain, unchecked_remain) {
        (false, false) => PostCleanStatus::AllClean,
        (false, true) => PostCleanStatus::UncheckedRemain,
        (true, false) => PostCleanStatus::CheckedRemain,
        (true, true) => PostCleanStatus::CheckedAndUncheckedRemain,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Finding;
    use crate::model::Target;

    fn finding(rule_id: &str, kind: FindingKind, title: &str, target: Target) -> Finding {
        Finding {
            rule_id: rule_id.into(),
            rule_name: format!("软件 {rule_id}"),
            category: Category::Adware,
            severity: match rule_id {
                "alpha" => Severity::High,
                "beta" => Severity::Medium,
                _ => Severity::Low,
            },
            kind,
            title: title.into(),
            detail: "detail".into(),
            caution: if rule_id == "alpha" {
                Some("清理前请确认".into())
            } else {
                None
            },
            target,
        }
    }

    fn sample_findings() -> Vec<Finding> {
        vec![
            finding(
                "alpha",
                FindingKind::InstalledApp,
                "Alpha 看图",
                Target::App {
                    key_path: "HKLM\\Software\\Uninstall\\Alpha".into(),
                    display_name: "Alpha 看图".into(),
                    publisher: "Alpha".into(),
                    uninstall_string: Some("C:\\Program Files\\Alpha\\uninst.exe".into()),
                    quiet_uninstall_string: None,
                    install_location: Some(r"C:\Program Files\Alpha".into()),
                },
            ),
            finding(
                "alpha",
                FindingKind::Process,
                "alpha.exe",
                Target::Process {
                    pid: 100,
                    image: "alpha.exe".into(),
                },
            ),
            finding(
                "beta",
                FindingKind::Task,
                "\\Beta\\Updater",
                Target::Task {
                    name: "\\Beta\\Updater".into(),
                    command: "beta.exe".into(),
                },
            ),
            finding(
                "gamma",
                FindingKind::Path,
                r"C:\ProgramData\Gamma",
                Target::Path {
                    path: r"C:\ProgramData\Gamma".into(),
                },
            ),
        ]
    }

    #[test]
    fn groups_by_rule_with_counts_summary_and_caution() {
        let groups = group_findings(&sample_findings());
        assert_eq!(groups.len(), 3);
        // 默认按严重度：高 -> 中 -> 低
        assert_eq!(groups[0].rule_id, "alpha");
        assert_eq!(groups[0].count(), 2);
        assert_eq!(groups[1].rule_id, "beta");
        assert_eq!(groups[2].rule_id, "gamma");

        let summary = groups[0].summary();
        assert!(summary.contains("2 项"));
        assert!(summary.contains("已安装程序 1"));
        assert!(summary.contains("运行中进程 1"));
        assert!(summary.contains(r"安装位置 C:\Program Files\Alpha"));
        assert_eq!(groups[0].caution_text(), "清理前请确认");
        assert_eq!(groups[1].caution_text(), "—");
        assert!(groups[0].detail_text().contains("Alpha 看图"));
    }

    #[test]
    fn sorts_by_severity_and_rule_id() {
        let mut groups = group_findings(&sample_findings());
        sort_groups(&mut groups, SortMode::RuleAsc);
        let ids: Vec<&str> = groups.iter().map(|g| g.rule_id.as_str()).collect();
        assert_eq!(ids, vec!["alpha", "beta", "gamma"]);
        sort_groups(&mut groups, SortMode::RuleDesc);
        let ids: Vec<&str> = groups.iter().map(|g| g.rule_id.as_str()).collect();
        assert_eq!(ids, vec!["gamma", "beta", "alpha"]);
        sort_groups(&mut groups, SortMode::SeverityAsc);
        let ids: Vec<&str> = groups.iter().map(|g| g.rule_id.as_str()).collect();
        assert_eq!(ids, vec!["gamma", "beta", "alpha"]);
    }

    #[test]
    fn selection_filter_keeps_only_checked_rules_and_empty_selection_is_empty() {
        let findings = sample_findings();
        let selected: BTreeSet<String> = ["alpha".to_string()].into_iter().collect();
        let filtered = filter_findings_by_rules(&findings, &selected);
        assert_eq!(filtered.len(), 2);
        assert!(filtered.iter().all(|f| f.rule_id == "alpha"));
        // 未勾选规则 beta / gamma 的 target 都不得出现
        assert!(!filtered.iter().any(|f| matches!(
            &f.target,
            Target::Task { name, .. } if name.contains("Beta")
        )));
        assert!(!filtered.iter().any(|f| matches!(
            &f.target,
            Target::Path { path } if path.contains("Gamma")
        )));

        let none: BTreeSet<String> = BTreeSet::new();
        assert!(filter_findings_by_rules(&findings, &none).is_empty());
        let unknown: BTreeSet<String> = ["no-such-rule".to_string()].into_iter().collect();
        assert!(filter_findings_by_rules(&findings, &unknown).is_empty());
    }

    #[test]
    fn shell_roots_include_only_selected_findings() {
        let findings = sample_findings();
        let selected: BTreeSet<String> = ["alpha".to_string()].into_iter().collect();
        let filtered = filter_findings_by_rules(&findings, &selected);
        let resolver = |name: &str| crate::safety::sample_env(name);
        let roots = shell_roots_for_findings(&filtered, &resolver);
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].0, r"C:\Program Files\Alpha");
        assert_eq!(roots[0].1, "alpha");
        assert!(!roots.iter().any(|(root, _)| root.contains("Gamma")));
        // 全不选时不存在任何 Shell 扩展清理根
        assert!(shell_roots_for_findings(&[], &resolver).is_empty());
    }

    #[test]
    fn rescan_refresh_preserves_unchecked_and_sets_status_texts() {
        let all = sample_findings();
        let selected: BTreeSet<String> = ["alpha".to_string()].into_iter().collect();
        let mut checked = selected.clone();
        // 复扫后：alpha 有残留（清理失败），beta/gamma 未勾选仍在
        let remaining = all.clone();
        let groups = group_findings(&remaining);
        let refreshed = refresh_checked_after_rescan(&checked, &groups);
        assert!(refreshed.contains("alpha"), "失败的勾选项应保持可见/勾选");
        assert!(!refreshed.contains("beta"));
        assert!(!refreshed.contains("gamma"));

        let status = post_clean_status(&remaining, &selected);
        assert_eq!(status, PostCleanStatus::CheckedAndUncheckedRemain);
        assert!(status.message().contains("已清理勾选项，仍有未勾选项"));

        // 只有未勾选项残留（勾选项已清理成功）
        let only_unchecked: Vec<Finding> = remaining
            .into_iter()
            .filter(|f| f.rule_id != "alpha")
            .collect();
        let status = post_clean_status(&only_unchecked, &selected);
        assert_eq!(status, PostCleanStatus::UncheckedRemain);
        assert_eq!(status.message(), "已清理勾选项，仍有未勾选项");
        let groups = group_findings(&only_unchecked);
        checked = refresh_checked_after_rescan(&checked, &groups);
        assert!(checked.is_empty(), "已清理的勾选项移除，未勾选项保持未勾选");

        // 全部干净
        let status = post_clean_status(&[], &selected);
        assert_eq!(status, PostCleanStatus::AllClean);
        assert_eq!(status.message(), "清理完成：全部干净");

        // 勾选项失败且没有未勾选项
        let only_checked: Vec<Finding> = remaining_for_checked(&sample_findings());
        let status = post_clean_status(&only_checked, &selected);
        assert_eq!(status, PostCleanStatus::CheckedRemain);
    }

    fn remaining_for_checked(all: &[Finding]) -> Vec<Finding> {
        all.iter()
            .filter(|f| f.rule_id == "alpha")
            .cloned()
            .collect()
    }
}
