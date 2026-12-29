//! 规则中 `cleanup.paths` 的文件系统匹配。

use std::path::{Path, PathBuf};

use crate::glob::{glob_match, has_wildcard};
use crate::model::{Finding, FindingKind, Rule, Target};
use crate::safety::{expand_env, is_protected_win_path};

fn env_resolver() -> impl Fn(&str) -> Option<String> {
    |name: &str| std::env::var(name).ok()
}

fn push_path_finding(
    rule: &Rule,
    normalized_pattern: &str,
    path: PathBuf,
    findings: &mut Vec<Finding>,
    warnings: &mut Vec<String>,
) {
    let path_str = path.to_string_lossy().to_string();
    if is_protected_win_path(&path_str, &|name| std::env::var(name).ok()) {
        warnings.push(format!("已跳过受保护路径（规则 {}）: {path_str}", rule.id));
        return;
    }
    findings.push(Finding {
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        category: rule.category,
        severity: rule.severity,
        kind: FindingKind::Path,
        title: path_str.clone(),
        detail: format!("规则 {} 命中的残留目录/文件", normalized_pattern),
        caution: rule.caution.clone(),
        target: Target::Path { path: path_str },
    });
}

/// 根据规则里已经校验过的路径模式（通配符只允许在最后一段）查找存在的文件/目录。
pub fn collect_path_findings(rules: &[Rule], warnings: &mut Vec<String>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for rule in rules {
        for pattern in &rule.cleanup.paths {
            let expanded = match expand_env(pattern, &env_resolver()) {
                Ok(v) => v,
                Err(e) => {
                    warnings.push(format!("规则 {} 的路径模式无法展开，已跳过: {e}", rule.id));
                    continue;
                }
            };
            let normalized = expanded.trim().replace('/', "\\");
            let Some((base, last)) = normalized.rsplit_once('\\') else {
                warnings.push(format!("规则 {} 的路径过短，已跳过: {pattern}", rule.id));
                continue;
            };
            let base_path = Path::new(base);
            if has_wildcard(last) {
                let entries = match std::fs::read_dir(base_path) {
                    Ok(e) => e,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        warnings.push(format!(
                            "无法读取目录 {}（规则 {}）: {e}",
                            base_path.display(),
                            rule.id
                        ));
                        continue;
                    }
                };
                let mut matches: Vec<PathBuf> = Vec::new();
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if glob_match(last, &name) {
                        matches.push(entry.path());
                    }
                }
                matches.sort();
                for path in matches {
                    push_path_finding(rule, pattern, path, &mut findings, warnings);
                }
            } else {
                let path = PathBuf::from(&normalized);
                if std::fs::symlink_metadata(&path).is_ok() {
                    push_path_finding(rule, pattern, path, &mut findings, warnings);
                }
            }
        }
    }
    findings
}
