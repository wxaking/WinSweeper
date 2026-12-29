//! 规则库加载与校验。内置规则通过 `include_str!` 编进二进制，也可用 `--rules` 换成外部 TOML。

use std::collections::HashSet;
use std::path::Path;

use crate::model::{Rule, RuleSet};
use crate::safety::{validate_match_pattern, validate_path_pattern, validate_registry_pattern};

pub const EMBEDDED_RULES: &str = include_str!("../rules/rogue-software.toml");
pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;

/// 加载规则库：`path` 为 `None` 时使用内置规则。
/// 返回 `(RuleSet, 规则来源描述)`。
pub fn load_ruleset(path: Option<&Path>) -> Result<(RuleSet, String), String> {
    let (text, source) = match path {
        Some(p) => {
            let content = std::fs::read_to_string(p)
                .map_err(|e| format!("无法读取规则文件 {}: {e}", p.display()))?;
            (content, p.display().to_string())
        }
        None => (EMBEDDED_RULES.to_string(), "内置规则库".to_string()),
    };
    let ruleset: RuleSet =
        toml::from_str(&text).map_err(|e| format!("规则文件解析失败（{source}）: {e}"))?;
    validate_ruleset(&ruleset)?;
    Ok((ruleset, source))
}

/// 校验规则库的结构与安全约束。
pub fn validate_ruleset(ruleset: &RuleSet) -> Result<(), String> {
    if ruleset.schema_version != SUPPORTED_SCHEMA_VERSION {
        return Err(format!(
            "不支持的规则库 schema_version = {}（当前支持 {}）",
            ruleset.schema_version, SUPPORTED_SCHEMA_VERSION
        ));
    }
    if ruleset.rules.is_empty() {
        return Err("规则库为空：至少需要一条规则".to_string());
    }
    if ruleset.rules.len() > 500 {
        return Err("规则数量超过 500 条上限".to_string());
    }

    let mut seen_ids: HashSet<&str> = HashSet::new();
    for (idx, rule) in ruleset.rules.iter().enumerate() {
        validate_rule(rule).map_err(|e| format!("第 {} 条规则（{}）: {e}", idx + 1, rule.id))?;
        if !seen_ids.insert(rule.id.as_str()) {
            return Err(format!("规则 ID 重复: {}", rule.id));
        }
    }
    Ok(())
}

pub fn validate_rule(rule: &Rule) -> Result<(), String> {
    validate_rule_id(&rule.id)?;
    if rule.name.trim().is_empty() {
        return Err("name 不能为空".to_string());
    }
    if rule.description.trim().is_empty() {
        return Err("description 不能为空".to_string());
    }

    let matcher_count = rule.matcher.display_name.len()
        + rule.matcher.publisher.len()
        + rule.matcher.install_location.len()
        + rule.matcher.uninstall_string.len();
    if matcher_count == 0 {
        return Err("match 至少需要一个匹配模式".to_string());
    }
    for p in &rule.matcher.display_name {
        validate_match_pattern(p, "match.display_name")?;
    }
    for p in &rule.matcher.publisher {
        validate_match_pattern(p, "match.publisher")?;
    }
    for p in &rule.matcher.install_location {
        validate_match_pattern(p, "match.install_location")?;
    }
    for p in &rule.matcher.uninstall_string {
        validate_match_pattern(p, "match.uninstall_string")?;
    }

    for p in &rule.cleanup.startup {
        validate_match_pattern(p, "cleanup.startup")?;
    }
    for p in &rule.cleanup.tasks {
        validate_match_pattern(p, "cleanup.tasks")?;
    }
    for p in &rule.cleanup.services {
        validate_match_pattern(p, "cleanup.services")?;
    }
    for p in &rule.cleanup.processes {
        validate_match_pattern(p, "cleanup.processes")?;
    }
    for p in &rule.cleanup.paths {
        validate_path_pattern(p).map_err(|e| format!("cleanup.paths: {e}"))?;
    }
    for p in &rule.cleanup.registry_keys {
        validate_registry_pattern(p).map_err(|e| format!("cleanup.registry_keys: {e}"))?;
    }

    Ok(())
}

fn validate_rule_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 64 {
        return Err("id 长度必须在 1..=64 之间".to_string());
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err("id 只能包含小写字母、数字和连字符（如 2345-suite）".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_ruleset_is_valid() {
        let (set, source) = load_ruleset(None).unwrap();
        assert_eq!(source, "内置规则库");
        assert_eq!(set.schema_version, 1);
        assert!(set.rules.len() >= 8);
        let ids: Vec<&str> = set.rules.iter().map(|r| r.id.as_str()).collect();
        assert!(ids.contains(&"2345-suite"));
        assert!(ids.contains(&"ludashi"));
    }

    #[test]
    fn rejects_overly_broad_matcher() {
        let mut set = load_ruleset(None).unwrap().0;
        set.rules[0].matcher.display_name = vec!["*".into()];
        assert!(validate_ruleset(&set).is_err());
    }

    #[test]
    fn rejects_duplicate_ids() {
        let mut set = load_ruleset(None).unwrap().0;
        let dup = set.rules[0].clone();
        set.rules.push(dup);
        assert!(validate_ruleset(&set).is_err());
    }

    #[test]
    fn rejects_dangerous_cleanup_paths() {
        let mut set = load_ruleset(None).unwrap().0;
        set.rules[0].cleanup.paths = vec![r"%ProgramFiles%\*".into()];
        assert!(validate_ruleset(&set).is_err());
        set.rules[0].cleanup.paths = vec![r"%USERPROFILE%\Documents\*".into()];
        assert!(validate_ruleset(&set).is_err());
    }

    #[test]
    fn rejects_dangerous_registry_keys() {
        let mut set = load_ruleset(None).unwrap().0;
        set.rules[0].cleanup.registry_keys = vec![r"HKLM\SOFTWARE\Microsoft\Windows\*".into()];
        assert!(validate_ruleset(&set).is_err());
    }
}
