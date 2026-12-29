//! Shell 扩展清理的安全匹配：判断注册表中登记的 DLL/EXE 是否位于本次清理的规则目录内。
//! 纯字符串/路径逻辑，可在任意平台测试。

use crate::safety::{expand_env_or_original, parse_win_path};

/// 从 `InprocServer32` / `LocalServer32` 的值中取出可执行文件/DLL 路径（去引号、去参数、展开环境变量）。
pub fn server_executable_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let token = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else {
        // 未加引号但含空格的路径（如 C:\Program Files\...\x.dll）是常见写法：
        // 取到最后一个 .dll / .exe 扩展名为止，再丢弃后续命令行参数。
        let lower = trimmed.to_ascii_lowercase();
        let cut = lower
            .rfind(".dll")
            .map(|i| i + 4)
            .into_iter()
            .chain(lower.rfind(".exe").map(|i| i + 4))
            .max();
        match cut {
            Some(end) => &trimmed[..end],
            None => trimmed.split_whitespace().next().unwrap_or(""),
        }
    };
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    let expanded = expand_env_or_original(token);
    let cleaned = expanded
        .trim()
        .trim_start_matches(r"\??\")
        .trim_matches('"')
        .to_string();
    Some(cleaned)
}

/// 判断服务器路径是否严格位于某个已清理根目录内（不区分大小写，按路径段比较，避免 FooBar 误匹配 Foo）。
pub fn clean_path_under_root(server_path: &str, root: &str) -> bool {
    let Some(cleaned) = server_executable_path(server_path) else {
        return false;
    };
    let (Ok(server), Ok(clean_root)) = (parse_win_path(&cleaned), parse_win_path(root)) else {
        return false;
    };
    server.starts_with(&clean_root) && !server.dirs_eq(&clean_root)
}

/// 在根目录列表里找出包含服务器路径的根，返回对应的规则 ID。
pub fn match_cleanup_root(server_path: &str, roots: &[(String, String)]) -> Option<String> {
    let cleaned = server_executable_path(server_path)?;
    for (root, rule_id) in roots {
        if clean_path_under_root(&cleaned, root) {
            return Some(rule_id.clone());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_path_from_quoted_and_argument_forms() {
        assert_eq!(
            server_executable_path(r#""C:\Program Files (x86)\360\ShellExt.dll" -Embedding"#)
                .as_deref(),
            Some(r"C:\Program Files (x86)\360\ShellExt.dll")
        );
        assert_eq!(
            server_executable_path(r"C:\ProgramData\Pudding\ctx.dll").as_deref(),
            Some(r"C:\ProgramData\Pudding\ctx.dll")
        );
        assert_eq!(
            server_executable_path(r"C:\Program Files\Common Files\Vendor\ctx.dll -Embedding")
                .as_deref(),
            Some(r"C:\Program Files\Common Files\Vendor\ctx.dll")
        );
        assert_eq!(server_executable_path("  "), None);
        assert_eq!(server_executable_path(r#""""#), None);
    }

    #[test]
    fn matches_only_strict_descendants_of_cleanup_roots() {
        let roots = vec![
            (
                r"C:\Program Files (x86)\360".to_string(),
                "360-suite".to_string(),
            ),
            (
                r"C:\ProgramData\PuddingDesktop".to_string(),
                "pudding-suite".to_string(),
            ),
        ];
        assert_eq!(
            match_cleanup_root(r#"C:\Program Files (x86)\360\ShellExt\ctx.dll"#, &roots).as_deref(),
            Some("360-suite")
        );
        // 大小写不敏感
        assert_eq!(
            match_cleanup_root(r"c:\programdata\puddingdesktop\ctx.dll", &roots).as_deref(),
            Some("pudding-suite")
        );
        // 同前缀的其它目录不能命中
        assert_eq!(
            match_cleanup_root(r"C:\Program Files (x86)\360Safe\other.dll", &roots),
            None
        );
        assert_eq!(
            match_cleanup_root(r"C:\ProgramData\PuddingDesktop2\ctx.dll", &roots),
            None
        );
        // 根本身（目录）不是文件路径；系统目录不在根内
        assert_eq!(
            match_cleanup_root(r"C:\Windows\System32\shell32.dll", &roots),
            None
        );
        assert_eq!(
            match_cleanup_root(r"C:\Program Files (x86)\360", &roots),
            None
        );
    }
}
