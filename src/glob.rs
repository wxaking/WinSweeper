//! Windows 风格的通配符匹配（不区分大小写，`*` 任意长度，`?` 单个字符）。

/// 判断 `pattern` 是否匹配 `text`。匹配不区分大小写。
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().flat_map(|c| c.to_lowercase()).collect();
    let t: Vec<char> = text.chars().flat_map(|c| c.to_lowercase()).collect();

    let mut prev = vec![false; t.len() + 1];
    let mut cur = vec![false; t.len() + 1];
    prev[0] = true;

    for pc in &p {
        cur[0] = prev[0] && *pc == '*';
        for j in 1..=t.len() {
            cur[j] = match *pc {
                '*' => cur[j - 1] || prev[j],
                '?' => prev[j - 1],
                c => prev[j - 1] && c == t[j - 1],
            };
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[t.len()]
}

/// 模式中非通配符字符的数量。用于拒绝 `*` 这类过宽的模式。
pub fn literal_char_count(pattern: &str) -> usize {
    pattern.chars().filter(|c| *c != '*' && *c != '?').count()
}

pub fn has_wildcard(pattern: &str) -> bool {
    pattern.chars().any(|c| c == '*' || c == '?')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_names_case_insensitively() {
        assert!(glob_match("*2345*", "2345看图王"));
        assert!(glob_match("*2345*", "2345Explorer.exe"));
        assert!(glob_match("2345*.exe", "2345Explorer.EXE"));
        assert!(glob_match("*二三四五*", "上海二三四五网络科技有限公司"));
        assert!(glob_match("*ludashi*", "LuDaShi"));
    }

    #[test]
    fn respects_anchors_and_single_char() {
        assert!(!glob_match("2345*.exe", "x2345.exe"));
        assert!(!glob_match("2345*.exe", "2345.exe.bak"));
        assert!(glob_match("360?.exe", "360a.EXE"));
        assert!(!glob_match("360?.exe", "360ab.exe"));
        assert!(glob_match("*", "anything"));
        assert!(!glob_match("", "x"));
        assert!(glob_match("", ""));
    }

    #[test]
    fn literal_count_ignores_wildcards() {
        assert_eq!(literal_char_count("2345*.exe"), 8);
        assert_eq!(literal_char_count("*"), 0);
        assert_eq!(literal_char_count("??"), 0);
        assert!(has_wildcard("a*b"));
        assert!(!has_wildcard("abc"));
    }
}
