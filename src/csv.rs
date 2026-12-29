//! 解析 `schtasks /FO CSV` 的输出行。

/// 解析一行 CSV（支持双引号包裹字段与 `""` 转义）。
pub fn parse_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else {
            match c {
                '"' => in_quotes = true,
                ',' => out.push(std::mem::take(&mut cur)),
                _ => cur.push(c),
            }
        }
    }
    out.push(cur);
    out
}

/// 从 `schtasks /Query /FO CSV /V /NH` 的一行里提取（任务名, 整行命令文本）。
///
/// `/V` 输出在不同 Windows 版本上可能多出 HostName 列，所以这里不依赖固定列号：
/// 取第一个以 `\` 开头的字段作为任务名（计划任务名总是以 `\` 开头），否则退回第一列。
/// 整行文本用于按命令内容匹配规则。
pub fn parse_task_row(fields: &[String]) -> Option<(String, String)> {
    if fields.is_empty() {
        return None;
    }
    let first = fields[0].trim();
    if first.is_empty()
        || first.eq_ignore_ascii_case("TaskName")
        || first.eq_ignore_ascii_case("HostName")
    {
        return None;
    }

    let name = fields
        .iter()
        .map(|f| f.trim())
        .find(|f| f.starts_with('\\'))
        .map(|f| f.to_string())
        .unwrap_or_else(|| first.to_string());

    if name.is_empty() {
        return None;
    }

    let mut row = fields.join(" | ");
    if row.chars().count() > 800 {
        row = row.chars().take(800).collect::<String>() + "…";
    }
    Some((name, row))
}

/// 把任务名规整成比较用的形式（去掉前导 `\`，转小写）。
pub fn normalize_task_name(name: &str) -> String {
    name.trim().trim_start_matches('\\').to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quoted_fields_with_commas() {
        let fields = parse_csv_line(r#""\My Task, one","x","a ""quoted"" arg""#);
        assert_eq!(fields, vec![r"\My Task, one", "x", r#"a "quoted" arg"#]);
    }

    #[test]
    fn extracts_task_name_from_verbose_row() {
        let line = r#""PC01","\2345\Updater","N/A","Ready","Interactive","2026-01-01","0","Author","C:\Program Files\2345\up.exe /silent","","","Enabled""#;
        let fields = parse_csv_line(line);
        let (name, row) = parse_task_row(&fields).unwrap();
        assert_eq!(name, r"\2345\Updater");
        assert!(row.contains("up.exe /silent"));
    }

    #[test]
    fn extracts_task_name_without_hostname_column() {
        let line = r#""\Ludashi\Update","N/A","Ready","Interactive/Background""#;
        let fields = parse_csv_line(line);
        let (name, _) = parse_task_row(&fields).unwrap();
        assert_eq!(name, r"\Ludashi\Update");
    }

    #[test]
    fn skips_header_rows() {
        let header = parse_csv_line(r#""HostName","TaskName","Next Run Time""#);
        assert!(parse_task_row(&header).is_none());
        let header2 = parse_csv_line(r#""TaskName","Next Run Time","Status""#);
        assert!(parse_task_row(&header2).is_none());
    }

    #[test]
    fn normalizes_task_names() {
        assert_eq!(
            normalize_task_name(r"\Microsoft\Windows\Foo"),
            "microsoft\\windows\\foo"
        );
    }
}
