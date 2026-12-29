//! 内置规则库的回归测试：已知目标能命中，常见正常软件不会被误伤。

use winsweeper::model::{InstalledApp, Rule};
use winsweeper::rules::load_ruleset;
use winsweeper::scan::rule_matches_app;

fn app(display_name: &str, publisher: &str, install_location: &str) -> InstalledApp {
    InstalledApp {
        key_path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Test".into(),
        display_name: display_name.into(),
        publisher: publisher.into(),
        install_location: install_location.into(),
        uninstall_string: String::new(),
        quiet_uninstall_string: String::new(),
    }
}

fn matching_rule<'a>(rules: &'a [Rule], app: &InstalledApp) -> Option<&'a str> {
    rules
        .iter()
        .find(|r| rule_matches_app(r, app))
        .map(|r| r.id.as_str())
}

#[test]
fn known_targets_map_to_expected_rules() {
    let rules = load_ruleset(None).unwrap().0.rules;

    let cases = [
        (
            app(
                "2345看图王",
                "上海二三四五网络科技有限公司",
                r"C:\Program Files (x86)\2345\2345Pic",
            ),
            Some("2345-suite"),
        ),
        (
            app(
                "360安全卫士",
                "北京奇虎科技有限公司",
                r"C:\Program Files (x86)\360\360Safe",
            ),
            Some("360-suite"),
        ),
        (
            app(
                "金山毒霸",
                "猎豹移动",
                r"C:\Program Files (x86)\Kingsoft\Kingsoft Antivirus",
            ),
            Some("kingsoft-antivirus"),
        ),
        (
            app("猎豹浏览器", "猎豹移动", r"C:\Program Files (x86)\Liebao"),
            Some("liebao-browser"),
        ),
        (
            app("鲁大师", "鲁大师", r"C:\Program Files (x86)\Ludashi"),
            Some("ludashi"),
        ),
        (
            app("快压", "KuaiZip", r"C:\Program Files (x86)\KuaiZip"),
            Some("kuaizip"),
        ),
        (
            app("驱动人生", "驱动人生", r"C:\Program Files (x86)\DriverLife"),
            Some("driverlife"),
        ),
        (
            app(
                "驱动精灵",
                "驱动精灵",
                r"C:\Program Files (x86)\DriverGenius",
            ),
            Some("drivergenius"),
        ),
    ];

    for (sample, expected) in cases {
        let got = matching_rule(&rules, &sample);
        assert_eq!(
            got, expected,
            "{} 应命中 {:?}",
            sample.display_name, expected
        );
    }
}

#[test]
fn common_legit_software_is_not_matched() {
    let rules = load_ruleset(None).unwrap().0.rules;
    let legit = [
        app(
            "Microsoft Edge",
            "Microsoft Corporation",
            r"C:\Program Files (x86)\Microsoft\Edge\Application",
        ),
        app(
            "Windows Defender",
            "Microsoft Corporation",
            r"C:\Program Files\Windows Defender",
        ),
        app(
            "WPS Office",
            "珠海金山办公软件有限公司",
            r"C:\Users\alice\AppData\Local\Kingsoft\WPS Office",
        ),
        app(
            "Google Chrome",
            "Google LLC",
            r"C:\Program Files\Google\Chrome\Application",
        ),
        app(
            "Mozilla Firefox",
            "Mozilla",
            r"C:\Program Files\Mozilla Firefox",
        ),
        app("7-Zip", "Igor Pavlov", r"C:\Program Files\7-Zip"),
        app(
            "Visual Studio Code",
            "Microsoft Corporation",
            r"C:\Program Files\Microsoft VS Code",
        ),
        app(
            "Steam",
            "Valve Corporation",
            r"C:\Program Files (x86)\Steam",
        ),
        app(
            "微信",
            "腾讯科技（深圳）有限公司",
            r"C:\Program Files (x86)\Tencent\WeChat",
        ),
        app(
            "QQ",
            "腾讯科技（深圳）有限公司",
            r"C:\Program Files (x86)\Tencent\QQ",
        ),
        app(
            "NVIDIA 图形驱动程序",
            "NVIDIA Corporation",
            r"C:\Program Files\NVIDIA Corporation",
        ),
        app("Notepad++", "Notepad++ Team", r"C:\Program Files\Notepad++"),
        app("Bandizip", "Bandisoft", r"C:\Program Files\Bandizip"),
        app("WinRAR", "win.rar GmbH", r"C:\Program Files\WinRAR"),
        app(
            "百度网盘",
            "北京度友科技有限公司",
            r"C:\Program Files (x86)\Baidu\BaiduNetdisk",
        ),
    ];
    for sample in legit {
        assert_eq!(
            matching_rule(&rules, &sample),
            None,
            "正常软件被误伤: {} ({})",
            sample.display_name,
            sample.publisher
        );
    }
}

#[test]
fn embedded_rules_are_safe_by_construction() {
    let set = load_ruleset(None).unwrap().0;
    for rule in &set.rules {
        assert!(!rule.cleanup.paths.is_empty(), "{} 应定义残留路径", rule.id);
        for p in &rule.cleanup.paths {
            // 只允许在最后一段使用通配符，且不得以 * 开头（防止把整个目录端掉）
            let last = p.rsplit('\\').next().unwrap();
            assert!(
                !last.starts_with('*') && !last.starts_with('?'),
                "{rule_id}: {p}",
                rule_id = rule.id
            );
        }
    }
}
