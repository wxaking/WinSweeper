//! 内置规则库的回归测试：已知目标能命中，常见正常软件不会被误伤。

use std::collections::HashMap;

use winsweeper::model::{InstalledApp, ProcessItem, Rule, ServiceItem, Snapshot};
use winsweeper::rules::load_ruleset;
use winsweeper::scan::{match_snapshot, rule_matches_app};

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
fn embedded_rules_cover_expected_ids() {
    let rules = load_ruleset(None).unwrap().0.rules;
    assert_eq!(rules.len(), 25);
    let expected = [
        "2345-suite",
        "birdwallpaper",
        "360-suite",
        "kingsoft-pdf",
        "kingsoft-antivirus",
        "yuanqi-desktop",
        "liebao-browser",
        "ludashi-network",
        "ludashi",
        "kuaizip",
        "driverlife",
        "drivergenius",
        "xiaozhi-desktop",
        "pudding-suite",
        "flash-center",
        "xundu-pdf",
        "heinote-xiaoyu",
        "drvceo",
        "wifimasterkey",
        "sogou-suite",
        "tencent-pcmanager",
        "qq-browser",
        "baidu-security",
        "xunlei",
        "rising-antivirus",
    ];
    let ids: Vec<&str> = rules.iter().map(|r| r.id.as_str()).collect();
    for id in expected {
        assert!(ids.contains(&id), "内置规则缺少 {id}");
    }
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
            // 既有规则扩展：好压独立显示名不再漏报
            app("好压", "", r"C:\Program Files\2345Soft\HaoZip"),
            Some("2345-suite"),
        ),
        (
            // 小鸟壁纸带奇虎签名时仍应归属 birdwallpaper，而不是先命中 360-suite
            app(
                "小鸟壁纸",
                "北京奇虎科技有限公司",
                r"C:\Program Files (x86)\BirdWallpaper",
            ),
            Some("birdwallpaper"),
        ),
        (
            app(
                "360画报",
                "北京奇虎科技有限公司",
                r"C:\Program Files (x86)\360\360Wallpaper",
            ),
            Some("360-suite"),
        ),
        (
            app(
                "360壁纸",
                "北京奇虎科技有限公司",
                r"C:\Program Files (x86)\360\360Wallpaper",
            ),
            Some("360-suite"),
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
            // 金山 PDF 不能被 kingsoft-antivirus 的 publisher *金山网络* 抢先命中
            app(
                "金山PDF",
                "金山网络",
                r"C:\Users\alice\AppData\Local\Kingsoft\Kingsoft PDF",
            ),
            Some("kingsoft-pdf"),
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
            // 元气桌面不能被 liebao-browser 的 publisher *猎豹移动* 抢先命中
            app("元气桌面", "猎豹移动", r"C:\Program Files (x86)\cmcm\kdesk"),
            Some("yuanqi-desktop"),
        ),
        (
            app("猎豹浏览器", "猎豹移动", r"C:\Program Files (x86)\Liebao"),
            Some("liebao-browser"),
        ),
        (
            // TabXExplorer 带成都奇鲁签名时仍应归属 ludashi-network
            app(
                "TabXExplorer",
                "成都奇鲁科技有限公司",
                r"C:\Users\alice\AppData\Roaming\TabXExplorer",
            ),
            Some("ludashi-network"),
        ),
        (
            app(
                "鲁大师",
                "成都奇鲁科技有限公司",
                r"C:\Program Files (x86)\Ludashi",
            ),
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
        (
            app(
                "小智桌面",
                "深圳市常青藤软件科技有限公司",
                r"C:\Program Files (x86)\Cqttech\XZDesktop",
            ),
            Some("xiaozhi-desktop"),
        ),
        (
            app(
                "小智壁纸",
                "",
                r"C:\Program Files (x86)\Cqttech\XZWallpaper",
            ),
            Some("xiaozhi-desktop"),
        ),
        (
            app(
                "布丁压缩",
                "北京布丁跳跳科技有限公司",
                r"C:\Program Files\PuddingZip",
            ),
            Some("pudding-suite"),
        ),
        (
            app("值购助手", "四川智领时代网络科技有限公司", ""),
            Some("pudding-suite"),
        ),
        (
            app("Flash中心", "重庆重橙网络科技有限公司", ""),
            Some("flash-center"),
        ),
        (
            app(
                "迅读PDF大师",
                "天津迅读科技有限公司",
                r"C:\Program Files (x86)\MasterPDF",
            ),
            Some("xundu-pdf"),
        ),
        (
            app(
                "小黑记事本",
                "上海展盟网络科技有限公司",
                r"C:\Users\alice\AppData\Roaming\Heinote",
            ),
            Some("heinote-xiaoyu"),
        ),
        (
            app("小鱼便签", "", r"C:\Users\alice\AppData\Roaming\xiaoyu"),
            Some("heinote-xiaoyu"),
        ),
        (
            app(
                "驱动总裁",
                "Sysceo.com",
                r"C:\Program Files (x86)\SysCeo\DrvCeo",
            ),
            Some("drvceo"),
        ),
        (
            app(
                "WiFi万能钥匙",
                "上海连尚网络科技有限公司",
                r"C:\Program Files (x86)\WiFiMasterKey",
            ),
            Some("wifimasterkey"),
        ),
        (
            app(
                "搜狗输入法",
                "北京搜狗科技发展有限公司",
                r"C:\Program Files (x86)\SogouInput\15.0",
            ),
            Some("sogou-suite"),
        ),
        (
            app(
                "搜狗浏览器",
                "北京搜狗科技发展有限公司",
                r"C:\Program Files (x86)\SogouExplorer",
            ),
            Some("sogou-suite"),
        ),
        (
            app(
                "腾讯电脑管家",
                "腾讯科技（深圳）有限公司",
                r"C:\Program Files (x86)\Tencent\QQPCMgr\18.2",
            ),
            Some("tencent-pcmanager"),
        ),
        (
            app(
                "QQ浏览器",
                "腾讯科技（深圳）有限公司",
                r"C:\Program Files (x86)\Tencent\QQBrowser",
            ),
            Some("qq-browser"),
        ),
        (
            app(
                "百度卫士",
                "北京百度网讯科技有限公司",
                r"C:\Program Files\baidu\BaiduAn",
            ),
            Some("baidu-security"),
        ),
        (
            app(
                "百度浏览器",
                "北京百度网讯科技有限公司",
                r"C:\Program Files\baidu\BaiduBrowser",
            ),
            Some("baidu-security"),
        ),
        (
            app(
                "迅雷",
                "深圳市迅雷网络技术有限公司",
                r"C:\Program Files (x86)\Thunder Network\Thunder",
            ),
            Some("xunlei"),
        ),
        (
            app(
                "迅雷影音",
                "深圳市迅雷网络技术有限公司",
                r"C:\Program Files (x86)\Thunder Network\Xmp",
            ),
            Some("xunlei"),
        ),
        (
            app(
                "瑞星杀毒",
                "北京瑞星网安技术股份有限公司",
                r"C:\Program Files (x86)\Rising\RAV",
            ),
            Some("rising-antivirus"),
        ),
    ];

    for (sample, expected) in cases {
        let got = matching_rule(&rules, &sample);
        assert_eq!(
            got, expected,
            "{}（{} / {}）应命中 {:?}",
            sample.display_name, sample.publisher, sample.install_location, expected
        );
    }
}

#[test]
fn process_and_service_targets_map_to_expected_rules() {
    let rules = load_ruleset(None).unwrap().0.rules;
    let snapshot = Snapshot {
        processes: vec![
            ProcessItem {
                pid: 101,
                image: "birdwallpaper.exe".into(),
            },
            ProcessItem {
                pid: 102,
                image: "masterwallpaper.exe".into(),
            },
            ProcessItem {
                pid: 103,
                image: "360Wallpaper.exe".into(),
            },
            ProcessItem {
                pid: 104,
                image: "FlashHelperService.exe".into(),
            },
            ProcessItem {
                pid: 105,
                image: "pdfServer.exe".into(),
            },
            ProcessItem {
                pid: 106,
                image: "kdesk64.exe".into(),
            },
            ProcessItem {
                pid: 107,
                image: "XZMainRecord.exe".into(),
            },
            ProcessItem {
                pid: 108,
                image: "PDService.exe".into(),
            },
            ProcessItem {
                pid: 109,
                image: "QQPCMgrSvc.exe".into(),
            },
            ProcessItem {
                pid: 110,
                image: "ThunderPlatform.exe".into(),
            },
            ProcessItem {
                pid: 111,
                image: "RavMonD.exe".into(),
            },
        ],
        services: vec![
            ServiceItem {
                name: "FlashHelperService".into(),
                display_name: "Flash Helper Service".into(),
                image_path: r"C:\Windows\SysWOW64\Macromed\Flash\FlashHelperService.exe".into(),
            },
            ServiceItem {
                name: "PDService".into(),
                display_name: "布丁压缩服务".into(),
                image_path: r"C:\Program Files\PuddingDesktop\PDService.exe".into(),
            },
            ServiceItem {
                name: "QQPCMgrSvc".into(),
                display_name: "Tencent PC Manager Service".into(),
                image_path: r"C:\Program Files (x86)\Tencent\QQPCMgr\QQPCMgrSvc.exe".into(),
            },
        ],
        ..Default::default()
    };

    let findings = match_snapshot(&rules, &snapshot, None);
    let by_title: HashMap<&str, &str> = findings
        .iter()
        .map(|f| (f.title.as_str(), f.rule_id.as_str()))
        .collect();

    assert_eq!(by_title.get("birdwallpaper.exe"), Some(&"birdwallpaper"));
    assert_eq!(by_title.get("masterwallpaper.exe"), Some(&"360-suite"));
    assert_eq!(by_title.get("360Wallpaper.exe"), Some(&"360-suite"));
    assert_eq!(
        by_title.get("FlashHelperService.exe"),
        Some(&"flash-center")
    );
    assert_eq!(by_title.get("pdfServer.exe"), Some(&"xundu-pdf"));
    assert_eq!(by_title.get("kdesk64.exe"), Some(&"yuanqi-desktop"));
    assert_eq!(by_title.get("XZMainRecord.exe"), Some(&"xiaozhi-desktop"));
    assert_eq!(by_title.get("PDService.exe"), Some(&"pudding-suite"));
    assert_eq!(by_title.get("QQPCMgrSvc.exe"), Some(&"tencent-pcmanager"));
    assert_eq!(by_title.get("ThunderPlatform.exe"), Some(&"xunlei"));
    assert_eq!(by_title.get("RavMonD.exe"), Some(&"rising-antivirus"));
    assert_eq!(by_title.get("FlashHelperService"), Some(&"flash-center"));
    assert_eq!(by_title.get("PDService"), Some(&"pudding-suite"));
    assert_eq!(by_title.get("QQPCMgrSvc"), Some(&"tencent-pcmanager"));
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
            "腾讯视频",
            "腾讯科技（深圳）有限公司",
            r"C:\Program Files (x86)\Tencent\QQLive",
        ),
        app(
            "QQ音乐",
            "腾讯科技（深圳）有限公司",
            r"C:\Program Files (x86)\Tencent\QQMusic",
        ),
        app(
            "腾讯会议",
            "腾讯科技（深圳）有限公司",
            r"C:\Program Files (x86)\Tencent\WeMeet",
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
        app(
            "Adobe Flash Player 32 NPAPI",
            "Adobe",
            r"C:\Windows\SysWOW64\Macromed\Flash",
        ),
        app(
            "小鱼Agent",
            "个人开发者",
            r"C:\Users\alice\AppData\Roaming\xiaoyu-mini-agent",
        ),
        app(
            "系统清理大师",
            "某系统工具公司",
            r"C:\Program Files\SystemCleanMaster",
        ),
        app("护眼宝", "某健康软件公司", r"C:\Program Files\EyeCare"),
        app(
            "文件粉碎机",
            "某工具软件公司",
            r"C:\Program Files\FileShredder",
        ),
    ];
    for sample in legit {
        assert_eq!(
            matching_rule(&rules, &sample),
            None,
            "正常软件被误伤: {} ({}) @ {}",
            sample.display_name,
            sample.publisher,
            sample.install_location
        );
    }
}

#[test]
fn rules_avoid_overbroad_or_cross_vendor_patterns() {
    let rules = load_ruleset(None).unwrap().0.rules;
    let broad_words = [
        "*清理*", "*护眼*", "*粉碎*", "*壁纸*", "*压缩*", "*PDF*", "*腾讯*", "*百度*", "*金山*",
        "*豹趣*",
    ];
    let cross_vendor_publishers = ["*腾讯*", "*百度*", "*金山*", "*豹趣*"];

    for rule in &rules {
        let matcher_patterns = [
            ("match.display_name", &rule.matcher.display_name),
            ("match.publisher", &rule.matcher.publisher),
            ("match.install_location", &rule.matcher.install_location),
            ("match.uninstall_string", &rule.matcher.uninstall_string),
        ];
        for (field, patterns) in matcher_patterns {
            for p in patterns {
                assert!(
                    !broad_words.contains(&p.as_str()),
                    "{} 的 {} 使用了过宽模式 {}",
                    rule.id,
                    field,
                    p
                );
            }
        }
        for p in &rule.matcher.publisher {
            assert!(
                !cross_vendor_publishers.contains(&p.as_str()),
                "{} 的 match.publisher 使用了跨产品厂商通配 {}",
                rule.id,
                p
            );
        }

        let cleanup_patterns = [
            ("cleanup.startup", &rule.cleanup.startup),
            ("cleanup.tasks", &rule.cleanup.tasks),
            ("cleanup.services", &rule.cleanup.services),
            ("cleanup.processes", &rule.cleanup.processes),
        ];
        for (field, patterns) in cleanup_patterns {
            for p in patterns {
                assert!(
                    !broad_words.contains(&p.as_str()),
                    "{} 的 {} 使用了过宽模式 {}",
                    rule.id,
                    field,
                    p
                );
            }
        }
    }
}

#[test]
fn embedded_rules_are_safe_by_construction() {
    let set = load_ruleset(None).unwrap().0;
    for rule in &set.rules {
        let c = &rule.cleanup;
        let has_other_targets = !c.startup.is_empty()
            || !c.tasks.is_empty()
            || !c.services.is_empty()
            || !c.processes.is_empty();
        assert!(
            !c.paths.is_empty() || has_other_targets,
            "{} 应定义残留路径或其它清理目标",
            rule.id
        );
        for p in &c.paths {
            // 只允许在最后一段使用通配符，且不得以 * 开头（防止把整个目录端掉）
            let last = p.rsplit('\\').next().unwrap();
            assert!(
                !last.starts_with('*') && !last.starts_with('?'),
                "{rule_id}: {p}",
                rule_id = rule.id
            );
            let lower = p.to_ascii_lowercase();
            assert!(
                !lower.contains("syswow64")
                    && !lower.contains("system32")
                    && !lower.contains("macromed"),
                "{} 的路径清理不得指向受保护的系统/Flash 目录: {}",
                rule.id,
                p
            );
        }
    }

    let flash = set.rules.iter().find(|r| r.id == "flash-center").unwrap();
    assert!(
        flash.cleanup.paths.is_empty(),
        "flash-center 不得通过路径清理系统目录"
    );
    assert!(
        !flash.cleanup.services.is_empty() && !flash.cleanup.processes.is_empty(),
        "flash-center 应通过服务/进程/启动项/计划任务处理"
    );
}
