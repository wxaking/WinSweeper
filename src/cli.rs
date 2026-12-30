//! 命令行参数定义（clap）。

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "winsweeper",
    version,
    about = "WinSweeper — Windows 10/11 流氓软件、捆绑软件与广告组件清理工具",
    long_about = "WinSweeper 按明确的签名规则查找并清理 Windows 10/11 上的流氓软件、捆绑软件与广告组件。\nWindows 发布包含 winsweeper.exe（GUI 子系统，无参数打开图形界面，不创建控制台窗口）与 winsweeper-cli.exe（控制台子系统，适合脚本/批处理）；winsweeper.exe 带参数也会附加父控制台执行同一命令行逻辑。\nWindows 上无参数启动会打开图形界面（默认模式）：先只读扫描并列出全部检测到的软件，再严格按勾选执行清理。\n命令行子命令保持可用：scan 仍只读；clean 默认演练，加 --apply 才真正执行清理。",
    after_help = "示例:\n  winsweeper.exe                  打开图形界面（Windows；先扫描，再按勾选清理，无控制台黑框）\n  winsweeper.exe ui               显式打开图形界面\n  winsweeper-cli.exe scan         只读扫描，列出命中项\n  winsweeper-cli.exe clean        查看清理计划（演练，不改动系统）\n  winsweeper-cli.exe clean --apply 执行清理（自动请求管理员权限，会创建还原点）\n  winsweeper-cli.exe clean --verify 只读校验是否仍有残留 / 待重启补删项\n  winsweeper-cli.exe list-rules   查看内置规则库\n  winsweeper.exe scan             旧命令仍兼容（附加父控制台执行）"
)]
pub struct Cli {
    /// 使用外部 TOML 规则文件（替换内置规则库）
    #[arg(long, global = true, value_name = "FILE")]
    pub rules: Option<PathBuf>,

    /// 跳过指定规则 ID（可重复），例如 --exclude 360-suite
    #[arg(long, global = true, value_name = "RULE_ID")]
    pub exclude: Vec<String>,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// 打开图形界面（Windows 默认模式；先只读扫描，再按勾选清理）
    Ui,
    /// 只读扫描并列出命中项（默认命令）
    Scan {
        /// 输出 JSON 而不是文本
        #[arg(long)]
        json: bool,
        /// 同时把 JSON 报告写入文件
        #[arg(long, short, value_name = "FILE")]
        report: Option<PathBuf>,
    },
    /// 清理命中项；默认只演练，加 --apply 才真正执行
    Clean {
        /// 真正执行清理（不加时仅演练，不改动系统）
        #[arg(long, conflicts_with = "verify")]
        apply: bool,
        /// 只读校验：重新扫描并检查是否仍有残留 / 待重启补删项（有残留时退出码 4）
        #[arg(long, conflicts_with = "apply")]
        verify: bool,
        /// 跳过确认提示（适合脚本）
        #[arg(long, short = 'y')]
        yes: bool,
        /// 不创建系统还原点
        #[arg(long)]
        no_restore_point: bool,
        /// 还原点创建失败时中止清理
        #[arg(long)]
        require_restore_point: bool,
        /// 不备份注册表与启动项（不推荐）
        #[arg(long)]
        no_backup: bool,
        /// 不自动请求管理员权限（UAC 提权）
        #[arg(long)]
        no_elevate: bool,
        /// 只清理指定规则 ID（可重复）
        #[arg(long = "only", value_name = "RULE_ID")]
        only: Vec<String>,
        /// 把 JSON 报告写入文件
        #[arg(long, short, value_name = "FILE")]
        report: Option<PathBuf>,
        /// 单个卸载程序的最长等待秒数
        #[arg(long, value_name = "SECS", default_value_t = 180)]
        timeout: u64,
    },
    /// 列出当前规则库
    ListRules {
        /// 输出 JSON 而不是文本
        #[arg(long)]
        json: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_default_and_clean_flags() {
        let cli = Cli::parse_from(["winsweeper"]);
        assert!(cli.command.is_none());

        let cli = Cli::parse_from([
            "winsweeper",
            "--exclude",
            "360-suite",
            "clean",
            "--apply",
            "--yes",
            "--only",
            "2345-suite",
            "--timeout",
            "60",
        ]);
        assert_eq!(cli.exclude, vec!["360-suite"]);
        match cli.command.unwrap() {
            Command::Clean {
                apply,
                verify,
                yes,
                only,
                timeout,
                ..
            } => {
                assert!(apply);
                assert!(!verify);
                assert!(yes);
                assert_eq!(only, vec!["2345-suite"]);
                assert_eq!(timeout, 60);
            }
            _ => panic!("expected clean"),
        }
        let cli = Cli::parse_from(["winsweeper", "clean", "--verify", "--report", "v.json"]);
        match cli.command.unwrap() {
            Command::Clean {
                apply,
                verify,
                report,
                ..
            } => {
                assert!(verify);
                assert!(!apply);
                assert_eq!(report.unwrap().to_string_lossy(), "v.json");
            }
            _ => panic!("expected clean --verify"),
        }
        assert!(Cli::try_parse_from(["winsweeper", "clean", "--apply", "--verify"]).is_err());

        let cli = Cli::parse_from(["winsweeper", "ui"]);
        assert!(matches!(cli.command, Some(Command::Ui)));
    }
}
