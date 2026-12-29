//! 核心数据模型：规则、扫描结果、清理动作与报告。

use serde::{Deserialize, Serialize};

pub const TOOL_NAME: &str = "WinSweeper";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------------------
// 规则
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::High => "高",
            Severity::Medium => "中",
            Severity::Low => "低",
        }
    }

    pub fn order(self) -> u8 {
        match self {
            Severity::High => 0,
            Severity::Medium => 1,
            Severity::Low => 2,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Adware,
    Bundleware,
    Hijacker,
    Pup,
    UnwantedSecurity,
    Other,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::Adware => "广告软件",
            Category::Bundleware => "捆绑软件",
            Category::Hijacker => "劫持类",
            Category::Pup => "潜在不受欢迎程序",
            Category::UnwantedSecurity => "不想要的安全软件",
            Category::Other => "其他",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RuleSet {
    pub schema_version: u32,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Rule {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub vendor: String,
    pub category: Category,
    pub severity: Severity,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caution: Option<String>,
    #[serde(rename = "match")]
    pub matcher: RuleMatch,
    #[serde(default)]
    pub cleanup: RuleCleanup,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct RuleMatch {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub display_name: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub publisher: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub install_location: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uninstall_string: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct RuleCleanup {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub startup: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tasks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registry_keys: Vec<String>,
}

// ---------------------------------------------------------------------------
// 系统快照（跨平台结构，Windows 上由收集器填充）
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct InstalledApp {
    /// 规范化注册表路径，例如 `HKLM\SOFTWARE\...\Uninstall\2345Pic`
    pub key_path: String,
    pub display_name: String,
    pub publisher: String,
    pub install_location: String,
    pub uninstall_string: String,
    pub quiet_uninstall_string: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupLocation {
    Registry,
    StartupFolder,
}

#[derive(Clone, Debug)]
pub struct StartupItem {
    pub location: StartupLocation,
    /// 注册表启动项所在的键路径（注册表启动项使用）
    pub key_path: String,
    /// 启动项名称（注册表值名或文件名）
    pub value_name: String,
    pub name: String,
    pub command: String,
    /// 启动文件夹中的文件路径（仅 StartupFolder）
    pub file_path: Option<String>,
}

#[derive(Clone, Debug)]
pub struct TaskItem {
    pub name: String,
    pub command: String,
}

#[derive(Clone, Debug)]
pub struct ServiceItem {
    pub name: String,
    pub display_name: String,
    pub image_path: String,
}

#[derive(Clone, Debug)]
pub struct ProcessItem {
    pub pid: u32,
    pub image: String,
}

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub apps: Vec<InstalledApp>,
    pub startups: Vec<StartupItem>,
    pub tasks: Vec<TaskItem>,
    pub services: Vec<ServiceItem>,
    pub processes: Vec<ProcessItem>,
}

// ---------------------------------------------------------------------------
// 命中项
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Target {
    App {
        key_path: String,
        display_name: String,
        publisher: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uninstall_string: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quiet_uninstall_string: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        install_location: Option<String>,
    },
    StartupRegistry {
        key_path: String,
        value_name: String,
        command: String,
    },
    StartupFile {
        path: String,
    },
    Task {
        name: String,
        command: String,
    },
    Service {
        name: String,
        display_name: String,
        image_path: String,
    },
    Process {
        pid: u32,
        image: String,
    },
    Path {
        path: String,
    },
    RegistryKey {
        key: String,
    },
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    InstalledApp,
    Startup,
    Task,
    Service,
    Process,
    Path,
    RegistryKey,
}

impl FindingKind {
    pub fn label(self) -> &'static str {
        match self {
            FindingKind::InstalledApp => "已安装程序",
            FindingKind::Startup => "启动项",
            FindingKind::Task => "计划任务",
            FindingKind::Service => "系统服务",
            FindingKind::Process => "运行中进程",
            FindingKind::Path => "残留文件",
            FindingKind::RegistryKey => "注册表项",
        }
    }

    /// 清理顺序（防复活优先）：
    /// 结束进程树 → 停止并删除服务 → 删除计划任务 → 删除启动项
    /// → 运行官方卸载器 → 删除残留注册表键/卸载信息项 → 删除残留目录与文件。
    pub fn cleanup_order(self) -> u8 {
        match self {
            FindingKind::Process => 0,
            FindingKind::Service => 1,
            FindingKind::Task => 2,
            FindingKind::Startup => 3,
            FindingKind::InstalledApp => 4,
            FindingKind::RegistryKey => 5,
            FindingKind::Path => 6,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Finding {
    pub rule_id: String,
    pub rule_name: String,
    pub category: Category,
    pub severity: Severity,
    pub kind: FindingKind,
    /// 面向用户的标题（程序名、启动项名、路径等）
    pub title: String,
    /// 简短说明（发布者、命令行、PID 等）
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caution: Option<String>,
    pub target: Target,
}

pub fn shorten(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

impl Finding {
    /// 人类可读的目标名称（用于一行式报告与清理计划）。
    pub fn target_label(&self) -> String {
        match &self.target {
            Target::App { display_name, .. } => display_name.clone(),
            Target::StartupRegistry {
                key_path,
                value_name,
                ..
            } => format!("{value_name}（{key_path}）"),
            Target::StartupFile { path } => path.clone(),
            Target::Task { name, .. } => name.clone(),
            Target::Service {
                name, image_path, ..
            } => format!("{name}（{}）", shorten(image_path, 80)),
            Target::Process { pid, image } => format!("{image}（PID {pid}）"),
            Target::Path { path } => path.clone(),
            Target::RegistryKey { key } => key.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// 报告
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ScanReport {
    pub tool: String,
    pub version: String,
    pub generated_at: String,
    pub platform: String,
    pub elevated: bool,
    pub rules_source: String,
    pub rule_count: usize,
    pub matched_rules: usize,
    pub findings: Vec<Finding>,
    /// 之前清理失败、已登记为重启后删除或下次扫描补删的路径。
    #[serde(default)]
    pub pending_reboot: Vec<PendingEntry>,
    pub warnings: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    Done,
    WouldDo,
    Skipped,
    Failed,
}

impl ActionStatus {
    pub fn label(self) -> &'static str {
        match self {
            ActionStatus::Done => "完成",
            ActionStatus::WouldDo => "计划",
            ActionStatus::Skipped => "跳过",
            ActionStatus::Failed => "失败",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ActionResult {
    pub rule_id: String,
    /// 动作描述（例如「运行卸载程序」「删除计划任务」）
    pub action: String,
    /// 动作目标
    pub target: String,
    pub status: ActionStatus,
    pub message: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Summary {
    pub done: usize,
    pub would_do: usize,
    pub skipped: usize,
    pub failed: usize,
}

impl Summary {
    pub fn from_actions(actions: &[ActionResult]) -> Self {
        let mut s = Summary::default();
        for a in actions {
            match a.status {
                ActionStatus::Done => s.done += 1,
                ActionStatus::WouldDo => s.would_do += 1,
                ActionStatus::Skipped => s.skipped += 1,
                ActionStatus::Failed => s.failed += 1,
            }
        }
        s
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RestorePointResult {
    pub attempted: bool,
    pub ok: bool,
    pub message: String,
}

/// 重启后删除 / 下次扫描补删的登记项。
/// Windows 上文件会同时写入 PendingFileRenameOperations，并持久化到
/// `%ProgramData%\WinSweeper\pending-cleanup.json` 供下次扫描补删。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PendingEntry {
    /// 待删除的完整 Windows 路径
    pub path: String,
    /// 触发清理的规则 ID（用于下次扫描恢复展示）
    pub rule_id: String,
    /// 登记时间（UTC 字符串）
    pub recorded_at: String,
    /// 登记原因（例如被占用、删除失败）
    pub reason: String,
    /// 是否已写入 PendingFileRenameOperations（仅文件可登记；目录走下次扫描补删）
    #[serde(default)]
    pub reboot_delete_registered: bool,
}

/// 只读校验报告：`clean --verify` 或 `clean --apply` 结束后的自动复扫。
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct VerifyReport {
    pub tool: String,
    pub version: String,
    pub generated_at: String,
    pub platform: String,
    pub elevated: bool,
    pub rules_source: String,
    pub rule_count: usize,
    pub remaining_findings: Vec<Finding>,
    pub remaining_count: usize,
    pub pending_reboot: Vec<PendingEntry>,
    /// 无残留且无待重启/补删项时为 true
    pub clean: bool,
    pub warnings: Vec<String>,
    pub report_path: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CleanReport {
    pub tool: String,
    pub version: String,
    pub generated_at: String,
    pub dry_run: bool,
    pub elevated: bool,
    pub selected_rules: Vec<String>,
    pub restore_point: Option<RestorePointResult>,
    pub backup_dir: Option<String>,
    pub actions: Vec<ActionResult>,
    pub summary: Summary,
    /// 本次执行中登记的重启后删除 / 下次扫描补删项
    #[serde(default)]
    pub pending_reboot: Vec<PendingEntry>,
    /// `--apply` 结束后的自动复扫结果；演练模式为 None
    #[serde(default)]
    pub post_clean_rescan: Option<VerifyReport>,
    pub warnings: Vec<String>,
    pub report_path: Option<String>,
}
