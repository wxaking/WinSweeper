//! 执行清理动作。每个动作独立返回结果；单项失败不会中断整体流程。
//!
//! 防复活顺序由 FindingKind::cleanup_order 决定：
//! 进程树 → 服务（禁用 + 清除失败恢复 + 停止 + 删除）→ 计划任务 → 启动项
//! → 官方卸载器 → 残留注册表/卸载信息项 → 残留目录与文件（失败登记重启删除）。

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::model::{
    shorten, ActionResult, ActionStatus, Finding, FindingKind, PendingEntry, Target,
};
use crate::pending::record_pending_failures;
use crate::plan::{describe_action, parse_service_pid, plan_uninstall, UninstallPlan};
use crate::safety::{is_protected_win_path, is_whitelisted, registry_key_is_protected};
use crate::windows::fsutil::{
    is_direct_child_of_startup, remove_path_collect, sanitize_file_name, RemoveFailure,
};
use crate::windows::registry;
use crate::windows::system::{self, WaitOutcome};

pub struct ExecCtx {
    pub backup_dir: Option<PathBuf>,
    /// 已导出备份的注册表键（避免同一键重复导出）
    pub exported: HashSet<String>,
    pub timeout_secs: u64,
    pub elevated: bool,
    /// 本次执行登记的重启后删除 / 下次扫描补删项
    pub pending: Vec<PendingEntry>,
    /// 执行过程中的警告（例如无法写入 PendingFileRenameOperations）
    pub warnings: Vec<String>,
}

fn outcome(finding: &Finding, status: ActionStatus, message: impl Into<String>) -> ActionResult {
    ActionResult {
        rule_id: finding.rule_id.clone(),
        action: describe_action(finding).to_string(),
        target: finding.target_label(),
        status,
        message: message.into(),
    }
}

/// 用 reg export 备份一个注册表键到 `<backup_dir>\registry\`。
fn backup_registry_key(ctx: &mut ExecCtx, key: &str) -> Result<Option<String>, String> {
    let Some(root) = ctx.backup_dir.clone() else {
        return Ok(None);
    };
    if ctx.exported.contains(key) {
        return Ok(None);
    }
    let dir = root.join("registry");
    fs::create_dir_all(&dir).map_err(|e| format!("无法创建注册表备份目录: {e}"))?;
    let index = ctx.exported.len() + 1;
    let file = dir.join(format!("{:03}-{}.reg", index, sanitize_file_name(key)));
    let file_str = file.to_string_lossy().to_string();
    let out = system::run_helper("reg.exe", &["export", key, &file_str, "/y"])
        .map_err(|e| format!("无法运行 reg export: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "reg export 失败（退出码 {:?}）: {}",
            out.status.code(),
            system::output_text(&out)
        ));
    }
    ctx.exported.insert(key.to_string());
    Ok(Some(file_str))
}

fn missing_text(text: &str) -> bool {
    let t = text.to_lowercase();
    [
        "unable to find",
        "cannot find",
        "does not exist",
        "not found",
        "not installed",
        "找不到",
        "不存在",
        "没有找到",
        "未安装",
        "错误: 系统找不到",
    ]
    .iter()
    .any(|k| t.contains(k))
}

fn run_reg_delete(key: &str) -> Result<bool, String> {
    let out = system::run_helper("reg.exe", &["delete", key, "/f"])
        .map_err(|e| format!("无法运行 reg.exe: {e}"))?;
    if out.status.success() {
        return Ok(true);
    }
    if missing_text(&system::output_text(&out)) {
        Ok(false)
    } else {
        Err(format!(
            "reg delete 失败（退出码 {:?}）: {}",
            out.status.code(),
            system::output_text(&out)
        ))
    }
}

/// 卸载器报告成功后，若卸载信息项仍在，直接删除该残留项（已提前 reg export 备份）。
fn finish_uninstall(finding: &Finding, key_path: &str, base: &str) -> ActionResult {
    let mut message = base.to_string();
    if registry::key_present(key_path) {
        match run_reg_delete(key_path) {
            Ok(true) => message.push_str("；已删除残留的卸载信息项"),
            Ok(false) => message.push_str("；卸载信息项已移除"),
            Err(e) => message.push_str(&format!("；卸载信息项清除失败: {e}")),
        }
    } else {
        message.push_str("；卸载信息项已移除");
    }
    outcome(finding, ActionStatus::Done, message)
}

fn exec_app(
    finding: &Finding,
    ctx: &mut ExecCtx,
    key_path: &str,
    uninstall: Option<&str>,
    quiet: Option<&str>,
) -> ActionResult {
    if !registry::key_present(key_path) {
        return outcome(
            finding,
            ActionStatus::Skipped,
            "卸载注册表项已不存在（可能已被卸载）",
        );
    }
    if let Err(e) = backup_registry_key(ctx, key_path) {
        return outcome(
            finding,
            ActionStatus::Failed,
            format!("清理前备份注册表失败，未执行卸载: {e}"),
        );
    }
    match plan_uninstall(quiet, uninstall) {
        UninstallPlan::OrphanEntry => {
            if !registry::key_present(key_path) {
                return outcome(finding, ActionStatus::Skipped, "卸载注册表项已不存在");
            }
            match run_reg_delete(key_path) {
                Ok(true) => outcome(
                    finding,
                    ActionStatus::Done,
                    "已删除孤立的卸载注册表项（没有可用卸载程序）",
                ),
                Ok(false) => outcome(finding, ActionStatus::Skipped, "卸载注册表项已不存在"),
                Err(e) => outcome(finding, ActionStatus::Failed, e),
            }
        }
        UninstallPlan::Msi(code) => {
            let wait = system::run_program_with_timeout(
                "msiexec.exe",
                &["/x", &code, "/qn", "/norestart"],
                ctx.timeout_secs,
            );
            match wait {
                WaitOutcome::Exited(Some(0)) => finish_uninstall(finding, key_path, "MSI 卸载完成"),
                WaitOutcome::Exited(Some(3010)) => {
                    finish_uninstall(finding, key_path, "MSI 卸载完成，需要重启系统")
                }
                WaitOutcome::Exited(Some(1641)) => {
                    finish_uninstall(finding, key_path, "MSI 卸载完成，已请求重启系统")
                }
                WaitOutcome::Exited(Some(1605)) => {
                    outcome(finding, ActionStatus::Skipped, "MSI 产品已不存在（1605）")
                }
                WaitOutcome::Exited(Some(1618)) => outcome(
                    finding,
                    ActionStatus::Failed,
                    "另一个安装程序正在运行（1618），请稍后重试",
                ),
                WaitOutcome::Exited(Some(code)) => outcome(
                    finding,
                    ActionStatus::Failed,
                    format!("msiexec 退出码 {code}"),
                ),
                WaitOutcome::Exited(None) => outcome(
                    finding,
                    ActionStatus::Failed,
                    "msiexec 异常退出（无退出码）",
                ),
                WaitOutcome::TimedOut => outcome(
                    finding,
                    ActionStatus::Failed,
                    format!("MSI 卸载超时（{} 秒），已终止 msiexec", ctx.timeout_secs),
                ),
                WaitOutcome::SpawnFailed(e) => outcome(
                    finding,
                    ActionStatus::Failed,
                    format!("无法启动 msiexec: {e}"),
                ),
            }
        }
        UninstallPlan::Command(cmd) => {
            let wait = system::run_cmd_with_timeout(&cmd, ctx.timeout_secs);
            match wait {
                WaitOutcome::Exited(Some(0)) => {
                    finish_uninstall(finding, key_path, "卸载程序已结束（退出码 0）")
                }
                WaitOutcome::Exited(Some(3010)) => finish_uninstall(
                    finding,
                    key_path,
                    "卸载程序已结束，需要重启系统",
                ),
                WaitOutcome::Exited(Some(1641)) => finish_uninstall(
                    finding,
                    key_path,
                    "卸载程序已结束，已请求重启系统",
                ),
                WaitOutcome::Exited(Some(code)) => outcome(
                    finding,
                    ActionStatus::Failed,
                    format!("卸载程序退出码 {code}（可能被取消，或卸载项仍有残留）"),
                ),
                WaitOutcome::Exited(None) => outcome(
                    finding,
                    ActionStatus::Failed,
                    "卸载程序异常退出（无退出码）",
                ),
                WaitOutcome::TimedOut => outcome(
                    finding,
                    ActionStatus::Failed,
                    format!(
                        "卸载程序超时（{} 秒），已结束进程；若它弹出了卸载向导，请手动完成卸载后重新扫描",
                        ctx.timeout_secs
                    ),
                ),
                WaitOutcome::SpawnFailed(e) => {
                    outcome(finding, ActionStatus::Failed, format!("无法启动卸载程序: {e}"))
                }
            }
        }
    }
}

fn exec_task(finding: &Finding, name: &str) -> ActionResult {
    if is_whitelisted(FindingKind::Task, name) {
        return outcome(
            finding,
            ActionStatus::Skipped,
            "命中系统关键任务白名单，已跳过",
        );
    }
    match system::run_helper("schtasks.exe", &["/delete", "/tn", name, "/f"]) {
        Ok(o) if o.status.success() => outcome(finding, ActionStatus::Done, "已删除计划任务"),
        Ok(o) => {
            let text = system::output_text(&o);
            if missing_text(&text) {
                outcome(finding, ActionStatus::Skipped, "计划任务已不存在")
            } else {
                outcome(
                    finding,
                    ActionStatus::Failed,
                    format!("schtasks 删除失败（退出码 {:?}）: {text}", o.status.code()),
                )
            }
        }
        Err(e) => outcome(
            finding,
            ActionStatus::Failed,
            format!("无法运行 schtasks: {e}"),
        ),
    }
}

fn image_basename(image_path: &str) -> Option<String> {
    let trimmed = image_path.trim();
    let token = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else {
        trimmed.split_whitespace().next().unwrap_or("")
    };
    token
        .rsplit(['\\', '/'])
        .next()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

fn service_is_stopped(name: &str) -> bool {
    match system::run_helper("sc.exe", &["query", name]) {
        Ok(o) => {
            let text = system::output_text(&o);
            let lower = text.to_lowercase();
            missing_text(&text)
                || lower.contains("1060")
                || lower.contains("stopped")
                || text.contains("已停止")
        }
        Err(_) => false,
    }
}

fn wait_service_stopped(name: &str) -> bool {
    for _ in 0..20 {
        if service_is_stopped(name) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    false
}

/// 停服务失败时，根据 sc queryex 的 PID 或其映像名结束服务进程树（白名单仍然生效）。
fn kill_service_processes(name: &str, image_path: &str) -> usize {
    let mut killed = 0usize;
    let mut dummy = Vec::new();
    if let Ok(o) = system::run_helper("sc.exe", &["queryex", name]) {
        if let Some(pid) = parse_service_pid(&system::output_text(&o)) {
            if pid != std::process::id() {
                if let Ok((n, _)) = system::kill_process_tree(pid, &|image| {
                    is_whitelisted(FindingKind::Process, image)
                }) {
                    killed += n;
                }
            }
        }
    }
    if let Some(base) = image_basename(image_path) {
        if !is_whitelisted(FindingKind::Process, &base) {
            for proc in system::list_processes(&mut dummy) {
                if proc.pid == std::process::id()
                    || is_whitelisted(FindingKind::Process, &proc.image)
                    || !proc.image.eq_ignore_ascii_case(&base)
                {
                    continue;
                }
                if let Ok((n, _)) = system::kill_process_tree(proc.pid, &|image| {
                    is_whitelisted(FindingKind::Process, image)
                }) {
                    killed += n;
                }
            }
        }
    }
    killed
}

fn exec_service(finding: &Finding, name: &str, image_path: &str) -> ActionResult {
    if is_whitelisted(FindingKind::Service, name) {
        return outcome(
            finding,
            ActionStatus::Skipped,
            "命中系统关键服务白名单，已跳过",
        );
    }
    let mut notes: Vec<String> = Vec::new();
    // 1) 先禁用并清除“失败后自动重启/运行程序”的恢复动作，避免删除过程中被拉起。
    match system::run_helper("sc.exe", &["config", name, "start=", "disabled"]) {
        Ok(o) if o.status.success() => notes.push("已禁用服务".to_string()),
        Ok(o) => {
            let text = system::output_text(&o);
            if missing_text(&text) || text.contains("1060") || text.contains("指定的服务") {
                return outcome(finding, ActionStatus::Skipped, "服务已不存在");
            }
            notes.push(format!("禁用服务返回: {}", shorten(&text, 80)));
        }
        Err(e) => notes.push(format!("无法运行 sc config: {e}")),
    }
    if let Ok(o) = system::run_helper("sc.exe", &["failure", name, "reset=", "0", "actions=", ""]) {
        if o.status.success() {
            notes.push("已清除失败重启恢复动作".to_string());
        }
    }

    // 2) 停止服务；超时则按 PID/映像结束进程树后重试。
    let _ = system::run_helper("sc.exe", &["stop", name]);
    let mut stopped = wait_service_stopped(name);
    if !stopped {
        let killed = kill_service_processes(name, image_path);
        if killed > 0 {
            let _ = system::run_helper("sc.exe", &["stop", name]);
            stopped = wait_service_stopped(name);
        }
        if !stopped {
            notes.push("服务未在超时内停止".to_string());
        }
    }

    // 3) 删除服务（驱动服务同样适用）。
    match system::run_helper("sc.exe", &["delete", name]) {
        Ok(o) if o.status.success() => {
            let text = system::output_text(&o);
            let lower = text.to_lowercase();
            let marked = lower.contains("marked for deletion") || text.contains("标记为删除");
            let mut message = notes.join("，");
            if marked {
                message.push_str("；服务已标记为删除，重启系统后移除");
            } else if stopped {
                message.push_str("；已停止并删除服务");
            } else {
                message.push_str("；已提交删除服务");
            }
            outcome(finding, ActionStatus::Done, message)
        }
        Ok(o) => {
            let text = system::output_text(&o);
            let lower = text.to_lowercase();
            if missing_text(&text) || lower.contains("1060") {
                outcome(finding, ActionStatus::Skipped, "服务已不存在")
            } else if lower.contains("marked for deletion") || text.contains("标记为删除") {
                outcome(
                    finding,
                    ActionStatus::Done,
                    "服务已禁用并标记为删除，重启系统后移除",
                )
            } else {
                outcome(
                    finding,
                    ActionStatus::Failed,
                    format!(
                        "已禁用服务但 sc delete 失败（退出码 {:?}）: {text}",
                        o.status.code()
                    ),
                )
            }
        }
        Err(e) => outcome(
            finding,
            ActionStatus::Failed,
            format!("无法运行 sc.exe: {e}"),
        ),
    }
}

fn exec_startup_registry(
    finding: &Finding,
    ctx: &mut ExecCtx,
    key_path: &str,
    value_name: &str,
) -> ActionResult {
    if !registry::key_present(key_path) {
        return outcome(finding, ActionStatus::Skipped, "启动项已不存在");
    }
    if let Err(e) = backup_registry_key(ctx, key_path) {
        return outcome(
            finding,
            ActionStatus::Failed,
            format!("清理前备份注册表失败，未删除启动项: {e}"),
        );
    }
    match registry::delete_value(key_path, value_name) {
        Ok(()) => outcome(finding, ActionStatus::Done, "已删除注册表启动项值"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            outcome(finding, ActionStatus::Skipped, "启动项已不存在")
        }
        Err(e) => outcome(
            finding,
            ActionStatus::Failed,
            format!("删除注册表值失败: {e}"),
        ),
    }
}

/// 记录删除失败项到重启删除登记与持久化补删清单，返回 (登记条目数, 已登记重启删除数)。
fn register_failed_paths(
    ctx: &mut ExecCtx,
    finding: &Finding,
    failures: &[RemoveFailure],
) -> (usize, usize) {
    let mut paths: Vec<PathBuf> = Vec::new();
    for f in failures {
        if !paths.iter().any(|p| p == &f.path) {
            paths.push(f.path.clone());
        }
    }
    let reason = failures
        .first()
        .map(|f| shorten(&f.error, 120))
        .unwrap_or_else(|| "删除失败".to_string());
    let (entries, warnings) = record_pending_failures(&finding.rule_id, &paths, &reason);
    let reboot = entries
        .iter()
        .filter(|e| e.reboot_delete_registered)
        .count();
    let count = entries.len();
    ctx.pending.extend(entries);
    ctx.warnings.extend(warnings);
    (count, reboot)
}

fn exec_startup_file(finding: &Finding, ctx: &mut ExecCtx, path_str: &str) -> ActionResult {
    let path = Path::new(path_str);
    if !is_direct_child_of_startup(path) {
        return outcome(
            finding,
            ActionStatus::Failed,
            "拒绝删除：文件不在“启动”文件夹中",
        );
    }
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return outcome(finding, ActionStatus::Skipped, "启动项文件已不存在");
        }
        Err(e) => {
            return outcome(
                finding,
                ActionStatus::Failed,
                format!("无法读取启动项文件: {e}"),
            );
        }
        Ok(meta) if meta.is_dir() => {
            return outcome(
                finding,
                ActionStatus::Failed,
                "拒绝删除：目标是目录而不是启动项文件",
            );
        }
        Ok(_) => {}
    }
    let mut backed_up = false;
    if let Some(root) = &ctx.backup_dir {
        let dir = root.join("startup");
        if let Err(e) = fs::create_dir_all(&dir) {
            return outcome(
                finding,
                ActionStatus::Failed,
                format!("无法创建启动项备份目录，未删除: {e}"),
            );
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "startup-item".to_string());
        let dest = dir.join(sanitize_file_name(&name));
        if let Err(e) = fs::copy(path, &dest) {
            return outcome(
                finding,
                ActionStatus::Failed,
                format!("备份启动项文件失败，未删除: {e}"),
            );
        }
        backed_up = true;
    }
    let result = remove_path_collect(path);
    if !result.existed {
        return outcome(finding, ActionStatus::Skipped, "启动项文件已不存在");
    }
    if result.failures.is_empty() {
        return outcome(
            finding,
            ActionStatus::Done,
            if backed_up {
                "已删除启动文件夹项目（原文件已备份）"
            } else {
                "已删除启动文件夹项目"
            },
        );
    }
    let (count, reboot) = register_failed_paths(ctx, finding, &result.failures);
    outcome(
        finding,
        ActionStatus::Failed,
        format!(
            "启动项文件删除失败: {}（已登记 {} 项待补删，其中 {} 项登记重启后删除）",
            shorten(&result.failures[0].error, 100),
            count,
            reboot
        ),
    )
}

/// 执行单个命中项对应的清理动作。
pub fn execute(finding: &Finding, ctx: &mut ExecCtx) -> ActionResult {
    match &finding.target {
        Target::Process { pid, image } => {
            if is_whitelisted(FindingKind::Process, image) {
                return outcome(
                    finding,
                    ActionStatus::Skipped,
                    "命中系统关键进程白名单，已跳过",
                );
            }
            if *pid == std::process::id() {
                return outcome(finding, ActionStatus::Skipped, "跳过当前程序自身");
            }
            match system::kill_process_tree(*pid, &|img| is_whitelisted(FindingKind::Process, img))
            {
                Ok((killed, skipped)) => {
                    let extra = if skipped > 0 {
                        format!("，因白名单跳过 {skipped} 个受保护进程")
                    } else {
                        String::new()
                    };
                    outcome(
                        finding,
                        ActionStatus::Done,
                        format!("已结束进程树 {image}（PID {pid}，共结束 {killed} 个进程{extra}）"),
                    )
                }
                Err(e) => outcome(finding, ActionStatus::Failed, e),
            }
        }
        Target::App {
            key_path,
            uninstall_string,
            quiet_uninstall_string,
            ..
        } => exec_app(
            finding,
            ctx,
            key_path,
            uninstall_string.as_deref(),
            quiet_uninstall_string.as_deref(),
        ),
        Target::Task { name, .. } => exec_task(finding, name),
        Target::Service {
            name, image_path, ..
        } => exec_service(finding, name, image_path),
        Target::StartupRegistry {
            key_path,
            value_name,
            ..
        } => exec_startup_registry(finding, ctx, key_path, value_name),
        Target::StartupFile { path } => exec_startup_file(finding, ctx, path),
        Target::RegistryKey { key } => {
            if registry_key_is_protected(key) {
                return outcome(finding, ActionStatus::Skipped, "拒绝删除：受保护的注册表键");
            }
            if !registry::key_present(key) {
                return outcome(finding, ActionStatus::Skipped, "注册表键已不存在");
            }
            if let Err(e) = backup_registry_key(ctx, key) {
                return outcome(
                    finding,
                    ActionStatus::Failed,
                    format!("清理前备份注册表失败，未删除: {e}"),
                );
            }
            match run_reg_delete(key) {
                Ok(true) => outcome(finding, ActionStatus::Done, "已删除注册表键（已备份）"),
                Ok(false) => outcome(finding, ActionStatus::Skipped, "注册表键已不存在"),
                Err(e) => outcome(finding, ActionStatus::Failed, e),
            }
        }
        Target::Path { path } => {
            if is_protected_win_path(path, &|name| std::env::var(name).ok()) {
                return outcome(
                    finding,
                    ActionStatus::Skipped,
                    "拒绝删除：受保护路径（系统组件或用户资料目录）",
                );
            }
            let p = Path::new(path);
            let result = remove_path_collect(p);
            if !result.existed {
                return outcome(finding, ActionStatus::Skipped, "路径已不存在");
            }
            if result.failures.is_empty() {
                return outcome(finding, ActionStatus::Done, "已删除残留目录/文件");
            }
            let (count, reboot) = register_failed_paths(ctx, finding, &result.failures);
            let sample = &result.failures[0];
            outcome(
                finding,
                ActionStatus::Failed,
                format!(
                    "删除失败（{} 项，例如 {}: {}）；已记录并登记 {} 项待补删，其中 {} 项已登记重启后删除",
                    result.failures.len(),
                    shorten(&sample.path.to_string_lossy(), 100),
                    shorten(&sample.error, 90),
                    count,
                    reboot
                ),
            )
        }
    }
}

/// 清理指向本次已清理规则目录的 Shell 扩展/右键菜单注册项。
/// 仅删除标准 Shell 扩展处理器子键，先备份后删除，不触碰系统关键分支。
pub fn cleanup_shell_extensions(
    roots: &[(String, String)],
    ctx: &mut ExecCtx,
) -> Vec<ActionResult> {
    let candidates = crate::windows::shell_ext::find_shell_extensions(roots);
    let mut out = Vec::new();
    for c in candidates {
        let action = "清理 Shell 扩展/右键菜单".to_string();
        if let Err(e) = backup_registry_key(ctx, &c.key_path) {
            out.push(ActionResult {
                rule_id: c.rule_id.clone(),
                action,
                target: c.key_path.clone(),
                status: ActionStatus::Failed,
                message: format!("清理前备份注册表失败，未删除 Shell 扩展 {}: {e}", c.handler),
            });
            continue;
        }
        match run_reg_delete(&c.key_path) {
            Ok(true) => out.push(ActionResult {
                rule_id: c.rule_id.clone(),
                action,
                target: c.key_path.clone(),
                status: ActionStatus::Done,
                message: format!(
                    "已删除指向已清理目录的 Shell 扩展/右键菜单（处理器 {}；服务器: {}）",
                    c.handler,
                    shorten(&c.server_path, 120)
                ),
            }),
            Ok(false) => out.push(ActionResult {
                rule_id: c.rule_id.clone(),
                action,
                target: c.key_path.clone(),
                status: ActionStatus::Skipped,
                message: "Shell 扩展注册项已不存在".to_string(),
            }),
            Err(e) => out.push(ActionResult {
                rule_id: c.rule_id.clone(),
                action,
                target: c.key_path.clone(),
                status: ActionStatus::Failed,
                message: e,
            }),
        }
    }
    out
}
