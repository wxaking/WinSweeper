//! 执行清理动作。每个动作独立返回结果；单项失败不会中断整体流程。

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::model::{ActionResult, ActionStatus, Finding, FindingKind, Target};
use crate::plan::{describe_action, plan_uninstall, UninstallPlan};
use crate::safety::{is_protected_win_path, is_whitelisted, registry_key_is_protected};
use crate::windows::fsutil::{is_direct_child_of_startup, remove_path, sanitize_file_name};
use crate::windows::registry;
use crate::windows::system::{self, WaitOutcome};

pub struct ExecCtx {
    pub backup_dir: Option<PathBuf>,
    /// 已导出备份的注册表键（避免同一键重复导出）
    pub exported: HashSet<String>,
    pub timeout_secs: u64,
    pub elevated: bool,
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
        "找不到",
        "不存在",
        "没有找到",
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

fn success_note_registry(finding: &Finding, key_path: &str, base: &str) -> ActionResult {
    let message = if registry::key_present(key_path) {
        format!("{base}；注册表卸载项仍在（可能未完全卸载，重启后可重新扫描）")
    } else {
        base.to_string()
    };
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
                WaitOutcome::Exited(Some(0)) => {
                    success_note_registry(finding, key_path, "MSI 卸载完成")
                }
                WaitOutcome::Exited(Some(3010)) => {
                    success_note_registry(finding, key_path, "MSI 卸载完成，需要重启系统")
                }
                WaitOutcome::Exited(Some(1641)) => {
                    success_note_registry(finding, key_path, "MSI 卸载完成，已请求重启系统")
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
                    success_note_registry(finding, key_path, "卸载程序已结束（退出码 0）")
                }
                WaitOutcome::Exited(Some(3010)) => success_note_registry(
                    finding,
                    key_path,
                    "卸载程序已结束，需要重启系统",
                ),
                WaitOutcome::Exited(Some(1641)) => success_note_registry(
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

fn exec_service(finding: &Finding, name: &str) -> ActionResult {
    if is_whitelisted(FindingKind::Service, name) {
        return outcome(
            finding,
            ActionStatus::Skipped,
            "命中系统关键服务白名单，已跳过",
        );
    }
    // 先尝试停止（服务本来就没运行也无妨），再删除
    let _ = system::run_helper("sc.exe", &["stop", name]);
    match system::run_helper("sc.exe", &["delete", name]) {
        Ok(o) if o.status.success() => {
            let text = system::output_text(&o);
            let lower = text.to_lowercase();
            if lower.contains("marked for deletion") || text.contains("标记为删除") {
                outcome(
                    finding,
                    ActionStatus::Done,
                    "服务已标记为删除，重启系统后移除",
                )
            } else {
                outcome(finding, ActionStatus::Done, "已停止并删除服务")
            }
        }
        Ok(o) => {
            let text = system::output_text(&o);
            let lower = text.to_lowercase();
            if missing_text(&text) || lower.contains("1060") || text.contains("指定的服务") {
                outcome(finding, ActionStatus::Skipped, "服务已不存在")
            } else if lower.contains("marked for deletion") || text.contains("标记为删除") {
                outcome(
                    finding,
                    ActionStatus::Done,
                    "服务已标记为删除，重启系统后移除",
                )
            } else {
                outcome(
                    finding,
                    ActionStatus::Failed,
                    format!("sc delete 失败（退出码 {:?}）: {text}", o.status.code()),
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

fn exec_startup_file(finding: &Finding, ctx: &ExecCtx, path_str: &str) -> ActionResult {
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
    match remove_path(path) {
        Ok(true) => outcome(
            finding,
            ActionStatus::Done,
            if backed_up {
                "已删除启动文件夹项目（原文件已备份）"
            } else {
                "已删除启动文件夹项目"
            },
        ),
        Ok(false) => outcome(finding, ActionStatus::Skipped, "启动项文件已不存在"),
        Err(e) => outcome(finding, ActionStatus::Failed, format!("删除失败: {e}")),
    }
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
            match system::kill_process(*pid) {
                Ok(()) => outcome(
                    finding,
                    ActionStatus::Done,
                    format!("已终止进程 {image}（PID {pid}）"),
                ),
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
        Target::Service { name, .. } => exec_service(finding, name),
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
            if fs::symlink_metadata(p).is_err() {
                return outcome(finding, ActionStatus::Skipped, "路径已不存在");
            }
            match remove_path(p) {
                Ok(true) => outcome(finding, ActionStatus::Done, "已删除残留目录/文件"),
                Ok(false) => outcome(finding, ActionStatus::Skipped, "路径已不存在"),
                Err(e) => outcome(finding, ActionStatus::Failed, format!("删除失败: {e}")),
            }
        }
    }
}
