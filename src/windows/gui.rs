//! Windows 原生 Win32 图形界面：只读扫描 → 按规则分组列出 → 复选勾选 → 确认 → 仅清理勾选项 → 自动复扫。
//!
//! 仅使用 windows-sys 0.59 已有的 Win32 API（ListView 复选框、按钮、进度条、只读文本框），
//! 不引入额外依赖；界面在后台线程执行扫描与清理，通过 PostMessage 回到 UI 线程更新。

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use windows_sys::Win32::Foundation::{
    GetLastError, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    GetStockObject, UpdateWindow, COLOR_BTNFACE, DEFAULT_GUI_FONT, HBRUSH, HFONT,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::SystemServices::{SS_ENDELLIPSIS, SS_LEFT, SS_NOPREFIX};
use windows_sys::Win32::UI::Controls::{
    InitCommonControlsEx, EM_SCROLLCARET, EM_SETSEL, LVCFMT_LEFT, LVCF_FMT, LVCF_SUBITEM,
    LVCF_TEXT, LVCF_WIDTH, LVCOLUMNW, LVIF_STATE, LVIF_TEXT, LVIS_SELECTED, LVIS_STATEIMAGEMASK,
    LVITEMW, LVM_DELETEALLITEMS, LVM_INSERTCOLUMNW, LVM_INSERTITEMW, LVM_SETEXTENDEDLISTVIEWSTYLE,
    LVM_SETITEMSTATE, LVM_SETITEMW, LVN_COLUMNCLICK, LVN_ITEMCHANGED, LVS_EX_CHECKBOXES,
    LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT, LVS_EX_GRIDLINES, LVS_REPORT, LVS_SHOWSELALWAYS,
    LVS_SINGLESEL, NMHDR, NMLISTVIEW, PBM_SETPOS, PBM_SETRANGE32, PROGRESS_CLASSW, WC_BUTTONW,
    WC_EDITW, WC_LISTVIEWW, WC_STATICW,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRectEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    GetClientRect, GetMessageW, GetWindowLongPtrW, IsWindowVisible, LoadCursorW, MessageBoxW,
    MoveWindow, PostMessageW, PostQuitMessage, RegisterClassExW, SendMessageW, SetForegroundWindow,
    SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow, TranslateMessage, BN_CLICKED,
    CREATESTRUCTW, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, ES_AUTOVSCROLL, ES_MULTILINE,
    ES_READONLY, GWLP_USERDATA, HWND_NOTOPMOST, HWND_TOPMOST, IDC_ARROW, IDYES, MB_DEFBUTTON2,
    MB_ICONERROR, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, MB_TOPMOST, MB_YESNO, MINMAXINFO, MSG,
    SWP_NOMOVE, SWP_NOSIZE, SWP_SHOWWINDOW, SW_HIDE, SW_SHOW, SW_SHOWNORMAL, WM_APP, WM_CLOSE,
    WM_COMMAND, WM_CREATE, WM_DESTROY, WM_GETMINMAXINFO, WM_NOTIFY, WM_SETFONT, WM_SIZE,
    WNDCLASSEXW, WS_CHILD, WS_CLIPCHILDREN, WS_EX_CLIENTEDGE, WS_OVERLAPPEDWINDOW, WS_TABSTOP,
    WS_VISIBLE, WS_VSCROLL,
};

use crate::clean::{
    clean_selected_windows, CleanExecution, CleanOptions, CleanProgress, SelectedClean,
};
use crate::model::{ActionStatus, Finding, ScanReport, TOOL_VERSION};
use crate::rules::load_ruleset;
use crate::scan::{run_scan, select_rules, ScanOptions};
use crate::selection::{
    group_findings, post_clean_status, refresh_checked_after_rescan, sort_groups, RuleGroup,
    SortMode,
};
use crate::startup::{
    format_panic_message, format_startup_error, init_startup_log, log_startup, startup_log_path,
};
use crate::windows::system::{is_elevated, relaunch_gui_elevated, reports_root};
use crate::windows::ElevationOutcome;

const IDC_SCAN: usize = 101;
const IDC_SELECT_ALL: usize = 102;
const IDC_SELECT_NONE: usize = 103;
const IDC_CLEAN: usize = 104;
const IDC_OPEN_DIR: usize = 105;
const IDC_OPEN_REPORT: usize = 106;
const IDC_ELEVATE: usize = 107;
const IDC_LIST: usize = 200;

const WM_APP_SCAN_DONE: u32 = WM_APP + 1;
const WM_APP_CLEAN_PROGRESS: u32 = WM_APP + 2;
const WM_APP_CLEAN_DONE: u32 = WM_APP + 3;

const HINT_TEXT: &str = "选择列表中的软件可查看全部命中项详情。";

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[derive(Default)]
struct Mailbox {
    scan_result: Option<Result<ScanReport, String>>,
    progress: Vec<CleanProgress>,
    clean_result: Option<Result<CleanExecution, String>>,
}

struct AppState {
    rules_path: Option<PathBuf>,
    exclude: Vec<String>,
    hwnd: HWND,
    font: HFONT,
    dpi: u32,
    list: HWND,
    status: HWND,
    banner: HWND,
    btn_scan: HWND,
    btn_all: HWND,
    btn_none: HWND,
    btn_clean: HWND,
    btn_open_dir: HWND,
    btn_open_report: HWND,
    btn_elevate: HWND,
    progress: HWND,
    detail_label: HWND,
    detail: HWND,
    log_label: HWND,
    log: HWND,
    groups: Vec<RuleGroup>,
    rows: Vec<String>,
    checked: BTreeSet<String>,
    sort_mode: SortMode,
    scanning: bool,
    cleaning: bool,
    populating: bool,
    elevated: bool,
    all_findings: Vec<Finding>,
    scan_warnings: Vec<String>,
    last_report: Option<PathBuf>,
    log_text: String,
    detail_text: String,
    mailbox: Arc<Mutex<Mailbox>>,
}

impl AppState {
    fn new(rules_path: Option<PathBuf>, exclude: Vec<String>, dpi: u32, font: HFONT) -> Self {
        Self {
            rules_path,
            exclude,
            hwnd: std::ptr::null_mut(),
            font,
            dpi,
            list: std::ptr::null_mut(),
            status: std::ptr::null_mut(),
            banner: std::ptr::null_mut(),
            btn_scan: std::ptr::null_mut(),
            btn_all: std::ptr::null_mut(),
            btn_none: std::ptr::null_mut(),
            btn_clean: std::ptr::null_mut(),
            btn_open_dir: std::ptr::null_mut(),
            btn_open_report: std::ptr::null_mut(),
            btn_elevate: std::ptr::null_mut(),
            progress: std::ptr::null_mut(),
            detail_label: std::ptr::null_mut(),
            detail: std::ptr::null_mut(),
            log_label: std::ptr::null_mut(),
            log: std::ptr::null_mut(),
            groups: Vec::new(),
            rows: Vec::new(),
            checked: BTreeSet::new(),
            sort_mode: SortMode::SeverityDesc,
            scanning: false,
            cleaning: false,
            populating: false,
            elevated: is_elevated(),
            all_findings: Vec::new(),
            scan_warnings: Vec::new(),
            last_report: None,
            log_text: String::new(),
            detail_text: String::new(),
            mailbox: Arc::new(Mutex::new(Mailbox::default())),
        }
    }

    fn s(&self, px: i32) -> i32 {
        ((px as f64) * (self.dpi as f64) / 96.0).round() as i32
    }

    fn busy(&self) -> bool {
        self.scanning || self.cleaning
    }

    fn set_status(&self, text: &str) {
        let w = wide(text);
        unsafe {
            SetWindowTextW(self.status, w.as_ptr());
        }
    }

    fn set_detail(&mut self, text: &str) {
        self.detail_text = text.to_string();
        let w = wide(&self.detail_text);
        unsafe {
            SetWindowTextW(self.detail, w.as_ptr());
        }
    }

    fn set_log(&mut self, text: &str) {
        self.log_text = text.to_string();
        self.refresh_log_control();
    }

    fn append_log(&mut self, text: &str) {
        self.log_text.push_str(text);
        if self.log_text.chars().count() > 60_000 {
            let cut = self.log_text.chars().count() - 50_000;
            self.log_text = self.log_text.chars().skip(cut).collect();
        }
        self.refresh_log_control();
    }

    fn refresh_log_control(&self) {
        let w = wide(&self.log_text);
        let len = self.log_text.encode_utf16().count() as isize;
        unsafe {
            SetWindowTextW(self.log, w.as_ptr());
            SendMessageW(self.log, EM_SETSEL, len as WPARAM, len as LPARAM);
            SendMessageW(self.log, EM_SCROLLCARET, 0, 0);
        }
    }

    fn selected_groups(&self) -> Vec<&RuleGroup> {
        self.groups
            .iter()
            .filter(|g| self.checked.contains(&g.rule_id))
            .collect()
    }

    fn update_buttons(&mut self) {
        let busy = self.busy();
        let clean_label = format!("清理已勾选（{} 项）", self.checked.len());
        let clean_w = wide(&clean_label);
        unsafe {
            SetWindowTextW(self.btn_clean, clean_w.as_ptr());
            EnableWindow(self.btn_scan, (!busy) as i32);
            let can_select = !busy && !self.groups.is_empty();
            EnableWindow(self.btn_all, can_select as i32);
            EnableWindow(self.btn_none, can_select as i32);
            EnableWindow(self.btn_clean, (!busy && !self.checked.is_empty()) as i32);
            EnableWindow(self.btn_open_dir, (!self.cleaning) as i32);
            EnableWindow(
                self.btn_open_report,
                (!self.cleaning && self.last_report.is_some()) as i32,
            );
            EnableWindow(self.btn_elevate, (!self.elevated && !self.cleaning) as i32);
        }
    }

    fn show_banner(&mut self) {
        unsafe {
            ShowWindow(self.banner, if self.elevated { SW_HIDE } else { SW_SHOW });
            ShowWindow(
                self.btn_elevate,
                if self.elevated { SW_HIDE } else { SW_SHOW },
            );
        }
        layout_controls(self);
    }

    fn populate_list(&mut self) {
        self.populating = true;
        let list = self.list;
        self.rows.clear();
        unsafe {
            SendMessageW(list, LVM_DELETEALLITEMS, 0, 0);
        }
        for (idx, g) in self.groups.iter().enumerate() {
            let texts = [
                format!("{} [{}]", g.rule_name, g.rule_id),
                g.category.label().to_string(),
                g.severity.label().to_string(),
                g.summary(),
                g.caution_text(),
            ];
            let mut main = wide(&texts[0]);
            let mut item: LVITEMW = unsafe { zeroed() };
            item.mask = LVIF_TEXT;
            item.iItem = idx as i32;
            item.iSubItem = 0;
            item.pszText = main.as_mut_ptr();
            unsafe {
                SendMessageW(list, LVM_INSERTITEMW, 0, &item as *const _ as LPARAM);
            }
            for (sub, text) in texts.iter().enumerate().skip(1) {
                let mut cell = wide(text);
                let mut it: LVITEMW = unsafe { zeroed() };
                it.mask = LVIF_TEXT;
                it.iItem = idx as i32;
                it.iSubItem = sub as i32;
                it.pszText = cell.as_mut_ptr();
                unsafe {
                    SendMessageW(list, LVM_SETITEMW, 0, &it as *const _ as LPARAM);
                }
            }
            let mut st: LVITEMW = unsafe { zeroed() };
            st.stateMask = LVIS_STATEIMAGEMASK;
            let checked = self.checked.contains(&g.rule_id);
            st.state = (if checked { 2u32 } else { 1u32 }) << 12;
            unsafe {
                SendMessageW(
                    list,
                    LVM_SETITEMSTATE,
                    idx as WPARAM,
                    &st as *const _ as LPARAM,
                );
            }
            self.rows.push(g.rule_id.clone());
        }
        self.populating = false;
        self.set_detail(HINT_TEXT);
        self.update_buttons();
    }
}

fn module_handle() -> HINSTANCE {
    unsafe { GetModuleHandleW(std::ptr::null()) }
}

#[allow(clippy::too_many_arguments)]
unsafe fn create_child(
    parent: HWND,
    class: windows_sys::core::PCWSTR,
    text: &str,
    style: u32,
    ex_style: u32,
    id: usize,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    font: HFONT,
    hinstance: HINSTANCE,
) -> HWND {
    let title = wide(text);
    let hwnd = CreateWindowExW(
        ex_style,
        class,
        title.as_ptr(),
        WS_CHILD | WS_VISIBLE | style,
        x,
        y,
        w,
        h,
        parent,
        id as windows_sys::Win32::UI::WindowsAndMessaging::HMENU,
        hinstance,
        std::ptr::null(),
    );
    if !hwnd.is_null() && !font.is_null() {
        SendMessageW(hwnd, WM_SETFONT, font as WPARAM, 1);
    }
    hwnd
}

fn create_controls(state: &mut AppState) {
    let hinst = module_handle();
    let parent = state.hwnd;
    let font = state.font;
    let s = |px: i32| -> i32 { ((px as f64) * (state.dpi as f64) / 96.0).round() as i32 };
    unsafe {
        state.status = create_child(
            parent,
            WC_STATICW,
            "正在准备…",
            SS_LEFT | SS_NOPREFIX | SS_ENDELLIPSIS,
            0,
            0,
            0,
            0,
            10,
            10,
            font,
            hinst,
        );
        state.banner = create_child(
            parent,
            WC_STATICW,
            "当前以普通用户权限运行：可以只读扫描；清理需要管理员权限。",
            SS_LEFT | SS_NOPREFIX | SS_ENDELLIPSIS,
            0,
            0,
            0,
            0,
            10,
            10,
            font,
            hinst,
        );
        state.btn_elevate = create_child(
            parent,
            WC_BUTTONW,
            "以管理员身份重新启动",
            WS_TABSTOP,
            0,
            IDC_ELEVATE,
            0,
            0,
            10,
            10,
            font,
            hinst,
        );
        state.btn_scan = create_child(
            parent,
            WC_BUTTONW,
            "扫描 / 重新扫描",
            WS_TABSTOP,
            0,
            IDC_SCAN,
            0,
            0,
            10,
            10,
            font,
            hinst,
        );
        state.btn_all = create_child(
            parent,
            WC_BUTTONW,
            "全选",
            WS_TABSTOP,
            0,
            IDC_SELECT_ALL,
            0,
            0,
            10,
            10,
            font,
            hinst,
        );
        state.btn_none = create_child(
            parent,
            WC_BUTTONW,
            "取消全选",
            WS_TABSTOP,
            0,
            IDC_SELECT_NONE,
            0,
            0,
            10,
            10,
            font,
            hinst,
        );
        state.btn_clean = create_child(
            parent,
            WC_BUTTONW,
            "清理已勾选（0 项）",
            WS_TABSTOP,
            0,
            IDC_CLEAN,
            0,
            0,
            10,
            10,
            font,
            hinst,
        );
        state.btn_open_dir = create_child(
            parent,
            WC_BUTTONW,
            "打开报告目录",
            WS_TABSTOP,
            0,
            IDC_OPEN_DIR,
            0,
            0,
            10,
            10,
            font,
            hinst,
        );
        state.btn_open_report = create_child(
            parent,
            WC_BUTTONW,
            "查看报告",
            WS_TABSTOP,
            0,
            IDC_OPEN_REPORT,
            0,
            0,
            10,
            10,
            font,
            hinst,
        );
        state.list = create_child(
            parent,
            WC_LISTVIEWW,
            "",
            LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
            WS_EX_CLIENTEDGE,
            IDC_LIST,
            0,
            0,
            10,
            10,
            font,
            hinst,
        );
        let ex = LVS_EX_FULLROWSELECT | LVS_EX_CHECKBOXES | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER;
        SendMessageW(
            state.list,
            LVM_SETEXTENDEDLISTVIEWSTYLE,
            ex as WPARAM,
            ex as LPARAM,
        );
        let headers = [
            ("软件名（规则 ID）", 230),
            ("类别", 105),
            ("严重度", 62),
            ("命中对象数量 / 摘要", 400),
            ("提示", 270),
        ];
        for (i, (title, width)) in headers.iter().enumerate() {
            let mut text = wide(title);
            let mut col: LVCOLUMNW = zeroed();
            col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM | LVCF_FMT;
            col.fmt = LVCFMT_LEFT;
            col.cx = s(*width);
            col.pszText = text.as_mut_ptr();
            col.iSubItem = i as i32;
            SendMessageW(
                state.list,
                LVM_INSERTCOLUMNW,
                i as WPARAM,
                &col as *const _ as LPARAM,
            );
        }
        state.progress = create_child(
            parent,
            PROGRESS_CLASSW,
            "",
            0,
            0,
            0,
            0,
            0,
            10,
            10,
            font,
            hinst,
        );
        SendMessageW(state.progress, PBM_SETRANGE32, 0, 100);
        state.detail_label = create_child(
            parent,
            WC_STATICW,
            "选中软件的命中详情",
            SS_LEFT | SS_NOPREFIX,
            0,
            0,
            0,
            0,
            10,
            10,
            font,
            hinst,
        );
        state.detail = create_child(
            parent,
            WC_EDITW,
            HINT_TEXT,
            (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32 | WS_VSCROLL,
            WS_EX_CLIENTEDGE,
            0,
            0,
            0,
            10,
            10,
            font,
            hinst,
        );
        state.log_label = create_child(
            parent,
            WC_STATICW,
            "结果与日志",
            SS_LEFT | SS_NOPREFIX,
            0,
            0,
            0,
            0,
            10,
            10,
            font,
            hinst,
        );
        state.log = create_child(
            parent,
            WC_EDITW,
            "",
            (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32 | WS_VSCROLL,
            WS_EX_CLIENTEDGE,
            0,
            0,
            0,
            10,
            10,
            font,
            hinst,
        );
    }
    state.show_banner();
    state.update_buttons();
}

fn layout_controls(state: &AppState) {
    let mut rc: RECT = unsafe { zeroed() };
    unsafe {
        GetClientRect(state.hwnd, &mut rc);
    }
    let w = rc.right - rc.left;
    let h = rc.bottom - rc.top;
    let m = state.s(12);
    let mut y = state.s(10);
    unsafe {
        MoveWindow(state.status, m, y, w - 2 * m, state.s(22), 1);
    }
    y += state.s(26);
    if !state.elevated {
        unsafe {
            MoveWindow(state.banner, m, y, w - 2 * m - state.s(196), state.s(26), 1);
            MoveWindow(
                state.btn_elevate,
                w - m - state.s(186),
                y - state.s(2),
                state.s(186),
                state.s(28),
                1,
            );
        }
        y += state.s(34);
    }
    let bh = state.s(30);
    let gap = state.s(8);
    let mut x = m;
    let widths = [136, 80, 96, 210, 126, 96];
    let handles = [
        state.btn_scan,
        state.btn_all,
        state.btn_none,
        state.btn_clean,
        state.btn_open_dir,
        state.btn_open_report,
    ];
    for (i, hwnd) in handles.iter().enumerate() {
        let bw = state.s(widths[i]);
        unsafe {
            MoveWindow(*hwnd, x, y, bw, bh, 1);
        }
        x += bw + gap;
    }
    y += bh + state.s(8);
    unsafe {
        MoveWindow(state.progress, m, y, w - 2 * m, state.s(14), 1);
    }
    y += state.s(20);

    let bottom = state.s(12);
    let log_h = state.s(132);
    let detail_h = state.s(88);
    let label_h = state.s(18);
    let label_gap = state.s(4);
    let section_gap = state.s(8);
    let log_y = h - bottom - log_h;
    let log_label_y = log_y - label_h - label_gap;
    let detail_y = log_label_y - section_gap - detail_h;
    let detail_label_y = detail_y - label_h - label_gap;
    let list_h = (detail_label_y - section_gap - y).max(state.s(120));
    unsafe {
        MoveWindow(state.list, m, y, w - 2 * m, list_h, 1);
        MoveWindow(state.detail_label, m, detail_label_y, w - 2 * m, label_h, 1);
        MoveWindow(state.detail, m, detail_y, w - 2 * m, detail_h, 1);
        MoveWindow(state.log_label, m, log_label_y, w - 2 * m, label_h, 1);
        MoveWindow(state.log, m, log_y, w - 2 * m, log_h, 1);
    }
}

fn show_message(hwnd: HWND, text: &str, caption: &str, flags: u32) -> i32 {
    let t = wide(text);
    let c = wide(caption);
    unsafe { MessageBoxW(hwnd, t.as_ptr(), c.as_ptr(), flags) }
}

fn start_scan(state: &mut AppState) {
    if state.busy() {
        return;
    }
    state.scanning = true;
    log_startup("scan: started");
    state.set_status("正在扫描…");
    state.set_log("正在扫描（只读）…\n");
    unsafe {
        SendMessageW(state.progress, PBM_SETPOS, 0, 0);
    }
    state.update_buttons();
    let mailbox = state.mailbox.clone();
    let hwnd_addr = state.hwnd as usize;
    let rules = state.rules_path.clone();
    let exclude = state.exclude.clone();
    std::thread::spawn(move || {
        let res = run_scan(&ScanOptions {
            rules,
            exclude,
            report: None,
        })
        .map_err(|e| format!("{e:#}"));
        if let Ok(mut mb) = mailbox.lock() {
            mb.scan_result = Some(res);
        }
        unsafe {
            PostMessageW(hwnd_addr as HWND, WM_APP_SCAN_DONE, 0, 0);
        }
    });
}

fn on_scan_done(state: &mut AppState) {
    state.scanning = false;
    let result = state
        .mailbox
        .lock()
        .ok()
        .and_then(|mut mb| mb.scan_result.take());
    match result {
        Some(Ok(report)) => {
            state.elevated = report.elevated;
            state.show_banner();
            state.all_findings = report.findings.clone();
            state.scan_warnings = report.warnings.clone();
            state.groups = group_findings(&state.all_findings);
            state.checked = refresh_checked_after_rescan(&state.checked, &state.groups);
            sort_groups(&mut state.groups, state.sort_mode);
            state.populate_list();
            if state.groups.is_empty() {
                state.set_status("未发现流氓软件");
            } else {
                state.set_status(&format!(
                    "扫描完成：发现 {} 个软件家族，共 {} 项命中",
                    state.groups.len(),
                    state.all_findings.len()
                ));
            }
            let mut log = format!(
                "扫描完成（{} · 规则库：{} · {}）\n发现 {} 个软件家族，共 {} 项命中。\n",
                report.platform,
                report.rules_source,
                if report.elevated {
                    "管理员"
                } else {
                    "普通用户（清理时需要管理员权限）"
                },
                state.groups.len(),
                report.findings.len()
            );
            if state.groups.is_empty() {
                log.push_str("未发现流氓软件。\n");
            } else {
                log.push_str(
                    "默认未勾选任何软件，请勾选需要清理的项后点击“清理已勾选”。\n点击“软件名”或“严重度”列标题可按规则排序。\n",
                );
            }
            if !report.pending_reboot.is_empty() {
                log.push_str(&format!(
                    "待重启/下次扫描补删登记：{} 项（已列在列表中，可再次勾选清理）。\n",
                    report.pending_reboot.len()
                ));
            }
            if !report.warnings.is_empty() {
                log.push_str("扫描警告：\n");
                for w in &report.warnings {
                    log.push_str(&format!("  - {w}\n"));
                }
            }
            state.set_log(&log);
            state.update_buttons();
            log_startup(&format!(
                "scan-complete: groups={} findings={} warnings={}",
                state.groups.len(),
                state.all_findings.len(),
                state.scan_warnings.len()
            ));
        }
        Some(Err(e)) => {
            log_startup(&format!("scan-failed: {e}"));
            state.set_status(&format!("扫描失败：{e}"));
            state.set_log(&format!("扫描失败：{e}\n"));
            state.update_buttons();
            show_message(
                state.hwnd,
                &format!("扫描失败：\n{e}"),
                "WinSweeper 扫描失败",
                MB_OK | MB_ICONERROR,
            );
        }
        None => {
            state.update_buttons();
        }
    }
}

fn prompt_elevation(state: &mut AppState, from_clean_button: bool) -> bool {
    if state.elevated {
        return false;
    }
    if from_clean_button {
        let ans = show_message(
            state.hwnd,
            "清理需要管理员权限。\n\n是否以管理员身份重新启动 WinSweeper？\n取消 UAC 后将不会执行任何清理。",
            "需要管理员权限",
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        );
        if ans != IDYES {
            state.set_status("未以管理员身份运行，清理未执行");
            state.append_log("\n未以管理员身份运行：已取消提权，未执行任何清理。\n");
            return false;
        }
    }
    match relaunch_gui_elevated() {
        ElevationOutcome::Launched => {
            state.set_status("正在以管理员身份重新启动…");
            state.append_log("\n已请求管理员权限，正在新窗口中重新启动并重新扫描…\n");
            true
        }
        ElevationOutcome::Cancelled => {
            state.set_status("未获得管理员权限（UAC 已取消），未执行任何清理");
            state.append_log("\n未获得管理员权限（UAC 已取消），未执行任何清理。\n");
            show_message(
                state.hwnd,
                "未获得管理员权限（UAC 已取消）。\n\n未执行任何清理；可继续只读扫描查看系统状态。",
                "WinSweeper",
                MB_OK | MB_ICONINFORMATION,
            );
            false
        }
        ElevationOutcome::Failed(e) => {
            state.set_status(&format!("无法请求管理员权限：{e}"));
            state.append_log(&format!("\n无法请求管理员权限：{e}\n"));
            show_message(
                state.hwnd,
                &format!(
                    "无法请求管理员权限：\n{e}\n\n请右键 winsweeper.exe 选择“以管理员身份运行”。"
                ),
                "WinSweeper",
                MB_OK | MB_ICONERROR,
            );
            false
        }
    }
}

fn start_clean(state: &mut AppState) {
    if state.busy() || state.checked.is_empty() {
        return;
    }
    if !state.elevated {
        if prompt_elevation(state, true) {
            unsafe {
                DestroyWindow(state.hwnd);
            }
        }
        return;
    }
    let (selected_count, selected_findings, names) = {
        let selected = state.selected_groups();
        if selected.is_empty() {
            return;
        }
        let mut names = String::new();
        let mut total = 0usize;
        for (i, g) in selected.iter().enumerate() {
            total += g.count();
            names.push_str(&format!(
                "{}. {}（{} 项）\r\n",
                i + 1,
                g.rule_name,
                g.count()
            ));
        }
        (selected.len(), total, names)
    };
    let confirm = format!(
        "即将清理以下已勾选的 {} 个软件（共 {} 项命中）：\r\n\r\n{}\r\n未勾选项不会被清理。\r\n\r\n将先尝试创建系统还原点并备份注册表/启动项，然后按安全顺序执行清理，完成后自动复扫。\r\n确认开始清理吗？",
        selected_count, selected_findings, names
    );
    let answer = show_message(
        state.hwnd,
        &confirm,
        "确认清理已勾选项",
        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
    );
    if answer != IDYES {
        state.set_status("已取消清理，未改动系统");
        state.append_log("\n已取消清理，未改动系统。\n");
        return;
    }

    let selected_ids = state.checked.clone();
    let all_findings = state.all_findings.clone();
    let scan_warnings = state.scan_warnings.clone();
    let elevated = state.elevated;
    let rules_path = state.rules_path.clone();
    let exclude = state.exclude.clone();
    let mailbox = state.mailbox.clone();
    let hwnd_addr = state.hwnd as usize;

    state.cleaning = true;
    state.set_status("正在准备清理…");
    state.set_log(&format!(
        "开始清理已勾选 {} 个软件（共 {} 项命中）…\n未勾选的软件不会被清理。\n",
        selected_count, selected_findings
    ));
    unsafe {
        SendMessageW(state.progress, PBM_SETPOS, 0, 0);
    }
    state.update_buttons();
    std::thread::spawn(move || {
        let result = (|| -> Result<CleanExecution, String> {
            let (set, source) = load_ruleset(rules_path.as_deref())?;
            let rules = select_rules(&set, &[], &exclude)?;
            let opts = CleanOptions {
                rules: None,
                exclude: Vec::new(),
                only: Vec::new(),
                apply: true,
                verify: false,
                yes: true,
                no_restore_point: false,
                require_restore_point: false,
                no_backup: false,
                no_elevate: true,
                report: None,
                timeout_secs: 180,
            };
            let mailbox_for_progress = mailbox.clone();
            let mut progress = move |ev: CleanProgress| {
                if let Ok(mut mb) = mailbox_for_progress.lock() {
                    mb.progress.push(ev);
                }
                unsafe {
                    PostMessageW(hwnd_addr as HWND, WM_APP_CLEAN_PROGRESS, 0, 0);
                }
            };
            clean_selected_windows(
                SelectedClean {
                    rules: &rules,
                    source: &source,
                    all_findings: &all_findings,
                    scan_warnings: &scan_warnings,
                    elevated,
                    selected_rule_ids: &selected_ids,
                    opts: &opts,
                },
                &mut progress,
            )
            .map_err(|e| format!("{e:#}"))
        })();
        if let Ok(mut mb) = mailbox.lock() {
            mb.clean_result = Some(result);
        }
        unsafe {
            PostMessageW(hwnd_addr as HWND, WM_APP_CLEAN_DONE, 0, 0);
        }
    });
}

fn on_clean_progress(state: &mut AppState) {
    let events: Vec<CleanProgress> = state
        .mailbox
        .lock()
        .map(|mut mb| std::mem::take(&mut mb.progress))
        .unwrap_or_default();
    if let Some(last) = events.last() {
        state.set_status(&last.message);
        unsafe {
            SendMessageW(state.progress, PBM_SETPOS, last.percent() as WPARAM, 0);
        }
    }
}

fn on_clean_done(state: &mut AppState) {
    state.cleaning = false;
    let result = state
        .mailbox
        .lock()
        .ok()
        .and_then(|mut mb| mb.clean_result.take());
    match result {
        None => {
            state.update_buttons();
        }
        Some(Err(e)) => {
            state.set_status(&format!("清理失败：{e}"));
            state.append_log(&format!("\n清理失败：{e}\n"));
            state.update_buttons();
            show_message(
                state.hwnd,
                &format!("清理失败：\n{e}"),
                "WinSweeper 清理失败",
                MB_OK | MB_ICONERROR,
            );
        }
        Some(Ok(execution)) => {
            let report = execution.report;
            unsafe {
                SendMessageW(state.progress, PBM_SETPOS, 100, 0);
            }
            if execution.report_write_warning.is_none() {
                if let Some(p) = &report.report_path {
                    state.last_report = Some(PathBuf::from(p));
                }
            }
            let selected_ids: BTreeSet<String> = report.selected_rules.iter().cloned().collect();
            let remaining = report
                .post_clean_rescan
                .as_ref()
                .map(|v| v.remaining_findings.clone())
                .unwrap_or_default();
            state.all_findings = remaining.clone();
            state.scan_warnings = report
                .post_clean_rescan
                .as_ref()
                .map(|v| v.warnings.clone())
                .unwrap_or_default();
            state.groups = group_findings(&remaining);
            state.checked = refresh_checked_after_rescan(&state.checked, &state.groups);
            sort_groups(&mut state.groups, state.sort_mode);
            state.populate_list();

            let status = post_clean_status(&remaining, &selected_ids);
            state.set_status(status.message());

            let summary = &report.summary;
            let pending = &report.pending_reboot;
            let mut log = String::new();
            log.push_str("\n── 清理完成 ──\n");
            log.push_str(&format!(
                "结果：成功 {} 项 · 失败 {} 项 · 跳过 {} 项；待重启/下次扫描补删 {} 项；警告 {} 条\n",
                summary.done,
                summary.failed,
                summary.skipped,
                pending.len(),
                report.warnings.len()
            ));
            log.push_str(&format!("状态：{}\n", status.message()));
            if let Some(rp) = &report.restore_point {
                let rp_status = if !rp.attempted {
                    "未请求"
                } else if rp.ok {
                    "已创建"
                } else {
                    "创建失败"
                };
                log.push_str(&format!("系统还原点：{rp_status} — {}\n", rp.message));
            }
            if let Some(dir) = &report.backup_dir {
                log.push_str(&format!("备份目录：{dir}\n"));
            }
            if let Some(p) = &report.report_path {
                log.push_str(&format!("清理报告：{p}\n"));
            }
            if let Some(w) = &execution.report_write_warning {
                log.push_str(&format!("{w}\n"));
            }
            if !pending.is_empty() {
                log.push_str(&format!("待重启/下次扫描补删（{} 项）：\n", pending.len()));
                for p in pending {
                    log.push_str(&format!(
                        "  - [{}] {} — {}（{}）\n",
                        p.rule_id,
                        p.path,
                        p.reason,
                        if p.reboot_delete_registered {
                            "已登记重启后删除"
                        } else {
                            "下次扫描补删"
                        }
                    ));
                }
            }
            if !report.warnings.is_empty() {
                log.push_str("警告：\n");
                for w in &report.warnings {
                    log.push_str(&format!("  - {w}\n"));
                }
            }
            if summary.failed > 0 {
                log.push_str("失败动作：\n");
                for a in report
                    .actions
                    .iter()
                    .filter(|a| a.status == ActionStatus::Failed)
                {
                    log.push_str(&format!(
                        "  - [{}] {} — {}：{}\n",
                        a.rule_id, a.action, a.target, a.message
                    ));
                }
            }
            let rescan_line = format!(
                "复扫结果：剩余 {} 个软件家族，共 {} 项命中。\n",
                state.groups.len(),
                remaining.len()
            );
            log.push_str(&rescan_line);
            if !remaining.is_empty() && !state.checked.is_empty() {
                log.push_str(
                    "仍勾选的项通常为清理失败或已登记重启后删除，可在重启后重新扫描处理。\n",
                );
            }
            state.append_log(&log);
            state.update_buttons();
        }
    }
}

fn set_all_checked(state: &mut AppState, check: bool) {
    if state.busy() {
        return;
    }
    state.populating = true;
    let list = state.list;
    for (idx, g) in state.groups.iter().enumerate() {
        if check {
            state.checked.insert(g.rule_id.clone());
        } else {
            state.checked.remove(&g.rule_id);
        }
        let mut st: LVITEMW = unsafe { zeroed() };
        st.stateMask = LVIS_STATEIMAGEMASK;
        st.state = (if check { 2u32 } else { 1u32 }) << 12;
        unsafe {
            SendMessageW(
                list,
                LVM_SETITEMSTATE,
                idx as WPARAM,
                &st as *const _ as LPARAM,
            );
        }
    }
    state.populating = false;
    state.update_buttons();
}

fn on_item_changed(state: &mut AppState, lparam: LPARAM) {
    if state.populating {
        return;
    }
    let nmlv = unsafe { &*(lparam as *const NMLISTVIEW) };
    if nmlv.iItem < 0 || (nmlv.uChanged & LVIF_STATE) == 0 {
        return;
    }
    let idx = nmlv.iItem as usize;
    let Some(rule_id) = state.rows.get(idx).cloned() else {
        return;
    };
    let old_img = (nmlv.uOldState & LVIS_STATEIMAGEMASK) >> 12;
    let new_img = (nmlv.uNewState & LVIS_STATEIMAGEMASK) >> 12;
    if old_img != new_img {
        if new_img == 2 {
            state.checked.insert(rule_id.clone());
        } else {
            state.checked.remove(&rule_id);
        }
        state.update_buttons();
    }
    if (nmlv.uNewState & LVIS_SELECTED) != 0 && (nmlv.uOldState & LVIS_SELECTED) == 0 {
        if let Some(g) = state.groups.iter().find(|g| g.rule_id == rule_id) {
            let detail = g.detail_text();
            state.set_detail(&detail);
        }
    }
}

fn on_column_click(state: &mut AppState, lparam: LPARAM) {
    let sub = unsafe { (*(lparam as *const NMLISTVIEW)).iSubItem };
    match sub {
        0 => {
            state.sort_mode = if state.sort_mode == SortMode::RuleAsc {
                SortMode::RuleDesc
            } else {
                SortMode::RuleAsc
            };
        }
        2 => {
            state.sort_mode = if state.sort_mode == SortMode::SeverityDesc {
                SortMode::SeverityAsc
            } else {
                SortMode::SeverityDesc
            };
        }
        _ => return,
    }
    sort_groups(&mut state.groups, state.sort_mode);
    state.populate_list();
    state.set_status(&format!("已按{}排序", state.sort_mode.label()));
}

fn open_report_dir(state: &mut AppState) {
    let dir = reports_root();
    if let Err(e) = std::fs::create_dir_all(&dir) {
        show_message(
            state.hwnd,
            &format!("无法创建报告目录 {}：{e}", dir.display()),
            "WinSweeper",
            MB_OK | MB_ICONERROR,
        );
        return;
    }
    let verb = wide("open");
    let file = wide("explorer.exe");
    let params = if let Some(p) = state.last_report.as_ref().filter(|p| p.exists()) {
        wide(&format!("/select,\"{}\"", p.display()))
    } else {
        wide(&dir.to_string_lossy())
    };
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (result as isize) <= 32 {
        show_message(
            state.hwnd,
            &format!("无法打开报告目录：{}", dir.display()),
            "WinSweeper",
            MB_OK | MB_ICONERROR,
        );
    }
}

fn open_last_report(state: &mut AppState) {
    let Some(path) = state.last_report.clone() else {
        show_message(
            state.hwnd,
            "尚无清理报告。完成一次清理后可在此查看 JSON 报告文件。",
            "WinSweeper",
            MB_OK | MB_ICONINFORMATION,
        );
        return;
    };
    if !path.exists() {
        show_message(
            state.hwnd,
            &format!("报告文件不存在：\n{}", path.display()),
            "WinSweeper",
            MB_OK | MB_ICONERROR,
        );
        return;
    }
    let verb = wide("open");
    let file = wide(&path.to_string_lossy());
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (result as isize) <= 32 {
        show_message(
            state.hwnd,
            &format!("无法打开报告文件：\n{}", path.display()),
            "WinSweeper",
            MB_OK | MB_ICONERROR,
        );
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let state_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
    if msg == WM_CREATE {
        if lparam == 0 {
            return -1;
        }
        let cs = &*(lparam as *const CREATESTRUCTW);
        let ptr = cs.lpCreateParams as *mut AppState;
        // AppState 由 CreateWindowExW 的 lpParam 传入；空指针或未对齐指针直接让创建失败，避免解引用崩溃。
        if ptr.is_null() || (ptr as usize) % std::mem::align_of::<AppState>() != 0 {
            return -1;
        }
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, ptr as isize);
        (*ptr).hwnd = hwnd;
        create_controls(&mut *ptr);
        return 0;
    }
    if state_ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let state = &mut *state_ptr;
    match msg {
        WM_SIZE => {
            layout_controls(state);
            0
        }
        WM_GETMINMAXINFO => {
            let mmi = &mut *(lparam as *mut MINMAXINFO);
            mmi.ptMinTrackSize.x = state.s(920);
            mmi.ptMinTrackSize.y = state.s(670);
            0
        }
        WM_COMMAND => {
            let id = wparam & 0xFFFF;
            let code = ((wparam >> 16) & 0xFFFF) as u32;
            if code == BN_CLICKED {
                match id {
                    IDC_SCAN => start_scan(state),
                    IDC_SELECT_ALL => set_all_checked(state, true),
                    IDC_SELECT_NONE => set_all_checked(state, false),
                    IDC_CLEAN => start_clean(state),
                    IDC_ELEVATE => {
                        if prompt_elevation(state, false) {
                            DestroyWindow(hwnd);
                        }
                    }
                    IDC_OPEN_DIR => open_report_dir(state),
                    IDC_OPEN_REPORT => open_last_report(state),
                    _ => {}
                }
            }
            0
        }
        WM_NOTIFY => {
            let nmhdr = &*(lparam as *const NMHDR);
            if nmhdr.idFrom == IDC_LIST {
                match nmhdr.code {
                    LVN_ITEMCHANGED => on_item_changed(state, lparam),
                    LVN_COLUMNCLICK => on_column_click(state, lparam),
                    _ => {}
                }
            }
            0
        }
        WM_APP_SCAN_DONE => {
            on_scan_done(state);
            0
        }
        WM_APP_CLEAN_PROGRESS => {
            on_clean_progress(state);
            0
        }
        WM_APP_CLEAN_DONE => {
            on_clean_done(state);
            0
        }
        WM_CLOSE => {
            if state.cleaning {
                state.set_status("清理正在进行，请等待完成后再关闭窗口…");
                state.append_log("\n清理正在进行中，请等待完成后再关闭窗口。\n");
                return 0;
            }
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn last_error() -> u32 {
    unsafe { GetLastError() }
}

fn show_fatal_message(text: &str) {
    let t = wide(text);
    let c = wide("WinSweeper 启动失败");
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            t.as_ptr(),
            c.as_ptr(),
            MB_OK | MB_ICONERROR | MB_TOPMOST,
        );
    }
}

fn show_panic_message(text: &str) {
    let t = wide(text);
    let c = wide("WinSweeper 内部错误");
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            t.as_ptr(),
            c.as_ptr(),
            MB_OK | MB_ICONERROR | MB_TOPMOST,
        );
    }
}

fn install_panic_hook(fallback_log: Option<PathBuf>) {
    std::panic::set_hook(Box::new(move |info| {
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "未知 panic 负载".to_string()
        };
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "未知位置".to_string());
        log_startup(&format!("panic: payload={payload}; location={location}"));
        let path = startup_log_path().or_else(|| fallback_log.clone());
        show_panic_message(&format_panic_message(&payload, &location, path.as_deref()));
        // 释放版 panic=abort；调试版 panic 默认只终止当前线程，这里统一退出，避免留下半失效窗口。
        std::process::exit(101);
    }));
}

/// 动态加载 user32 的新 DPI API：旧 Windows 10 缺少这些导出时退回 96 DPI，而不是因静态导入无法启动。
fn setup_dpi_awareness() -> (u32, String) {
    let user32 = wide("user32.dll");
    let module = unsafe { GetModuleHandleW(user32.as_ptr()) };
    if module.is_null() {
        return (
            96,
            format!(
                "user32 module unavailable (last-error={}); fallback=96",
                last_error()
            ),
        );
    }
    let mut notes: Vec<String> = Vec::new();
    let set_proc = unsafe { GetProcAddress(module, b"SetProcessDpiAwarenessContext\0".as_ptr()) };
    match set_proc {
        Some(proc_fn) => {
            // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4；旧系统没有该导出时不会走到这里。
            let set: unsafe extern "system" fn(isize) -> i32 =
                unsafe { std::mem::transmute(proc_fn) };
            if unsafe { set(-4) } != 0 {
                notes.push("SetProcessDpiAwarenessContext=per-monitor-aware-v2".to_string());
            } else {
                notes.push(format!(
                    "SetProcessDpiAwarenessContext failed (last-error={})",
                    last_error()
                ));
            }
        }
        None => notes.push("SetProcessDpiAwarenessContext unavailable".to_string()),
    }
    let dpi = match unsafe { GetProcAddress(module, b"GetDpiForSystem\0".as_ptr()) } {
        Some(proc_fn) => {
            let get_dpi: unsafe extern "system" fn() -> u32 =
                unsafe { std::mem::transmute(proc_fn) };
            let value = unsafe { get_dpi() };
            if value == 0 {
                notes.push("GetDpiForSystem returned 0; fallback=96".to_string());
                96
            } else {
                notes.push(format!("GetDpiForSystem={value}"));
                value
            }
        }
        None => {
            notes.push("GetDpiForSystem unavailable; fallback=96".to_string());
            96
        }
    };
    (dpi, notes.join("; "))
}

fn init_common_controls() -> bool {
    let mut icc: windows_sys::Win32::UI::Controls::INITCOMMONCONTROLSEX = unsafe { zeroed() };
    icc.dwSize = size_of::<windows_sys::Win32::UI::Controls::INITCOMMONCONTROLSEX>() as u32;
    icc.dwICC = windows_sys::Win32::UI::Controls::ICC_LISTVIEW_CLASSES
        | windows_sys::Win32::UI::Controls::ICC_PROGRESS_CLASS
        | windows_sys::Win32::UI::Controls::ICC_STANDARD_CLASSES;
    unsafe { InitCommonControlsEx(&icc) != 0 }
}

/// 显示窗口并尽量置前：正常一次 SetForegroundWindow；失败时短暂 topmost 切回再试一次。
fn present_window(hwnd: HWND) -> String {
    unsafe {
        ShowWindow(hwnd, SW_SHOWNORMAL);
        UpdateWindow(hwnd);
        if IsWindowVisible(hwnd) == 0 {
            ShowWindow(hwnd, SW_SHOWNORMAL);
        }
        let method = if SetForegroundWindow(hwnd) != 0 {
            "SetForegroundWindow".to_string()
        } else {
            let flags = SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW;
            SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, flags);
            SetWindowPos(hwnd, HWND_NOTOPMOST, 0, 0, 0, 0, flags);
            if SetForegroundWindow(hwnd) != 0 {
                "topmost-toggle+SetForegroundWindow".to_string()
            } else {
                "SetForegroundWindow failed".to_string()
            }
        };
        format!(
            "visible={}; foreground={method}",
            IsWindowVisible(hwnd) != 0
        )
    }
}

/// 打开图形界面并运行消息循环；返回进程退出码。
pub fn run_gui(rules_path: Option<PathBuf>, exclude: Vec<String>) -> i32 {
    let log_path = init_startup_log();
    install_panic_hook(log_path.clone());
    log_startup(&format!(
        "startup-begin: version={TOOL_VERSION} pid={}",
        std::process::id()
    ));
    match std::env::current_exe() {
        Ok(path) => log_startup(&format!("executable: {}", path.display())),
        Err(e) => log_startup(&format!("executable: <unavailable: {e}>")),
    }

    let (dpi, dpi_notes) = setup_dpi_awareness();
    log_startup(&format!("dpi: {dpi_notes}; effective-dpi={dpi}"));
    if init_common_controls() {
        log_startup("common-controls: ok");
    } else {
        log_startup(&format!(
            "common-controls: failed; last-error={}",
            last_error()
        ));
    }

    let hinstance = module_handle();
    let class_name = wide("WinSweeperGuiClass");
    let font: HFONT = unsafe { GetStockObject(DEFAULT_GUI_FONT) };
    let wc = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(window_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: std::ptr::null_mut(),
        hCursor: unsafe { LoadCursorW(std::ptr::null_mut(), IDC_ARROW) },
        hbrBackground: (COLOR_BTNFACE + 1) as usize as HBRUSH,
        lpszMenuName: std::ptr::null(),
        lpszClassName: class_name.as_ptr(),
        hIconSm: std::ptr::null_mut(),
    };
    if unsafe { RegisterClassExW(&wc) } == 0 {
        let err = last_error();
        let message = format_startup_error(
            "无法注册窗口类",
            "RegisterClassExW",
            Some(err),
            log_path.as_deref(),
        );
        log_startup(&format!(
            "startup-failed: step=register-class last-error={err}"
        ));
        show_fatal_message(&message);
        return 2;
    }
    log_startup("register-class: ok");

    let scale = |px: i32| -> i32 { ((px as f64) * (dpi as f64) / 96.0).round() as i32 };
    let style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN;
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: scale(1120),
        bottom: scale(800),
    };
    unsafe {
        AdjustWindowRectEx(&mut rect, style, 0, 0);
    }
    let title = format!("WinSweeper 净窗 v{TOOL_VERSION} — 按勾选清理流氓软件");
    let title_w = wide(&title);
    let state_ptr = Box::into_raw(Box::new(AppState::new(rules_path, exclude, dpi, font)));
    if state_ptr.is_null() || (state_ptr as usize) % std::mem::align_of::<AppState>() != 0 {
        let message = format_startup_error(
            "窗口状态指针校验失败",
            "Box::into_raw",
            None,
            log_path.as_deref(),
        );
        log_startup("startup-failed: step=app-state-pointer-check");
        show_fatal_message(&message);
        return 4;
    }
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            title_w.as_ptr(),
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            rect.right - rect.left,
            rect.bottom - rect.top,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinstance,
            state_ptr as *const std::ffi::c_void,
        )
    };
    if hwnd.is_null() {
        let err = last_error();
        let message = format_startup_error(
            "无法创建主窗口",
            "CreateWindowExW",
            Some(err),
            log_path.as_deref(),
        );
        log_startup(&format!(
            "startup-failed: step=create-window last-error={err}"
        ));
        unsafe {
            drop(Box::from_raw(state_ptr));
        }
        show_fatal_message(&message);
        return 3;
    }
    log_startup("create-window: ok");

    let stored = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if stored == 0 || stored != state_ptr as isize {
        let message = format_startup_error(
            "窗口状态指针校验失败（AppState 未正确绑定）",
            "GetWindowLongPtrW",
            None,
            log_path.as_deref(),
        );
        log_startup(&format!(
            "startup-failed: step=app-state-pointer stored={stored} expected={}",
            state_ptr as isize
        ));
        show_fatal_message(&message);
        if stored == 0 {
            unsafe {
                DestroyWindow(hwnd);
                drop(Box::from_raw(state_ptr));
            }
        }
        return 4;
    }

    let presentation = present_window(hwnd);
    log_startup(&format!("show-window: {presentation}"));
    unsafe {
        start_scan(&mut *state_ptr);
    }
    log_startup("startup-complete: message-loop");
    unsafe {
        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        let code = msg.wParam as i32;
        log_startup(&format!("shutdown: exit-code={code}"));
        drop(Box::from_raw(state_ptr));
        code
    }
}
