# WinSweeper（净窗）

> 用 Rust 编写的 Windows 10 / 11 流氓软件、捆绑软件与广告组件清理工具。

WinSweeper 按**明确的签名规则**（厂商 / 产品名 / 安装路径 / 启动项 / 计划任务 / 服务 / 残留目录 / 注册表键）找出常被诟病的“全家桶”与推广组件。它**先只读扫描、默认演练，确认后才会执行清理**；不需要安装，下载解压后即可运行（日常双击 `winsweeper.exe`），全程不联网、不上传任何数据。

> 当前发布：`v0.4.2`，目标平台 Windows 10 / 11 x64。`v0.4.2` 修复 v0.4.1 在 Windows 10 / 11 实机“启动即 `0xc0000005`（访问冲突，无输出、无日志）”的崩溃：Rust 1.101.0 的 `x86_64-pc-windows-gnu` 默认启用 native TLS（`gs:[0x58]` / `_tls_index`），与当前 MinGW-w64 运行库不兼容，程序在进入用户代码前就崩溃；现通过 `rust-toolchain.toml` 固定 Rust 1.100.0（仍走 emulated TLS），CI 在 Ubuntu 上用默认 MinGW 交叉编译后，于真实 `windows-latest` runner 上实际运行 `winsweeper-cli.exe --version`、`list-rules --json` 与 GUI 启动并校验 `startup.log`；`v0.4.2` 的功能、按勾选清理与全部安全逻辑与 v0.4.1 一致。内置 25 条规则：在原有 2345、360、金山毒霸、猎豹浏览器、鲁大师、快压、驱动人生、驱动精灵 8 条基础上，新增小鸟壁纸、元气桌面、小智桌面、布丁全家桶、Flash 中心、迅读 PDF、小黑记事本/小鱼便签、鲁大师系推广产品、驱动总裁、WiFi 万能钥匙、搜狗系、腾讯电脑管家、QQ 浏览器、百度安全、迅雷、瑞星杀毒、金山 PDF，并扩展了 2345 好压与 360 画报匹配。`v0.4.1` 修复 v0.4.0 实机反馈“下载 winsweeper.exe 后打开，出现黑色 CMD 框后，无反应”：默认 `winsweeper.exe` 改为 Windows GUI 子系统（PE subsystem=2），双击从启动起不再创建任何控制台窗口；带参数的 CLI 兼容保留，并新增控制台子系统 `winsweeper-cli.exe` 供脚本/批处理使用；启动失败或 panic 会写诊断日志并弹窗提示。`v0.4.0` 的默认图形界面、按勾选清理与全部安全逻辑保持不变。

---

## 亮点

- **默认安全**：`scan` 永远只读；`clean` 不加 `--apply` 只打印计划，不改动系统。
- **双击无黑框 + 可诊断**：`winsweeper.exe` 是 GUI 子系统程序，双击只显示图形窗口；`winsweeper-cli.exe` 保留标准控制台程序语义；启动失败会弹窗显示错误码与日志路径，启动日志写入 `%ProgramData%\WinSweeper\logs\startup.log`（不可写时自动回退）。
- **图形界面 + 按勾选清理**：Windows 无参数启动进入中文 GUI；先只读扫描列出全部检测到的软件家族（默认全部未勾选），确认后严格只清理勾选项，未勾选项不执行卸载/删除/结束进程/清理 Shell 扩展或登记待补删；清理后自动复扫，状态区分“已清理勾选项，仍有未勾选项”与“全部干净”。
- **执行前确认 + 自动提权**：`clean --apply` 会列出全部动作并要求输入 `yes`；可在 UAC 窗口确认后自动以管理员身份继续。GUI 未提权时有明确提示与“以管理员身份重新启动”入口，UAC 取消不执行任何清理。
- **可回退**：执行前尽量创建系统还原点；所有被删的注册表键先 `reg export` 备份，启动文件夹项目会复制备份到 `%ProgramData%\WinSweeper\backups\`。
- **宁可漏报，不误删**：只按明确签名匹配，不做启发式猜测；系统关键进程 / 服务 / 计划任务有硬编码白名单；路径与注册表清理经过双重安全校验（加载规则时 + 真正删除前）。
- **安全删除**：删除目录时不跟随符号链接 / 目录联接（junction）等重解析点；只删链接本身；受保护的系统目录、用户资料目录（桌面、文档、下载、开始菜单等）一律拒绝。
- **规则可审计、可扩展**：内置规则是可读的 TOML（[`rules/rogue-software.toml`](rules/rogue-software.toml)），支持 `--rules` 使用自定义规则、`--exclude` / `--only` 精细选择。
- **中文报告**：终端报告 + 可用 `--report` / `--json` 输出 JSON，便于留存或二次处理。
- **彻底清理与防复活**：先结束进程树，再**禁用服务并清除失败重启恢复动作**、停止并删除服务，接着删除计划任务、启动项，再运行官方卸载器，最后清理残留卸载信息项、注册表与目录。被占用/删不掉的文件不会静默跳过：会记录到报告并写入 `PendingFileRenameOperations` 与 `%ProgramData%\WinSweeper\pending-cleanup.json`，重启后或下次扫描继续补删。`clean --apply` 结束后会自动复扫，`clean --verify` 可随时只读复核。规则覆盖更新器/守护进程、壁纸类自启与静默安装计划任务、`%TEMP%` 下的厂商专属安装缓存。

## 图形界面（Windows 默认模式）

在 Windows 10/11 上直接双击 `winsweeper.exe`（或在 PowerShell / cmd 中不带参数运行）即可打开中文图形界面；GUI 子系统程序不创建控制台窗口：

1. **自动只读扫描**：窗口打开后立即在后台线程扫描，状态显示“正在扫描…”，界面不卡死；扫描完成后按 `rule_id`（一个软件家族一行）列出全部检测到的流氓软件，显示软件名/规则 ID、类别、严重度、命中对象数量与摘要（已安装程序及安装位置、启动项、计划任务、服务、进程、残留路径等）以及 caution 提示。选中某一行可在下方详情区查看该软件全部命中项。
2. **按勾选清理**：每行前有复选框，**默认全部未勾选**；可用“全选 / 取消全选”，点击“软件名”或“严重度”列标题可按规则或严重度排序。清理按钮显示“清理已勾选（N 项）”，未勾选任何项时按钮禁用。点击后弹出确认框，列出将清理的已勾选软件名并明确提示“未勾选项不会被清理”，确认后才开始执行。
3. **管理员权限（UAC）**：未提权时界面顶部会显示提示和“以管理员身份重新启动”按钮；点击清理也会提示请求管理员权限。UAC 取消时不执行任何清理并在界面说明原因；提权后新窗口会重新扫描。
4. **清理与进度**：清理在后台线程执行，显示阶段进度（还原点 → 备份 → 按防复活顺序逐项清理 → Shell 扩展 → 复扫 → 写报告）；仍沿用还原点（失败时警告、不静默跳过）、备份失败中止与全部安全校验。
5. **结果与自动复扫**：完成后在“结果与日志”区显示成功/失败/跳过数量、待重启/下次扫描补删项、警告、失败动作与还原点/备份/报告路径；列表自动按全量规则复扫结果刷新：已清理的消失，未勾选项仍在且保持未勾选，勾选但清理失败/待重启的项仍可见。状态栏区分“已清理勾选项，仍有未勾选项”和“全部干净”；无命中时显示“未发现流氓软件”。
6. **报告**：清理报告按既有默认路径写入 `%ProgramData%\WinSweeper\reports\clean-*.json`（JSON），可用“打开报告目录”或“查看报告”打开。

图形界面只清理已勾选 `rule_id` 对应的全部命中项：执行前先按勾选筛选；Shell 扩展清理只使用已勾选项的目录，待重启补删登记也只来自已勾选项；清理后复扫仅只读列出剩余项，不会把未勾选项纳入清理。`winsweeper ui` 可显式打开界面，并支持全局 `--rules <FILE>` / `--exclude <RULE_ID>`。

**可执行文件与无黑框说明**

- `winsweeper.exe`：Windows GUI 子系统（release 与 debug 均为 PE subsystem=2）。日常双击或直接运行（无参数）只创建图形窗口，不再创建控制台窗口，也不依赖 `ShowWindow` / `FreeConsole` 隐藏黑框。
- `winsweeper-cli.exe`：Windows 控制台子系统（PE subsystem=3），走同一套 CLI 参数与共享库，专门供 cmd / PowerShell 批处理、管道、重定向与 CI 脚本使用，保留“等待到结束”、`%ERRORLEVEL%` / `$LASTEXITCODE`、交互输入与退出码语义。
- `winsweeper.exe` 带参数仍然兼容（`scan`、`list-rules`、`clean`、`clean --apply`、`clean --verify`、`ui`、`--help`、`--version` 等）：启动时调用 `AttachConsole(ATTACH_PARENT_PROCESS)` 附加父控制台，仅在 `GetStdHandle` 为 NULL / INVALID_HANDLE_VALUE 时打开 `CONOUT$` / `CONIN$` 并 `SetStdHandle`，已重定向或管道传入的句柄保持不变；`winsweeper.exe ui` 直接进入 GUI。注意 GUI 子系统程序在 cmd / PowerShell 中不会被批处理等待，脚本请优先使用 `winsweeper-cli.exe`；`winsweeper.exe scan > out.txt` 等重定向仍可用。在没有父控制台且没有重定向输出时（例如从资源管理器用带参数快捷方式启动），会弹出提示框说明改用 `winsweeper-cli.exe`，不会崩溃或静默退出。

**启动失败与诊断日志**：GUI 启动阶段记录版本、时间、进程号、可执行文件路径、DPI 动态加载结果、公共控件初始化、窗口类注册、主窗口创建、`AppState` 指针校验、窗口显示/置前、扫描启动/完成与退出码到 `%ProgramData%\WinSweeper\logs\startup.log`；该位置不可写时依次回退到 `%LOCALAPPDATA%\WinSweeper\startup.log`、`%TEMP%\WinSweeper\startup.log`。`RegisterClassExW` / `CreateWindowExW` 失败或 `AppState` 指针校验失败时，用 `MessageBoxW` 显示失败步骤、Windows 错误码与日志路径并返回非 0；GUI 入口安装 panic hook，panic 同样写日志并弹窗。`SetProcessDpiAwarenessContext` 与 `GetDpiForSystem` 通过 `GetProcAddress` 动态加载，缺失时退回 96 DPI，避免旧版 Windows 10 因静态导入新 API 无法启动。

## 命令行模式（快速上手）

把发布包里的 `winsweeper.exe` 与 `winsweeper-cli.exe` 放到同一目录；日常使用直接双击 `winsweeper.exe`，在终端/脚本中使用 `winsweeper-cli.exe`。打开终端（PowerShell 或 cmd）：

```powershell
# 1. 只读扫描：看看机器上有什么
.\winsweeper-cli.exe scan

# 2. 演练：查看清理计划，不改动系统
.\winsweeper-cli.exe clean

# 3. 真正执行：会自动请求管理员权限（UAC），先确认再清理
.\winsweeper-cli.exe clean --apply

# 4. 清理完成后（尤其是提示需要重启时）重启 Windows，再复核是否还有残留
.\winsweeper-cli.exe clean --verify
```

常见用法：

```powershell
# 只想清理 2345，保留 360
.\winsweeper-cli.exe clean --only 2345-suite --apply

# 跳过某条规则（例如你还需要鲁大师测温）
.\winsweeper-cli.exe scan --exclude ludashi

# 清理后只读校验（有残留时退出码 4）
.\winsweeper-cli.exe clean --verify --report .\verify.json

# 导出 JSON 报告
.\winsweeper-cli.exe scan --json --report .\scan.json

# 查看规则库
.\winsweeper-cli.exe list-rules
```

> 旧命令仍兼容：`winsweeper.exe scan`、`winsweeper.exe clean --apply`、`winsweeper.exe ui` 等带参数运行会附加父控制台执行；批处理和需要严格等待退出码的脚本请使用 `winsweeper-cli.exe`。

> **安全提示**：`360-suite`、`kingsoft-antivirus`、`tencent-pcmanager`、`baidu-security`、`rising-antivirus` 会卸载安全防护软件；`sogou-suite` 会移除搜狗输入法（清理前请先装好替代输入法）；`xunlei` 是主流下载工具、`kingsoft-pdf` 可能被办公场景依赖。使用前请先 `scan` 与演练确认，必要时用 `--exclude` 跳过。`flash-center` 的组件位于受保护的系统目录，只通过服务/进程/启动项/计划任务处理，不做路径清理。第一次使用建议先在虚拟机或系统还原点保护下运行。

## 命令与参数

| 命令 / 参数 | 说明 |
| --- | --- |
| `winsweeper.exe`（Windows 无参数） | 打开图形界面（默认模式）：只读扫描 → 按勾选清理 → 自动复扫；GUI 子系统，无控制台黑框 |
| `winsweeper.exe ui` / `winsweeper-cli.exe ui` | 显式打开图形界面（支持全局 `--rules` / `--exclude`）；`winsweeper.exe ui` 不创建控制台 |
| `winsweeper-cli.exe scan`（旧 `winsweeper.exe scan` 仍兼容） | 只读扫描（文本模式）；列出每条规则命中的已安装程序、启动项、计划任务、服务、运行中进程、残留文件与注册表键 |
| `scan --json` | 输出 JSON 格式的扫描报告 |
| `scan --report <FILE>` | 同时把 JSON 报告写入文件 |
| `winsweeper-cli.exe clean` | **演练**：展示清理计划与动作说明，不改动系统 |
| `clean --apply` | 真正执行清理：确认 → 自动提权 → 还原点 → 备份 → 防复活顺序执行 → 自动清理后复扫 |
| `clean --apply --yes` | 跳过交互确认（适合脚本；仍需管理员权限） |
| `clean --verify` | **只读校验**：重新扫描并检查是否仍有残留 / 待重启补删项；不修改系统（仅修剪已解决的清单项），有残留时退出码 `4`；不能与 `--apply` 同时使用 |
| `clean --apply` 后自动复扫 | 结果写入终端与 JSON 报告的 `post_clean_rescan` 字段；仍有待重启补删/残留时退出码为 `3` 或 `4` |
| `--only <RULE_ID>` | 只清理指定规则（可重复，仅 `clean`） |
| `--exclude <RULE_ID>` | 跳过指定规则（可重复，全局参数） |
| `--rules <FILE>` | 使用外部规则文件替代内置规则库（全局参数） |
| `--no-restore-point` | 不创建系统还原点 |
| `--require-restore-point` | 还原点创建失败时中止清理（默认只警告并继续） |
| `--no-backup` | 不备份注册表与启动项（**不推荐**；默认备份失败会中止清理） |
| `--no-elevate` | 不自动请求管理员权限（需要你自行以管理员身份运行终端） |
| `--timeout <SECS>` | 单个卸载程序的最长等待秒数，默认 `180` |
| `clean --report <FILE>` | 把 JSON 清理/校验报告写入文件（`--apply` 默认写入 `%ProgramData%\WinSweeper\reports\clean-*.json`，`--verify` 默认写入 `verify-*.json`） |
| `winsweeper-cli.exe list-rules [--json]` | 列出规则库（ID、级别、类别、说明、注意事项） |
| `-h` / `--help`、`-V` / `--version` | 帮助与版本 |

**退出码**

| 退出码 | 含义 |
| ---: | --- |
| `0` | 扫描完成 / 演练完成 / 用户取消 / 清理全部成功（或全部跳过） |
| `1` | 参数错误、规则错误、非 Windows 系统、无法提权、备份目录不可写等致命错误 |
| `3` | `clean --apply` 已执行，但至少有一项动作失败，或已登记待重启删除/下次扫描补删项（详见报告中的 `failed` 与 `pending_reboot`） |
| `4` | `clean --verify` 或清理后自动复扫发现仍有残留 / 待补删项（重启后复核，必要时再次 `clean --apply` 补删） |

## 内置规则

| 规则 ID | 名称 | 级别 | 类别 | 说明 |
| --- | --- | :---: | --- | --- |
| `2345-suite` | 2345 软件全家桶 | 高 | 广告软件 | 2345 看图王、好压/HaoZip、输入法、浏览器、安全卫士、软件管家等；常捆绑并带弹窗推广 |
| `birdwallpaper` | 小鸟壁纸（BirdWallpaper） | 高 | 广告软件 | 小鸟壁纸（与 360 壁纸/360 画报同源）常静默安装并推送锁屏/桌面广告；排在 360 规则之前 |
| `360-suite` | 360 安全软件全家桶 | 高 | 不想要的安全软件 | 360 安全卫士/杀毒/浏览器/软件管家/驱动大师、360 壁纸/360 画报、`masterwallpaper.exe` 等；**清理前确认已有替代防护** |
| `kingsoft-pdf` | 金山 PDF | 中 | 捆绑软件 | 金山 PDF（WPS PDF 独立版）常被捆绑推广；只匹配 Kingsoft PDF 目录，不影响 WPS Office |
| `kingsoft-antivirus` | 金山毒霸 | 高 | 不想要的安全软件 | 金山毒霸及常驻组件；**清理前确认已有替代防护**；不影响 WPS Office |
| `yuanqi-desktop` | 元气桌面 / 元气壁纸 | 中 | 广告软件 | 猎豹系 kdesk 桌面/壁纸组件，常驻并推送广告；不使用 `*豹趣*` 发布者通配 |
| `liebao-browser` | 猎豹浏览器 | 中 | 捆绑软件 | 常随其他软件捆绑安装的浏览器 |
| `ludashi-network` | 鲁大师系关联推广产品 | 高 | 广告软件 | TabXExplorer、小蓝鸽、大力文件粉碎、DXRepair、花瓣护眼、DataLock、Browser Guard、C 盘瘦身、AI 智能磁盘清理、重复文件清理、手机模拟大师；只按精确产品名匹配 |
| `ludashi` | 鲁大师（Ludashi） | 中 | 潜在不受欢迎程序 | 硬件检测/跑分工具，弹窗与常驻较多 |
| `kuaizip` | 快压（KuaiZip） | 中 | 广告软件 | 压缩软件，安装包与更新组件常带推广 |
| `driverlife` | 驱动人生 | 中 | 潜在不受欢迎程序 | 驱动管理工具，带资讯弹窗与推荐 |
| `drivergenius` | 驱动精灵 | 中 | 潜在不受欢迎程序 | 驱动管理工具，带资讯弹窗与推荐 |
| `xiaozhi-desktop` | 小智桌面 / 小智壁纸 / 小智双核浏览器 | 中 | 广告软件 | Cqttech 小智系列，常捆绑、开机自启并推送桌面推广 |
| `pudding-suite` | 布丁全家桶（桌面/压缩/购物助手等） | 高 | 捆绑软件 | 布丁桌面/压缩/跳跳、值购助手、智能云输入法、蒲公英 WiFi、柚子壁纸、麦家购物助手、万能压缩等 |
| `flash-center` | Flash 中心 / FlashHelperService | 高 | 广告软件 | Flash 中心/大厅/助手及常驻服务；位于受保护 SysWOW64 目录，只清服务/进程/启动项/计划任务，不做路径清理 |
| `xundu-pdf` | 迅读 PDF 大师 / 迅读 PDF 转换器 | 中 | 广告软件 | 常作为推广组件被捆绑安装并常驻后台（`MasterPDF` 目录、`pdfServer.exe`） |
| `heinote-xiaoyu` | 小黑记事本 / 小鱼便签 | 中 | 广告软件 | 小黑记事本、小鱼便签/小鱼桌面便签常被捆绑或弹窗推广 |
| `drvceo` | 驱动总裁（DrvCeo） | 中 | 潜在不受欢迎程序 | SysCeo 驱动总裁，捆绑安装并带推广推荐 |
| `wifimasterkey` | WiFi 万能钥匙 | 中 | 潜在不受欢迎程序 | Windows 版常带弹窗广告与后台常驻 |
| `sogou-suite` | 搜狗输入法 / 搜狗浏览器 / 搜狗壁纸 | 中 | 潜在不受欢迎程序 | 搜狗系推广与云控配置问题；**清理输入法前请先安装替代输入法** |
| `tencent-pcmanager` | 腾讯电脑管家 / 腾讯软件管理 | 高 | 不想要的安全软件 | 安全防护/软件管理软件；**清理前确认已有替代防护**；不使用 `*腾讯*` 发布者通配 |
| `qq-browser` | QQ 浏览器 | 中 | 捆绑软件 | 常捆绑安装并带导航推广；不使用 `*腾讯*` 发布者通配 |
| `baidu-security` | 百度卫士 / 百度杀毒 / 百度浏览器 | 高 | 不想要的安全软件 | 百度安全与浏览器组件；**清理前确认已有替代防护**；不使用 `*百度*` 发布者通配 |
| `xunlei` | 迅雷 / 迅雷影音 / 迅雷看看 | 中 | 捆绑软件 | 主流下载工具，广告/弹窗投诉较多，非典型恶意；可 `--exclude` 排除 |
| `rising-antivirus` | 瑞星杀毒 | 高 | 不想要的安全软件 | 瑞星安全软件；**清理前确认已有替代防护** |

每条规则都完整填写了 `cleanup` 的六类持久化入口：`startup`（`Run`/`RunOnce` 与启动文件夹）、`tasks`（计划任务）、`services`（系统服务）、`processes`（进程/守护/更新器）、`paths`（安装目录、数据缓存与 `%TEMP%` 下的厂商专属安装缓存）、`registry_keys`（卸载项之外的厂商残留注册表键）。唯一例外是 `flash-center`：其组件位于受保护的系统目录 `C:\Windows\SysWOW64\Macromed\Flash`，`cleanup.paths` 按设计保持为空，只通过卸载注册表项、服务、进程、启动项、计划任务与厂商注册表键清理，安全校验没有任何放宽。

规则还覆盖了防静默重装常见入口：360 的 `LiveUpdate360.exe` / `360Update` 服务与 `\360safe\360SafeLiveUpdate`、`\360safe\360SafeUpdateTask` 任务；小鸟壁纸的 `birdwatcher.exe` 守护进程、`BirdWallpaper` 服务与静默/智能安装任务；鲁大师的 `LudashiService`/`LudashiUpdate`，`LDSGameMaster`/`TabXExplorer` 等关联产品的服务、启动项、计划任务与注册表；小黑记事本的 `HEINOTEUPDATE` 服务；布丁的 `PDService`/`PDLauncher` 守护；迅读的 `XunDuUpdateService`/`pdfServer.exe` 等。上述名称依据公开安全报告、卸载排障资料与社区样本整理，尚未在真实 Windows 10/11 上逐条实机验证，详见 `rules/rogue-software.toml` 中各规则注释与 `docs/RULES.md`。

> 规则依据公开安全厂商报告（如火绒安全 2025 年多份报告）、GitHub 规则库与社区“流氓软件”名单整理，来源写在 [`rules/rogue-software.toml`](rules/rogue-software.toml) 的 TOML 注释中。这些清单代表「常见会被用户视为流氓/捆绑软件」的整理，尤其是安全软件、输入法与主流下载工具属于主观取舍，不构成对其法律性质的判断；是否移除由你决定。

## 它如何保证安全

1. **规则校验**：加载规则时（内置或 `--rules`）检查模式宽度与清理目标。通配符只能出现在路径/注册表模式的最后一段，且通配符前至少要有 2 个固定字符；禁止指向系统组件、用户资料目录或 `Microsoft` 等关键注册表分支。
2. **默认演练**：`clean` 不加 `--apply` 不会改动任何东西；`--apply` 会先打印完整动作清单并要求输入 `yes`（`--yes` 可跳过）。
3. **最小权限流程**：不是管理员时自动通过 UAC 重新启动自身（追加 `--no-elevate` 防止循环）；UAC 被取消则不执行。
4. **还原点**：调用 `Checkpoint-Computer` 创建系统还原点。若系统保护未开启或 24 小时内已创建过，会明确提示失败原因；默认继续，加 `--require-restore-point` 可改为中止。
5. **备份**：所有将被删除的注册表键先用 `reg export` 导出到 `%ProgramData%\WinSweeper\backups\<时间>\registry\`；启动文件夹中的文件复制到同目录下 `startup\`。备份目录不可写时默认中止清理。
6. **系统对象白名单**：`explorer.exe`、`svchost.exe`、`WinDefend`、`\Microsoft\Windows\...` 计划任务等关键对象，即使规则写得很宽也不会被结束/删除。
7. **双重路径校验**：删除前再次规范化路径（统一斜杠、去掉末尾点与空格、拒绝 `..`、UNC、相对路径和通配符），拒绝：
   - 任何包含 `Windows`、`System32`、`SysWOW64`、`WinSxS`、`Microsoft`、`WindowsApps`、`Common Files` 等受保护段的路径；
   - `Program Files`、`ProgramData`、`Users`、用户主目录、`AppData` 等保护根本身及其祖先；
   - 桌面、文档、下载、图片、音乐、视频、OneDrive、开始菜单等用户资料目录内部的一切路径；
   - 盘符根目录下的第一层目录（至少需要盘符下两级）。
8. **不跟随重解析点**：递归删除目录时遇到符号链接、目录联接（junction）等只删除链接本身；启动文件夹项目必须直接位于当前用户或所有用户的 `Startup` 文件夹内才会被删。
9. **注册表清理限制**：规则只允许 `HKLM\SOFTWARE\...` / `HKCU\Software\...` 下的具体键，拒绝 `Microsoft`、`Windows`、`Policies`、`Classes` 等分支；删除前先备份。`Software\Classes` 不向规则开放；此外执行器在目录清理后会做一次**受限 Shell 扩展/右键菜单清理**：只枚举标准 `shellex\ContextMenuHandlers` 等容器，仅删除“CLSID 的 `InprocServer32`/`LocalServer32` 文件位于本次已清理规则目录内”的子键，逐项 `reg export` 备份后再删，不按通配删除 `Classes`，未指向已清理目录的扩展不会触碰。
10. **失败不静默跳过**：被占用/删除失败的路径会逐项记入报告；文件写入 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations`（重启后由系统删除），所有失败路径同时写入 `%ProgramData%\WinSweeper\pending-cleanup.json`，下次 `scan` / `clean --verify` / `clean --apply` 会重新列出并补删；已解决的清单项会自动修剪。
11. **清理后校验**：`clean --apply` 自动复扫并把剩余命中和待补删项写入报告；`clean --verify` 提供独立只读校验入口，退出码 `4` 明确表示仍有残留，便于重启后脚本化复核。

### 清理顺序（防复活优先）

1. **结束进程树**：先子进程后父进程结束整个进程树（不依赖单个 PID；系统关键进程白名单仍然生效）。
2. **停服务并删除服务**：先 `sc config <name> start= disabled` 禁用服务，清除失败重启/失败运行程序的恢复动作（`sc failure ... reset= 0 actions= ""`），再停止；超时未停止时按 `sc queryex` 的 PID 或映像名结束服务进程树后重试；最后 `sc delete`（驱动服务同样处理）。
3. **删除计划任务**：删除匹配到的更新/下载/静默安装/守护巡检任务。
4. **删除启动项**：删除 `Run`/`RunOnce` 值以及当前用户/所有用户“启动”文件夹中的项目（启动文件夹项目先备份）。
5. **走官方卸载器**：运行卸载程序（优先 `QuietUninstallString`；MSI 统一转为 `msiexec /x {GUID} /qn /norestart`）。卸载器返回成功后若卸载信息项仍在，会删除该残留卸载注册表项（已提前备份）。
6. **删除残留注册表与目录**：删除规则命中的残留注册表键，再删除残留目录/文件与被占用项登记；随后清理指向这些目录的 Shell 扩展/右键菜单注册项（仅标准处理器容器、逐项备份、严格按已清理目录匹配）。删除失败的路径不会中断其它清理，会登记到重启删除与下次扫描补删清单。
7. **校验**：`clean --apply` 自动复扫（`post_clean_rescan`）；重启后可随时运行 `clean --verify`，确认 `remaining_count == 0` 且 `pending_reboot` 为空才表示清理彻底通过。

### 卸载程序的现实情况

- 很多国产软件只提供交互式卸载器（无静默参数），执行时可能弹出卸载向导，需要你按提示点完；`--timeout` 默认 180 秒，超时后会结束该进程并标记为失败。
- 卸载器退出码为 0 时会删除残留的卸载信息项并在报告中注明；只有确实完成卸载才返回成功，非零退出码会记为失败并保留卸载项供你重试。
- 驱动/服务相关文件在重启前可能被占用，导致部分目录删除失败；程序会把这些文件登记到 `PendingFileRenameOperations`（重启后由系统删除）并把路径写入 `%ProgramData%\WinSweeper\pending-cleanup.json`。重启后运行 `clean --verify` 复核；若仍有目录残留，运行 `clean --apply` 再次补删（清单项也会在下次扫描中自动列出）。
- 本工具会清理已收录规则中的常驻更新器、守护进程、静默安装任务与安装缓存，降低卸载后自动重装/复活概率；但不会拦截未收录的第三方下载器主动重新下载安装，也不会修改组策略/浏览器主页。若复活源来自未收录的下载器，需要新增规则或手动移除。

## 自定义规则

规则文件是 TOML，格式见 [`docs/RULES.md`](docs/RULES.md)。最小示例：

```toml
schema_version = 1

[[rules]]
id = "example-bundler"
name = "示例捆绑软件"
vendor = "Example Corp"
category = "bundleware"
severity = "medium"
description = "示例：某捆绑安装的软件。"

[rules.match]
display_name = ["*ExampleJunk*"]
publisher = ["*Example Corp*"]

[rules.cleanup]
startup = ["*ExampleJunk*"]
tasks = ["*ExampleJunk*"]
processes = ["ExampleJunk*.exe"]
paths = ['%ProgramFiles(x86)%\ExampleJunk*', '%LOCALAPPDATA%\ExampleJunk*']
registry_keys = ['HKLM\SOFTWARE\WOW6432Node\ExampleJunk*', 'HKCU\Software\ExampleJunk*']
```

然后：

```powershell
.\winsweeper.exe --rules .\my-rules.toml scan
.\winsweeper.exe --rules .\my-rules.toml clean
```

> 自定义规则同样会经过安全校验；但规则是你自己写的，**请先运行 `scan` 与演练确认命中范围**，尤其注意不要用过宽的通配符。

## 从源码构建

代码本身的最低 Rust 版本为 1.74，但项目通过 `rust-toolchain.toml` **固定使用 Rust 1.100.0**（`rustup` 会自动安装该工具链及 `rustfmt`、`clippy`、`x86_64-pc-windows-gnu` 目标）。

> **为什么暂时固定 1.100.0**：Rust 1.101.0 起 `x86_64-pc-windows-gnu` 默认启用 native TLS（rust-lang/rust#159021，2026-10 合并），与当前 MinGW-w64 运行库（Ubuntu 24.04 的 GCC 13-posix / binutils 2.41 / mingw-w64 11.0.1）不兼容。交叉编译出的 exe 在 Windows 10/11 上启动即 `0xc0000005`：`std::thread::current::id::ID` 读取 TLS 时触发访问冲突，发生在任何用户输出/日志之前；仅把链接器换成新版 binutils 不会改变产物字节（实测除 PE 时间戳/校验和外完全相同）。1.100.0 仍使用 emulated TLS，可在真实 Windows 10/11 上正常启动。
>
> **何时移除固定**：当构建环境升级到满足新版 `windows-gnu` 要求的工具链（binutils ≥ 2.44 且配套更新的 MinGW-w64 运行库/GCC，或 Rust 侧修复该回归）后，先在真实 Windows 10/11（至少 19044/19045）上实际运行交叉编译产物，确认 `--version`、`list-rules --json` 正常且 GUI 启动不崩溃，再删除 `rust-toolchain.toml`，并同步更新 CI 中的 `toolchain: "1.100.0"` 与本说明。

```powershell
# Windows 10/11（MSVC 工具链，或 GNU 工具链）
cargo build --release
# 产物：target\release\winsweeper.exe（GUI 子系统）与 winsweeper-cli.exe（控制台子系统）

cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

从 Linux 交叉编译到 Windows（需要 `x86_64-w64-mingw32-gcc`，Debian/Ubuntu 包名 `gcc-mingw-w64-x86-64`）：

```bash
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu --bins
# 产物：target/x86_64-pc-windows-gnu/release/winsweeper.exe（PE subsystem=2，GUI）
#       target/x86_64-pc-windows-gnu/release/winsweeper-cli.exe（PE subsystem=3，控制台）
```

GitHub Actions（[`.github/workflows/ci.yml`](.github/workflows/ci.yml)）包含 4 个 job：`test-linux`（Ubuntu 格式化 / Clippy / 测试）、`windows`（Windows MSVC 格式化 / Clippy / 测试 / 构建并校验 PE 子系统，仅作编译验证、**不作为发布包**）、`build-windows-gnu`（Ubuntu 24.04 默认 MinGW + 固定 Rust 1.100.0 交叉编译 `x86_64-pc-windows-gnu` release 产物并上传 artifact）与 `windows-gnu-run`（在真实 `windows-latest` runner 上直接运行该交叉编译产物：校验 PE 子系统与构建哈希、`winsweeper-cli.exe --version` 退出码 0 且输出 `0.4.2`、`list-rules --json` 退出码 0 并解析出 25 条内置规则、`Start-Process winsweeper.exe` 3 秒后进程仍存活且生成 `%ProgramData%\WinSweeper\logs\startup.log`，最后用通过验证的同一对 exe 打包 `WinSweeper-v0.4.2-win-x64.zip` 并上传 artifact）。

## 项目结构

```text
winsweeper/
├── Cargo.toml / Cargo.lock
├── rules/
│   └── rogue-software.toml      # 内置规则库（include_str! 编入二进制）
├── docs/
│   └── RULES.md                 # 规则格式、匹配语义与安全约束
├── src/
│   ├── main.rs                  # winsweeper.exe 入口（Windows GUI 子系统：无参数 GUI，带参数附加控制台走 CLI）
│   ├── bin/
│   │   └── winsweeper-cli.rs    # winsweeper-cli.exe 入口（Windows 控制台子系统，同一 CLI 逻辑）
│   ├── lib.rs
│   ├── runner.rs                # CLI 命令执行（两个可执行文件共用）
│   ├── startup.rs               # 启动模式判定、控制台句柄辅助、启动诊断日志与错误格式化（跨平台可测）
│   ├── cli.rs                   # clap 命令行
│   ├── model.rs                 # 规则、目标、命中项、报告模型
│   ├── rules.rs                 # 规则加载与校验
│   ├── safety.rs                # 路径/注册表安全校验、白名单、参数引用
│   ├── glob.rs                  # 不区分大小写的通配符匹配
│   ├── csv.rs                   # schtasks CSV 解析
│   ├── scan.rs                  # 快照匹配与扫描报告
│   ├── plan.rs                  # 清理计划、MSI 解析、动作排序
│   ├── clean.rs                 # 清理流程（演练/确认/提权/审计 + CLI/GUI 共享勾选执行核心）
│   ├── selection.rs             # 勾选筛选、按规则分组、摘要/排序、复扫状态纯函数
│   ├── report.rs                # 终端报告与 JSON 输出
│   ├── pending.rs               # 重启删除登记（PendingFileRenameOperations）与下次扫描补删清单
│   ├── shellmatch.rs            # Shell 扩展服务器路径与已清理规则目录的安全匹配
│   └── windows/
│       ├── mod.rs               # Windows 扫描入口
│       ├── registry.rs          # 卸载项、启动项、服务、注册表键收集
│       ├── system.rs            # 进程、计划任务、提权、还原点、系统版本
│       ├── paths.rs             # 残留路径匹配
│       ├── shell_ext.rs         # 受限的 Shell 扩展/右键菜单注册项查找
│       ├── exec.rs              # 各动作的执行、服务恢复动作清理与备份
│       ├── console.rs           # GUI 子系统 CLI 模式：AttachConsole、补齐 CONOUT$/CONIN$、保留重定向句柄
│       ├── gui.rs               # 原生 Win32 中文图形界面（ListView 复选框、确认、进度、复扫、启动诊断/弹窗）
│       └── fsutil.rs            # 安全删除、启动文件夹校验、文件名清洗
└── tests/
    └── embedded_rules.rs        # 内置规则回归测试
```

## 已知限制

- **基于签名，不基于行为**：未收录的流氓软件不会被发现；可通过自定义规则补充。不做“弹窗检测”“浏览器主页锁定修复”等启发式行为。
- **只支持 Windows 10/11**，发布构建为 x64；其他平台只能查看/校验规则（`list-rules`）。其他系统上 `scan` / `clean` 会直接退出并说明原因。
- **启动文件夹快捷方式按名称匹配**，不解析 `.lnk` 目标；极少数改名后的启动项可能漏报。
- **计划任务依赖 `schtasks.exe`**，服务操作依赖 `sc.exe`，注册表备份依赖 `reg.exe`，还原点依赖 PowerShell；这些是 Windows 自带组件，精简系统上若被移除会记为失败/警告。
- **防复活的范围**：会清理规则覆盖的守护/更新/下载器、静默安装计划任务、残留安装包与下载缓存，失败文件登记重启后删除并在下次扫描补删；但不会拦截规则之外的未知安装器重新下载安装，也不修改组策略/浏览器主页。
- **重启删除的边界**：`PendingFileRenameOperations` 对文件有效；被占用的目录会继续保留在 `pending-cleanup.json`，需重启后运行 `clean --verify` / `clean --apply` 补删。`%ProgramData%` 清单在下次扫描中会重新列出（若路径仍存在）。
- **Shell 扩展/右键菜单**：`Software\Classes` 属于受保护分支，禁止规则直接写通配；执行器只清理服务器文件位于本次已清理规则目录内的标准 `shellex` 处理器（逐项备份），不会删除指向系统目录或其它正常软件的 COM/Shell 扩展。未登记的其它 COM 残留仍需官方卸载器或手动处理。
- 在 Windows 之外无法自动验证真实注册表/卸载器行为；本仓库的单元测试覆盖规则解析、匹配、安全校验、CSV 解析、MSI 解析以及勾选筛选/分组/复扫状态逻辑，Windows 平台代码与 GUI 通过交叉编译与 CI 构建验证；`windows-gnu-run` 在真实 Windows runner 上做启动冒烟测试（CLI `--version`、`list-rules --json` 与 GUI 启动 + `startup.log`），但仍未对真实流氓软件样本做卸载/清理验证。
- 图形界面在 CI 上验证真实 Windows runner 下启动不崩溃、3 秒后仍存活并写入 `startup.log`；真实 Windows 10/11 双击后的交互扫描/勾选/清理流程、Windows Terminal 下的带参数 `winsweeper.exe`、PowerShell/cmd 重定向与交互输入、旧版 Windows 10 的 DPI API 缺失回退、不同 DPI 缩放与多语言字体布局仍需在实机上确认。
- 扩充后的规则依据公开报告与社区名单整理（截至 2026-12），尚未在真实 Windows 10/11 上逐条样本验证 DisplayName、安装目录、进程/服务与残留路径；建议先 `scan` 与演练，误报/漏报可用 `--exclude`、`--rules` 调整。`DataLock`、`Browser Guard`、`pdfServer.exe` 等名称存在同名软件可能，规则已附 caution 提醒。

## 许可

[MIT](LICENSE)
