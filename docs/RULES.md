# WinSweeper 规则格式（schema v1）

内置规则位于 [`../rules/rogue-software.toml`](../rules/rogue-software.toml)，通过 `include_str!` 编译进二进制。使用 `--rules <FILE>` 可以换成你自己的 TOML 文件（**替换**内置规则库，而不是追加）。

## 顶层结构

```toml
schema_version = 1

[[rules]]
id = "example-bundler"
name = "示例捆绑软件"
vendor = "Example Corp"
category = "bundleware"     # adware | bundleware | hijacker | pup | unwanted-security | other
severity = "medium"         # high | medium | low
description = "规则说明（必填）：为什么把它列为不受欢迎。"
caution = "可选：清理风险或需要保留时的提示。"

[rules.match]               # 至少一个模式；用于匹配“已安装程序”
display_name = ["*ExampleJunk*"]
publisher = ["*Example Corp*"]
install_location = ['*\ExampleJunk*']
uninstall_string = ["*ExampleJunk*"]

[rules.cleanup]             # 全部可选；内置规则要求六类入口逐一核实后填写
startup = ["*ExampleJunk*"]   # 匹配启动项名称、注册表值名、命令行、启动文件夹文件名
tasks = ["*ExampleJunk*"]     # 匹配计划任务名称与整行命令文本（含静默安装/更新任务）
services = ["ExampleJunk*"]   # 匹配服务名、显示名、ImagePath（含更新/守护服务）
processes = ["ExampleJunk*.exe", "ExampleJunkUpdater.exe"]  # 运行中进程/守护/更新器镜像名
paths = [
  '%ProgramFiles(x86)%\ExampleJunk*',
  '%LOCALAPPDATA%\ExampleJunk*',
]
registry_keys = [
  'HKLM\SOFTWARE\WOW6432Node\ExampleJunk*',
  'HKCU\Software\ExampleJunk*',
]
```

## 字段说明

| 字段 | 必填 | 说明 |
| --- | :---: | --- |
| `schema_version` | 是 | 必须为 `1` |
| `rules[].id` | 是 | 1–64 个字符，仅小写字母、数字、连字符；全库唯一。用作 `--only` / `--exclude` 的 ID |
| `rules[].name` | 是 | 显示名称 |
| `rules[].vendor` | 否 | 厂商或来源说明 |
| `rules[].category` | 是 | `adware`、`bundleware`、`hijacker`、`pup`、`unwanted-security`、`other` |
| `rules[].severity` | 是 | `high`、`medium`、`low` |
| `rules[].description` | 是 | 规则说明 |
| `rules[].caution` | 否 | 清理提示（会显示在扫描/清理报告中） |
| `match` | 是 | 至少一个模式；四个字段都按“任一模式命中即可”匹配已安装程序 |
| `cleanup.startup` | 否 | 启动项（注册表 Run/RunOnce 与启动文件夹），匹配名称/值名/命令行；内置规则必须覆盖 |
| `cleanup.tasks` | 否 | 计划任务（含更新、巡检、静默安装任务），匹配任务名与命令行；内置规则必须覆盖 |
| `cleanup.services` | 否 | 系统服务（含守护/更新服务），匹配服务名/显示名/ImagePath；内置规则必须覆盖 |
| `cleanup.processes` | 否 | 运行中进程（按镜像名，如 `2345Explorer.exe`，含守护/更新/下载器）；内置规则必须覆盖 |
| `cleanup.paths` | 否 | 残留目录/文件（含安装目录、数据缓存、`%TEMP%` 厂商专属安装包），受严格安全约束（见下）；内置规则除 `flash-center` 外必须覆盖 |
| `cleanup.registry_keys` | 否 | 厂商残留注册表键（卸载信息项由执行器单独清理），受严格安全约束（见下）；内置规则必须覆盖 |

### 匹配语义

- 所有模式**不区分大小写**；`*` 匹配任意长度（含空串），`?` 匹配单个字符。
- `match.display_name` / `publisher` / `install_location` / `uninstall_string` 对卸载注册表项中的对应字段做匹配；同一个程序只归属**第一条**命中的规则。
- 已安装程序来自注册表（含 32 位 `WOW6432Node` 视图），只收集有 `DisplayName` 的项。
- 启动项来自 `Run` / `RunOnce`（HKLM / HKCU，含 32 位视图）以及当前用户与所有用户的“启动”文件夹。
- 进程、服务、计划任务即使被自定义宽规则命中，也会先经过**系统关键对象白名单**（`Microsoft`、`Windows`、`WinDefend`、`explorer.exe`、`svchost.exe`、`\Microsoft\Windows\...` 任务等），不会动它们。
- `paths` 按环境变量展开后只匹配**最后一段**（见约束）；父目录不存在时静默跳过。
- `registry_keys` 只支持最后一段的通配符；父键不存在时静默跳过。

## 安全约束（加载规则时强制校验）

### 匹配类模式（`match.*`、`cleanup.startup/tasks/services/processes`）

- 不能为空；
- 至少要有 **2 个非通配符字符**（即禁止 `*`、`?`、`a*` 这类过宽模式）。

### `cleanup.paths`

- 支持 `%VAR%` 形式的环境变量（如 `%ProgramFiles%`、`%ProgramFiles(x86)%`、`%ProgramData%`、`%LOCALAPPDATA%`、`%APPDATA%`、`%USERPROFILE%`、`%SystemRoot%`、`%TEMP%`、`%PUBLIC%`、`%SystemDrive%` 等）；未知变量在加载时报错。
- 通配符（`*` / `?`）**只能出现在最后一段**，前面的目录必须是固定路径；
- 最后一段在通配符之前至少要有 **2 个固定字符**（例如 `2345*` 可以，`*` 或 `a*` 不行）；
- 展开后必须是带盘符的绝对路径，且至少有盘符下两级目录（`C:\Program Files\X` 可以，`C:\X` 不行）；
- 路径不能包含 `..`、UNC、非法字符；
- 固定部分和最后一段的前缀都不能命中受保护内容：`Windows`、`System32`、`SysWOW64`、`WinSxS`、`Microsoft`、`WindowsApps`、`Windows Defender`、`Common Files`、`$Recycle.Bin`、`Boot`、`Recovery`、`ProgramData`/`Program Files`/`Users` 等根本身及其祖先；
- 用户资料目录（桌面、文档、下载、图片、音乐、视频、OneDrive、收藏夹、开始菜单等）**内部的所有路径**一律禁止。

删除前程序会用**当前机器的真实环境变量**再次执行同样的校验；校验失败的目标会被跳过并写入报告，不会删除。

> 内置的 `flash-center` 规则不定义 `cleanup.paths`：其组件位于受保护的系统目录 `C:\Windows\SysWOW64\Macromed\Flash`，只通过卸载项、服务、进程、启动项与计划任务处理；这不会放宽任何路径安全校验。其它规则仍应尽量提供可验证的残留路径。

### `cleanup.registry_keys`

- 只允许 `HKLM\...` 或 `HKCU\...`，且第一段必须是 `SOFTWARE`；
- 路径至少两段（例如 `HKCU\Software\2345*`）；
- 通配符只能出现在最后一段；最后一段在通配符之前至少 2 个固定字符；
- 任何一段都不能是 `Microsoft`、`Policies`、`Windows`；`Software\Classes` 不允许清理；
- 最后一段的固定前缀不能以 `microsoft`、`windows`、`policies` 开头。

删除前还会检查具体键是否位于 `SOFTWARE` 下且不含受保护段，并先用 `reg export` 备份到 `%ProgramData%\WinSweeper\backups\<时间>\registry\`；备份失败时不会删除该键。

> `Software\Classes`（COM/Shell 扩展、右键菜单注册表项）属于受保护分支，**规则校验明确禁止写入 Classes 模式**，不会为了清理右键菜单而放宽安全校验。执行器在删除规则目录之后会做一次受限清理：只检查标准 `shellex` 处理器容器（`ContextMenuHandlers`、`PropertySheetHandlers`、`DragDropHandlers`、`CopyHookHandlers`、`ColumnHandlers`），通过 CLSID 的 `InprocServer32`/`LocalServer32` 找到服务器文件，**仅当该文件严格位于本次已清理规则目录内**才 `reg export` 备份并删除对应处理器子键；系统目录或其它正常软件的扩展不受影响。

## 持久化入口与防静默重装（内置规则硬性要求）

用户要求卸载清除必须彻底、避免重启后自动静默安装/死灰复燃。内置规则与执行器按以下约定实现：

1. **六类 `cleanup` 字段全部填写**：`startup`、`tasks`、`services`、`processes`、`paths`、`registry_keys`。确属没有某类入口时留空需在 TOML 注释说明依据；内置规则当前全部非空，仅 `flash-center.cleanup.paths` 因受保护系统目录按设计为空。
2. **覆盖守护/更新/下载器与安装缓存**：
   - `tasks`：更新、下载、巡检重建、静默安装/智能安装任务（例如 `*360SafeLiveUpdate*`、`*360SafeUpdateTask*`、`\360safe\...` 任务，壁纸类 `*小鸟壁纸*智能*`）；
   - `services`：常驻守护/更新服务（例如 `360Update`、`LiveUpdate360*`、`LudashiService`、`LDSGameMaster*`、`PDService*`、`FlashHelperService*`、`HEINOTEUPDATE`、`XunDuUpdateService` 等）；
   - `processes`：主程序、守护、更新器（例如 `birdwatcher.exe`、`LiveUpdate360.exe`、`LudashiService.exe`、`PDLauncher*.exe`、`pdfServer.exe`、`XLServicePlatform.exe`）；
   - `paths`：安装目录、ProgramData/AppData 数据与缓存，以及 `%TEMP%` 下带厂商前缀的安装包/下载缓存（`%TEMP%\360*`、`%TEMP%\BirdWallpaper*` 等，满足最后一段至少 2 个固定字符的安全约束）；
   - `registry_keys`：厂商配置/更新/安装器残留键（不含 `Uninstall` 与 `Software\Classes`，它们分别由执行器/卸载器处理）。
3. **只按具体产品名/目录约束模式**：禁止把 `*清理*`、`*护眼*`、`*粉碎*`、`*壁纸*`、`*压缩*`、`*PDF*` 或跨产品 publisher 通配（`*腾讯*`、`*百度*`、`*金山*`、`*豹趣*`）用作规则模式；清理类模式（startup/tasks/services/processes）同样不得使用这些宽泛词，避免同厂商其它产品被误伤。
4. **执行顺序与失败补删由执行器保证**：
   - 清理顺序：结束进程树 → 禁用服务并清除失败恢复动作/停止/删除服务 → 删除计划任务 → 删除启动项 → 官方卸载器（成功后清理残留卸载信息项）→ 删除残留注册表键 → 删除残留目录/文件 → 清理指向已清理目录的标准 Shell 扩展处理器（逐项备份）；
   - 目录/文件删除失败的项不会静默跳过：记录到报告，文件登记 `PendingFileRenameOperations`，所有失败路径写入 `%ProgramData%\WinSweeper\pending-cleanup.json`，下次 `scan`/`clean` 会自动列出并补删；
   - `clean --apply` 结束后自动复扫（`post_clean_rescan`）；`clean --verify` 是独立只读校验入口（有残留退出码 4），支持重启后复核；
   - 安全校验、白名单、备份与 `schema_version = 1` 均不改变；`flash-center` 不得添加 `cleanup.paths` 指向 `C:\Windows\SysWOW64\Macromed\Flash`。
5. **未在真实 Windows 上逐样本验证**：规则中的服务/任务/进程名来自公开安全报告、卸载排障资料与社区样本；Windows 实机行为（尤其卸载器弹窗、驱动占用、被占用文件重启删除）仍需在 Windows 10/11 上验证，README 与规则注释中已标注。

## 自定义规则示例

```toml
schema_version = 1

[[rules]]
id = "my-bundled-tool"
name = "某捆绑工具"
vendor = "Example Vendor"
category = "bundleware"
severity = "medium"
description = "示例规则：某工具会在开始菜单添加启动项并常驻。"
caution = "保留该工具时请用 --exclude my-bundled-tool。"

[rules.match]
display_name = ["*某捆绑工具*", "*ExampleJunk*"]
publisher = ["*Example Vendor*"]

[rules.cleanup]
startup = ["*ExampleJunk*", "*某捆绑工具*"]
tasks = ["*ExampleJunk*", "*ExampleJunkUpdate*", "*ExampleJunkInstall*"]
services = ["ExampleJunkSvc", "ExampleJunkUpdater*"]
processes = ["ExampleJunk*.exe", "ExampleJunkUpdater.exe"]
paths = ['%ProgramFiles(x86)%\ExampleJunk*', '%ProgramData%\ExampleJunk*', '%TEMP%\ExampleJunk*']
registry_keys = ['HKLM\SOFTWARE\WOW6432Node\ExampleJunk*', 'HKCU\Software\ExampleJunk*']
```

验证并查看命中情况：

```powershell
.\winsweeper-cli.exe --rules .\my-rules.toml list-rules
.\winsweeper-cli.exe --rules .\my-rules.toml scan
.\winsweeper-cli.exe --rules .\my-rules.toml clean            # 演练
```

规则校验失败时会指出第几条规则、哪个字段、错误原因，并拒绝启动。旧命令 `winsweeper.exe --rules ...` 仍兼容；批处理与 CI 建议使用控制台子系统 `winsweeper-cli.exe`。

## 想贡献一条内置规则？

1. 在 `rules/rogue-software.toml` 末尾追加一条规则（ID 唯一，说明写清为什么），并逐项核实、填写六类 `cleanup` 入口（确属不存在的类别在注释中说明依据）；
2. 在 `tests/embedded_rules.rs` 中为它添加“已知目标命中”的用例（包括启动项/任务/服务/进程），并确认常见正常软件仍不命中；
3. 确认未使用跨产品通配/宽泛词，路径与注册表模式通过安全校验；涉及受保护系统目录时只能通过服务/进程/任务/启动项/卸载项处理，不得写入 `cleanup.paths`；
4. 运行 `cargo test`、`cargo fmt --check`、`cargo clippy --all-targets -- -D warnings`；Windows 上再运行一次以覆盖平台代码。

只收录**特征明确、可复核**的厂商/产品；不要用一个宽泛通配符去覆盖整个类别。`match` 四个字段是“任一命中”，因此避免使用 `*腾讯*`、`*百度*`、`*金山*`、`*豹趣*` 这类会跨产品命中的 publisher 通配；更精确的产品规则应放在厂商通配规则之前（同一程序只归属第一条命中的规则）。
