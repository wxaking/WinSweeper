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

[rules.cleanup]             # 全部可选
startup = ["*ExampleJunk*"]   # 匹配启动项名称、注册表值名、命令行、启动文件夹文件名
tasks = ["*ExampleJunk*"]     # 匹配计划任务名称与整行命令文本
services = ["ExampleJunk*"]   # 匹配服务名、显示名、ImagePath
processes = ["ExampleJunk*.exe"]  # 匹配运行中进程的镜像文件名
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
| `cleanup.startup` | 否 | 启动项（注册表 Run/RunOnce 与启动文件夹） |
| `cleanup.tasks` | 否 | 计划任务 |
| `cleanup.services` | 否 | 系统服务 |
| `cleanup.processes` | 否 | 运行中进程（按镜像名，如 `2345Explorer.exe`） |
| `cleanup.paths` | 否 | 残留目录/文件，受严格安全约束（见下） |
| `cleanup.registry_keys` | 否 | 残留注册表键，受严格安全约束（见下） |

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
tasks = ["*ExampleJunk*"]
services = ["ExampleJunkSvc"]
processes = ["ExampleJunk*.exe"]
paths = ['%ProgramFiles(x86)%\ExampleJunk*', '%ProgramData%\ExampleJunk*']
registry_keys = ['HKLM\SOFTWARE\WOW6432Node\ExampleJunk*', 'HKCU\Software\ExampleJunk*']
```

验证并查看命中情况：

```powershell
.\winsweeper.exe --rules .\my-rules.toml list-rules
.\winsweeper.exe --rules .\my-rules.toml scan
.\winsweeper.exe --rules .\my-rules.toml clean            # 演练
```

规则校验失败时会指出第几条规则、哪个字段、错误原因，并拒绝启动。

## 想贡献一条内置规则？

1. 在 `rules/rogue-software.toml` 末尾追加一条规则（ID 唯一，说明写清为什么）；
2. 在 `tests/embedded_rules.rs` 中为它添加“已知目标命中”的用例，并确认常见正常软件仍不命中；
3. 运行 `cargo test`、`cargo clippy --all-targets -- -D warnings`。

只收录**特征明确、可复核**的厂商/产品；不要用一个宽泛通配符去覆盖整个类别。`match` 四个字段是“任一命中”，因此避免使用 `*腾讯*`、`*百度*`、`*金山*`、`*豹趣*` 这类会跨产品命中的 publisher 通配；更精确的产品规则应放在厂商通配规则之前（同一程序只归属第一条命中的规则）。
