# WinSweeper（净窗）

> 用 Rust 编写的 Windows 10 / 11 流氓软件、捆绑软件与广告组件清理工具。

WinSweeper 按**明确的签名规则**（厂商 / 产品名 / 安装路径 / 启动项 / 计划任务 / 服务 / 残留目录 / 注册表键）找出常被诟病的“全家桶”与推广组件。它**先只读扫描、默认演练，确认后才会执行清理**；不需要安装，单个 `winsweeper.exe` 即可运行，全程不联网、不上传任何数据。

> 当前发布：`v0.1.0`，目标平台 Windows 10 / 11 x64。内置 8 条规则：2345 全家桶、360 全家桶、金山毒霸、猎豹浏览器、鲁大师、快压、驱动人生、驱动精灵。

---

## 亮点

- **默认安全**：`scan` 永远只读；`clean` 不加 `--apply` 只打印计划，不改动系统。
- **执行前确认 + 自动提权**：`clean --apply` 会列出全部动作并要求输入 `yes`；可在 UAC 窗口确认后自动以管理员身份继续。
- **可回退**：执行前尽量创建系统还原点；所有被删的注册表键先 `reg export` 备份，启动文件夹项目会复制备份到 `%ProgramData%\WinSweeper\backups\`。
- **宁可漏报，不误删**：只按明确签名匹配，不做启发式猜测；系统关键进程 / 服务 / 计划任务有硬编码白名单；路径与注册表清理经过双重安全校验（加载规则时 + 真正删除前）。
- **安全删除**：删除目录时不跟随符号链接 / 目录联接（junction）等重解析点；只删链接本身；受保护的系统目录、用户资料目录（桌面、文档、下载、开始菜单等）一律拒绝。
- **规则可审计、可扩展**：内置规则是可读的 TOML（[`rules/rogue-software.toml`](rules/rogue-software.toml)），支持 `--rules` 使用自定义规则、`--exclude` / `--only` 精细选择。
- **中文报告**：终端报告 + 可用 `--report` / `--json` 输出 JSON，便于留存或二次处理。

## 快速上手

把 `winsweeper.exe` 放到任意目录，打开终端（PowerShell 或 cmd）：

```powershell
# 1. 只读扫描：看看机器上有什么
.\winsweeper.exe scan

# 2. 演练：查看清理计划，不改动系统
.\winsweeper.exe clean

# 3. 真正执行：会自动请求管理员权限（UAC），先确认再清理
.\winsweeper.exe clean --apply
```

常见用法：

```powershell
# 只想清理 2345，保留 360
.\winsweeper.exe clean --only 2345-suite --apply

# 跳过某条规则（例如你还需要鲁大师测温）
.\winsweeper.exe scan --exclude ludashi

# 导出 JSON 报告
.\winsweeper.exe scan --json --report .\scan.json

# 查看规则库
.\winsweeper.exe list-rules
```

> **安全提示**：`360-suite` 与 `kingsoft-antivirus` 会卸载安全防护软件（360 安全卫士/杀毒、金山毒霸）。使用前请确认 Microsoft Defender 或其他杀毒软件能正常工作；不需要时用 `--exclude` 跳过。第一次使用建议先在虚拟机或系统还原点保护下运行。

## 命令与参数

| 命令 / 参数 | 说明 |
| --- | --- |
| `winsweeper` / `winsweeper scan` | 只读扫描（默认命令）；列出每条规则命中的已安装程序、启动项、计划任务、服务、运行中进程、残留文件与注册表键 |
| `scan --json` | 输出 JSON 格式的扫描报告 |
| `scan --report <FILE>` | 同时把 JSON 报告写入文件 |
| `winsweeper clean` | **演练**：展示清理计划与动作说明，不改动系统 |
| `clean --apply` | 真正执行清理：确认 → 自动提权 → 还原点 → 备份 → 执行 |
| `clean --apply --yes` | 跳过交互确认（适合脚本；仍需管理员权限） |
| `--only <RULE_ID>` | 只清理指定规则（可重复，仅 `clean`） |
| `--exclude <RULE_ID>` | 跳过指定规则（可重复，全局参数） |
| `--rules <FILE>` | 使用外部规则文件替代内置规则库（全局参数） |
| `--no-restore-point` | 不创建系统还原点 |
| `--require-restore-point` | 还原点创建失败时中止清理（默认只警告并继续） |
| `--no-backup` | 不备份注册表与启动项（**不推荐**；默认备份失败会中止清理） |
| `--no-elevate` | 不自动请求管理员权限（需要你自行以管理员身份运行终端） |
| `--timeout <SECS>` | 单个卸载程序的最长等待秒数，默认 `180` |
| `clean --report <FILE>` | 把 JSON 清理报告写入文件（`--apply` 时默认也会写入 `%ProgramData%\WinSweeper\reports\`） |
| `winsweeper list-rules [--json]` | 列出规则库（ID、级别、类别、说明、注意事项） |
| `-h` / `--help`、`-V` / `--version` | 帮助与版本 |

**退出码**

| 退出码 | 含义 |
| ---: | --- |
| `0` | 扫描完成 / 演练完成 / 用户取消 / 清理全部成功（或全部跳过） |
| `1` | 参数错误、规则错误、非 Windows 系统、无法提权、备份目录不可写等致命错误 |
| `3` | `clean --apply` 已执行，但至少有一项动作失败（详见报告中的 `failed` 条目） |

## 内置规则

| 规则 ID | 名称 | 级别 | 类别 | 说明 |
| --- | --- | :---: | --- | --- |
| `2345-suite` | 2345 软件全家桶 | 高 | 广告软件 | 2345 看图王、好压、输入法、浏览器、安全卫士、软件管家等；常捆绑并带弹窗推广 |
| `360-suite` | 360 安全软件全家桶 | 高 | 不想要的安全软件 | 360 安全卫士/杀毒/浏览器/软件管家/驱动大师等；**清理前确认已有替代防护** |
| `kingsoft-antivirus` | 金山毒霸 | 高 | 不想要的安全软件 | 金山毒霸及常驻组件；**清理前确认已有替代防护**；不影响 WPS Office |
| `liebao-browser` | 猎豹浏览器 | 中 | 捆绑软件 | 常随其他软件捆绑安装的浏览器 |
| `ludashi` | 鲁大师（Ludashi） | 中 | 潜在不受欢迎程序 | 硬件检测/跑分工具，弹窗与常驻较多 |
| `kuaizip` | 快压（KuaiZip） | 中 | 广告软件 | 压缩软件，安装包与更新组件常带推广 |
| `driverlife` | 驱动人生 | 中 | 潜在不受欢迎程序 | 驱动管理工具，带资讯弹窗与推荐 |
| `drivergenius` | 驱动精灵 | 中 | 潜在不受欢迎程序 | 驱动管理工具，带资讯弹窗与推荐 |

每条规则都覆盖多个侧面：卸载注册表项（已安装程序）、`Run`/`RunOnce` 启动项、启动文件夹、计划任务、服务、运行中进程、残留目录与环境变量路径、残留注册表键。

> 这些清单代表「常见会被用户视为流氓/捆绑软件」的整理，尤其是 360、金山毒霸等安全软件属于主观取舍，不构成对其法律性质的判断；是否移除由你决定。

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
9. **注册表清理限制**：只允许 `HKLM\SOFTWARE\...` / `HKCU\Software\...` 下的具体键，拒绝 `Microsoft`、`Windows`、`Policies`、`Classes` 等分支；删除前先备份。

### 清理顺序

结束运行中进程 → 运行卸载程序（优先 `QuietUninstallString`；MSI 统一转为 `msiexec /x {GUID} /qn /norestart`）→ 删除计划任务 → 停止并删除服务 → 删除启动项 → 删除残留注册表键 → 删除残留目录/文件。

### 卸载程序的现实情况

- 很多国产软件只提供交互式卸载器（无静默参数），执行时可能弹出卸载向导，需要你按提示点完；`--timeout` 默认 180 秒，超时后会结束该进程并标记为失败。
- 卸载器退出码为 0 但注册表卸载项仍在时，会标记完成并提示“可能未完全卸载，重启后可重新扫描”。
- 驱动/服务相关文件在重启前可能被占用，导致部分目录删除失败；重启后再跑一次 `scan` / `clean` 即可。
- 本工具只清理已有安装；如果全家桶是通过其他常驻安装器反复重装的，需要连同安装器一起卸载。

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

需要 Rust 1.74+。

```powershell
# Windows 10/11（MSVC 工具链，或 GNU 工具链）
cargo build --release
# 产物：target\release\winsweeper.exe

cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

从 Linux 交叉编译到 Windows（需要 `x86_64-w64-mingw32-gcc`，Debian/Ubuntu 包名 `gcc-mingw-w64-x86-64`）：

```bash
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
# 产物：target/x86_64-pc-windows-gnu/release/winsweeper.exe
```

GitHub Actions（[`.github/workflows/ci.yml`](.github/workflows/ci.yml)）会在 `windows-latest` 上运行格式化、Clippy、测试并打包 `winsweeper.exe`；同时在 Ubuntu 上跑一遍测试。

## 项目结构

```text
winsweeper/
├── Cargo.toml / Cargo.lock
├── rules/
│   └── rogue-software.toml      # 内置规则库（include_str! 编入二进制）
├── docs/
│   └── RULES.md                 # 规则格式、匹配语义与安全约束
├── src/
│   ├── main.rs                  # 入口
│   ├── lib.rs
│   ├── cli.rs                   # clap 命令行
│   ├── model.rs                 # 规则、目标、命中项、报告模型
│   ├── rules.rs                 # 规则加载与校验
│   ├── safety.rs                # 路径/注册表安全校验、白名单、参数引用
│   ├── glob.rs                  # 不区分大小写的通配符匹配
│   ├── csv.rs                   # schtasks CSV 解析
│   ├── scan.rs                  # 快照匹配与扫描报告
│   ├── plan.rs                  # 清理计划、MSI 解析、动作排序
│   ├── clean.rs                 # 清理流程（演练/确认/提权/审计）
│   ├── report.rs                # 终端报告与 JSON 输出
│   └── windows/
│       ├── mod.rs               # Windows 扫描入口
│       ├── registry.rs          # 卸载项、启动项、服务、注册表键收集
│       ├── system.rs            # 进程、计划任务、提权、还原点、系统版本
│       ├── paths.rs             # 残留路径匹配
│       ├── exec.rs              # 各动作的执行与备份
│       └── fsutil.rs            # 安全删除、启动文件夹校验、文件名清洗
└── tests/
    └── embedded_rules.rs        # 内置规则回归测试
```

## 已知限制

- **基于签名，不基于行为**：未收录的流氓软件不会被发现；可通过自定义规则补充。不做“弹窗检测”“浏览器主页锁定修复”等启发式行为。
- **只支持 Windows 10/11**，发布构建为 x64；其他平台只能查看/校验规则（`list-rules`）。其他系统上 `scan` / `clean` 会直接退出并说明原因。
- **启动文件夹快捷方式按名称匹配**，不解析 `.lnk` 目标；极少数改名后的启动项可能漏报。
- **计划任务依赖 `schtasks.exe`**，服务操作依赖 `sc.exe`，注册表备份依赖 `reg.exe`，还原点依赖 PowerShell；这些是 Windows 自带组件，精简系统上若被移除会记为失败/警告。
- **不防重装**：不会阻止捆绑安装器重新安装该软件，也不修改组策略/浏览器主页。
- 在 Windows 之外无法自动验证真实注册表/卸载器行为；本仓库的单元测试覆盖规则解析、匹配、安全校验、CSV 解析与 MSI 解析，Windows 平台代码通过交叉编译与 CI 构建验证。

## 许可

[MIT](LICENSE)
