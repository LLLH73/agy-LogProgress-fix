# agy-LogProgress-fix

[English Documentation](README_EN.md)

针对 Google Antigravity `language_server` 后台任务日志 `LogProgress` 存在 **O(T²) 二次写盘放大（“SSD 杀手”）** 问题的临时二进制修复补丁。

> **状态声明**：当前已在 **Windows x86_64（Antigravity v2.40.0）** 上完整反汇编定位、原生 CPU 单元测试及整包实机验证通过。Linux / macOS (x86_64) 支持已基于通用 Go `.gopclntab` 与容器解析器实现，但处于实验性支持阶段；暂不支持 ARM64 (Apple Silicon / Linux aarch64)。

---

## 问题根因

在 Antigravity 的 `language_server`（Go 编译产物）中，后台命令执行时的日志刷新链路存在两个叠加缺陷：

1. **`(*taskImpl).LogProgress(ctx, content string, overwrite bool)`**：
   当 `overwrite == false` 时，代码并没有调用底层已经自带的 `fs.Path.AppendFile`（即 `os.OpenFile(..., O_WRONLY|O_CREATE|O_APPEND, ...)`），而是先 `ReadFile` 读出整份 `task-*.log` 再拼接后调用 `WriteFile` 全量重写。
2. **`(*runningCommand).waitInBackground.func1`**：
   后台命令每秒触发一次（`time.NewTicker(1s)`）。每次有新输出时，它拉取完整的累计输出缓冲区，走完 `ToValidUTF8StringWithReplacement`，然后硬编码传入 `overwrite = true` 调用 `LogProgress`，导致每秒都把整份 `task-*.log` 从头覆写一遍。

在一次实机探针测试中（v2.40.0）：构造一个仅 97.9 KB 的 `task-*.log`，之后 6 秒内总共只新增了约 **72 字节**标准输出，`language_server.exe` 却写入了 **2,124.73 KB**，写放大接近 **3 万倍**；如果后台日志增长到百 MB / GB 级，就会引发网上曝光的 TB 级狂暴写盘。

---

## 修复原理

本工具采用**纯 Python 3 标准库**、**零硬编码地址**的符号驱动二进制补丁（基于 Go 1.20+ `.gopclntab` 动态定位符号与指令）：

1. **修复 `(*taskImpl).LogProgress` 的追加路径**：
   - 将 `overwrite=false` 时的 `ReadFile + WriteFile` 分支改为直接进入 `stringtoslicebyte` 路径，在统一收尾点根据 `overwrite` 标志动态选择调用 `fs.Path.WriteFile`（`overwrite=true`）或 `fs.Path.AppendFile`（`overwrite=false`，底层即 `O_APPEND` 追加写）。
   - 全程复用原函数栈帧、原始 Go GC StackMap 返回地址与寄存器传参，不引入任何额外 Go call site。
2. **修复 `(*runningCommand).waitInBackground.func1` 的增量检测**：
   - 在 `.text` 节 Go 函数表之外的安全代码洞（code cave）注入纯机器码增量判断逻辑（无函数调用、不破坏 Go 异步抢占与 GC 扫描）：
   - 若 `newOutput` 以 `lastLoggedOutput` 为前缀、长度增加且切分点不会截断多字节 UTF-8 字符，则**仅切片新增部分**传递给 `ToValidUTF8StringWithReplacement`，并设置 `overwrite = false` 走 `O_APPEND` 追加；
   - 若为首次写入、内容缩短、前缀被修改（如 `\r` 进度条覆盖）或恰巧跨 UTF-8 字符边界，则自动回退到 `overwrite = true` 全量覆写，保证日志内容 100% 正确。
3. **写盘放大对比**：
   - 修复前：持续吐字任务每秒全量覆写整个日志文件，总写入量呈 **O(T²)** 平方级爆炸。
   - 修复后：每次仅追加新增增量字节，总写入量降为 **O(T)** 线性水平。

---

## 快速安装与使用

### 环境要求
- Python **3.8+**（仅使用标准库，无需安装任何第三方包）
- x86_64 架构的 Google Antigravity（Windows 已实测 v2.40.0；Linux/macOS x86_64 为实验性）

### 让 AI Agent 自动安装（推荐）

如果你正在使用 **Antigravity、Claude Code、Codex、Cursor** 等具备终端执行能力的 AI Agent，可以直接把下面的提示词复制发送给它，让 Agent 全自动完成检测、备份、修补与校验。

**安装补丁提示词：**

```text
请帮我安装 https://github.com/LLLH73/agy-LogProgress-fix 补丁来修复本机 Google Antigravity 的 LogProgress 高强度写盘问题。请严格按以下步骤执行：
1. 将仓库克隆到本地临时目录（或已有目录）：git clone https://github.com/LLLH73/agy-LogProgress-fix.git
2. 进入仓库目录，先以只读方式运行 `python agy_logprogress_fix.py status` 和 `python agy_logprogress_fix.py patch --dry-run`，确认本机架构为 x86_64、目标二进制路径以及当前状态是否为 `UNPATCHED`。如果当前已是 `PATCHED`，直接汇报状态并停止；如果状态异常或非 x86_64，汇报原因并停止。
3. 执行修补（不要杀掉或强行结束当前正在运行的 `language_server` / `Antigravity` 进程；脚本在 Windows 上会通过 NTFS 重命名安全替换运行中的文件）：
   - Windows / Linux 运行：`python agy_logprogress_fix.py patch`
   - macOS 运行：`chmod +x install.sh && ./install.sh patch`（会自动执行 `codesign -f -s -` 重签）
4. 修补完成后，运行 `python agy_logprogress_fix.py verify` 和 `<目标二进制路径> --stamp` 验证补丁完整性与可执行性。
5. 汇报原版与修补后的 SHA-256、备份文件路径（`.agy-fix.bak`），并提醒我手动完全退出并重启 Antigravity 使补丁生效。
```

**恢复原版提示词：**

```text
请帮我卸载 agy-LogProgress-fix 补丁并恢复 Google Antigravity 的原版 `language_server`。请进入 `agy-LogProgress-fix` 仓库目录执行 `python agy_logprogress_fix.py restore`（不要杀掉当前运行中的 `language_server` / `Antigravity` 进程），然后运行 `python agy_logprogress_fix.py status` 确认状态已恢复为 `UNPATCHED`，并提醒我重启 Antigravity。
```

> **为什么提示词里要求“不要杀掉 `language_server` 进程”？**
> 如果你是在 Antigravity 自身对话框里让它帮你装补丁，当前对话正运行在 `language_server` 进程内，强行 kill 会导致会话中断。本工具在 Windows 上会自动把占用中的旧文件重命名为 `.agy-fix.old` 并写入新文件，你只需在执行完毕后手动重启一次 Antigravity 即可。

### Windows 一键安装

```powershell
git clone https://github.com/LLLH73/agy-LogProgress-fix.git
cd agy-LogProgress-fix

# 1. 先检查当前状态（只读，不修改文件）
python .\agy_logprogress_fix.py status

# 2. 预演检查（可选）
.\install.ps1 -DryRun

# 3. 执行修补（会自动备份原文件为 language_server.exe.agy-fix.bak）
.\install.ps1
```

> **提示**：如果修补时 Antigravity 正在运行，Windows 会将旧进程占用中的原文件重命名为 `language_server.exe.agy-fix.old`，并写入新文件。**请完全退出并重启 Antigravity**，补丁才会生效。

如 PowerShell 禁止运行 `.ps1` 脚本，也可以直接用 Python：

```powershell
python .\agy_logprogress_fix.py patch
```

### Linux / macOS (x86_64，实验性)

```bash
git clone https://github.com/LLLH73/agy-LogProgress-fix.git
cd agy-LogProgress-fix
chmod +x install.sh
./install.sh status
./install.sh patch
```

macOS 上 `install.sh` 会在修补后自动执行 `codesign -f -s -` 重签。

### CLI 全部命令

```bash
python agy_logprogress_fix.py status  [binary_path] [--json]
python agy_logprogress_fix.py verify  [binary_path]
python agy_logprogress_fix.py patch   [binary_path] [--dry-run]
python agy_logprogress_fix.py restore [binary_path] [--dry-run]
```

默认会自动探测常见安装路径（如 Windows 下的 `%LOCALAPPDATA%\Programs\Antigravity\resources\bin\language_server.exe`），也可手动传入自定义二进制路径。

---

## 卸载与恢复原版

脚本在首次打补丁前会自动把原始文件备份为同目录下的 `language_server.exe.agy-fix.bak`（并生成 `.agy-fix.json` 记录原版与补丁版 SHA-256）。

恢复原版只需运行：

```powershell
# Windows
.\uninstall.ps1
# 或跨平台通用
python .\agy_logprogress_fix.py restore
```

然后重启 Antigravity 即可恢复到官方原版二进制（SHA-256 完全一致）。

---

## 验证方法

1. **校验补丁完整性**：
   ```powershell
   python .\agy_logprogress_fix.py status
   python .\agy_logprogress_fix.py verify
   ```
2. **运行仓库自带测试套件**（包含容器解析、整包副本 patch/restore 循环测试，以及在真实 CPU 上执行汇编桩代码的 C 单元测试）：
   ```powershell
   python -m unittest discover -s tests -v
   ```
3. **Antigravity 更新后**：每次 Antigravity 自动更新覆盖 `language_server.exe` 后，运行 `python agy_logprogress_fix.py status` 检查官方是否已经彻底修复；若尚未修复，重新运行 `patch` 即可。

---

## 已知局限与免责声明

- 本工具为**临时二进制 Hotfix**，主要缓解后台任务 `task-*.log` 的 `LogProgress` 二次方全量覆写问题；对话历史 SQLite WAL 流式刷新等其他层的磁盘写入不在本补丁范围内。
- 打补丁会清除 Windows PE 校验和与 Authenticode 签名目录（Antigravity 主程序启动 `language_server.exe` 时不校验证书，但安全软件可能会对修改过的本地二进制提示未知发布者）。
- 仅支持 x86_64 架构（暂不支持 ARM64）。
- **免责声明**：本工具按“现状（AS IS）”提供，使用前请确认理解二进制修改风险，虽然工具会自动创建 `.agy-fix.bak` 备份，作者不对任何数据或软件异常承担责任。基于 MIT License 开源。
