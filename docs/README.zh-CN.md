# fencectl

fencectl 在本机检查 AI 编程工具交给它的操作。你可以先检查仓库配置，再用客户端验证哪些操作真的被拦下，最后在提交前检查 Git 暂存区。

[English](../README.md) · [日本語](README.ja.md) · [逐项实测记录](CLIENT_SUPPORT.md) · [安全边界](THREAT_MODEL.md) · [如何复测](SECURITY_EVAL.md) · [许可证](../LICENSE)

> 以下步骤需要 v1.4.0，请以[发布列表](https://github.com/pineandpeat/fencectl/releases)为准。升级到 v1.4.0 前，请先查看[策略、审计记录、命令参数和挂钩的迁移说明](../CHANGELOG.md#upgrading-to-v140)。试用时请使用独立测试目录和虚构数据。

## 选择客户端

这里列出 10 组客户端和 6 个可安装的适配器。表中命令都要加上 `fencectl` 前缀。结论仅限表中操作，其他工具和登录账号需单独验证。

| # | 客户端 | 命令 | 云端实测范围 |
| ---: | --- | --- | --- |
| 1 | **Claude Code** | `install claude` | 实际派发了写文件和审批请求 |
| 2 | **OpenAI Codex CLI** | `install codex` | 审阅挂钩后实测 `Bash` 和 `apply_patch` |
| 3 | **Gemini CLI** | `install gemini` | 配置和 MCP 握手已测，登录后的工具调用待验 |
| 4 | **Antigravity (agy)** | `install antigravity` | 启动和 MCP 工具发现已测，登录后调用待验 |
| 5 | **Pi (pi-coding-agent)** | `install pi` | 项目级和用户级扩展都实测过 |
| 6 | **T3 Code** | `install codex` / `install pi` | 分别实测 Codex 和 Pi 提供方会话 |
| 7 | **Cursor** | `install cursor` | 编辑器 Git 和命令行工具发现已测，Agent 对话待验 |
| 8 | **GitHub Copilot / VS Code** | `mcp-proxy` / `diff-gate` | 已实测 Copilot CLI 的 MCP、VS Code 的 Git 和编辑器 MCP。Copilot Chat 待验证 |
| 9 | **OpenCode** | `mcp-proxy` | 实测经代理连接的本地 MCP 服务器 |
| 10 | **Grok Build / Aider** | `mcp-proxy` / `install git-hook` | Grok CLI 实测 MCP，Aider 实测 Git 提交 |

[测试记录与限制](TESTING.md) · [试用指南](PILOT.md) · [路线图](../ROADMAP.md) · [项目看板](https://github.com/users/pineandpeat/projects/6) · [使用手册](https://github.com/pineandpeat/fencectl/wiki)

## 怎样确认客户端真的在检查

任选一种安装方式。macOS 或 Linux 可用 `brew install pineandpeat/tap/fencectl`，Go 1.26 用户可用 `go install github.com/pineandpeat/fencectl/cmd/fencectl@v1.4.0`。也可以[下载安装包](https://github.com/pineandpeat/fencectl/releases)，解压前[核对校验和与构建来源](../README.md#install-the-cli)。

确认客户端能在你控制的 PATH 中找到正确版本。另开一个终端，进入空的测试仓库。以下示例只给当前项目安装 Claude Code 挂钩。若选择[插件安装](../README.md#optional-claude-code-plugin)，请避免重复注册。

```sh
fencectl version
fencectl scan --json .
fencectl install claude --shadow --dry-run
fencectl install claude --shadow
fencectl doctor
```

先检查安装预览。观察模式会放行操作。按客户端的提示审阅挂钩，重启客户端，请它写入一份无害的文本文件，运行 `fencectl audit` 查看记录。确认配置后再切换到强制执行。

```sh
fencectl install claude --dry-run
fencectl install claude
# 重新审阅挂钩并重启客户端，在相同项目根目录的另一终端执行
fencectl doctor --live claude
```

验证需要一次允许写入的对照。若当前角色禁止所有写入，请保留限制，另选可写的独立测试项目。保持验证命令运行。在同一个客户端会话里，按显示的路径分两次请求写入，等待两次操作结束，再输入 `done`。只有第一份文件内容正确、第二份文件没有生成、审计里出现与本次测试对应的允许和拒绝记录等条件同时满足，才会报告匹配。程序只清理符合预期的测试文件。若有残留，请人工检查。

Codex 使用 `codex`，并在 [`/hooks`](https://learn.chatgpt.com/docs/hooks) 中审阅 `PreToolUse` 的 `Bash|apply_patch` 配置。Pi 使用 `pi`，请审阅项目扩展和[信任设置](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/security.md)。未经批准的项目扩展可能不会加载。更换版本、目录、策略或挂钩命令后重新验证。

```sh
fencectl uninstall claude --dry-run
fencectl uninstall claude
fencectl doctor
```

如果安装时用了 `--global`，卸载时也要用同一作用域。卸载后重启客户端，并确认原有设置和正常任务已恢复。

## 怎样理解输出

- `scan --json .` 只检查选中的文件。`no-targets` 表示未选中任何目标，`incomplete` 表示至少一项未完成。空目录和检查不完整的用户目录不会得到满分。
- `doctor` 报告检测到的程序、配置、作用域和模式。`doctor --verify` 只在进程内检查 Claude 和 Codex 的协议样例。`doctor --live` 只说明本次会话的两次操作符合预期。同权限的进程可能改写本地证据。
- `check --json 'git status'` 只给出判断。强制模式下退出码 0、10、11、2 分别表示允许、拒绝、需要确认和用法或配置错误。`exec --non-interactive` 不会自动批准需要确认的操作。
- `verify` 核对现有日志的序号和哈希链。日志无法证明所有事件都被记录，也无法代替对文件、Git 索引和上游服务的检查。

## 选择适合的限制

`fencectl init` 创建示例策略。只有确定要替换已有策略时才用 `--force`。`doctor --deep` 和 `doctor --verify` 根据 `--dir` 选择读取项目策略的目录。

只读评审可以在测试仓库根目录的 `.fencectl.yaml` 中写入以下内容。用 `fencectl policy validate` 检查。自动发现的项目配置只能收紧用户策略或内置限制。只将已审阅的文件传给 `--config`。

```yaml
apiVersion: fencectl/v1
version: 1
role: readonly
```

只读角色能限制已识别的写操作。[六次文档实测](SECURITY_EVAL.md#a-controlled-document-task)中，即使只要求返回标题，默认策略也允许了模型额外发起的普通文本写入。只读角色会同时拦下主动要求的写入。客户端没有交给挂钩的操作也不在检查范围内。`mcp-proxy` 需要逐个接入服务器，范围只到实际经过该代理的连接。

需要操作系统限制时，单独使用 `sandbox` 或 `--sandbox`。macOS Seatbelt、Linux bubblewrap 和 Landlock 的能力不同。Windows Job Object 管理进程和资源，进程仍能读写文件和访问网络。Windows 上请求 `--no-net` 会在启动子进程前失败。详见[平台说明](THREAT_MODEL.md#platform-controls)。

Git 钩子使用 `fencectl install git-hook --dry-run` 预览。在普通仓库中，现有的常规 pre-commit 会备份并串联执行，卸载时恢复。已有钩子管理器的项目请在原流程中加入 `fencectl diff-gate --staged`，有审阅过的锁文件再加入 `fencectl lock --verify --staged`。本地提交检查仍需配合服务端审核。[GitHub Action 示例](../README.md#github-actions)说明了比较基准和 SARIF 输出。

## 数据与隐私

运行 `fencectl watch --once --no-color` 或 `fencectl audit --json --limit 3`，对照规则判断和处理指令。`deny` 配合 `observe` 表示观察模式允许继续，`block` 表示守卫发出了阻止指令。最终文件是否写入、提交是否成功，需要另行核对。`--limit` 只控制最近显示的记录数，校验和汇总仍涵盖全部历史。

[同一条需要确认的规则](CLIENT_SUPPORT.md#same-changes-through-three-different-clients)在不同客户端中有不同结果。Claude 会向宿主请求审批，Codex 和 Pi 的适配器直接阻止。三者都可能在工具被拒绝后正常退出。使用 `balanced` 时，原生工具在项目根目录首次完整写入 `.env.example`，可使用空占位符或少量指定的默认值，如 `LOG_LEVEL=info`。已有文件、任意字符串和 `.env.local` 仍按原规则检查。

默认审计路径为 `~/.fencectl/audit.jsonl`，保留决定、规则标识和处理方式等元数据，省略命令正文。写入失败时程序会告警，并继续执行当前策略决定。会话状态可能含有本地会话标识。旧日志原样保留。

只有显式设置 `FENCECTL_AUDIT_COMMANDS=redacted` 才会保留经过部分遮盖的命令，用于 `policy replay`。未识别的敏感内容可能留在日志中。回放会报告跳过的记录，遮盖和截断会影响判断。请勿公开原始日志、客户端会话或真实凭据。

公开的 345 个样本用于回归。真实环境的效果请按[客户端、工具和版本](CLIENT_SUPPORT.md)分别判断。发现敏感问题请按[安全报告流程](../SECURITY.md)私下反馈。
