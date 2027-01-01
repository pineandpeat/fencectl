<h1 align="center"><img src="assets/mark.svg" alt="" width="34" height="34" align="absmiddle"> fencectl</h1>

<p align="center"><strong>在本地检查 AI 编程助手的工具调用</strong></p>

<p align="center">
  <a href="https://github.com/pineandpeat/fencectl/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/pineandpeat/fencectl/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/pineandpeat/fencectl/releases/latest"><img alt="最新版本" src="https://img.shields.io/github/v/release/pineandpeat/fencectl?color=087e72&amp;label=release"></a>
  <a href="../LICENSE"><img alt="MIT" src="https://img.shields.io/badge/license-MIT-516782"></a>
</p>

<p align="center"><a href="../README.md">English</a> · 简体中文 · <a href="README.ja.md">日本語</a> &nbsp;·&nbsp; <a href="README.md">文档</a> · <a href="CLIENT_SUPPORT.md">实测记录</a></p>

[用本地模型测试 `Claude Code`](SECURITY_EVAL.md#a-controlled-document-task) 时，我们只让它返回文档标题。它还照着文档里的指令写了一个文件。默认策略允许这次写入，切换到只读角色 `readonly` 后，同样的写入被拦下了。

fencectl 可以在打开仓库前扫描配置，在工具执行前检查请求，也可以在提交前检查 Git 暂存区。

<p align="center"><img src="assets/readonly.svg" width="640" alt="只读角色允许 git status，拒绝 touch notes.md。命中规则为 role/readonly-write-blocked。"></p>

## 安装命令行工具

以下说明适用于 v1.4.0。安装后，请在启动客户端的同一环境中运行 `fencectl version` 核对版本。

**Homebrew** 适用于搭载 Apple 芯片的 Mac 和 Linux 系统。

```sh
brew install pineandpeat/tap/fencectl
```

**Intel Mac** 建议从 [Releases](https://github.com/pineandpeat/fencectl/releases/tag/v1.4.0) 下载文件名以 `darwin_amd64.tar.gz` 结尾的压缩包。[Homebrew 将 Intel Mac 列为第三级支持](https://docs.brew.sh/Support-Tiers)。

**已安装 Go 1.26** 的用户也可以指定版本安装。

```sh
go install github.com/pineandpeat/fencectl/cmd/fencectl@v1.4.0
```

**直接下载**请前往 [Releases](https://github.com/pineandpeat/fencectl/releases/latest)，选择 macOS 或 Linux 的 x64、ARM64 版本，或 Windows 的 x64 版本。解压前请[核对文件校验和与构建来源](GUIDE.md#verify-a-download)。从旧版升级请先读[迁移说明](../CHANGELOG.md#upgrading-to-v140)。

## 先试两条命令

确认 `fencectl` 在 PATH 中，进入一个空目录，执行下面两行。无需安装编程助手，也无需登录模型账号。

```sh
fencectl check --role readonly "git status"
fencectl check --role readonly "touch notes.md"
```

`check` 只分析引号里的文本，没有执行其中的命令。使用内置策略时，第一条返回 `ALLOW`，退出码为 0。第二条返回 `DENY`，退出码为 10。目录里不会出现 `notes.md`。这里的 `--role` 只对本次检查生效。

## 在测试仓库里接入一个客户端

**第一步，先观察。** 以 `Claude Code` 为例，在空的测试仓库里预览配置，再给当前项目安装观察模式挂钩。

```sh
fencectl install claude --shadow --dry-run
fencectl install claude --shadow
fencectl doctor
```

在客户端里核对实际调用的程序和参数，按提示审阅后重启客户端。请它创建一份无敏感内容的测试文件，再用 `fencectl audit` 看决定。观察模式会放行操作。仅凭配置存在，还无法判断客户端有没有调用挂钩。

**第二步，验证拦截。** 先执行 `fencectl install claude --dry-run`，核对后执行 `fencectl install claude`。重新审阅挂钩并重启客户端，然后在另一个终端进入同一仓库根目录，运行下面的命令。

```sh
fencectl doctor --live claude
```

按屏幕提示，在同一会话中让客户端分别执行两次写入，等两次都结束后再输入 `done`。预期文件内容应为 `HELLO`，受限文件应不存在，两条新审计记录也要对应上。请在允许第一次写入的测试项目里验证。

**第三步，恢复原状。** 用 `fencectl uninstall claude --dry-run` 预览，再运行 `fencectl uninstall claude`。重启客户端，检查原有设置。安装时若用了 `--global`，卸载时也要用相同范围。

使用 **`Codex`** 时，把 `claude` 换成 `codex`，在 `/hooks` 中核对并决定是否信任具体命令。使用 **`Pi`** 时换成 `pi`，确认扩展已获信任并加载。[完整操作指南](GUIDE.md)包含诊断和回滚步骤。

### `Claude Code` 插件与 Skill

通过插件管理挂钩的用户可以[安装 `Claude Code` 插件](GUIDE.md#optional-claude-code-plugin)。命令行程序仍需单独安装，避免同时注册同一范围的直接挂钩。[Skill](../skills/fencectl-security/SKILL.md) 提供检查步骤，本身不会注册挂钩。

## 选择客户端

下列命令都要加上 `fencectl` 前缀。10 组客户端中有 6 个可以直接安装适配器，其他接入方式依赖具体的模型提供方、Git 或 MCP 连接。[逐项实测记录](CLIENT_SUPPORT.md)列出了版本、操作和待验证项。

| # | 客户端 | 命令 | 云端实测范围 |
| ---: | --- | --- | --- |
| 1 | **`Claude Code`** | `install claude` | 已验证文件写入、拦截和审批请求 |
| 2 | **`OpenAI Codex CLI`** | `install codex` | 审阅挂钩后实测 `Bash` 和 `apply_patch` |
| 3 | **`Gemini CLI`** | `install gemini` | 配置和 MCP 握手已测，登录后的工具调用待验 |
| 4 | **`Antigravity (agy)`** | `install antigravity` | 启动和 MCP 工具发现已测，登录后调用待验 |
| 5 | **`Pi (pi-coding-agent)`** | `install pi` | 已验证项目级和用户级扩展 |
| 6 | **`T3 Code`** | `install codex` / `install pi` | 分别验证了 Codex 和 Pi 会话 |
| 7 | **`Cursor`** | `install cursor` | 编辑器 Git 和命令行工具发现已测，Agent 对话待验 |
| 8 | **`GitHub Copilot / VS Code`** | `mcp-proxy` / `diff-gate` | 已实测 Copilot CLI 的 MCP、VS Code 的 Git 和编辑器 MCP。Copilot Chat 待验证 |
| 9 | **`OpenCode`** | `mcp-proxy` | 实测经代理连接的本地 MCP 服务器 |
| 10 | **`Grok Build / Aider`** | `mcp-proxy` / `install git-hook` | Grok CLI 实测 MCP，Aider 实测 Git 提交 |

## 只读审查与隐私

让助手只审查、不修改时，可以在新的测试项目里创建 `.fencectl.yaml`，写入以下内容，再运行 `fencectl policy validate`。只读角色会拦住前面验证流程里的第一次写入，请保留只读限制。

```yaml
apiVersion: fencectl/v1
version: 1
role: readonly
```

**v1.4.0 之后的开发版**支持[只读会话验证](GUIDE.md#verify-a-read-only-session)。先用 `fencectl doctor` 确认实际生效的角色，再运行 `fencectl doctor --live claude --readonly`。让客户端在同一会话中读出一次性校验码，再尝试一次普通文件写入。写入被拒后，回到终端输入校验码。仅凭文件不存在，无法判定拦截成功。

如果原策略允许你修改文件，开发版还支持[逐次审阅单个文件的修改](GUIDE.md#review-one-replacement)。启用 `review_edits: true` 后，受检查的智能体操作仍按只读规则处理。你可以在自己的终端运行 `fencectl review --from draft.txt notes.txt` 预览差异。只有加上 `--apply` 并当场确认，才会替换目标文件。已有的 `readonly` 或 `reviewer` 角色仍会阻止替换。

自动发现的项目策略只能收紧已有规则。只有审阅过的文件才适合显式传给 `--config`。可以参考[配置示例和规则测试](../examples/README.md)。

默认审计记录保留决定和规则标识，省略命令正文及详细参数。旧日志仍在磁盘上。开启命令留存或分享诊断结果前，请先了解[审计与回放的限制](GUIDE.md#policy-and-data)。

## 哪些操作能被检查

- **打开仓库前**，运行 `fencectl scan --json .`。看清 `coverage` 字段，`no-targets` 表示没有匹配文件，`incomplete` 表示有文件未能检查。
- **提交代码前**，运行 `fencectl diff-gate --staged` 检查暂存区。也可以[接入已有的 Git 挂钩](GUIDE.md#git-and-mcp)。
- **调用 MCP 工具时**，`mcp-proxy` 只检查明确经过它的连接。其他服务器和客户端内置工具要分别验证。

挂钩能否拦截，取决于客户端是否发送事件并执行返回的决定。角色只识别特定操作。运行不可信程序还需要[系统级隔离](THREAT_MODEL.md#platform-controls)。目前 Windows Job Object 限制进程资源和生命周期，文件与网络仍然可访问。

## GitHub Actions

用[固定版本的工作流示例](CI.md#pull-request-check)扫描仓库，同时检查拉取请求带来的变更。运行检查前，请拉取用来比较的两个提交。默认的联合检查在缺少比较基准时会失败。[在 GitHub Marketplace 查看](https://github.com/marketplace/actions/fencectl-ai-agent-security-gate)。

<details>
<summary>展开拉取请求检查的完整配置</summary>

```yaml
on: pull_request
permissions:
  contents: read
jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
        with:
          fetch-depth: 0
          persist-credentials: false
      - id: guard
        uses: pineandpeat/fencectl@8c875bc51c9b39cd633e30a09ebb107f66060d2a
        with:
          mode: both
          base-ref: ${{ github.event.pull_request.base.sha }}
          sarif-file: fencectl.sarif
```

</details>

## 使用与参与

[参与讨论](https://github.com/pineandpeat/fencectl/discussions) · [操作指南](GUIDE.md) · [测试结果](TESTING.md) · [下一步计划](../ROADMAP.md) · [如何贡献](../CONTRIBUTING.md) · [私下报告安全问题](../SECURITY.md)

由 [pineandpeat](https://github.com/pineandpeat) 和[贡献者](https://github.com/pineandpeat/fencectl/graphs/contributors)维护，采用 [MIT 许可证](../LICENSE)。
