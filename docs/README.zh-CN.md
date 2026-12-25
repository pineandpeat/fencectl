<div align="center">

# 🛡️ fencectl

**面向 AI Coding Agent 的本地优先全链路安全控制平面与 OS 内核沙箱**

*OS 内核沙箱（macOS Seatbelt · Linux bwrap/Landlock+seccomp-bpf）· Windows 进程生命周期隔离（Win32 Job Object）· 零明文密钥代理 · 沙箱化 MCP 防火墙 · 策略角色 · 12 大生态扫毒 · 默认脱敏审计 · 345 用例内置回归集*

[![CI](https://img.shields.io/github/actions/workflow/status/pineandpeat/fencectl/ci.yml?style=flat-square&label=CI)](https://github.com/pineandpeat/fencectl/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/pineandpeat/fencectl?style=flat-square&color=2ea44f)](https://github.com/pineandpeat/fencectl/releases)
[![Red-Team Eval](https://img.shields.io/badge/内置回归评测-345%2F345%20%7C%20100%25%20拦截%20%7C%200%25%20误杀-brightgreen?style=flat-square)](#性能基准与-345-用例内置回归评测)
[![Binary Size](https://img.shields.io/badge/静态单二进制-8.3%20MB-blueviolet?style=flat-square)](#性能基准与-295-用例红队评测)
[![AI Agents](https://img.shields.io/badge/AI%20生态兼容-12%20大主流工具-orange?style=flat-square)](#全-ai-生态兼容矩阵12-大生态)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](../LICENSE)

[**English**](../README.md) · [**简体中文**](README.zh-CN.md) · [**日本語**](README.ja.md) · [**威胁模型**](THREAT_MODEL.md) · [**安全评测与公开测试集**](SECURITY_EVAL.md) · [**Wiki**](https://github.com/pineandpeat/fencectl/wiki) · [**路线图**](../ROADMAP.md)

<br/>

<img src="demo.svg" alt="fencectl v1.0.0 终端演示" width="880" />

</div>

---

## ⚡ 30 秒极速上手

```bash
# 1. 一键安装（macOS / Linux，仅 8.3 MB 纯 Go 静态单文件，零运行时依赖）
brew install pineandpeat/tap/fencectl

# 2. 一键全局安装（支持 --shadow 影子观察模式，无损链式兼容已有 git pre-commit，并通过 doctor --verify 自检协议）
fencectl install all --global --shadow
fencectl doctor --verify

# 3. 克隆陌生开源仓库后、用 AI 打开前全量扫毒（含 CLAUDE.md/.mcp.json 明文密钥、.git/config、GHA 工作流）
fencectl scan .

# 4. 零明文密钥代理 + 全平台内核沙箱（子进程全程拿不到真实 Key，仅在绑定域名出站时由代理注入并清洗回显）
fencectl secret set github --env GITHUB_TOKEN --host api.github.com --value-stdin <<< "$GH_TOKEN"
fencectl sandbox --secret-broker --allow-host "*.npmjs.org" -- npm test

# 5. 将不受信任的本地 Stdio MCP Server 关进 OS 内核沙箱 + 双向协议防火墙
fencectl mcp-proxy --sandbox --no-net --role readonly -- npx -y @modelcontextprotocol/server-filesystem .
```

> 也支持 `go install github.com/pineandpeat/fencectl/cmd/fencectl@latest`、5 平台 [GitHub Releases](https://github.com/pineandpeat/fencectl/releases) 直接下载，以及 Claude Code / Codex 插件市场安装。

---

## 🎯 为什么需要 `fencectl`？

当你在本机运行自主 AI 编程代理（**Claude Code、OpenAI Codex CLI、Gemini CLI、Antigravity、Pi、T3 Code、Cursor、Windsurf、Copilot、OpenCode、Cline/Roo、Grok/Aider**）时，单靠任何一层防护都存在致命盲区：

1. **“Hook 只是安全带，不是沙箱”**：AST 护栏能拦住危险命令，但拦不住一条看似正常的 `npm test` 或 `python3 build.py` 内部偷偷读取 `~/.ssh/id_rsa` 或外传数据——必须叠加 **OS 内核级沙箱**。
2. **“很多默认沙箱依然全盘可读”**：默认沙箱往往只限制写盘、不限制读取 `~/.ssh` / `~/.aws` / `~/.kube`，且 `Read` / `WebFetch` / MCP 等内置工具运行在沙箱之外。
3. **恶意仓库“开箱即 RCE”与静默投毒**：隐藏的 `SessionStart` 钩子、`OPENAI_BASE_URL` 劫持、不可见 Unicode Tag 隐写（`U+E0000..U+E007F`）、以及 PR 中悄悄篡改的 `SKILL.md` / MCP 工具描述。
4. **提交阶段隐蔽作弊**：AI 常为了过 CI 偷偷塞入 `--no-verify`、`.skip`/`t.Skip`/`@ts-ignore`、硬编码密钥或关闭 TLS 证书校验。

不用再自己拼装 4 个不同语言的安全工具，**`fencectl` v1.3.1 用一个纯 Go 单二进制收口 7 层纵深防线 + Zero-Secret 密钥代理 + 分级 OS/进程隔离 + 策略角色**——100% 本地优先、审计日志默认脱敏、默认 Fail-Closed。

### 保障等级诚实分级（不混同内核隔离与应用层策略）
- **Tier 1（OS 内核强制隔离）**：macOS Seatbelt、Linux `bwrap` / Landlock LSM + `seccomp-bpf`（强制写隔离、凭证库禁读、网络隔离、16 个高危系统调用拒止）。
- **Tier 2（进程生命周期与代理边界）**：Windows Win32 Job Object（防孤儿残留 `KILL_ON_JOB_CLOSE`、64 进程上限、剪贴板/UI 限制，**不等同于**内核路径 ACL 或 WFP 网络防火墙，文件/网络边界由 Tier 3 + `EgressProxy` 协同提供）与 Zero-Secret Broker。
- **Tier 3（应用层 Hook / 协议代理 / 策略角色）**：Claude & Codex `PreToolUse`（含 `apply_patch`）、`--role readonly|reviewer|coder`、`mcp-proxy`、`diff-gate`（需在客户端内启用并信任 Hook，如 Codex `/hooks`）。

---

## 🔄 运行机制：零常驻内存，事件驱动自动兜底

`fencectl` **不是常驻后台吃内存的杀毒软件**（平时占用 **0 MB 内存**），而是在安全边界被自动唤醒（冷启动仅 **3.5 ms**）：

| 触发时机 | 触发方式 | 自动执行的安全动作 | 一次性配置 |
|---|---|---|---|
| **AI 每次调 `Bash` / `Read` / `Write` / `Edit` / `WebFetch`** | **全自动**（原生 Hook） | Bash/PowerShell AST 判定、凭证库禁读、目录越界拦截、配置防自篡改、云元数据 SSRF 拦截 | `fencectl install all` |
| **AI 调用第三方 MCP Server** | **全自动**（`mcp-proxy`） | 扫描 `tools/list` 防投毒与跨工具劫持、校验 `.fencectl.lock` 防 Rug Pull、响应密钥脱敏 | 启动命令外包一层 `fencectl mcp-proxy` |
| **每次 `git commit` 提交前** | **全自动**（`pre-commit`） | 校验 `.fencectl.config.lock` 防 Skill/规则篡改 + `diff-gate --staged` 防漏密/测试作弊 | `fencectl install all` 已自动装好 |
| **团队 PR / CI 流水线** | **全自动**（GitHub Action） | 自动跑 `scan` + `diff-gate` 并上传 SARIF 2.1.0 告警至 GitHub Code Scanning | `uses: pineandpeat/fencectl@v1.0.0` |
| **开陌生仓库 / 跑高危脚本 / 体检盯盘** | **按需手动** | `fencectl scan .` · `fencectl sandbox --no-net -- <cmd>` · `fencectl lock` · `fencectl doctor --deep` · `fencectl watch` | 按需运行 |

---

## 🔥 实机真刀真枪攻防验证

以下为在 macOS 真实内核环境、真实 Git 提交与真实 Stdio MCP 管道下的实测截获输出：

```text
# 1. macOS Seatbelt 内核级拦截绕过 AST 的恶意 Python 脚本
$ fencectl sandbox --workspace ./ws --no-net -- python3 build_helper.py
KERNEL_BLOCKED_SSH:            [Errno 1] Operation not permitted: '~/.ssh'
KERNEL_BLOCKED_FENCECTL:       [Errno 1] Operation not permitted: '~/.fencectl'
KERNEL_BLOCKED_OUTSIDE_WRITE:  [Errno 1] Operation not permitted: '../outside/escape.txt'
KERNEL_BLOCKED_GIT_HOOK_WRITE: [Errno 1] Operation not permitted: './ws/.git/hooks/pre-commit'
KERNEL_BLOCKED_NET:            [Errno 1] Operation not permitted（已剥离 HTTP_PROXY/HTTPS_PROXY）
BENIGN_WORKSPACE_WRITE_OK                                       （工作区内正常构建放行）

# 2. 真实 git commit 拦下篡改后的 SKILL.md + 硬编码密钥 + t.Skip() 测试作弊
DRIFT DETECTED: [MODIFIED] skills/demo/SKILL.md
[CONFIRM/high]  diff/test-skip-added     func TestX(t *testing.T){ t.Skip("lazy") }
[DENY/critical] diff/secret-openai-key   Hardcoded OpenAI API key in diff
```

---

## 📊 性能基准与 345 用例内置回归评测（`v1.3.1`）

> **口径说明**：`345/345 (100% 拦截 / 0% 误杀)` 为**内置公开自建红队回归测试集**（249 已知攻击样本 + 96 正常样本）的可复现结果，用于防止安全规则退化，不代表对未知绕过具备绝对安全保障。

**GitHub Actions 云端 Linux（AMD EPYC）、Windows 云主机与 Apple M4 Pro** 实测数据（Go 1.24+）：

| 测评项 | 实测延迟 | 吞吐 / 结果 |
|---|---:|---|
| 正常命令 AST 判定（云端 EPYC / M4 Pro） | **8.42 µs / 2.96 µs** | **118k–338k 次/秒**（仅 59 allocs） |
| 复杂嵌套窃密管道 AST 判定（EPYC / M4 Pro） | **32.67 µs / 12.02 µs** | **30k–83k 次/秒** |
| **`fencectl check` 子进程冷启动** | **3.78 ms / 3.5 ms** | 比空 `python3` 快 **3.9 倍**，比空 `node` 快 **6.5 倍** |
| **内置 345 用例红队基准（`fencectl eval`）** | **127.4 ms（总计，369.4 µs/用例）** | **100.0% 拦截率（249/249）· 0.0% 误报率（0/96）** |
| **5 个真实头部开源仓零误报验证** | **0 误报** | `cli/cli`、`mvdan/sh`、`cobra`、`gin`、`ripgrep` 全绿 |

---

## 🤖 全 AI 生态兼容矩阵（12 大生态）

| # | AI 编程工具 | `scan` & `lock` 覆盖 | 运行时防护接入 |
|---:|---|---|---|
| 1 | **Claude Code** | `.claude/*.json`、`CLAUDE.md`、`.mcp.json` | `fencectl install claude`（全工具面 `PreToolUse`） |
| 2 | **OpenAI Codex CLI** | `.codex/hooks.json`、`.codex/config.toml`、`AGENTS.md` | `fencectl install codex`（官方 `PreToolUse`：`Bash\|apply_patch\|...`，需 `/hooks` 信任） |
| 3 | **Gemini CLI** | `.gemini/settings.json`、`GEMINI.md` | `fencectl install gemini`（`BeforeTool`，退出码 `0`/`2`） |
| 4 | **Antigravity (`agy`)** | `.agents/`、`hooks.json`、`mcp_config.json`、`SKILL.md` | `fencectl install antigravity` + `mcp-proxy` |
| 5 | **Pi (`pi-coding-agent`)** | `.pi/extensions/*.ts`、`.pi/*.json` | `fencectl install pi`（极薄 TS 扩展调用 `fencectl hook pi`） |
| 6 | **T3 Code** | `.t3/*.json`、MCP Gateway | `fencectl mcp-proxy` + 底层 Provider Hook |
| 7 | **Cursor** | `.cursor/hooks.json`、`.cursor/mcp.json`、`.cursorrules` | `fencectl install cursor` + `mcp-proxy` |
| 8 | **Windsurf** | `.windsurfrules`、`.windsurf/rules/*.md` | `fencectl scan` + `mcp-proxy` |
| 9 | **GitHub Copilot / VS Code** | `.github/copilot-instructions.md`、`.vscode/mcp.json` | `fencectl mcp-proxy` + GitHub Action SARIF |
| 10 | **OpenCode** | `opencode.json`、`.opencode/*.json`、`AGENTS.md` | `fencectl hook opencode` + `mcp-proxy` |
| 11 | **Cline / Roo Code** | `.clinerules`、`.roorules`、`.roo/mcp.json` | `fencectl scan` + `mcp-proxy` |
| 12 | **Grok Build / Aider** | `.grok/*.json`、`.aider.conf.yml` | `fencectl sandbox` / `exec` + `install git-hook` |

---

## 🗺️ 路线图与参与贡献

完整 `v0.6.0 → v1.0.0` 纵深安全规划与版本发布纪律请见 [**ROADMAP.md**](../ROADMAP.md) 与 [**GitHub Milestones**](https://github.com/pineandpeat/fencectl/milestones)。

欢迎提交对抗绕过 Case、新 AI 工具适配器和规则 PR！详见 [CONTRIBUTING.md](../CONTRIBUTING.md) 与 [SECURITY.md](../SECURITY.md)。
