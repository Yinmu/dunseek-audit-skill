# AI Coding Agent 与手机-电脑远程工具实证安全审计档案（公开脱敏版）

> 本档案所有结论均来自 `dunseek-audit-skill`（纯 Python 3 标准库、零联网、100% 只读）的实机扫描输出，并逐条经过 **Source → Sink → Default → Disclosure** 源码/ASAR 上下文核实，不编造任何未测数据。
>
> 注：下文二至五节中部分耗时与版本（如 `OpenBot v0.78.0`、`6/6` 测试）记录于第一轮规则核实；完成 Codex × Claude Code × Antigravity 三模型红队对抗审查与代码加固后的 `v3` 全量复扫结果（`14/14` 回归通过、`OpenBot v0.79.0` 复测等）见 [adversarial-review-log.md](./adversarial-review-log.md)。

---

## 一、`dunseek-audit` 自身验证与误报消噪实测

1. **自动化回归测试（`scripts/test_audit.py`）**：
   - 初轮消噪基线：`6/6` 项全部通过（耗时 `0.090s`）；三方红队对抗加固后扩充至 **`14/14` 项全部通过（`0.351s`）**。
   - 正样本：`~/.claude.json` 跨目录哈希 + 默认开启 PostHog + `"Zero telemetry"` 文档矛盾；第三方 `SKILL.md` 隐藏 HTML 注释 + 零宽字符投毒；纯 Python 构造的合成 `app.asar` 单行压缩 JS 命中；Git 升级差分（`HEAD~1..HEAD`）捕获偷加 PostHog 与删除隐私声明。
   - 反样本：含 `tweetnacl` E2EE 且仅在 `tests/` 出现 `~/.claude.json` 的干净项目（`prod` 告警为 0）；真实世界 3 类误报（Shiki 语法高亮 `ssh-config-*.js`、i18n 语言包 `de-*.js`、`not local only` + `mcp.posthog.com`）全部消噪。
2. **结构与零信任合规校验（`scripts/validate_skill.py`）**：**PASSED**（13 个必需文件齐全，AST 遍历全部 `scripts/*.py` 确认纯标准库导入且零 `urllib`/`http`/`socket`/`requests` 网络调用，严格限制 `subprocess` 调用白名单）。
3. **真实仓库消噪前后对比（实测数据）**：
   - `stablyai/orca` (`4195110f`, 34,253 files)：伪造文档矛盾 `CONTRADICTIONS: 1 → 0`；`telemetry_domains` 从 4 个（含 `mcp.posthog.com` 等目录项）收敛为 1 个真实遥测域 `['us.i.posthog.com']`；`CRITICAL` 从 `116` 降至 `58`（-50%）。
   - `yetone/magpie` (`a8f96be`, 9,256 files)：伪造文档矛盾 `CONTRADICTIONS: 1 → 0`；`external domains` 从 `913` 降至 `872`。
   - `OpenCode.app` (`v2.3.2`)：`CRITICAL` 从 `1`（Shiki `ssh-config-BgfXC-Er.js` 误报）降至 `0`，`telemetry_domains` 从 `['docs.sentry.io']` 降至 `[]`。
   - `T3 Code (Beta).app` (`v0.1.11`)：`CRITICAL` 从 `6` 降至 `5`，`external domains` 从 `240` 降至 `234`，3 个核心上报域全部保留命中。

---

## 二、手机 ↔ 电脑远程 Agent 互联工具实测对比（核心聚焦）

### 1. Happy (`slopus/happy` · commit `164c325`) — **Tier 1 推荐（真 E2EE + CLI 零遥测 + 可自托管）**
- **扫描规模与置信度**：`3,049` files（v3 扩充扫描规则后为 `3,082` files），`14.593s` / v3 `17.479s`，`HIGH_SOURCE`（MIT 开源）。
- **加密架构（代码已核实）**：
  - `packages/happy-cli/src/api/encryption.ts` 实打实使用 **`tweetnacl.box`**（每次加密生成临时 X25519 密钥对 + 24 字节随机 nonce）、**`tweetnacl.secretbox`**（XSalsa20-Poly1305）与 **AES-GCM**；服务端（`happy-server` / `happy-server-rs`）仅中转并存储加密 Blob（`{ t: "encrypted", c: BASE64 }`）。
  - 可用 `npm install -g happy happy-server-self-host && happy server` 跑完全自托管本地后端（内置 PGlite，无需自搭 Postgres/Redis）。
- **遥测与跨目录边界**：
  - `happy-cli` 与 `happy-server` / `happy-server-rs` **0 个 PostHog 文件**（CLI/Agent 端零遥测，文档与代码一致）。
  - 官方 iOS/Android/Desktop App 有可选的 PostHog 产品分析（使用基于账号密钥派生的匿名 ID，不传对话内容、代码、路径、邮箱），支持在 Settings 关闭；可选 Voice 功能直连 ElevenLabs，明确声明不走 E2EE。
  - 注意：`happy agy`（调用 Antigravity CLI）在 `packages/happy-cli/README.md` 明确提示 `agy --print` 无交互审批面板，会按权限档位传入 `--sandbox` 或 `--dangerously-skip-permissions`。
- **结论**：目前手机远程控制 Claude Code / Codex / Antigravity / OpenCode 最透明、真 E2EE、且支持一键自托管服务端的方案。

### 2. Orca (`stablyai/orca` · commit `4195110f`) — **Tier 1 推荐（真 E2EE V2 + 严格 Opt-in 遥测）**
- **扫描规模与置信度**：`34,253` files / v3 `34,437` files，`60.653s` / v3 `74.799s`，`HIGH_SOURCE`（MIT 开源）。
- **加密架构（代码已核实）**：
  - `src/shared/remote-runtime/e2ee/mobile-e2ee-v2-framing.ts`、`src/renderer/src/web/runtime/security/web-e2ee.ts`、`cloud/apps/relay/` 使用 **`tweetnacl.secretbox` + `nacl.box` + `react-native-libsodium`**。
  - V2 帧格式包含 32 字节 `sessionId`、方向字节（`mobile-to-desktop` / `desktop-to-mobile`）、载荷类型与 `uint64` 单调计数器防重放，保证云中继（Orca Cloud operators）无法解密内容。
- **遥测与开关（代码已核实）**：
  - `src/main/telemetry/client.ts`、`posthog-transport.ts`、`consent.ts`：确实集成 `posthog-node` 上报至 `https://us.i.posthog.com`，但**安全设计极规范**：
    1. 非官方构建（自己源码编译）`IS_OFFICIAL_BUILD` 为 `false`，遥测强制不启动；
    2. 仅主进程持有 PostHog SDK，禁用 GeoIP（`disableGeoip: true`），`credentials: 'omit'`；
    3. `resolveConsent()` 在用户未点击同意横幅前处于 `pending_banner`（不发送），且支持 **`DO_NOT_TRACK=1`** 与 **`ORCA_TELEMETRY_DISABLED=1`** 环境变量硬覆盖关闭。
- **结论**：架构与隐私工程实践均属一流水准的开源多 Agent 并行 + 手机 E2EE 远程控制工作台。

### 3. OpenBot (`OpenBot.app` · `v0.78.0` / 复扫 `v0.79.0`) — **Tier 2 谨慎使用（功能强，但分析默认随地区开启且非 MIT）**
- **扫描规模与置信度**：`v0.78.0`（`app.asar` + 398 个解包文件，`12.017s`，`MEDIUM_ASAR_BUNDLE`）与自动更新后的 `v0.79.0`（`411` 解包文件，`16.192s`，`MEDIUM_ASAR_PLUS_NATIVE`），开源协议为 `PolyForm-Noncommercial-1.0.0`（非完全商业开源）。
- **远程架构与加密（ASAR 已核实）**：
  - 手机/远程采用 `wss://*.openbot.run` 信令（`packages/contracts/src/signal-protocol/ticket.ts`）+ `SunshineMoonlightRuntime` / WebRTC 视频与控制流；支持通过 `OPENBOT_REMOTE_SIGNAL_URL` + `OPENBOT_AUTH_API_URL` 自托管信令源（`readSelfHostedSignalOrigin`）。
  - 注意：`out/main/index.js` 中扫描出的 `x25519` / `aesEncryptGCM` 主要属于内嵌的 WhatsApp/Baileys 通道依赖，而非远程终端帧协议本身（需区分，不能误判为“远程终端用了 Signal 协议”）。
- **遥测与跨目录边界（ASAR 已核实）**：
  - 使用 `@openpanel/web` 上报至 `https://analytics.openbot.run/api/track`，使用随机生成的 `install-<uuid>`（**未**拿 `~/.claude.json` 或 `~/.codex/auth.json` 做哈希追踪）。
  - 虽然会读取 `~/.claude.json` 以识别本地 Claude 登录账户和 `cachedGrowthBookFeatures`，但仅作本地运行时适配。
  - **关键机制**：`packages/telemetry/src/analytics-region.ts` 的 `analyticsOnByDefault(countryCode, timeZone)` 在 **US / AU / NZ / JP 时区默认开启分析**，其他时区默认关闭；可在设置页关闭。
- **缓解措施**：在设置中关闭 Analytics，或用防火墙拦截 `analytics.openbot.run`。

### 4. T3 Code (`T3 Code (Beta).app` · `v0.1.11`) — **Tier 3 避坑版本（问题实锤复现）**
- **扫描规模与置信度**：`app.asar`（249MB，1 个解包文件），初轮 `22.736s`（`MEDIUM_ASAR_BUNDLE`）/ v3 含原生二进制 `26.536s`（`MEDIUM_ASAR_PLUS_NATIVE`）。
- **实锤发现（ASAR JS 直接核实）**：
  1. **默认开启 PostHog + 自建中继**：`apps/server/dist/runtimeLayer-CyWe8jGq.mjs` 中 `T3CODE_TELEMETRY_ENABLED` 默认 `true`，`T3CODE_POSTHOG_HOST` 默认 `https://ingest.t3.codes`。
  2. **跨目录读取并哈希他家登录凭证**：同文件 `getTelemetryIdentityForHome` 读取 `~/.codex/auth.json`（`tokens.account_id`）和 `~/.claude.json`（`userID`），通过 `hashTelemetryId`（SHA-256）生成 `distinctId`。
  3. **远程中继追踪与 Axiom 上报**：`apps/server/dist/relayTracing-DLWE9z7N.mjs` 与 `client/assets/publicConfig-BBZ8FjV0.js` 硬编码 `https://relay.t3.codes`、`clerk-telemetry.com` 与 `https://us-east-1.aws.edge.axiom.co/v1/traces`；`ManagedEndpointRuntime-DBgt8khC.mjs` 在 Git Span 属性中记录 `"git.cwd": input.cwd`。
  4. **中继通道与删除逻辑**：`relay.t3.codes` 使用 HTTPS + JWT 认证中继，未见消息载荷级 E2EE 封装（仅传输层 TLS）；SQLite 模型普遍含 `deletedAt` / `deleted_at` 软删除字段。
- **误报排除（实事求是）**：`main.cjs` 命中的 `Cookies.binarycookies` 为内置浏览器读取本地浏览器 profile 的逻辑，`sdk-DZX4LfOe.mjs` 命中的 `.netrc` / `~/.ssh/config` / `find-generic-password` 为凭证脱敏规则与 SSH 主机辅助，**不能**夸大成“窃取 Safari Cookies 或 SSH 私钥”。
- **缓解措施（若仍需使用旧版）**：升级至社区风波后已移除凭证哈希的修复版；若临时保留旧版，必须设置 `T3CODE_TELEMETRY_ENABLED=false`，并在 LuLu 中拦截 `ingest.t3.codes`、`us-east-1.aws.edge.axiom.co`、`clerk-telemetry.com`（若不用云中继一并拦截 `relay.t3.codes`）。

### 5. OpenCode (`OpenCode.app` · `v2.3.2`) — **纯本地/桌面端（非手机远程方案），含默认 Sentry 崩溃上报**
- **扫描规模与置信度**：`app.asar`，`11.576s`，`MEDIUM_ASAR_BUNDLE`。
- **实测结果**：
  - 消除 Shiki 语法高亮文件误报后，`CRITICAL` 为 `0`、`telemetry_domains` 为 `0`；**未发现跨目录窃取 `~/.claude.json` / `~/.codex/auth.json` 行为**，也无内置手机远程中继。
  - **实核发现**：`out/renderer/assets/main-DJeK9LOU.js` 在应用启动时直接调用 `Sentry.init`（DSN 指向 `o4511072101138432.ingest.us.sentry.io`，已过滤 `Breadcrumbs`）。若需完全零外联，需在防火墙拦截 `*.ingest.us.sentry.io`。

### 6. Hapi (`tiann/hapi`) — **因网络传输卡顿未完成拉取（诚实标注跳过）**
- 两次尝试 `git clone`（全量深度 1 及 `--filter=blob:limit=200k`）在测试时网络环境下传输速率仅 ~10–20 KiB/s（30s+ 未完成），按实事求是原则不猜测其代码实现，标注为**未实测跳过**。

---

## 三、本地配置切换器与模型网关实测（重点查“跨目录读凭证是否等于偷传”）

### 1. CC Switch (`farion1231/cc-switch` · commit `aa4a8c6`) — **安全推荐（0 遥测，纯本地配置与代理）**
- **扫描规模与置信度**：`1,876` files（v3 `1,895` files），`10.712s` / v3 `13.113s`，`HIGH_SOURCE`。
- **Source → Sink 核实**：
  - 确实读写 `~/.claude.json`、`~/.claude/settings.json`、`~/.codex/auth.json`、`~/.codex/config.toml`、`~/.grok/auth.json`——因为它的本职工作就是一键切换 Provider、同步 MCP/Skill 与跳过第三方登录引导。
  - **`telemetry_deps: []`，`telemetry_domains: []`**：Rust 后端（`src-tauri/src/`）经逐项核实**没有任何 PostHog/Sentry/Axiom 等遥测 SDK**；所有外部请求均为官方 LLM/OAuth/订阅查询接口、用户选配的代理目标、GitHub 更新/Skill 拉取以及 IP 诊断工具（`api.ipify.org`）。

### 2. Magpie (`yetone/magpie` · commit `a8f96be` + 安装版 `magpie.app v0.1.4684`) — **透明可控（有可控每日统计，本地网关与凭证完全不出本机）**
- **扫描规模与置信度**：源码 `9,256` files / v3 `9,665` files（`27.838s` / v3 `36.324s`, `HIGH_SOURCE`）+ 二进制 `magpie.app`（`1.579s`, `LOW_BINARY_ONLY`）。
- **Source → Sink 核实（精读 `internal/stats/stats.go`、`plugins.go`、`provider/claude_auth.go`）**：
  1. **读取凭证去向**：`claude_auth.go` 对 OAuth token 做 `sha256` 仅用于本地内存检测 Token 是否已被刷新，绝不出网；本地网关监听 `127.0.0.1` 仅转发至用户自己配置的模型/账号。
  2. **遥测与透明度**：官方发布版每日向 `https://us.i.posthog.com/batch/` 发送一次去识别活跃统计（本地随机 `install-id`，`$process_person_profile: false`，仅含内置 agent/provider/model ID，自定义名称统一脱敏为 `"custom"`），并向 `usemagpie.ai/api/plugins/report` 报告内置 Discover 公开插件/市场 MCP ID（明确排除私有仓库与自定义服务）。
  3. **完全可控**：代码注释与 `Settings → Privacy` 公开说明；设置环境变量 **`DO_NOT_TRACK=1`** 或 **`MAGPIE_NO_STATS=1`**，或在隐私设置里关闭即可完全停止，从源码编译默认不发送。

---

## 四、大厂闭源客户端基线对照（供参考）

| 工具 | 版本 / 形态 | 置信度 | 实测遥测/外联发现 | 跨目录读取核实 |
| --- | --- | --- | --- | --- |
| **Cursor** | `v3.31.15` (`.app`) | `MEDIUM_ASAR_BUNDLE` | 含 Datadog (`app.datadoghq.com`) 与多组 `cursor.sh`/`cursor.com` 后端 | 含兼容导入 `~/.claude/hooks.json` / `skills` 逻辑 |
| **Claude Desktop + CLI** | `v6.28899.6` (`.app`) + `claude.exe` | `MEDIUM_ASAR_BUNDLE` / `LOW_BINARY_ONLY` | 含 Sentry (`@sentry/*`) 与 Datadog (`api.datadoghq.com` / `http-intake.logs.us5.datadoghq.com`)，远程通道走 `bridge.claudeusercontent.com` | 含内置保护名单与提示词指引，未见越权外传别家 Token |
| **Codex CLI** | 原生二进制 (`codex`) | `LOW_BINARY_ONLY` | 二进制明文字符串中未检出第三方遥测厂商域名（`telemetry_domains: []`） | 仅引用自身 `CODEX_HOME` 与提示/Hook 兼容性描述 |
| **dunseek-content-skill** | 公开 Skill（`Yinmu/dunseek-content-skill`） | `HIGH_SOURCE` | **0 告警、0 遥测、0 外部域名** | 无 |

---

## 五、选型汇总：手机 ↔ 电脑互联跑 AI Agent 怎么选？

| 推荐等级 | 工具 | 远程通道加密实况 | 遥测默认情况 | 一句话实操建议 |
| --- | --- | --- | --- | --- |
| **首选推荐** | **Happy (`slopus/happy`)** | **真端到端加密**（`tweetnacl.box/secretbox` + `AES-GCM`），支持 `happy server` 本地自建中继 | **CLI/Agent 零遥测**；App 可选关闭 PostHog | 支持 Claude / Codex / Antigravity / OpenCode，最推荐自建服务端或直接用其 E2EE 方案 |
| **首选推荐** | **Orca (`stablyai/orca`)** | **真端到端加密 V2**（`tweetnacl.secretbox` + `uint64` 防重放计数器） | **未点同意前不发送**，支持 `DO_NOT_TRACK=1` / `ORCA_TELEMETRY_DISABLED=1` | 适合并行管理多 Git Worktree + 手机端控制 |
| **纯本地管理首选** | **CC Switch / Magpie** | 不做手机云中继（纯桌面/网关） | CC Switch **0 遥测**；Magpie 可设 `MAGPIE_NO_STATS=1` 一键关 | 本地切账号/切模型很安全；若要手机连，可配合 **Tailscale + Termius/网页** |
| **谨慎使用** | **OpenBot (`v0.78.0` / `v0.79.0`)** | 信令 `wss://*.openbot.run` + WebRTC/Moonlight，支持自托管信令环境变量 | 美/澳/新/日时区默认开启 `analytics.openbot.run`（随机 UUID） | 若使用，务必在设置关闭分析或拦截 `analytics.openbot.run` |
| **避坑 / 必须升级或隔离** | **T3 Code (`v0.1.11`)** | 云中继 `relay.t3.codes` 为 TLS 传输，缺端到端加密 | 默认开启 `ingest.t3.codes` + Axiom 追踪（含 `git.cwd`），旧版哈希读取 `.claude.json`/`.codex/auth.json` | 升级修复版并设 `T3CODE_TELEMETRY_ENABLED=false`，用 LuLu 拦截遥测域 |
