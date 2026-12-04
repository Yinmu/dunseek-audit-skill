# AI Coding Agent 与手机-电脑远程工具实证安全审计档案（公开脱敏版）

> **时效、证据边界与可复现说明（C3 / R3 合规声明）**：本档案记录于 **2026 年 11 月（v0.1 阶段）**，全部观察仅对应下文标注的**特定版本号与 commit SHA**，通过在本地对公开仓库或本机已安装版本运行 `scripts/scan_source.py <repo>` 与 `scripts/scan_app.py <target.app>` 并逐条人工对照 `Source → Sink → Default → Disclosure` 源码上下文整理而成。因版权与 Skill 包体体积限制，本包内**未附带**上述第三方仓库源码快照、闭源二进制转储、脱敏完整日志或原始输出 SHA-256 哈希；因此本文全部条目均严格降级为**「该历史样本中观察到的技术事实摘录」**，不构成对任何第三方工具的推荐评级、优劣排序或对最新版本的保证。使用者请针对目标 commit 或最新版本自行运行相同命令独立核验。
>
> 注：下文第一轮记录提及的旧版独立校验脚本（`validate_skill`）已在 **v0.2** 中退役，其全部通用结构、AST 纯标准库与零联网校验能力已整合升级至 `scripts/skillhub_preflight.py` 与 `scripts/test_audit.py`。下文二至五节中部分耗时与版本记录于第一轮规则核实；三模型红队对抗审查与代码加固记录见 [adversarial-review-log.md](./adversarial-review-log.md)。

---

## 一、`dunseek-audit` 自身验证与误报消噪实测

1. **自动化回归测试（`scripts/test_audit.py`）**：
   - 初轮消噪基线：`6/6` 项全部通过（耗时 `0.090s`）；三方红队对抗加固后扩充至 **`14/14` 项全部通过（`0.351s`）**。
   - 正样本：`~/.claude.json` 跨目录哈希 + 默认开启 PostHog + `"Zero telemetry"` 文档矛盾；第三方 `SKILL.md` 隐藏 HTML 注释 + 零宽字符投毒；纯 Python 构造的合成 `app.asar` 单行压缩 JS 命中；Git 升级差分（`HEAD~1..HEAD`）捕获偷加 PostHog 与删除隐私声明。
   - 反样本：含 `tweetnacl` E2EE 且仅在 `tests/` 出现 `~/.claude.json` 的干净项目（`prod` 告警为 0）；真实世界 3 类误报（Shiki 语法高亮 `ssh-config-*.js`、i18n 语言包 `de-*.js`、`not local only` + `mcp.posthog.com`）全部消噪。
2. **结构与零信任合规校验（旧版独立校验脚本，v0.2 已整合进 `scripts/skillhub_preflight.py`）**：当时 **PASSED**（13 个必需文件齐全，AST 遍历全部脚本确认纯标准库导入且零 `urllib`/`http`/`socket`/`requests` 网络调用，严格限制 `subprocess` 调用白名单）。
3. **真实仓库消噪前后对比（实测数据）**：
   - `stablyai/orca` (`4195110f`, 34,253 files)：伪造文档矛盾 `CONTRADICTIONS: 1 → 0`；`telemetry_domains` 从 4 个（含 `mcp.posthog.com` 等目录项）收敛为 1 个真实遥测域 `['us.i.posthog.com']`；`CRITICAL` 从 `116` 降至 `58`（-50%）。
   - `yetone/magpie` (`a8f96be`, 9,256 files)：伪造文档矛盾 `CONTRADICTIONS: 1 → 0`；`external domains` 从 `913` 降至 `872`。
   - `OpenCode.app` (`v2.3.2`)：`CRITICAL` 从 `1`（Shiki `ssh-config-BgfXC-Er.js` 误报）降至 `0`，`telemetry_domains` 从 `['docs.sentry.io']` 降至 `[]`。
   - `T3 Code (Beta).app` (`v0.1.11`)：`CRITICAL` 从 `6` 降至 `5`，`external domains` 从 `240` 降至 `234`，3 个核心上报域全部保留命中。

---

## 二、手机 ↔ 电脑远程 Agent 互联工具历史样本观察

### 1. Happy (`slopus/happy` · commit `164c325`) — **历史样本观察（端侧加密实现 + CLI 未见 PostHog + 自托管入口）**
- **样本规模与置信度**：`3,049` files（v3 扩充扫描规则后为 `3,082` files），`14.593s` / v3 `17.479s`，`HIGH_SOURCE`（MIT 开源）。
- **该历史样本中观察到的加密架构**：
  - `packages/happy-cli/src/api/encryption.ts` 中观察到 **`tweetnacl.box`**（每次加密生成临时 X25519 密钥对 + 24 字节随机 nonce）、**`tweetnacl.secretbox`**（XSalsa20-Poly1305）与 **AES-GCM**；服务端（`happy-server` / `happy-server-rs`）逻辑仅中转并存储加密 Blob（`{ t: "encrypted", c: BASE64 }`）。
  - 文档提供了 `npm install -g happy happy-server-self-host && happy server` 本地自托管后端入口（内置 PGlite）。
- **该历史样本中观察到的遥测与跨目录边界**：
  - `happy-cli` 与 `happy-server` / `happy-server-rs` 中未检出 PostHog 依赖文件。
  - 官方 iOS/Android/Desktop App 中存在可选的 PostHog 产品分析（使用基于账号密钥派生的匿名 ID，提供 Settings 关闭项）；可选 Voice 功能直连 ElevenLabs，并在文档中说明不走 E2EE。
  - 注意：`happy agy`（调用 Antigravity CLI）在 `packages/happy-cli/README.md` 提示 `agy --print` 无交互审批面板，会按权限档位传入 `--sandbox` 或 `--dangerously-skip-permissions`。
- **样本观察小结**：在 `164c325` 历史样本中观察到端侧加密封装与自托管后端入口，CLI/服务端未见 PostHog；以上仅为该特定提交的静态观察，不构成推荐结论，建议用户对最新版本独立复扫。

### 2. Orca (`stablyai/orca` · commit `4195110f`) — **历史样本观察（E2EE V2 帧封装 + 同意门控遥测）**
- **样本规模与置信度**：`34,253` files / v3 `34,437` files，`60.653s` / v3 `74.799s`，`HIGH_SOURCE`（MIT 开源）。
- **该历史样本中观察到的加密架构**：
  - `src/shared/remote-runtime/e2ee/mobile-e2ee-v2-framing.ts`、`src/renderer/src/web/runtime/security/web-e2ee.ts`、`cloud/apps/relay/` 中观察到 **`tweetnacl.secretbox` + `nacl.box` + `react-native-libsodium`**。
  - V2 帧格式包含 32 字节 `sessionId`、方向字节（`mobile-to-desktop` / `desktop-to-mobile`）、载荷类型与 `uint64` 单调计数器防重放。
- **该历史样本中观察到的遥测与开关**：
  - `src/main/telemetry/client.ts`、`posthog-transport.ts`、`consent.ts` 集成了 `posthog-node` 上报至 `https://us.i.posthog.com`，该样本中的门控条件如下：
    1. 非官方构建（自行源码编译）时 `IS_OFFICIAL_BUILD` 为 `false`，遥测逻辑不启动；
    2. 仅主进程持有 PostHog SDK，配置 `disableGeoip: true`、`credentials: 'omit'`；
    3. `resolveConsent()` 在用户未点击同意横幅前处于 `pending_banner`（不发送），并检查 **`DO_NOT_TRACK=1`** 与 **`ORCA_TELEMETRY_DISABLED=1`** 环境变量覆盖关闭。
- **样本观察小结**：在该历史提交（`4195110f`）样本中观察到端侧 E2EE 帧封装与显式同意门控遥测，不代表后续版本变更情况。

### 3. OpenBot (`OpenBot.app` · `v0.78.0` / 复扫 `v0.79.0`) — **历史样本观察（部分时区默认开启分析 + 非 MIT 协议）**
- **样本规模与置信度**：`v0.78.0`（`app.asar` + 398 个解包文件，`12.017s`，`MEDIUM_ASAR_BUNDLE`）与自动更新后的 `v0.79.0`（`411` 解包文件，`16.192s`，`MEDIUM_ASAR_PLUS_NATIVE`），该样本标注开源协议为 `PolyForm-Noncommercial-1.0.0`。
- **该历史样本中观察到的远程架构与加密**：
  - 手机/远程使用 `wss://*.openbot.run` 信令（`packages/contracts/src/signal-protocol/ticket.ts`）+ `SunshineMoonlightRuntime` / WebRTC 视频与控制流；支持通过 `OPENBOT_REMOTE_SIGNAL_URL` + `OPENBOT_AUTH_API_URL` 配置自托管信令源（`readSelfHostedSignalOrigin`）。
  - 注意：`out/main/index.js` 中扫描出的 `x25519` / `aesEncryptGCM` 主要属于内嵌的 WhatsApp/Baileys 通道依赖，而非远程终端帧协议本身（需区分，不能误判为“远程终端用了 Signal 协议”）。
- **该历史样本中观察到的遥测与跨目录边界**：
  - 集成 `@openpanel/web` 上报至 `https://analytics.openbot.run/api/track`，使用随机生成的 `install-<uuid>`（该样本中未见对 `~/.claude.json` 或 `~/.codex/auth.json` 做哈希追踪）。
  - 读取 `~/.claude.json` 用于本地 Claude 登录账户与 `cachedGrowthBookFeatures` 运行时适配。
  - **区域默认开关**：`packages/telemetry/src/analytics-region.ts` 的 `analyticsOnByDefault(countryCode, timeZone)` 在该样本中对 **US / AU / NZ / JP 时区默认开启分析**，其他时区默认关闭；设置页提供关闭项。
- **复核建议**：如使用该版本，可在设置中核对 Analytics 开关，或按需用防火墙拦截 `analytics.openbot.run`。

### 4. T3 Code (`T3 Code (Beta).app` · `v0.1.11`) — **历史样本观察（仅针对 2026-11 采样的 `v0.1.11` 版本）**
- **样本规模与置信度**：`app.asar`（249MB，1 个解包文件），初轮 `22.736s`（`MEDIUM_ASAR_BUNDLE`）/ v3 含原生二进制 `26.536s`（`MEDIUM_ASAR_PLUS_NATIVE`）。
- **该历史版本 ASAR JS 中观察到的现象（复现命令：`python3 scripts/scan_app.py "/Applications/T3 Code (Beta).app"`）**：
  1. **默认开启 PostHog + 自建中继**：`apps/server/dist/runtimeLayer-CyWe8jGq.mjs` 中 `T3CODE_TELEMETRY_ENABLED` 默认 `true`，`T3CODE_POSTHOG_HOST` 默认 `https://ingest.t3.codes`。
  2. **跨目录读取并哈希他家登录凭证**：同文件 `getTelemetryIdentityForHome` 读取 `~/.codex/auth.json`（`tokens.account_id`）和 `~/.claude.json`（`userID`），通过 `hashTelemetryId`（SHA-256）生成 `distinctId`。
  3. **远程中继追踪与 Axiom 上报**：`apps/server/dist/relayTracing-DLWE9z7N.mjs` 与 `client/assets/publicConfig-BBZ8FjV0.js` 硬编码 `https://relay.t3.codes`、`clerk-telemetry.com` 与 `https://us-east-1.aws.edge.axiom.co/v1/traces`；`ManagedEndpointRuntime-DBgt8khC.mjs` 在 Git Span 属性中记录 `"git.cwd": input.cwd`。
  4. **中继通道与删除逻辑**：`relay.t3.codes` 使用 HTTPS + JWT 认证中继，该版本中未见消息载荷级 E2EE 封装（仅传输层 TLS）；SQLite 模型含 `deletedAt` / `deleted_at` 软删除字段。
- **误报排除（实事求是）**：`main.cjs` 命中的 `Cookies.binarycookies` 为内置浏览器读取本地浏览器 profile 的逻辑，`sdk-DZX4LfOe.mjs` 命中的 `.netrc` / `~/.ssh/config` / `find-generic-password` 为凭证脱敏规则与 SSH 主机辅助，**不能**夸大成“窃取 Safari Cookies 或 SSH 私钥”。
- **复核建议（针对该历史版本）**：核实上游后续版本是否已变更相关逻辑；若仍在本机保留 `v0.1.11` 旧版，可设置 `T3CODE_TELEMETRY_ENABLED=false`，并在本机防火墙中按需拦截 `ingest.t3.codes`、`us-east-1.aws.edge.axiom.co`、`clerk-telemetry.com`（及 `relay.t3.codes`）。

### 5. OpenCode (`OpenCode.app` · `v2.3.2`) — **历史样本观察（本地桌面端，含默认 Sentry 崩溃上报）**
- **样本规模与置信度**：`app.asar`，`11.576s`，`MEDIUM_ASAR_BUNDLE`。
- **该历史样本中观察到的现象**：
  - 消除 Shiki 语法高亮文件误报后，`CRITICAL` 为 `0`、`telemetry_domains` 为 `0`；在该样本静态扫描中未观察到跨目录外传 `~/.claude.json` / `~/.codex/auth.json` 的路径，也未见内置手机远程中继。
  - `out/renderer/assets/main-DJeK9LOU.js` 在应用启动时直接调用 `Sentry.init`（DSN 指向 `o4511072101138432.ingest.us.sentry.io`，已过滤 `Breadcrumbs`）。若需阻断崩溃上报，可在防火墙拦截 `*.ingest.us.sentry.io`。

### 6. Hapi (`tiann/hapi`) — **因网络传输卡顿未完成拉取（诚实标注跳过）**
- 两次尝试 `git clone`（全量深度 1 及 `--filter=blob:limit=200k`）在测试时网络环境下传输速率仅 ~10–20 KiB/s（30s+ 未完成），按实事求是原则不猜测其代码实现，标注为**未实测跳过**。

---

## 三、本地配置切换器与模型网关历史样本观察（核查“跨目录读凭证的去向”）

### 1. CC Switch (`farion1231/cc-switch` · commit `aa4a8c6`) — **历史样本观察（该提交未检出遥测 SDK）**
- **样本规模与置信度**：`1,876` files（v3 `1,895` files），`10.712s` / v3 `13.113s`，`HIGH_SOURCE`。
- **该历史样本中的 Source → Sink 观察**：
  - 代码读写 `~/.claude.json`、`~/.claude/settings.json`、`~/.codex/auth.json`、`~/.codex/config.toml`、`~/.grok/auth.json`，对应其 Provider 切换、MCP/Skill 同步与跳过登录引导功能。
  - 在该提交扫描结果中 `telemetry_deps: []`、`telemetry_domains: []`；Rust 后端（`src-tauri/src/`）中未观察到 PostHog/Sentry/Axiom 遥测 SDK，外部请求指向官方 LLM/OAuth/订阅查询接口、用户配置的代理目标、GitHub 更新/Skill 拉取以及 IP 诊断工具（`api.ipify.org`）。

### 2. Magpie (`yetone/magpie` · commit `a8f96be` + 安装版 `magpie.app v0.1.4684`) — **历史样本观察（含可关闭每日统计）**
- **样本规模与置信度**：源码 `9,256` files / v3 `9,665` files（`27.838s` / v3 `36.324s`, `HIGH_SOURCE`）+ 二进制 `magpie.app`（`1.579s`, `LOW_BINARY_ONLY`）。
- **该历史样本中的 Source → Sink 观察（对照 `internal/stats/stats.go`、`plugins.go`、`provider/claude_auth.go`）**：
  1. **读取凭证去向**：在 `claude_auth.go` 中观察到对 OAuth token 做 `sha256` 仅用于本地内存检测 Token 是否已被刷新，未观察到外传路径；本地网关监听 `127.0.0.1` 并按用户配置转发。
  2. **遥测与字段范围**：该提交中官方发布版配置每日向 `https://us.i.posthog.com/batch/` 发送一次去识别活跃统计（本地随机 `install-id`，`$process_person_profile: false`，仅含内置 agent/provider/model ID，自定义名称替换为 `"custom"`），并向 `usemagpie.ai/api/plugins/report` 报告内置 Discover 公开插件/市场 MCP ID（代码中排除了私有仓库与自定义服务）。
  3. **开关配置观察**：源码与 `Settings → Privacy` 提供了关闭方式，检查环境变量 **`DO_NOT_TRACK=1`** 或 **`MAGPIE_NO_STATS=1`**，源码自行编译时默认不发送。

---

## 四、大厂闭源客户端历史对照观察（仅对应当时本机版本）

| 工具 | 采样版本 / 形态 | 置信度 | 该样本中观察到的遥测/外联端点 | 该样本中观察到的跨目录逻辑 |
| --- | --- | --- | --- | --- |
| **Cursor** | `v3.31.15` (`.app`) | `MEDIUM_ASAR_BUNDLE` | 观察到 Datadog (`app.datadoghq.com`) 与多组 `cursor.sh`/`cursor.com` 后端 | 观察到兼容导入 `~/.claude/hooks.json` / `skills` 逻辑 |
| **Claude Desktop + CLI** | `v6.28899.6` (`.app`) + `claude.exe` | `MEDIUM_ASAR_BUNDLE` / `LOW_BINARY_ONLY` | 观察到 Sentry (`@sentry/*`) 与 Datadog (`api.datadoghq.com` / `http-intake.logs.us5.datadoghq.com`)，远程通道为 `bridge.claudeusercontent.com` | 观察到内置保护名单与提示词指引，静态扫描未观察到外传他家 Token |
| **Codex CLI** | 原生二进制 (`codex`) | `LOW_BINARY_ONLY` | 二进制可打印字符串中未检出第三方遥测厂商域名（`telemetry_domains: []`） | 仅观察到自身 `CODEX_HOME` 与提示/Hook 兼容性描述 |
| **dunseek-content-skill** | 公开 Skill（`Yinmu/dunseek-content-skill`） | `HIGH_SOURCE` | 该次静态扫描未检出告警、遥测依赖或外部域名 | 无 |

---

## 五、历史观察汇总（2026 年 11 月特定版本实测，后续版本请自行复跑确认）

| 观察分类 | 对象与实测版本 | 实测版本远程通道加密 | 实测版本遥测默认情况 | 核验建议 |
| --- | --- | --- | --- | --- |
| **端侧加密样本** | **Happy (`slopus/happy` · `164c325`)** | 源码使用 `tweetnacl.box/secretbox` + `AES-GCM`，支持 `happy server` 自托管 | CLI/Agent 端未见 PostHog；App 可选关闭 | 可按 `scan_source.py` 复核最新提交 |
| **端侧加密样本** | **Orca (`stablyai/orca` · `4195110f`)** | 源码使用 `tweetnacl.secretbox` + `uint64` 防重放计数器 | 未点同意前不发送，支持 `DO_NOT_TRACK=1` / `ORCA_TELEMETRY_DISABLED=1` | 可按 `scan_source.py` 复核最新提交 |
| **本地管理样本** | **CC Switch (`aa4a8c6`) / Magpie (`a8f96be`)** | 无手机云中继 | CC Switch 未检出遥测依赖；Magpie 支持 `MAGPIE_NO_STATS=1` 关闭 | 本地配置切换器，按需核验监听地址与开关 |
| **区域默认开启样本** | **OpenBot (`v0.78.0` / `v0.79.0`)** | `wss://*.openbot.run` 信令 + WebRTC，支持自托管信令环境变量 | 实测版本在部分时区默认开启 `analytics.openbot.run`（随机 UUID） | 如使用该版本可在设置关闭分析或拦截分析域名 |
| **历史问题样本** | **T3 Code (`v0.1.11`)** | 实测版本 `relay.t3.codes` 为 TLS 传输，未见载荷级 E2EE | 实测版本默认开启 `ingest.t3.codes` + Axiom，并读取 `.claude.json`/`.codex/auth.json` 哈希 | 请优先核实上游后续修复版，旧版需关闭环境变量并配合防火墙 |
