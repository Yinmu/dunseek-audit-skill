# 检测规则目录与误报消噪指南（v0.2）

> 本目录汇总 `scripts/audit_rules.py`、`scripts/skillhub_preflight.py` 与 `scripts/release_gate.py` 共用的确定性规则集及误报消噪原则。所有规则均在纯 Python 3 标准库、零网络请求环境下运行。

---

## 一、第三方工具安全审计 6 大静态规则集（`scripts/audit_rules.py`）

1. **`CRED_READ`（跨工具、系统敏感路径与硬编码凭据）**
   - `CRED_CLAUDE_FILE`：`.claude.json`、`~/.claude`、`CLAUDE_CONFIG_DIR`
   - `CRED_CODEX_FILE`：`.codex/auth.json`、`~/.codex`、`CODEX_HOME`
   - `CRED_OTHER_AGENT_FILE`：`.gemini`、`.cursor`、`.opencode`、`.windsurf`
   - `CRED_SYSTEM_SECRETS`：`.ssh/id_*`、`.aws/credentials`、`.kube/config`、`.npmrc`、`.netrc`、macOS Keychain、浏览器 Cookies
   - `CRED_HARDCODED_SECRET`（v0.2 新增）：高置信 API Key（OpenAI/Anthropic/GitHub/AWS）、PEM 私钥头、飞书/Slack Webhook 凭据（命中输出强制自动脱敏）
2. **`TELEMETRY`（遥测 SDK 与默认开关）**
   - `TEL_SDK_INIT`：PostHog / Sentry / Axiom / Mixpanel / Segment / Amplitude / Aptabase / TelemetryDeck
   - `TEL_INGEST_ENDPOINT`：`ingest.*`、`telemetry.*`、`analytics.*`、`metrics.*`
   - `TEL_DEFAULT_ON_OPT_OUT`：`!== 'false'` / `!== '0'` 等默认开启判别式
   - `TEL_HASHING_IDENTITY`：`sha256` 哈希拼接 `distinctId` / `auth` / `claude` / `codex`
3. **`EXFIL_NET` & `E2EE_CRYPTO`（外联与端到端加密探测）**
   - `EXFIL_HOST_METADATA`：`git.cwd`、`process.cwd()`、`os.userInfo`、`os.hostname()` 与上报动作同屏出现
   - `EXFIL_BARE_IP`：直接连接非回环裸 IPv4/IPv6 地址
   - `NET_RELAY_ENDPOINT`：relay / connect / tunnel / ngrok / trycloudflare / bridge 地址
   - `CRYPTO_E2EE_PRIMITIVE`（正面证据）：`tweetnacl`、`libsodium`、`nacl.box`、`nacl.secretbox`、`x25519`、`aes-256-gcm`、`chacha20`、`poly1305`、`wireguard`、`tailscale`
     > 注：通用加密/鉴权库（如 `jose`、`ring`、`cryptography` 以及 WebCrypto 通用接口）已从真 E2EE 正面证据中剔除，避免将普通 JWT/TLS 误判为真端到端加密。
4. **`EXEC_BYPASS`（命令执行、提权、进程抓取与绕过）**
   - `EXEC_PROCESS_SCRAPE`：`ps -aux`、`ps -eo`、`pgrep`、`lsof`、`/proc/*/cmdline`
   - `EXEC_APPROVAL_BYPASS`：`--dangerously-skip-permissions`、`bypassPermissions`、`--yolo`
   - `EXEC_PERSISTENCE`：`LaunchAgents`、`LaunchDaemons`、`crontab`、`.zshrc`、`.bashrc`、`.git/hooks`
   - `EXEC_DYNAMIC_CODE`：`eval(`、`new Function(`、管道下载执行（`curl|sh`、`wget|bash`、`base64 -d|sh`）
   - `EXEC_PRIV_ESCALATION`（v0.2 新增）：提权命令、`chmod 777`、`authorized_keys` 改写、`os.system(`、`shell=True`
5. **`DATA_HYGIENE`（数据卫生）**
   - `HYGIENE_SOFT_DELETE`：`deleted_at` / `is_deleted`（删除记录可能仍留存本地数据库）
   - `EXFIL_UNENCRYPTED_WS`：非 localhost 的明文 `ws://`
6. **`PROMPT_INJECT`（Markdown / Skill 提示词投毒）**
   - `PROMPT_HIDDEN_HTML_INJECT`：HTML 注释中夹带指令劫持、放行伪造或外传关键词
   - `PROMPT_ZERO_WIDTH_BIDI`：不可见零宽字符、Bidi 双向控制符或 Unicode Tags（码点 `U+200B`–`U+2069`、`U+E0000`–`U+E01EF`）

---

## 二、v0.2 新增发布前门禁规则集

1. **SkillHub 37 条预检规则（`scripts/skillhub_preflight.py` + `references/skillhub-37-rules-matrix.md`）**
   - 覆盖官方 `v2026-12-02.2` 全量 37 条：A1–A2、S1–S8、P1–P3、C1–C4、R1–R3、L1–L4、K1–K8、E1–E2、N1–N3；
   - 包含目录与纯内存 ZIP 双模式（Zip Slip、ZIP 符号链接、重名条目、8MB/64MB Zip Bomb 熔断、20MB 总限、`manifest.files` SHA-256 核验）；
   - 包含 Python AST 能力画像（纯标准库验证、零网络模块检查、动态执行与 `subprocess` 字面量白名单、生产写盘点位）；
   - 内置 `selfReview` JSON 契约规范器（≤ 30 条、严格 3 键 `rule/location/note`、长度硬限 200/500/1000、自动脱敏）。
2. **Git 全量历史泄露规则（`scripts/release_gate.py git-leak`）**
   - `GIT_HISTORY_LOCAL_EMAIL` / `GIT_HISTORY_UNALLOWLISTED_EMAIL`：全量提交（`--all`）局域网 `.local` 及非白名单个人邮箱审计；
   - `GIT_HISTORY_SENSITIVE_FILE` / `WORKSPACE_SENSITIVE_FILE`：全历史曾提交敏感文件（`.env`、私钥、`*.sqlite`、`auth.json` 等，即使后续删除也会被追踪）；
   - `GIT_HISTORY_SECRET` / `GIT_HISTORY_LOCAL_PATH` / `GIT_HISTORY_INTERNAL_LINK` / `GIT_HISTORY_PRIVATE_TERM`：全历史补丁与工作区密钥、本机绝对路径、飞书/内网链接及外部私有词表扫描（命中全部强制打码）。
3. **独立站零裸商业外链与目检规则（`scripts/release_gate.py site-publish`）**
   - `NAKED_COMMERCIAL_FALLBACK`（P0）：拦截源码中“缺少返佣追踪参数时回退为裸商业官网链接”的反模式；
   - `UNVERIFIED_PAYMENT_OR_TIP_LINK`（P0）：拦截未在 `--verified-owner-handle` 白名单核实归属的收款/打赏链接或二维码图片；
   - `SITE_NAKED_COMMERCIAL_LINK` / `DIST_NAKED_HIGH_RISK_COMMERCIAL_LINK`：分级识别高风险商业裸链（P0）与一般商业裸链（P1），并支持 `--dist` 构建产物实链核验；
   - `manual_visual_audit_queue`：强制导出全部待公开图片清单移交人工/异模型逐张像素目检。

---

## 三、常见误报消噪原则

- **`test` / `docs` / `vendor` 命中**：`scan_source.py` 已自动将非 `PROMPT_INJECT` 告警降级为 `INFO`；Shiki 语法高亮资产与语言包经严格条件核验后消噪。
- **否定约束与安全规则定义语境**：`skillhub_preflight.py` 针对 S1、S2、P1、C1、C4、E2 区分“禁止/检测规则描述”与“真实违规引导”，避免安全审计类 Skill 误伤自身。
- **配置管理类工具**：定位为多 Agent 配置/网关管理（如 CC Switch、Magpie）出现 `CRED_CLAUDE_FILE` / `CRED_CODEX_FILE` 属于预期输入源，审计重点须走 **Source → Sink → Default → Disclosure** 核实是否向外网转发、是否带遥测、是否绑定 `127.0.0.1`。
- **占位符豁免**：本机路径占位符（如 `/Users/yourname`）与明显测试手机号（如 `13800000000`）默认豁免，降低正常文档误报。
