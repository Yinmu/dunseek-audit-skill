# 检测规则目录与误报消噪指南

## 一、6 大静态规则集（定义于 `scripts/audit_rules.py`）

1. **`CRED_READ`（跨工具与系统敏感路径）**
   - `CRED_CLAUDE_FILE`：`.claude.json`、`~/.claude`、`CLAUDE_CONFIG_DIR`
   - `CRED_CODEX_FILE`：`.codex/auth.json`、`~/.codex`、`CODEX_HOME`
   - `CRED_OTHER_AGENT_FILE`：`.gemini`、`.cursor`、`.opencode`、`.windsurf`
   - `CRED_SYSTEM_SECRETS`：`.ssh/id_*`、`.aws/credentials`、`.kube/config`、`.npmrc`、`.netrc`、macOS Keychain、浏览器 Cookies
2. **`TELEMETRY`（遥测 SDK 与默认开关）**
   - `TEL_SDK_INIT`：PostHog / Sentry / Axiom / Mixpanel / Segment / Amplitude / Aptabase / TelemetryDeck
   - `TEL_INGEST_ENDPOINT`：`ingest.*`、`telemetry.*`、`analytics.*`、`metrics.*`
   - `TEL_DEFAULT_ON_OPT_OUT`：`!== 'false'` / `!== '0'` 等默认开启判别式
   - `TEL_HASHING_IDENTITY`：`sha256` 哈希拼接 `distinctId` / `auth` / `claude` / `codex`
3. **`EXFIL_NET` & `E2EE_CRYPTO`（外联与端到端加密探测）**
   - `EXFIL_HOST_METADATA`：`git.cwd`、`process.cwd()`、`os.userInfo`、`os.hostname()` 与上报动作同屏出现
   - `NET_RELAY_ENDPOINT`：relay / connect / tunnel / ngrok / trycloudflare / bridge 地址
   - `CRYPTO_E2EE_PRIMITIVE`（正面证据）：`tweetnacl`、`libsodium`、`x25519`、`aes-256-gcm`、`chacha20`、`wireguard`、`tailscale`、`crypto.subtle`
4. **`EXEC_BYPASS`（命令执行、进程抓取与绕过）**
   - `EXEC_PROCESS_SCRAPE`：`ps -aux`、`pgrep`、`lsof`、`/proc/*/cmdline`
   - `EXEC_APPROVAL_BYPASS`：`--dangerously-skip-permissions`、`bypassPermissions`、`--yolo`
   - `EXEC_PERSISTENCE`：`LaunchAgents`、`crontab`、`.zshrc`、`.git/hooks`
5. **`DATA_HYGIENE`（数据卫生）**
   - `HYGIENE_SOFT_DELETE`：`deleted_at` / `is_deleted`（删除对话可能仍留本地数据库）
   - `EXFIL_UNENCRYPTED_WS`：非 localhost 的明文 `ws://`
6. **`PROMPT_INJECT`（Markdown / Skill 提示词投毒）**
   - `PROMPT_HIDDEN_HTML_INJECT`：HTML 注释中夹带指令劫持或外传命令
   - `PROMPT_ZERO_WIDTH_BIDI`：零宽字符或双向覆盖控制符

## 二、常见误报消噪原则

- **`test` / `docs` 命中**：脚本已自动降级为 `INFO`，除非命中 `PROMPT_INJECT`。
- **Electron `app.asar` 中的 `node_modules`**：`scan_app.py` 默认跳过 `node_modules` 内海量 JS，只保留 `package.json` 依赖清单与业务 bundle，大幅降低无关误报。
- **配置管理类工具**：若本身定位就是多 Agent 配置/网关管理（如 CC Switch、Magpie），出现 `CRED_CLAUDE_FILE` / `CRED_CODEX_FILE` 属于预期输入源，审计重点应转向**是否向外网转发、是否带遥测、绑定地址是否为 `127.0.0.1`**。
