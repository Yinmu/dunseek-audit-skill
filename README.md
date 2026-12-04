# Dunseek Audit · SkillHub 审核预检与安全盲审引擎（v0.2）

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3 stdlib](https://img.shields.io/badge/Python%203-stdlib%20only-3776AB.svg)](./scripts/skillhub_preflight.py)
[![Zero Network](https://img.shields.io/badge/Scripts-zero%20network-10B981.svg)](./scripts/skillhub_preflight.py)
[![SkillHub 37 Rules](https://img.shields.io/badge/SkillHub-37%20rules%20preflight-D97706.svg)](./references/skillhub-37-rules-matrix.md)

面向 **Skill 作者、独立开发者与重度 AI 工具使用者** 的纯 Python 3 标准库、本地脚本零联网、默认只读的**发布前预检与第三方 AI 安全审计 Skill**。

- GitHub 仓库：`https://github.com/Yinmu/dunseek-audit-skill`
- 开源协议：`MIT`

---

## 一、适合谁 / 不适合谁

### 适合你，如果你遇到以下任意场景
- **准备向生财 SkillHub 提交或更新 Skill**：想在正式上传前，本地一次跑完官方 `v2026-12-02.2` **全量 37 条条款**的确定性机检（目录与纯内存 ZIP 双校验、AST 导入别名+全参污点核验、SVG 文本与视觉双扫、5 类依赖清单 K5 锁版本校验、E1/E2 `runEvents` 1:1 双向校验），并一键生成符合长度/条数/脱敏硬约束的新链 `selfReview` JSON（支持 `--merge-blind-review` 合并异模型盲审并自动重算 `verdict` 与退出码）。
- **准备把项目推到公开 GitHub 或部署独立站**：怕旧提交或可达对象里残留 `.env`、密钥、本机路径、`.local` 局域网邮箱或私密词；怕独立站漏出“缺返佣参数回退裸商业官网链接”、大写 URL 绕过或未核实精确账户路径的收款/打赏入口；想用标准化跨模型只读盲审守住最后一关。
- **准备安装或升级第三方 AI Coding Agent / MCP / Electron 桌面端**：想用本地只读扫描 + `Source → Sink → Default → Disclosure` 核实是否存在默认遥测、跨目录哈希读取 `~/.claude.json` / `~/.codex/auth.json`、版本升级背刺或“伪 E2EE”。

### 不适合你，如果你期待以下能力
- **不替你自动点击提交上架、自动 `git push` 或自动部署站点**：本 Skill 坚持本地只读预检与「本地已审待发」报告，最终对外写操作必须由真人确认执行。
- **不替代平台最终审核或内核级防火墙**：预检通过能显著减少结构、清单、权限与隐私硬伤导致的驳回，但最终结论以 SkillHub 平台审核为准；运行时连续零盲区拦截需配合 macOS 开源防火墙 LuLu 或 `mitmproxy`。

---

## 二、两大场景 × 六种工作模式

```text
dunseek-audit v0.2（2 大场景 × 6 个精简模式，共用 audit_rules.py 单底座）
├── 场景 A：对外发布前自审与盲审总闸（发出去前守门）
│   ├── 模式 1：SkillHub 37 条新规预检 + selfReview 生成   → scripts/skillhub_preflight.py
│   └── 模式 2：Git 全历史泄露 & 独立站零裸商业外链门禁    → scripts/release_gate.py + references/blind-review-protocol.md
└── 场景 B：第三方 AI 工具与本地应用深度安全审计（装进来前验毒）
    ├── 模式 3：源码 / MCP / Skill 仓库审计 + Git 防背刺   → scripts/scan_source.py
    ├── 模式 4：已安装 .app / app.asar / 分块二进制审计    → scripts/scan_app.py
    ├── 模式 5：运行时只读快照观测（持久化默认关闭）       → scripts/probe_runtime.py
    └── 模式 6：手机 ↔ 电脑远程 Agent E2EE 四问验真        → references/threat-model.md
```

![v0.2 两大场景与六种工作模式全景](assets/01-audit-workflow.jpg)

![v0.2 实机自检输出与跨家族盲审加固闭环](assets/02-gate-checklist.jpg)

---

## 三、使用前准备与外部能力权限说明（K6）

### 1. 本地运行环境、写盘安全约束与生财 MCP
- **Python 3.9+ 运行环境**：全部本地脚本仅依赖 Python 3.9+ 标准库，无需 `pip install` 任何第三方包，零网络模块。若本机未预装 Python 3.9+，可按以下方式获取：macOS 通过 `xcode-select --install` 或 `https://www.python.org/downloads/`（或 `brew install python`）；Linux 通过发行版包管理器（`apt`/`dnf`）；Windows 从 `https://www.python.org/downloads/` 安装。
- **报告写盘硬约束**：六个生产审计/门禁脚本（`skillhub_preflight.py`、`release_gate.py`、`scan_source.py`、`scan_app.py`、`probe_runtime.py` 及共用底座 `audit_rules.py`）默认仅输出终端 `stdout`、不写盘（独立的回归测试套件 `scripts/test_audit.py` 仅在运行测试时于系统临时目录创建并自动清理临时夹具）；仅在用户显式传 `--json` / `--self-review-out` 时，经根目录与子目录 fd 逐级 `O_NOFOLLOW` + 临时文件 `fsync` 原子替换写出单个文件。输出路径默认限定在当前工作目录内（或由 `--output-root` 指定），**默认拒绝覆盖既有文件**（需显式加 `--force` 才允许覆盖），并始终拒绝符号链接、系统敏感目录和被审目标目录内部。
- **生财 MCP（可选，用于 SkillHub 运行进度上报）**：如需在宿主 AI 中启用运行进度上报，需要先按照 https://scys.com/onepage/mcpHelp 接入生财 MCP。运行进度上报仅上传不含用户内容的阶段事件键，未接入时不影响全部本地脚本离线运行。

### 2. 本地只读命令行工具与可选工具完整说明表

| 工具 | 用途 | 官方来源与安装 / 获取方式 | 所需权限、联网与退出方式 |
| --- | --- | --- | --- |
| `Python 3.9+` | 执行全部本地只读预检与安全审计脚本 | `https://www.python.org/downloads/`（macOS 可用 Xcode CLT / Homebrew，Linux 用包管理器） | 仅当前用户本地执行权限，零联网，无需管理员权限 |
| `git` | `release_gate.py git-leak` 与 `scan_source.py` 只读扫描提交历史、可达对象与版本差分 | `https://git-scm.com/`（macOS Xcode CLT 或官方安装包） | 仅目标仓库本地只读权限，不访问远端网络 |
| `codesign` | `scan_app.py` 读取 macOS `.app` 签名权限元数据 | macOS 系统内置（`/usr/bin/codesign`） | 仅目标 `.app` 只读元数据权限，不联网 |
| `pgrep` / `ps` / `lsof` | `probe_runtime.py` 只读查询进程树、活跃网络连接与打开路径名 | macOS / Linux 系统内置 | 仅当前用户进程只读观测权限，不联网、不读取文件内容 |
| `crontab` | `probe_runtime.py` 仅在显式传 `--check-persistence` 时执行 `crontab -l` 只读查看 | macOS / Linux 系统内置 | 仅当前用户计划任务只读权限（默认关闭不调用），不联网 |
| LuLu（可选，脚本不调用） | macOS 连续内核级出站防火墙拦截 | 官网 `https://objective-see.org/products/lulu.html`（源码 `https://github.com/objective-see/LuLu`）；`.dmg` 或 `brew install --cask lulu` | 需授权 macOS Network Extension 系统扩展；本地过滤不外发流量；可通过安装包 Uninstaller 完整卸载 |
| `mitmproxy`（可选，脚本不调用） | 本地代理抓包查验实际外发载荷 | 官网 `https://mitmproxy.org/`（源码 `https://github.com/mitmproxy/mitmproxy`）；`brew install mitmproxy` 或官网发行包 | 仅监听 `127.0.0.1:8888`；HTTPS 解密需临时信任本地 CA 证书；结束时停止进程、清除代理环境变量并删除钥匙串临时 CA |

---

## 四、推荐实操流程与全部真实命令

```bash
# 1. 运行完整回归、ZIP 安全变异、属性校验与狗粮自举 CI 测试（纯标准库、零联网）
python3 scripts/test_audit.py

# 2. SkillHub 37 条新规预检（支持本地目录或纯内存 .zip，支持直出单行 selfReview JSON）
python3 scripts/skillhub_preflight.py /path/to/skill-dir --emit-self-review-arg
python3 scripts/skillhub_preflight.py . --strict-zero-network --max-file-kb 512 --fail-on-blocker

# 3. 合并异模型只读盲审发现（合并后自动重算 verdict 与退出码；输出限定在当前目录或 --output-root）
python3 scripts/skillhub_preflight.py /path/to/skill.zip \
  --merge-blind-review ./blind-review.json \
  --self-review-out ./self-review.json \
  --fail-on-blocker

# 4. 推公开 GitHub 仓库前：全量历史（--all + 可达 blob 与历史图片元数据/视觉门禁）泄露扫描
#    若含历史/工作区图片会先返回 NEEDS_VISUAL_AUDIT，逐张目检后追加 --ack-visual-oid <OID> 复跑
python3 scripts/release_gate.py git-leak /path/to/repo --fail-on-p0
python3 scripts/release_gate.py git-leak /path/to/repo --ack-visual-oid "<verified-oid>" --fail-on-p0

# 5. 独立站上线前：零裸商业外链、回退反模式、精准账户路径收款核验、SVG 双扫与图片目检队列
python3 scripts/release_gate.py site-publish /path/to/site-src \
  --dist /path/to/site-dist \
  --site-domain "example.com" \
  --verified-owner-handle "your-handle" \
  --fail-on-p0

# 6. 第三方开源 Agent / MCP / Skill 仓库只读审计（含最近 50 次提交或版本差分）
python3 scripts/scan_source.py /path/to/repo --git-history 50 --json ./source-audit.json
python3 scripts/scan_source.py /path/to/repo --git-diff v0.1.0..v0.2.0 --output-root /tmp --json /tmp/audit-diff.json

# 7. 已安装 macOS .app / Electron app.asar / 分块流式原生二进制只读审计
python3 scripts/scan_app.py "/Applications/Target.app" --json ./app-audit.json

# 8. 运行态进程树只读快照（默认不读 shell rc/crontab；需查持久化时显式加 --check-persistence）
python3 scripts/probe_runtime.py --process "target-name" --duration 15 --interval 2
```

### 跨 Agent 安装方式
- **生财 SkillHub**：直接通过 SkillHub 安装使用。
- **Codex / Antigravity**：复制到 `.agents/skills/dunseek-audit/` 或 `~/.agents/skills/dunseek-audit/`（仓库自带 `agents/openai.yaml`）。
- **Claude Code / Cursor**：复制到对应 `.claude/skills/dunseek-audit/` 或 `.cursor/skills/dunseek-audit/` 目录。

---

## 五、历史公开脱敏实测观察摘要

![历史实证审计档案对比](assets/03-real-audit-evidence.jpg)

以下观察摘自 [audit-evidence.md](./reports/audit-evidence.md)（采样时间：**2026 年 11 月**，由 `scan_source.py` / `scan_app.py` 扫描并经 `Source → Sink` 上下文复核；仅代表标注的特定版本/提交号当时的观察记录，不代表后续更新版本现状）：

| 实测观察分组 | 对象与实测版本/提交 | 当时观察到的远程通道加密机制 | 当时观察到的遥测与开关实现 |
| --- | --- | --- | --- |
| 端侧加密示例 | Happy（`slopus/happy` · `164c325`） | 代码使用 `tweetnacl.box` / `secretbox` + AES-GCM，支持本地自托管后端 | CLI/Agent 端未检出 PostHog；App 端支持在设置关闭 |
| 端侧加密示例 | Orca（`stablyai/orca` · `4195110f`） | 代码实现 E2EE V2（`uint64` 计数器防重放） | 默认未同意前不发送，支持 `DO_NOT_TRACK=1` 覆盖关闭 |
| 本地配置工具 | CC Switch（`aa4a8c6`）/ Magpie（`a8f96be`） | 无手机云中继模块 | CC Switch 未检出遥测依赖；Magpie 支持 `MAGPIE_NO_STATS=1`，本地凭证未外发 |
| 区域默认开启分析 | OpenBot（`v0.78.0` / `v0.79.0`） | `wss://*.openbot.run` 信令 + WebRTC，支持环境变量自托管信令 | `analytics-region.ts` 在部分时区默认开启 `analytics.openbot.run`，可在设置关闭 |
| 历史问题样本 | T3 Code（`v0.1.11`） | `relay.t3.codes` 为 TLS 传输，当时未见载荷级 E2EE 封装 | 当时版本默认开启 `ingest.t3.codes` + Axiom，并对本地凭证路径做 SHA-256 哈希（请按最新版本实测复核） |

跨模型红队对抗审查与代码加固记录见 [adversarial-review-log.md](./reports/adversarial-review-log.md)。

---

## 六、素材来源与授权声明（R3）

本仓库 `assets/` 目录下全部图片均为本项目原创制作，不含任何第三方版权图片、字体包或隐私截图，统一按根目录 [LICENSE](./LICENSE)（**MIT License**）授权公开发布与二次使用：

| 文件路径 | 作者与生成方式 | 内容范围与脱敏核验 | 适用许可与发布范围 |
| --- | --- | --- | --- |
| `assets/01-audit-workflow.jpg` | 本仓库作者（Yinmu）原创 HTML/CSS 架构图，本地无头浏览器渲染并转为 JPEG | 展示 v0.2 两大场景 × 六种工作模式、受限写盘规则与 5 步 `runEvents` 流程，无第三方素材与本机路径 | MIT License（同 `./LICENSE`），允许随 SkillHub 与公开仓库发布 |
| `assets/02-gate-checklist.jpg` | 本仓库作者（Yinmu）原创 HTML/CSS 实测面板，本地无头浏览器渲染并转为 JPEG | 展示本包 v0.2 真实自检输出、回归测试通过统计与跨家族盲审加固清单，已去除宿主机路径 | MIT License（同 `./LICENSE`），允许随 SkillHub 与公开仓库发布 |
| `assets/03-real-audit-evidence.jpg` | 本仓库作者（Yinmu）原创 HTML/CSS 对比图，本地无头浏览器渲染并转为 JPEG | 汇总 2026 年 11 月公开脱敏实测档案（`reports/audit-evidence.md`），仅含标注版本与提交号 | MIT License（同 `./LICENSE`），允许随 SkillHub 与公开仓库发布 |

---

## 七、目录结构

```text
dunseek-audit-skill/
├── .gitignore
├── LICENSE
├── manifest.json                         # SkillHub 清单与 5 步自定义 runEvents
├── README.md                             # 安装前决策指南、K6 权限表、R3 素材授权与真实命令
├── SKILL.md                              # 两大场景 × 六种模式工作流与 runEvents 节点
├── agents/
│   └── openai.yaml                       # Codex / Antigravity 元数据配置
├── assets/
│   ├── 01-audit-workflow.jpg             # v0.2 两大场景 × 六种模式全景图（原创 MIT）
│   ├── 02-gate-checklist.jpg             # v0.2 实机自检输出与跨家族加固面板（原创 MIT）
│   └── 03-real-audit-evidence.jpg        # 2026-11 历史脱敏实测档案对比图（原创 MIT）
├── references/
│   ├── skillhub-37-rules-matrix.md       # 官方 v2026-12-02.2 全 37 条标准速查矩阵
│   ├── blind-review-protocol.md          # 异模型只读盲审协议与 2 套即用 Prompt 模板
│   ├── rule-catalog.md                   # 规则目录与误报消噪指南
│   ├── threat-model.md                   # 威胁模型与 E2EE 四问验真标准
│   └── runtime-firewall-guide.md         # LuLu 防火墙与 mitmproxy 完整安装/权限/清理指南
├── reports/
│   ├── audit-evidence.md                 # 2026-11 历史 10 款工具实测观察档案（公开脱敏）
│   └── adversarial-review-log.md         # 跨模型红队对抗审查与加固记录
└── scripts/
    ├── audit_rules.py                    # 共享规则引擎、窄窗口否定、脱敏与 dir-fd 原子写盘
    ├── skillhub_preflight.py             # SkillHub 37 条机检（目录/ZIP）与 selfReview 合并重算引擎
    ├── release_gate.py                   # fail-closed Git 全历史与独立站零裸商业外链门禁
    ├── scan_source.py                    # 源码 / MCP / Skill / 加固 Git 差分扫描器
    ├── scan_app.py                       # macOS .app / Electron app.asar + .asar.unpacked + 分块流式二进制扫描器
    ├── probe_runtime.py                  # 运行态只读快照观测器（严格 stderr 检测 + 持久化 opt-in）
    └── test_audit.py                     # 70+ 项回归、对抗绕过、变异、属性与狗粮自举测试
```

---

## 八、已知局限与诚实边界

- **未扫出告警 ≠ 证明安全；机检通过 ≠ 平台自动过审**：37 条标准中涉及场景相关性（A1/A2）、语义诱导（S1）、真实性与版权（C1–C4、R1–R3）及图片像素内容（P1）的条款，必须配合异模型只读盲审与真人目检，最终审核结论以平台为准。
- **fail-closed 与盲区显式降级**：当 Git 子命令失败、存在超大跳过文件、存在不可扫描的二进制预算截断或 `lsof`/`ps` 权限不足时，脚本会显式降级为 `INCOMPLETE` / `INCOMPLETE_SCAN` / `PARTIAL_OR_FAILED`，不会输出通过结论。
- **静态扫描对强混淆原生二进制存在盲区**：`LOW_BINARY_ONLY` 仅代表可提取明文字符串分析，严禁仅凭此下“绝对安全”结论。
- **运行时探针属时间窗轮询快照**：两次采样间隔内的瞬时短连接可能漏报；连续出站拦截请配合 [runtime-firewall-guide.md](./references/runtime-firewall-guide.md) 中的 LuLu 或 `mitmproxy`。
- **历史实测档案具时效性**：`reports/audit-evidence.md` 中的观察仅对应标注的特定日期、版本号与 commit SHA，不代表第三方工具后续更新版本的现状。
