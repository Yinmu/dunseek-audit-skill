# Dunseek Audit Skill

面向本地 AI Coding Agent、MCP Server、第三方 Skill、Electron 桌面端（`app.asar`）与手机-电脑远程互联工具的**纯标准库、零联网、只读安全审计 Skill**。

- GitHub 仓库：`https://github.com/Yinmu/dunseek-audit-skill`
- 协议：`MIT`

---

## 为什么做它

2026 年 11 月 T3 Code 隐私/遥测风波暴露了一个普遍盲区：很多开发工具表面开源或宣称隐私友好，却可能在默认开启遥测、跨目录哈希读取 `~/.claude.json` / `~/.codex/auth.json`、在 PR 升级中悄悄变更隐私承诺，或在手机中继链路中缺乏端到端加密（E2EE）。

`dunseek-audit` 用“**确定性本地扫描脚本 + Agent `Source → Sink → Default → Disclosure` 调用链复核**”解决盲信问题，同时严格避免误杀正常本地配置切换工具。

---

## 安装与跨 Agent 使用

```bash
git clone https://github.com/Yinmu/dunseek-audit-skill.git
cd dunseek-audit-skill
python3 scripts/test_audit.py
python3 scripts/validate_skill.py
```

### 挂载到不同 Agent

- **Codex / Antigravity**：复制到工作区 `.agents/skills/dunseek-audit/` 或全局 `~/.agents/skills/dunseek-audit/`（仓库自带 `agents/openai.yaml`），直接调用 `$dunseek-audit` 或触发安全审计指令。
- **Claude Code**：复制到 `.claude/skills/dunseek-audit/` 或 `~/.claude/skills/dunseek-audit/`。
- **Cursor**：复制到 `.cursor/skills/dunseek-audit/`，或在规则中引用 `SKILL.md`。

---

## 目录结构

```text
dunseek-audit-skill/
├── .gitignore
├── LICENSE
├── README.md
├── SKILL.md                          # 四大审计模式 + Source→Sink 复核规范
├── agents/
│   └── openai.yaml                   # Codex / Antigravity 元数据配置
├── references/
│   ├── threat-model.md               # 跨目录读取 / 遥测 / E2EE / 背刺判别标准
│   ├── rule-catalog.md               # 6 大规则集与误报消噪指南
│   └── runtime-firewall-guide.md     # LuLu 防火墙与环境变量加固指南
├── reports/
│   ├── audit-evidence.md             # 10 款主流 AI 工具与桌面端实测审计档案（已脱敏）
│   └── adversarial-review-log.md     # Codex × Claude Code × Antigravity 三模型红队对抗审查实录
└── scripts/
    ├── audit_rules.py                # 规则引擎、域名分类与声明矛盾检测
    ├── scan_source.py                # 源码 / 依赖 / Skill / Git 历史差分扫描
    ├── scan_app.py                   # .app / Electron app.asar + 原生二进制扫描
    ├── probe_runtime.py              # 只读进程树、lsof 与持久化巡检
    ├── test_audit.py                 # 14 项对抗回归测试（纯标准库）
    └── validate_skill.py             # AST 零联网合规校验与镜像同步
```

---

## 实证审计与三模型对抗审查报告

仓库公开附带两份脱敏后的完整实测报告，可直接复核：

- [实证安全审计档案（10 款工具实测对比）](./reports/audit-evidence.md)
- [三模型红队对抗审查与加固实录（Codex × Claude Code × Antigravity）](./reports/adversarial-review-log.md)

---

## 快速命令

```bash
# 1. 运行 14 项自动化回归测试与纯标准库零联网 AST 校验
python3 scripts/test_audit.py
python3 scripts/validate_skill.py

# 2. 扫描源码仓库（含最近 50 次提交的 Git 防背刺检查）
python3 scripts/scan_source.py /path/to/repo --git-history 50 --json /tmp/source-audit.json

# 3. 扫描版本升级差分（对比历史 tag / commit 是否悄悄引入遥测或删改隐私文档）
python3 scripts/scan_source.py /path/to/repo --git-diff v0.1.0..v0.2.0

# 4. 扫描已安装的 macOS .app（纯 Python 解析 app.asar + 原生可执行文件）
python3 scripts/scan_app.py "/Applications/T3 Code (Beta).app" --json /tmp/app-audit.json

# 5. 对运行中进程树做 15 秒只读快照观测
python3 scripts/probe_runtime.py --process "t3" --duration 15 --interval 2
```
