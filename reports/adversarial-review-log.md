# 三模型红队对抗审查与加固实录（Codex × Claude Code × Antigravity，公开脱敏版）

> 对 `dunseek-audit-skill` 发起三路独立只读红队对抗审查（Codex `gpt-6.2-astra`、`claude -p`、`agy --mode plan`），并全部完成代码级加固与回归验证。以下记录已去除所有本机绝对路径与个人环境变量细节。

---

## 一、三方独立审查概览

| 审查 Agent | 运行方式 | 输出规模 | 关键发现级别 | 代表性独门/共识发现 |
| --- | --- | --- | --- | --- |
| **Codex** (`gpt-6.2-astra`) | `codex exec --sandbox read-only` | 11 KB（8 条） | 1 条件 P0 + 5 P1 + 2 P2 | Git `textconv` 外部驱动执行、ASAR 短读仍计扫描成功、`devDependencies` 误升 `CRITICAL`、`antigravity` 正则超线性回溯 |
| **Claude Code** | `claude -p --permission-mode plan` | 8.8 KB（8 条 + 5 P2） | 5 P0 + 3 P1 + 5 P2 | 逐行扫+截断 5 条导致诱饵遮挡、字符串拼接绕过、`src/id-loader.js` 语言包误判、`docs.`/`0.0.0.0`/裸 IP 漏检、HTML 注释正则 480KB 耗时 5.15s |
| **Antigravity (`agy`)** | `agy --mode plan` | 21 KB（8 条） | 4 P0 + 3 P1 + 1 P2 | Unicode Tags (`U+E0000`) 隐形投毒、混合 `.app` 跳过原生二进制、`SKILL.md` 被降级及间接提示词注入风险、`jose`/`crypto.subtle` 伪 E2EE 误判 |

---

## 二、逐项加固与回归验证对照表

| 编号 | 红队指出的绕过/缺陷 | 落地修复方案 | 对应自动化验证用例 (`test_audit.py`) |
| --- | --- | --- | --- |
| **1 (P0)** | `git diff`/`git log` 可能执行恶意 `.git/config` 里的 `diff.external`/`textconv`；`--git-diff` 无 `--` 可注入 `--output=`；删除 `PRIVACY.md` (`+++ /dev/null`) 漏报 | 强制 `-c diff.external= -c core.quotepath=false -c diff.noprefix=false --no-ext-diff --no-textconv --cc` 并清理 `GIT_EXTERNAL_DIFF`；正则白名单校验 `--git-diff`；跟踪 `--- a/` 修复整文件删除归属 | `test_git_deleted_privacy_doc_arg_injection_and_no_ext_diff`（验证外部 diff 替身 0 次调用、`PRIVACY.md` 删除捕获、`--output=` 被拒） |
| **2 (P0)** | 逐行扫使跨行规则（`<!--\n...\n-->`、`sha256` 换行）失效；`search()` 每行只抓第一个命中，诱饵 URL 可遮挡同行的恶意上传；`'/.cla'+'ude.json'` 绕过 | 跨行规则改用全文扫描 + `bisect` 映射行号；单行规则改用 `finditer()`；新增字符串拼接与 `\xNN` 转义规范化二次扫描 | `test_multiline_html_comment_and_unicode_tags_in_ts`、`test_minified_decoy_plus_real_hit_and_string_concat_obfuscation` |
| **3 (P0)** | 文件角色可伪造（JS 注释写 `"patterns": [] "scopeName": "x"` 洗白成 `vendor`、`id-loader.js` 当印尼语、`SKILL.md` 降级 `INFO`）；`docs.*` 全豁免、裸 IP 不检 | `SKILL.md`/`AGENTS.md`/`mcp*.json` 设为 `agent_instruction` 不降级；收紧 `LOCALE_BUNDLE_RE` 必须位于资源目录且带大写/数字 hash；语法文件校验禁止含 `fetch`/`readFile`；取消 `docs.*` 通配豁免并新增 `EXFIL_BARE_IP` | `test_role_masquerade_and_domain_bypass_blocked` |
| **4 (P0)** | `parse_asar_tree()` 未校验 `json_len`、`offset`/`size` 边界及 `len(raw) == size` 短读；混合 `.app` 跳过原生二进制且不递归 `.asar` | 强制 `json_len <= 64MB`、非负边界、迭代深度上限 64、短读记为 `INCOMPLETE`；`rglob("*.asar")` 递归扫并始终扫 `Contents/MacOS/`；支持 `.html` 内联脚本 | `test_malformed_asar_short_read_and_negative_size_handled_safely`、`test_unpacked_html_and_native_binary_scanned_together` |
| **5 (P1)** | Symlink 越界读 `~/.claude.json` 或卡死在 `/dev/zero`/FIFO；`package.json` `postinstall` 钩子失明 | 读取前强制 `os.lstat` + `O_NOFOLLOW` + `fstat` 拒绝符号链接/非普通文件并单列 `suspicious_symlinks`；审计 `preinstall`/`postinstall` 等生命周期脚本 | `test_symlink_escape_rejected_and_postinstall_caught` |
| **6 (P1)** | `probe_runtime.py` `lsof` 失败返回 `[]`、不追子进程、只查 `.plist` 文件名；受限沙盒下 `LaunchAgents.is_dir()` 直接抛 `PermissionError` | 显式区分 `OK` / `NO_MATCHING_PROCESS` / `PARTIAL_OR_FAILED`；通过 `ps` 展开后代进程树；用 `plistlib` 解析 plist 内容并查 `~/.zshrc` / `~/.bashrc`；捕获并报告路径 `OSError` | `test_probe_runtime_reports_errors_not_silent_empty`（进程树展开与启动项巡检逻辑验证通过） |
| **7 (P1/P2)** | `PROMPT_HIDDEN_HTML_INJECT` ReDoS；Unicode Tags (`U+E0000`) 漏检；`devDependencies` 误报 `CRITICAL`；`--sync-workspace` 删旧镜像后复制失败风险；`SKILL.md` 伪 E2EE 与抗注入盲区 | 线性注释扫描 + 有界 `antigravity` 正则；扩充 Unicode Tags/Bidi 码点至源码文件；`devDependencies` 降为 `NEEDS_REVIEW`；`sync_workspace` 改为 staging + 回滚；`SKILL.md` 补齐 E2EE 四问与反注入铁律；AST 严禁动态执行与非白名单子进程 | `test_redos_resistance_on_large_markdown_and_long_paths`、`test_dev_dependency_alone_is_needs_review_not_critical`、`test_validate_skill_sync_rollback_on_copy_error` |

---

## 三、加固后真实测试验证记录

- **单元测试套件**：`python3 scripts/test_audit.py` → **Ran 14 tests in 0.351s — OK**。
- **结构与 AST 零联网合规校验**：`python3 scripts/validate_skill.py` → **Validation PASSED: name='dunseek-audit', files=13, pure stdlib & zero-network verified.**
- **运行态探针验证**（`probe_runtime.py`）：进程树追踪、`lsof` 网络/敏感路径采样与 shell 启动文件持久化巡检均已在本地验证通过（已隐去本机进程实例计数与路径输出）。
- **桌面端加固复扫**：
  - `T3 Code (Beta).app v0.1.11`：`confidence=MEDIUM_ASAR_PLUS_NATIVE | integrity=COMPLETE | time=26.536s`（仍精准捕获 `ingest.t3.codes`、`us-east-1.aws.edge.axiom.co`、`clerk-telemetry.com` 与原生层特征）。
  - `OpenBot.app v0.79.0`：`confidence=MEDIUM_ASAR_PLUS_NATIVE | integrity=COMPLETE | time=16.192s`（捕获 `analytics.openbot.run`）。
