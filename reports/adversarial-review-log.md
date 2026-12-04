# 三模型红队对抗审查与加固实录（Codex × Claude Code × Antigravity，公开脱敏版）

> **时效与版本口径声明（C3 合规说明）**：本记录产生于 **2026 年 11 月（v0.1 红队加固阶段）**，对 `dunseek-audit-skill` 发起三路独立只读红队对抗审查（Codex `gpt-6.2-astra`、`claude -p`、`agy --mode plan`），并全部完成代码级加固与回归验证。以下记录已去除所有本机绝对路径与个人环境变量细节。
>
> 注：v0.1 中的旧版独立脚本 `validate_skill`（及其 `--sync-workspace` 写盘同步能力）已在 **v0.2** 中彻底移除，以消除与只读声明的潜在冲突；全部通用结构、AST 纯标准库与零联网门禁已由 `scripts/skillhub_preflight.py` 与 `scripts/test_audit.py` 狗粮自举测试承接。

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
| **7 (P1/P2)** | `PROMPT_HIDDEN_HTML_INJECT` ReDoS；Unicode Tags (`U+E0000`) 漏检；`devDependencies` 误报 `CRITICAL`；`--sync-workspace` 删旧镜像后复制失败风险；`SKILL.md` 伪 E2EE 与抗注入盲区 | 线性注释扫描 + 有界 `antigravity` 正则；扩充 Unicode Tags/Bidi 码点至源码文件；`devDependencies` 降为 `NEEDS_REVIEW`；`sync_workspace` 改为 staging + 回滚（v0.2 已连同 `validate_skill.py` 整 script 移除）；`SKILL.md` 补齐 E2EE 四问与反注入铁律；AST 严禁动态执行与非白名单子进程 | `test_redos_resistance_on_large_markdown_and_long_paths`、`test_dev_dependency_alone_is_needs_review_not_critical`（注：原 `test_validate_skill_sync_rollback_on_copy_error` 为 v0.1 历史测试，v0.2 随旧脚本一并移除） |

---

## 三、加固后真实测试验证记录

- **单元测试套件**：`python3 scripts/test_audit.py` → **Ran 14 tests in 0.351s — OK**。
- **结构与 AST 零联网合规校验（v0.1 旧版独立校验脚本，v0.2 已整合进 `scripts/skillhub_preflight.py`）**：当时 **Validation PASSED: name='dunseek-audit', files=13, pure stdlib & zero-network verified.**
- **运行态探针验证**（`probe_runtime.py`）：进程树追踪、`lsof` 网络/敏感路径采样与 shell 启动文件持久化巡检均已在本地验证通过（已隐去本机进程实例计数与路径输出）。
- **历史桌面端复扫观察（2026-11 当时本地安装版本，非当前上游最新版的定性评价；复现命令：`python3 scripts/scan_app.py "<Target.app>"`）**：
  - `T3 Code (Beta).app v0.1.11`：`confidence=MEDIUM_ASAR_PLUS_NATIVE | integrity=COMPLETE | time=26.536s`（在当时版本中检出 `ingest.t3.codes`、`us-east-1.aws.edge.axiom.co`、`clerk-telemetry.com` 域名特征）。
  - `OpenBot.app v0.79.0`：`confidence=MEDIUM_ASAR_PLUS_NATIVE | integrity=COMPLETE | time=16.192s`（在当时版本中检出 `analytics.openbot.run` 域名特征）。

---

## 四、v0.2 跨家族只读盲审二次加固记录（2026-12-02）

在 v0.2 初稿完成后，按 [blind-review-protocol.md](../references/blind-review-protocol.md) 发起独立跨家族只读盲审（Codex CLI），共识别 **10 项 P0 阻塞问题与 8 项 P1 改进项**，随后逐项落实代码级 fail-closed 加固，并将每一项转化为 `scripts/test_audit.py` 的永久自动化回归用例（详见 `scripts/test_audit.py` 55+ 项测试套件）：

1. **受限根目录与原子安全写盘（P0-01 / P1-06）**：`safe_write_json()` 默认限定在当前目录或 `--output-root` 内，默认拒绝覆盖既有普通文件（须显式传 `--force`），采用目录 fd 逐级 `O_NOFOLLOW` 遍历 + `O_CREAT|O_EXCL|O_NOFOLLOW` 临时文件 `fsync` + 原子提交。
2. **盲审合并后重算 verdict 与退出码 + 溢出保存（P0-03 / P1-07）**：`--merge-blind-review` 合并后重新计算 `clause_results`、`summary`、`verdict` 与 `--fail-on-blocker` 退出码；超 30 条截断时导出 `self_review_overflow` 与 `dropped_rules_summary` 并将 verdict 至少降级为 `NEEDS_MANUAL_REVIEW`。
3. **S1 窄局部否定窗口 + S3 全别名与全参污点分析（P0-04）**：移除「扫描/规则/检测/例如」等泛词绕过；AST 建立完整 `import ... as` / `from ... import ... as` 别名表并对命令列表全部参数（含解释器动态参数）做污点追踪。
4. **SVG 双重安全扫描（P0-05）**：`skillhub_preflight.py` 与 `release_gate.py` 均不再跳过 `.svg` 文本内容，同步执行 XML 主动脚本/外链/隐私文本扫描与视觉目检队列登记。
5. **K5 全五类依赖清单锁版本校验（P0-06）**：覆盖 `package.json`（全 4 依赖区禁止 `^`/`~`/`*`/`latest` 等浮动范围）、`requirements.txt`、`pyproject.toml`、`Cargo.toml` 与 `go.mod`。
6. **Git 历史门禁 fail-closed 与可达 blob 扫描（P0-07）**：任一 Git 子命令失败均返回 `INCOMPLETE_OR_ERROR` 阻断放行；新增 `git rev-list --all --objects` + `git cat-file --batch` 对象级遍历。
7. **大小写无关 RFC 3986 URL 解析与精准账户路径收款核验（P0-08 / P1-05）**：捕获 `HTTPS://` 等大写链接；收款归属仅比对平台精确账户路径（屏蔽 query/fragment 伪造）；区分开源/文档参考站与商业外链；超限跳过文件降级为 `INCOMPLETE_SCAN`。
8. **运行态 `lsof`/`ps` 严格错误判定与 App 流式分块扫描（P0-09 / P1-08）**：`lsof` 返回 `rc=1` 且 `stderr` 非空或 `ps` 枚举失败一律标 `PARTIAL_OR_FAILED`；`scan_app.py` 改为 2MB 分块流式扫描，任何 ASAR 超限跳过或二进制预算截断均降级为 `INCOMPLETE`。
9. **视觉配图、K6 完整披露、E1 上报顺序与 R3 素材授权（P0-02 / P0-10 / P1-01 / P1-02 / P1-03）**：全面替换过期配图为 v0.2 原创架构图与实机输出面板，补齐 Python/LuLu/mitmproxy 完整 K6 信息、精确对齐 `run-report.md` 首次同意顺序并补充 `assets/` 逐项授权表。

---

## 五、v0.2 第二轮跨家族只读盲审深水区加固记录（2026-12-02）

在首轮加固后，再次使用独立只读 Codex 会话执行对抗复审（首轮 5 项 P0 与 3 项 P1 销号，同时发现 **5 项深水区残余 P0 与 5 项 P1**）。本轮已全部代码级清零，并在 `scripts/test_audit.py` 新增 12 项红—绿回归用例覆盖全部问题（其中门禁型 P0 与 overflow 用例额外断言最终 `verdict` 与 CLI 退出码，全套件扩充至 **74/74 项测试全绿**）：

1. **S3 顺序语句级列表变更 + 跨过程污点 + 非字面量参数 fail-closed（残余 P0-1）**：AST 按语句顺序跟踪 `append`/`extend`/`insert`/`+=`/下标赋值及分支变体，传播模块全局与最多 3 跳包装函数形参污点；对解释器及所有非只读子进程的非字面量参数 fail-closed 阻断（只读检查命令仅豁免未受污染且处于 `--`/`-C`/`-n`/`-p`/已 `fullmatch` 校验护栏槽位的参数）。
2. **SVG 纯本地锚点 `#id` 白名单审查（残余 P0-2）**：`audit_rules.audit_svg_content()` 统一接管 `skillhub_preflight.py` 与 `release_gate.py`，拦截 `//` 协议相对 URL、CSS `url(...)`、`@import`、`data:` 载荷及 HTML 实体编码绕过，同时放行纯内部 `#id` 引用。
3. **K5 全生态官方 Registry 白名单核验（残余 P0-3）**：除精确版本锁外，对 `requirements.txt`、`pyproject.toml`、`.npmrc`、`package.json`、`Cargo.toml`、`go.mod` 与安装命令中的非官方 HTTPS/HTTP 源（含 `--extra-index-url`）统一报 K5 驳回。
4. **Git 历史与工作区图片对象元数据扫描 + 像素目检门禁（残余 P0-4）**：`release_gate.py git-leak` 不再跳过历史图片 blob，全量扫描可打印元数据字符串并将所有可达历史与工作区图片 OID 列入 `unverified_history_images`，在未通过 `--ack-visual-oid <12位以上OID>` 显式确认前一律返回 `NEEDS_VISUAL_AUDIT` 且 `--fail-on-p0` 返回退出码 1（若元数据含密钥/本机路径，即使确认 OID 仍阻断为 `BLOCK_RELEASE_P0`）。
5. **收款 URL 严格路径规范化与平台全路径精确匹配（残余 P0-5）**：在账户提取前执行两轮纯标准库百分号解码，拒绝字面或编码后的 `.`/`..`、反斜杠、控制字符、编码分隔符与多余路径段（如 `/owner123/../attacker`、`/owner123/%2e%2e/attacker`、`/owner123/extra/attacker`）。
6. **五项 P1 同步清零**：
   - `reports/audit-evidence.md` 去除全部主观推荐/最高级措辞，统一降级为标注版本/提交号的历史样本静态观察并明示不含原始日志哈希（P1-1）；
   - `safe_write_json()` 从系统根锚点逐级 `O_DIRECTORY|O_NOFOLLOW` 打开输出根目录并校验 `lstat`/`fstat` 的 `(st_dev, st_ino)`（P1-3）；
   - `normalize_self_review_items()` 将同规则聚合压缩项与单字段超限截断项的完整脱敏原始明细全部保留在 `self_review_overflow` 中并降级 `verdict`（P1-4）；
   - `scan_app.py` 登记并安全扫描 `.asar.unpacked` 配套目录（缺失即降级 `INCOMPLETE`），传播 `codesign` 返回码与 `stderr`，并对未知扩展名二进制/超大文件按 8KB 魔数/NUL/控制字节比例统一走分块流式扫描（P1-5）；
   - 新增 12 项红—绿回归覆盖全部 5 P0 + 5 P1；门禁型 P0 与 overflow 用例额外断言最终 `verdict` 与 CLI 退出码（P1-2）。

---

## 六、v0.2 第三轮跨家族只读终审放行记录（2026-12-02）

在第二轮深水区加固完成后，由独立只读 Codex 会话执行第三轮终审对抗复核：
- **最终结论**：**允许放行（本地已审待发）**——残余/新增 **P0：0、P1：0**；第二轮全部 5 项 P0 与 5 项 P1 经纯内存对抗实测与源码复核均确认清零；74 个测试方法与完整日志 1:1 匹配通过；7 个 `.py` AST 零网络模块导入；`assets/02-gate-checklist.jpg` 逐像素目检与最新机检 JSON 哈希一致。
- **P2 细节收口**：终审仅指出 3 处非阻塞文案措辞细节（写盘声明需区分生产脚本与 `test_audit.py` 临时夹具、标清已移除的 v0.1 历史测试名、收紧 12 项新增测试的断言范围措辞），已于本版文档同步修正并复跑全量自举校验通过。
