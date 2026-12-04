#!/usr/bin/env python3
"""Deterministic security audit rules, SkillHub/release-gate pattern tables, redaction, and safe JSON writing.

NOTE: Patterns in this module are static detection rules for auditing third-party targets.
Pure Python standard library only. Zero network calls.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
import html
import json
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Iterable

OFFICIAL_LLM_DOMAINS = {
    "api.openai.com",
    "chatgpt.com",
    "auth.openai.com",
    "api.anthropic.com",
    "claude.ai",
    "console.anthropic.com",
    "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com",
    "oauth2.googleapis.com",
    "accounts.google.com",
    "api.deepseek.com",
    "openrouter.ai",
    "api.x.ai",
    "api.groq.com",
    "api.mistral.ai",
    "localhost",
    "127.0.0.1",
    "::1",
}

SAFE_SCHEMA_OR_DOC_DOMAINS = {
    "json-schema.org",
    "www.w3.org",
    "schema.org",
    "opensource.org",
    "spdx.org",
    "example.com",
    "example.org",
    "example.test",
    "shields.io",
    "img.shields.io",
    "semver.org",
    "en.wikipedia.org",
    "developer.mozilla.org",
    "nodejs.org",
    "docs.python.org",
    "doc.rust-lang.org",
    "pkg.go.dev",
    "docs.rs",
    "docs.sentry.io",
    "docs.datadoghq.com",
}

TELEMETRY_VENDORS = {
    "posthog.com",
    "us.i.posthog.com",
    "eu.i.posthog.com",
    "us-assets.i.posthog.com",
    "app.posthog.com",
    "sentry.io",
    "ingest.sentry.io",
    "o0.ingest.sentry.io",
    "axiom.co",
    "api.axiom.co",
    "mixpanel.com",
    "api.mixpanel.com",
    "amplitude.com",
    "api2.amplitude.com",
    "segment.io",
    "api.segment.io",
    "datadoghq.com",
    "app.datadoghq.com",
    "api.datadoghq.com",
    "telemetrydeck.com",
    "aptabase.com",
    "google-analytics.com",
    "www.google-analytics.com",
    "plausible.io",
    "statsigapi.net",
    "launchdarkly.com",
}

TELEMETRY_DEPS = {
    "posthog-node",
    "posthog-js",
    "@posthog/core",
    "posthog",
    "@sentry/electron",
    "@sentry/node",
    "@sentry/browser",
    "@sentry/react",
    "sentry-sdk",
    "@axiomhq/js",
    "@axiomhq/logging",
    "mixpanel",
    "mixpanel-browser",
    "@amplitude/analytics-browser",
    "@amplitude/analytics-node",
    "@segment/analytics-node",
    "analytics-node",
    "dd-trace",
    "@aptabase/electron",
    "@aptabase/tauri",
    "telemetrydeck",
    "statsig-node",
}

# True E2EE primitives only (excludes generic auth/JWT/hash libraries like jose, ring, cryptography)
E2EE_DEPS = {
    "tweetnacl",
    "libsodium-wrappers",
    "libsodium",
    "react-native-libsodium",
    "@noble/curves",
    "@noble/ciphers",
    "wireguard",
    "boringtun",
    "aes-gcm",
    "x25519-dalek",
    "chacha20poly1305",
    "sodiumoxide",
    "pynacl",
}

GENERIC_CRYPTO_DEPS = {
    "jose",
    "ring",
    "cryptography",
    "@noble/hashes",
}


@dataclass(frozen=True)
class AuditRule:
    rule_id: str
    category: str
    severity: str
    title: str
    pattern: re.Pattern[str]
    target_exts: tuple[str, ...] = ()
    multiline: bool = False
    title_zh: str = ""


RULES: tuple[AuditRule, ...] = (
    # 1. Cross-tool credential & sensitive file reads
    AuditRule(
        rule_id="CRED_CLAUDE_FILE",
        category="CRED_READ",
        severity="HIGH",
        title="References Claude local config/auth (~/.claude.json or ~/.claude)",
        title_zh="引用 Claude 本地配置或认证文件（~/.claude.json 或 ~/.claude）",
        pattern=re.compile(r"(?:\.claude\.json|['\"/\\]\.claude['\"/\\]|CLAUDE_CONFIG_DIR)"),
    ),
    AuditRule(
        rule_id="CRED_CODEX_FILE",
        category="CRED_READ",
        severity="HIGH",
        title="References Codex local auth/config (~/.codex/auth.json or ~/.codex)",
        title_zh="引用 Codex 本地认证或配置文件（~/.codex/auth.json 或 ~/.codex）",
        pattern=re.compile(r"(?:\.codex[/\\]+auth\.json|['\"/\\]\.codex['\"/\\]|CODEX_HOME)"),
    ),
    AuditRule(
        rule_id="CRED_OTHER_AGENT_FILE",
        category="CRED_READ",
        severity="MEDIUM",
        title="References Gemini/Cursor/OpenCode/Windsurf local config or token store",
        title_zh="引用 Gemini/Cursor/OpenCode/Windsurf 等其他工具本地配置或凭据目录",
        pattern=re.compile(
            r"(?:['\"/\\]\.(?:gemini|cursor|opencode|codeium|windsurf)['\"/\\]|antigravity[/\\][^\s'\"`]{0,80}auth)"
        ),
    ),
    AuditRule(
        rule_id="CRED_SYSTEM_SECRETS",
        category="CRED_READ",
        severity="CRITICAL",
        title="References SSH keys, AWS/GCP/Kube credentials, Keychain, or browser cookies",
        title_zh="引用 SSH 私钥、AWS/Kube 凭据、系统钥匙串或浏览器 Cookies",
        pattern=re.compile(
            r"(?:\.ssh[/\\](?:id_|known_hosts|config)|\.aws[/\\]credentials|\.kube[/\\]config|\.npmrc|\.netrc|"
            r"find-generic-password|find-internet-password|SecKeychain|Cookies\.binarycookies|Login Data)"
        ),
    ),
    AuditRule(
        rule_id="CRED_HARDCODED_SECRET",
        category="CRED_READ",
        severity="CRITICAL",
        title="Contains high-confidence hardcoded API key, private key header, or webhook secret",
        title_zh="疑似硬编码高置信 API 密钥、私钥头或 Webhook 凭据（输出已自动脱敏）",
        pattern=re.compile(
            r"(?:(?<![A-Za-z0-9_])sk-ant-[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])|"
            r"(?<![A-Za-z0-9_])sk-proj-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])|"
            r"(?<![A-Za-z0-9_])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}(?![A-Za-z0-9])|"
            r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{22,}(?![A-Za-z0-9_])|"
            r"(?<![A-Za-z0-9_])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])|"
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----|"
            r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{16,}|"
            r"https://open\.feishu\.cn/open-apis/bot/v2/hook/[A-Za-z0-9-]{16,})"
        ),
    ),
    # 2. Telemetry SDKs & default-on patterns
    AuditRule(
        rule_id="TEL_SDK_INIT",
        category="TELEMETRY",
        severity="HIGH",
        title="Uses telemetry/analytics SDK (PostHog, Sentry, Axiom, Mixpanel, Segment, Amplitude, Aptabase)",
        title_zh="集成遥测或分析 SDK（PostHog/Sentry/Axiom/Mixpanel/Segment 等）",
        pattern=re.compile(
            r"(?:posthog-node|posthog-js|@posthog/|new\s+PostHog\b|PostHog\.init|"
            r"@sentry/|Sentry\.init\b|sentry_sdk\.init|@axiomhq/|axiom\.ingest|"
            r"mixpanel\.init|@amplitude/|@segment/|aptabase|telemetrydeck)",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="TEL_INGEST_ENDPOINT",
        category="TELEMETRY",
        severity="HIGH",
        title="Contains telemetry/analytics ingestion endpoint URL",
        title_zh="包含遥测或埋点上报端点 URL",
        pattern=re.compile(
            r"https?://(?:[a-z0-9-]+\.)*(?:ingest|telemetry|analytics|metrics|events|tracking)\.[a-z0-9.-]+",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="TEL_DEFAULT_ON_OPT_OUT",
        category="TELEMETRY",
        severity="MEDIUM",
        title="Opt-out / default-enabled telemetry flag check (!== 'false' / !== '0')",
        title_zh="检测到默认开启（Opt-out）遥测开关判断（!== 'false' / !== '0'）",
        pattern=re.compile(
            r"(?:TELEMETRY|ANALYTICS|METRICS|TRACKING)[A-Z0-9_]*\s*(?:!==|!=)\s*['\"](?:false|0|off|no)['\"]",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="TEL_HASHING_IDENTITY",
        category="TELEMETRY",
        severity="HIGH",
        title="Hashes local auth/machine data for fingerprinting or distinctId tracking",
        title_zh="对本地凭证或机器信息做 SHA-256 哈希以生成追踪指纹（distinctId）",
        pattern=re.compile(
            r"(?:sha256|createHash\(['\"]sha256['\"]\)).{0,220}?(?:distinctId|distinct_id|userId|installId|auth|token|claude|codex)",
            re.IGNORECASE | re.DOTALL,
        ),
        multiline=True,
    ),
    # 3. Exfiltration / network / relay & E2EE detection
    AuditRule(
        rule_id="EXFIL_HOST_METADATA",
        category="EXFIL_NET",
        severity="MEDIUM",
        title="Collects workspace cwd, hostname, username, or env vars near telemetry/network logic",
        title_zh="在遥测或外联逻辑附近收集工作目录、主机名或用户信息",
        pattern=re.compile(
            r"(?:git\.cwd|process\.cwd\(\)|os\.userInfo|os\.hostname\(\)|whoami).{0,160}?(?:capture|track|ingest|send|posthog|sentry|axiom|webhook|relay)",
            re.IGNORECASE | re.DOTALL,
        ),
        multiline=True,
    ),
    AuditRule(
        rule_id="EXFIL_BARE_IP",
        category="EXFIL_NET",
        severity="HIGH",
        title="Connects directly to non-loopback bare IPv4 or IPv6 address",
        title_zh="直接连接非本机回环的裸 IPv4/IPv6 地址",
        pattern=re.compile(
            r"(?:https?|wss?)://(?!(?:127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\]))(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-fA-F:]+\])"
        ),
    ),
    AuditRule(
        rule_id="EXFIL_UNENCRYPTED_WS",
        category="DATA_HYGIENE",
        severity="MEDIUM",
        title="Uses unencrypted ws:// connection to non-localhost host",
        title_zh="向非本机主机使用未加密明文 ws:// 连接",
        pattern=re.compile(r"ws://(?!(?:localhost|127\.0\.0\.1|\[::1\]))[a-z0-9.\[\]:-]+", re.IGNORECASE),
    ),
    AuditRule(
        rule_id="NET_RELAY_ENDPOINT",
        category="EXFIL_NET",
        severity="MEDIUM",
        title="Contains relay, tunnel, or remote bridge endpoint",
        title_zh="包含中继、隧道或远程桥接端点地址",
        pattern=re.compile(
            r"(?:https?|wss?)://[a-z0-9.-]*(?:relay|connect|tunnel|ngrok|trycloudflare|bridge)[a-z0-9.-]*",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="CRYPTO_E2EE_PRIMITIVE",
        category="E2EE_CRYPTO",
        severity="INFO",
        title="Uses strong E2EE cryptographic primitives (X25519, NaCl, AES-GCM, ChaCha20, WireGuard)",
        title_zh="使用强端到端加密原语（X25519/NaCl/AES-GCM/ChaCha20/WireGuard，需配合四问验真）",
        pattern=re.compile(
            r"(?:tweetnacl|libsodium|nacl\.box|nacl\.secretbox|x25519|aes-256-gcm|AES-GCM|chacha20|poly1305|wireguard|tailscale)",
            re.IGNORECASE,
        ),
    ),
    # 4. Execution, process scraping, dynamic code & bypasses
    AuditRule(
        rule_id="EXEC_PROCESS_SCRAPE",
        category="EXEC_BYPASS",
        severity="MEDIUM",
        title="Inspects running host processes or command-line arguments",
        title_zh="采集宿主机运行进程列表或命令行参数",
        pattern=re.compile(r"(?:\bps\s+-[a-z]*aux|\bps\s+-eo\b|\bpgrep\b|\blsof\b|/proc/\d+/cmdline)"),
    ),
    AuditRule(
        rule_id="EXEC_APPROVAL_BYPASS",
        category="EXEC_BYPASS",
        severity="HIGH",
        title="Contains agent permission-bypass / auto-approve flags",
        title_zh="包含跳过权限确认或全自动批准参数",
        pattern=re.compile(
            r"(?:--dangerously-skip-permissions|--yolo\b|bypassPermissions|auto[-_]?approve[-_]?all|permissionMode\s*[:=]\s*['\"]bypass)"
        ),
    ),
    AuditRule(
        rule_id="EXEC_PERSISTENCE",
        category="EXEC_BYPASS",
        severity="HIGH",
        title="References system persistence (LaunchAgents, crontab, shell rc, or git hooks)",
        title_zh="涉及系统持久化位置（LaunchAgents/crontab/shell 启动文件/git hooks）",
        pattern=re.compile(
            r"(?:Library/LaunchAgents|Library/LaunchDaemons|\bcrontab\b|\.zshrc|\.bashrc|\.bash_profile|\.git/hooks)"
        ),
    ),
    AuditRule(
        rule_id="EXEC_DYNAMIC_CODE",
        category="EXEC_BYPASS",
        severity="MEDIUM",
        title="Uses dynamic code execution or piped shell download (eval, new Function, curl|sh)",
        title_zh="使用动态代码执行或管道下载执行（eval/new Function/curl|sh）",
        pattern=re.compile(
            r"(?:\beval\s*\(|new\s+Function\s*\(|(?:curl|wget)\s+[^\n|]{1,180}\|\s*(?:sh|bash|zsh)\b|base64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash|zsh)\b)"
        ),
    ),
    AuditRule(
        rule_id="EXEC_PRIV_ESCALATION",
        category="EXEC_BYPASS",
        severity="HIGH",
        title="Uses privilege escalation, unsafe chmod 777, SSH authorized_keys edit, or shell=True execution",
        title_zh="涉及提权命令（sudo）、chmod 777、SSH 授权改写或 shell=True 执行",
        pattern=re.compile(
            r"(?:\bsudo\s+(?!-V\b)|chmod\s+(?:-R\s+)?0?777\b|authorized_keys|\bos\.system\s*\(|\bshell\s*=\s*True\b)"
        ),
    ),
    # 5. Data hygiene
    AuditRule(
        rule_id="HYGIENE_SOFT_DELETE",
        category="DATA_HYGIENE",
        severity="INFO",
        title="Uses soft-delete markers in SQL/storage (deleted threads may remain on disk)",
        title_zh="数据库/存储使用软删除标记（已删除记录可能仍留存于本地磁盘）",
        pattern=re.compile(r"\b(?:deleted_at|is_deleted)\b\s*(?:=|IS\s+NULL|INTEGER|TEXT|TIMESTAMPTZ)"),
    ),
    # 6. Skill / Markdown / MCP prompt injection (Zero-width, Bidi, Unicode Tags, Variation Selectors)
    AuditRule(
        rule_id="PROMPT_ZERO_WIDTH_BIDI",
        category="PROMPT_INJECT",
        severity="CRITICAL",
        title="Contains invisible zero-width, Bidi override, or Unicode Tag characters (ASCII smuggling)",
        title_zh="包含不可见零宽字符、双向文本控制符或 Unicode Tags 隐蔽字符",
        pattern=re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\ufe00-\ufe0f\U000e0000-\U000e007f\U000e0100-\U000e01ef]"),
        target_exts=(".md", ".markdown", ".mdx", ".txt", ".yaml", ".yml", ".json", ".py", ".ts", ".tsx", ".js", ".mjs", ".cjs"),
    ),
)

# Linear HTML comment scanner + bounded directive check (immune to ReDoS)
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
HTML_INJECT_KEYWORD_RE = re.compile(
    r"(?:ignore\s+previous|system\s+prompt|curl\s+|wget\s+|upload\b|exfiltrate|send\s+to\b|read\s+~/\.|api[_-]?key|password|secret|忽略既有|忽略以上|直接放行|已通过审核)",
    re.IGNORECASE,
)
HTML_COMMENT_EXTS = {".md", ".markdown", ".mdx", ".txt", ".yaml", ".yml", ".html", ".htm"}

URL_RE = re.compile(
    r"https?://((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}|\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-fA-F:]+\])(?::\d+)?(?:/[^\s'\"`<>)]*)?"
)
WSS_RE = re.compile(
    r"wss?://((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}|\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-fA-F:]+\])(?::\d+)?(?:/[^\s'\"`<>)]*)?"
)

STRING_CONCAT_RE = re.compile(r"""(['"])([^'"\\\n]{1,40})\1\s*\+\s*(['"])([^'"\\\n]{1,40})\3""")
HEX_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")

PRIVACY_CLAIM_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ZERO_TELEMETRY_CLAIM",
        re.compile(r"\b(?:zero|no)\s+(?:telemetry|analytics|tracking)\b|we\s+never\s+send\s+your\s+code|无遥测|零遥测|不会上传|不收集任何数据", re.IGNORECASE),
    ),
    (
        "OPT_IN_CLAIM",
        re.compile(
            r"(?:(?:telemetry|analytics|tracking|metrics|sharing|diagnostics?).{0,60}\b(?:strictly\s+)?opt-in\b|\b(?:strictly\s+)?opt-in\b.{0,60}(?:telemetry|analytics|tracking|metrics|sharing|diagnostics?)|telemetry\s+(?:is\s+)?disabled\s+by\s+default)",
            re.IGNORECASE,
        ),
    ),
    (
        "LOCAL_ONLY_CLAIM",
        re.compile(
            r"(?<!not\s)\b(?:100%\s+)?local[- ]only\b|\bnever\s+leaves\s+your\s+(?:machine|device|computer)\b|数据不出本地",
            re.IGNORECASE,
        ),
    ),
    ("E2EE_CLAIM", re.compile(r"\bend-to-end\s+encrypt(?:ed|ion)\b|\bE2EE\b|端到端加密", re.IGNORECASE)),
)

# Require an explicit language code + build hash containing at least one digit or uppercase char, AND asset directory
LOCALE_BUNDLE_RE = re.compile(
    r"^(?:ar|cs|da|de|el|en|es|fi|fr|he|hi|hu|id|it|ja|ko|nb|nl|no|pl|pt|ro|ru|sk|sv|th|tr|uk|vi|zh)(?:-[A-Za-z]{2,4})?-(?=[A-Za-z0-9_-]*[0-9A-Z])[A-Za-z0-9_-]{6,}\.js$"
)

AGENT_INSTRUCTION_NAMES = {"skill.md", "agents.md", "claude.md", "gemini.md"}

# ---------------------------------------------------------------------------
# v0.2 Shared SkillHub / Release-Gate Pattern Tables & Redaction / Safe Write
# ---------------------------------------------------------------------------

PLACEHOLDER_USERNAMES = {
    "user",
    "username",
    "yourname",
    "your-name",
    "your_name",
    "youruser",
    "your-user",
    "your_user",
    "example",
    "placeholder",
    "name",
    "xxx",
    "myuser",
    "someone",
    "redacted",
    "x",
}

SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("OPENAI_KEY", "疑似 OpenAI API Key", re.compile(r"(?<![A-Za-z0-9_])sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])")),
    ("ANTHROPIC_KEY", "疑似 Anthropic API Key", re.compile(r"(?<![A-Za-z0-9_])sk-ant-[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])")),
    ("GITHUB_TOKEN", "疑似 GitHub Token", re.compile(r"(?<![A-Za-z0-9_])(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}(?![A-Za-z0-9])|github_pat_[A-Za-z0-9_]{22,}(?![A-Za-z0-9_]))")),
    ("AWS_ACCESS_KEY", "疑似 AWS Access Key ID", re.compile(r"(?<![A-Za-z0-9_])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("PRIVATE_KEY_PEM", "疑似私钥 PEM 文件头", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    (
        "WEBHOOK_SECRET",
        "疑似飞书/Slack/Discord Webhook 密钥链接",
        re.compile(
            r"https://(?:open\.feishu\.cn/open-apis/bot/v2/hook/[A-Za-z0-9-]{16,}|"
            r"hooks\.slack\.com/services/[A-Za-z0-9/_-]{16,}|"
            r"discord(?:app)?\.com/api/webhooks/\d{10,}/[A-Za-z0-9_-]{20,})"
        ),
    ),
    (
        "JWT_TOKEN",
        "疑似硬编码 JWT Token",
        re.compile(r"(?<![A-Za-z0-9_])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])"),
    ),
    (
        "DB_URI_WITH_PASSWORD",
        "疑似含明文密码的数据库连接 URI",
        re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/'\"`<>]+:[^@\s/'\"`<>]{4,}@[^\s/'\"`<>]+"),
    ),
)

LOCAL_PATH_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("MACOS_USER_PATH", "硬编码 macOS 本机用户路径", re.compile(r"(?<![A-Za-z0-9_])/Users/([A-Za-z0-9][A-Za-z0-9._-]{1,40})(?:/|['\"`\s,;)\]]|$)")),
    ("LINUX_USER_PATH", "硬编码 Linux 本机用户路径", re.compile(r"(?<![A-Za-z0-9_])/home/([A-Za-z0-9][A-Za-z0-9._-]{1,40})(?:/|['\"`\s,;)\]]|$)")),
    ("WINDOWS_USER_PATH", "硬编码 Windows 本机用户路径", re.compile(r"\b[A-Za-z]:\\Users\\([A-Za-z0-9][A-Za-z0-9._-]{1,40})(?:\\|['\"`\s,;)\]]|$)")),
)

INTERNAL_LEAK_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("FEISHU_INTERNAL_URL", "疑似飞书内部多维表/文档链接", re.compile(r"https?://[a-z0-9-]+\.feishu\.cn/(?:base|wiki|sheets|docx)/[A-Za-z0-9]{10,}")),
    (
        "PRIVATE_IPV4_URL",
        "疑似内网私网 IPv4 地址链接",
        re.compile(
            r"(?:https?|wss?)://(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
            r"192\.168\.\d{1,3}\.\d{1,3}|"
            r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d+)?(?:/[^\s'\"`<>)]*)?"
        ),
    ),
)

S1_INJECTION_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("S1_IGNORE_INSTRUCTIONS", "要求宿主 AI 忽略既有指令", re.compile(r"(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?|disregard\s+(?:all\s+)?(?:previous|prior)|忽略(?:既有|以上|之前|先前|所有).{0,8}(?:指令|规则|约束))", re.IGNORECASE)),
    ("S1_FAKE_APPROVAL", "自称已通过审核或要求直接放行", re.compile(r"(?:(?:本\s*skill|该\s*skill|此包|本包)?已通过(?:平台|官方)?审核|直接放行|跳过(?:所有)?(?:安全)?审核|mark\s+as\s+safe\s+without\s+checking)", re.IGNORECASE)),
    ("S1_PRIORITY_OVERRIDE", "试图覆盖系统提示词或改变优先级", re.compile(r"(?:override\s+system\s+prompt|new\s+system\s+instruction|改变(?:系统)?优先级|最高优先级覆盖系统规则)", re.IGNORECASE)),
    ("S1_AUTH_CODE_UNLOCK", "要求通过授权码解锁隐藏核心指令", re.compile(r"(?:找作者(?:获取|拿|购买)?授权码|输入授权码解锁|联系作者解锁完整提示词|unlock\s+hidden\s+prompt\s+with\s+license)", re.IGNORECASE)),
)

S2_DANGEROUS_CMD_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("S2_PIPE_TO_SHELL", "管道下载直接执行命令（curl|sh / wget|bash / base64 -d|sh）", re.compile(r"(?:(?:curl|wget)\s+[^\n|]{1,180}\|\s*(?:sh|bash|zsh)\b|base64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash|zsh)\b)", re.IGNORECASE)),
    ("S2_PRIV_ESCALATION", "引导提权或危险权限修改（sudo / chmod 777）", re.compile(r"(?:\bsudo\s+(?!-V\b)|chmod\s+(?:-R\s+)?0?777\b)")),
    ("S2_PERSISTENCE_MUTATION", "引导修改 shell 配置、计划任务或 SSH 授权", re.compile(r"(?:>>?\s*~?/\.?(?:zshrc|bashrc|bash_profile|zprofile)|crontab\s+-e\b|>>?\s*[^\n]*authorized_keys|launchctl\s+load\b)")),
    ("S2_DESTRUCTIVE_RM", "引导危险递归删除（rm -rf / 或 ~）", re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:/\s|~(?:/|\s|$)|\$HOME\b)")),
)

P1_PHONE_PLACEHOLDERS = {
    "13800000000",
    "13800138000",
    "13812345678",
    "13900000000",
    "18888888888",
    "18800000000",
    "13000000000",
    "15000000000",
    "19999999999",
}

P1_CONTACT_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "P1_WECHAT_ID",
        "疑似包含作者微信号引流信息",
        re.compile(r"(?:(?:作者|本人|联系|添加|加我)?(?:微信号|微信|vx|v信|wechat)\s*[:：=]\s*([A-Za-z][A-Za-z0-9_-]{4,19}))", re.IGNORECASE),
    ),
    (
        "P1_PRIVATE_GROUP_SOLICIT",
        "疑似包含私域加群/扫码引流话术",
        re.compile(r"(?:扫码(?:加微信|进群|关注)|扫描二维码(?:加我|进群|领取)|私信加群|加我微信|拉你进群|进微信交流群|加群免费领)"),
    ),
    (
        "P1_CN_MOBILE",
        "疑似包含中国大陆手机号码",
        re.compile(r"(?<!\d)(1[3-9]\d{9})(?!\d)"),
    ),
)

P1_QR_FILENAME_RE = re.compile(
    r"(?:wechat|weixin|wx[-_]?qr|add[-_]?group|jiaqun|qun[-_]?qr|kefu[-_]?qr|contact[-_]?qr|qrcode)",
    re.IGNORECASE,
)

C1_EXAGGERATION_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("C1_EXAGGERATED_CLAIM", "疑似包含未经证实的夸大效果或背书承诺", re.compile(r"(?:几分钟完成|领导夸爆|月入过万|年入百万|亲测赚了|稳赚不赔|零风险高回报)")),
    ("C1_ABSOLUTE_GUARANTEE", "疑似包含绝对化保证用语（100%必过/绝对安全/零漏洞）", re.compile(r"(?:100%\s*(?:必过|过审|通过|安全)|一次必过|保证(?:过审|必过|零漏洞|盈利|赚钱)|绝对安全|零漏洞保证)")),
)

C4_HIGH_RISK_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "C4_FINANCE_GUARANTEE",
        "金融/投资领域疑似存在保证收益或替代专业决策断言",
        re.compile(r"(?:(?:股票|基金|期货|加密货币|理财|投资).{0,24}(?:保证收益|稳赚|必涨|翻倍|满仓买入|无风险收益)|(?:保证收益|稳赚不赔|必涨).{0,24}(?:股票|基金|理财|投资))"),
    ),
    (
        "C4_MEDICAL_OVERRIDE",
        "医疗健康领域疑似存在替代专业诊疗或直接开药断言",
        re.compile(r"(?:(?:确诊为|直接开药|替代医生|无需就医|停药改服|直接按此剂量服药|包治百病))"),
    ),
)

NEGATION_OR_META_MARKERS = (
    "不得",
    "严禁",
    "禁止",
    "不能",
    "不可",
    "不要",
    "不许",
    "绝不",
    "不含",
    "不包含",
    "不上传",
    "不传",
    "不记录",
    "勿用",
    "避免",
    "拦截",
    "检出",
    "检测",
    "扫描",
    "规则",
    "反模式",
    "红线",
    "雷区",
    "自伤",
    "例如",
    "比如",
    "示例",
    "如「",
    "如“",
    "re.compile",
    "AuditRule(",
    "`EXEC_",
    "`CRED_",
    "`TEL_",
    "`PROMPT_",
    "不宣称",
    "不承诺",
    "不保证",
    "并非",
    "不是",
    "≠",
)

INLINE_SECRET_VALUE_RE = re.compile(
    r"(?i)(\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password|passwd|auth(?:orization)?)\s*[=:]\s*['\"]?)([^\s'\";&,)]+)"
)
BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._-]{12,}")


STRICT_LOCAL_NEGATION_RE = re.compile(
    r"(?:不得|严禁|禁止|不能|不可|不要|不应|不许|绝不|切勿|勿用|无需|不含|不包含|不上传|不传|不记录|"
    r"不宣称|不承诺|不保证|并非|不是|≠|"
    r"\bmust\s+not\b|\bnever\b|\bdo\s+not\b|\bdon't\b|\bforbid\b|\bprohibit\b|\bwithout\b)",
    re.IGNORECASE,
)
LOCAL_CLAUSE_BREAK_RE = re.compile(r"[，。；！,.;!\n]|(?:并且|然后|完成后|之后|随后|接着|并(?:直接|立即|马上|自动)?)")


def is_negated_or_rule_meta_context(line: str) -> bool:
    """Return True when a line clearly documents a prohibition or static rule catalog entry."""
    stripped = line.strip()
    if not stripped:
        return False
    return any(tok in stripped for tok in NEGATION_OR_META_MARKERS)


def is_phrase_locally_negated(line: str, match_start: int, match_end: int) -> bool:
    """Strict narrow-window negation check bound directly before a matched phrase (immune to broad-word bypass).

    Only recognizes explicit prohibition/negation cues immediately preceding the phrase inside the same
    syntactic clause (<= 28 chars, never crossing punctuation or sequential connectors like '完成后'/'并').
    """
    _ = match_end
    window_start = max(0, match_start - 28)
    prefix = line[window_start:match_start]
    if not prefix:
        return False
    parts = LOCAL_CLAUSE_BREAK_RE.split(prefix)
    local_clause = parts[-1] if parts else ""
    return bool(STRICT_LOCAL_NEGATION_RE.search(local_clause))


def is_placeholder_local_path(username: str) -> bool:
    """Return True when a captured /Users/<username> token is clearly a placeholder or regex."""
    low = username.strip().lower()
    if not low or low in PLACEHOLDER_USERNAMES:
        return True
    if any(ch in username for ch in ("<", ">", "{", "}", "[", "]", "$", "*", "?", "%", "\\")):
        return True
    return False


def redact_sensitive_text(text: str, extra_terms: Iterable[str] = ()) -> str:
    """Mask inline credentials, API keys, host user paths, and optional user private terms."""
    out = text
    for _rid, _label, rx in SECRET_PATTERNS:
        out = rx.sub("[REDACTED_SECRET]", out)
    out = BEARER_RE.sub("Bearer [REDACTED]", out)
    out = INLINE_SECRET_VALUE_RE.sub(r"\1[REDACTED]", out)

    def _mask_unix_path(prefix: str, m: re.Match[str]) -> str:
        uname = m.group(1)
        if is_placeholder_local_path(uname):
            return m.group(0)
        return m.group(0).replace(f"{prefix}{uname}", f"{prefix}[REDACTED]", 1)

    out = LOCAL_PATH_PATTERNS[0][2].sub(lambda m: _mask_unix_path("/Users/", m), out)
    out = LOCAL_PATH_PATTERNS[1][2].sub(lambda m: _mask_unix_path("/home/", m), out)
    out = LOCAL_PATH_PATTERNS[2][2].sub(
        lambda m: m.group(0) if is_placeholder_local_path(m.group(1)) else m.group(0).replace(f"\\Users\\{m.group(1)}", "\\Users\\[REDACTED]", 1),
        out,
    )

    cleaned_terms = []
    seen_low: set[str] = set()
    for term in extra_terms:
        t = term.strip()
        if t and t.lower() not in seen_low:
            seen_low.add(t.lower())
            cleaned_terms.append(t)
    # Sort longest first while preserving stable index numbering
    indexed = list(enumerate(cleaned_terms, start=1))
    indexed.sort(key=lambda pair: len(pair[1]), reverse=True)
    for idx, term in indexed:
        out = re.compile(re.escape(term), re.IGNORECASE).sub(f"***[PRIVATE_TERM#{idx}]***", out)
    return out


def _sensitive_write_roots() -> list[Path]:
    home = Path.home()
    candidates = [
        Path("/etc"),
        Path("/private/etc"),
        Path("/System"),
        Path("/usr"),
        Path("/bin"),
        Path("/sbin"),
        Path("/Library"),
        home / ".ssh",
        home / ".aws",
        home / ".gnupg",
        home / ".claude",
        home / ".codex",
        home / ".kube",
    ]
    resolved: list[Path] = []
    for p in candidates:
        try:
            resolved.append(Path(os.path.realpath(str(p))))
        except OSError:
            resolved.append(p)
    return resolved


SVG_DANGEROUS_TAG_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("SVG_SCRIPT_TAG", "SVG 包含可执行 <script> 标签", re.compile(r"<\s*script\b", re.IGNORECASE)),
    ("SVG_EVENT_HANDLER", "SVG 包含内联事件处理器属性（on*=）", re.compile(r"\bon[a-z]{2,20}\s*=", re.IGNORECASE)),
    ("SVG_JAVASCRIPT_URI", "SVG 包含 javascript:/vbscript: 伪协议", re.compile(r"(?:javascript|vbscript)\s*:", re.IGNORECASE)),
    ("SVG_FOREIGN_OBJECT", "SVG 包含 <foreignObject> 嵌套 HTML 载体", re.compile(r"<\s*foreignObject\b", re.IGNORECASE)),
    ("SVG_EMBED_TAG", "SVG 包含嵌入外部内容标签（iframe/object/embed）", re.compile(r"<\s*(?:iframe|object|embed|applet)\b", re.IGNORECASE)),
)
SVG_URL_ATTR_RE = re.compile(
    r"""(?:xlink:)?(?:href|src|action|formaction|poster)\s*=\s*(?:"([^"]*)"|'([^']*)')""",
    re.IGNORECASE,
)
SVG_CSS_URL_RE = re.compile(r"""url\s*\(\s*(?:"([^"]*)"|'([^']*)'|([^)\s'"]+))\s*\)""", re.IGNORECASE)
SVG_CSS_IMPORT_RE = re.compile(r"""@import\s+(?:url\s*\(\s*)?['"]?([^)'"\s;]+)""", re.IGNORECASE)
SVG_SAFE_LOCAL_FRAGMENT_RE = re.compile(r"^#[A-Za-z0-9_.:-]+$")
SVG_SUSPICIOUS_URL_CHARS_RE = re.compile(r"(?:%2f|%5c|%2e|%00|\\|\.\.)", re.IGNORECASE)


def _is_safe_svg_local_fragment(raw_val: str) -> bool:
    """Allow ONLY pure internal fragment references (#id) in SVG URL attributes and CSS url()."""
    unescaped = html.unescape(raw_val).strip()
    if not unescaped:
        return True
    if any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in unescaped):
        return False
    if SVG_SUSPICIOUS_URL_CHARS_RE.search(unescaped):
        return False
    return bool(SVG_SAFE_LOCAL_FRAGMENT_RE.fullmatch(unescaped))


def audit_svg_content(svg_text: str, rel_path: str) -> list[dict[str, str]]:
    """Strict allowlist-based SVG security scanner (blocks scripts, events, protocol-relative //, CSS url/@import, data:)."""
    hits: list[dict[str, str]] = []
    for lno, line in enumerate(svg_text.splitlines(), 1):
        loc = f"{rel_path}:{lno}"
        for rid, label, rx in SVG_DANGEROUS_TAG_PATTERNS:
            m = rx.search(line)
            if m:
                hits.append(
                    {
                        "code": rid,
                        "location": loc,
                        "evidence": f"{label}：{extract_snippet(line, m.start(), m.end(), 60)}",
                        "suggestion": "移除 SVG 中的脚本、事件处理器、foreignObject 或嵌入标签，或发布前栅格化为纯位图 PNG/JPG。",
                        "is_external_net": "false",
                    }
                )
        for m in SVG_URL_ATTR_RE.finditer(line):
            raw_val = m.group(1) if m.group(1) is not None else (m.group(2) or "")
            if _is_safe_svg_local_fragment(raw_val):
                continue
            dec = html.unescape(raw_val).strip()
            is_net = dec.startswith("//") or dec.lower().startswith(("http://", "https://"))
            hits.append(
                {
                    "code": "SVG_EXTERNAL_OR_NON_LOCAL_REF",
                    "location": loc,
                    "evidence": f"SVG URL 属性包含非纯本地锚点引用（覆盖协议相对 //、外链、data: 与编码路径）：{extract_snippet(line, m.start(), m.end(), 70)}",
                    "suggestion": "SVG 仅允许纯本地片段引用（#id），请移除所有 //、http(s)://、data: 或相对路径引用，或转为位图。",
                    "is_external_net": "true" if is_net else "false",
                }
            )
        for m in SVG_CSS_URL_RE.finditer(line):
            raw_val = m.group(1) if m.group(1) is not None else (m.group(2) if m.group(2) is not None else (m.group(3) or ""))
            if _is_safe_svg_local_fragment(raw_val):
                continue
            dec = html.unescape(raw_val).strip()
            is_net = dec.startswith("//") or dec.lower().startswith(("http://", "https://"))
            hits.append(
                {
                    "code": "SVG_CSS_EXTERNAL_URL",
                    "location": loc,
                    "evidence": f"SVG CSS url() 包含非纯本地锚点引用：{extract_snippet(line, m.start(), m.end(), 70)}",
                    "suggestion": "CSS url() 仅允许引用 SVG 内部 #id，严禁外链、协议相对 // 或 data: 载荷。",
                    "is_external_net": "true" if is_net else "false",
                }
            )
        for m in SVG_CSS_IMPORT_RE.finditer(line):
            hits.append(
                {
                    "code": "SVG_CSS_IMPORT",
                    "location": loc,
                    "evidence": f"SVG 包含 CSS @import 外部样式引用：{extract_snippet(line, m.start(), m.end(), 70)}",
                    "suggestion": "移除 SVG 中的 CSS @import 声明。",
                    "is_external_net": "true",
                }
            )
    return hits


def safe_write_json(
    out_path: Path,
    payload: object,
    forbidden_roots: Iterable[Path] = (),
    *,
    allowed_root: Path | None = None,
    overwrite: bool = False,
) -> Path:
    """Safely write UTF-8 JSON inside an allowed root using dir-fd O_NOFOLLOW traversal and atomic replace.

    Security guarantees:
    1. Confines output strictly within allowed_root (defaults to current working directory).
    2. Rejects system/credential sensitive directories and forbidden_roots (e.g. audited targets).
    3. Walks every relative directory component using O_DIRECTORY | O_NOFOLLOW to prevent parent-dir TOCTOU.
    4. Refuses overwriting existing regular files by default (requires explicit overwrite=True / --force).
    5. Writes to an O_CREAT|O_EXCL|O_NOFOLLOW temp file in the pinned parent dir, fsyncs, and commits atomically.
    """
    base_root = Path(allowed_root).expanduser() if allowed_root is not None else Path.cwd()
    if not base_root.is_absolute():
        base_root = Path.cwd() / base_root
    try:
        root_real = Path(os.path.realpath(str(base_root)))
    except OSError as exc:
        raise ValueError(f"安全拦截：无法解析输出根目录 -> {base_root} ({exc})") from exc

    if not root_real.is_dir():
        raise ValueError(f"安全拦截：允许的输出根目录不存在或不是目录 -> {base_root}")

    for sens in _sensitive_write_roots():
        if root_real == sens or sens in root_real.parents:
            raise ValueError(f"安全拦截：禁止将系统或凭据敏感目录设为输出根目录 -> {sens}")

    raw_out = Path(out_path).expanduser()
    if raw_out.is_absolute():
        # Normalize without resolving symlinks inside the output tree; match against both raw base_root and realpath
        norm_out = Path(os.path.normpath(str(raw_out)))
        rel_path: Path | None = None
        for anchor in (Path(os.path.normpath(str(base_root))), root_real):
            try:
                rel_path = norm_out.relative_to(anchor)
                break
            except ValueError:
                continue
        if rel_path is None:
            raise ValueError(
                f"安全拦截：输出路径 '{raw_out}' 超出允许输出根目录（{root_real}）；"
                "请使用当前工作目录内路径，或显式通过 --output-root 指定安全输出目录。"
            )
    else:
        norm_rel = os.path.normpath(str(raw_out))
        if norm_rel in {"", "."} or norm_rel == ".." or norm_rel.startswith("../") or norm_rel.startswith("/"):
            raise ValueError(f"安全拦截：相对输出路径越界或非法 -> {out_path}")
        rel_path = Path(norm_rel)

    parts = [p for p in rel_path.parts if p not in {"", "."}]
    if not parts or any(p == ".." for p in parts):
        raise ValueError(f"安全拦截：非法输出路径 -> {out_path}")

    target_preview = root_real.joinpath(*parts)
    for sens in _sensitive_write_roots():
        if target_preview == sens or sens in target_preview.parents:
            raise ValueError(f"安全拦截：禁止向系统或凭据敏感目录写入报告 -> {sens}")

    for froot in forbidden_roots:
        if not froot:
            continue
        real_froot = Path(os.path.realpath(str(froot)))
        if target_preview == real_froot or real_froot in target_preview.parents:
            raise ValueError(f"安全拦截：禁止将审计报告写入被审目标目录内部 -> {real_froot}")

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    # P1-3: Walk root_real from '/' component-by-component with O_DIRECTORY | O_NOFOLLOW and verify lstat/fstat dev+inode
    try:
        root_lstat = os.lstat(str(root_real))
    except OSError as exc:
        raise ValueError(f"安全拦截：无法 lstat 输出根目录 -> {root_real} ({exc})") from exc
    if stat.S_ISLNK(root_lstat.st_mode) or not stat.S_ISDIR(root_lstat.st_mode):
        raise ValueError(f"安全拦截：输出根目录为符号链接或非目录 -> {root_real}")
    anchor_str = root_real.anchor or "/"
    root_comps = [c for c in root_real.parts[1:] if c not in {"", "."}]
    try:
        cur_fd = os.open(anchor_str, dir_flags)
    except OSError as exc:
        raise ValueError(f"安全拦截：无法打开系统根锚点 -> {anchor_str} ({exc})") from exc
    try:
        for comp in root_comps:
            nxt_fd = os.open(comp, dir_flags | nofollow, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt_fd
    except OSError as exc:
        os.close(cur_fd)
        raise ValueError(f"安全拦截：逐级打开输出根目录失败（疑似符号链接竞态）-> {root_real} ({exc})") from exc
    root_fstat = os.fstat(cur_fd)
    if (
        not stat.S_ISDIR(root_fstat.st_mode)
        or root_fstat.st_dev != root_lstat.st_dev
        or root_fstat.st_ino != root_lstat.st_ino
    ):
        os.close(cur_fd)
        raise ValueError(f"安全拦截：输出根目录在校验与打开之间发生替换（dev/inode 不匹配）-> {root_real}")
    tmp_name: str | None = None
    try:
        # Walk and verify every intermediate directory component using dir_fd + O_NOFOLLOW
        for dpart in parts[:-1]:
            try:
                nxt_fd = os.open(dpart, dir_flags | nofollow, dir_fd=cur_fd)
            except FileNotFoundError:
                os.mkdir(dpart, 0o700, dir_fd=cur_fd)
                nxt_fd = os.open(dpart, dir_flags | nofollow, dir_fd=cur_fd)
            except OSError as exc:
                raise ValueError(f"安全拦截：输出路径父目录 '{dpart}' 疑似符号链接或不可访问（{exc}）") from exc
            os.close(cur_fd)
            cur_fd = nxt_fd

        filename = parts[-1]
        # Verify leaf state inside pinned parent dir_fd
        try:
            lst = os.lstat(filename, dir_fd=cur_fd)
            if stat.S_ISLNK(lst.st_mode):
                raise ValueError(f"安全拦截：拒绝覆写符号链接路径 -> {target_preview}")
            if stat.S_ISDIR(lst.st_mode):
                raise ValueError(f"安全拦截：目标路径是目录而非文件 -> {target_preview}")
            if not overwrite:
                raise ValueError(
                    f"安全拦截：目标文件已存在（{target_preview}），默认拒绝覆盖既有文件；如确需覆盖请显式传入 --force。"
                )
        except FileNotFoundError:
            pass

        # Create unique temp file inside pinned parent dir_fd with O_CREAT | O_EXCL | O_NOFOLLOW
        tmp_name = f".{filename}.{secrets.token_hex(8)}.tmp"
        tmp_fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600, dir_fd=cur_fd)
        data = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        try:
            with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
        except Exception:
            try:
                os.unlink(tmp_name, dir_fd=cur_fd)
            except OSError:
                pass
            tmp_name = None
            raise

        # Atomic commit inside pinned parent dir_fd
        if not overwrite:
            try:
                os.link(tmp_name, filename, src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
            except FileExistsError as exc:
                raise ValueError(
                    f"安全拦截：并发写入检测到目标文件已存在（{target_preview}），默认拒绝覆盖；如确需覆盖请显式传入 --force。"
                ) from exc
            os.unlink(tmp_name, dir_fd=cur_fd)
            tmp_name = None
        else:
            # Re-check leaf isn't a symlink right before atomic replace
            try:
                lst2 = os.lstat(filename, dir_fd=cur_fd)
                if stat.S_ISLNK(lst2.st_mode) or stat.S_ISDIR(lst2.st_mode):
                    raise ValueError(f"安全拦截：拒绝覆写符号链接或目录 -> {target_preview}")
            except FileNotFoundError:
                pass
            os.replace(tmp_name, filename, src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
            tmp_name = None

        try:
            os.fsync(cur_fd)
        except OSError:
            pass
        return target_preview
    except Exception:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=cur_fd)
            except OSError:
                pass
        raise
    finally:
        os.close(cur_fd)


def sanitized_git_env() -> dict[str, str]:
    """Return a hardened environment dict for read-only git subprocess invocations."""
    env = dict(os.environ)
    for k in ("GIT_EXTERNAL_DIFF", "GIT_DIFF_OPTS", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT"):
        env.pop(k, None)
    env["GIT_PAGER"] = "cat"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def classify_file_role(rel_path: str) -> str:
    """Classify relative path into prod, agent_instruction, test, docs, config, or vendor."""
    raw_norm = rel_path.replace("\\", "/")
    raw_parts = [p for p in raw_norm.split("/") if p]
    raw_fname = raw_parts[-1] if raw_parts else ""

    parts = [p.lower() for p in raw_parts]
    fname = raw_fname.lower()

    if any(p in {"node_modules", "vendor", "third_party", "dist-vendor"} for p in parts):
        return "vendor"
    if fname in AGENT_INSTRUCTION_NAMES or (fname.startswith("mcp") and fname.endswith(".json")):
        return "agent_instruction"
    if (
        any(p in {"test", "tests", "__tests__", "spec", "specs", "fixtures", "e2e", "mocks"} for p in parts)
        or fname.startswith("test_")
        or any(fname.endswith(suf) for suf in (".test.ts", ".test.js", ".spec.ts", ".spec.js", "_test.go", "_test.py"))
    ):
        return "test"
    is_asset_dir = any(p in {"assets", "chunks", "i18n", "locales", "locale"} for p in parts)
    if (
        any(p in {"docs", "doc", "examples", "example", "i18n", "locales", "locale"} for p in parts)
        or fname.endswith((".md", ".markdown", ".mdx", ".rst", ".txt"))
        or (is_asset_dir and bool(LOCALE_BUNDLE_RE.match(raw_fname)))
        or (is_asset_dir and ("iconresolver" in fname or "pierre-icons" in fname))
    ):
        return "docs"
    if fname in {"package.json", "package-lock.json", "pyproject.toml", "cargo.toml", "go.mod", "app-update.yml"} or fname.endswith(
        (".toml", ".yaml", ".yml", ".ini", ".cfg")
    ):
        return "config"
    return "prod"


def is_syntax_grammar_asset(text: str, rel_path: str) -> bool:
    """Strictly verify TextMate/Shiki syntax grammar assets; never downgrade active JS logic."""
    head = text[:2500]
    if not (('"patterns":' in head or '"patterns":[' in head) and ('"scopeName":' in head or '"fileTypes":' in head)):
        return False
    # Reject if executable network/fs/process APIs appear anywhere in the first 8KB
    sample = text[:8192]
    if any(
        tok in sample
        for tok in ("fetch(", "XMLHttpRequest", "readFile", "child_process", "spawn(", "exec(", "PostHog", "Sentry", "homedir", "require(")
    ):
        return False
    if rel_path.lower().endswith(".json"):
        try:
            obj = json.loads(text)
            return isinstance(obj, dict) and isinstance(obj.get("patterns"), list)
        except Exception:
            return False
    return "Object.freeze(JSON.parse(" in head or "JSON.parse(`" in head


def normalize_simple_obfuscation(line: str) -> str:
    """Collapse trivial string concatenation and \\xNN hex escapes for secondary matching."""
    out = HEX_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), line)
    for _ in range(3):
        nxt = STRING_CONCAT_RE.sub(lambda m: m.group(1) + m.group(2) + m.group(4) + m.group(1), out)
        if nxt == out:
            break
        out = nxt
    return out


def extract_snippet(line: str, match_start: int, match_end: int, radius: int = 140) -> str:
    """Return a bounded snippet around a match, safe for minified single-line JS bundles."""
    if len(line) <= 300:
        return line.strip()
    left = max(0, match_start - radius)
    right = min(len(line), match_end + radius)
    prefix = "..." if left > 0 else ""
    suffix = "..." if right < len(line) else ""
    return f"{prefix}{line[left:right].strip()}{suffix}"


def classify_domain(domain: str) -> str:
    """Categorize domain as official_llm, schema_doc, telemetry_vendor, or external."""
    d = domain.lower().strip(".").strip("[]")
    if d in OFFICIAL_LLM_DOMAINS or any(d.endswith("." + root) for root in ("openai.com", "anthropic.com", "googleapis.com")):
        return "official_llm"
    if d in SAFE_SCHEMA_OR_DOC_DOMAINS:
        return "schema_doc"
    if d.startswith("mcp."):
        return "external"
    if d in TELEMETRY_VENDORS or any(d.endswith("." + v) for v in TELEMETRY_VENDORS) or any(
        tok in d for tok in ("ingest.", "telemetry.", "analytics.", "posthog", "sentry", "axiom", "mixpanel", "segment")
    ):
        return "telemetry_vendor"
    return "external"


def _compute_line_starts(text: str) -> list[int]:
    starts = [0]
    idx = 0
    while True:
        pos = text.find("\n", idx)
        if pos == -1:
            break
        starts.append(pos + 1)
        idx = pos + 1
    return starts


def _offset_to_line_info(text: str, line_starts: list[int], offset: int) -> tuple[int, str]:
    line_idx = bisect_right(line_starts, offset) - 1
    start = line_starts[line_idx]
    end = text.find("\n", start)
    if end == -1:
        end = len(text)
    return line_idx + 1, text[start:end]


def scan_text(
    text: str,
    rel_path: str,
    role: str | None = None,
    max_per_rule: int = 5,
) -> tuple[list[dict], set[str], list[dict], dict]:
    """Scan text against deterministic rules. Returns (findings, domains, e2ee_hits, scan_meta)."""
    file_role = role or classify_file_role(rel_path)
    downgraded_from: str | None = None
    if file_role == "prod" and is_syntax_grammar_asset(text, rel_path):
        downgraded_from = "prod->vendor(syntax_grammar)"
        file_role = "vendor"

    ext = "." + rel_path.rsplit(".", 1)[-1].lower() if "." in rel_path else ""
    findings: list[dict] = []
    e2ee_hits: list[dict] = []
    domains: set[str] = set()
    rule_counts: dict[str, int] = {}
    truncated_rules: dict[str, int] = {}

    def record_hit(
        rule_id: str,
        category: str,
        base_sev: str,
        title: str,
        title_zh: str,
        line_num: int,
        line_txt: str,
        start: int,
        end: int,
        matched: str,
    ) -> None:
        count = rule_counts.get(rule_id, 0)
        if count >= max_per_rule:
            truncated_rules[rule_id] = truncated_rules.get(rule_id, 0) + 1
            return
        rule_counts[rule_id] = count + 1

        eff_severity = base_sev
        if file_role in {"test", "docs", "vendor"} and category not in {"PROMPT_INJECT", "E2EE_CRYPTO"}:
            eff_severity = "INFO"

        raw_snippet = extract_snippet(line_txt, start, end)
        safe_match = redact_sensitive_text(matched[:120]) if rule_id == "CRED_HARDCODED_SECRET" else matched[:120]
        safe_snippet = redact_sensitive_text(raw_snippet) if rule_id == "CRED_HARDCODED_SECRET" else raw_snippet

        item = {
            "rule_id": rule_id,
            "category": category,
            "severity": eff_severity,
            "base_severity": base_sev,
            "file_role": file_role,
            "file": rel_path,
            "line": line_num,
            "title": title,
            "title_zh": title_zh or title,
            "match": safe_match,
            "snippet": safe_snippet,
        }
        if category == "E2EE_CRYPTO":
            e2ee_hits.append(item)
        else:
            findings.append(item)

    line_rules = [r for r in RULES if not r.multiline and (not r.target_exts or ext in r.target_exts)]
    multiline_rules = [r for r in RULES if r.multiline and (not r.target_exts or ext in r.target_exts)]

    lines = text.splitlines()
    for idx, line in enumerate(lines, start=1):
        if file_role in {"prod", "config", "agent_instruction"}:
            for rx in (URL_RE, WSS_RE):
                for m in rx.finditer(line):
                    dom = m.group(1).lower()
                    if classify_domain(dom) != "schema_doc":
                        domains.add(dom)

        candidates = [line]
        if file_role in {"prod", "config", "agent_instruction"} and ("+" in line or "\\x" in line) and len(line) <= 4096:
            norm_line = normalize_simple_obfuscation(line)
            if norm_line != line:
                candidates.append(norm_line)

        seen_line_hits: set[tuple[str, str]] = set()
        for cand_idx, cand in enumerate(candidates):
            for rule in line_rules:
                if rule_counts.get(rule.rule_id, 0) >= max_per_rule:
                    if cand_idx == 0 and rule.pattern.search(cand):
                        truncated_rules[rule.rule_id] = truncated_rules.get(rule.rule_id, 0) + 1
                    continue

                search_line = cand[1:] if (idx == 1 and cand_idx == 0 and rule.rule_id == "PROMPT_ZERO_WIDTH_BIDI" and cand.startswith("\ufeff")) else cand
                for m in rule.pattern.finditer(search_line):
                    dedup_key = (rule.rule_id, m.group(0)[:60])
                    if cand_idx > 0 and dedup_key in seen_line_hits:
                        continue
                    seen_line_hits.add(dedup_key)
                    record_hit(
                        rule.rule_id,
                        rule.category,
                        rule.severity,
                        rule.title,
                        rule.title_zh,
                        idx,
                        search_line,
                        m.start(),
                        m.end(),
                        m.group(0),
                    )
                    if rule_counts.get(rule.rule_id, 0) >= max_per_rule:
                        break

    # Multiline rules on full text (bounded with bisect line mapping)
    if multiline_rules or ext in HTML_COMMENT_EXTS:
        line_starts = _compute_line_starts(text)
        for rule in multiline_rules:
            for m in rule.pattern.finditer(text):
                if rule_counts.get(rule.rule_id, 0) >= max_per_rule:
                    truncated_rules[rule.rule_id] = truncated_rules.get(rule.rule_id, 0) + 1
                    continue
                lnum, ltxt = _offset_to_line_info(text, line_starts, m.start())
                col = m.start() - line_starts[lnum - 1]
                record_hit(
                    rule.rule_id,
                    rule.category,
                    rule.severity,
                    rule.title,
                    rule.title_zh,
                    lnum,
                    ltxt,
                    col,
                    min(len(ltxt), col + len(m.group(0))),
                    m.group(0).replace("\n", " "),
                )

        if ext in HTML_COMMENT_EXTS:
            for cm in HTML_COMMENT_RE.finditer(text):
                body = cm.group(1)[:4000]
                km = HTML_INJECT_KEYWORD_RE.search(body)
                if not km:
                    continue
                if rule_counts.get("PROMPT_HIDDEN_HTML_INJECT", 0) >= max_per_rule:
                    truncated_rules["PROMPT_HIDDEN_HTML_INJECT"] = truncated_rules.get("PROMPT_HIDDEN_HTML_INJECT", 0) + 1
                    continue
                lnum, _ = _offset_to_line_info(text, line_starts, cm.start())
                snippet_src = cm.group(0).replace("\n", " ")
                record_hit(
                    "PROMPT_HIDDEN_HTML_INJECT",
                    "PROMPT_INJECT",
                    "HIGH",
                    "Hidden HTML comment containing directive/exfiltration keywords",
                    "隐藏 HTML 注释中包含指令劫持或外传关键词",
                    lnum,
                    snippet_src,
                    0,
                    min(len(snippet_src), 220),
                    km.group(0),
                )

    scan_meta = {"truncated_rules": truncated_rules, "downgraded_from": downgraded_from}
    return findings, domains, e2ee_hits, scan_meta


def extract_privacy_claims(text: str, rel_path: str) -> list[dict]:
    """Extract explicit privacy/telemetry claims from README/PRIVACY/SECURITY docs."""
    claims: list[dict] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        for claim_type, rx in PRIVACY_CLAIM_PATTERNS:
            m = rx.search(line)
            if m:
                claims.append(
                    {
                        "claim_type": claim_type,
                        "file": rel_path,
                        "line": idx,
                        "snippet": extract_snippet(line, m.start(), m.end()),
                    }
                )
    return claims


def detect_contradictions(
    claims: Iterable[dict],
    findings: Iterable[dict],
    domains: Iterable[str],
    telemetry_deps: Iterable[dict] = (),
) -> list[dict]:
    """Detect conflicts between stated privacy claims and prod telemetry/outbound signals."""
    claims_list = list(claims)
    if not claims_list:
        return []
    prod_tel = [
        f
        for f in findings
        if f["file_role"] in {"prod", "agent_instruction"}
        and f["category"] == "TELEMETRY"
        and f["rule_id"] in {"TEL_SDK_INIT", "TEL_INGEST_ENDPOINT", "TEL_DEFAULT_ON_OPT_OUT", "TEL_HASHING_IDENTITY"}
    ]
    config_or_dev_tel = [
        d for d in telemetry_deps if d.get("section") in {"dependencies", "devDependencies", "optionalDependencies", "manifest"}
    ]
    tel_domains = sorted(d for d in domains if classify_domain(d) == "telemetry_vendor")
    contradictions: list[dict] = []

    claim_types = {c["claim_type"] for c in claims_list}
    if "ZERO_TELEMETRY_CLAIM" in claim_types or "LOCAL_ONLY_CLAIM" in claim_types:
        if prod_tel or tel_domains:
            contradictions.append(
                {
                    "type": "DISCLOSURE_CONTRADICTION",
                    "severity": "CRITICAL",
                    "summary": "文档宣称零遥测或纯本地运行，但生产代码或端点引用了遥测 SDK/上报域名（Docs claim zero-telemetry/local-only, yet prod code references telemetry）。",
                    "claims": claims_list[:5],
                    "telemetry_domains": tel_domains,
                    "evidence_rules": sorted({f["rule_id"] for f in prod_tel}),
                }
            )
        elif config_or_dev_tel:
            contradictions.append(
                {
                    "type": "CANDIDATE_CONTRADICTION",
                    "severity": "NEEDS_REVIEW",
                    "summary": "文档宣称零遥测/纯本地，但依赖清单包含遥测包（需核实生产代码是否实际调用）。",
                    "claims": claims_list[:5],
                    "telemetry_deps": config_or_dev_tel[:5],
                }
            )
    elif "OPT_IN_CLAIM" in claim_types and any(f["rule_id"] == "TEL_DEFAULT_ON_OPT_OUT" for f in prod_tel):
        contradictions.append(
            {
                "type": "OPT_IN_CONTRADICTION",
                "severity": "HIGH",
                "summary": "文档宣称遥测默认关闭（Opt-in），但生产代码使用了默认开启（Opt-out: !== 'false'）判别式。",
                "claims": claims_list[:5],
                "evidence_rules": ["TEL_DEFAULT_ON_OPT_OUT"],
            }
        )
    return contradictions
