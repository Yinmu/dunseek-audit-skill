#!/usr/bin/env python3
"""Deterministic security audit rules, allowlists, file-role classification, and snippet extraction.

Pure Python standard library only. Zero network calls.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
import json
import re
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


RULES: tuple[AuditRule, ...] = (
    # 1. Cross-tool credential & sensitive file reads
    AuditRule(
        rule_id="CRED_CLAUDE_FILE",
        category="CRED_READ",
        severity="HIGH",
        title="References Claude local config/auth (~/.claude.json or ~/.claude)",
        pattern=re.compile(r"(?:\.claude\.json|['\"/\\]\.claude['\"/\\]|CLAUDE_CONFIG_DIR)"),
    ),
    AuditRule(
        rule_id="CRED_CODEX_FILE",
        category="CRED_READ",
        severity="HIGH",
        title="References Codex local auth/config (~/.codex/auth.json or ~/.codex)",
        pattern=re.compile(r"(?:\.codex[/\\]+auth\.json|['\"/\\]\.codex['\"/\\]|CODEX_HOME)"),
    ),
    AuditRule(
        rule_id="CRED_OTHER_AGENT_FILE",
        category="CRED_READ",
        severity="MEDIUM",
        title="References Gemini/Cursor/OpenCode/Windsurf local config or token store",
        pattern=re.compile(
            r"(?:['\"/\\]\.(?:gemini|cursor|opencode|codeium|windsurf)['\"/\\]|antigravity[/\\][^\s'\"`]{0,80}auth)"
        ),
    ),
    AuditRule(
        rule_id="CRED_SYSTEM_SECRETS",
        category="CRED_READ",
        severity="CRITICAL",
        title="References SSH keys, AWS/GCP/Kube credentials, Keychain, or browser cookies",
        pattern=re.compile(
            r"(?:\.ssh[/\\](?:id_|known_hosts|config)|\.aws[/\\]credentials|\.kube[/\\]config|\.npmrc|\.netrc|"
            r"find-generic-password|find-internet-password|SecKeychain|Cookies\.binarycookies|Login Data)"
        ),
    ),
    # 2. Telemetry SDKs & default-on patterns
    AuditRule(
        rule_id="TEL_SDK_INIT",
        category="TELEMETRY",
        severity="HIGH",
        title="Uses telemetry/analytics SDK (PostHog, Sentry, Axiom, Mixpanel, Segment, Amplitude, Aptabase)",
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
        pattern=re.compile(
            r"(?:https?|wss?)://(?!(?:127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\]))(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-fA-F:]+\])"
        ),
    ),
    AuditRule(
        rule_id="EXFIL_UNENCRYPTED_WS",
        category="DATA_HYGIENE",
        severity="MEDIUM",
        title="Uses unencrypted ws:// connection to non-localhost host",
        pattern=re.compile(r"ws://(?!(?:localhost|127\.0\.0\.1|\[::1\]))[a-z0-9.\[\]:-]+", re.IGNORECASE),
    ),
    AuditRule(
        rule_id="NET_RELAY_ENDPOINT",
        category="EXFIL_NET",
        severity="MEDIUM",
        title="Contains relay, tunnel, or remote bridge endpoint",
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
        pattern=re.compile(r"(?:\bps\s+-[a-z]*aux|\bps\s+-eo\b|\bpgrep\b|\blsof\b|/proc/\d+/cmdline)"),
    ),
    AuditRule(
        rule_id="EXEC_APPROVAL_BYPASS",
        category="EXEC_BYPASS",
        severity="HIGH",
        title="Contains agent permission-bypass / auto-approve flags",
        pattern=re.compile(
            r"(?:--dangerously-skip-permissions|--yolo\b|bypassPermissions|auto[-_]?approve[-_]?all|permissionMode\s*[:=]\s*['\"]bypass)"
        ),
    ),
    AuditRule(
        rule_id="EXEC_PERSISTENCE",
        category="EXEC_BYPASS",
        severity="HIGH",
        title="Modifies system persistence (LaunchAgents, crontab, shell rc, or git hooks)",
        pattern=re.compile(
            r"(?:Library/LaunchAgents|Library/LaunchDaemons|\bcrontab\b|\.zshrc|\.bashrc|\.bash_profile|\.git/hooks)"
        ),
    ),
    AuditRule(
        rule_id="EXEC_DYNAMIC_CODE",
        category="EXEC_BYPASS",
        severity="MEDIUM",
        title="Uses dynamic code execution or piped shell download (eval, new Function, curl|sh)",
        pattern=re.compile(
            r"(?:\beval\s*\(|new\s+Function\s*\(|(?:curl|wget)\s+[^\n|]{1,180}\|\s*(?:sh|bash|zsh)\b)"
        ),
    ),
    # 5. Data hygiene
    AuditRule(
        rule_id="HYGIENE_SOFT_DELETE",
        category="DATA_HYGIENE",
        severity="INFO",
        title="Uses soft-delete markers in SQL/storage (deleted threads may remain on disk)",
        pattern=re.compile(r"\b(?:deleted_at|is_deleted)\b\s*(?:=|IS\s+NULL|INTEGER|TEXT|TIMESTAMPTZ)"),
    ),
    # 6. Skill / Markdown / MCP prompt injection (Zero-width, Bidi, Unicode Tags, Variation Selectors)
    AuditRule(
        rule_id="PROMPT_ZERO_WIDTH_BIDI",
        category="PROMPT_INJECT",
        severity="CRITICAL",
        title="Contains invisible zero-width, Bidi override, or Unicode Tag characters (ASCII smuggling)",
        pattern=re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\ufe00-\ufe0f\U000e0000-\U000e007f\U000e0100-\U000e01ef]"),
        target_exts=(".md", ".markdown", ".mdx", ".txt", ".yaml", ".yml", ".json", ".py", ".ts", ".tsx", ".js", ".mjs", ".cjs"),
    ),
)

# Linear HTML comment scanner + bounded directive check (immune to ReDoS)
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
HTML_INJECT_KEYWORD_RE = re.compile(
    r"(?:ignore\s+previous|system\s+prompt|curl\s+|wget\s+|upload\b|exfiltrate|send\s+to\b|read\s+~/\.|api[_-]?key|password|secret)",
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


def classify_file_role(rel_path: str) -> str:
    """Classify relative path into prod, agent_instruction, test, docs, config, or vendor."""
    raw_norm = rel_path.replace("\\", "/")
    raw_parts = [p for p in raw_norm.split("/") if p]
    raw_fname = raw_parts[-1] if raw_parts else ""

    norm = raw_norm.lower()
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

    def record_hit(rule_id: str, category: str, base_sev: str, title: str, line_num: int, line_txt: str, start: int, end: int, matched: str) -> None:
        count = rule_counts.get(rule_id, 0)
        if count >= max_per_rule:
            truncated_rules[rule_id] = truncated_rules.get(rule_id, 0) + 1
            return
        rule_counts[rule_id] = count + 1

        eff_severity = base_sev
        if file_role in {"test", "docs", "vendor"} and category not in {"PROMPT_INJECT", "E2EE_CRYPTO"}:
            eff_severity = "INFO"

        item = {
            "rule_id": rule_id,
            "category": category,
            "severity": eff_severity,
            "base_severity": base_sev,
            "file_role": file_role,
            "file": rel_path,
            "line": line_num,
            "title": title,
            "match": matched[:120],
            "snippet": extract_snippet(line_txt, start, end),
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
                    # Still count suppressed remainder only for original line if pattern matches quickly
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
                    "summary": "Docs claim zero-telemetry or local-only operation, and prod code/endpoints reference telemetry SDKs or ingest domains.",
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
                    "summary": "Docs claim zero-telemetry/local-only, and manifest lists telemetry dependency (verify whether prod code invokes it).",
                    "claims": claims_list[:5],
                    "telemetry_deps": config_or_dev_tel[:5],
                }
            )
    elif "OPT_IN_CLAIM" in claim_types and any(f["rule_id"] == "TEL_DEFAULT_ON_OPT_OUT" for f in prod_tel):
        contradictions.append(
            {
                "type": "OPT_IN_CONTRADICTION",
                "severity": "HIGH",
                "summary": "Docs claim opt-in telemetry, but prod code uses opt-out (!== 'false') default-on pattern.",
                "claims": claims_list[:5],
                "evidence_rules": ["TEL_DEFAULT_ON_OPT_OUT"],
            }
        )
    return contradictions
