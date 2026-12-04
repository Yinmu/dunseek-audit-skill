#!/usr/bin/env python3
"""Pre-release security & compliance gate for public GitHub repos and standalone sites.

Subcommands:
  - git-leak: Fail-closed full Git history (--all) + reachable blob object scanner (email,
    resurrected sensitive file, secrets, host paths, internal links, external private terms)
    plus working-tree check.
  - site-publish: Case-insensitive RFC 3986 outbound URL classification, exact platform
    account-path payment attribution, dual SVG XML/text + visual scanning, P0 naked-commercial-
    fallback anti-pattern check, optional --dist check, and mandatory visual audit queue.

Pure Python standard library only. Zero network calls (does not even import urllib).
Default stdout-only read-only execution.
"""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import audit_rules  # noqa: E402

SCHEMA_VERSION = "0.2.0"

SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".venv",
    "venv",
    ".next",
    ".turbo",
    ".nuxt",
    ".svelte-kit",
}

TEXT_SCAN_EXTS = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".astro",
    ".html", ".htm", ".css", ".scss", ".md", ".markdown", ".mdx", ".txt", ".json",
    ".yaml", ".yml", ".toml", ".ini", ".cfg", ".sh", ".bash", ".zsh", ".env", ".xml", ".svg",
}

# Note: .svg is in IMAGE_EXTS for visual queue AND scanned via allowlist XML/CSS auditor (never skipped!)
IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".avif", ".ico", ".bmp", ".tif", ".tiff"}
HISTORY_RASTER_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".ico", ".bmp", ".tif", ".tiff"}
FONT_EXTS = {".woff", ".woff2", ".ttf", ".otf"}

LAN_EMAIL_SUFFIXES = (".local", ".lan", ".internal", ".localdomain", ".home", ".corp", ".localhost")
EMAIL_FORMAT_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")

SENSITIVE_FILENAME_EXACT = {
    ".env",
    "id_rsa",
    "id_ed25519",
    "id_dsa",
    "id_ecdsa",
    "credentials.json",
    "auth.json",
    "secrets.json",
    ".npmrc",
    ".netrc",
}
SENSITIVE_FILENAME_EXTS = {".pem", ".key", ".p12", ".pfx", ".sqlite", ".sqlite3", ".db"}
ENV_EXEMPT_NAMES = {".env.example", ".env.sample", ".env.template", ".env.dist"}

# Case-insensitive URL matcher (P0-08: catches HTTPS://, Http://, etc.)
HTTP_URL_RE = re.compile(r"https?://[^\s'\"`<>()\[\]{}]+", re.IGNORECASE)
ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{6,}")
PAYMENT_HANDLE_SEG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
PAYPAL_AMOUNT_SEG_RE = re.compile(r"^\d+(?:\.\d{1,2})?(?:[A-Z]{3})?$")
ENCODED_PATH_BYPASS_RE = re.compile(r"%(?:2f|5c|2e|00)", re.IGNORECASE)
PERCENT_HEX_RE = re.compile(r"%([0-9A-Fa-f]{2})")

# Reference, docs, standards, and open-source registry domains (P1-05 noise reduction)
NON_COMMERCIAL_REF_DOMAINS = {
    "w3.org",
    "www.w3.org",
    "ietf.org",
    "www.ietf.org",
    "rfc-editor.org",
    "www.rfc-editor.org",
    "developer.mozilla.org",
    "mozilla.org",
    "docs.python.org",
    "python.org",
    "www.python.org",
    "pypi.org",
    "nodejs.org",
    "npmjs.com",
    "www.npmjs.com",
    "doc.rust-lang.org",
    "rust-lang.org",
    "crates.io",
    "docs.rs",
    "pkg.go.dev",
    "go.dev",
    "github.com",
    "gitlab.com",
    "codeberg.org",
    "wikipedia.org",
    "en.wikipedia.org",
    "zh.wikipedia.org",
    "schema.org",
    "json-schema.org",
    "opensource.org",
    "spdx.org",
    "creativecommons.org",
    "archive.org",
    "arxiv.org",
    "doi.org",
    "whatwg.org",
    "tc39.es",
    "semver.org",
    "devdocs.io",
    "readthedocs.io",
    "readthedocs.org",
    "stackoverflow.com",
    "typescriptlang.org",
    "react.dev",
    "astro.build",
    "nextjs.org",
    "tailwindcss.com",
    "vuejs.org",
    "svelte.dev",
    "objective-see.org",
    "mitmproxy.org",
    "scys.com",
    "example.com",
    "example.org",
    "example.test",
    "localhost",
    "127.0.0.1",
}

AFFILIATE_PARAM_RE = re.compile(
    r"(?:^|[?&])(?:ref|aff|aff_id|affiliate|via|tag|click_id|clickid|subid|sub_id|irclickid|partner|partner_id|aid|pid|cjdata|utm_campaign=aff)=",
    re.IGNORECASE,
)
AFFILIATE_REDIRECT_DOMAINS = {
    "shrsl.com",
    "pxf.io",
    "sjv.io",
    "evyy.net",
    "tkqlhce.com",
    "jdoqocy.com",
    "anrdoezrs.net",
    "amzn.to",
    "impact.com",
    "partnerstack.com",
}

PAYMENT_OR_TIP_DOMAINS = {
    "buymeacoffee.com",
    "www.buymeacoffee.com",
    "ko-fi.com",
    "www.ko-fi.com",
    "patreon.com",
    "www.patreon.com",
    "afdian.com",
    "afdian.net",
    "paypal.me",
    "buy.stripe.com",
    "gumroad.com",
    "lemonsqueezy.com",
    "opencollective.com",
}
PAYMENT_QR_FILENAME_RE = re.compile(
    r"(?:wechat[-_]?pay|alipay|zanshang|dashang|donate[-_]?qr|tip[-_]?qr|pay[-_]?qr|shoukuan)",
    re.IGNORECASE,
)

HIGH_RISK_COMMERCIAL_DOMAINS = {
    "nordvpn.com",
    "expressvpn.com",
    "surfshark.com",
    "protonvpn.com",
    "mullvad.net",
    "cyberghostvpn.com",
    "airalo.com",
    "holafly.com",
    "saily.com",
    "ubigi.com",
    "nomad.com",
    "booking.com",
    "agoda.com",
    "trip.com",
    "expedia.com",
    "skyscanner.com",
    "klook.com",
    "hotels.com",
    "vultr.com",
    "digitalocean.com",
    "linode.com",
    "hetzner.com",
    "hostinger.com",
    "namecheap.com",
    "godaddy.com",
    "siteground.com",
    "bluehost.com",
}
HIGH_RISK_DOMAIN_TOKENS = ("vpn", "esim", "proxy", "vps", "hosting")

FALLBACK_ANTI_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b[A-Za-z0-9_.]*(?:aff|affiliate|partner|ref|referral|promo|sponsor|cta|deal|buy)[A-Za-z0-9_.]*\s*(?:\|\||\?\?|\bor\b)\s*['\"`](https?://[^'\"`\s]+)['\"`]",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b[A-Za-z0-9_.]*(?:aff|affiliate|partner|ref|referral|hasAff|hasAffiliate)[A-Za-z0-9_.()]*\s*\?\s*[^:\n]{1,120}:\s*['\"`](https?://[^'\"`\s]+)['\"`]",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:fallback[_]?url|default[_]?(?:aff|affiliate|commercial)?[_]?url|naked[_]?url)\s*[:=]\s*['\"`](https?://[^'\"`\s]+)['\"`]",
        re.IGNORECASE,
    ),
)


def parse_http_url(raw_url: str) -> tuple[str, str, str, str, str]:
    """Pure RFC 3986 HTTP(S) URL parser returning (scheme, host, path, query, fragment).

    Case-normalizes scheme and host; avoids importing urllib to preserve strict zero-network AST.
    """
    cleaned = raw_url.strip().rstrip(".,;:!?)\"'`")
    m = re.match(r"^(https?)://([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$", cleaned, re.IGNORECASE)
    if not m:
        return "", "", "", "", ""
    scheme = m.group(1).lower()
    authority = m.group(2).strip()
    path = m.group(3) or "/"
    if "\\" in authority:
        auth_head, auth_tail = authority.split("\\", 1)
        authority = auth_head.strip()
        path = "\\" + auth_tail + (m.group(3) or "")
    if not authority:
        return "", "", "", "", ""
    hostport = authority.rsplit("@", 1)[-1].lower()
    if hostport.startswith("["):
        end_b = hostport.find("]")
        host = hostport[: end_b + 1] if end_b != -1 else hostport
    else:
        host = hostport.split(":", 1)[0]
    host = host.rstrip(".")
    query = m.group(4) or ""
    fragment = m.group(5) or ""
    return scheme, host, path, query, fragment


def _pure_percent_decode_once(text: str) -> tuple[str, bool]:
    """Pure-Python RFC 3986 percent-decoder (zero urllib import). Rejects malformed % escapes or control bytes."""
    out = bytearray()
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "%":
            if i + 2 >= n:
                return "", False
            hex_part = text[i + 1 : i + 3]
            if not all(c in "0123456789abcdefABCDEF" for c in hex_part):
                return "", False
            bval = int(hex_part, 16)
            if bval <= 0x1F or bval == 0x7F:
                return "", False
            out.append(bval)
            i += 3
        else:
            if ord(ch) <= 0x1F or ord(ch) == 0x7F:
                return "", False
            out.extend(ch.encode("utf-8"))
            i += 1
    try:
        return out.decode("utf-8"), True
    except UnicodeDecodeError:
        return "", False


def _normalize_strict_payment_segments(raw_path: str) -> list[str] | None:
    """Strictly validate and split a payment URL path, rejecting dot-segments, backslashes, control chars, and encoded separators (P0-5)."""
    if raw_path is None:
        return None
    p0 = raw_path
    # Reject raw backslashes, whitespace, semicolons, double slashes, control chars, or encoded /, \, ., NUL
    if "\\" in p0 or ";" in p0 or "//" in p0 or any(ord(c) <= 0x1F or ord(c) == 0x7F or c.isspace() for c in p0):
        return None
    if ENCODED_PATH_BYPASS_RE.search(p0):
        return None

    # Decode up to 2 rounds to block %2e%2e, %252e%252e, %252f, %255c, etc.
    p1, ok1 = _pure_percent_decode_once(p0)
    if not ok1:
        return None
    p2, ok2 = _pure_percent_decode_once(p1) if "%" in p1 else (p1, True)
    if not ok2:
        return None

    for candidate in (p0, p1, p2):
        if "\\" in candidate or ";" in candidate or "//" in candidate or "?" in candidate or "#" in candidate:
            return None
        if any(ord(c) <= 0x1F or ord(c) == 0x7F or c.isspace() for c in candidate):
            return None
        # Strip leading '/' and at most one trailing '/'
        body = candidate[1:] if candidate.startswith("/") else candidate
        if body.endswith("/"):
            body = body[:-1]
        raw_segs = body.split("/") if body else []
        for seg in raw_segs:
            if seg in {"", ".", ".."}:
                return None

    body = p2[1:] if p2.startswith("/") else p2
    if body.endswith("/"):
        body = body[:-1]
    return body.split("/") if body else []


def extract_payment_owner_handle(host: str, path: str) -> str | None:
    """Extract the exact platform account handle from host + strictly normalized full path ONLY (P0-5)."""
    h = host.lower().strip(".")
    segs = _normalize_strict_payment_segments(path)
    if segs is None:
        return None

    def _valid_handle(s: str) -> str | None:
        return s.lower() if PAYMENT_HANDLE_SEG_RE.fullmatch(s) else None

    if h in {"buymeacoffee.com", "www.buymeacoffee.com", "ko-fi.com", "www.ko-fi.com", "opencollective.com", "www.opencollective.com"}:
        if len(segs) != 1:
            return None
        return _valid_handle(segs[0])

    if h == "paypal.me":
        if len(segs) == 1:
            return _valid_handle(segs[0])
        if len(segs) == 2 and PAYPAL_AMOUNT_SEG_RE.fullmatch(segs[1]):
            return _valid_handle(segs[0])
        return None

    if h in {"patreon.com", "www.patreon.com"}:
        if len(segs) == 1 and segs[0].lower() not in {"c", "u", "join", "checkout", "login", "home"}:
            return _valid_handle(segs[0])
        if len(segs) == 2 and segs[0].lower() in {"c", "u"}:
            return _valid_handle(segs[1])
        return None

    if h in {"afdian.com", "www.afdian.com", "afdian.net", "www.afdian.net"}:
        if len(segs) == 2 and segs[0].lower() == "a":
            return _valid_handle(segs[1])
        if len(segs) == 1 and segs[0].startswith("@") and len(segs[0]) > 1:
            return _valid_handle(segs[0][1:])
        return None

    if h == "github.com":
        if len(segs) == 2 and segs[0].lower() == "sponsors":
            return _valid_handle(segs[1])
        return None

    if h == "buy.stripe.com":
        if len(segs) == 1 and segs[0].lower() != "test":
            return _valid_handle(segs[0])
        if len(segs) == 2 and segs[0].lower() == "test":
            return _valid_handle(segs[1])
        return None

    if h.endswith(".gumroad.com"):
        sub = h[: -len(".gumroad.com")]
        if sub and sub != "www":
            if len(segs) == 0 or (len(segs) == 2 and segs[0].lower() == "l"):
                return _valid_handle(sub)
            return None
        return _valid_handle(segs[0]) if len(segs) == 1 else None
    if h == "gumroad.com":
        return _valid_handle(segs[0]) if len(segs) == 1 else None

    if h.endswith(".lemonsqueezy.com"):
        sub = h[: -len(".lemonsqueezy.com")]
        if sub and sub != "www":
            if len(segs) == 0 or (len(segs) >= 1 and segs[0].lower() in {"checkout", "buy"}):
                return _valid_handle(sub)
            return None
        return _valid_handle(segs[0]) if len(segs) == 1 else None
    if h == "lemonsqueezy.com":
        return _valid_handle(segs[0]) if len(segs) == 1 else None

    return None


def _is_sensitive_filename(rel_path: str) -> bool:
    fname = rel_path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if fname in ENV_EXEMPT_NAMES:
        return False
    if fname in SENSITIVE_FILENAME_EXACT or fname.startswith(".env."):
        return True
    ext = "." + fname.rsplit(".", 1)[-1] if "." in fname else ""
    return ext in SENSITIVE_FILENAME_EXTS


def load_private_terms(terms_file: Path | None) -> list[str]:
    """Safely load optional user-local private terms file (one term per line, # comments ignored)."""
    if terms_file is None:
        return []
    p = Path(terms_file)
    lst = os.lstat(p)
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"私有词表必须是普通非符号链接文件：{p}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(p, flags)
    try:
        raw = os.read(fd, 1024 * 1024)
    finally:
        os.close(fd)
    terms: list[str] = []
    seen: set[str] = set()
    for line in raw.decode("utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.lower() not in seen:
            seen.add(s.lower())
            terms.append(s)
    return terms


def _safe_read_text(fpath: Path, max_bytes: int) -> tuple[str | None, str | None, int]:
    try:
        lst = os.lstat(fpath)
    except OSError as exc:
        return None, f"lstat_error:{exc.errno}", 0
    if stat.S_ISLNK(lst.st_mode):
        try:
            tgt = os.readlink(fpath)
        except OSError:
            tgt = "<unreadable>"
        return None, f"symlink:{tgt}", 0
    if not stat.S_ISREG(lst.st_mode):
        return None, "non_regular_file", 0
    if lst.st_size > max_bytes:
        return None, "oversized", int(lst.st_size)
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(fpath, flags)
    except OSError as exc:
        return None, f"open_error:{exc.errno}", 0
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return None, "non_regular_file", 0
        if fst.st_size > max_bytes:
            return None, "oversized", int(fst.st_size)
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            ch = os.read(fd, 65536)
            if not ch:
                break
            total += len(ch)
            if total > max_bytes:
                return None, "oversized", total
            chunks.append(ch)
        return b"".join(chunks).decode("utf-8", errors="replace"), None, total
    finally:
        os.close(fd)


def _scan_line_for_leaks(
    line: str,
    location: str,
    rule_prefix: str,
    private_terms: list[str],
    findings: list[dict[str, Any]],
) -> None:
    """Scan one text line for secrets, local host paths, internal URLs, and private terms (redacted)."""
    for _rid, label, rx in audit_rules.SECRET_PATTERNS:
        m = rx.search(line)
        if m:
            snippet = audit_rules.redact_sensitive_text(audit_rules.extract_snippet(line, m.start(), m.end(), 60), private_terms)
            findings.append(
                {
                    "severity": "P0",
                    "rule_id": f"{rule_prefix}_SECRET",
                    "location": location,
                    "snippet_redacted": snippet,
                    "remediation": f"发现{label}：必须彻底清理并轮换凭据，若已进入历史提交需重写历史后复扫。",
                }
            )
            break

    for _rid, label, rx in audit_rules.LOCAL_PATH_PATTERNS:
        for m in rx.finditer(line):
            if audit_rules.is_placeholder_local_path(m.group(1)):
                continue
            snippet = audit_rules.redact_sensitive_text(audit_rules.extract_snippet(line, m.start(), m.end(), 60), private_terms)
            findings.append(
                {
                    "severity": "P0",
                    "rule_id": f"{rule_prefix}_LOCAL_PATH",
                    "location": location,
                    "snippet_redacted": snippet,
                    "remediation": f"发现{label}：替换为相对路径或占位符，历史提交残留须清理。",
                }
            )
            break

    for _rid, label, rx in audit_rules.INTERNAL_LEAK_PATTERNS:
        m = rx.search(line)
        if m:
            snippet = audit_rules.redact_sensitive_text(audit_rules.extract_snippet(line, m.start(), m.end(), 60), private_terms)
            findings.append(
                {
                    "severity": "P0",
                    "rule_id": f"{rule_prefix}_INTERNAL_LINK",
                    "location": location,
                    "snippet_redacted": snippet,
                    "remediation": f"发现{label}：移除内部多维表或内网地址。",
                }
            )
            break

    for idx, term in enumerate(private_terms, start=1):
        m = re.search(re.escape(term), line, re.IGNORECASE)
        if m:
            raw_snip = audit_rules.extract_snippet(line, m.start(), m.end(), 50)
            masked_snip = audit_rules.redact_sensitive_text(raw_snip, private_terms)
            findings.append(
                {
                    "severity": "P0",
                    "rule_id": f"{rule_prefix}_PRIVATE_TERM",
                    "location": location,
                    "snippet_redacted": masked_snip,
                    "remediation": f"命中外部私有词表条目 ***[PRIVATE_TERM#{idx}]***，发布前必须清零（含历史提交）。",
                }
            )
            break


# ---------------------------------------------------------------------------
# Submode A: git-leak (Fail-Closed + Reachable Blob Object Audit, P0-07)
# ---------------------------------------------------------------------------

def _parse_batch_cat_file(raw_out: bytes) -> list[tuple[str, bytes]]:
    """Parse output of `git cat-file --batch` into (oid, content_bytes) pairs."""
    pos = 0
    n = len(raw_out)
    results: list[tuple[str, bytes]] = []
    while pos < n:
        nl = raw_out.find(b"\n", pos)
        if nl == -1:
            break
        header = raw_out[pos:nl].decode("utf-8", errors="replace").strip()
        pos = nl + 1
        parts = header.split()
        if len(parts) < 2 or parts[1] == "missing":
            continue
        if len(parts) < 3:
            continue
        oid = parts[0]
        try:
            size = int(parts[2])
        except ValueError:
            break
        data = raw_out[pos : pos + size]
        pos += size
        if pos < n and raw_out[pos : pos + 1] == b"\n":
            pos += 1
        results.append((oid, data))
    return results


def _is_raster_image_magic(raw: bytes) -> bool:
    if len(raw) < 4:
        return False
    if raw.startswith(b"\x89PNG\r\n\x1a\n") or raw.startswith(b"\xff\xd8\xff"):
        return True
    if raw.startswith((b"GIF87a", b"GIF89a", b"II*\x00", b"MM\x00*", b"\x00\x00\x01\x00")):
        return True
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return True
    if raw.startswith(b"BM") and len(raw) >= 14:
        return True
    return False


def _git_blob_oid(raw: bytes) -> str:
    return hashlib.sha1(f"blob {len(raw)}\0".encode("ascii") + raw).hexdigest()


def _oid_is_acked(oid: str, sha256_hex: str, ack_set: set[str]) -> bool:
    ol = oid.lower()
    sl = sha256_hex.lower()
    for ack in ack_set:
        if ol == ack or sl == ack or ol.startswith(ack) or sl.startswith(ack):
            return True
    return False


def _scan_image_metadata_bytes(
    raw: bytes,
    location: str,
    private_terms: list[str],
    findings: list[dict[str, Any]],
) -> None:
    """Scan printable ASCII metadata/EXIF/XMP/tEXt strings inside an image blob for leaked secrets/paths/terms."""
    for m in ASCII_RUN_RE.finditer(raw):
        s = m.group(0).decode("ascii", errors="ignore")
        _scan_line_for_leaks(s, location, "GIT_HISTORY_IMAGE", private_terms, findings)


def _safe_read_bytes(fpath: Path, max_bytes: int) -> tuple[bytes | None, str | None, int]:
    try:
        lst = os.lstat(fpath)
    except OSError as exc:
        return None, f"lstat_error:{exc.errno}", 0
    if stat.S_ISLNK(lst.st_mode):
        try:
            tgt = os.readlink(fpath)
        except OSError:
            tgt = "<unreadable>"
        return None, f"symlink:{tgt}", 0
    if not stat.S_ISREG(lst.st_mode):
        return None, "non_regular_file", 0
    if lst.st_size > max_bytes:
        return None, "oversized", int(lst.st_size)
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(fpath, flags)
    except OSError as exc:
        return None, f"open_error:{exc.errno}", 0
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return None, "non_regular_file", 0
        if fst.st_size > max_bytes:
            return None, "oversized", int(fst.st_size)
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            ch = os.read(fd, 65536)
            if not ch:
                break
            total += len(ch)
            if total > max_bytes:
                return None, "oversized", total
            chunks.append(ch)
        return b"".join(chunks), None, total
    finally:
        os.close(fd)


def run_git_leak_gate(
    repo_dir: Path,
    *,
    allow_emails: list[str] | None = None,
    private_terms: list[str] | None = None,
    ack_visual_oids: list[str] | None = None,
    max_blob_kb: int = 1024,
) -> dict[str, Any]:
    """Fail-closed full Git history (--all), reachable blob objects (including images), and working-tree leak audit."""
    t0 = time.monotonic()
    root = repo_dir.resolve()
    env = audit_rules.sanitized_git_env()
    hardened_flags = [
        "-c", "core.quotepath=false",
        "-c", "core.fsmonitor=false",
        "-c", "diff.external=",
        "-c", "diff.noprefix=false",
    ]
    terms = list(private_terms or [])
    allowed_set = {e.strip().lower() for e in (allow_emails or []) if e.strip()}
    ack_set = {a.strip().lower() for a in (ack_visual_oids or []) if len(a.strip()) >= 12}
    max_blob_bytes = max(16, int(max_blob_kb)) * 1024

    findings: list[dict[str, Any]] = []
    skipped_large_items: list[dict[str, Any]] = []
    skipped_binary_items: list[dict[str, Any]] = []
    suspicious_symlinks: list[dict[str, Any]] = []
    manual_visual_audit_queue: list[dict[str, Any]] = []
    unverified_history_images: list[dict[str, Any]] = []
    seen_visual_oids: set[str] = set()
    git_commands: list[dict[str, Any]] = []
    git_failed = False

    def _register_visual_image(oid: str, plbl: str, size_bytes: int, sha256_hex: str, source: str) -> None:
        if oid in seen_visual_oids:
            return
        seen_visual_oids.add(oid)
        acked = _oid_is_acked(oid, sha256_hex, ack_set)
        entry = {
            "oid": oid,
            "oid_short": oid[:12],
            "location": f"blob:{oid[:12]} {plbl}" if source == "git_history" else plbl,
            "path": plbl,
            "source": source,
            "bytes": size_bytes,
            "sha256": sha256_hex,
            "visual_verified": acked,
            "status": "VISUAL_VERIFIED_BY_ACK" if acked else "MANUAL_PIXEL_CHECK_REQUIRED",
        }
        manual_visual_audit_queue.append(entry)
        if not acked:
            unverified_history_images.append(entry)

    def record_git_result(label: str, res: subprocess.CompletedProcess[Any]) -> bool:
        nonlocal git_failed
        ok = res.returncode == 0
        stderr_txt = (
            res.stderr.decode("utf-8", errors="replace").strip()
            if isinstance(res.stderr, bytes)
            else (res.stderr or "").strip()
        )
        git_commands.append(
            {
                "step": label,
                "returncode": res.returncode,
                "status": "ok" if ok else "error",
                "stderr_excerpt": stderr_txt[:200],
            }
        )
        if not ok:
            git_failed = True
            findings.append(
                {
                    "severity": "P0",
                    "rule_id": "GIT_COMMAND_FAILED",
                    "location": f"git:{label}",
                    "snippet_redacted": stderr_txt[:160] or f"returncode={res.returncode}",
                    "remediation": "Git 历史扫描子命令失败，按 fail-closed 原则阻断放行；请修复仓库状态或权限后重新完整扫描。",
                }
            )
        return ok

    chk = subprocess.run(["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"], capture_output=True, text=True, env=env)
    if chk.returncode != 0 or chk.stdout.strip() != "true":
        raise ValueError(f"目录不是有效的 Git 仓库：{root.name}")

    # 1. Full commit metadata email audit (--all)
    res_meta = subprocess.run(
        ["git", "-C", str(root), *hardened_flags, "log", "--all", "--format=%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%s"],
        capture_output=True,
        text=True,
        errors="replace",
        env=env,
    )
    commits_scanned = 0
    seen_email_alerts: set[tuple[str, str]] = set()
    if record_git_result("log_meta", res_meta):
        for row in res_meta.stdout.splitlines():
            parts = row.split("\x1f")
            if len(parts) < 6:
                continue
            commits_scanned += 1
            sha, _an, ae, _cn, ce, _subj = parts[0][:12], parts[1], parts[2].strip(), parts[3], parts[4].strip(), parts[5]
            for role_lbl, email in (("author", ae), ("committer", ce)):
                low = email.lower()
                if not low:
                    continue
                if any(low.endswith(suf) for suf in LAN_EMAIL_SUFFIXES):
                    key = ("LOCAL_EMAIL", low)
                    if key not in seen_email_alerts:
                        seen_email_alerts.add(key)
                        findings.append(
                            {
                                "severity": "P0",
                                "rule_id": "GIT_HISTORY_LOCAL_EMAIL",
                                "location": f"commit:{sha} ({role_lbl})",
                                "snippet_redacted": f"{low.split('@')[0][:2]}***@{low.split('@')[-1]}",
                                "remediation": "历史提交包含局域网/本机邮箱后缀（如 .local），推公开仓前需用公开邮箱或 GitHub noreply 邮箱重写历史。",
                            }
                        )
                elif not EMAIL_FORMAT_RE.fullmatch(low):
                    key = ("INVALID_EMAIL", low)
                    if key not in seen_email_alerts:
                        seen_email_alerts.add(key)
                        findings.append(
                            {
                                "severity": "P1",
                                "rule_id": "GIT_HISTORY_INVALID_EMAIL",
                                "location": f"commit:{sha} ({role_lbl})",
                                "snippet_redacted": low[:32],
                                "remediation": "提交邮箱格式异常，建议统一为规范公开邮箱。",
                            }
                        )
                elif not low.endswith("@users.noreply.github.com") and low not in allowed_set:
                    key = ("UNALLOWLISTED_EMAIL", low)
                    if key not in seen_email_alerts:
                        seen_email_alerts.add(key)
                        dom = low.split("@", 1)[1]
                        findings.append(
                            {
                                "severity": "P1",
                                "rule_id": "GIT_HISTORY_UNALLOWLISTED_EMAIL",
                                "location": f"commit:{sha} ({role_lbl})",
                                "snippet_redacted": f"{low.split('@')[0][:2]}***@{dom}",
                                "remediation": "提交历史含非白名单个人邮箱；若确认可公开请通过 --allow-email 声明，否则改用 noreply 邮箱重写历史。",
                            }
                        )

    # 2. Full history sensitive filename resurrection tracking (--all --name-status)
    res_names = subprocess.run(
        ["git", "-C", str(root), *hardened_flags, "log", "--all", "--name-status", "--format=COMMIT %H"],
        capture_output=True,
        text=True,
        errors="replace",
        env=env,
    )
    if record_git_result("log_name_status", res_names):
        cur_sha = ""
        seen_hist_files: set[tuple[str, str]] = set()
        for line in res_names.stdout.splitlines():
            if line.startswith("COMMIT "):
                cur_sha = line.split()[1][:12]
                continue
            if not line.strip() or "\t" not in line:
                continue
            cols = line.split("\t")
            status_code = cols[0]
            paths = cols[1:]
            if status_code.startswith("D"):
                continue
            for p_item in paths:
                if _is_sensitive_filename(p_item):
                    key = (cur_sha, p_item)
                    if key not in seen_hist_files:
                        seen_hist_files.add(key)
                        findings.append(
                            {
                                "severity": "P0",
                                "rule_id": "GIT_HISTORY_SENSITIVE_FILE",
                                "location": f"commit:{cur_sha} {p_item}",
                                "snippet_redacted": f"[{status_code}] {p_item}",
                                "remediation": "历史提交曾纳入敏感文件（即使后续已删除仍留存于 Git 历史），推公开仓前必须从全量历史彻底清除。",
                            }
                        )

    # 3. Reachable object-level blob audit (covers merge trees, orphan branches, deleted/binary blobs)
    blobs_total = 0
    blobs_scanned = 0
    blobs_binary_images = 0
    res_objs = subprocess.run(
        ["git", "-C", str(root), *hardened_flags, "rev-list", "--all", "--objects"],
        capture_output=True,
        text=True,
        errors="replace",
        env=env,
    )
    if record_git_result("rev_list_objects", res_objs):
        oid_path: dict[str, str] = {}
        for ln in res_objs.stdout.splitlines():
            if not ln.strip():
                continue
            parts = ln.split(" ", 1)
            oid = parts[0].strip()
            path_lbl = parts[1].strip() if len(parts) > 1 else ""
            if oid and oid not in oid_path:
                oid_path[oid] = path_lbl
            if path_lbl and _is_sensitive_filename(path_lbl):
                findings.append(
                    {
                        "severity": "P0",
                        "rule_id": "GIT_HISTORY_SENSITIVE_FILE",
                        "location": f"blob:{oid[:12]} {path_lbl}",
                        "snippet_redacted": path_lbl,
                        "remediation": "可达 Git 对象中包含敏感文件，推公开仓前必须从全量历史彻底清除。",
                    }
                )

        if oid_path:
            batch_in = ("\n".join(oid_path.keys()) + "\n").encode("utf-8")
            res_chk = subprocess.run(
                ["git", "-C", str(root), *hardened_flags, "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"],
                input=batch_in,
                capture_output=True,
                env=env,
            )
            if record_git_result("cat_file_batch_check", res_chk):
                small_blob_oids: list[str] = []
                for ln in res_chk.stdout.decode("utf-8", errors="replace").splitlines():
                    cols = ln.split()
                    if len(cols) < 3 or cols[1] != "blob":
                        continue
                    oid = cols[0]
                    try:
                        bsize = int(cols[2])
                    except ValueError:
                        continue
                    blobs_total += 1
                    plbl = oid_path.get(oid, oid[:12])
                    ext = Path(plbl).suffix.lower() if plbl else ""
                    if bsize > max_blob_bytes:
                        skipped_large_items.append(
                            {"location": f"blob:{oid[:12]} {plbl}", "bytes": bsize, "reason": f"历史 blob 超过 {max_blob_kb}KB 上限"}
                        )
                        if ext in IMAGE_EXTS:
                            blobs_binary_images += 1
                            _register_visual_image(oid, plbl, bsize, "", "git_history")
                        continue
                    if ext in FONT_EXTS:
                        skipped_binary_items.append(
                            {"location": f"blob:{oid[:12]} {plbl}", "bytes": bsize, "reason": "历史字体二进制对象未展开像素/字形检查"}
                        )
                        continue
                    small_blob_oids.append(oid)

                if small_blob_oids:
                    res_blobs = subprocess.run(
                        ["git", "-C", str(root), *hardened_flags, "cat-file", "--batch"],
                        input=("\n".join(small_blob_oids) + "\n").encode("utf-8"),
                        capture_output=True,
                        env=env,
                    )
                    if record_git_result("cat_file_batch", res_blobs):
                        for oid, raw_blob in _parse_batch_cat_file(res_blobs.stdout):
                            plbl = oid_path.get(oid, oid[:12])
                            ext = Path(plbl).suffix.lower() if plbl else ""
                            blobs_scanned += 1
                            is_img_blob = ext in HISTORY_RASTER_IMAGE_EXTS or _is_raster_image_magic(raw_blob)
                            if is_img_blob:
                                blobs_binary_images += 1
                                sha256_hex = hashlib.sha256(raw_blob).hexdigest()
                                _scan_image_metadata_bytes(raw_blob, f"blob:{oid[:12]} {plbl}", terms, findings)
                                _register_visual_image(oid, plbl, len(raw_blob), sha256_hex, "git_history")
                            elif ext == ".svg":
                                blobs_binary_images += 1
                                sha256_hex = hashlib.sha256(raw_blob).hexdigest()
                                txt = raw_blob.decode("utf-8", errors="replace")
                                for lno, line in enumerate(txt.splitlines(), 1):
                                    _scan_line_for_leaks(line, f"blob:{oid[:12]} {plbl}:{lno}", "GIT_HISTORY", terms, findings)
                                for hit in audit_rules.audit_svg_content(txt, f"blob:{oid[:12]} {plbl}"):
                                    findings.append(
                                        {
                                            "severity": "P0",
                                            "rule_id": "GIT_HISTORY_SVG_ACTIVE_OR_EXTERNAL",
                                            "location": hit["location"],
                                            "snippet_redacted": audit_rules.redact_sensitive_text(hit["evidence"][:160], terms),
                                            "remediation": hit["suggestion"],
                                        }
                                    )
                                _register_visual_image(oid, plbl, len(raw_blob), sha256_hex, "git_history")
                            elif b"\x00" in raw_blob[:8192]:
                                # Non-image binary blob: scan printable ASCII runs and record in blind_spots
                                skipped_binary_items.append({"location": f"blob:{oid[:12]} {plbl}", "bytes": len(raw_blob), "reason": "非图片二进制历史对象（仅扫描可打印 ASCII 字符串）"})
                                for m in ASCII_RUN_RE.finditer(raw_blob):
                                    s = m.group(0).decode("ascii", errors="ignore")
                                    _scan_line_for_leaks(s, f"blob:{oid[:12]} {plbl}", "GIT_HISTORY", terms, findings)
                            else:
                                txt = raw_blob.decode("utf-8", errors="replace")
                                for lno, line in enumerate(txt.splitlines(), 1):
                                    _scan_line_for_leaks(line, f"blob:{oid[:12]} {plbl}:{lno}", "GIT_HISTORY", terms, findings)

    # 4. Full history patch scan (--all -p --unified=0) for commit-level attribution
    res_patch = subprocess.run(
        [
            "git", "-C", str(root), *hardened_flags,
            "log", "--all", "-p", "--unified=0", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/",
        ],
        capture_output=True,
        text=True,
        errors="replace",
        env=env,
    )
    if record_git_result("log_patches", res_patch):
        cur_sha = ""
        cur_file = ""
        in_hunk = False
        new_lno = 0
        hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
        file_patch_bytes = 0
        skipping_cur_file = False

        for line in res_patch.stdout.splitlines():
            if line.startswith("commit "):
                cur_sha = line.split()[1][:12]
                cur_file = ""
                in_hunk = False
                skipping_cur_file = False
                file_patch_bytes = 0
            elif line.startswith("diff --git "):
                cur_file = ""
                in_hunk = False
                skipping_cur_file = False
                file_patch_bytes = 0
            elif not in_hunk and line.startswith("+++ "):
                raw_p = line[4:].strip().strip('"')
                if raw_p == "/dev/null":
                    cur_file = ""
                elif raw_p.startswith("b/"):
                    cur_file = raw_p[2:]
                else:
                    cur_file = raw_p
            elif line.startswith("@@ "):
                hm = hunk_re.match(line)
                if hm:
                    new_lno = int(hm.group(1))
                    in_hunk = True
            elif in_hunk and line.startswith("+"):
                added = line[1:]
                file_patch_bytes += len(added.encode("utf-8", errors="ignore"))
                if file_patch_bytes > max_blob_bytes:
                    if not skipping_cur_file:
                        skipping_cur_file = True
                        skipped_large_items.append(
                            {"location": f"commit:{cur_sha} {cur_file}", "reason": f"历史补丁体积超过 {max_blob_kb}KB 上限"}
                        )
                    new_lno += 1
                    continue
                if cur_file:
                    _scan_line_for_leaks(added, f"commit:{cur_sha} {cur_file}:{new_lno}", "GIT_HISTORY", terms, findings)
                new_lno += 1
            elif in_hunk and line.startswith(" "):
                new_lno += 1

    # 5. Current working-tree scan
    workspace_files_scanned = 0
    for dirpath, dirnames, filenames in os.walk(root):
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in SKIP_DIRS:
                continue
            dp = Path(dirpath) / d
            if dp.is_symlink():
                suspicious_symlinks.append({"path": dp.relative_to(root).as_posix(), "kind": "dir"})
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if fname == ".git":
                continue
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(root).as_posix()
            try:
                lst = os.lstat(fpath)
            except OSError:
                continue
            if stat.S_ISLNK(lst.st_mode):
                suspicious_symlinks.append({"path": rel, "kind": "file"})
                continue
            if not stat.S_ISREG(lst.st_mode):
                continue
            if _is_sensitive_filename(rel):
                findings.append(
                    {
                        "severity": "P0",
                        "rule_id": "WORKSPACE_SENSITIVE_FILE",
                        "location": rel,
                        "snippet_redacted": rel,
                        "remediation": "当前工作区包含高危敏感文件，推公开仓前必须删除并确认 .gitignore 生效。",
                    }
                )
            ext = fpath.suffix.lower()
            if ext in HISTORY_RASTER_IMAGE_EXTS:
                raw_img, img_skip, img_size = _safe_read_bytes(fpath, max_blob_bytes)
                if raw_img is None:
                    if img_skip == "oversized":
                        skipped_large_items.append({"location": rel, "bytes": img_size, "reason": f"工作区图片超过 {max_blob_kb}KB 上限"})
                    continue
                img_oid = _git_blob_oid(raw_img)
                img_sha256 = hashlib.sha256(raw_img).hexdigest()
                _scan_image_metadata_bytes(raw_img, rel, terms, findings)
                _register_visual_image(img_oid, rel, len(raw_img), img_sha256, "workspace")
                continue
            if ext not in TEXT_SCAN_EXTS and fname not in {"LICENSE", "Dockerfile", "Makefile"}:
                continue
            text, skip_reason, fsize = _safe_read_text(fpath, max_blob_bytes)
            if text is None:
                if skip_reason == "oversized":
                    skipped_large_items.append({"location": rel, "bytes": fsize, "reason": f"超过 {max_blob_kb}KB 上限"})
                continue
            workspace_files_scanned += 1
            for lno, ln in enumerate(text.splitlines(), 1):
                _scan_line_for_leaks(ln, f"{rel}:{lno}", "WORKSPACE", terms, findings)
            if ext == ".svg":
                raw_svg = text.encode("utf-8")
                _register_visual_image(_git_blob_oid(raw_svg), rel, len(raw_svg), hashlib.sha256(raw_svg).hexdigest(), "workspace")
                for hit in audit_rules.audit_svg_content(text, rel):
                    findings.append(
                        {
                            "severity": "P0",
                            "rule_id": "WORKSPACE_SVG_ACTIVE_OR_EXTERNAL",
                            "location": hit["location"],
                            "snippet_redacted": audit_rules.redact_sensitive_text(hit["evidence"][:160], terms),
                            "remediation": hit["suggestion"],
                        }
                    )

    deduped: list[dict[str, Any]] = []
    seen_f: set[tuple[str, str, str, str]] = set()
    for f in findings:
        key = (f["severity"], f["rule_id"], f["location"], f["snippet_redacted"])
        if key not in seen_f:
            seen_f.add(key)
            deduped.append(f)

    counts = {
        "P0": sum(1 for f in deduped if f["severity"] == "P0"),
        "P1": sum(1 for f in deduped if f["severity"] == "P1"),
        "P2": sum(1 for f in deduped if f["severity"] == "P2"),
    }

    if git_failed:
        verdict = "INCOMPLETE_OR_ERROR"
    elif counts["P0"] > 0:
        verdict = "BLOCK_RELEASE_P0"
    elif skipped_large_items or suspicious_symlinks or skipped_binary_items:
        verdict = "INCOMPLETE_SCAN"
    elif unverified_history_images:
        verdict = "NEEDS_VISUAL_AUDIT"
    else:
        verdict = "PASS_LOCAL_GATE"

    return {
        "schema_version": SCHEMA_VERSION,
        "mode": "git-leak",
        "target": root.name or ".",
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "stage_label": "LOCAL_PREFLIGHT_PENDING_RELEASE",
        "verdict": verdict,
        "stats": {
            "commits_scanned": commits_scanned,
            "blobs_total": blobs_total,
            "blobs_scanned": blobs_scanned,
            "blobs_binary_images": blobs_binary_images,
            "workspace_files_scanned": workspace_files_scanned,
            "git_commands": git_commands,
        },
        "counts": counts,
        "blind_spots": {
            "skipped_large_items": skipped_large_items,
            "skipped_binary_items": skipped_binary_items,
            "suspicious_symlinks": suspicious_symlinks,
            "manual_visual_audit_queue": manual_visual_audit_queue,
            "unverified_history_images": unverified_history_images,
        },
        "findings": deduped,
        "outbound_link_summary": {
            "self_domain": 0,
            "non_commercial_reference": 0,
            "tracked_affiliate_link": 0,
            "naked_commercial_link": 0,
            "high_risk_commercial_link": 0,
        },
    }


# ---------------------------------------------------------------------------
# Submode B: site-publish (P0-08 + P0-05 SVG + P1-05)
# ---------------------------------------------------------------------------

def _is_payment_or_tip_url(host: str, path: str) -> bool:
    h = host.lower().strip(".")
    if h in PAYMENT_OR_TIP_DOMAINS or any(h.endswith("." + d) for d in PAYMENT_OR_TIP_DOMAINS):
        return True
    p_dec, ok = _pure_percent_decode_once(path)
    p_check = (p_dec if ok else path).lower()
    if h.endswith("paypal.com") and "donate" in p_check:
        return True
    if h == "github.com" and ("/sponsors" in p_check or "sponsors" in p_check.split("/")):
        return True
    return False


def _is_reference_or_docs_host(host: str) -> bool:
    h = host.lower().strip(".")
    if h in NON_COMMERCIAL_REF_DOMAINS or any(h.endswith("." + d) for d in NON_COMMERCIAL_REF_DOMAINS):
        return True
    if h.endswith((".gov", ".edu")) or ".gov." in h or ".edu." in h or ".ac." in h:
        return True
    if h.startswith(("docs.", "developer.", "wiki.", "spec.")):
        return True
    return False


def _classify_outbound_url(url: str, site_domains: set[str]) -> str:
    scheme, host, path, query, _frag = parse_http_url(url)
    if not scheme or not host:
        return "non_commercial_reference"

    if host in site_domains or any(host.endswith("." + sd) for sd in site_domains) or host in {"localhost", "127.0.0.1", "[::1]"}:
        return "self_domain"

    # Payment/tip check MUST come before reference check (e.g., github.com/sponsors vs github.com)
    if _is_payment_or_tip_url(host, path):
        return "high_risk_commercial_link"

    if _is_reference_or_docs_host(host):
        return "non_commercial_reference"

    if AFFILIATE_PARAM_RE.search(query) or host in AFFILIATE_REDIRECT_DOMAINS or any(
        host.endswith("." + d) for d in AFFILIATE_REDIRECT_DOMAINS
    ):
        return "tracked_affiliate_link"

    if (
        host in HIGH_RISK_COMMERCIAL_DOMAINS
        or any(host.endswith("." + d) for d in HIGH_RISK_COMMERCIAL_DOMAINS)
        or any(tok in host for tok in HIGH_RISK_DOMAIN_TOKENS)
    ):
        return "high_risk_commercial_link"

    return "naked_commercial_link"


def run_site_publish_gate(
    source_dir: Path,
    *,
    dist_dir: Path | None = None,
    site_domains: list[str] | None = None,
    verified_owner_handles: list[str] | None = None,
    verified_qr_paths: list[str] | None = None,
    private_terms: list[str] | None = None,
    max_file_kb: int = 2048,
) -> dict[str, Any]:
    """Audit standalone site source + optional dist output for naked commercial links, tip attribution, SVG, and images."""
    t0 = time.monotonic()
    src_root = source_dir.resolve()
    dist_root = dist_dir.resolve() if dist_dir else None
    own_domains = {d.strip().lower().lstrip(".") for d in (site_domains or []) if d.strip()}
    verified_handles = {h.strip().lower().lstrip("@") for h in (verified_owner_handles or []) if h.strip()}
    verified_qr_set = {p.strip().replace("\\", "/").lstrip("./") for p in (verified_qr_paths or []) if p.strip()}
    terms = list(private_terms or [])
    max_bytes = max(1, int(max_file_kb)) * 1024

    findings: list[dict[str, Any]] = []
    skipped_large_items: list[dict[str, Any]] = []
    suspicious_symlinks: list[dict[str, Any]] = []
    visual_queue: list[dict[str, Any]] = []
    link_summary = {
        "self_domain": 0,
        "non_commercial_reference": 0,
        "tracked_affiliate_link": 0,
        "naked_commercial_link": 0,
        "high_risk_commercial_link": 0,
    }
    seen_images: set[str] = set()

    def scan_tree(root_p: Path, is_dist: bool) -> None:
        prefix = "dist:" if is_dist else ""
        for dirpath, dirnames, filenames in os.walk(root_p):
            kept: list[str] = []
            for d in sorted(dirnames):
                if d in SKIP_DIRS:
                    continue
                dp = Path(dirpath) / d
                if not is_dist and dist_root is not None and dp.resolve() == dist_root:
                    continue
                if dp.is_symlink():
                    suspicious_symlinks.append({"path": prefix + dp.relative_to(root_p).as_posix(), "kind": "dir"})
                    continue
                kept.append(d)
            dirnames[:] = kept

            for fname in sorted(filenames):
                if fname == ".git":
                    continue
                fpath = Path(dirpath) / fname
                rel_raw = fpath.relative_to(root_p).as_posix()
                rel = prefix + rel_raw
                try:
                    lst = os.lstat(fpath)
                except OSError:
                    continue
                if stat.S_ISLNK(lst.st_mode):
                    suspicious_symlinks.append({"path": rel, "kind": "file"})
                    continue
                if not stat.S_ISREG(lst.st_mode):
                    continue

                ext = fpath.suffix.lower()
                if ext in IMAGE_EXTS:
                    if rel not in seen_images:
                        seen_images.add(rel)
                        visual_queue.append(
                            {
                                "path": rel,
                                "format": ext.lstrip("."),
                                "bytes": int(lst.st_size),
                                "over_2mb": int(lst.st_size) > 2 * 1024 * 1024,
                                "status": "MANUAL_PIXEL_CHECK_REQUIRED",
                            }
                        )
                    if PAYMENT_QR_FILENAME_RE.search(fname):
                        # Never trust filename substring against owner handles; require exact --verified-qr-path!
                        if rel_raw not in verified_qr_set and rel not in verified_qr_set:
                            findings.append(
                                {
                                    "severity": "P0",
                                    "rule_id": "UNVERIFIED_PAYMENT_OR_TIP_LINK",
                                    "location": rel,
                                    "snippet_redacted": f"image:{fname}",
                                    "remediation": "检测到疑似收款/打赏二维码图片：禁止仅凭文件名放行，必须解码核实二维码实际载荷并经 --verified-qr-path 显式登记或移除。",
                                }
                            )
                    # Only pure raster images stop here; .svg MUST fall through to XML/text security & link scanning!
                    if ext != ".svg":
                        continue

                if ext not in TEXT_SCAN_EXTS:
                    continue
                text, skip_reason, fsize = _safe_read_text(fpath, max_bytes)
                if text is None:
                    if skip_reason == "oversized":
                        skipped_large_items.append({"location": rel, "bytes": fsize, "reason": f"超过 {max_file_kb}KB 上限"})
                    continue

                # P0-02: Strict allowlist SVG security check (scripts, events, protocol-relative //, CSS url/@import, data:)
                if ext == ".svg":
                    for hit in audit_rules.audit_svg_content(text, rel):
                        findings.append(
                            {
                                "severity": "P0",
                                "rule_id": "SVG_ACTIVE_OR_EXTERNAL_CONTENT",
                                "location": hit["location"],
                                "snippet_redacted": audit_rules.redact_sensitive_text(hit["evidence"][:160], terms),
                                "remediation": hit["suggestion"],
                            }
                        )

                for lno, line in enumerate(text.splitlines(), 1):
                    loc = f"{rel}:{lno}"
                    _scan_line_for_leaks(line, loc, "DIST" if is_dist else "SITE", terms, findings)

                    if not is_dist:
                        for rx in FALLBACK_ANTI_PATTERNS:
                            for fm in rx.finditer(line):
                                fb_url = fm.group(1)
                                cat = _classify_outbound_url(fb_url, own_domains)
                                if cat in {"naked_commercial_link", "high_risk_commercial_link"}:
                                    findings.append(
                                        {
                                            "severity": "P0",
                                            "rule_id": "NAKED_COMMERCIAL_FALLBACK",
                                            "location": loc,
                                            "snippet_redacted": audit_rules.redact_sensitive_text(
                                                audit_rules.extract_snippet(line, fm.start(), fm.end(), 70), terms
                                            ),
                                            "remediation": "缺少本人真实返佣追踪参数时必须整块条件隐藏（如 if (!affUrl) return null），禁止降级回退为裸商业官网链接。",
                                        }
                                    )

                    for um in HTTP_URL_RE.finditer(line):
                        raw_u = um.group(0).rstrip(".,;:!?)\"'`")
                        _sc, host, path, _q, _frag = parse_http_url(raw_u)
                        if not host:
                            continue
                        cat = _classify_outbound_url(raw_u, own_domains)
                        link_summary[cat] += 1

                        if _is_payment_or_tip_url(host, path):
                            # P0-08: Exact platform account-path match ONLY (never match query or fragment!)
                            owner_handle = extract_payment_owner_handle(host, path)
                            if not owner_handle or owner_handle not in verified_handles:
                                findings.append(
                                    {
                                        "severity": "P0",
                                        "rule_id": "UNVERIFIED_PAYMENT_OR_TIP_LINK",
                                        "location": loc,
                                        "snippet_redacted": raw_u[:180],
                                        "remediation": f"收款/打赏链接账户路径（{owner_handle or '未解析'}）未精确命中 --verified-owner-handle 白名单（已屏蔽 query/fragment 伪造），部署前必须核实或移除。",
                                    }
                                )
                        elif cat == "high_risk_commercial_link":
                            findings.append(
                                {
                                    "severity": "P0",
                                    "rule_id": "DIST_NAKED_HIGH_RISK_COMMERCIAL_LINK" if is_dist else "SITE_NAKED_COMMERCIAL_LINK",
                                    "location": loc,
                                    "snippet_redacted": raw_u[:180],
                                    "remediation": "高风险商业类目（VPN/eSIM/订票/云主机等）禁止放裸官网链接：无有效追踪参数时必须整块隐藏。",
                                }
                            )
                        elif cat == "naked_commercial_link":
                            findings.append(
                                {
                                    "severity": "P1",
                                    "rule_id": "DIST_NAKED_COMMERCIAL_LINK" if is_dist else "SITE_NAKED_COMMERCIAL_LINK",
                                    "location": loc,
                                    "snippet_redacted": raw_u[:180],
                                    "remediation": "检测到无追踪参数的商业外链：若属导购/推广位请补齐本人追踪参数或隐藏；若属纯非商业资料请确认必要性。",
                                }
                            )

    scan_tree(src_root, is_dist=False)
    if dist_root is not None:
        if not dist_root.is_dir():
            raise ValueError(f"--dist 目录不存在：{dist_root}")
        scan_tree(dist_root, is_dist=True)

    deduped: list[dict[str, Any]] = []
    seen_f: set[tuple[str, str, str, str]] = set()
    for f in findings:
        key = (f["severity"], f["rule_id"], f["location"], f["snippet_redacted"])
        if key not in seen_f:
            seen_f.add(key)
            deduped.append(f)

    counts = {
        "P0": sum(1 for f in deduped if f["severity"] == "P0"),
        "P1": sum(1 for f in deduped if f["severity"] == "P1"),
        "P2": sum(1 for f in deduped if f["severity"] == "P2"),
    }

    if counts["P0"] > 0:
        verdict = "BLOCK_RELEASE_P0"
    elif skipped_large_items or suspicious_symlinks:
        verdict = "INCOMPLETE_SCAN"
    else:
        verdict = "PASS_LOCAL_GATE"

    return {
        "schema_version": SCHEMA_VERSION,
        "mode": "site-publish",
        "target": src_root.name or ".",
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "stage_label": "LOCAL_PREFLIGHT_PENDING_RELEASE",
        "verdict": verdict,
        "counts": counts,
        "blind_spots": {
            "skipped_large_items": skipped_large_items,
            "suspicious_symlinks": suspicious_symlinks,
            "manual_visual_audit_queue": visual_queue,
        },
        "findings": deduped,
        "outbound_link_summary": link_summary,
    }


def _print_summary(report: dict[str, Any]) -> None:
    c = report["counts"]
    verdict_zh = {
        "PASS_LOCAL_GATE": "本地机检通过（状态：本地已审待发，仍需异模型盲审与真人确认）",
        "BLOCK_RELEASE_P0": "存在 P0 阻塞项（不予放行，必须清零后复检）",
        "INCOMPLETE_SCAN": "存在超大跳过文件/二进制盲区或符号链接（扫描不完整，不可按通过放行）",
        "NEEDS_VISUAL_AUDIT": "存在未完成像素目检确认的历史或工作区图片对象（必须逐张目检后通过 --ack-visual-oid <OID> 显式确认）",
        "INCOMPLETE_OR_ERROR": "Git 子命令执行失败（按 fail-closed 阻断放行）",
    }.get(report["verdict"], report["verdict"])
    print(
        f"[release_gate:{report['mode']}] 目标={report['target']} | 状态={report['stage_label']} | "
        f"耗时={report['elapsed_seconds']}s"
    )
    print(f"  判定：{report['verdict']} — {verdict_zh}")
    print(f"  分级计数：P0={c['P0']} | P1={c['P1']} | P2={c['P2']}")
    if report["mode"] == "git-leak":
        st = report.get("stats", {})
        unv = report["blind_spots"].get("unverified_history_images", [])
        vq = report["blind_spots"].get("manual_visual_audit_queue", [])
        print(
            f"  扫描范围：历史提交={st.get('commits_scanned', 0)} | 可达 blob={st.get('blobs_scanned', 0)}/{st.get('blobs_total', 0)} "
            f"(图片={st.get('blobs_binary_images', 0)}) | 当前工作区文本文件={st.get('workspace_files_scanned', 0)}"
        )
        if vq:
            print(f"  图片视觉目检队列：总计={len(vq)} 张 | 待目检确认={len(unv)} 张")
            for item in unv[:10]:
                print(f"    - [待目检] oid={item['oid']} ({item['bytes']}B) @ {item['path']} -> 复核像素后传入 --ack-visual-oid {item['oid_short']}")
    else:
        ls = report["outbound_link_summary"]
        print(
            f"  外链分级：本站={ls['self_domain']} | 非商业/文档={ls['non_commercial_reference']} | "
            f"已追踪联盟={ls['tracked_affiliate_link']} | 裸商业外链={ls['naked_commercial_link']} | "
            f"高风险商业={ls['high_risk_commercial_link']}"
        )
        print(f"  待目检公开图片队列：{len(report['blind_spots']['manual_visual_audit_queue'])} 张（须逐张打开核验真实像素）")
    print(
        f"  盲区统计：超大跳过={len(report['blind_spots']['skipped_large_items'])} | "
        f"可疑符号链接={len(report['blind_spots']['suspicious_symlinks'])}"
    )
    if report["findings"]:
        print(f"  发现明细（展示前 20 条，共 {len(report['findings'])} 条）：")
        for f in report["findings"][:20]:
            print(f"    - [{f['severity']}] {f['rule_id']} @ {f['location']} -> {f['snippet_redacted'][:100]}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="对外发布安全总闸：Git 全量历史泄露扫描（git-leak）与独立站零裸商业外链门禁（site-publish）。"
    )
    sub = parser.add_subparsers(dest="mode", required=True, help="子模式")

    p_git = sub.add_parser("git-leak", help="推公开 GitHub 仓库前全量历史与工作区泄露扫描")
    p_git.add_argument("repo_dir", help="待审 Git 仓库路径")
    p_git.add_argument("--allow-email", action="append", default=[], help="可重复：允许出现在历史中的公开邮箱")
    p_git.add_argument("--ack-visual-oid", action="append", default=[], help="可重复：已完成真人像素目检的历史/工作区图片 Git blob OID（至少 12 位）或 SHA-256")
    p_git.add_argument("--private-terms-file", help="可选：本地私有词表文件路径（每行一词，命中强制打码）")
    p_git.add_argument("--max-blob-kb", type=int, default=1024, help="单补丁/对象扫描上限（KB，默认 1024）")
    p_git.add_argument("--json", help="可选：安全写入结构化 JSON 报告路径（限定在当前目录或 --output-root 内，默认禁止覆盖）")
    p_git.add_argument("--output-root", help="可选：显式指定允许写入报告的安全根目录（默认为当前工作目录）")
    p_git.add_argument("--force", action="store_true", help="显式允许覆盖输出根目录内已存在的普通报告文件")
    p_git.add_argument("--fail-on-p0", action="store_true", help="命中 P0 阻塞项、未完成图片视觉目检或扫描不完整/失败时以退出码 1 返回")

    p_site = sub.add_parser("site-publish", help="独立站 / 对外内容部署前零裸商业外链、收款归属与图片目检门禁")
    p_site.add_argument("source_dir", help="待审站点源码或内容目录")
    p_site.add_argument("--dist", help="可选：同步核验构建产物目录（如 dist/out/public）")
    p_site.add_argument("--site-domain", action="append", default=[], help="可重复：声明本站自有域名")
    p_site.add_argument("--verified-owner-handle", action="append", default=[], help="可重复：本人已核实归属的收款/打赏平台精确账户名（严格路径规范化匹配，拒绝点段/编码分隔符/query/fragment 伪造）")
    p_site.add_argument("--verified-qr-path", action="append", default=[], help="可重复：已由本人解码核实收款载荷的二维码图片相对路径")
    p_site.add_argument("--private-terms-file", help="可选：本地私有词表文件路径（每行一词，命中强制打码）")
    p_site.add_argument("--max-file-kb", type=int, default=2048, help="单文件文本扫描上限（KB，默认 2048；超限会降级为 INCOMPLETE_SCAN）")
    p_site.add_argument("--json", help="可选：安全写入结构化 JSON 报告路径（限定在当前目录或 --output-root 内，默认禁止覆盖）")
    p_site.add_argument("--output-root", help="可选：显式指定允许写入报告的安全根目录（默认为当前工作目录）")
    p_site.add_argument("--force", action="store_true", help="显式允许覆盖输出根目录内已存在的普通报告文件")
    p_site.add_argument("--fail-on-p0", action="store_true", help="命中 P0 阻塞项或扫描不完整时以退出码 1 返回")

    args = parser.parse_args()

    try:
        private_terms = load_private_terms(Path(args.private_terms_file)) if args.private_terms_file else []
    except Exception as exc:
        print(f"错误：读取 --private-terms-file 失败：{exc}", file=sys.stderr)
        return 2

    try:
        if args.mode == "git-leak":
            target_p = Path(args.repo_dir)
            if not target_p.is_dir():
                print(f"错误：未找到仓库目录：{target_p}", file=sys.stderr)
                return 2
            report = run_git_leak_gate(
                target_p,
                allow_emails=args.allow_email,
                private_terms=private_terms,
                ack_visual_oids=args.ack_visual_oid,
                max_blob_kb=args.max_blob_kb,
            )
            forbidden = [target_p]
        else:
            target_p = Path(args.source_dir)
            if not target_p.is_dir():
                print(f"错误：未找到站点目录：{target_p}", file=sys.stderr)
                return 2
            dist_p = Path(args.dist) if args.dist else None
            report = run_site_publish_gate(
                target_p,
                dist_dir=dist_p,
                site_domains=args.site_domain,
                verified_owner_handles=args.verified_owner_handle,
                verified_qr_paths=args.verified_qr_path,
                private_terms=private_terms,
                max_file_kb=args.max_file_kb,
            )
            forbidden = [p for p in (target_p, dist_p) if p is not None]
    except ValueError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2

    if args.json:
        try:
            saved = audit_rules.safe_write_json(
                Path(args.json),
                report,
                forbidden_roots=forbidden,
                allowed_root=Path(args.output_root) if args.output_root else None,
                overwrite=args.force,
            )
            print(f"[release_gate] JSON 报告已安全写入：{saved}")
        except ValueError as exc:
            print(f"错误：{exc}", file=sys.stderr)
            return 2

    _print_summary(report)
    if args.fail_on_p0 and report["verdict"] != "PASS_LOCAL_GATE":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
