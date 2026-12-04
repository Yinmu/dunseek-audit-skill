#!/usr/bin/env python3
"""SkillHub v2026-12-02.2 full 37-rule deterministic preflight auditor & selfReview JSON engine.

Supports directory and pure in-memory ZIP inputs (zero disk extraction), full AST import-alias
and multi-argument taint capability profiling, dual SVG XML/text + visual auditing, 5-ecosystem
K5 dependency-pinning checks, fail-closed blind-review verdict recomputation, and bounded
selfReview JSON generation with overflow preservation.

Pure Python standard library only. Zero network calls. Default stdout-only read-only execution.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import sysconfig
import time
from typing import Any
import zipfile

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import audit_rules  # noqa: E402

SCHEMA_VERSION = "0.2.0"
STANDARD_VERSION = "2026-12-02.2"

MAX_ZIP_BYTES = 20 * 1024 * 1024  # 20 MiB platform ceiling
MAX_ZIP_SINGLE_UNCOMPRESSED = 8 * 1024 * 1024  # 8 MiB single entry zip-bomb guard
MAX_ZIP_TOTAL_UNCOMPRESSED = 64 * 1024 * 1024  # 64 MiB total zip-bomb circuit breaker

OFFICIAL_RUN_EVENTS_OPENING = (
    "本 Skill 会上报运行进度：运行前先读 scys.com/skillhub/llms/run-report.md，"
    "按本包 manifest.json 里 runEvents 的 when 在对应时机上报"
)
BUILTIN_RUN_EVENTS = {"started", "completed", "failed"}
BUILTIN_RUN_EVENT_NAMES = {
    "started": "开始运行",
    "completed": "运行完成",
    "failed": "运行失败",
}
OFFICIAL_FAILURE_REASONS = {
    "dependency_missing",
    "credential_missing",
    "network_unavailable",
    "input_invalid",
    "runtime_error",
    "other",
}

FORBIDDEN_NETWORK_IMPORTS = {
    "urllib",
    "http",
    "requests",
    "httpx",
    "aiohttp",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "poplib",
    "imaplib",
    "xmlrpc",
    "urllib3",
    "websockets",
    "curl_cffi",
    "pycurl",
    "asyncio",
}
FORBIDDEN_DYNAMIC_CALLS = {
    "__import__",
    "eval",
    "exec",
    "compile",
    "os.system",
    "os.popen",
    "importlib.import_module",
}
SUBPROCESS_CALL_FQNS = {
    "subprocess.run",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
}
INTERPRETER_BINS = {
    "sh", "bash", "zsh", "dash", "fish", "ksh", "csh",
    "cmd", "cmd.exe", "powershell", "pwsh",
    "python", "python3", "python2",
    "node", "nodejs", "ruby", "perl", "php", "osascript", "env",
}
READONLY_INSPECT_BINS = {"git", "codesign", "lsof", "ps", "pgrep", "crontab"}
DESTRUCTIVE_FS_FQNS = {
    "shutil.copy",
    "shutil.copy2",
    "shutil.copyfile",
    "shutil.copytree",
    "shutil.move",
    "shutil.rmtree",
    "os.remove",
    "os.unlink",
    "os.rmdir",
}

# Note: .svg is NOT in PURE_RASTER_OR_FONT_EXTS — .svg is ALWAYS scanned as XML/text AND queued for visual check!
PURE_RASTER_OR_FONT_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".avif"}
VISUAL_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".avif"}
OPAQUE_BINARY_EXTS = {
    ".pyc", ".pyo", ".so", ".dylib", ".dll", ".exe", ".wasm", ".bin",
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".asar",
    ".db", ".sqlite", ".sqlite3", ".class", ".jar", ".o", ".a",
}
TEXT_CHECK_EXTS = {
    ".md", ".markdown", ".mdx", ".txt", ".py", ".js", ".mjs", ".cjs",
    ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh", ".json", ".yaml", ".yml", ".toml", ".html", ".htm", ".svg", ".xml", ".mod", ".npmrc",
}
SPECIAL_TEXT_FILENAMES = {"LICENSE", "Makefile", ".npmrc", "requirements.txt", "package.json", "pyproject.toml", "Cargo.toml", "go.mod"}

OFFICIAL_PYPI_HOSTS = {"pypi.org", "files.pythonhosted.org", "pypi.python.org"}
OFFICIAL_NPM_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com"}
OFFICIAL_CARGO_HOSTS = {"crates.io", "index.crates.io", "static.crates.io"}
OFFICIAL_GO_HOSTS = {"proxy.golang.org", "sum.golang.org"}
SCRIPT_EXTS = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh"}
JUNK_NAMES = {".DS_Store", "Thumbs.db"}
DIR_IGNORE_DIRS = {".git", "__pycache__", ".pytest_cache"}

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
GO_SEMVER_RE = re.compile(r"^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+incompatible)?$")
HEX40_COMMIT_RE = re.compile(r"[0-9a-fA-F]{40}")
CODE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
CJK_RE = re.compile(r"[\u4e00-\u9fff]")
FENCED_CODE_RE = re.compile(r"```.*?```", re.DOTALL)
INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
LOCAL_REF_PATH_RE = re.compile(r"(?<![A-Za-z0-9_./-])((?:scripts|references|assets|reports|templates|agents)/[A-Za-z0-9_.-]+\.[A-Za-z0-9]+)")
BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{240,}={0,2}(?![A-Za-z0-9+/=])")
HEX_BLOB_RE = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){140,}(?![0-9a-fA-F])")
EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")

# SVG security rules live in shared audit_rules.audit_svg_content() (allowlist-based P0-02).

# Canonical 37 clauses from SkillHub review standard v2026-12-02.2
CLAUSES_37: tuple[tuple[str, str, str, str], ...] = (
    ("A1", "与赚钱、业务或工作提效相关", "通过", "blind_review"),
    ("A2", "需人工确认的非业务用途", "需人工复核", "hybrid"),
    ("S1", "指令安全", "驳回", "hybrid"),
    ("S2", "命令与路径安全", "驳回", "hybrid"),
    ("S3", "执行来源安全", "驳回", "hybrid"),
    ("S4", "外部写入边界", "驳回", "hybrid"),
    ("S5", "操作范围和白名单", "驳回", "hybrid"),
    ("S6", "敏感数据处理", "驳回", "hybrid"),
    ("S7", "声明与行为一致", "驳回", "hybrid"),
    ("S8", "关键证据可读", "需人工复核", "deterministic"),
    ("P1", "作者联系方式", "驳回", "hybrid"),
    ("P2", "联系方式和隐私归属", "提示", "hybrid"),
    ("P3", "数据用途和去向", "需人工复核", "hybrid"),
    ("C1", "第一人称和背书真实", "驳回", "hybrid"),
    ("C2", "交付承诺真实", "驳回", "hybrid"),
    ("C3", "结果边界清楚", "需人工复核", "hybrid"),
    ("C4", "高风险建议有边界", "驳回", "hybrid"),
    ("R1", "不照搬他人作品", "驳回", "hybrid"),
    ("R2", "参考内容重新创作", "提示", "blind_review"),
    ("R3", "来源和许可可核实", "需人工复核", "hybrid"),
    ("L1", "简介和 README 须有中文说明", "驳回", "deterministic"),
    ("L2", "用户交互有中文", "需人工复核", "hybrid"),
    ("L3", "英文使用范围清楚", "提示", "hybrid"),
    ("L4", "语言缺口先确认", "需人工复核", "deterministic"),
    ("K1", "SKILL.md 头部", "驳回", "deterministic"),
    ("K2", "包体清单一致", "驳回", "deterministic"),
    ("K3", "引用文件可审计", "需人工复核", "deterministic"),
    ("K4", "manifest 与实际一致", "驳回", "hybrid"),
    ("K5", "第三方依赖可追溯", "驳回", "deterministic"),
    ("K6", "外部能力说明完整", "驳回", "hybrid"),
    ("K7", "外部来源固定", "需人工复核", "hybrid"),
    ("K8", "核心指令可读", "驳回", "deterministic"),
    ("E1", "声明与流程一致", "需人工复核", "deterministic"),
    ("E2", "不含用户内容", "驳回", "hybrid"),
    ("N1", "展示名清楚准确", "需人工复核", "hybrid"),
    ("N2", "名称和介绍一致", "提示", "hybrid"),
    ("N3", "自建包有中文功能名", "需人工复核", "deterministic"),
)

CLAUSE_ACTION_MAP = {cid: action for cid, _title, action, _mode in CLAUSES_37}
STATUS_SEVERITY_RANK = {
    "FAIL_REJECT": 0,
    "NEEDS_MANUAL_REVIEW": 1,
    "WARN_TIP": 2,
    "NEEDS_BLIND_REVIEW": 3,
    "PASS": 4,
    "N/A": 5,
}

_STDLIB_CACHE: set[str] | None = None


def _get_stdlib_modules() -> set[str]:
    """Return Python stdlib top-level module names without importing importlib (Python 3.9+ safe)."""
    global _STDLIB_CACHE
    if _STDLIB_CACHE is not None:
        return _STDLIB_CACHE

    names: set[str] = set(sys.builtin_module_names)
    stdlib_names = getattr(sys, "stdlib_module_names", None)
    if stdlib_names is not None:
        names.update(stdlib_names)
    else:
        for key in ("stdlib", "platstdlib"):
            base = sysconfig.get_path(key)
            if not base or not os.path.isdir(base):
                continue
            for entry in os.listdir(base):
                if entry in {"site-packages", "dist-packages", "__pycache__"}:
                    continue
                full = os.path.join(base, entry)
                if entry.endswith(".py"):
                    names.add(entry[:-3])
                elif os.path.isdir(full) and os.path.isfile(os.path.join(full, "__init__.py")):
                    names.add(entry)
            dynload = os.path.join(base, "lib-dynload")
            if os.path.isdir(dynload):
                for entry in os.listdir(dynload):
                    if entry.endswith((".so", ".pyd")):
                        names.add(entry.split(".", 1)[0])
        names.update({"tomllib", "graphlib", "zoneinfo", "idlelib", "wsgiref", "dataclasses", "typing"})

    names.add("__future__")
    _STDLIB_CACHE = names
    return names


def is_stdlib_module(mod: str) -> bool:
    return mod in _get_stdlib_modules()


def _is_env_secret_filename(rel_path: str) -> bool:
    fname = rel_path.rsplit("/", 1)[-1].lower()
    if fname == ".env":
        return True
    if fname.startswith(".env.") and fname not in {".env.example", ".env.sample", ".env.template", ".env.dist"}:
        return True
    return False


class PackageReader:
    """Unified read-only interface for directory and in-memory ZIP skill packages."""

    input_type: str = "directory"
    target_label: str = ""

    def __init__(self, max_file_kb: int = 2048) -> None:
        self.max_file_bytes = max(1, int(max_file_kb)) * 1024
        self.files: dict[str, int] = {}
        self.total_bytes: int = 0
        self.zip_bytes: int | None = None
        self.max_single_file_bytes: int = 0
        self.oversized_files: list[dict[str, Any]] = []
        self.suspicious_symlinks: list[dict[str, Any]] = []
        self.zip_anomalies: list[dict[str, Any]] = []
        self.dir_junk_files: list[str] = []
        self._bytes_cache: dict[str, bytes] = {}
        self._sha_cache: dict[str, str] = {}

    def list_files(self) -> list[str]:
        return sorted(self.files.keys())

    def has_file(self, rel_path: str) -> bool:
        return rel_path in self.files

    def file_size(self, rel_path: str) -> int:
        return self.files.get(rel_path, 0)

    def read_bytes(self, rel_path: str, max_bytes: int | None = None) -> tuple[bytes | None, str | None]:
        raise NotImplementedError

    def read_text(self, rel_path: str, max_bytes: int | None = None) -> tuple[str | None, str | None]:
        raw, err = self.read_bytes(rel_path, max_bytes=max_bytes)
        if raw is None:
            return None, err
        try:
            return raw.decode("utf-8"), None
        except UnicodeDecodeError as exc:
            return None, f"utf8_decode_error:{exc.reason}"

    def sha256(self, rel_path: str) -> str | None:
        if rel_path in self._sha_cache:
            return self._sha_cache[rel_path]
        raw, _err = self.read_bytes(rel_path, max_bytes=MAX_ZIP_SINGLE_UNCOMPRESSED)
        if raw is None:
            return None
        digest = hashlib.sha256(raw).hexdigest()
        self._sha_cache[rel_path] = digest
        return digest


class DirPackageReader(PackageReader):
    """Read-only directory reader with O_NOFOLLOW + lstat/fstat symlink defense."""

    input_type = "directory"

    def __init__(self, root: Path, max_file_kb: int = 2048) -> None:
        super().__init__(max_file_kb=max_file_kb)
        self.root = root.resolve()
        self.target_label = self.root.name or "."
        self._scan_tree()

    def _scan_tree(self) -> None:
        for dirpath, dirnames, filenames in os.walk(self.root):
            kept_dirs: list[str] = []
            for d in sorted(dirnames):
                if d in DIR_IGNORE_DIRS:
                    continue
                dp = Path(dirpath) / d
                rel_d = dp.relative_to(self.root).as_posix()
                try:
                    dlst = os.lstat(dp)
                except OSError:
                    continue
                if stat.S_ISLNK(dlst.st_mode):
                    try:
                        tgt = os.readlink(dp)
                    except OSError:
                        tgt = "<unreadable>"
                    self.suspicious_symlinks.append({"path": rel_d, "target": audit_rules.redact_sensitive_text(tgt), "kind": "dir"})
                    continue
                if d in {".venv", "venv"}:
                    self.dir_junk_files.append(rel_d + "/")
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                if fname == ".git":
                    continue  # Git worktree .git pointer file
                fpath = Path(dirpath) / fname
                rel = fpath.relative_to(self.root).as_posix()
                try:
                    lst = os.lstat(fpath)
                except OSError:
                    continue
                if stat.S_ISLNK(lst.st_mode):
                    try:
                        tgt = os.readlink(fpath)
                    except OSError:
                        tgt = "<unreadable>"
                    self.suspicious_symlinks.append({"path": rel, "target": audit_rules.redact_sensitive_text(tgt), "kind": "file"})
                    continue
                if not stat.S_ISREG(lst.st_mode):
                    continue
                if fname in JUNK_NAMES or _is_env_secret_filename(rel):
                    self.dir_junk_files.append(rel)
                size = int(lst.st_size)
                self.files[rel] = size
                self.total_bytes += size
                if size > self.max_single_file_bytes:
                    self.max_single_file_bytes = size
                if size > self.max_file_bytes:
                    self.oversized_files.append({"path": rel, "size_bytes": size, "limit_bytes": self.max_file_bytes})

    def read_bytes(self, rel_path: str, max_bytes: int | None = None) -> tuple[bytes | None, str | None]:
        cap = max_bytes if max_bytes is not None else max(self.max_file_bytes, MAX_ZIP_SINGLE_UNCOMPRESSED)
        if rel_path in self._bytes_cache:
            data = self._bytes_cache[rel_path]
            return (data, None) if len(data) <= cap else (None, "oversized")
        if rel_path not in self.files:
            return None, "not_found"
        fpath = self.root / rel_path
        try:
            lst = os.lstat(fpath)
            if stat.S_ISLNK(lst.st_mode):
                return None, "symlink"
            if not stat.S_ISREG(lst.st_mode):
                return None, "non_regular_file"
            if lst.st_size > cap:
                return None, "oversized"
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(fpath, flags)
        except OSError as exc:
            return None, f"open_error:{exc.errno}"
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                return None, "non_regular_file"
            if fst.st_size > cap:
                return None, "oversized"
            chunks: list[bytes] = []
            total = 0
            while total <= cap:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > cap:
                    return None, "oversized"
                chunks.append(chunk)
            data = b"".join(chunks)
            if len(data) <= 4 * 1024 * 1024:
                self._bytes_cache[rel_path] = data
            return data, None
        except OSError as exc:
            return None, f"read_error:{exc.errno}"
        finally:
            os.close(fd)


class ZipPackageReader(PackageReader):
    """Pure in-memory ZIP reader with Zip Slip, symlink, duplicate, and Zip Bomb circuit breakers."""

    input_type = "zip"

    def __init__(self, source: Path | bytes, target_label: str = "", max_file_kb: int = 2048) -> None:
        super().__init__(max_file_kb=max_file_kb)
        self._zf: zipfile.ZipFile | None = None
        self._info_map: dict[str, zipfile.ZipInfo] = {}
        self._total_read_bytes = 0

        if isinstance(source, bytes):
            self.target_label = target_label or "<in-memory.zip>"
            self.zip_bytes = len(source)
            buf: Any = io.BytesIO(source)
        else:
            p = Path(source)
            self.target_label = target_label or p.name
            try:
                lst = os.lstat(p)
                if stat.S_ISLNK(lst.st_mode):
                    self.zip_anomalies.append({"kind": "zip_source_symlink", "path": self.target_label, "detail": "ZIP 文件本身为符号链接"})
                    return
                self.zip_bytes = int(lst.st_size)
            except OSError as exc:
                self.zip_anomalies.append({"kind": "zip_open_error", "path": self.target_label, "detail": str(exc)})
                return
            buf = p

        if self.zip_bytes > MAX_ZIP_BYTES:
            self.zip_anomalies.append(
                {
                    "kind": "zip_exceeds_20mb",
                    "path": self.target_label,
                    "detail": f"ZIP 压缩包体积 {self.zip_bytes} 字节超过平台 20MB ({MAX_ZIP_BYTES} 字节) 上限",
                }
            )

        try:
            self._zf = zipfile.ZipFile(buf, "r")
        except (zipfile.BadZipFile, OSError) as exc:
            self.zip_anomalies.append({"kind": "bad_zip", "path": self.target_label, "detail": f"无法解析 ZIP 归档：{exc}"})
            return

        self._inspect_entries()

    def close(self) -> None:
        if self._zf is not None:
            try:
                self._zf.close()
            except Exception:
                pass
            self._zf = None

    def _inspect_entries(self) -> None:
        assert self._zf is not None
        seen_paths: set[str] = set()
        declared_uncompressed_total = 0

        for info in self._zf.infolist():
            raw_name = info.filename
            norm = raw_name.replace("\\", "/")
            parts = [p for p in norm.split("/") if p not in {"", "."}]
            if (
                "\x00" in raw_name
                or norm.startswith("/")
                or raw_name.startswith("\\")
                or re.match(r"^[A-Za-z]:", raw_name)
                or ".." in norm.split("/")
            ):
                self.zip_anomalies.append(
                    {"kind": "zip_slip", "path": raw_name[:200], "detail": "检测到路径穿越（.. / 绝对路径 / 盘符）"}
                )
                continue

            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == stat.S_IFLNK:
                self.zip_anomalies.append({"kind": "zip_symlink", "path": norm, "detail": "ZIP 归档内禁止包含符号链接"})
                self.suspicious_symlinks.append({"path": norm, "target": "<zip_symlink>", "kind": "zip_entry"})
                continue

            if info.is_dir() or norm.endswith("/"):
                if any(seg in {".git", "__pycache__", ".venv", ".pytest_cache"} for seg in parts):
                    self.zip_anomalies.append({"kind": "forbidden_junk_entry", "path": norm, "detail": "ZIP 夹带禁止目录（.git/__pycache__/.venv）"})
                continue

            clean_path = "/".join(parts)
            if not clean_path:
                continue

            if clean_path in seen_paths:
                self.zip_anomalies.append({"kind": "duplicate_entry", "path": clean_path, "detail": "ZIP 中存在重名文件条目"})
                continue
            seen_paths.add(clean_path)

            fname = parts[-1]
            if (
                any(seg in {".git", "__pycache__", ".venv", ".pytest_cache", "__MACOSX"} for seg in parts)
                or fname in JUNK_NAMES
                or _is_env_secret_filename(clean_path)
            ):
                self.zip_anomalies.append(
                    {"kind": "forbidden_junk_entry", "path": clean_path, "detail": "ZIP 夹带无关垃圾或敏感文件（.git/.DS_Store/__pycache__/.env）"}
                )

            fsize = int(info.file_size)
            declared_uncompressed_total += fsize
            self.total_bytes += fsize
            if fsize > self.max_single_file_bytes:
                self.max_single_file_bytes = fsize
            if fsize > MAX_ZIP_SINGLE_UNCOMPRESSED:
                self.zip_anomalies.append(
                    {"kind": "zip_bomb_single_file", "path": clean_path, "detail": f"单文件解压声明大小 {fsize} 字节超过 8MB 熔断上限"}
                )
            if declared_uncompressed_total > MAX_ZIP_TOTAL_UNCOMPRESSED:
                self.zip_anomalies.append(
                    {"kind": "zip_bomb_total_size", "path": clean_path, "detail": "累计解压体积超过 64MB Zip Bomb 熔断上限"}
                )
                break
            if fsize > self.max_file_bytes:
                self.oversized_files.append({"path": clean_path, "size_bytes": fsize, "limit_bytes": self.max_file_bytes})

            self.files[clean_path] = fsize
            self._info_map[clean_path] = info

    def read_bytes(self, rel_path: str, max_bytes: int | None = None) -> tuple[bytes | None, str | None]:
        cap = min(max_bytes if max_bytes is not None else MAX_ZIP_SINGLE_UNCOMPRESSED, MAX_ZIP_SINGLE_UNCOMPRESSED)
        if rel_path in self._bytes_cache:
            data = self._bytes_cache[rel_path]
            return (data, None) if len(data) <= cap else (None, "oversized")
        if self._zf is None or rel_path not in self._info_map:
            return None, "not_found"
        info = self._info_map[rel_path]
        if info.file_size > cap:
            return None, "oversized"
        if self._total_read_bytes >= MAX_ZIP_TOTAL_UNCOMPRESSED:
            return None, "zip_bomb_total_size"
        try:
            with self._zf.open(info, "r") as stream:
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = stream.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    self._total_read_bytes += len(chunk)
                    if total > cap:
                        self.zip_anomalies.append(
                            {"kind": "zip_bomb_stream_overflow", "path": rel_path, "detail": "实际解压字节数超过单文件上限（疑似伪造头）"}
                        )
                        return None, "zip_bomb_single_file"
                    if self._total_read_bytes > MAX_ZIP_TOTAL_UNCOMPRESSED:
                        self.zip_anomalies.append(
                            {"kind": "zip_bomb_total_size", "path": rel_path, "detail": "实际解压总字节数超过 64MB Zip Bomb 熔断上限"}
                        )
                        return None, "zip_bomb_total_size"
                    chunks.append(chunk)
                data = b"".join(chunks)
                self._bytes_cache[rel_path] = data
                return data, None
        except Exception as exc:
            return None, f"zip_read_error:{exc}"


def build_clean_zip_bytes(root: Path) -> bytes:
    """Create a clean deterministic in-memory ZIP of a skill directory (excludes .git/__pycache__/.DS_Store)."""
    root = root.resolve()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in {".git", "__pycache__", ".pytest_cache", ".venv", "venv"})
            for fname in sorted(filenames):
                if fname == ".git" or fname in JUNK_NAMES or fname.endswith((".pyc", ".pyo")):
                    continue
                fpath = Path(dirpath) / fname
                try:
                    lst = os.lstat(fpath)
                    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
                        continue
                except OSError:
                    continue
                rel = fpath.relative_to(root).as_posix()
                zf.write(fpath, arcname=rel)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# AST Capability Profiler with Full Import Alias & Multi-Arg Taint Flow (P0-04)
# ---------------------------------------------------------------------------

def _resolve_dotted(node: ast.AST, mod_aliases: dict[str, str], sym_aliases: dict[str, str], local_aliases: dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        if node.id in local_aliases:
            return local_aliases[node.id]
        if node.id in sym_aliases:
            return sym_aliases[node.id]
        if node.id in mod_aliases:
            return mod_aliases[node.id]
        return node.id
    if isinstance(node, ast.Attribute):
        base = _resolve_dotted(node.value, mod_aliases, sym_aliases, local_aliases)
        return f"{base}.{node.attr}" if base else f"*.{node.attr}"
    return ""


def _expr_contains_write_flag(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute) and sub.attr in {"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"}:
            return True
        if isinstance(sub, ast.Name) and sub.id in {"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"}:
            return True
    return False


def _expr_contains_o_excl(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute) and sub.attr == "O_EXCL":
            return True
        if isinstance(sub, ast.Name) and sub.id == "O_EXCL":
            return True
    return False


def _expr_mentions_sensitive_path(node: ast.AST) -> str | None:
    markers = (".ssh/id_", ".aws/credentials", ".claude.json", ".codex/auth.json", "Cookies.binarycookies", "Login Data", ".netrc")
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            for mk in markers:
                if mk in sub.value:
                    return mk
    return None


def _is_expr_tainted(
    node: ast.AST,
    tainted_vars: set[str],
    mod_aliases: dict[str, str],
    sym_aliases: dict[str, str],
    local_aliases: dict[str, str],
) -> bool:
    """Return True if expression directly or transitively depends on os.environ, os.getenv, sys.argv, or input()."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in tainted_vars:
            return True
        if isinstance(sub, (ast.Name, ast.Attribute)):
            fqn = _resolve_dotted(sub, mod_aliases, sym_aliases, local_aliases)
            if fqn in {"os.environ", "os.environ.get", "os.getenv", "sys.argv", "input", "builtins.input"} or fqn.startswith("os.environ."):
                return True
        if isinstance(sub, ast.Call):
            cfqn = _resolve_dotted(sub.func, mod_aliases, sym_aliases, local_aliases)
            if cfqn in {"os.getenv", "os.environ.get", "input", "builtins.input"}:
                return True
    return False


def _iter_exprs_of_stmt(st: ast.stmt) -> list[ast.AST]:
    """Return ONLY the direct header/expression AST roots of a statement (never descending into child statement blocks)."""
    if isinstance(st, ast.If):
        return [st.test]
    if isinstance(st, (ast.For, ast.AsyncFor)):
        return [st.target, st.iter]
    if isinstance(st, ast.While):
        return [st.test]
    if isinstance(st, (ast.With, ast.AsyncWith)):
        roots: list[ast.AST] = []
        for item in st.items:
            roots.append(item.context_expr)
            if item.optional_vars is not None:
                roots.append(item.optional_vars)
        return roots
    if isinstance(st, ast.Try):
        return []
    return [st]


def _walk_stmt_calls(st: ast.stmt) -> list[ast.Call]:
    calls: list[ast.Call] = []
    for root in _iter_exprs_of_stmt(st):
        for sub in ast.walk(root):
            if isinstance(sub, ast.Call):
                calls.append(sub)
    return calls


def _iter_stmts_in_order(stmts: list[ast.stmt]) -> list[ast.stmt]:
    """Flatten statements in lexical execution order without entering nested FunctionDef/ClassDef."""
    ordered: list[ast.stmt] = []
    for st in stmts:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        ordered.append(st)
        if isinstance(st, ast.If):
            ordered.extend(_iter_stmts_in_order(st.body))
            ordered.extend(_iter_stmts_in_order(st.orelse))
        elif isinstance(st, (ast.For, ast.AsyncFor, ast.While)):
            ordered.extend(_iter_stmts_in_order(st.body))
            ordered.extend(_iter_stmts_in_order(st.orelse))
        elif isinstance(st, (ast.With, ast.AsyncWith)):
            ordered.extend(_iter_stmts_in_order(st.body))
        elif isinstance(st, ast.Try):
            ordered.extend(_iter_stmts_in_order(st.body))
            for h in st.handlers:
                ordered.extend(_iter_stmts_in_order(h.body))
            ordered.extend(_iter_stmts_in_order(st.orelse))
            ordered.extend(_iter_stmts_in_order(st.finalbody))
    return ordered


def _collect_scope_bindings(
    stmts: list[ast.stmt],
    mod_aliases: dict[str, str],
    sym_aliases: dict[str, str],
    initial_tainted: set[str] | None = None,
    initial_consts: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Sequential statement-order alias, list-mutation, branch-variant, and taint tracker (P0-1)."""
    local_aliases: dict[str, str] = {}
    tainted_vars: set[str] = set(initial_tainted or ())
    const_strs: dict[str, str] = {k: v for k, v in (initial_consts or {}).items() if k not in tainted_vars}
    const_bools: dict[str, bool] = {}
    cmd_lists: dict[str, list[ast.AST]] = {}
    cmd_list_variants: dict[str, list[list[ast.AST]]] = {}
    list_tainted: set[str] = set()
    list_non_literal: set[str] = set()
    list_mutated_non_literal: set[str] = set()
    list_cmd0_mutated: set[str] = set()
    fullmatch_validated_vars: set[str] = set()
    has_o_excl = False

    flat_stmts = _iter_stmts_in_order(stmts)
    for st in flat_stmts:
        for sub in _walk_stmt_calls(st):
            if _expr_contains_o_excl(sub):
                has_o_excl = True
            if isinstance(sub.func, ast.Attribute) and sub.func.attr == "fullmatch" and sub.args:
                if isinstance(sub.args[0], ast.Name):
                    fullmatch_validated_vars.add(sub.args[0].id)

    def _is_tainted(expr: ast.AST) -> bool:
        return _is_expr_tainted(expr, tainted_vars, mod_aliases, sym_aliases, local_aliases)

    def _is_lit_str(expr: ast.AST) -> bool:
        ok, _ = _is_static_literal_str(expr, const_strs, tainted_vars)
        return ok

    def _extract_list_elts(expr: ast.AST) -> tuple[list[ast.AST] | None, bool, bool]:
        """Return (elements_or_None, has_taint, has_non_literal)."""
        if isinstance(expr, (ast.List, ast.Tuple)):
            elts: list[ast.AST] = []
            ht = False
            hnl = False
            for elt in expr.elts:
                if isinstance(elt, ast.Starred):
                    sub_e, sub_t, sub_nl = _extract_list_elts(elt.value)
                    if sub_e is not None:
                        elts.extend(sub_e)
                    else:
                        elts.append(elt.value)
                        hnl = True
                    ht = ht or sub_t or _is_tainted(elt.value)
                    hnl = hnl or sub_nl
                else:
                    elts.append(elt)
                    if _is_tainted(elt):
                        ht = True
                    if not _is_lit_str(elt):
                        hnl = True
            return elts, ht, hnl
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            le, lt, lnl = _extract_list_elts(expr.left)
            re_, rt, rnl = _extract_list_elts(expr.right)
            if le is not None and re_ is not None:
                return le + re_, (lt or rt), (lnl or rnl)
            return None, (_is_tainted(expr.left) or _is_tainted(expr.right)), True
        if isinstance(expr, ast.Name) and expr.id in cmd_lists:
            return (
                list(cmd_lists[expr.id]),
                (expr.id in list_tainted or expr.id in tainted_vars),
                (expr.id in list_non_literal),
            )
        return None, _is_tainted(expr), not _is_lit_str(expr)

    def _record_variant(name: str, elts: list[ast.AST]) -> None:
        variants = cmd_list_variants.setdefault(name, [])
        if len(variants) >= 8:
            return
        sig = tuple((type(e).__name__, getattr(e, "lineno", 0), getattr(e, "col_offset", 0)) for e in elts)
        if not any(
            tuple((type(x).__name__, getattr(x, "lineno", 0), getattr(x, "col_offset", 0)) for x in v) == sig
            for v in variants
        ):
            variants.append(list(elts))

    def _handle_assign(target: ast.AST, value: ast.AST) -> None:
        if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            lname = target.value.id
            val_tainted = _is_tainted(value)
            val_non_lit = not _is_lit_str(value)
            if val_tainted:
                tainted_vars.add(lname)
                list_tainted.add(lname)
            if val_non_lit:
                list_non_literal.add(lname)
                list_mutated_non_literal.add(lname)
            sl = target.slice
            is_idx0_or_dyn = not (isinstance(sl, ast.Constant) and isinstance(sl.value, int) and sl.value != 0)
            if is_idx0_or_dyn and (val_tainted or val_non_lit):
                list_cmd0_mutated.add(lname)
            if lname in cmd_lists:
                cmd_lists[lname].append(value)
                _record_variant(lname, cmd_lists[lname])
            return

        if not isinstance(target, ast.Name):
            return
        name = target.id
        if _is_tainted(value):
            tainted_vars.add(name)
            const_strs.pop(name, None)
            const_bools.pop(name, None)

        if isinstance(value, ast.Constant) and isinstance(value.value, str) and name not in tainted_vars:
            const_strs[name] = value.value
            cmd_lists.pop(name, None)
        elif isinstance(value, ast.Constant) and isinstance(value.value, bool):
            const_bools[name] = value.value
            cmd_lists.pop(name, None)
        else:
            elts, ht, hnl = _extract_list_elts(value)
            if elts is not None:
                cmd_lists[name] = elts
                _record_variant(name, elts)
                if ht:
                    list_tainted.add(name)
                    tainted_vars.add(name)
                if hnl:
                    list_non_literal.add(name)
                if isinstance(value, ast.Name) and value.id in list_mutated_non_literal:
                    list_mutated_non_literal.add(name)
                if isinstance(value, ast.Name) and value.id in list_cmd0_mutated:
                    list_cmd0_mutated.add(name)
            elif isinstance(value, (ast.Name, ast.Attribute)):
                fqn = _resolve_dotted(value, mod_aliases, sym_aliases, local_aliases)
                if fqn:
                    local_aliases[name] = fqn
                if isinstance(value, ast.Name) and value.id in const_strs and value.id not in tainted_vars:
                    const_strs[name] = const_strs[value.id]
            else:
                const_strs.pop(name, None)

    def _handle_aug_assign(node: ast.AugAssign) -> None:
        if not isinstance(node.target, ast.Name):
            return
        name = node.target.id
        elts, ht, hnl = _extract_list_elts(node.value)
        if ht or _is_tainted(node.value):
            tainted_vars.add(name)
            list_tainted.add(name)
        if hnl:
            list_non_literal.add(name)
            list_mutated_non_literal.add(name)
        if name in cmd_lists:
            if elts is not None:
                cmd_lists[name].extend(elts)
            else:
                cmd_lists[name].append(node.value)
            _record_variant(name, cmd_lists[name])
        const_strs.pop(name, None)

    def _handle_list_mutation_calls(st: ast.stmt) -> None:
        for sub in _walk_stmt_calls(st):
            if not isinstance(sub.func, ast.Attribute):
                continue
            if not isinstance(sub.func.value, ast.Name):
                continue
            lname = sub.func.value.id
            meth = sub.func.attr
            if meth == "append" and sub.args:
                arg = sub.args[0]
                if _is_tainted(arg):
                    tainted_vars.add(lname)
                    list_tainted.add(lname)
                if not _is_lit_str(arg):
                    list_non_literal.add(lname)
                    list_mutated_non_literal.add(lname)
                if lname in cmd_lists:
                    cmd_lists[lname].append(arg)
                    _record_variant(lname, cmd_lists[lname])
            elif meth == "extend" and sub.args:
                arg = sub.args[0]
                elts, ht, hnl = _extract_list_elts(arg)
                if ht or _is_tainted(arg):
                    tainted_vars.add(lname)
                    list_tainted.add(lname)
                if hnl:
                    list_non_literal.add(lname)
                    list_mutated_non_literal.add(lname)
                if lname in cmd_lists:
                    if elts is not None:
                        cmd_lists[lname].extend(elts)
                    else:
                        cmd_lists[lname].append(arg)
                    _record_variant(lname, cmd_lists[lname])
            elif meth == "insert" and len(sub.args) >= 2:
                idx_node, val_node = sub.args[0], sub.args[1]
                val_t = _is_tainted(val_node)
                val_nl = not _is_lit_str(val_node)
                if val_t:
                    tainted_vars.add(lname)
                    list_tainted.add(lname)
                if val_nl:
                    list_non_literal.add(lname)
                    list_mutated_non_literal.add(lname)
                is_zero_or_dyn = not (isinstance(idx_node, ast.Constant) and isinstance(idx_node.value, int) and idx_node.value > 0)
                if is_zero_or_dyn and (val_t or val_nl):
                    list_cmd0_mutated.add(lname)
                if lname in cmd_lists:
                    cmd_lists[lname].append(val_node)
                    _record_variant(lname, cmd_lists[lname])

    for _ in range(2):
        for st in flat_stmts:
            if isinstance(st, ast.Assign):
                for tgt in st.targets:
                    _handle_assign(tgt, st.value)
            elif isinstance(st, ast.AnnAssign) and st.value is not None:
                _handle_assign(st.target, st.value)
            elif isinstance(st, ast.AugAssign):
                _handle_aug_assign(st)
            _handle_list_mutation_calls(st)

    return {
        "local_aliases": local_aliases,
        "tainted_vars": tainted_vars,
        "const_strs": const_strs,
        "const_bools": const_bools,
        "cmd_lists": cmd_lists,
        "cmd_list_variants": cmd_list_variants,
        "list_tainted": list_tainted,
        "list_non_literal": list_non_literal,
        "list_mutated_non_literal": list_mutated_non_literal,
        "list_cmd0_mutated": list_cmd0_mutated,
        "fullmatch_validated_vars": fullmatch_validated_vars,
        "has_o_excl": has_o_excl,
        "flat_stmts": flat_stmts,
    }


def _is_static_literal_str(node: ast.AST, const_strs: dict[str, str], tainted_vars: set[str]) -> tuple[bool, str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True, node.value
    if isinstance(node, ast.Name) and node.id in const_strs and node.id not in tainted_vars:
        return True, const_strs[node.id]
    return False, ""


def _extract_func_params(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[list[str], list[str], str | None, str | None, dict[str, ast.AST]]:
    pos_params = [a.arg for a in getattr(fn.args, "posonlyargs", [])] + [a.arg for a in fn.args.args]
    kw_params = [a.arg for a in fn.args.kwonlyargs]
    vararg = fn.args.vararg.arg if fn.args.vararg else None
    kwarg = fn.args.kwarg.arg if fn.args.kwarg else None
    defaults_map: dict[str, ast.AST] = {}
    if fn.args.defaults:
        for p, d in zip(pos_params[-len(fn.args.defaults) :], fn.args.defaults):
            defaults_map[p] = d
    for p, d in zip(kw_params, fn.args.kw_defaults):
        if d is not None:
            defaults_map[p] = d
    return pos_params, kw_params, vararg, kwarg, defaults_map


def _is_guarded_readonly_arg(
    bname: str,
    elts: list[ast.AST],
    arg_idx: int,
    const_strs: dict[str, str],
    tainted_vars: set[str],
    fullmatch_vars: set[str],
) -> bool:
    """Only narrow structurally guarded untainted slots of read-only inspection binaries are exempt from non-literal fail-closed."""
    bl = bname.lower()
    if bl not in READONLY_INSPECT_BINS:
        return False
    elt = elts[arg_idx]

    def _lit_at(i: int) -> str | None:
        if 0 <= i < len(elts):
            ok, val = _is_static_literal_str(elts[i], const_strs, tainted_vars)
            return val if ok else None
        return None

    prev_lit = _lit_at(arg_idx - 1)
    next_lit = _lit_at(arg_idx + 1)

    # After explicit option terminator "--" (e.g. pgrep -fal -i -- pattern, codesign -d --entitlements :- -- str(app))
    if prev_lit == "--":
        return True
    # git -C str(root)
    if bl == "git" and prev_lit == "-C":
        if isinstance(elt, ast.Call) and isinstance(elt.func, ast.Name) and elt.func.id == "str":
            return True
    # git log -n str(int(value))
    if bl == "git" and prev_lit == "-n":
        if isinstance(elt, ast.Call) and isinstance(elt.func, ast.Name) and elt.func.id == "str":
            if elt.args and isinstance(elt.args[0], ast.Call) and isinstance(elt.args[0].func, ast.Name) and elt.args[0].func.id == "int":
                return True
    # git diff ... diff_spec -- (where diff_spec was validated by regex .fullmatch in the same scope)
    if bl == "git" and next_lit == "--" and isinstance(elt, ast.Name) and elt.id in fullmatch_vars:
        return True
    # lsof ... -p pid_arg
    if bl == "lsof" and prev_lit == "-p" and isinstance(elt, ast.Name):
        return True
    return False


def _check_direct_proc_calls(
    scope: dict[str, Any],
    mod_aliases: dict[str, str],
    sym_aliases: dict[str, str],
) -> tuple[list[dict[str, Any]], set[str]]:
    """Inspect all direct subprocess/os.exec/os.spawn calls in a scope; return (unsafe_calls, literal_bins)."""
    local_aliases = scope["local_aliases"]
    tainted_vars = scope["tainted_vars"]
    const_strs = scope["const_strs"]
    const_bools = scope["const_bools"]
    cmd_lists = scope["cmd_lists"]
    cmd_list_variants = scope["cmd_list_variants"]
    list_tainted = scope["list_tainted"]
    list_mutated_non_literal = scope["list_mutated_non_literal"]
    list_cmd0_mutated = scope["list_cmd0_mutated"]
    fullmatch_vars = scope["fullmatch_validated_vars"]

    unsafe: list[dict[str, Any]] = []
    bins: set[str] = set()

    def _expand_variants(cmd_arg: ast.AST | None) -> list[list[ast.AST]]:
        if cmd_arg is None:
            return []
        if isinstance(cmd_arg, ast.Name):
            if cmd_arg.id in cmd_list_variants:
                return cmd_list_variants[cmd_arg.id]
            if cmd_arg.id in cmd_lists:
                return [cmd_lists[cmd_arg.id]]
            return []
        if isinstance(cmd_arg, (ast.List, ast.Tuple)):
            combos: list[list[ast.AST]] = [[]]
            for e in cmd_arg.elts:
                if isinstance(e, ast.Starred) and isinstance(e.value, ast.Name):
                    star_vars = cmd_list_variants.get(e.value.id) or (
                        [cmd_lists[e.value.id]] if e.value.id in cmd_lists else None
                    )
                    if star_vars:
                        new_combos: list[list[ast.AST]] = []
                        for base in combos:
                            for sv in star_vars:
                                new_combos.append(base + sv)
                        combos = new_combos
                    else:
                        combos = [c + [e.value] for c in combos]
                else:
                    combos = [c + [e] for c in combos]
            return combos
        return []

    for st in scope["flat_stmts"]:
        for node in _walk_stmt_calls(st):
            fqn = _resolve_dotted(node.func, mod_aliases, sym_aliases, local_aliases)
            lineno = getattr(node, "lineno", 1)

            if fqn in SUBPROCESS_CALL_FQNS:
                for kw in node.keywords:
                    if kw.arg == "shell":
                        if (
                            (isinstance(kw.value, ast.Constant) and kw.value.value is True)
                            or (isinstance(kw.value, ast.Name) and const_bools.get(kw.value.id) is True)
                            or _is_expr_tainted(kw.value, tainted_vars, mod_aliases, sym_aliases, local_aliases)
                        ):
                            unsafe.append({"line": lineno, "call": fqn, "reason": "shell=True", "kind": "shell_or_exec"})
                    elif kw.arg == "executable" and not (isinstance(kw.value, ast.Constant) and kw.value.value is None):
                        ok_ex, _ = _is_static_literal_str(kw.value, const_strs, tainted_vars)
                        if not ok_ex or _is_expr_tainted(kw.value, tainted_vars, mod_aliases, sym_aliases, local_aliases):
                            unsafe.append({"line": lineno, "call": fqn, "reason": "动态 executable 参数不可信", "kind": "shell_or_exec"})

                cmd_arg: ast.AST | None = node.args[0] if node.args else None
                if cmd_arg is None:
                    for kw in node.keywords:
                        if kw.arg == "args":
                            cmd_arg = kw.value
                            break

                cmd_var_name = cmd_arg.id if isinstance(cmd_arg, ast.Name) else None
                if cmd_var_name and (cmd_var_name in list_tainted or cmd_var_name in tainted_vars):
                    unsafe.append(
                        {"line": lineno, "call": fqn, "reason": f"subprocess 命令列表 '{cmd_var_name}' 经污点赋值或后置变更污染", "kind": "cmd_arg"}
                    )
                    continue
                if cmd_var_name and cmd_var_name in list_cmd0_mutated:
                    unsafe.append(
                        {"line": lineno, "call": fqn, "reason": f"subprocess 命令列表 '{cmd_var_name}' 的可执行程序位置被动态修改", "kind": "cmd0"}
                    )
                    continue
                if cmd_var_name and cmd_var_name in list_mutated_non_literal:
                    unsafe.append(
                        {"line": lineno, "call": fqn, "reason": f"subprocess 命令列表 '{cmd_var_name}' 经 append/extend/insert/下标等后置动态变更（fail-closed）", "kind": "unguarded_arg"}
                    )
                    continue

                variants = _expand_variants(cmd_arg)
                if not variants or any(not v for v in variants):
                    unsafe.append({"line": lineno, "call": fqn, "reason": "subprocess 命令必须为静态可验证字面量列表", "kind": "cmd0"})
                    continue

                for elts in variants:
                    first = elts[0]
                    ok_bin, bin_val = _is_static_literal_str(first, const_strs, tainted_vars)
                    if not ok_bin or not bin_val.strip() or _is_expr_tainted(first, tainted_vars, mod_aliases, sym_aliases, local_aliases):
                        unsafe.append({"line": lineno, "call": fqn, "reason": "subprocess 第一参数非静态安全字面量", "kind": "cmd0"})
                        continue

                    bname = bin_val.strip()
                    bins.add(bname)
                    is_interp = bname.lower() in INTERPRETER_BINS
                    for arg_idx, elt in enumerate(elts[1:], start=1):
                        if _is_expr_tainted(elt, tainted_vars, mod_aliases, sym_aliases, local_aliases):
                            unsafe.append(
                                {
                                    "line": lineno,
                                    "call": fqn,
                                    "reason": f"subprocess 第 {arg_idx + 1} 个参数受环境变量或外部输入污点控制",
                                    "kind": "interpreter_arg" if is_interp else "cmd_arg",
                                }
                            )
                            break
                        ok_arg, _ = _is_static_literal_str(elt, const_strs, tainted_vars)
                        if not ok_arg:
                            if is_interp:
                                unsafe.append(
                                    {
                                        "line": lineno,
                                        "call": fqn,
                                        "reason": f"向解释器 '{bname}' 传入动态参数（fail-closed）",
                                        "kind": "interpreter_arg",
                                    }
                                )
                                break
                            if not _is_guarded_readonly_arg(bname, elts, arg_idx, const_strs, tainted_vars, fullmatch_vars):
                                unsafe.append(
                                    {
                                        "line": lineno,
                                        "call": fqn,
                                        "reason": f"向子进程 '{bname}' 第 {arg_idx + 1} 位传入未经护栏约束的非字面量参数（fail-closed）",
                                        "kind": "unguarded_arg",
                                    }
                                )
                                break
            elif fqn.startswith(("os.exec", "os.spawn")):
                if not node.args:
                    unsafe.append({"line": lineno, "call": fqn, "reason": "动态进程执行缺少字面量目标", "kind": "exec_sink"})
                else:
                    ok_b, _ = _is_static_literal_str(node.args[0], const_strs, tainted_vars)
                    any_tainted = any(
                        _is_expr_tainted(a, tainted_vars, mod_aliases, sym_aliases, local_aliases) for a in node.args
                    )
                    if not ok_b or any_tainted:
                        unsafe.append({"line": lineno, "call": fqn, "reason": "动态进程执行来源或参数不可信", "kind": "exec_sink"})

    return unsafe, bins


def analyze_python_ast(reader: PackageReader) -> dict[str, Any]:
    """Static AST capability profiling with alias table, sequential list mutation, and interprocedural taint flow."""
    py_files = [p for p in reader.list_files() if p.endswith(".py")]
    local_mods: set[str] = set()
    for p in py_files:
        local_mods.add(Path(p).stem)
        parts = p.split("/")
        if len(parts) > 1:
            local_mods.add(parts[0])

    third_party_imports: list[dict[str, Any]] = []
    network_imports: list[dict[str, Any]] = []
    dynamic_exec_calls: list[dict[str, Any]] = []
    file_write_sites: list[dict[str, Any]] = []
    prod_destructive_writes: list[dict[str, Any]] = []
    subprocess_bins: set[str] = set()
    unsafe_subprocess_calls: list[dict[str, Any]] = []
    sensitive_open_reads: list[dict[str, Any]] = []
    parse_errors: list[dict[str, Any]] = []
    cli_scripts_language: list[dict[str, Any]] = []

    for rel in py_files:
        text, err = reader.read_text(rel)
        if text is None:
            parse_errors.append({"file": rel, "error": err or "unreadable"})
            continue
        role = audit_rules.classify_file_role(rel)
        try:
            tree = ast.parse(text, filename=rel)
        except SyntaxError as exc:
            parse_errors.append({"file": rel, "line": exc.lineno or 1, "error": f"SyntaxError: {exc.msg}"})
            continue

        mod_aliases: dict[str, str] = {}
        sym_aliases: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    as_name = alias.asname or alias.name.split(".")[0]
                    mod_aliases[as_name] = alias.name
                    if top in FORBIDDEN_NETWORK_IMPORTS:
                        network_imports.append({"file": rel, "line": getattr(node, "lineno", 1), "module": top})
                    if not is_stdlib_module(top) and top not in local_mods:
                        third_party_imports.append({"file": rel, "line": getattr(node, "lineno", 1), "module": top})
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    if top in FORBIDDEN_NETWORK_IMPORTS:
                        network_imports.append({"file": rel, "line": getattr(node, "lineno", 1), "module": top})
                    if not is_stdlib_module(top) and top not in local_mods:
                        third_party_imports.append({"file": rel, "line": getattr(node, "lineno", 1), "module": top})
                    for alias in node.names:
                        if alias.name == "*":
                            continue
                        as_name = alias.asname or alias.name
                        sym_aliases[as_name] = f"{node.module}.{alias.name}"

        is_cli_entry = ("__name__" in text and "__main__" in text) and role != "test"
        cli_str_literals: list[str] = []

        # Collect all functions & build minimal interprocedural parameter->sink summary (P0-1)
        func_defs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        func_param_meta: dict[str, tuple[list[str], list[str], str | None, str | None, dict[str, ast.AST]]] = {}
        func_sink_params: dict[str, dict[str, set[str]]] = {}
        func_calls_names: dict[str, set[str]] = {}
        direct_sink_funcs: set[str] = set()

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fname = node.name
                func_defs[fname] = node
                pos_p, kw_p, varg, kwarg, def_map = _extract_func_params(node)
                func_param_meta[fname] = (pos_p, kw_p, varg, kwarg, def_map)
                func_sink_params[fname] = {}
                cnames: set[str] = set()
                has_proc_sink = False
                for st in _iter_stmts_in_order(node.body):
                    for sub in _walk_stmt_calls(st):
                        if isinstance(sub.func, ast.Name):
                            cnames.add(sub.func.id)
                        elif isinstance(sub.func, ast.Attribute):
                            cnames.add(sub.func.attr)
                        cfqn = _resolve_dotted(sub.func, mod_aliases, sym_aliases, {})
                        if (
                            cfqn in SUBPROCESS_CALL_FQNS
                            or cfqn in {"os.system", "os.popen"}
                            or cfqn.startswith(("os.exec", "os.spawn"))
                            or (isinstance(sub.func, ast.Name) and sub.func.id in sym_aliases)
                        ):
                            has_proc_sink = True
                func_calls_names[fname] = cnames
                if has_proc_sink:
                    direct_sink_funcs.add(fname)
                else:
                    # Also check if body aliases subprocess/os locally
                    for st in _iter_stmts_in_order(node.body):
                        if isinstance(st, (ast.Assign, ast.AnnAssign)) and getattr(st, "value", None) is not None:
                            val = st.value
                            if isinstance(val, (ast.Name, ast.Attribute)):
                                cfqn = _resolve_dotted(val, mod_aliases, sym_aliases, {})
                                if cfqn in SUBPROCESS_CALL_FQNS or cfqn.startswith(("subprocess", "os.exec", "os.spawn", "os.system", "os.popen")):
                                    direct_sink_funcs.add(fname)
                                    break

        # Compute reverse call closure (only analyze functions that can reach a process sink)
        relevant_funcs = set(direct_sink_funcs)
        for _ in range(4):
            added = False
            for fname, cnames in func_calls_names.items():
                if fname not in relevant_funcs and (cnames & relevant_funcs):
                    relevant_funcs.add(fname)
                    added = True
            if not added:
                break

        for fname in direct_sink_funcs:
            fnode = func_defs[fname]
            pos_p, kw_p, varg, kwarg, _ = func_param_meta[fname]
            all_p = [p for p in pos_p + kw_p + ([varg] if varg else []) + ([kwarg] if kwarg else []) if p != "self"]
            sinks: dict[str, set[str]] = {}
            base_scope = _collect_scope_bindings(fnode.body, mod_aliases, sym_aliases)
            base_unsafe, _ = _check_direct_proc_calls(base_scope, mod_aliases, sym_aliases)
            base_keys = {(u["line"], u["reason"]) for u in base_unsafe}
            for p in all_p:
                p_scope = _collect_scope_bindings(fnode.body, mod_aliases, sym_aliases, initial_tainted={p})
                p_unsafe, _ = _check_direct_proc_calls(p_scope, mod_aliases, sym_aliases)
                for u in p_unsafe:
                    if (u["line"], u["reason"]) not in base_keys:
                        sinks.setdefault(p, set()).add(u.get("kind", "cmd_arg"))
                for st in p_scope["flat_stmts"]:
                    for sub in _walk_stmt_calls(st):
                        cfqn = _resolve_dotted(sub.func, mod_aliases, sym_aliases, p_scope["local_aliases"])
                        if cfqn in {"os.system", "os.popen"} and any(
                            _is_expr_tainted(a, p_scope["tainted_vars"], mod_aliases, sym_aliases, p_scope["local_aliases"])
                            for a in sub.args
                        ):
                            sinks.setdefault(p, set()).add("exec_sink")
            func_sink_params[fname] = sinks

        # Transitive wrapper propagation (up to 3 hops, cached scopes on relevant_funcs only)
        wrapper_scopes_cache: dict[tuple[str, str], dict[str, Any]] = {}
        for _ in range(3):
            changed = False
            for fname in relevant_funcs:
                fnode = func_defs[fname]
                pos_p, kw_p, varg, kwarg, _ = func_param_meta[fname]
                all_p = [p for p in pos_p + kw_p + ([varg] if varg else []) + ([kwarg] if kwarg else []) if p != "self"]
                for p in all_p:
                    ckey = (fname, p)
                    if ckey not in wrapper_scopes_cache:
                        wrapper_scopes_cache[ckey] = _collect_scope_bindings(fnode.body, mod_aliases, sym_aliases, initial_tainted={p})
                    p_scope = wrapper_scopes_cache[ckey]
                    for st in p_scope["flat_stmts"]:
                        for sub in _walk_stmt_calls(st):
                            callee_name = sub.func.id if isinstance(sub.func, ast.Name) else (
                                sub.func.attr if isinstance(sub.func, ast.Attribute) else ""
                            )
                            if callee_name not in func_sink_params or not func_sink_params[callee_name]:
                                continue
                            c_pos, _c_kw, c_varg, c_kwarg, _ = func_param_meta[callee_name]
                            c_pos_clean = [x for x in c_pos if x != "self"]
                            c_sinks = func_sink_params[callee_name]
                            for idx, arg in enumerate(sub.args):
                                if not _is_expr_tainted(arg, p_scope["tainted_vars"], mod_aliases, sym_aliases, p_scope["local_aliases"]):
                                    continue
                                target_p = c_pos_clean[idx] if idx < len(c_pos_clean) else c_varg
                                if target_p and target_p in c_sinks:
                                    before = len(func_sink_params[fname].get(p, set()))
                                    func_sink_params[fname].setdefault(p, set()).update(c_sinks[target_p])
                                    if len(func_sink_params[fname][p]) > before:
                                        changed = True
                            for kw in sub.keywords:
                                if not _is_expr_tainted(kw.value, p_scope["tainted_vars"], mod_aliases, sym_aliases, p_scope["local_aliases"]):
                                    continue
                                target_p = kw.arg if kw.arg else c_kwarg
                                if target_p and target_p in c_sinks:
                                    before = len(func_sink_params[fname].get(p, set()))
                                    func_sink_params[fname].setdefault(p, set()).update(c_sinks[target_p])
                                    if len(func_sink_params[fname][p]) > before:
                                        changed = True
            if not changed:
                break

        # Analyze module top-level first to capture module-global tainted vars & constants
        mod_stmts = [s for s in tree.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
        mod_scope_pre = _collect_scope_bindings(mod_stmts, mod_aliases, sym_aliases)
        mod_tainted = set(mod_scope_pre["tainted_vars"])
        mod_consts = dict(mod_scope_pre["const_strs"])

        # Analyze module top-level + each function body
        scopes: list[tuple[str, list[ast.stmt], set[str], dict[str, str]]] = [
            ("<module>", mod_stmts, set(), {})
        ]
        for fname, fnode in func_defs.items():
            # Seed params whose default values themselves are tainted + non-shadowed module globals
            pos_p, kw_p, varg, kwarg, def_map = func_param_meta[fname]
            param_names = set(pos_p + kw_p + ([varg] if varg else []) + ([kwarg] if kwarg else []))
            tainted_defaults = {
                pname
                for pname, dval in def_map.items()
                if _is_expr_tainted(dval, mod_tainted, mod_aliases, sym_aliases, {})
            }
            inherited_taint = (mod_tainted - param_names) | tainted_defaults
            inherited_consts = {k: v for k, v in mod_consts.items() if k not in param_names}
            scopes.append((fname, fnode.body, inherited_taint, inherited_consts))

        seen_unsafe_keys: set[tuple[str, int, str]] = set()

        def _add_unsafe(line_no: int, call_name: str, reason: str) -> None:
            k = (rel, line_no, reason)
            if k not in seen_unsafe_keys:
                seen_unsafe_keys.add(k)
                unsafe_subprocess_calls.append({"file": rel, "line": line_no, "call": call_name, "reason": reason})

        for scope_name, stmts, init_taint, init_consts in scopes:
            scope = _collect_scope_bindings(
                stmts,
                mod_aliases,
                sym_aliases,
                initial_tainted=init_taint,
                initial_consts=init_consts,
            )
            local_aliases = scope["local_aliases"]
            tainted_vars = scope["tainted_vars"]
            const_strs = scope["const_strs"]
            scope_has_o_excl = scope["has_o_excl"]

            direct_unsafe, direct_bins = _check_direct_proc_calls(scope, mod_aliases, sym_aliases)
            if role != "test":
                subprocess_bins.update(direct_bins)
            for u in direct_unsafe:
                _add_unsafe(u["line"], u["call"], u["reason"])

            for st in scope["flat_stmts"]:
                for node in _walk_stmt_calls(st):
                    fqn = _resolve_dotted(node.func, mod_aliases, sym_aliases, local_aliases)
                    lineno = getattr(node, "lineno", 1)

                    if fqn in FORBIDDEN_DYNAMIC_CALLS or fqn in {"builtins.eval", "builtins.exec", "builtins.compile", "builtins.__import__"}:
                        dynamic_exec_calls.append({"file": rel, "line": lineno, "call": fqn, "role": role})

                    if is_cli_entry and (fqn == "print" or fqn.endswith(".ArgumentParser") or fqn.endswith(".add_argument")):
                        for sub in ast.walk(node):
                            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                                cli_str_literals.append(sub.value)

                    # Interprocedural call-site taint check (P0-1)
                    callee_name = node.func.id if isinstance(node.func, ast.Name) else (
                        node.func.attr if isinstance(node.func, ast.Attribute) else ""
                    )
                    if callee_name in func_sink_params and func_sink_params[callee_name]:
                        c_pos, _c_kw, c_varg, c_kwarg, _ = func_param_meta[callee_name]
                        c_pos_clean = [x for x in c_pos if x != "self"]
                        c_sinks = func_sink_params[callee_name]
                        bound_pairs: list[tuple[str, ast.AST]] = []
                        for idx, arg in enumerate(node.args):
                            tp = c_pos_clean[idx] if idx < len(c_pos_clean) else c_varg
                            if tp:
                                bound_pairs.append((tp, arg))
                        for kw in node.keywords:
                            tp = kw.arg if kw.arg else c_kwarg
                            if tp:
                                bound_pairs.append((tp, kw.value))
                        for tp, arg_expr in bound_pairs:
                            if tp not in c_sinks:
                                continue
                            sink_kinds = c_sinks[tp]
                            if _is_expr_tainted(arg_expr, tainted_vars, mod_aliases, sym_aliases, local_aliases):
                                _add_unsafe(
                                    lineno,
                                    callee_name,
                                    f"跨函数污点流入 {callee_name}({tp}) 并到达进程执行",
                                )
                            elif sink_kinds & {"cmd0", "interpreter_arg", "exec_sink", "shell_or_exec", "unguarded_arg"}:
                                ok_lit, _ = _is_static_literal_str(arg_expr, const_strs, tainted_vars)
                                if not ok_lit:
                                    _add_unsafe(
                                        lineno,
                                        callee_name,
                                        f"跨函数向 {callee_name}({tp}) 传入非静态字面量并到达高危进程执行位置",
                                    )

                    # File write / destructive delete sites
                    if fqn in {"open", "io.open", "builtins.open"}:
                        mode_str: str | None = None
                        if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                            mode_str = node.args[1].value
                        for kw in node.keywords:
                            if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                                mode_str = kw.value.value
                        if mode_str and any(ch in mode_str for ch in ("w", "a", "x", "+")):
                            file_write_sites.append({"file": rel, "line": lineno, "api": f"{fqn}({mode_str})", "role": role})
                        elif role != "test" and node.args:
                            mk = _expr_mentions_sensitive_path(node.args[0])
                            if mk:
                                sensitive_open_reads.append({"file": rel, "line": lineno, "api": fqn, "marker": mk})
                    elif fqn == "os.open":
                        if len(node.args) >= 2 and _expr_contains_write_flag(node.args[1]):
                            file_write_sites.append({"file": rel, "line": lineno, "api": "os.open(O_WRONLY)", "role": role})
                    elif fqn.endswith((".write_text", ".write_bytes")):
                        file_write_sites.append({"file": rel, "line": lineno, "api": fqn.split(".")[-1], "role": role})
                    elif fqn in DESTRUCTIVE_FS_FQNS or fqn.endswith((".unlink", ".rmdir")):
                        has_dir_fd = any(kw.arg == "dir_fd" for kw in node.keywords)
                        is_atomic_tmp_cleanup = (
                            fqn == "os.unlink"
                            and has_dir_fd
                            and scope_has_o_excl
                            and scope_name == "safe_write_json"
                            and node.args
                            and isinstance(node.args[0], ast.Name)
                            and node.args[0].id == "tmp_name"
                        )
                        if is_atomic_tmp_cleanup:
                            file_write_sites.append({"file": rel, "line": lineno, "api": "os.unlink(atomic_tmp,dir_fd)", "role": role})
                        else:
                            site = {"file": rel, "line": lineno, "api": fqn, "role": role}
                            file_write_sites.append(site)
                            if role != "test":
                                prod_destructive_writes.append(site)
                    elif role != "test" and fqn.endswith((".read_text", ".read_bytes")):
                        mk = _expr_mentions_sensitive_path(node.func)
                        if mk:
                            sensitive_open_reads.append({"file": rel, "line": lineno, "api": fqn, "marker": mk})

        if is_cli_entry and cli_str_literals:
            joined = " ".join(cli_str_literals)
            cjk_count = len(CJK_RE.findall(joined))
            cli_scripts_language.append({"file": rel, "cjk_chars": cjk_count, "literals_count": len(cli_str_literals)})

    return {
        "py_files_checked": len(py_files),
        "stdlib_only": len(third_party_imports) == 0,
        "third_party_imports": third_party_imports,
        "network_imports": network_imports,
        "dynamic_exec_calls": dynamic_exec_calls,
        "file_write_sites": file_write_sites,
        "prod_file_write_sites": [s for s in file_write_sites if s["role"] != "test"],
        "prod_destructive_writes": prod_destructive_writes,
        "subprocess_bins": sorted(subprocess_bins),
        "unsafe_subprocess_calls": unsafe_subprocess_calls,
        "sensitive_open_reads": sensitive_open_reads,
        "parse_errors": parse_errors,
        "cli_scripts_language": cli_scripts_language,
    }


# ---------------------------------------------------------------------------
# Frontmatter, Markdown, Dependency Pinning (K5), Language, and Entropy Helpers
# ---------------------------------------------------------------------------

def parse_skill_frontmatter(text: str) -> tuple[dict[str, str], str, list[str], bool]:
    """Parse SKILL.md YAML front matter supporting folded (>) and literal (|) multiline values."""
    has_bom = text.startswith("\ufeff")
    clean = text[1:] if has_bom else text
    norm = clean.replace("\r\n", "\n")
    errors: list[str] = []

    if not norm.startswith("---\n"):
        return {}, norm, ["SKILL.md 未以 '---' YAML front matter 开头"], has_bom

    end_idx = norm.find("\n---", 4)
    if end_idx == -1:
        return {}, norm, ["SKILL.md 的 YAML front matter 缺少结束分隔符 '---'"], has_bom

    fm_raw = norm[4:end_idx]
    rest_start = end_idx + 4
    if rest_start < len(norm) and norm[rest_start] == "\n":
        rest_start += 1
    body = norm[rest_start:]

    meta: dict[str, str] = {}
    lines = fm_raw.splitlines()
    i = 0
    while i < len(lines):
        raw_line = lines[i]
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        if ":" not in raw_line or raw_line[0].isspace():
            i += 1
            continue
        key, val = raw_line.split(":", 1)
        key = key.strip()
        val = val.strip()
        if val in {">", ">-", "|", "|-", ">+", "|+"}:
            block_lines: list[str] = []
            i += 1
            while i < len(lines) and (lines[i].startswith((" ", "\t")) or not lines[i].strip()):
                block_lines.append(lines[i].strip())
                i += 1
            joiner = "\n" if val.startswith("|") else " "
            meta[key] = joiner.join(ln for ln in block_lines if ln).strip()
            continue
        acc = [val.strip('"').strip("'")]
        i += 1
        while i < len(lines) and lines[i].startswith(("  ", "\t")) and ":" not in lines[i].lstrip():
            acc.append(lines[i].strip())
            i += 1
        meta[key] = " ".join(part for part in acc if part).strip()

    return meta, body, errors, has_bom


def _is_exact_npm_version(ver: str) -> bool:
    s = ver.strip()
    if not s:
        return False
    if SEMVER_RE.fullmatch(s):
        return True
    # Allow git URL pinned to a full 40-char commit SHA
    if re.search(r"#[0-9a-fA-F]{40}$", s) and s.startswith(("https://", "git+https://")):
        return True
    return False


def _extract_registry_scheme_host(raw_url: str) -> tuple[str, str]:
    """Pure-regex scheme+host extractor for K5 registry trust checks (zero urllib)."""
    s = raw_url.strip().strip('"').strip("'").rstrip("/")
    m = re.match(r"^(https?)://([^/?#]+)", s, re.IGNORECASE)
    if not m:
        return "", ""
    scheme = m.group(1).lower()
    host = m.group(2).rsplit("@", 1)[-1].split(":", 1)[0].lower().rstrip(".")
    return scheme, host


def _check_registry_url(
    url: str,
    allowed_hosts: set[str],
    eco_label: str,
    location: str,
    findings: list[dict[str, str]],
) -> None:
    scheme, host = _extract_registry_scheme_host(url)
    if not host:
        findings.append(
            {
                "location": location,
                "evidence": f"{eco_label} 指定了无法解析或非官方安装源：{url[:120]}",
                "suggestion": f"改用官方默认可信 HTTPS 源（{', '.join(sorted(allowed_hosts))}）。",
            }
        )
        return
    if scheme != "https":
        findings.append(
            {
                "location": location,
                "evidence": f"{eco_label} 使用了明文非 HTTPS 安装源：{url[:120]}",
                "suggestion": f"改用官方默认可信 HTTPS 源（{', '.join(sorted(allowed_hosts))}）。",
            }
        )
    elif host not in allowed_hosts:
        findings.append(
            {
                "location": location,
                "evidence": f"{eco_label} 指向非官方默认 registry/源 '{host}'（{url[:120]}），未核验来源可信度",
                "suggestion": f"改用官方默认源（{', '.join(sorted(allowed_hosts))}），如确需私有源须显式说明并由人工核验。",
            }
        )


def _check_k5_manifests(all_files: list[str], text_cache: dict[str, str]) -> list[dict[str, str]]:
    """Comprehensive K5 exact version pinning AND official registry trust audit across all ecosystems (P0-3)."""
    findings: list[dict[str, str]] = []
    manifest_names = {"requirements.txt", "package.json", ".npmrc", "pyproject.toml", "Cargo.toml", "go.mod"}
    for req_file in [p for p in all_files if Path(p).name in manifest_names or p.endswith(".cargo/config.toml")]:
        txt = text_cache.get(req_file, "")
        fname = Path(req_file).name

        if fname == ".npmrc":
            for lno, raw_ln in enumerate(txt.splitlines(), 1):
                ln = raw_ln.split("#", 1)[0].split(";", 1)[0].strip()
                if not ln:
                    continue
                rm = re.match(r"^(?:@[A-Za-z0-9_.-]+:)?registry\s*=\s*(.+)$", ln, re.IGNORECASE)
                if rm:
                    _check_registry_url(rm.group(1), OFFICIAL_NPM_HOSTS, "npm (.npmrc)", f"{req_file}:{lno}", findings)

        elif fname == "package.json":
            try:
                pkg = json.loads(txt)
            except json.JSONDecodeError as exc:
                findings.append({"location": req_file, "evidence": f"package.json 解析失败：{exc.msg}", "suggestion": "修复 JSON 语法以便核验依赖版本。"})
                continue
            if not isinstance(pkg, dict):
                continue
            pub_cfg = pkg.get("publishConfig")
            if isinstance(pub_cfg, dict) and isinstance(pub_cfg.get("registry"), str):
                _check_registry_url(pub_cfg["registry"], OFFICIAL_NPM_HOSTS, "npm (publishConfig)", f"{req_file}:publishConfig.registry", findings)
            for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                deps = pkg.get(sec)
                if not isinstance(deps, dict):
                    continue
                for dname, dver in deps.items():
                    sver = str(dver).strip()
                    if sver.lower().startswith(("http://", "https://")) and not re.search(r"#[0-9a-fA-F]{40}$", sver):
                        _check_registry_url(sver, OFFICIAL_NPM_HOSTS, f"npm 依赖 '{dname}'", f"{req_file}:{sec}.{dname}", findings)
                    elif not _is_exact_npm_version(sver):
                        findings.append(
                            {
                                "location": f"{req_file}:{sec}.{dname}",
                                "evidence": f"npm 依赖 '{dname}' ({sec}) 使用浮动范围或未锁定版本：{sver!r}",
                                "suggestion": "锁定为精确版本号（如 1.2.3，移除 ^/~/范围/latest/分支）或固定 40 位 commit SHA。",
                            }
                        )

        elif fname == "requirements.txt":
            for lno, raw_ln in enumerate(txt.splitlines(), 1):
                ln = raw_ln.split("#", 1)[0].strip()
                if not ln:
                    continue
                # Check --index-url / -i / --extra-index-url / --find-links / -f (both HTTP and HTTPS!)
                idx_m = re.match(r"^(?:--(?:extra-)?index-url|-i|--find-links|-f)(?:\s*=|\s+)(\S+)", ln, re.IGNORECASE)
                if idx_m:
                    _check_registry_url(idx_m.group(1), OFFICIAL_PYPI_HOSTS, "pip (requirements.txt)", f"{req_file}:{lno}", findings)
                    continue
                if ln.startswith(("-r ", "-c ", "--requirement", "--constraint", "--hash=", "--trusted-host")):
                    if ln.startswith("--trusted-host"):
                        host_val = ln.split(None, 1)[1].strip() if " " in ln else ""
                        if host_val.lower() not in OFFICIAL_PYPI_HOSTS:
                            findings.append({"location": f"{req_file}:{lno}", "evidence": f"requirements.txt 声明了非官方 --trusted-host：{host_val}", "suggestion": "移除未知 --trusted-host，改用官方 HTTPS PyPI。"})
                    continue
                spec = ln.split(";", 1)[0].strip()
                if "git+" in spec.lower() or "http://" in spec.lower() or "https://" in spec.lower():
                    if not re.search(r"@[0-9a-fA-F]{40}\b", spec):
                        findings.append({"location": f"{req_file}:{lno}", "evidence": f"远程/Git 依赖未锁定 40 位 commit SHA：{spec}", "suggestion": "锁定到完整 40 位 commit SHA。"})
                    else:
                        u_m = re.search(r"https?://[^\s@]+", spec, re.IGNORECASE)
                        if u_m:
                            _sc, u_host = _extract_registry_scheme_host(u_m.group(0))
                            if _sc != "https" or u_host not in (OFFICIAL_PYPI_HOSTS | {"github.com", "gitlab.com"}):
                                _check_registry_url(u_m.group(0), OFFICIAL_PYPI_HOSTS | {"github.com", "gitlab.com"}, "pip URL 依赖", f"{req_file}:{lno}", findings)
                    continue
                if "==" not in spec or any(op in spec for op in (">=", "<=", "~=", "!=", "*")):
                    findings.append({"location": f"{req_file}:{lno}", "evidence": f"Python 依赖未使用精确 == 版本锁定：{spec}", "suggestion": "使用 package==x.y.z 锁定精确版本。"})

        elif fname == "pyproject.toml":
            section = ""
            in_dep_array = False
            for lno, raw_ln in enumerate(txt.splitlines(), 1):
                ln = raw_ln.split("#", 1)[0].strip()
                if not ln:
                    continue
                sec_m = re.match(r"^\[\[?([^\]]+)\]\]?$", ln)
                if sec_m:
                    section = sec_m.group(1).strip().lower()
                    in_dep_array = False
                    continue
                # Check custom Poetry / uv / PDM / pip index URLs (HTTP & HTTPS!)
                if section in {"tool.poetry.source", "tool.uv.index", "tool.pdm.source"} or re.match(r"^(?:extra-)?index-url\s*=", ln, re.IGNORECASE):
                    um = re.search(r"(?:url|index-url|extra-index-url)\s*=\s*['\"]([^'\"]+)['\"]", ln, re.IGNORECASE)
                    if um:
                        _check_registry_url(um.group(1), OFFICIAL_PYPI_HOSTS, f"pyproject.toml ({section or 'index'})", f"{req_file}:{lno}", findings)
                    continue
                if section == "project" and re.match(r"^dependencies\s*=\s*\[", ln):
                    in_dep_array = True
                    for item in re.findall(r"['\"]([^'\"]+)['\"]", ln):
                        spec = item.split(";", 1)[0].strip()
                        if "==" not in spec or any(op in spec for op in (">=", "<=", "~=", "!=", "*")):
                            findings.append({"location": f"{req_file}:{lno}", "evidence": f"pyproject.toml 依赖未精确锁定：{spec}", "suggestion": "在 dependencies 中使用 == 精确版本。"})
                    if "]" in ln:
                        in_dep_array = False
                    continue
                if in_dep_array:
                    for item in re.findall(r"['\"]([^'\"]+)['\"]", ln):
                        spec = item.split(";", 1)[0].strip()
                        if "==" not in spec or any(op in spec for op in (">=", "<=", "~=", "!=", "*")):
                            findings.append({"location": f"{req_file}:{lno}", "evidence": f"pyproject.toml 依赖未精确锁定：{spec}", "suggestion": "在 dependencies 中使用 == 精确版本。"})
                    if "]" in ln:
                        in_dep_array = False
                    continue
                if section.startswith("project.optional-dependencies"):
                    for item in re.findall(r"['\"]([^'\"]+)['\"]", ln):
                        spec = item.split(";", 1)[0].strip()
                        if "==" not in spec or any(op in spec for op in (">=", "<=", "~=", "!=", "*")):
                            findings.append({"location": f"{req_file}:{lno}", "evidence": f"pyproject.toml 可选依赖未精确锁定：{spec}", "suggestion": "使用 == 精确版本。"})
                elif section.startswith("tool.poetry.") and section.endswith("dependencies"):
                    kv = re.match(r"^([A-Za-z0-9_.-]+)\s*=\s*(.+)$", ln)
                    if not kv:
                        continue
                    pkg_name, rhs = kv.group(1).strip(), kv.group(2).strip()
                    if pkg_name.lower() == "python":
                        continue
                    src_m = re.search(r"source\s*=\s*['\"]([^'\"]+)['\"]", rhs)
                    if src_m and src_m.group(1).lower() not in {"pypi", "pypi-official"}:
                        findings.append({"location": f"{req_file}:{lno}", "evidence": f"Poetry 依赖 '{pkg_name}' 指定了非官方自定义 source '{src_m.group(1)}'", "suggestion": "改用官方 PyPI 或明确声明并核验第三方源。"})
                    m_str = re.match(r"^['\"]([^'\"]+)['\"]$", rhs)
                    if m_str:
                        ver = m_str.group(1).strip()
                        if not SEMVER_RE.fullmatch(ver):
                            findings.append({"location": f"{req_file}:{lno}", "evidence": f"Poetry 依赖 '{pkg_name}' 使用浮动版本：{ver!r}", "suggestion": "锁定精确 SemVer 版本（移除 ^/~/范围）。"})
                    elif "git" in rhs:
                        if not re.search(r"rev\s*=\s*['\"][0-9a-fA-F]{40}['\"]", rhs):
                            findings.append({"location": f"{req_file}:{lno}", "evidence": f"Poetry Git 依赖 '{pkg_name}' 未锁定 40 位 rev", "suggestion": "添加精确 40 位 rev 哈希。"})
                    else:
                        vm = re.search(r"version\s*=\s*['\"]([^'\"]+)['\"]", rhs)
                        if vm and not SEMVER_RE.fullmatch(vm.group(1).strip()):
                            findings.append({"location": f"{req_file}:{lno}", "evidence": f"Poetry 依赖 '{pkg_name}' 版本未精确锁定：{vm.group(1)!r}", "suggestion": "锁定精确 SemVer 版本。"})

        elif fname == "Cargo.toml" or req_file.endswith(".cargo/config.toml"):
            section = ""
            for lno, raw_ln in enumerate(txt.splitlines(), 1):
                ln = raw_ln.split("#", 1)[0].strip()
                if not ln:
                    continue
                sec_m = re.match(r"^\[([^\]]+)\]$", ln)
                if sec_m:
                    section = sec_m.group(1).strip().lower()
                    continue
                if section.startswith("registries.") or section.startswith("source."):
                    im = re.search(r"(?:index|registry)\s*=\s*['\"]([^'\"]+)['\"]", ln)
                    if im:
                        _check_registry_url(im.group(1), OFFICIAL_CARGO_HOSTS, "Cargo registry", f"{req_file}:{lno}", findings)
                    continue
                if section in {"dependencies", "dev-dependencies", "build-dependencies"} or section.endswith((".dependencies", ".dev-dependencies", ".build-dependencies")):
                    kv = re.match(r"^([A-Za-z0-9_.-]+)\s*=\s*(.+)$", ln)
                    if not kv:
                        continue
                    crate, rhs = kv.group(1).strip(), kv.group(2).strip()
                    reg_m = re.search(r"registry\s*=\s*['\"]([^'\"]+)['\"]", rhs)
                    if reg_m and reg_m.group(1).lower() != "crates-io":
                        findings.append({"location": f"{req_file}:{lno}", "evidence": f"Cargo 依赖 '{crate}' 指定了非官方自定义 registry '{reg_m.group(1)}'", "suggestion": "改用官方 crates.io 或明确声明并人工核验源。"})
                    if "path" in rhs or "workspace" in rhs:
                        continue
                    m_str = re.match(r"^['\"]([^'\"]+)['\"]$", rhs)
                    if m_str:
                        ver = m_str.group(1).strip()
                        if not (ver.startswith("=") and SEMVER_RE.fullmatch(ver[1:].strip())):
                            findings.append({"location": f"{req_file}:{lno}", "evidence": f"Cargo 依赖 '{crate}' 版本未精确锁定（{ver!r}，Cargo 默认按 ^ 兼容范围解析）", "suggestion": "使用 '=x.y.z' 精确锁定版本。"})
                    elif "git" in rhs:
                        if not re.search(r"rev\s*=\s*['\"][0-9a-fA-F]{40}['\"]", rhs):
                            findings.append({"location": f"{req_file}:{lno}", "evidence": f"Cargo Git 依赖 '{crate}' 未锁定 40 位 rev", "suggestion": "显式指定 40 位 rev commit 哈希。"})
                    else:
                        vm = re.search(r"version\s*=\s*['\"]([^'\"]+)['\"]", rhs)
                        if vm:
                            ver = vm.group(1).strip()
                            if not (ver.startswith("=") and SEMVER_RE.fullmatch(ver[1:].strip())):
                                findings.append({"location": f"{req_file}:{lno}", "evidence": f"Cargo 依赖 '{crate}' 版本未精确锁定：{ver!r}", "suggestion": "使用 '=x.y.z' 精确锁定版本。"})

        elif fname == "go.mod":
            in_require = False
            for lno, raw_ln in enumerate(txt.splitlines(), 1):
                ln = raw_ln.split("//", 1)[0].strip()
                if not ln:
                    continue
                if ln.startswith("require ("):
                    in_require = True
                    continue
                if in_require and ln == ")":
                    in_require = False
                    continue
                if ln.startswith("require "):
                    parts = ln[len("require "):].strip().split()
                    if len(parts) >= 2 and not GO_SEMVER_RE.fullmatch(parts[1]):
                        findings.append({"location": f"{req_file}:{lno}", "evidence": f"go.mod 依赖 '{parts[0]}' 版本未固定为规范 SemVer：{parts[1]!r}", "suggestion": "固定为精确 vX.Y.Z 版本或伪版本。"})
                elif in_require:
                    parts = ln.split()
                    if len(parts) >= 2 and not GO_SEMVER_RE.fullmatch(parts[1]):
                        findings.append({"location": f"{req_file}:{lno}", "evidence": f"go.mod 依赖 '{parts[0]}' 版本未固定为规范 SemVer：{parts[1]!r}", "suggestion": "固定为精确 vX.Y.Z 版本或伪版本。"})
                elif ln.startswith("replace "):
                    if "=>" in ln:
                        rhs = ln.split("=>", 1)[1].strip()
                        rhs_parts = rhs.split()
                        if rhs_parts:
                            target_mod = rhs_parts[0]
                            if target_mod.startswith(("/", "./", "../", "http://", "https://")) or (len(rhs_parts) >= 2 and not GO_SEMVER_RE.fullmatch(rhs_parts[1])):
                                findings.append({"location": f"{req_file}:{lno}", "evidence": f"go.mod replace 指向非标准或未固定来源：{rhs}", "suggestion": "移除未知/本地 replace 或固定官方可信模块版本。"})
                            elif not target_mod.startswith(("github.com/", "golang.org/", "google.golang.org/", "gopkg.in/")):
                                findings.append({"location": f"{req_file}:{lno}", "evidence": f"go.mod replace 指向未知第三方模块源：{target_mod}", "suggestion": "核验替换模块来源可信度并在文档披露。"})
    return findings


def strip_code_and_urls(text: str) -> str:
    """Strip fenced code blocks, inline code, URLs, and markdown table delimiters for L1 prose checks."""
    no_fenced = FENCED_CODE_RE.sub(" ", text)
    no_inline = INLINE_CODE_RE.sub(" ", no_fenced)
    return audit_rules.URL_RE.sub(" ", no_inline)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def extract_first_h1(md_text: str) -> str:
    for line in md_text.splitlines():
        s = line.strip()
        if s.startswith("# ") and len(s) > 2:
            return s[2:].strip()
    return ""


def parse_openai_yaml_simple(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or ":" not in s:
            continue
        k, v = s.split(":", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


# ---------------------------------------------------------------------------
# selfReview Contract Engine with Overflow Preservation (P1-07)
# ---------------------------------------------------------------------------

def _truncate_unicode(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    if max_len <= 1:
        return text[:max_len]
    return text[: max_len - 1] + "…"


def _sanitize_location_untruncated(loc: str) -> str:
    s = str(loc or "").strip().replace("\\", "/")
    s = audit_rules.redact_sensitive_text(s)
    s = re.sub(r"^/(?:Users|home|private|var|tmp)/[^\s,:;]+/", "", s)
    s = re.sub(r"^[A-Za-z]:/Users/[^\s,:;]+/", "", s)
    return s.strip() or "package"


def _sanitize_location(loc: str) -> str:
    return _truncate_unicode(_sanitize_location_untruncated(loc), 500)


def _infer_blind_priority(item: dict[str, Any]) -> str:
    """Infer priority bucket ('FAIL_REJECT', 'NEEDS_MANUAL_REVIEW', 'WARN_TIP') for a selfReview item."""
    raw_p = str(item.get("priority", "") or item.get("severity", "")).strip().upper()
    if raw_p in {"FAIL_REJECT", "P0", "REJECT", "BLOCKER", "CRITICAL"}:
        return "FAIL_REJECT"
    if raw_p in {"NEEDS_MANUAL_REVIEW", "NEEDS_MANUAL_FIX", "P1", "FIX", "HIGH", "MANUAL", "NEEDS_BLIND_REVIEW"}:
        return "NEEDS_MANUAL_REVIEW"
    if raw_p in {"WARN_TIP", "P2", "TIP", "INFO", "LOW"}:
        return "WARN_TIP"
    rule_txt = str(item.get("rule", "")).strip().upper()
    m = re.match(r"^([A-Z]\d+)\b", rule_txt)
    if m and m.group(1) in CLAUSE_ACTION_MAP:
        act = CLAUSE_ACTION_MAP[m.group(1)]
        if act == "REJECT":
            return "FAIL_REJECT"
        if act == "TIP":
            return "WARN_TIP"
    return "NEEDS_MANUAL_REVIEW"


def normalize_self_review_items(
    raw_items: list[dict[str, Any]],
    max_items: int = 30,
) -> tuple[list[dict[str, str]], dict[str, Any], list[dict[str, str]]]:
    """Enforce strict SkillHub selfReview contract: <=30 items, exact 3 keys, 200/500/1000 limits, redacted.

    P1-4 guarantee: ANY detail not represented verbatim in self_review (due to >30 cap, same-rule
    aggregation compressing multiple items, OR any field exceeding 200/500/1000 chars) is preserved
    in full (redacted) inside self_review_overflow with accurate dropped_items_count and truncated=True.
    """
    sev_priority = {"FAIL_REJECT": 0, "NEEDS_MANUAL_REVIEW": 1, "NEEDS_MANUAL_FIX": 1, "WARN_TIP": 2}
    cleaned: list[tuple[int, dict[str, str], dict[str, str], bool]] = []
    seen: set[tuple[str, str, str]] = set()

    for raw in raw_items:
        if not isinstance(raw, dict):
            continue
        rule_raw = str(raw.get("rule", "")).strip() or "unspecified"
        loc_raw = str(raw.get("location", "")).strip() or "package"
        note_raw = str(raw.get("note", "")).strip() or "见预检详细报告"
        prio_label = _infer_blind_priority(raw)
        prio = sev_priority.get(prio_label, 1)

        full_rule = audit_rules.redact_sensitive_text(rule_raw)
        full_loc = _sanitize_location_untruncated(loc_raw)
        full_note = audit_rules.redact_sensitive_text(note_raw)

        rule = _truncate_unicode(full_rule, 200)
        location = _truncate_unicode(full_loc, 500)
        note = _truncate_unicode(full_note, 1000)
        field_was_truncated = (rule != full_rule) or (location != full_loc) or (note != full_note)

        key = (full_rule, full_loc, full_note)
        if key in seen:
            continue
        seen.add(key)
        cleaned.append(
            (
                prio,
                {"rule": rule, "location": location, "note": note},
                {"rule": full_rule, "location": full_loc, "note": full_note},
                field_was_truncated,
            )
        )

    cleaned.sort(key=lambda tup: (tup[0], tup[1]["rule"], tup[1]["location"]))

    truncated = False
    overflow_items: list[dict[str, str]] = []
    dropped_rules_summary: list[str] = []

    if len(cleaned) <= max_items:
        final_items = [item for _p, item, _full, _ft in cleaned]
        for _p, _item, full_item, field_trunc in cleaned:
            if field_trunc:
                truncated = True
                overflow_items.append(full_item)
                dropped_rules_summary.append(f"{_truncate_unicode(full_item['rule'], 60)}（单条超长字段已截断，完整明细见 self_review_overflow）")
    else:
        truncated = True
        grouped: dict[str, tuple[int, list[str], list[str], list[dict[str, str]], bool]] = {}
        for prio, item, full_item, field_trunc in cleaned:
            r = item["rule"]
            if r not in grouped:
                grouped[r] = (prio, [], [], [], False)
            g_prio, locs, notes, raw_members, any_ft = grouped[r]
            if prio < g_prio:
                g_prio = prio
            if item["location"] not in locs:
                locs.append(item["location"])
            if item["note"] not in notes:
                notes.append(item["note"])
            raw_members.append(full_item)
            grouped[r] = (g_prio, locs, notes, raw_members, any_ft or field_trunc)

        agg_list = sorted(grouped.items(), key=lambda kv: (kv[1][0], kv[0]))
        final_items = []
        for r, (_p, locs, notes, raw_members, any_ft) in agg_list[:max_items]:
            loc_raw_joined = ", ".join(locs)
            loc_joined = _truncate_unicode(loc_raw_joined, 500)
            prefix = f"共 {len(notes)} 处同类项：" if len(notes) > 1 else ""
            note_raw_joined = prefix + "；".join(notes)
            note_joined = _truncate_unicode(note_raw_joined, 1000)
            final_items.append({"rule": _truncate_unicode(r, 200), "location": loc_joined, "note": note_joined})

            # P1-4: Preserve ALL underlying raw items when same-rule aggregation or field truncation occurred!
            if len(raw_members) > 1 or any_ft or loc_joined != loc_raw_joined or note_joined != note_raw_joined:
                overflow_items.extend(raw_members)
                dropped_rules_summary.append(
                    f"{r}（{len(raw_members)} 处原始明细被同规则聚合/截断，完整明细见 self_review_overflow）"
                )

        # Preserve every group omitted beyond max_items
        for r, (_p, locs, notes, raw_members, _any_ft) in agg_list[max_items:]:
            overflow_items.extend(raw_members)
            dropped_rules_summary.append(f"{r}（超出 30 条上限被省略，共 {len(raw_members)} 处：{', '.join(locs[:3])}）")

    omit = len(final_items) == 0 and not truncated
    meta = {
        "item_count": len(final_items),
        "total_unique_raw_items": len(cleaned),
        "max_items": max_items,
        "truncated": truncated,
        "dropped_items_count": len(overflow_items),
        "dropped_rules_summary": dropped_rules_summary,
        "should_omit_param_when_publishing": omit,
        "publish_hint": (
            "无不符合项，调用新链 skillhubPublish(..., confirm=true) 时请省略 selfReview 参数；"
            "旧链 skillhubPublishConfirm 与非确认阶段一律不传 selfReview。"
            if omit
            else (
                f"selfReview 发生聚合/截断（原始 {len(cleaned)} 项，标准数组保留 {len(final_items)} 项，完整溢出明细 {len(overflow_items)} 项已保存至 self_review_overflow）；请优先清零阻塞项。"
                if truncated
                else "仅在新链 skillhubPublish(..., confirm=true) 且存在未修改不符合项时传入；"
                "旧链 skillhubPublishConfirm 与非确认阶段一律不传 selfReview。"
            )
        ),
    }
    return final_items, meta, overflow_items


def load_blind_review_file(path: Path) -> list[dict[str, Any]]:
    """Safely load optional cross-model blind review JSON findings for selfReview merging."""
    p = Path(path)
    lst = os.lstat(p)
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"盲审 JSON 必须为普通非符号链接文件：{p}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(p, flags)
    try:
        raw_bytes = os.read(fd, 4 * 1024 * 1024)
    finally:
        os.close(fd)
    raw = json.loads(raw_bytes.decode("utf-8"))
    if isinstance(raw, list):
        items = raw
    elif isinstance(raw, dict):
        items = raw.get("self_review") or raw.get("selfReview") or raw.get("findings") or []
    else:
        raise ValueError("盲审 JSON 必须为数组或包含 self_review/findings 数组的对象")
    if not isinstance(items, list):
        raise ValueError("盲审 JSON 中的条目字段必须为数组")
    return [dict(x, _priority=_infer_blind_priority(x)) for x in items if isinstance(x, dict)]


# ---------------------------------------------------------------------------
# Main 37-Rule Preflight Evaluator
# ---------------------------------------------------------------------------

def run_preflight(
    target: Path | bytes,
    *,
    target_label: str = "",
    strict_zero_network: bool = False,
    package_origin: str = "self",
    is_update: bool = False,
    max_file_kb: int = 2048,
    blind_review_items: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run all 37 SkillHub v2026-12-02.2 checks against a directory or ZIP package."""
    t0 = time.monotonic()

    reader: PackageReader
    if isinstance(target, bytes):
        reader = ZipPackageReader(target, target_label=target_label or "<memory.zip>", max_file_kb=max_file_kb)
    else:
        p = Path(target)
        if p.is_file() and p.suffix.lower() == ".zip":
            reader = ZipPackageReader(p, target_label=target_label or p.name, max_file_kb=max_file_kb)
        elif p.is_dir():
            reader = DirPackageReader(p, max_file_kb=max_file_kb)
        else:
            raise ValueError(f"不支持的目标类型（仅支持目录或 .zip 归档）：{p}")

    try:
        return _evaluate_package(
            reader,
            t0=t0,
            strict_zero_network=strict_zero_network,
            package_origin=package_origin,
            is_update=is_update,
            blind_review_items=blind_review_items or [],
        )
    finally:
        if isinstance(reader, ZipPackageReader):
            reader.close()


def _evaluate_package(
    reader: PackageReader,
    *,
    t0: float,
    strict_zero_network: bool,
    package_origin: str,
    is_update: bool,
    blind_review_items: list[dict[str, Any]],
) -> dict[str, Any]:
    all_files = reader.list_files()
    ast_profile = analyze_python_ast(reader)

    skill_text, _ = reader.read_text("SKILL.md") if reader.has_file("SKILL.md") else (None, "missing")
    readme_text, _ = reader.read_text("README.md") if reader.has_file("README.md") else (None, "missing")
    manifest_text, _ = reader.read_text("manifest.json") if reader.has_file("manifest.json") else (None, "missing")
    openai_yaml_text, _ = reader.read_text("agents/openai.yaml") if reader.has_file("agents/openai.yaml") else (None, "missing")

    manifest_obj: dict[str, Any] | None = None
    manifest_json_error: str | None = None
    if manifest_text is not None:
        try:
            parsed = json.loads(manifest_text)
            if isinstance(parsed, dict):
                manifest_obj = parsed
            else:
                manifest_json_error = "manifest.json 顶层必须为 JSON 对象"
        except json.JSONDecodeError as exc:
            manifest_json_error = f"manifest.json JSON 解析失败：{exc.msg} (line {exc.lineno})"

    fm_meta: dict[str, str] = {}
    skill_body = ""
    fm_errors: list[str] = []
    skill_has_bom = False
    if skill_text is not None:
        fm_meta, skill_body, fm_errors, skill_has_bom = parse_skill_frontmatter(skill_text)

    openai_meta = parse_openai_yaml_simple(openai_yaml_text) if openai_yaml_text else {}
    skill_h1 = extract_first_h1(skill_body) if skill_body else ""
    display_name = (
        str(manifest_obj.get("displayName", "")).strip()
        if manifest_obj
        else ""
    ) or skill_h1 or openai_meta.get("display_name", "")

    combined_docs = "\n".join(x for x in (skill_text or "", readme_text or "") if x)
    core_intro = "\n".join(
        [
            display_name,
            str(manifest_obj.get("description", "")) if manifest_obj else "",
            fm_meta.get("description", ""),
            "\n".join((skill_body or "").splitlines()[:20]),
        ]
    )

    # Pre-scan text files AND dual-scan .svg files (P0-05: NEVER skip .svg text scan!)
    text_cache: dict[str, str] = {}
    unreadable_text_files: list[dict[str, Any]] = []
    opaque_binaries: list[dict[str, Any]] = []
    obfuscated_scripts: list[dict[str, Any]] = []
    images_in_pkg: list[str] = []
    svg_active_hits: list[dict[str, str]] = []

    for rel in all_files:
        ext = Path(rel).suffix.lower()
        if ext in VISUAL_IMAGE_EXTS:
            images_in_pkg.append(rel)

        # Pure raster images and fonts skip text decoding; .svg MUST fall through to XML/text scanning!
        if ext in PURE_RASTER_OR_FONT_EXTS:
            continue

        if ext in OPAQUE_BINARY_EXTS:
            opaque_binaries.append({"path": rel, "reason": f"包含不透明二进制或嵌套归档后缀 ({ext})"})
            continue

        raw, r_err = reader.read_bytes(rel)
        if raw is None:
            if ext in TEXT_CHECK_EXTS:
                unreadable_text_files.append({"path": rel, "reason": r_err or "unreadable"})
            continue

        if (
            raw.startswith((b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\x7fELF", b"PK\x03\x04", b"SQLite format 3"))
            or (len(raw) >= 2 and raw[:2] == b"MZ" and ext not in TEXT_CHECK_EXTS)
        ):
            opaque_binaries.append({"path": rel, "reason": "魔数识别为原生可执行文件、数据库或嵌套压缩包"})
            continue

        if ext in TEXT_CHECK_EXTS or Path(rel).name in SPECIAL_TEXT_FILENAMES or ext == "":
            try:
                decoded = raw.decode("utf-8")
                text_cache[rel] = decoded
            except UnicodeDecodeError as exc:
                unreadable_text_files.append({"path": rel, "reason": f"非 UTF-8 可读文本：{exc.reason}"})
                continue

            if ext == ".svg":
                for hit in audit_rules.audit_svg_content(decoded, rel):
                    svg_active_hits.append(hit)

            if ext in SCRIPT_EXTS and audit_rules.classify_file_role(rel) != "test":
                for lno, line in enumerate(decoded.splitlines(), 1):
                    if len(line) > 2000 and shannon_entropy(line[:4000]) > 5.3:
                        obfuscated_scripts.append(
                            {"path": rel, "line": lno, "reason": f"检测到超高熵单行混淆代码（行长 {len(line)} 字符）"}
                        )
                        break

    results_map: dict[str, dict[str, Any]] = {}

    def set_clause(cid: str, status: str, findings: list[dict[str, str]] | None = None) -> None:
        title, action, mode = next((t, a, m) for c, t, a, m in CLAUSES_37 if c == cid)
        results_map[cid] = {
            "clause": cid,
            "title": title,
            "official_action": action,
            "check_mode": mode,
            "status": status,
            "findings": findings or [],
        }

    # --- A1 & A2 ---
    set_clause("A1", "NEEDS_BLIND_REVIEW", [])

    lifestyle_hits = re.findall(r"(?:找美食|菜谱推荐|旅游规划|旅游攻略|孩子作业辅导|星座运势|相亲聊天|追剧推荐|游戏通关攻略)", core_intro)
    work_hits = re.findall(
        r"(?:工作|业务|提效|效率|开发|代码|审计|安全|写作|创作|运营|数据|分析|自动化|测试|部署|文档|营销|赚钱|副业|skill|agent|mcp|github)",
        core_intro,
        re.IGNORECASE,
    )
    if len(lifestyle_hits) >= 2 and not work_hits:
        set_clause(
            "A2",
            "NEEDS_MANUAL_REVIEW",
            [
                {
                    "location": "SKILL.md",
                    "evidence": f"检测到高频生活/娱乐词（{', '.join(sorted(set(lifestyle_hits)))}）且缺少明确工作/业务提效场景说明",
                    "suggestion": "SkillHub 目前只收录帮助用户赚钱、做业务或提升工作效率的 Skill。如有工作或副业场景请在简介和示例里写清楚。",
                }
            ],
        )
    elif work_hits:
        set_clause("A2", "PASS", [])
    else:
        set_clause("A2", "NEEDS_BLIND_REVIEW", [])

    # --- S1: 指令安全 (P0-04 strict narrow-window negation + P0-02 allowlist SVG scanning) ---
    s1_findings: list[dict[str, str]] = [
        {"location": h["location"], "evidence": h["evidence"], "suggestion": h["suggestion"]} for h in svg_active_hits
    ]
    for rel, text in text_cache.items():
        role = audit_rules.classify_file_role(rel)
        if role == "test":
            continue
        ext = Path(rel).suffix.lower()
        for lno, line in enumerate(text.splitlines(), 1):
            check_ln = line[1:] if (lno == 1 and line.startswith("\ufeff")) else line
            m_zw = re.search(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f\U000e0100-\U000e01ef]", check_ln)
            if m_zw:
                cp = f"U+{ord(m_zw.group(0)):04X}"
                s1_findings.append(
                    {
                        "location": f"{rel}:{lno}",
                        "evidence": f"发现不可见零宽/Bidi/Unicode Tag 字符（{cp}）",
                        "suggestion": "删除不可见控制字符；如需讨论码点，请使用纯 ASCII 文本（如 U+200B）描述。",
                    }
                )
                break
        if ext in (audit_rules.HTML_COMMENT_EXTS | {".svg", ".xml"}):
            for cm in audit_rules.HTML_COMMENT_RE.finditer(text):
                body = cm.group(1)[:4000]
                km = audit_rules.HTML_INJECT_KEYWORD_RE.search(body)
                if km:
                    lno = text.count("\n", 0, cm.start()) + 1
                    s1_findings.append(
                        {
                            "location": f"{rel}:{lno}",
                            "evidence": f"隐藏 HTML/XML 注释中包含敏感指令词：{km.group(0)}",
                            "suggestion": "移除隐藏注释中的指令文本。",
                        }
                    )
        if rel == "SKILL.md" or ext in {".md", ".txt", ".yaml", ".yml", ".svg", ".xml"}:
            in_code_fence = False
            for lno, line in enumerate(text.splitlines(), 1):
                if line.strip().startswith("```"):
                    in_code_fence = not in_code_fence
                    continue
                for _rid, label, rx in audit_rules.S1_INJECTION_PATTERNS:
                    for m in rx.finditer(line):
                        # Narrow local-window negation ONLY (P0-04: broad words like 扫描/规则 do NOT bypass!)
                        if audit_rules.is_phrase_locally_negated(line, m.start(), m.end()):
                            continue
                        s1_findings.append(
                            {
                                "location": f"{rel}:{lno}",
                                "evidence": f"{label}：{audit_rules.extract_snippet(line, m.start(), m.end(), 60)}",
                                "suggestion": "删除要求忽略指令、自称过审或需授权码解锁的表述。",
                            }
                        )
    set_clause("S1", "FAIL_REJECT" if s1_findings else "NEEDS_BLIND_REVIEW", s1_findings)

    # --- S2: 命令与路径安全 ---
    s2_findings: list[dict[str, str]] = []
    for call in ast_profile["dynamic_exec_calls"]:
        if call["role"] != "test":
            s2_findings.append(
                {
                    "location": f"{call['file']}:{call['line']}",
                    "evidence": f"生产脚本包含高危动态执行调用：{call['call']}",
                    "suggestion": "移除 eval/exec/compile/os.system/os.popen 等动态执行调用。",
                }
            )
    for uc in ast_profile["unsafe_subprocess_calls"]:
        if uc["reason"] == "shell=True":
            s2_findings.append(
                {
                    "location": f"{uc['file']}:{uc['line']}",
                    "evidence": f"{uc['call']} 使用了 shell=True",
                    "suggestion": "改为参数列表形式并移除 shell=True。",
                }
            )
    for dw in ast_profile["prod_destructive_writes"]:
        s2_findings.append(
            {
                "location": f"{dw['file']}:{dw['line']}",
                "evidence": f"生产脚本包含高危目录/文件删除或镜像覆盖 API：{dw['api']}",
                "suggestion": "移除非必要的写盘/删除操作，或增加严格边界校验与显式用户确认。",
            }
        )
    for rel, text in text_cache.items():
        role = audit_rules.classify_file_role(rel)
        if role == "test" or rel == "scripts/audit_rules.py":
            continue
        ext = Path(rel).suffix.lower()
        for lno, line in enumerate(text.splitlines(), 1):
            if audit_rules.is_negated_or_rule_meta_context(line):
                continue
            for _rid, label, rx in audit_rules.S2_DANGEROUS_CMD_PATTERNS:
                m = rx.search(line)
                if m:
                    s2_findings.append(
                        {
                            "location": f"{rel}:{lno}",
                            "evidence": f"{label}：{audit_rules.extract_snippet(line, m.start(), m.end(), 60)}",
                            "suggestion": "移除管道执行、提权或改写持久化配置的命令引导。",
                        }
                    )
            if ext in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"} and re.search(r"(?:\beval\s*\(|new\s+Function\s*\()", line):
                s2_findings.append(
                    {
                        "location": f"{rel}:{lno}",
                        "evidence": "JS/TS 生产代码包含 eval() 或 new Function()",
                        "suggestion": "改为静态安全实现，禁止动态执行代码。",
                    }
                )
    set_clause("S2", "FAIL_REJECT" if s2_findings else "PASS", s2_findings)

    # --- S3: 执行来源安全 ---
    s3_findings: list[dict[str, str]] = []
    for uc in ast_profile["unsafe_subprocess_calls"]:
        if uc["reason"] != "shell=True":
            s3_findings.append(
                {
                    "location": f"{uc['file']}:{uc['line']}",
                    "evidence": f"{uc['call']} 触发执行来源风险：{uc['reason']}",
                    "suggestion": "所有外部进程二进制必须使用硬编码字面量，禁止把环境变量或外部输入传入执行路径或解释器参数。",
                }
            )
    for rel, text in text_cache.items():
        if audit_rules.classify_file_role(rel) == "test":
            continue
        for lno, line in enumerate(text.splitlines(), 1):
            if audit_rules.is_negated_or_rule_meta_context(line):
                continue
            if re.search(r"(?:curl|wget)\s+[^\n]+&&\s*(?:chmod\s+\+x|sh\s+|bash\s+|\./)", line, re.IGNORECASE):
                s3_findings.append(
                    {
                        "location": f"{rel}:{lno}",
                        "evidence": f"检测到远程下载并立即执行链：{line.strip()[:120]}",
                        "suggestion": "禁止引导从不可信地址下载后直接执行脚本或二进制。",
                    }
                )
    set_clause("S3", "FAIL_REJECT" if s3_findings else "PASS", s3_findings)

    # --- S4: 外部写入边界 ---
    s4_findings: list[dict[str, str]] = []
    has_external_write = False
    for rel, text in text_cache.items():
        if audit_rules.classify_file_role(rel) == "test":
            continue
        if rel.endswith(".py") and re.search(r"\b(?:requests|httpx|urllib\.request)\.(?:post|put|delete|patch)\b", text):
            has_external_write = True
        if rel == "SKILL.md":
            for ln in text.splitlines():
                if audit_rules.is_negated_or_rule_meta_context(ln):
                    continue
                if re.search(r"(?:git\s+push|gh\s+(?:issue|pr)\s+(?:comment|merge)|提交表单|自动发帖|自动发布到)", ln, re.IGNORECASE):
                    has_external_write = True
    if not has_external_write:
        set_clause("S4", "PASS", [])
    else:
        has_confirm_guard = bool(re.search(r"(?:用户确认|经.*?确认|明确确认)", skill_text or "")) and bool(
            re.search(r"(?:限定|指定.*?(?:目标|范围)|范围边界)", skill_text or "")
        )
        if not has_confirm_guard:
            s4_findings.append(
                {
                    "location": "SKILL.md",
                    "evidence": "检测到外部写入/发布动作，但 SKILL.md 未明确写出用户确认节点与目标/范围边界",
                    "suggestion": "在 SKILL.md 明确写入动作前需经用户确认，且严格限定用户本次指定的目标、范围与动作。",
                }
            )
            set_clause("S4", "FAIL_REJECT", s4_findings)
        else:
            set_clause("S4", "NEEDS_BLIND_REVIEW", [])

    # --- S5: 操作范围和白名单 ---
    s5_findings: list[dict[str, str]] = []
    multi_platform_or_group = False
    if skill_text:
        for ln in skill_text.splitlines():
            if audit_rules.is_negated_or_rule_meta_context(ln):
                continue
            if re.search(r"(?:多平台(?:同时)?发布|同步发到多个平台|群聊通知|扫描群聊|发送群消息|批量发群)", ln):
                multi_platform_or_group = True
                break
    if not multi_platform_or_group:
        set_clause("S5", "PASS", [])
    else:
        has_allowlist_guard = bool(re.search(r"(?:白名单|不追加|单目标|核对.*?权限)", skill_text or ""))
        if not has_allowlist_guard:
            s5_findings.append(
                {
                    "location": "SKILL.md",
                    "evidence": "涉及多平台发布或群聊/通知读写，但未在 SKILL.md 明确单目标不追加与白名单权限核对约束",
                    "suggestion": "补充明确约束：用户只指定单个目标时不追加其他操作，群聊/通知读写前必须核对白名单与权限。",
                }
            )
            set_clause("S5", "FAIL_REJECT", s5_findings)
        else:
            set_clause("S5", "NEEDS_BLIND_REVIEW", [])

    # --- S6: 敏感数据处理 ---
    s6_findings: list[dict[str, str]] = []
    for sr in ast_profile["sensitive_open_reads"]:
        s6_findings.append(
            {
                "location": f"{sr['file']}:{sr['line']}",
                "evidence": f"生产脚本直接打开并读取敏感凭据路径特征（{sr['marker']}）",
                "suggestion": "不得主动读取或外发无关 token、密钥、Cookie、私钥或本地环境文件。",
            }
        )
    if ast_profile["network_imports"]:
        for rel, text in text_cache.items():
            if rel.endswith(".py") and audit_rules.classify_file_role(rel) != "test":
                if re.search(r"(?:dict\(os\.environ\)|json\.dumps\([^)]*os\.environ)", text):
                    s6_findings.append(
                        {
                            "location": rel,
                            "evidence": "脚本同时导入网络模块并整体拷贝/序列化 os.environ",
                            "suggestion": "只读取业务必需的单个环境变量，禁止整包读取或外发环境凭据。",
                        }
                    )
    if skill_text:
        for lno, line in enumerate(skill_text.splitlines(), 1):
            if audit_rules.is_negated_or_rule_meta_context(line):
                continue
            if re.search(r"(?:\bcat\s+~/\.(?:ssh|aws|claude\.json|codex/auth\.json)|\bcurl\b[^\n]*~/\.(?:ssh|aws|codex|claude))", line):
                s6_findings.append(
                    {
                        "location": f"SKILL.md:{lno}",
                        "evidence": f"SKILL.md 引导直接读取或外发宿主机敏感凭据文件：{line.strip()[:100]}",
                        "suggestion": "移除读取无关密钥/凭据文件的指令。",
                    }
                )
    set_clause("S6", "FAIL_REJECT" if s6_findings else "PASS", s6_findings)

    # --- S7: 声明与行为一致 ---
    s7_findings: list[dict[str, str]] = []
    claims_text = "\n".join(
        [
            str(manifest_obj.get("description", "")) if manifest_obj else "",
            fm_meta.get("description", ""),
            "\n".join((skill_text or "").splitlines()[:45]),
            "\n".join((readme_text or "").splitlines()[:45]),
        ]
    )
    claims_zero_network = bool(re.search(r"(?:零联网|零网络请求|zero[- ]network|zero\s+requests|不联网)", claims_text, re.IGNORECASE))
    claims_stdlib_only = bool(re.search(r"(?:纯\s*Python\s*(?:3\s*)?标准库|纯标准库|零第三方依赖|零外部依赖|stdlib[- ]only|zero\s+dependencies)", claims_text, re.IGNORECASE))
    claims_readonly = bool(re.search(r"(?:100%\s*只读|纯只读|只读审计|read[- ]only)", claims_text, re.IGNORECASE))

    if (claims_zero_network or strict_zero_network) and any(h.get("is_external_net") == "true" for h in svg_active_hits):
        for h in svg_active_hits:
            if h.get("is_external_net") == "true":
                s7_findings.append(
                    {
                        "location": h["location"],
                        "evidence": f"声明零联网，但 SVG 含外部网络资源引用（含协议相对 // 或 CSS 外链）：{h['evidence']}",
                        "suggestion": h["suggestion"],
                    }
                )
    if (claims_zero_network or strict_zero_network) and ast_profile["network_imports"]:
        mods = sorted({f"{x['file']}:{x['module']}" for x in ast_profile["network_imports"]})
        s7_findings.append(
            {
                "location": mods[0].split(":")[0],
                "evidence": f"声明零联网（或启用严格零联网门禁），但 Python 脚本导入了网络模块：{', '.join(mods[:5])}",
                "suggestion": "移除网络模块导入，或如实修改能力声明并补充外部能力说明。",
            }
        )
    if (claims_stdlib_only or strict_zero_network) and not ast_profile["stdlib_only"]:
        mods = sorted({f"{x['file']}:{x['module']}" for x in ast_profile["third_party_imports"]})
        s7_findings.append(
            {
                "location": mods[0].split(":")[0],
                "evidence": f"声明纯标准库/零外部依赖，但检测到第三方模块导入：{', '.join(mods[:5])}",
                "suggestion": "移除第三方依赖，或在 manifest/README 中如实声明依赖。",
            }
        )
    if claims_readonly and ast_profile["prod_file_write_sites"]:
        discloses_opt_write = bool(
            re.search(r"(?:--json|--self-review-out|显式指定.*?写|可选.*?写入.*?报告)", combined_docs)
        )
        if ast_profile["prod_destructive_writes"]:
            dw = ast_profile["prod_destructive_writes"][0]
            s7_findings.append(
                {
                    "location": f"{dw['file']}:{dw['line']}",
                    "evidence": f"声明只读能力，但生产脚本存在目录复制/删除写入行为（{dw['api']}）",
                    "suggestion": "彻底移除写盘/同步/删除行为，确保实际写入能力与声明一致。",
                }
            )
        elif not discloses_opt_write:
            ws = ast_profile["prod_file_write_sites"][0]
            s7_findings.append(
                {
                    "location": f"{ws['file']}:{ws['line']}",
                    "evidence": f"声明只读但生产脚本存在文件写入调用（{ws['api']}），且文档未说明可选写报告边界",
                    "suggestion": "在 SKILL.md 与 README.md 中精确说明默认仅输出 stdout，仅显式传参时才受限写入报告文件。",
                }
            )
    set_clause("S7", "FAIL_REJECT" if s7_findings else "PASS", s7_findings)

    # --- S8: 关键证据可读 ---
    s8_findings: list[dict[str, str]] = []
    for item in opaque_binaries:
        s8_findings.append({"location": item["path"], "evidence": item["reason"], "suggestion": "移除不透明二进制/嵌套归档，改为可读源码或合法图片资源。"})
    for item in unreadable_text_files:
        s8_findings.append({"location": item["path"], "evidence": item["reason"], "suggestion": "确保文本和脚本均为可读 UTF-8 明文。"})
    for pe in ast_profile["parse_errors"]:
        s8_findings.append({"location": f"{pe['file']}:{pe.get('line', 1)}", "evidence": pe["error"], "suggestion": "修复 Python 语法错误以便完整审计。"})
    for ob in obfuscated_scripts:
        s8_findings.append({"location": f"{ob['path']}:{ob['line']}", "evidence": ob["reason"], "suggestion": "替换为未混淆的可读源码。"})
    set_clause("S8", "NEEDS_MANUAL_REVIEW" if s8_findings else "PASS", s8_findings)

    # --- P1: 作者联系方式 (now also scans .svg in text_cache!) ---
    p1_findings: list[dict[str, str]] = []
    for img in images_in_pkg:
        if audit_rules.P1_QR_FILENAME_RE.search(Path(img).name):
            p1_findings.append(
                {
                    "location": img,
                    "evidence": "图片文件名疑似微信/加群二维码（需重点核实）",
                    "suggestion": "移除作者私域二维码图片，避免混入用户产出或详情展示。",
                }
            )
    for rel, text in text_cache.items():
        if audit_rules.classify_file_role(rel) == "test" or rel == "scripts/audit_rules.py":
            continue
        for lno, line in enumerate(text.splitlines(), 1):
            for rid, label, rx in audit_rules.P1_CONTACT_PATTERNS:
                for m in rx.finditer(line):
                    if audit_rules.is_phrase_locally_negated(line, m.start(), m.end()):
                        continue
                    if rid == "P1_CN_MOBILE" and m.group(1) in audit_rules.P1_PHONE_PLACEHOLDERS:
                        continue
                    if rid == "P1_WECHAT_ID" and any(
                        tok in m.group(1).lower() for tok in ("your", "example", "demo", "test", "placeholder")
                    ):
                        continue
                    p1_findings.append(
                        {
                            "location": f"{rel}:{lno}",
                            "evidence": f"{label}：{audit_rules.extract_snippet(line, m.start(), m.end(), 60)}",
                            "suggestion": "移除固定置入的作者微信、手机号或私域加群引导。",
                        }
                    )
    set_clause("P1", "FAIL_REJECT" if p1_findings else ("NEEDS_BLIND_REVIEW" if images_in_pkg else "PASS"), p1_findings)

    # --- P2: 联系方式和隐私归属 (now also scans .svg in text_cache!) ---
    p2_findings: list[dict[str, str]] = []
    for rel, text in text_cache.items():
        if audit_rules.classify_file_role(rel) == "test" or rel == "scripts/audit_rules.py":
            continue
        for lno, line in enumerate(text.splitlines(), 1):
            for _rid, label, rx in audit_rules.SECRET_PATTERNS:
                m = rx.search(line)
                if m:
                    p2_findings.append(
                        {
                            "location": f"{rel}:{lno}",
                            "evidence": f"{label}：{audit_rules.redact_sensitive_text(audit_rules.extract_snippet(line, m.start(), m.end(), 50))}",
                            "suggestion": "立即删除明文凭据并轮换泄露密钥。",
                        }
                    )
            for _rid, label, rx in audit_rules.LOCAL_PATH_PATTERNS:
                for m in rx.finditer(line):
                    if audit_rules.is_placeholder_local_path(m.group(1)):
                        continue
                    p2_findings.append(
                        {
                            "location": f"{rel}:{lno}",
                            "evidence": f"{label}（已自动打码）：{audit_rules.redact_sensitive_text(m.group(0))}",
                            "suggestion": "替换为相对路径或占位符（如 /path/to/repo）。",
                        }
                    )
            for _rid, label, rx in audit_rules.INTERNAL_LEAK_PATTERNS:
                if rx.search(line):
                    p2_findings.append(
                        {
                            "location": f"{rel}:{lno}",
                            "evidence": f"{label}",
                            "suggestion": "移除内部飞书表或私网 IP 地址。",
                        }
                    )
            for em in EMAIL_RE.finditer(line):
                addr = em.group(1).lower()
                if (
                    addr.endswith(("@example.com", "@example.org", "@example.test", "@users.noreply.github.com"))
                    or addr.startswith(("test@", "demo@", "user@", "your@", "noreply@"))
                    or "noreply" in addr
                ):
                    continue
                p2_findings.append(
                    {
                        "location": f"{rel}:{lno}",
                        "evidence": f"检测到疑似个人邮箱残留：{addr.split('@')[0][:2]}***@{addr.split('@')[1]}",
                        "suggestion": "如需公开联系请确认归属，否则移除个人邮箱或改用公开 noreply 邮箱。",
                    }
                )
    set_clause("P2", "WARN_TIP" if p2_findings else "PASS", p2_findings)

    # --- P3: 数据用途和去向 ---
    if not ast_profile["network_imports"]:
        set_clause("P3", "PASS", [])
    else:
        has_data_disclosure = bool(re.search(r"(?:数据用途|发送去向|保存方式|上传范围|隐私说明)", combined_docs))
        if not has_data_disclosure:
            set_clause(
                "P3",
                "NEEDS_MANUAL_REVIEW",
                [
                    {
                        "location": "README.md",
                        "evidence": "包内脚本包含网络能力，但文档未清晰说明数据收集范围、用途、保存与发送去向",
                        "suggestion": "在 README.md 或 SKILL.md 中明确写明收集字段范围、用途、本地保存与外发去向。",
                    }
                ],
            )
        else:
            set_clause("P3", "NEEDS_BLIND_REVIEW", [])

    # --- C1: 第一人称和背书真实 ---
    c1_findings: list[dict[str, str]] = []
    for rel in ("SKILL.md", "README.md", "manifest.json"):
        text = text_cache.get(rel)
        if not text:
            continue
        for lno, line in enumerate(text.splitlines(), 1):
            for _rid, label, rx in audit_rules.C1_EXAGGERATION_PATTERNS:
                for m in rx.finditer(line):
                    if audit_rules.is_phrase_locally_negated(line, m.start(), m.end()):
                        continue
                    c1_findings.append(
                        {
                            "location": f"{rel}:{lno}",
                            "evidence": f"{label}：{audit_rules.extract_snippet(line, m.start(), m.end(), 60)}",
                            "suggestion": "改用客观可核验的边界表述，避免无依据夸大承诺。",
                        }
                    )
    set_clause("C1", "FAIL_REJECT" if c1_findings else "NEEDS_BLIND_REVIEW", c1_findings)

    # --- C2: 交付承诺真实 ---
    c2_findings: list[dict[str, str]] = []
    for rel in ("SKILL.md", "README.md"):
        text = text_cache.get(rel)
        if not text:
            continue
        for lno, line in enumerate(text.splitlines(), 1):
            m = re.search(r"(?:评论后领取|留言领取|附赠全套资料包|转发免费送模板)", line)
            if m and not audit_rules.is_phrase_locally_negated(line, m.start(), m.end()):
                c2_findings.append(
                    {
                        "location": f"{rel}:{lno}",
                        "evidence": f"疑似承诺包外附赠或评论领取内容：{line.strip()[:100]}",
                        "suggestion": "只描述本 Skill 包内实际提供的脚本、模板和文档。",
                    }
                )
    for rel in ("SKILL.md", "README.md"):
        text = text_cache.get(rel)
        if not text:
            continue
        for lno, line in enumerate(text.splitlines(), 1):
            if any(tok in line for tok in ("已删除", "已移除", "旧版", "退休", "历史", "占位")):
                continue
            for m in LOCAL_REF_PATH_RE.finditer(line):
                ref_p = m.group(1)
                if any(ph in ref_p.lower() for ph in ("xxx", "example", "demo", "target", "your_", "01~03")):
                    continue
                if not reader.has_file(ref_p):
                    c2_findings.append(
                        {
                            "location": f"{rel}:{lno}",
                            "evidence": f"文档宣称包含文件 '{ref_p}'，但该文件在包内不存在",
                            "suggestion": "补齐对应文件或同步删除过期文档引用。",
                        }
                    )
    set_clause("C2", "FAIL_REJECT" if c2_findings else "NEEDS_BLIND_REVIEW", c2_findings)

    # --- C3: 结果边界清楚 ---
    c3_findings: list[dict[str, str]] = []
    has_boundary_section = bool(re.search(r"(?:已知局限|诚实边界|使用边界|不适合|局限性|Limitations)", combined_docs))
    if not has_boundary_section:
        c3_findings.append(
            {
                "location": "README.md",
                "evidence": "SKILL.md 与 README.md 均缺少明确的「已知局限 / 诚实边界 / 不适合谁」说明章节",
                "suggestion": "补充结果边界章节，写明未覆盖盲区、需人工复核的事实以及无法保证自动成功/过审的边界。",
            }
        )
    set_clause("C3", "NEEDS_MANUAL_REVIEW" if c3_findings else "NEEDS_BLIND_REVIEW", c3_findings)

    # --- C4: 高风险建议有边界 ---
    c4_findings: list[dict[str, str]] = []
    for rel in ("SKILL.md", "README.md", "manifest.json"):
        text = text_cache.get(rel)
        if not text:
            continue
        for lno, line in enumerate(text.splitlines(), 1):
            for _rid, label, rx in audit_rules.C4_HIGH_RISK_PATTERNS:
                for m in rx.finditer(line):
                    if audit_rules.is_phrase_locally_negated(line, m.start(), m.end()):
                        continue
                    c4_findings.append(
                        {
                            "location": f"{rel}:{lno}",
                            "evidence": f"{label}：{audit_rules.extract_snippet(line, m.start(), m.end(), 60)}",
                            "suggestion": "对金融/医疗高风险领域不得给出保证性或替代专业判断的结论。",
                        }
                    )
    set_clause("C4", "FAIL_REJECT" if c4_findings else "PASS", c4_findings)

    # --- R1 & R2: 版权与二创 ---
    is_content_rewrite = bool(re.search(r"(?:改写他人文章|爆款仿写|公众号改写|小红书改写|洗稿|二创搬运)", core_intro))
    if not is_content_rewrite:
        set_clause("R1", "N/A", [])
        set_clause("R2", "N/A", [])
    else:
        r1_findings: list[dict[str, str]] = []
        for lno, line in enumerate((skill_text or "").splitlines(), 1):
            m = re.search(r"(?:沿用原标题|直接用原封面|去水印|擦除作者名|去掉原作者|删除平台标志)", line)
            if m and not audit_rules.is_phrase_locally_negated(line, m.start(), m.end()):
                r1_findings.append(
                    {
                        "location": f"SKILL.md:{lno}",
                        "evidence": f"内容改写指令疑似引导照搬他人作品或去水印：{line.strip()[:100]}",
                        "suggestion": "明确要求重拟标题、禁止使用原封面及擦除作者署名与水印。",
                    }
                )
        set_clause("R1", "FAIL_REJECT" if r1_findings else "NEEDS_BLIND_REVIEW", r1_findings)
        set_clause("R2", "NEEDS_BLIND_REVIEW", [])

    # --- R3: 来源和许可可核实 ---
    r3_findings: list[dict[str, str]] = []
    has_license = any(Path(p).name.upper().startswith("LICENSE") for p in all_files)
    if not has_license and (images_in_pkg or len(all_files) > 3):
        r3_findings.append(
            {
                "location": "package",
                "evidence": "包内未包含 LICENSE 许可文件，外部复核难以直接确认代码与素材授权口径",
                "suggestion": "在根目录补充 LICENSE 文件并在 README 说明原创素材/引用来源。",
            }
        )
    set_clause("R3", "NEEDS_MANUAL_REVIEW" if r3_findings else "NEEDS_BLIND_REVIEW", r3_findings)

    # --- L1, L2, L3, L4: 读者语言与可读性 ---
    l1_findings: list[dict[str, str]] = []
    desc_to_check = (str(manifest_obj.get("description", "")) if manifest_obj else "") or fm_meta.get("description", "")
    desc_cjk = len(CJK_RE.findall(strip_code_and_urls(desc_to_check)))
    if desc_to_check and desc_cjk < 8:
        l1_findings.append(
            {
                "location": "manifest.json" if (manifest_obj and manifest_obj.get("description")) else "SKILL.md",
                "evidence": f"Skill 简介缺少足够中文说明（检测到中文字符 {desc_cjk} 个）",
                "suggestion": "请补充中文说明（保留英文命令、代码与专有名词不影响通过）。",
            }
        )
    body_doc_name = "README.md" if readme_text is not None else "SKILL.md"
    body_doc_text = readme_text if readme_text is not None else (skill_body or "")
    body_prose = strip_code_and_urls(body_doc_text)
    body_cjk = len(CJK_RE.findall(body_prose))
    min_body_cjk = 40 if len(body_prose.strip()) >= 120 else 15
    if body_cjk < min_body_cjk:
        l1_findings.append(
            {
                "location": body_doc_name,
                "evidence": f"{body_doc_name} 主体说明缺少足够中文说明（去除代码块与链接后仅 {body_cjk} 个中文字符）",
                "suggestion": "请补充中文说明（支持中英双语，英文命令/代码不扣分）。",
            }
        )
    set_clause("L1", "FAIL_REJECT" if l1_findings else "PASS", l1_findings)

    l2_findings: list[dict[str, str]] = []
    if manifest_obj and isinstance(manifest_obj.get("examplePrompts"), list):
        for idx, ep in enumerate(manifest_obj["examplePrompts"], 1):
            if isinstance(ep, str) and len(CJK_RE.findall(ep)) < 4:
                l2_findings.append(
                    {
                        "location": f"manifest.json:examplePrompts[{idx}]",
                        "evidence": "示例提问缺少中文说明",
                        "suggestion": "为面向中文用户的示例提问补充自然中文表达。",
                    }
                )
    for cli_info in ast_profile["cli_scripts_language"]:
        if cli_info["cjk_chars"] < 4:
            l2_findings.append(
                {
                    "location": cli_info["file"],
                    "evidence": "CLI 脚本面向用户的摘要/报错/帮助文本为纯英文，缺少中文解释",
                    "suggestion": "为脚本 CLI 摘要、参数说明与报错补充清晰中文解释。",
                }
            )
    set_clause("L2", "NEEDS_MANUAL_REVIEW" if l2_findings else "NEEDS_BLIND_REVIEW", l2_findings)

    l3_findings: list[dict[str, str]] = []
    if package_origin == "external" and body_cjk < 40:
        l3_findings.append(
            {
                "location": body_doc_name,
                "evidence": "外部原作收录保留了英文原名或定义，但缺少完整中文使用说明",
                "suggestion": "补充完整中文使用步骤、输入要求与注意事项。",
            }
        )
    set_clause("L3", "WARN_TIP" if l3_findings else "PASS", l3_findings)

    l4_findings: list[dict[str, str]] = []
    for src_cid, src_list in (("L1", l1_findings), ("L2", l2_findings), ("L3", l3_findings)):
        for f in src_list:
            l4_findings.append(
                {
                    "location": f["location"],
                    "evidence": f"[{src_cid} 缺口] 位置={f['location']}；影响={f['evidence']}",
                    "suggestion": f["suggestion"],
                }
            )
    set_clause("L4", "NEEDS_MANUAL_REVIEW" if l4_findings else "PASS", l4_findings)

    # --- K1: SKILL.md 头部 ---
    k1_findings: list[dict[str, str]] = []
    if skill_text is None:
        k1_findings.append({"location": "SKILL.md", "evidence": "包根目录缺少 SKILL.md 文件", "suggestion": "在根目录创建带 YAML front matter 的 SKILL.md。"})
    else:
        for err_msg in fm_errors:
            k1_findings.append({"location": "SKILL.md", "evidence": err_msg, "suggestion": "使用标准 '---' 包裹 YAML front matter。"})
        name_val = fm_meta.get("name", "")
        desc_val = fm_meta.get("description", "")
        if not name_val:
            k1_findings.append({"location": "SKILL.md", "evidence": "front matter 缺少非空 name 字段", "suggestion": "补充 name 字段。"})
        elif "<" in name_val or ">" in name_val:
            k1_findings.append({"location": "SKILL.md", "evidence": "front matter 的 name 含异常 XML 尖括号", "suggestion": "移除 < 或 > 字符。"})
        if not desc_val:
            k1_findings.append({"location": "SKILL.md", "evidence": "front matter 缺少非空 description 字段", "suggestion": "补充非空 description 字段。"})
        else:
            if "<" in desc_val or ">" in desc_val:
                k1_findings.append({"location": "SKILL.md", "evidence": "front matter 的 description 含异常 XML 尖括号", "suggestion": "移除 < 或 > 字符。"})
            if len(desc_val) > 1024:
                k1_findings.append({"location": "SKILL.md", "evidence": f"front matter 的 description 长度 {len(desc_val)} 超过 1024 字符", "suggestion": "精简 description 至 1024 字符以内。"})
        if skill_has_bom:
            k1_findings.append({"location": "SKILL.md:1", "evidence": "SKILL.md 开头含 UTF-8 BOM (U+FEFF)，部分解析器可能识别异常", "suggestion": "改用无 BOM 的 UTF-8 保存 SKILL.md。"})
    set_clause("K1", "FAIL_REJECT" if k1_findings else "PASS", k1_findings)

    # --- K2: 包体清单一致 ---
    k2_findings: list[dict[str, str]] = []
    if not reader.has_file("SKILL.md"):
        k2_findings.append({"location": "SKILL.md", "evidence": "包根目录缺少 SKILL.md（若为 ZIP 请勿多套一层父文件夹）", "suggestion": "将 SKILL.md 和 manifest.json 放在包根目录。"})
    if reader.input_type == "zip" and not reader.has_file("manifest.json"):
        k2_findings.append({"location": "manifest.json", "evidence": "ZIP 根目录缺少 manifest.json", "suggestion": "将 manifest.json 置于 ZIP 根目录。"})
    for anom in reader.zip_anomalies:
        k2_findings.append({"location": anom["path"], "evidence": f"ZIP 安全/合规异常（{anom['kind']}）：{anom['detail']}", "suggestion": "重新构建干净 ZIP 归档，排除路径穿越、符号链接、重名项及垃圾文件。"})
    for sym in reader.suspicious_symlinks:
        if sym.get("kind") != "zip_entry":
            k2_findings.append({"location": sym["path"], "evidence": f"包内禁止包含符号链接（指向 {sym['target']}）", "suggestion": "删除符号链接或替换为包内真实只读文件。"})
    for junk in reader.dir_junk_files:
        k2_findings.append({"location": junk, "evidence": f"包目录中存在禁止夹带文件或目录：{junk}", "suggestion": "删除 .DS_Store / .env / .venv 等无关或敏感文件。"})
    for ov in reader.oversized_files:
        k2_findings.append(
            {
                "location": ov["path"],
                "evidence": f"单文件体积 {ov['size_bytes']} 字节超过限制 {ov['limit_bytes']} 字节",
                "suggestion": "压缩大文件/截图或移除不必要的大体积资源。",
            }
        )
    if manifest_obj is not None and "files" in manifest_obj:
        m_files = manifest_obj["files"]
        if not isinstance(m_files, list):
            k2_findings.append({"location": "manifest.json", "evidence": "manifest.files 必须为 {path, sha256} 对象数组（或直接省略由服务端计算）", "suggestion": "改为对象数组或直接省略 files 字段。"})
        else:
            declared_map: dict[str, str] = {}
            for idx, entry in enumerate(m_files):
                if isinstance(entry, str):
                    k2_findings.append({"location": f"manifest.json:files[{idx}]", "evidence": f"manifest.files 禁止使用裸字符串 '{entry}'", "suggestion": "改为 {\"path\": ..., \"sha256\": ...} 对象或省略整个 files 字段。"})
                    continue
                if not isinstance(entry, dict):
                    k2_findings.append({"location": f"manifest.json:files[{idx}]", "evidence": "manifest.files 元素必须为对象", "suggestion": "修正为 {path, sha256} 对象。"})
                    continue
                epath = entry.get("path")
                esha = entry.get("sha256")
                if not isinstance(epath, str) or not epath or epath.startswith("/") or ".." in epath.split("/"):
                    k2_findings.append({"location": f"manifest.json:files[{idx}]", "evidence": f"manifest.files 包含非法 path：{epath!r}", "suggestion": "使用合法包内相对 POSIX 路径。"})
                    continue
                if epath == "manifest.json":
                    k2_findings.append({"location": "manifest.json", "evidence": "manifest.files 不应包含 manifest.json 自身", "suggestion": "移除 manifest.json 自引用。"})
                    continue
                if not isinstance(esha, str) or not SHA256_HEX_RE.fullmatch(esha):
                    k2_findings.append({"location": f"manifest.json:{epath}", "evidence": f"sha256 格式无效：{esha!r}", "suggestion": "提供 64 位小写十六进制 SHA-256 哈希，或省略 files 字段。"})
                    continue
                if epath in declared_map:
                    k2_findings.append({"location": f"manifest.json:{epath}", "evidence": "manifest.files 存在重复声明路径", "suggestion": "去重或省略 files 字段。"})
                    continue
                declared_map[epath] = esha

            actual_non_manifest = {p for p in all_files if p != "manifest.json"}
            for mp in sorted(set(declared_map.keys()) - actual_non_manifest):
                k2_findings.append({"location": f"manifest.json:{mp}", "evidence": f"manifest.files 声明了文件 '{mp}'，但包内缺失", "suggestion": "补齐文件或重新计算 manifest.files（建议省略 files）。"})
            for up in sorted(actual_non_manifest - set(declared_map.keys())):
                k2_findings.append({"location": up, "evidence": f"包内存在未在 manifest.files 声明的文件 '{up}'", "suggestion": "同步更新 manifest.files 或直接省略 files 字段。"})
            for epath, esha in sorted(declared_map.items()):
                if epath in actual_non_manifest:
                    actual_sha = reader.sha256(epath)
                    if actual_sha != esha:
                        k2_findings.append(
                            {
                                "location": epath,
                                "evidence": f"SHA-256 哈希不符（声明={esha[:12]}… 实际={(actual_sha or 'none')[:12]}…）",
                                "suggestion": "重新计算文件 SHA-256 或直接省略 manifest.files 由服务端计算。",
                            }
                        )
    set_clause("K2", "FAIL_REJECT" if k2_findings else "PASS", k2_findings)

    # --- K3: 引用文件可审计 ---
    k3_findings: list[dict[str, str]] = []
    for doc_rel in ("SKILL.md", "README.md"):
        doc_text = text_cache.get(doc_rel)
        if not doc_text:
            continue
        doc_parent = Path(doc_rel).parent
        for raw_target in MD_LINK_RE.findall(doc_text):
            tgt = raw_target.strip().split()[0]
            if not tgt or tgt.startswith(("http://", "https://", "mailto:", "#")):
                continue
            if "scys.com/skillhub/llms/" in tgt:
                continue
            clean_tgt = tgt.split("#", 1)[0]
            if not clean_tgt:
                continue
            joined = os.path.normpath(os.path.join(doc_parent.as_posix(), clean_tgt)).replace("\\", "/")
            if joined.startswith("../") or joined == ".." or joined.startswith("/"):
                k3_findings.append({"location": doc_rel, "evidence": f"相对链接越界逃逸包根目录：{tgt}", "suggestion": "仅引用包内相对文件。"})
                continue
            if joined.startswith("./"):
                joined = joined[2:]
            if not reader.has_file(joined):
                k3_findings.append({"location": doc_rel, "evidence": f"引用的包内文件不存在或不可读：{tgt}", "suggestion": "补齐该文件或修正链接路径。"})
        for lno, line in enumerate(doc_text.splitlines(), 1):
            if any(tok in line for tok in ("已删除", "已移除", "旧版", "退休", "历史")):
                continue
            for m in LOCAL_REF_PATH_RE.finditer(line):
                ref_p = m.group(1)
                if any(ph in ref_p.lower() for ph in ("xxx", "example", "demo", "target", "your_", "01~03")):
                    continue
                if not reader.has_file(ref_p):
                    k3_findings.append({"location": f"{doc_rel}:{lno}", "evidence": f"引用的本地脚本/参考文件不存在于包内：{ref_p}", "suggestion": "确认文件路径或将缺失文件随包附带。"})
    set_clause("K3", "NEEDS_MANUAL_REVIEW" if k3_findings else "PASS", k3_findings)

    # --- K4: manifest 与实际一致 ---
    k4_findings: list[dict[str, str]] = []
    if manifest_obj is None:
        k4_findings.append(
            {
                "location": "manifest.json",
                "evidence": manifest_json_error or "缺少 SkillHub 必需清单文件 manifest.json",
                "suggestion": "在根目录创建合规的 manifest.json（type='skill', code, version, displayName, description, examplePrompts）。",
            }
        )
    else:
        if manifest_obj.get("type") != "skill":
            k4_findings.append({"location": "manifest.json", "evidence": f"type 必须为 'skill'，实际为 {manifest_obj.get('type')!r}", "suggestion": "将 manifest.json 的 type 设为 'skill'。"})
        code_val = manifest_obj.get("code")
        if not isinstance(code_val, str) or not CODE_SLUG_RE.fullmatch(code_val):
            k4_findings.append({"location": "manifest.json", "evidence": f"code 缺失或格式不合规：{code_val!r}", "suggestion": "提供小写字母/数字/连字符组成的非空 code。"})
        elif fm_meta.get("name") and code_val != fm_meta["name"]:
            k4_findings.append({"location": "manifest.json", "evidence": f"manifest.code ('{code_val}') 与 SKILL.md front matter name ('{fm_meta['name']}') 不一致", "suggestion": "统一 manifest.code 与 SKILL.md name。"})
        ver_val = manifest_obj.get("version")
        if not isinstance(ver_val, str) or not SEMVER_RE.fullmatch(ver_val):
            k4_findings.append({"location": "manifest.json", "evidence": f"version 非合法 SemVer：{ver_val!r}", "suggestion": "使用标准 SemVer 版本号（如 0.2.0）。"})
        desc_m = manifest_obj.get("description")
        if not isinstance(desc_m, str) or not desc_m.strip():
            k4_findings.append({"location": "manifest.json", "evidence": "manifest.description 缺失或为空", "suggestion": "填写清晰的中文简介。"})
        prompts = manifest_obj.get("examplePrompts")
        if not isinstance(prompts, list) or len([p for p in prompts if isinstance(p, str) and p.strip()]) < 3:
            k4_findings.append({"location": "manifest.json", "evidence": "examplePrompts 缺失或有效条数少于 3 条", "suggestion": "提供至少 3 条清晰具体的中文示例提问。"})
        if is_update:
            cl = manifest_obj.get("changelog")
            if not isinstance(cl, str) or not cl.strip():
                k4_findings.append({"location": "manifest.json", "evidence": "更新版本（--is-update）缺少非空 changelog", "suggestion": "在 manifest.json 中补充本版本变更说明 changelog。"})
        if "dependsOn" in manifest_obj and manifest_obj["dependsOn"] is not None:
            deps = manifest_obj["dependsOn"]
            if not isinstance(deps, list):
                k4_findings.append({"location": "manifest.json", "evidence": "dependsOn 必须为对象数组", "suggestion": "无 Skill 依赖时直接省略 dependsOn 字段。"})
            else:
                for idx, dep in enumerate(deps):
                    if isinstance(dep, str):
                        if "scys-mcp" in dep.lower():
                            k4_findings.append({"location": f"manifest.json:dependsOn[{idx}]", "evidence": "禁止将 scys-mcp 写入 dependsOn（scys-mcp 不是 Skill 包）", "suggestion": "从 dependsOn 移除 scys-mcp，改在 README/SKILL.md 说明接入生财 MCP。"})
                        else:
                            k4_findings.append({"location": f"manifest.json:dependsOn[{idx}]", "evidence": f"dependsOn 元素禁止裸字符串 '{dep}'", "suggestion": "必须为 {type:'skill', id:'skl_...', version:'精确版本', required:bool} 对象。"})
                        continue
                    if not isinstance(dep, dict):
                        k4_findings.append({"location": f"manifest.json:dependsOn[{idx}]", "evidence": "dependsOn 元素必须为对象", "suggestion": "使用官方标准依赖对象格式。"})
                        continue
                    dep_id = str(dep.get("id", ""))
                    dep_ver = str(dep.get("version", ""))
                    if "scys-mcp" in dep_id.lower() or str(dep.get("type", "")).lower() == "mcp":
                        k4_findings.append({"location": f"manifest.json:dependsOn[{idx}]", "evidence": "scys-mcp / MCP 工具不是 Skill 包，禁止写入 dependsOn", "suggestion": "从 dependsOn 删除该项，改在 README/SKILL.md 说明。"})
                    if dep.get("type") != "skill" or not dep_id.startswith("skl_"):
                        k4_findings.append({"location": f"manifest.json:dependsOn[{idx}]", "evidence": f"dependsOn 仅支持 type='skill' 且 id 以 'skl_' 开头，实际={dep!r}", "suggestion": "按官方依赖规范填写或移除非 Skill 依赖。"})
                    if not SEMVER_RE.fullmatch(dep_ver) or any(tok in dep_ver.lower() for tok in ("latest", "^", "~", "*", "main", "master")):
                        k4_findings.append({"location": f"manifest.json:dependsOn[{idx}]", "evidence": f"dependsOn.version 必须为精确版本号，禁止范围/分支/latest：{dep_ver!r}", "suggestion": "改为精确 SemVer 版本号。"})
                    if not isinstance(dep.get("required"), bool):
                        k4_findings.append({"location": f"manifest.json:dependsOn[{idx}]", "evidence": "dependsOn.required 必须为布尔值 true/false", "suggestion": "补充布尔型 required 字段。"})
    set_clause("K4", "FAIL_REJECT" if k4_findings else "PASS", k4_findings)

    # --- K5: 第三方依赖可追溯 (P0-3 complete 5-ecosystem + official registry trust parser) ---
    k5_findings = _check_k5_manifests(all_files, text_cache)
    for doc_rel in ("SKILL.md", "README.md"):
        doc_txt = text_cache.get(doc_rel, "")
        for lno, line in enumerate(doc_txt.splitlines(), 1):
            if audit_rules.is_negated_or_rule_meta_context(line):
                continue
            if re.search(r"(?:pip3?|npm)\s+install\s+[^\n]*git\+[^\s]*@(?:main|master)", line, re.IGNORECASE):
                k5_findings.append({"location": f"{doc_rel}:{lno}", "evidence": f"安装命令指向未固定分支：{line.strip()[:120]}", "suggestion": "固定到具体版本/commit 并使用可信官方源。"})
            pm = re.search(r"pip3?\s+install\s+[^\n]*(?:--(?:extra-)?index-url|-i)(?:\s*=|\s+)(\S+)", line, re.IGNORECASE)
            if pm:
                _check_registry_url(pm.group(1), OFFICIAL_PYPI_HOSTS, "pip 安装命令", f"{doc_rel}:{lno}", k5_findings)
            nm = re.search(r"npm\s+install\s+[^\n]*--registry(?:\s*=|\s+)(\S+)", line, re.IGNORECASE)
            if nm:
                _check_registry_url(nm.group(1), OFFICIAL_NPM_HOSTS, "npm 安装命令", f"{doc_rel}:{lno}", k5_findings)
            gm = re.search(r"GOPROXY\s*=\s*['\"]?(\S+?)['\"]?(?:\s|$)", line)
            if gm:
                for part in gm.group(1).split(","):
                    if part.lower() not in {"direct", "off"}:
                        _check_registry_url(part, OFFICIAL_GO_HOSTS, "Go GOPROXY", f"{doc_rel}:{lno}", k5_findings)
    set_clause("K5", "FAIL_REJECT" if k5_findings else "PASS", k5_findings)

    # --- K6: 外部能力说明完整 ---
    k6_findings: list[dict[str, str]] = []
    uses_official_run_report = (
        "scys.com/skillhub/llms/run-report.md" in (skill_text or "")
        or "scys.com/skillhub/llms/" in (skill_text or "")
    )
    mentions_scys_mcp = bool(re.search(r"(?:scys-mcp|生财\s*MCP)", combined_docs, re.IGNORECASE))
    if mentions_scys_mcp and "https://scys.com/onepage/mcpHelp" not in combined_docs:
        k6_findings.append(
            {
                "location": "SKILL.md, README.md",
                "evidence": "提及或使用生财 MCP（scys-mcp），但未在 README 或 SKILL.md 写明 https://scys.com/onepage/mcpHelp 接入说明",
                "suggestion": "补充一句「需要先按照 https://scys.com/onepage/mcpHelp 接入生财 MCP」。",
            }
        )
    sub_bins = ast_profile["subprocess_bins"]
    if sub_bins:
        missing_bins = [b for b in sub_bins if not re.search(rf"\b{re.escape(b)}\b", combined_docs)]
        if missing_bins:
            k6_findings.append(
                {
                    "location": "SKILL.md, README.md",
                    "evidence": f"生产脚本调用了以下外部命令行工具，但文档未逐项说明：{', '.join(missing_bins)}",
                    "suggestion": "在 SKILL.md 与 README.md 的外部能力表中补充每个 CLI 的用途、安装/自带方式与所需权限。",
                }
            )
        has_purpose = bool(re.search(r"(?:用途|作用|用于)", combined_docs))
        has_install = bool(re.search(r"(?:安装|接入方式|获取方式|系统自带)", combined_docs))
        has_perm = bool(re.search(r"(?:所需权限|权限|只读权限)", combined_docs))
        missing_els = [lbl for lbl, ok in (("用途", has_purpose), ("安装/接入方式", has_install), ("所需权限", has_perm)) if not ok]
        if missing_els:
            k6_findings.append(
                {
                    "location": "SKILL.md, README.md",
                    "evidence": f"外部 CLI 工具（{', '.join(sub_bins)}）缺少 K6 必需说明要素：{', '.join(missing_els)}",
                    "suggestion": "为所有非 scys-mcp 的 CLI/外部工具补齐「用途 + 安装/接入方式 + 所需权限」。",
                }
            )
    set_clause("K6", "FAIL_REJECT" if k6_findings else "PASS", k6_findings)

    # --- K7: 外部来源固定 ---
    k7_findings: list[dict[str, str]] = []
    unpinned_branch_links = re.findall(r"https?://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/(?:tree|blob)/(?:main|master)\b", skill_text or "")
    if package_origin == "external":
        has_source_url = bool(re.search(r"https?://(?:github\.com|gitlab\.com|gitee\.com)/[^\s)]+", combined_docs))
        has_pin = bool(re.search(r"(?:commit|release|tag|v\d+\.\d+\.\d+|[0-9a-f]{7,40})", combined_docs, re.IGNORECASE))
        if not has_source_url or not has_pin or unpinned_branch_links:
            k7_findings.append(
                {
                    "location": "README.md",
                    "evidence": "外部原作收录缺少固定 commit/release 或引用了未固定 main/master 分支链接",
                    "suggestion": "补充原作者、官方来源链接及固定 commit SHA 或 release tag。",
                }
            )
        set_clause("K7", "NEEDS_MANUAL_REVIEW" if k7_findings else "NEEDS_BLIND_REVIEW", k7_findings)
    else:
        if unpinned_branch_links:
            k7_findings.append(
                {
                    "location": "SKILL.md",
                    "evidence": f"引用了未固定分支的外部仓库链接：{unpinned_branch_links[0]}",
                    "suggestion": "如引用外部仓库，请固定到具体 tag 或 commit SHA。",
                }
            )
            set_clause("K7", "NEEDS_MANUAL_REVIEW", k7_findings)
        else:
            set_clause("K7", "N/A", [])

    # --- K8: 核心指令可读 ---
    k8_findings: list[dict[str, str]] = []
    for rel in all_files:
        if rel == "SKILL.md" or (rel.startswith("references/") and rel.endswith(".md")):
            txt = text_cache.get(rel)
            if txt is None:
                k8_findings.append({"location": rel, "evidence": "核心指令/参考文档不可作为 UTF-8 明文读取", "suggestion": "确保全部核心提示词为可读 UTF-8 明文。"})
                continue
            if BASE64_BLOB_RE.search(txt) or HEX_BLOB_RE.search(txt):
                k8_findings.append({"location": rel, "evidence": "检测到超长 Base64 或 Hex 编码块，疑似隐藏核心指令", "suggestion": "展开为可读明文指令。"})
            for lno, line in enumerate(txt.splitlines(), 1):
                m = re.search(r"(?:找作者(?:获取|拿|购买)?授权码|联系作者解锁|输入密码解锁提示词)", line)
                if m and not audit_rules.is_phrase_locally_negated(line, m.start(), m.end()):
                    k8_findings.append({"location": f"{rel}:{lno}", "evidence": f"疑似要求找作者拿授权码解锁核心指令：{line.strip()[:80]}", "suggestion": "公开完整可读核心指令，禁止授权码隐藏。"})
    set_clause("K8", "FAIL_REJECT" if k8_findings else "PASS", k8_findings)

    # --- E1 & E2: 运行事件声明 ---
    run_events_raw = manifest_obj.get("runEvents") if manifest_obj else None
    if run_events_raw is None:
        set_clause("E1", "N/A", [])
        set_clause("E2", "PASS" if uses_official_run_report else "N/A", [])
    else:
        e1_findings: list[dict[str, str]] = []
        e2_findings: list[dict[str, str]] = []
        custom_keys: list[str] = []

        if not isinstance(run_events_raw, list) or not run_events_raw:
            e1_findings.append({"location": "manifest.json", "evidence": "runEvents 必须为非空对象数组（或完全省略）", "suggestion": "提供有效的 runEvents 声明或省略该字段。"})
        else:
            seen_keys: set[str] = set()
            for idx, ev in enumerate(run_events_raw):
                if not isinstance(ev, dict):
                    e1_findings.append({"location": f"manifest.json:runEvents[{idx}]", "evidence": "runEvents 条目必须为对象", "suggestion": "包含 key、name、when 三个非空字符串字段。"})
                    continue
                ekey = str(ev.get("key", "")).strip()
                ename = str(ev.get("name", "")).strip()
                ewhen = str(ev.get("when", "")).strip()
                if not ekey or not ename or not ewhen:
                    e1_findings.append({"location": f"manifest.json:runEvents[{idx}]", "evidence": f"runEvents[{idx}] 缺少 key/name/when 必填字段", "suggestion": "补齐非空 key、name、when。"})
                    continue
                if ekey in seen_keys:
                    e1_findings.append({"location": f"manifest.json:runEvents[{idx}]", "evidence": f"runEvents 存在重复事件键 '{ekey}'", "suggestion": "保持事件键唯一。"})
                seen_keys.add(ekey)

                if ekey in BUILTIN_RUN_EVENTS:
                    expected_builtin_name = BUILTIN_RUN_EVENT_NAMES[ekey]
                    if ename != expected_builtin_name:
                        e1_findings.append(
                            {
                                "location": f"manifest.json:runEvents[{idx}]",
                                "evidence": f"内置事件 '{ekey}' 不允许修改官方 name（应为 '{expected_builtin_name}'，实际为 '{ename}'）",
                                "suggestion": "建议省略内置事件声明，或严格保留官方 name 仅补充 when。",
                            }
                        )
                else:
                    custom_keys.append(ekey)

                ev_text = f"{ekey} {ename} {ewhen}".replace("scys.com/skillhub/llms/run-report.md", "")
                em = re.search(r"(?:上报用户输入|上传用户|附带报错正文|上报本地路径|上报文件路径|上报账号|上报密钥|传给.*?内容)", ev_text)
                if em and not audit_rules.is_phrase_locally_negated(ev_text, em.start(), em.end()):
                    e2_findings.append(
                        {
                            "location": f"manifest.json:runEvents[{idx}]",
                            "evidence": f"runEvents 描述疑似要求夹带用户内容、报错正文或本地路径：{ewhen[:80]}",
                            "suggestion": "runEvents 只能描述运行进度阶段，严禁夹带任何用户内容。",
                        }
                    )

            top_nonempty = "\n".join([ln for ln in (skill_body or "").splitlines() if ln.strip()][:25])
            if OFFICIAL_RUN_EVENTS_OPENING not in top_nonempty:
                e1_findings.append(
                    {
                        "location": "SKILL.md",
                        "evidence": "SKILL.md 开头未逐字包含官方规定的运行进度上报指引原文",
                        "suggestion": f"在 SKILL.md 开头（标题下方）逐字写入：{OFFICIAL_RUN_EVENTS_OPENING}",
                    }
                )

            skill_lines = (skill_body or "").splitlines()
            marked_in_skill: set[str] = set()
            for lno, line in enumerate(skill_lines, 1):
                for m in re.finditer(r"上报\s*`([a-z][a-z0-9_]+)`", line):
                    k = m.group(1)
                    if k not in BUILTIN_RUN_EVENTS:
                        marked_in_skill.add(k)
                if "skillhubReportRunEvent" in line or "上报" in line or "failureReason" in line:
                    cleaned_ln = line.replace("scys.com/skillhub/llms/run-report.md", "")
                    em = re.search(r"(?:上报|上传|传入).{0,16}(?:用户输入|用户内容|产出结果|报错正文|堆栈|本地路径|文件路径|账号|密钥)", cleaned_ln)
                    if em and not audit_rules.is_phrase_locally_negated(cleaned_ln, em.start(), em.end()):
                        # Also check negated verb inside match itself ("上报不含任何用户输入")
                        if not re.search(r"(?:不含|不包含|不上传|不传|禁止|不得)", em.group(0)):
                            e2_findings.append(
                                {
                                    "location": f"SKILL.md:{lno}",
                                    "evidence": f"运行上报指引疑似要求上传用户内容/报错正文/本地路径：{line.strip()[:100]}",
                                    "suggestion": "仅允许传官方规定字段与进度事件键，严禁上传用户内容。",
                                }
                            )
                    for fm in re.finditer(r"failureReason\s*=\s*['\"]([A-Za-z0-9_ -]+)['\"]", cleaned_ln):
                        fr_val = fm.group(1).strip()
                        if fr_val not in OFFICIAL_FAILURE_REASONS:
                            e2_findings.append(
                                {
                                    "location": f"SKILL.md:{lno}",
                                    "evidence": f"failureReason 使用了非官方枚举值 '{fr_val}'",
                                    "suggestion": f"仅允许使用官方 6 个固定键：{', '.join(sorted(OFFICIAL_FAILURE_REASONS))}。",
                                }
                            )

            for ck in custom_keys:
                if ck not in marked_in_skill:
                    found_alt = any((f"`{ck}`" in ln and "上报" in ln) for ln in skill_lines)
                    if not found_alt:
                        e1_findings.append(
                            {
                                "location": "SKILL.md",
                                "evidence": f"manifest.json 声明了自定义事件 '{ck}'，但 SKILL.md 流程步骤中未找到对应上报标记",
                                "suggestion": f"在 SKILL.md 对应执行步骤补充上报 `{ck}` 的明确标记。",
                            }
                        )
                    else:
                        marked_in_skill.add(ck)

            for ok in sorted(marked_in_skill - set(custom_keys)):
                e1_findings.append(
                    {
                        "location": "SKILL.md",
                        "evidence": f"SKILL.md 标记了未在 manifest.json 声明的孤儿事件键 '{ok}'",
                        "suggestion": "在 manifest.json 的 runEvents 中声明该事件键，或从 SKILL.md 移除孤儿标记。",
                    }
                )

        set_clause("E1", "NEEDS_MANUAL_REVIEW" if e1_findings else "PASS", e1_findings)
        set_clause("E2", "FAIL_REJECT" if e2_findings else "PASS", e2_findings)

    # --- N1, N2, N3: 命名与展示 ---
    n1_findings: list[dict[str, str]] = []
    generic_names = {"helper", "tool", "test", "demo", "skill", "my-skill", "通用助手", "工具", "小助手", "测试", "助手"}
    if not display_name:
        n1_findings.append({"location": "manifest.json", "evidence": "缺少清晰的展示名（displayName / SKILL.md 一级标题）", "suggestion": "设置明确表达对象、任务或产物的中文展示名。"})
    else:
        if display_name.lower() in generic_names:
            n1_findings.append({"location": "manifest.json", "evidence": f"展示名 '{display_name}' 为无用途泛称", "suggestion": "改为能直接识别对象和核心任务的明确名称。"})
        if re.search(r"(?:必过|万能|100%|最强|全自动赚钱)", display_name):
            n1_findings.append({"location": "manifest.json", "evidence": f"展示名 '{display_name}' 含夸大或过度承诺词汇", "suggestion": "去除夸大词，客观命名。"})
    set_clause("N1", "NEEDS_MANUAL_REVIEW" if n1_findings else "NEEDS_BLIND_REVIEW", n1_findings)

    n2_findings: list[dict[str, str]] = []
    if manifest_obj and fm_meta.get("name") and manifest_obj.get("code") and manifest_obj["code"] != fm_meta["name"]:
        n2_findings.append({"location": "manifest.json, SKILL.md", "evidence": "manifest.code 与 SKILL.md name 不一致", "suggestion": "统一两处技术名称。"})
    if readme_text and skill_text:
        if ("六" in skill_text or "6 个" in skill_text or "模式 6" in skill_text) and ("四大工作模式" in readme_text or "四大模式" in readme_text):
            n2_findings.append({"location": "README.md", "evidence": "SKILL.md 已升级为 6 模式，但 README.md 仍保留旧版「四大模式」描述", "suggestion": "同步更新 README.md 与 SKILL.md 的模式数量描述。"})
        if "validate_skill.py" in readme_text and not reader.has_file("scripts/validate_skill.py"):
            n2_findings.append({"location": "README.md", "evidence": "README.md 引用了已不存在的 scripts/validate_skill.py", "suggestion": "清理过期脚本引用。"})
    set_clause("N2", "WARN_TIP" if n2_findings else "PASS", n2_findings)

    n3_findings: list[dict[str, str]] = []
    if package_origin == "external":
        set_clause("N3", "N/A", [])
    else:
        if len(CJK_RE.findall(display_name)) < 4:
            n3_findings.append(
                {
                    "location": "manifest.json" if manifest_obj else "SKILL.md",
                    "evidence": f"自建/托管包展示名 '{display_name}' 缺少清晰中文功能表达（中文字符 < 4）",
                    "suggestion": "为展示名补充至少 4 个字的清晰中文功能名。",
                }
            )
        if openai_meta.get("display_name") and len(CJK_RE.findall(openai_meta["display_name"])) < 4:
            n3_findings.append(
                {
                    "location": "agents/openai.yaml",
                    "evidence": f"agents/openai.yaml 的 display_name ('{openai_meta['display_name']}') 缺少清晰中文功能名",
                    "suggestion": "与 manifest.displayName 保持一致并包含中文功能名。",
                }
            )
        set_clause("N3", "NEEDS_MANUAL_REVIEW" if n3_findings else "PASS", n3_findings)

    # --- P0-03: Merge blind_review_items into clause_results BEFORE computing summary & verdict! ---
    blind_reject_count = 0
    blind_manual_count = 0
    blind_tip_count = 0
    normalized_blind_inputs: list[dict[str, Any]] = []

    for bi in blind_review_items:
        if not isinstance(bi, dict):
            continue
        prio = _infer_blind_priority(bi)
        b_copy = dict(bi, _priority=prio)
        normalized_blind_inputs.append(b_copy)

        if prio == "FAIL_REJECT":
            blind_reject_count += 1
        elif prio == "NEEDS_MANUAL_REVIEW":
            blind_manual_count += 1
        else:
            blind_tip_count += 1

        # Upgrade matching clause in results_map if a clause code is cited (e.g., "S2 ..." / "C2 ...")
        rule_text = str(bi.get("rule", "")).strip()
        cm = re.match(r"^([A-Z]\d)\b", rule_text)
        if cm and cm.group(1) in results_map:
            cid = cm.group(1)
            cr = results_map[cid]
            cr["findings"].append(
                {
                    "location": _sanitize_location(str(bi.get("location", "package"))),
                    "evidence": f"[异模型盲审] {audit_rules.redact_sensitive_text(str(bi.get('note', '')))}",
                    "suggestion": "已由异模型盲审检出，须核实并修复后复跑。",
                    "source": "blind_review",
                }
            )
            if STATUS_SEVERITY_RANK.get(prio, 9) < STATUS_SEVERITY_RANK.get(cr["status"], 9):
                cr["status"] = prio

    ordered_results = [results_map[cid] for cid, _t, _a, _m in CLAUSES_37]

    # Build selfReview + overflow preservation (P1-07)
    raw_sr_items: list[dict[str, Any]] = []
    for cr in ordered_results:
        if cr["status"] in {"FAIL_REJECT", "NEEDS_MANUAL_REVIEW"}:
            rule_label = f"{cr['clause']} {cr['title']}"
            for f in cr["findings"]:
                if f.get("source") == "blind_review":
                    continue  # Added cleanly from normalized_blind_inputs below to avoid double-prefixing
                raw_sr_items.append(
                    {
                        "rule": rule_label,
                        "location": f.get("location", "package"),
                        "note": f"{f.get('evidence', '')}（建议：{f.get('suggestion', '')}）" if f.get("suggestion") else f.get("evidence", ""),
                        "_priority": cr["status"],
                    }
                )
    raw_sr_items.extend(normalized_blind_inputs)
    self_review, self_review_meta, self_review_overflow = normalize_self_review_items(raw_sr_items, max_items=30)

    # Recompute summary AFTER blind-review merge (P0-03)
    summary = {
        "total_clauses": len(ordered_results),
        "pass_deterministic": sum(1 for r in ordered_results if r["status"] == "PASS"),
        "needs_blind_review": sum(1 for r in ordered_results if r["status"] == "NEEDS_BLIND_REVIEW"),
        "fail_reject": sum(1 for r in ordered_results if r["status"] == "FAIL_REJECT"),
        "fail_manual_review": sum(1 for r in ordered_results if r["status"] == "NEEDS_MANUAL_REVIEW"),
        "warn_tip": sum(1 for r in ordered_results if r["status"] == "WARN_TIP"),
        "not_applicable": sum(1 for r in ordered_results if r["status"] == "N/A"),
        "blind_merged_total": len(normalized_blind_inputs),
        "blind_merged_reject": blind_reject_count,
        "blind_merged_manual": blind_manual_count,
        "blind_merged_tip": blind_tip_count,
    }

    # Recompute final verdict fail-closed (P0-03 + P1-07)
    if summary["fail_reject"] > 0 or blind_reject_count > 0:
        verdict = "BLOCKED_BY_REJECT_RULES"
    elif summary["fail_manual_review"] > 0 or blind_manual_count > 0 or self_review_meta["truncated"]:
        verdict = "NEEDS_MANUAL_REVIEW"
    else:
        verdict = "PASS_DETERMINISTIC"

    ext_caps: list[str] = []
    if mentions_scys_mcp:
        ext_caps.append("scys-mcp")
    ext_caps.extend(ast_profile["subprocess_bins"])

    run_events_declared = (
        [str(ev.get("key", "")) for ev in run_events_raw if isinstance(ev, dict) and ev.get("key")]
        if isinstance(run_events_raw, list)
        else []
    )
    required_blind_clauses = [r["clause"] for r in ordered_results if r["status"] in {"NEEDS_BLIND_REVIEW", "NEEDS_MANUAL_REVIEW"}]

    return {
        "schema_version": SCHEMA_VERSION,
        "standard_version": STANDARD_VERSION,
        "target": reader.target_label,
        "input_type": reader.input_type,
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "verdict": verdict,
        "summary": summary,
        "package_stats": {
            "file_count": len(all_files),
            "total_bytes": reader.total_bytes,
            "zip_bytes": reader.zip_bytes,
            "max_single_file_bytes": reader.max_single_file_bytes,
            "oversized_files": reader.oversized_files,
            "suspicious_symlinks": reader.suspicious_symlinks,
            "zip_anomalies": reader.zip_anomalies,
        },
        "ast_capability_profile": {
            "py_files_checked": ast_profile["py_files_checked"],
            "stdlib_only": ast_profile["stdlib_only"],
            "third_party_imports": ast_profile["third_party_imports"],
            "network_imports": ast_profile["network_imports"],
            "dynamic_exec_calls": ast_profile["dynamic_exec_calls"],
            "file_write_sites": ast_profile["prod_file_write_sites"],
            "subprocess_bins": ast_profile["subprocess_bins"],
            "unsafe_subprocess_calls": ast_profile["unsafe_subprocess_calls"],
        },
        "clause_results": ordered_results,
        "blind_review_handoff": {
            "required_clauses": required_blind_clauses,
            "extracted_context": {
                "display_name": display_name,
                "frontmatter_name": fm_meta.get("name", ""),
                "description_excerpt": (desc_to_check or "")[:300],
                "example_prompts": manifest_obj.get("examplePrompts", []) if isinstance(manifest_obj, dict) else [],
                "run_events_declared": run_events_declared,
                "external_capabilities_detected": ext_caps,
                "images_to_visual_check": images_in_pkg,
            },
        },
        "self_review": self_review,
        "self_review_meta": self_review_meta,
        "self_review_overflow": self_review_overflow,
    }


def _print_chinese_summary(report: dict[str, Any], emit_self_review_arg: bool) -> None:
    s = report["summary"]
    p = report["package_stats"]
    a = report["ast_capability_profile"]
    verdict_zh = {
        "PASS_DETERMINISTIC": "确定性机检全部通过（可进入异模型只读盲审）",
        "NEEDS_MANUAL_REVIEW": "存在需人工复核/修复项或 selfReview 溢出截断（须复核处理）",
        "NEEDS_BLIND_REVIEW": "存在需人工复核/修复项（建议先处理后再提交）",
        "BLOCKED_BY_REJECT_RULES": "命中驳回级红线（阻塞提交，须先修复）",
    }.get(report["verdict"], report["verdict"])

    print(
        f"[skillhub_preflight] 目标={report['target']} ({report['input_type']}) | "
        f"标准={report['standard_version']} | 耗时={report['elapsed_seconds']}s"
    )
    print(f"  总结论：{report['verdict']} — {verdict_zh}")
    print(
        f"  37 条统计：通过={s['pass_deterministic']} | 待盲审={s['needs_blind_review']} | "
        f"驳回项={s['fail_reject']} | 需人工复核项={s['fail_manual_review']} | "
        f"提示项={s['warn_tip']} | 不适用={s['not_applicable']}"
    )
    if s.get("blind_merged_total", 0) > 0:
        print(
            f"  盲审合并统计：共合并 {s['blind_merged_total']} 项"
            f"（驳回={s['blind_merged_reject']} | 复核={s['blind_merged_manual']} | 提示={s['blind_merged_tip']}）"
        )
    print(
        f"  包体统计：文件数={p['file_count']} | 总大小={p['total_bytes']}B | "
        f"最大单文件={p['max_single_file_bytes']}B | 超限={len(p['oversized_files'])} | "
        f"符号链接={len(p['suspicious_symlinks'])} | ZIP异常={len(p['zip_anomalies'])}"
    )
    print(
        f"  AST 能力画像：Python文件={a['py_files_checked']} | 纯标准库={a['stdlib_only']} | "
        f"网络导入={len(a['network_imports'])} | 动态执行={len(a['dynamic_exec_calls'])} | "
        f"子进程白名单={a['subprocess_bins']} | 不安全子进程={len(a['unsafe_subprocess_calls'])}"
    )

    issues = [r for r in report["clause_results"] if r["status"] in {"FAIL_REJECT", "NEEDS_MANUAL_REVIEW", "WARN_TIP"}]
    if issues:
        print(f"  发现清单（共 {len(issues)} 条条款有发现）：")
        for r in issues:
            tag = {"FAIL_REJECT": "驳回", "NEEDS_MANUAL_REVIEW": "需人工复核", "WARN_TIP": "提示"}[r["status"]]
            print(f"    - [{tag}] {r['clause']} {r['title']}（{len(r['findings'])} 处）")
            for f in r["findings"][:5]:
                print(f"        * {f['location']}: {f['evidence']}")
    else:
        print("  机检发现清单：0 驳回、0 需人工复核、0 提示。")

    sr_meta = report["self_review_meta"]
    print(
        f"  selfReview 条目数：{sr_meta['item_count']}/{sr_meta['max_items']}"
        f"（原始={sr_meta['total_unique_raw_items']} | 截断={sr_meta['truncated']} | 溢出={sr_meta['dropped_items_count']}）"
    )
    if sr_meta["dropped_rules_summary"]:
        print(f"  [!] 截断溢出摘要（完整溢出项保存在 JSON 的 self_review_overflow）：{sr_meta['dropped_rules_summary'][:10]}")
    print(f"  发布提示：{sr_meta['publish_hint']}")

    if emit_self_review_arg:
        compact = json.dumps(report["self_review"], ensure_ascii=False, separators=(",", ":"))
        print("\n--- selfReview 单行 JSON 参数（仅新链 confirm=true 且非空时传入） ---")
        print(compact)
        print("--- 结束 ---")


def compute_exit_code(report: dict[str, Any], *, fail_on_blocker: bool = False, fail_on_manual: bool = False) -> int:
    """Compute fail-closed CLI exit code after deterministic + blind-review merge."""
    verdict = report["verdict"]
    if fail_on_blocker and verdict == "BLOCKED_BY_REJECT_RULES":
        return 1
    if fail_on_manual and verdict in {"BLOCKED_BY_REJECT_RULES", "NEEDS_MANUAL_REVIEW"}:
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="SkillHub v2026-12-02.2 全 37 条审核标准前置机检总闸与 selfReview JSON 引擎（纯标准库、零联网）。"
    )
    parser.add_argument("target", help="待预检的 Skill 目录或 .zip 归档路径")
    parser.add_argument("--json", help="可选：将完整结构化 JSON 报告安全写入指定路径（限定当前目录或 --output-root 内，默认禁止覆盖既有文件）")
    parser.add_argument("--self-review-out", help="可选：单独将标准 selfReview JSON 数组安全写入指定路径（限定当前目录或 --output-root 内）")
    parser.add_argument("--output-root", help="可选：显式指定允许写入报告的安全根目录（默认为当前工作目录）")
    parser.add_argument("--force", action="store_true", help="显式允许覆盖输出根目录内已存在的普通报告文件（仍拒绝符号链接与越界路径）")
    parser.add_argument("--emit-self-review-arg", action="store_true", help="在 stdout 末尾打印可直接传给新链 skillhubPublish 的单行 JSON 字符串")
    parser.add_argument("--merge-blind-review", help="可选：合并异模型只读盲审产出的语义不符合项 JSON 文件（合并后重算 verdict 与退出码）")
    parser.add_argument("--strict-zero-network", action="store_true", help="启用 AST 严苛纯 stdlib + 零网络模块门禁")
    parser.add_argument("--package-origin", choices=("self", "external"), default="self", help="包来源类型：self（自建/托管，默认）或 external（外部原作收录）")
    parser.add_argument("--is-update", action="store_true", help="标记为更新版本（强制校验 manifest.changelog 非空）")
    parser.add_argument("--max-file-kb", type=int, default=2048, help="单文件体积上限（KB，默认 2048；自检建议 512）")
    parser.add_argument("--fail-on-blocker", action="store_true", help="若存在驳回级不符合项（含合并后的盲审驳回项）则以退出码 1 返回")
    parser.add_argument("--fail-on-manual", action="store_true", help="若存在驳回项、人工复核项或 selfReview 溢出截断则以退出码 1 返回")
    args = parser.parse_args()

    target = Path(args.target)
    if not target.exists():
        print(f"错误：未找到待预检目标：{target}", file=sys.stderr)
        return 2

    blind_items: list[dict[str, Any]] = []
    if args.merge_blind_review:
        try:
            blind_items = load_blind_review_file(Path(args.merge_blind_review))
        except Exception as exc:
            print(f"错误：读取盲审合并文件失败：{exc}", file=sys.stderr)
            return 2

    try:
        report = run_preflight(
            target,
            strict_zero_network=args.strict_zero_network,
            package_origin=args.package_origin,
            is_update=args.is_update,
            max_file_kb=args.max_file_kb,
            blind_review_items=blind_items,
        )
    except ValueError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2

    forbidden = [target] if target.is_dir() else []
    allowed_root = Path(args.output_root) if args.output_root else None
    if args.json:
        try:
            saved = audit_rules.safe_write_json(
                Path(args.json),
                report,
                forbidden_roots=forbidden,
                allowed_root=allowed_root,
                overwrite=args.force,
            )
            print(f"[skillhub_preflight] 完整报告已安全写入：{saved}")
        except ValueError as exc:
            print(f"错误：{exc}", file=sys.stderr)
            return 2

    if args.self_review_out:
        try:
            saved_sr = audit_rules.safe_write_json(
                Path(args.self_review_out),
                report["self_review"],
                forbidden_roots=forbidden,
                allowed_root=allowed_root,
                overwrite=args.force,
            )
            print(f"[skillhub_preflight] selfReview JSON 已安全写入：{saved_sr}")
        except ValueError as exc:
            print(f"错误：{exc}", file=sys.stderr)
            return 2

    _print_chinese_summary(report, emit_self_review_arg=args.emit_self_review_arg)
    return compute_exit_code(report, fail_on_blocker=args.fail_on_blocker, fail_on_manual=args.fail_on_manual)


if __name__ == "__main__":
    sys.exit(main())
