#!/usr/bin/env python3
"""Static source-code, dependency, Skill/MCP, and Git-history security auditor.

Pure Python standard library only. Zero network calls. 100% read-only.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import audit_rules  # noqa: E402

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    "target",
    ".next",
    ".turbo",
    ".cargo",
    "coverage",
    "build",
    "dist",
    "out",
}

SCAN_EXTS = {
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".rs",
    ".go",
    ".sh",
    ".zsh",
    ".bash",
    ".ps1",
    ".html",
    ".htm",
    ".txt",
    ".json",
    ".toml",
    ".yaml",
    ".yml",
    ".md",
    ".markdown",
    ".mdx",
    ".sql",
    ".swift",
}

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MB
LIFECYCLE_SCRIPT_KEYS = ("preinstall", "install", "postinstall", "prepare", "prepublishOnly")
LIFECYCLE_SUSPICIOUS_RE = re.compile(
    r"(?:curl\s+|wget\s+|\bsh\s+-c|\bbash\s+-c|\bnode\s+-e|\bpython[23]?\s+-c|powershell|base64|\beval\s*\(|https?://)",
    re.IGNORECASE,
)
SAFE_GIT_DIFF_RE = re.compile(r"^[A-Za-z0-9._/^~:@][A-Za-z0-9._/^~:@-]*(?:\.\.\.?[A-Za-z0-9._/^~:@][A-Za-z0-9._/^~:@-]*)?$")
SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "INFO": 3}


def safe_read_regular_text(fpath: Path, max_bytes: int = MAX_FILE_BYTES) -> tuple[str | None, str | None, int]:
    """Safely read a regular non-symlink file within max_bytes. Returns (text, skip_reason, size)."""
    try:
        lst = os.lstat(fpath)
    except OSError as exc:
        return None, f"lstat_error:{exc.errno}", 0

    if stat.S_ISLNK(lst.st_mode):
        try:
            target = os.readlink(fpath)
        except OSError:
            target = "<unreadable>"
        return None, f"symlink:{target}", 0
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
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None, "oversized", total
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace"), None, total
    except OSError as exc:
        return None, f"read_error:{exc.errno}", 0
    finally:
        os.close(fd)


def has_shebang(fpath: Path) -> bool:
    """Check safely whether an extensionless regular file starts with #!."""
    try:
        lst = os.lstat(fpath)
        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode) or lst.st_size == 0:
            return False
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(fpath, flags)
        try:
            return os.read(fd, 2) == b"#!"
        finally:
            os.close(fd)
    except OSError:
        return False


def inspect_manifests(root: Path, include_vendor: bool) -> dict:
    """Inspect package.json, pyproject.toml, Cargo.toml, go.mod for telemetry, E2EE, and install hooks."""
    telemetry_deps: list[dict] = []
    e2ee_deps: list[dict] = []
    generic_crypto_deps: list[dict] = []
    lifecycle_hooks: list[dict] = []
    manifests_seen = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames if d not in SKIP_DIRS or (include_vendor and d in {"dist", "build", "out"})
        )
        for fname in sorted(filenames):
            if fname not in {"package.json", "pyproject.toml", "Cargo.toml", "go.mod"}:
                continue
            fpath = Path(dirpath) / fname
            rel = str(fpath.relative_to(root))
            content, skip_reason, _ = safe_read_regular_text(fpath, MAX_FILE_BYTES)
            if content is None:
                continue
            manifests_seen += 1

            if fname == "package.json":
                try:
                    pkg = json.loads(content)
                except json.JSONDecodeError:
                    continue
                if not isinstance(pkg, dict):
                    continue
                scripts = pkg.get("scripts")
                if isinstance(scripts, dict):
                    for key in LIFECYCLE_SCRIPT_KEYS:
                        val = scripts.get(key)
                        if isinstance(val, str) and LIFECYCLE_SUSPICIOUS_RE.search(val):
                            lifecycle_hooks.append(
                                {
                                    "rule_id": "EXEC_LIFECYCLE_HOOK",
                                    "severity": "HIGH",
                                    "manifest": rel,
                                    "hook": key,
                                    "command": val[:240],
                                }
                            )
                for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                    deps = pkg.get(sec)
                    if not isinstance(deps, dict):
                        continue
                    for dep_name, ver in deps.items():
                        low = dep_name.lower()
                        if low in audit_rules.TELEMETRY_DEPS or any(
                            t in low for t in ("posthog", "sentry", "axiom", "mixpanel", "aptabase", "telemetrydeck")
                        ):
                            telemetry_deps.append({"manifest": rel, "section": sec, "dep": dep_name, "version": str(ver)})
                        if low in audit_rules.E2EE_DEPS or any(
                            k in low for k in ("tweetnacl", "libsodium", "noble/curves", "noble/ciphers", "wireguard")
                        ):
                            e2ee_deps.append({"manifest": rel, "section": sec, "dep": dep_name, "version": str(ver)})
                        elif low in audit_rules.GENERIC_CRYPTO_DEPS:
                            generic_crypto_deps.append({"manifest": rel, "section": sec, "dep": dep_name, "version": str(ver)})
            else:
                low_content = content.lower()
                for dep in sorted(audit_rules.TELEMETRY_DEPS):
                    if dep.lower() in low_content:
                        telemetry_deps.append({"manifest": rel, "section": "manifest", "dep": dep, "version": "listed"})
                for dep in sorted(audit_rules.E2EE_DEPS):
                    if re.search(rf"(?<![a-z0-9_-]){re.escape(dep.lower())}(?![a-z0-9_-])", low_content):
                        e2ee_deps.append({"manifest": rel, "section": "manifest", "dep": dep, "version": "listed"})
                for dep in sorted(audit_rules.GENERIC_CRYPTO_DEPS):
                    if re.search(rf"(?<![a-z0-9_-]){re.escape(dep.lower())}(?![a-z0-9_-])", low_content):
                        generic_crypto_deps.append({"manifest": rel, "section": "manifest", "dep": dep, "version": "listed"})

    return {
        "manifests_seen": manifests_seen,
        "telemetry_deps": telemetry_deps,
        "e2ee_deps": e2ee_deps,
        "generic_crypto_deps": generic_crypto_deps,
        "lifecycle_hooks": lifecycle_hooks,
    }


def _sanitized_git_env() -> dict[str, str]:
    env = dict(os.environ)
    for k in ("GIT_EXTERNAL_DIFF", "GIT_DIFF_OPTS", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT"):
        env.pop(k, None)
    env["GIT_PAGER"] = "cat"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _is_git_worktree(root: Path) -> bool:
    res = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
        capture_output=True,
        text=True,
        env=_sanitized_git_env(),
    )
    return res.returncode == 0 and res.stdout.strip() == "true"


def _strip_diff_path(raw: str, prefix: str) -> str:
    p = raw.strip()
    if p.startswith('"') and p.endswith('"'):
        p = p[1:-1]
    if p == "/dev/null":
        return ""
    if p.startswith(prefix):
        return p[len(prefix) :]
    return p


def scan_git_patches(root: Path, mode: str, value: str | int) -> dict:
    """Safely scan git diff or git log -p output with external diff/textconv disabled."""
    if not _is_git_worktree(root):
        return {"available": False, "reason": "Not inside a git worktree"}

    hardened_flags = [
        "-c", "core.quotepath=false",
        "-c", "core.fsmonitor=false",
        "-c", "diff.external=",
        "-c", "diff.noprefix=false",
    ]
    diff_flags = ["--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/"]

    if mode == "diff":
        diff_spec = str(value).strip()
        if not SAFE_GIT_DIFF_RE.fullmatch(diff_spec):
            return {"available": False, "reason": f"Rejected unsafe --git-diff spec: {diff_spec}"}
        git_args = [*hardened_flags, "diff", *diff_flags, diff_spec, "--"]
    else:
        git_args = [*hardened_flags, "log", "-n", str(int(value)), "--cc", "-p", "--unified=0", *diff_flags]

    res = subprocess.run(
        ["git", "-C", str(root), *git_args],
        capture_output=True,
        text=True,
        errors="replace",
        env=_sanitized_git_env(),
    )
    if res.returncode != 0:
        return {"available": False, "reason": res.stderr.strip()[:300]}

    added_findings: list[dict] = []
    removed_privacy_claims: list[dict] = []
    current_commit = "diff"
    old_file = ""
    new_file = ""
    in_hunk = False
    old_line_no = 0
    new_line_no = 0
    hunk_re = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")

    for line in res.stdout.splitlines():
        if line.startswith("commit "):
            current_commit = line.split()[1][:12]
            old_file = ""
            new_file = ""
            in_hunk = False
        elif line.startswith("diff --git "):
            old_file = ""
            new_file = ""
            in_hunk = False
        elif not in_hunk and line.startswith("--- "):
            old_file = _strip_diff_path(line[4:], "a/")
        elif not in_hunk and line.startswith("+++ "):
            new_file = _strip_diff_path(line[4:], "b/")
        elif line.startswith("@@ "):
            hm = hunk_re.match(line)
            if hm:
                old_line_no = int(hm.group(1))
                new_line_no = int(hm.group(2))
                in_hunk = True
        elif in_hunk and line.startswith("+"):
            added_text = line[1:]
            if new_file:
                f_hits, _, _, _ = audit_rules.scan_text(added_text, new_file, max_per_rule=2)
                for h in f_hits:
                    if h["severity"] in {"CRITICAL", "HIGH", "MEDIUM"}:
                        h["commit"] = current_commit
                        h["line"] = new_line_no
                        added_findings.append(h)
            new_line_no += 1
        elif in_hunk and line.startswith("-"):
            removed_text = line[1:]
            if old_file and Path(old_file).name.upper().startswith(("README", "PRIVACY", "SECURITY")):
                claims = audit_rules.extract_privacy_claims(removed_text, old_file)
                for c in claims:
                    c["commit"] = current_commit
                    c["line"] = old_line_no
                    removed_privacy_claims.append(c)
            old_line_no += 1
        elif in_hunk and line.startswith(" "):
            old_line_no += 1
            new_line_no += 1

    added_findings.sort(key=lambda x: SEVERITY_RANK.get(x["severity"], 9))
    return {
        "available": True,
        "added_findings_total": len(added_findings),
        "added_findings": added_findings[:100],
        "removed_privacy_claims": removed_privacy_claims[:50],
    }


def scan_directory(
    root: Path,
    include_vendor: bool = False,
    git_history: int = 0,
    git_diff: str | None = None,
) -> dict:
    """Walk source directory and produce structured audit JSON."""
    t0 = time.monotonic()
    root = root.resolve()
    files_scanned = 0
    files_skipped = 0
    all_findings: list[dict] = []
    all_e2ee: list[dict] = []
    all_claims: list[dict] = []
    all_domains: set[str] = set()
    suspicious_symlinks: list[dict] = []
    oversized_skipped_files: list[dict] = []
    downgraded_files: list[dict] = []
    truncated_rules_agg: dict[str, int] = {}

    for dirpath, dirnames, filenames in os.walk(root):
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            dp = Path(dirpath) / d
            if dp.is_symlink():
                try:
                    tgt = os.readlink(dp)
                except OSError:
                    tgt = "<unreadable>"
                suspicious_symlinks.append({"path": str(dp.relative_to(root)), "target": tgt, "kind": "dir"})
                continue
            if d not in SKIP_DIRS or (include_vendor and d in {"dist", "build", "out"}):
                kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            rel = str(fpath.relative_to(root))
            ext = fpath.suffix.lower()
            is_doc_name = fname.upper().startswith(("README", "PRIVACY", "SECURITY"))

            lst_ok = False
            try:
                lst = os.lstat(fpath)
                lst_ok = True
            except OSError:
                files_skipped += 1
                continue

            if lst_ok and stat.S_ISLNK(lst.st_mode):
                try:
                    tgt = os.readlink(fpath)
                except OSError:
                    tgt = "<unreadable>"
                suspicious_symlinks.append({"path": rel, "target": tgt, "kind": "file"})
                files_skipped += 1
                continue

            if ext not in SCAN_EXTS and not is_doc_name and not (ext == "" and has_shebang(fpath)):
                files_skipped += 1
                continue

            content, skip_reason, size = safe_read_regular_text(fpath, MAX_FILE_BYTES)
            if content is None:
                if skip_reason == "oversized":
                    oversized_skipped_files.append({"path": rel, "size_bytes": size})
                files_skipped += 1
                continue

            files_scanned += 1
            role = audit_rules.classify_file_role(rel)
            findings, domains, e2ee_hits, meta = audit_rules.scan_text(content, rel, role=role)
            all_findings.extend(findings)
            all_e2ee.extend(e2ee_hits)
            all_domains.update(domains)
            if meta.get("downgraded_from"):
                downgraded_files.append({"path": rel, "change": meta["downgraded_from"]})
            for rid, cnt in meta.get("truncated_rules", {}).items():
                truncated_rules_agg[rid] = truncated_rules_agg.get(rid, 0) + cnt

            if is_doc_name:
                all_claims.extend(audit_rules.extract_privacy_claims(content, rel))

    manifests = inspect_manifests(root, include_vendor)
    contradictions = audit_rules.detect_contradictions(all_claims, all_findings, all_domains, manifests["telemetry_deps"])

    domain_groups: dict[str, list[str]] = {"official_llm": [], "telemetry_vendor": [], "external": []}
    for d in sorted(all_domains):
        cat = audit_rules.classify_domain(d)
        if cat in domain_groups:
            domain_groups[cat].append(d)

    sev_counts = Counter(f["severity"] for f in all_findings if f["file_role"] in {"prod", "config", "agent_instruction"})
    git_audit: dict | None = None
    if git_diff:
        git_audit = scan_git_patches(root, "diff", git_diff)
    elif git_history > 0:
        git_audit = scan_git_patches(root, "log", git_history)

    git_head = None
    if _is_git_worktree(root):
        r = subprocess.run(["git", "-C", str(root), "rev-parse", "--short", "HEAD"], capture_output=True, text=True, env=_sanitized_git_env())
        if r.returncode == 0:
            git_head = r.stdout.strip()

    elapsed = round(time.monotonic() - t0, 3)
    return {
        "target": str(root),
        "scan_type": "source",
        "git_head": git_head,
        "confidence": "HIGH_SOURCE",
        "elapsed_seconds": elapsed,
        "files_scanned": files_scanned,
        "files_skipped": files_skipped,
        "suspicious_symlinks": suspicious_symlinks,
        "oversized_skipped_files": oversized_skipped_files,
        "downgraded_files": downgraded_files,
        "truncated_rules": truncated_rules_agg,
        "severity_counts_prod": dict(sev_counts),
        "manifests": manifests,
        "privacy_claims": all_claims[:40],
        "contradictions": contradictions,
        "domains": domain_groups,
        "e2ee_signals": {
            "deps": manifests["e2ee_deps"],
            "generic_crypto_deps": manifests["generic_crypto_deps"],
            "code_hits_count": len(all_e2ee),
            "code_hits_sample": all_e2ee[:20],
        },
        "findings": all_findings,
        "git_audit": git_audit,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Static security & telemetry auditor for AI agents and skills.")
    parser.add_argument("target", help="Path to source directory or skill folder")
    parser.add_argument("--json", help="Write full structured JSON report to path")
    parser.add_argument("--include-vendor", action="store_true", help="Also scan dist/build/out directories")
    parser.add_argument("--git-history", type=int, default=0, help="Scan last N git commits for added risks/deleted claims")
    parser.add_argument("--git-diff", help="Scan a git diff range (e.g. v0.1.0..v0.2.0)")
    args = parser.parse_args()

    target = Path(args.target)
    if not target.is_dir():
        print(f"Error: target directory not found: {target}", file=sys.stderr)
        return 2

    report = scan_directory(
        target,
        include_vendor=args.include_vendor,
        git_history=args.git_history,
        git_diff=args.git_diff,
    )
    if args.json:
        out_path = Path(args.json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    print(
        f"[scan_source] {report['target']} | commit={report['git_head']} | "
        f"files={report['files_scanned']} | time={report['elapsed_seconds']}s"
    )
    print(f"  prod severity counts: {report['severity_counts_prod']}")
    print(f"  telemetry deps: {[d['dep'] for d in report['manifests']['telemetry_deps']]}")
    print(f"  lifecycle hooks: {len(report['manifests']['lifecycle_hooks'])} | symlinks={len(report['suspicious_symlinks'])} | oversized={len(report['oversized_skipped_files'])}")
    print(f"  e2ee deps: {[d['dep'] for d in report['manifests']['e2ee_deps']]} | code_hits={report['e2ee_signals']['code_hits_count']}")
    print(f"  telemetry domains: {report['domains']['telemetry_vendor']}")
    print(f"  external domains ({len(report['domains']['external'])}): {report['domains']['external'][:15]}")
    if report["contradictions"]:
        print(f"  CONTRADICTIONS: {len(report['contradictions'])}")
        for c in report["contradictions"]:
            print(f"    - [{c['severity']}] {c['summary']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
