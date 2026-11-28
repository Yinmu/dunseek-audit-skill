#!/usr/bin/env python3
"""Validate dunseek-audit-skill structure, strict zero-network stdlib AST rules, and atomic workspace mirror.

Pure Python standard library only.
"""

from __future__ import annotations

import argparse
import ast
import importlib.util
from pathlib import Path
import re
import shutil
import sys
import sysconfig

SKILL_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_SKILL_NAME = "dunseek-audit"
FRONTMATTER_RE = re.compile(r"\A---\s*\n(.*?)\n---\s*\n", re.DOTALL)
MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
FORBIDDEN_SUFFIXES = {".db", ".sqlite", ".sqlite3", ".xlsx", ".xls", ".zip", ".tar", ".gz", ".asar"}
IGNORE_COPY_NAMES = {".git", "__pycache__", ".DS_Store", ".pytest_cache", ".venv"}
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
    "asyncio",
}
FORBIDDEN_DYNAMIC_CALLS = {"__import__", "eval", "exec", "compile"}
ALLOWED_SUBPROCESS_BINS = {"git", "codesign", "pgrep", "ps", "lsof", "crontab"}

REQUIRED_FILES = [
    "SKILL.md",
    "README.md",
    "LICENSE",
    "agents/openai.yaml",
    "references/threat-model.md",
    "references/rule-catalog.md",
    "references/runtime-firewall-guide.md",
    "scripts/audit_rules.py",
    "scripts/scan_source.py",
    "scripts/scan_app.py",
    "scripts/probe_runtime.py",
    "scripts/test_audit.py",
    "scripts/validate_skill.py",
]


def parse_frontmatter(text: str) -> tuple[dict[str, str], list[str]]:
    errors: list[str] = []
    match = FRONTMATTER_RE.match(text)
    if not match:
        return {}, ["SKILL.md is missing valid YAML frontmatter delimited by ---"]

    meta: dict[str, str] = {}
    for raw_line in match.group(1).splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, value = line.split(":", 1)
        meta[key.strip()] = value.strip().strip('"').strip("'")

    name = meta.get("name", "")
    desc = meta.get("description", "")
    if name != EXPECTED_SKILL_NAME:
        errors.append(f"Frontmatter 'name' must be '{EXPECTED_SKILL_NAME}', got '{name}'")
    if not desc:
        errors.append("Frontmatter 'description' must be non-empty")
    elif len(desc) > 1024:
        errors.append(f"Frontmatter 'description' too long ({len(desc)} > 1024 chars)")
    if "<" in desc or ">" in desc:
        errors.append("Frontmatter 'description' cannot contain XML angle brackets (< or >)")
    return meta, errors


def check_markdown_links(md_path: Path) -> list[str]:
    errors: list[str] = []
    content = md_path.read_text(encoding="utf-8")
    for raw_target in MD_LINK_RE.findall(content):
        target = raw_target.strip().split()[0]
        if not target or target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        clean_target = target.split("#", 1)[0]
        if not clean_target:
            continue
        resolved = (md_path.parent / clean_target).resolve()
        try:
            resolved.relative_to(SKILL_ROOT.resolve())
        except ValueError:
            errors.append(f"{md_path.relative_to(SKILL_ROOT)}: link escapes skill root -> {target}")
            continue
        if not resolved.exists():
            errors.append(f"{md_path.relative_to(SKILL_ROOT)}: broken link -> {target}")
    return errors


def check_openai_yaml(path: Path) -> list[str]:
    if not path.is_file():
        return ["Missing agents/openai.yaml"]
    text = path.read_text(encoding="utf-8")
    required_keys = [
        "interface:",
        "display_name:",
        "short_description:",
        "default_prompt:",
        "policy:",
        "allow_implicit_invocation:",
    ]
    return [f"agents/openai.yaml missing key: {k}" for k in required_keys if k not in text]


def is_stdlib_module(mod: str) -> bool:
    """Check whether module belongs to Python stdlib (supports Python 3.9+ and 3.10+)."""
    stdlib_names = getattr(sys, "stdlib_module_names", None)
    if stdlib_names is not None:
        return mod in stdlib_names
    if mod in sys.builtin_module_names:
        return True
    spec = importlib.util.find_spec(mod)
    if spec is None or not spec.origin:
        return False
    stdlib_dir = str(Path(sysconfig.get_path("stdlib")).resolve())
    return str(Path(spec.origin).resolve()).startswith(stdlib_dir) and "site-packages" not in spec.origin


def _call_name(func: ast.AST) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        return f"{func.value.id}.{func.attr}"
    return ""


def check_stdlib_and_zero_network() -> list[str]:
    errors: list[str] = []
    local_mods = {p.stem for p in (SKILL_ROOT / "scripts").glob("*.py")}
    for py_path in sorted((SKILL_ROOT / "scripts").glob("*.py")):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            mods: list[str] = []
            if isinstance(node, ast.Import):
                mods = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods = [node.module.split(".")[0]]
            for mod in mods:
                if mod in FORBIDDEN_NETWORK_IMPORTS:
                    errors.append(f"{py_path.name}: forbidden network module import '{mod}'")
                elif mod == "importlib":
                    # Only allow importlib.util for Python 3.9 stdlib fallback in validate_skill.py
                    if py_path.name != "validate_skill.py":
                        errors.append(f"{py_path.name}: forbidden dynamic import module 'importlib'")
                elif mod != "__future__" and not is_stdlib_module(mod) and mod not in local_mods:
                    errors.append(f"{py_path.name}: non-stdlib import '{mod}'")

            if isinstance(node, ast.Call):
                cname = _call_name(node.func)
                if cname in FORBIDDEN_DYNAMIC_CALLS or cname == "importlib.import_module":
                    errors.append(f"{py_path.name}: forbidden dynamic execution call '{cname}'")
                if cname in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output"}:
                    if node.args and isinstance(node.args[0], ast.List) and node.args[0].elts:
                        first = node.args[0].elts[0]
                        if isinstance(first, ast.Constant) and isinstance(first.value, str):
                            if first.value not in ALLOWED_SUBPROCESS_BINS:
                                errors.append(f"{py_path.name}: disallowed subprocess binary '{first.value}'")
                        else:
                            errors.append(f"{py_path.name}: subprocess binary must be a literal string")
                    else:
                        errors.append(f"{py_path.name}: subprocess command must be a literal list starting with allowlisted binary")
    return errors


TEXT_SCAN_SUFFIXES = {".md", ".py", ".yaml", ".yml", ".json", ".txt", ".toml", ".sh"}
PRIVATE_LEAK_PATTERNS = [
    (re.compile(r"/Users/[A-Za-z0-9._-]+"), "hardcoded macOS user path (/Users/...)"),
    (re.compile(r"/home/[A-Za-z0-9._-]+"), "hardcoded Linux user path (/home/...)"),
    (re.compile(r"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+"), "hardcoded Windows user path"),
    (re.compile(r"https?://[a-z0-9-]+\.feishu\.cn/base/[A-Za-z0-9]+"), "hardcoded Feishu Bitable URL"),
    (re.compile(r"--base-token\s+(?!<)[A-Za-z0-9]{16,}"), "hardcoded Feishu base token"),
    (re.compile(r"本工作区为.+本人账号服务"), "personal account lock leaked into public skill"),
]


def check_repo_hygiene() -> list[str]:
    errors: list[str] = []
    for item in SKILL_ROOT.rglob("*"):
        if ".git" in item.parts or "__pycache__" in item.parts:
            continue
        if item.is_symlink():
            errors.append(f"Symlink not allowed inside skill repo: {item.relative_to(SKILL_ROOT)}")
            continue
        if not item.is_file():
            continue
        if item.suffix.lower() in FORBIDDEN_SUFFIXES:
            errors.append(f"Forbidden binary/dataset file in skill repo: {item.relative_to(SKILL_ROOT)}")
        if item.stat().st_size > 512 * 1024:
            errors.append(f"Oversized file (>512KB): {item.relative_to(SKILL_ROOT)}")
    return errors


def check_public_privacy() -> list[str]:
    """Ensure no hardcoded local machine paths, private tokens, or personal locks appear in the public skill."""
    errors: list[str] = []
    self_path = Path(__file__).resolve()
    for item in SKILL_ROOT.rglob("*"):
        if any(part in IGNORE_COPY_NAMES for part in item.parts) or item.is_symlink() or not item.is_file():
            continue
        if item.resolve() == self_path or item.suffix.lower() not in TEXT_SCAN_SUFFIXES:
            continue
        text = item.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), 1):
            for pattern, label in PRIVATE_LEAK_PATTERNS:
                if pattern.search(line):
                    errors.append(f"{item.relative_to(SKILL_ROOT)}:{lineno}: {label}")
    return errors


def validate_skill() -> tuple[list[str], dict[str, str]]:
    errors: list[str] = []
    for rel in REQUIRED_FILES:
        if not (SKILL_ROOT / rel).is_file():
            errors.append(f"Missing required file: {rel}")

    skill_md = SKILL_ROOT / "SKILL.md"
    meta: dict[str, str] = {}
    if skill_md.is_file():
        meta, fm_errors = parse_frontmatter(skill_md.read_text(encoding="utf-8"))
        errors.extend(fm_errors)

    for md_file in SKILL_ROOT.rglob("*.md"):
        if ".git" in md_file.parts:
            continue
        errors.extend(check_markdown_links(md_file))

    errors.extend(check_openai_yaml(SKILL_ROOT / "agents/openai.yaml"))
    errors.extend(check_stdlib_and_zero_network())
    errors.extend(check_repo_hygiene())
    errors.extend(check_public_privacy())
    return errors, meta


def sync_workspace(copy_fn=shutil.copytree) -> Path:
    """Safely stage-copy to .agents/skills/dunseek-audit with rollback on failure."""
    workspace_root = SKILL_ROOT.parent
    skills_dir = workspace_root / ".agents" / "skills"
    skills_dir.mkdir(parents=True, exist_ok=True)
    target_dir = skills_dir / EXPECTED_SKILL_NAME
    staging_dir = skills_dir / f".{EXPECTED_SKILL_NAME}.staging"
    backup_dir = skills_dir / f".{EXPECTED_SKILL_NAME}.backup"

    if staging_dir.exists():
        shutil.rmtree(staging_dir)
    if backup_dir.exists():
        shutil.rmtree(backup_dir)

    def _ignore(_dir: str, names: list[str]) -> set[str]:
        return {n for n in names if n in IGNORE_COPY_NAMES}

    try:
        copy_fn(SKILL_ROOT, staging_dir, ignore=_ignore, symlinks=False)
        if not (staging_dir / "SKILL.md").is_file():
            raise RuntimeError("Staged mirror missing SKILL.md")
    except Exception:
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)
        raise

    try:
        if target_dir.exists():
            target_dir.rename(backup_dir)
        staging_dir.rename(target_dir)
    except Exception:
        if not target_dir.exists() and backup_dir.exists():
            backup_dir.rename(target_dir)
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)
        raise
    finally:
        if backup_dir.exists():
            shutil.rmtree(backup_dir, ignore_errors=True)

    return target_dir


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate dunseek-audit-skill structure and stdlib hygiene.")
    parser.add_argument("--sync-workspace", action="store_true", help="Safely mirror to ../.agents/skills/dunseek-audit/")
    args = parser.parse_args()

    errors, meta = validate_skill()
    if errors:
        print(f"Validation FAILED ({len(errors)} issues):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(f"Validation PASSED: name='{meta.get('name')}', files={len(REQUIRED_FILES)}, pure stdlib & zero-network verified.")
    if args.sync_workspace:
        dst = sync_workspace()
        print(f"Workspace mirror synced -> {dst}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
