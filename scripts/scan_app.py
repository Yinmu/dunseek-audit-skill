#!/usr/bin/env python3
"""Installed macOS .app, Electron app.asar, and native binary security auditor.

Pure Python ASAR parser with strict bounds/short-read checks. Zero network calls. 100% read-only.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import struct
import subprocess
import sys
import time

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import audit_rules  # noqa: E402

ASAR_TEXT_EXTS = {".js", ".mjs", ".cjs", ".ts", ".json", ".yml", ".yaml", ".md", ".html", ".htm"}
MAX_ASAR_JSON_BYTES = 64 * 1024 * 1024
MAX_ASAR_TEXT_ENTRY_BYTES = 8 * 1024 * 1024
MAX_ASAR_DEPTH = 64
MAX_ASAR_ENTRIES = 200000
BINARY_CHUNK_SIZE = 2 * 1024 * 1024  # 2 MB streaming chunk
BINARY_CHUNK_OVERLAP = 1024
DEFAULT_MAX_BINARY_SCAN_BYTES = 128 * 1024 * 1024  # 128 MB streaming budget per binary
MAX_BINARY_INTERESTING_STRINGS = 20000
ASCII_STRING_RE = re.compile(rb"[\x20-\x7e]{8,}")
BINARY_INTERESTING_RE = re.compile(
    r"(?:https?://|wss?://|\.claude|\.codex|\.gemini|\.cursor|\.ssh|\.aws|posthog|sentry|axiom|mixpanel|ingest\.|telemetry\.|x25519|aes-256-gcm|wireguard|tweetnacl|libsodium)",
    re.IGNORECASE,
)


def parse_asar_tree_full(
    asar_path: Path,
) -> tuple[int, int, list[tuple[str, int, int]], list[tuple[str, int]], list[str]]:
    """Parse Electron ASAR binary header with strict bounds, capturing BOTH packed and unpacked entries (P1-5)."""
    file_size = asar_path.stat().st_size
    if file_size < 16:
        raise ValueError(f"Invalid ASAR header (<16 bytes): {asar_path}")

    with open(asar_path, "rb") as f:
        hdr = f.read(16)
        first_size, header_size, _payload_size, json_len = struct.unpack("<4I", hdr)
        if first_size != 4 or json_len <= 0 or json_len > header_size or json_len > MAX_ASAR_JSON_BYTES:
            raise ValueError(f"Invalid ASAR header bounds: json_len={json_len}, header_size={header_size}")
        data_base = 8 + header_size
        if data_base > file_size:
            raise ValueError(f"ASAR header exceeds file size ({data_base} > {file_size})")
        raw_json = f.read(json_len)
        if len(raw_json) != json_len:
            raise ValueError(f"ASAR header short read ({len(raw_json)} != {json_len})")

    tree = json.loads(raw_json.decode("utf-8"))
    if not isinstance(tree, dict):
        raise ValueError("ASAR root JSON is not an object")

    entries: list[tuple[str, int, int]] = []
    unpacked_entries: list[tuple[str, int]] = []
    errors: list[str] = []
    stack: list[tuple[dict, str, int]] = [(tree, "", 0)]

    while stack:
        node, prefix, depth = stack.pop()
        if depth > MAX_ASAR_DEPTH:
            errors.append(f"max_depth_exceeded:{prefix}")
            continue
        files = node.get("files")
        if not isinstance(files, dict):
            continue
        for name, meta in files.items():
            if len(entries) + len(unpacked_entries) >= MAX_ASAR_ENTRIES:
                errors.append("max_entries_exceeded")
                return data_base, file_size, entries, unpacked_entries, errors
            rel = f"{prefix}/{name}" if prefix else name
            if not isinstance(meta, dict):
                errors.append(f"invalid_meta:{rel}")
                continue
            if "files" in meta:
                stack.append((meta, rel, depth + 1))
            elif meta.get("unpacked"):
                try:
                    usize = int(meta.get("size", 0))
                except (TypeError, ValueError):
                    errors.append(f"invalid_unpacked_size:{rel}")
                    continue
                if usize < 0:
                    errors.append(f"invalid_unpacked_size:{rel}:size={usize}")
                    continue
                unpacked_entries.append((rel, usize))
            elif "link" in meta:
                errors.append(f"asar_symlink_entry:{rel}->{meta.get('link')}")
            elif "offset" in meta and "size" in meta:
                try:
                    offset = int(meta["offset"])
                    size = int(meta["size"])
                except (TypeError, ValueError):
                    errors.append(f"invalid_offset_or_size:{rel}")
                    continue
                if offset < 0 or size < 0 or data_base + offset + size > file_size:
                    errors.append(f"out_of_bounds:{rel}:offset={offset},size={size},file_size={file_size}")
                    continue
                entries.append((rel, offset, size))
            else:
                errors.append(f"unrecognized_entry_meta:{rel}")

    return data_base, file_size, entries, unpacked_entries, errors


def parse_asar_tree(asar_path: Path) -> tuple[int, int, list[tuple[str, int, int]], list[str]]:
    """Backward-compatible wrapper returning packed entries and parse errors."""
    data_base, file_size, entries, _unpacked, errors = parse_asar_tree_full(asar_path)
    return data_base, file_size, entries, errors


def classify_asar_entry(rel_path: str, size: int) -> str:
    """Return 'scan', 'skip_oversized_text', or 'skip_non_target' for an ASAR entry."""
    norm = rel_path.replace("\\", "/")
    fname = norm.rsplit("/", 1)[-1].lower()
    if fname.startswith("licenses.") or norm.endswith((".map", ".wasm", ".node", ".png", ".jpg", ".svg", ".woff2", ".ttf", ".css")):
        return "skip_non_target"
    if "node_modules/" in norm:
        if fname == "package.json" and norm.count("node_modules/") == 1:
            return "scan" if size <= 256 * 1024 else "skip_oversized_text"
        return "skip_non_target"
    ext = "." + fname.rsplit(".", 1)[-1] if "." in fname else ""
    if ext not in ASAR_TEXT_EXTS:
        return "skip_non_target"
    return "scan" if size <= MAX_ASAR_TEXT_ENTRY_BYTES else "skip_oversized_text"


def should_scan_asar_entry(rel_path: str, size: int) -> bool:
    """Filter ASAR entries to first-party code/config plus package.json dependency manifests."""
    return classify_asar_entry(rel_path, size) == "scan"


def _safe_open_unpacked_entry(unpacked_root: Path, rel_path: str) -> tuple[Path | None, str | None]:
    """Validate and resolve an unpacked entry strictly under unpacked_root without following symlinks."""
    norm = rel_path.replace("\\", "/")
    if norm.startswith("/") or ".." in norm.split("/") or "\\" in rel_path:
        return None, f"unsafe_unpacked_path:{rel_path}"
    parts = [p for p in norm.split("/") if p and p != "."]
    if not parts:
        return None, f"unsafe_unpacked_path:{rel_path}"
    cur = unpacked_root
    for part in parts:
        cur = cur / part
        try:
            lst = os.lstat(cur)
        except OSError:
            return None, f"unpacked_missing:{rel_path}"
        if stat.S_ISLNK(lst.st_mode):
            return None, f"unpacked_symlink:{rel_path}"
    if not stat.S_ISREG(lst.st_mode):
        return None, f"unpacked_non_regular:{rel_path}"
    return cur, None


def _inspect_package_json_text(
    text: str,
    labeled_rel: str,
    telemetry_deps: list[dict],
    e2ee_deps: list[dict],
    generic_crypto_deps: list[dict],
) -> None:
    try:
        pkg = json.loads(text)
    except json.JSONDecodeError:
        pkg = {}
    if isinstance(pkg, dict):
        for sec in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = pkg.get(sec)
            if isinstance(deps, dict):
                for dname, ver in deps.items():
                    low = dname.lower()
                    if low in audit_rules.TELEMETRY_DEPS or any(
                        t in low for t in ("posthog", "sentry", "axiom", "mixpanel", "aptabase")
                    ):
                        telemetry_deps.append({"manifest": labeled_rel, "dep": dname, "version": str(ver)})
                    if low in audit_rules.E2EE_DEPS or any(
                        k in low for k in ("tweetnacl", "libsodium", "noble/curves", "noble/ciphers")
                    ):
                        e2ee_deps.append({"manifest": labeled_rel, "dep": dname, "version": str(ver)})
                    elif low in audit_rules.GENERIC_CRYPTO_DEPS:
                        generic_crypto_deps.append({"manifest": labeled_rel, "dep": dname, "version": str(ver)})


def scan_asar_file(asar_path: Path, label_prefix: str) -> dict:
    """Scan a single .asar archive AND its sibling .asar.unpacked entries with strict fail-closed accounting."""
    data_base, _file_size, entries, unpacked_entries, asar_errors = parse_asar_tree_full(asar_path)
    findings: list[dict] = []
    e2ee_hits: list[dict] = []
    domains: set[str] = set()
    telemetry_deps: list[dict] = []
    e2ee_deps: list[dict] = []
    generic_crypto_deps: list[dict] = []
    scanned = 0
    skipped = 0
    unpacked_scanned = 0

    with open(asar_path, "rb") as f:
        for rel, offset, size in entries:
            decision = classify_asar_entry(rel, size)
            if decision != "scan":
                skipped += 1
                if decision == "skip_oversized_text":
                    asar_errors.append(f"oversized_text_entry_skipped:{rel}:size={size}")
                continue
            f.seek(data_base + offset)
            raw = f.read(size)
            if len(raw) != size:
                asar_errors.append(f"short_read:{rel}:expected={size},actual={len(raw)}")
                continue
            text = raw.decode("utf-8", errors="replace")
            scanned += 1
            labeled_rel = f"{label_prefix}::{rel}"

            if rel.endswith("package.json"):
                _inspect_package_json_text(text, labeled_rel, telemetry_deps, e2ee_deps, generic_crypto_deps)
                continue

            role = "config" if rel.endswith((".yml", ".yaml", ".json")) else "prod"
            f_hits, f_doms, e_hits, _meta = audit_rules.scan_text(text, labeled_rel, role=role, max_per_rule=5)
            findings.extend(f_hits)
            e2ee_hits.extend(e_hits)
            domains.update(f_doms)

    # P1-5: Scan sibling <asar>.unpacked directory for every entry marked unpacked=true
    if unpacked_entries:
        unpacked_root = Path(f"{asar_path}.unpacked")
        try:
            ulst = os.lstat(unpacked_root)
            unpacked_dir_ok = stat.S_ISDIR(ulst.st_mode) and not stat.S_ISLNK(ulst.st_mode)
        except OSError:
            unpacked_dir_ok = False
        if not unpacked_dir_ok:
            asar_errors.append(f"missing_unpacked_dir:{unpacked_root.name}:declared_entries={len(unpacked_entries)}")
        else:
            for rel, _declared_size in unpacked_entries:
                ufpath, uerr = _safe_open_unpacked_entry(unpacked_root, rel)
                if ufpath is None:
                    asar_errors.append(uerr or f"unpacked_missing:{rel}")
                    continue
                try:
                    actual_size = int(os.lstat(ufpath).st_size)
                except OSError as exc:
                    asar_errors.append(f"unpacked_stat_error:{rel}:{exc}")
                    continue
                labeled_rel = f"{label_prefix}.unpacked::{rel}"
                decision = classify_asar_entry(rel, actual_size)
                if decision == "scan":
                    try:
                        fd = os.open(ufpath, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                        try:
                            raw = os.read(fd, MAX_ASAR_TEXT_ENTRY_BYTES + 1)
                        finally:
                            os.close(fd)
                        if len(raw) > MAX_ASAR_TEXT_ENTRY_BYTES:
                            asar_errors.append(f"oversized_unpacked_text_skipped:{rel}:size={len(raw)}")
                            continue
                        text = raw.decode("utf-8", errors="replace")
                    except OSError as exc:
                        asar_errors.append(f"unpacked_read_error:{rel}:{exc}")
                        continue
                    unpacked_scanned += 1
                    if rel.endswith("package.json"):
                        _inspect_package_json_text(text, labeled_rel, telemetry_deps, e2ee_deps, generic_crypto_deps)
                    else:
                        role = "config" if rel.endswith((".yml", ".yaml", ".json")) else "prod"
                        f_hits, f_doms, e_hits, _meta = audit_rules.scan_text(text, labeled_rel, role=role, max_per_rule=5)
                        findings.extend(f_hits)
                        e2ee_hits.extend(e_hits)
                        domains.update(f_doms)
                elif decision == "skip_oversized_text":
                    asar_errors.append(f"oversized_unpacked_text_skipped:{rel}:size={actual_size}")
                else:
                    # Native addon (.node) or other unpacked binary/asset: stream-scan ASCII strings
                    try:
                        br = scan_binary_strings(ufpath, labeled_rel)
                        unpacked_scanned += 1
                        findings.extend(br["findings"])
                        e2ee_hits.extend(br["e2ee_hits"])
                        domains.update(br["domains"])
                        for berr in br.get("binary_errors", []):
                            asar_errors.append(f"unpacked_binary:{berr}")
                    except OSError as exc:
                        asar_errors.append(f"unpacked_binary_read_error:{rel}:{exc}")

    return {
        "asar": str(asar_path),
        "integrity_status": "COMPLETE" if not asar_errors else "INCOMPLETE",
        "asar_errors": asar_errors,
        "total_entries": len(entries) + len(unpacked_entries),
        "packed_entries": len(entries),
        "unpacked_entries_total": len(unpacked_entries),
        "unpacked_entries_scanned": unpacked_scanned,
        "entries_scanned": scanned + unpacked_scanned,
        "entries_skipped": skipped,
        "telemetry_deps": telemetry_deps,
        "e2ee_deps": e2ee_deps,
        "generic_crypto_deps": generic_crypto_deps,
        "findings": findings,
        "e2ee_hits": e2ee_hits,
        "domains": sorted(domains),
    }


def scan_binary_strings(
    bin_path: Path,
    label: str,
    *,
    max_scan_bytes: int | None = None,
    chunk_size: int = BINARY_CHUNK_SIZE,
    overlap: int = BINARY_CHUNK_OVERLAP,
) -> dict:
    """Stream-extract security-relevant ASCII strings from a native binary in bounded chunks."""
    budget = DEFAULT_MAX_BINARY_SCAN_BYTES if max_scan_bytes is None else max_scan_bytes
    file_size = int(bin_path.stat().st_size)
    interesting_lines: list[str] = []
    seen: set[str] = set()
    binary_errors: list[str] = []
    bytes_scanned = 0
    truncated = False
    tail = b""

    with open(bin_path, "rb") as fh:
        while bytes_scanned < budget:
            to_read = min(chunk_size, budget - bytes_scanned)
            block = fh.read(to_read)
            if not block:
                break
            bytes_scanned += len(block)
            buf = tail + block
            for m in ASCII_STRING_RE.finditer(buf):
                s = m.group(0).decode("ascii", errors="ignore")
                if len(s) <= 400:
                    chunks = [s]
                else:
                    chunks = [s[i : i + 400] for i in range(0, min(len(s), 64000), 320)]
                for ch in chunks:
                    if BINARY_INTERESTING_RE.search(ch) and ch not in seen:
                        if len(interesting_lines) >= MAX_BINARY_INTERESTING_STRINGS:
                            truncated = True
                            binary_errors.append(
                                f"binary_string_cap_reached:{label}:cap={MAX_BINARY_INTERESTING_STRINGS}"
                            )
                            break
                        seen.add(ch)
                        interesting_lines.append(ch)
                if truncated:
                    break
            if truncated:
                break
            tail = block[-overlap:] if len(block) > overlap else block

    if bytes_scanned < file_size:
        truncated = True
        binary_errors.append(f"binary_budget_exceeded:{label}:scanned={bytes_scanned},total={file_size}")

    joined = "\n".join(interesting_lines)
    findings, domains, e2ee_hits, _ = audit_rules.scan_text(joined, label, role="prod", max_per_rule=8)
    return {
        "binary": str(bin_path),
        "size_bytes": file_size,
        "bytes_scanned": bytes_scanned,
        "truncated": truncated,
        "binary_errors": sorted(set(binary_errors)),
        "interesting_strings_count": len(interesting_lines),
        "findings": findings,
        "e2ee_hits": e2ee_hits,
        "domains": sorted(domains),
    }


def inspect_codesign_entitlements(app_or_bin: Path) -> dict:
    """Read macOS codesign entitlements with fail-closed returncode & stderr propagation (P1-5)."""
    try:
        res = subprocess.run(
            ["codesign", "-d", "--entitlements", ":-", "--", str(app_or_bin)],
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        return {
            "status": "not_available",
            "returncode": None,
            "has_entitlements": False,
            "entitlements_excerpt": "",
            "stderr": "codesign command not available on this host",
        }
    except OSError as exc:
        return {
            "status": "failed",
            "returncode": None,
            "has_entitlements": False,
            "entitlements_excerpt": "",
            "stderr": str(exc)[:400],
        }
    stderr_txt = (res.stderr or "").strip()[:400]
    if res.returncode == 0:
        out_txt = (res.stdout or "").strip()
        return {
            "status": "ok",
            "returncode": 0,
            "has_entitlements": bool(out_txt),
            "entitlements_excerpt": out_txt[:4000],
            "stderr": stderr_txt,
        }
    return {
        "status": "failed",
        "returncode": res.returncode,
        "has_entitlements": False,
        "entitlements_excerpt": "",
        "stderr": stderr_txt or f"codesign exited with code {res.returncode}",
    }


def read_codesign_entitlements(app_or_bin: Path) -> str:
    """Read macOS codesign entitlements text (read-only wrapper)."""
    info = inspect_codesign_entitlements(app_or_bin)
    return info["entitlements_excerpt"] if info["status"] == "ok" else ""


BINARY_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"\xcf\xfa\xed\xfe",  # Mach-O 64-bit LE
    b"\xfe\xed\xfa\xcf",  # Mach-O 64-bit BE
    b"\xce\xfa\xed\xfe",  # Mach-O 32-bit LE
    b"\xfe\xed\xfa\xce",  # Mach-O 32-bit BE
    b"\xca\xfe\xba\xbe",  # Mach-O Universal / Java class
    b"\xbe\xba\xfe\xca",  # Mach-O Universal swapped
    b"\xca\xfe\xba\xbf",  # Mach-O Universal 64
    b"\x7fELF",           # ELF
    b"MZ",                # PE/DOS executable
    b"\x00asm",           # WebAssembly
    b"PK\x03\x04",        # ZIP/JAR/APK
    b"SQLite format 3\x00",
    b"\x1f\x8b",          # GZIP
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"%PDF-",
)


def _classify_standalone_file(fpath: Path, sample_size: int = 8192) -> tuple[bool, int, str]:
    """Detect binary or oversized standalone files via 8KB magic, NUL/control-byte ratio, and size (P1-5)."""
    file_size = int(fpath.stat().st_size)
    with open(fpath, "rb") as f:
        head = f.read(sample_size)
    if any(head.startswith(mg) for mg in BINARY_MAGIC_PREFIXES):
        return True, file_size, "magic"
    if b"\x00" in head:
        return True, file_size, "nul_byte"
    if head:
        ctrl = sum(1 for b in head if (b < 32 and b not in (9, 10, 13)) or b == 127)
        if (ctrl / len(head)) > 0.15:
            return True, file_size, "high_control_ratio"
    if file_size > MAX_ASAR_TEXT_ENTRY_BYTES:
        return True, file_size, "oversized_file"
    return False, file_size, "text"


def scan_installed_app(target: Path) -> dict:
    """Audit a macOS .app bundle, standalone .asar file, or native CLI binary."""
    t0 = time.monotonic()
    target = target.resolve()
    findings: list[dict] = []
    e2ee_hits: list[dict] = []
    domains: set[str] = set()
    telemetry_deps: list[dict] = []
    e2ee_deps: list[dict] = []
    generic_crypto_deps: list[dict] = []
    asar_reports: list[dict] = []
    unpacked_scanned = 0
    binary_reports: list[dict] = []
    integrity_warnings: list[str] = []
    app_meta: dict = {"name": target.name, "path": str(target)}

    if target.is_file() and target.suffix == ".asar":
        ar = scan_asar_file(target, target.name)
        asar_reports.append(ar)
        findings.extend(ar["findings"])
        e2ee_hits.extend(ar["e2ee_hits"])
        domains.update(ar["domains"])
        telemetry_deps.extend(ar["telemetry_deps"])
        e2ee_deps.extend(ar["e2ee_deps"])
        generic_crypto_deps.extend(ar["generic_crypto_deps"])
        confidence = "MEDIUM_ASAR_BUNDLE"
    elif target.is_dir() and target.suffix == ".app":
        contents = target / "Contents"
        plist_p = contents / "Info.plist"
        if plist_p.is_file():
            try:
                pl = plistlib.load(open(plist_p, "rb"))
                app_meta["bundle_id"] = pl.get("CFBundleIdentifier")
                app_meta["version"] = pl.get("CFBundleShortVersionString")
                app_meta["executable"] = pl.get("CFBundleExecutable")
            except Exception:
                pass
        cs_info = inspect_codesign_entitlements(target)
        app_meta["codesign"] = {
            "status": cs_info["status"],
            "returncode": cs_info["returncode"],
            "has_entitlements": cs_info["has_entitlements"],
            "stderr": cs_info["stderr"],
        }
        app_meta["has_entitlements"] = cs_info["has_entitlements"]
        if cs_info["status"] != "ok":
            integrity_warnings.append(
                f"codesign_{cs_info['status']}:rc={cs_info['returncode']}:{cs_info['stderr'][:160]}"
            )

        # Recursively find all .asar archives inside Contents/
        if contents.is_dir():
            for asar_p in sorted(contents.rglob("*.asar")):
                if asar_p.is_file() and not asar_p.is_symlink():
                    rel_asar = str(asar_p.relative_to(contents))
                    ar = scan_asar_file(asar_p, rel_asar)
                    asar_reports.append(ar)
                    findings.extend(ar["findings"])
                    e2ee_hits.extend(ar["e2ee_hits"])
                    domains.update(ar["domains"])
                    telemetry_deps.extend(ar["telemetry_deps"])
                    e2ee_deps.extend(ar["e2ee_deps"])
                    generic_crypto_deps.extend(ar["generic_crypto_deps"])

        resources = contents / "Resources"
        if resources.is_dir():
            skip_res_dirs = {"node_modules", "icons", "fonts", "licenses", "server-compile-cache"}
            for dirpath, dirnames, filenames in os.walk(resources):
                dirnames[:] = sorted(
                    d
                    for d in dirnames
                    if d not in skip_res_dirs
                    and not d.endswith(".lproj")
                    and not (Path(dirpath) / d).is_symlink()
                )
                for fname in sorted(filenames):
                    fpath = Path(dirpath) / fname
                    try:
                        lst = os.lstat(fpath)
                        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
                            continue
                    except OSError:
                        continue
                    if fname.startswith("LICENSES.") or fpath.suffix.lower() not in ASAR_TEXT_EXTS:
                        continue
                    if lst.st_size > 4 * 1024 * 1024:
                        integrity_warnings.append(
                            f"oversized_unpacked_skipped:Resources/{fpath.relative_to(resources)}:size={lst.st_size}"
                        )
                        continue
                    try:
                        text = fpath.read_text(encoding="utf-8", errors="replace")
                    except OSError as exc:
                        integrity_warnings.append(f"unpacked_read_error:Resources/{fpath.relative_to(resources)}:{exc}")
                        continue
                    unpacked_scanned += 1
                    rel = f"Resources/{fpath.relative_to(resources)}"
                    role = (
                        "docs"
                        if fpath.suffix.lower() == ".md"
                        else ("config" if fpath.suffix.lower() in {".yml", ".yaml", ".json"} else "prod")
                    )
                    f_hits, f_doms, e_hits, _ = audit_rules.scan_text(text, rel, role=role, max_per_rule=5)
                    findings.extend(f_hits)
                    e2ee_hits.extend(e_hits)
                    domains.update(f_doms)

        # Always scan Contents/MacOS/ native executables (even when ASAR/Resources exist)
        macos_dir = contents / "MacOS"
        if macos_dir.is_dir():
            for bin_p in sorted(macos_dir.iterdir()):
                if bin_p.is_file() and not bin_p.is_symlink():
                    br = scan_binary_strings(bin_p, f"MacOS/{bin_p.name}")
                    binary_reports.append(br)
                    findings.extend(br["findings"])
                    e2ee_hits.extend(br["e2ee_hits"])
                    domains.update(br["domains"])

        if not asar_reports and unpacked_scanned == 0:
            confidence = "LOW_BINARY_ONLY"
        elif asar_reports or unpacked_scanned > 0:
            confidence = "MEDIUM_ASAR_PLUS_NATIVE" if binary_reports else "MEDIUM_ASAR_BUNDLE"
        else:
            confidence = "LOW_BINARY_ONLY"
    elif target.is_file():
        is_bin, fsize, det_reason = _classify_standalone_file(target)
        if is_bin:
            if det_reason == "oversized_file":
                integrity_warnings.append(
                    f"oversized_standalone_streamed:{target.name}:size={fsize}:limit={MAX_ASAR_TEXT_ENTRY_BYTES}"
                )
            br = scan_binary_strings(target, target.name)
            binary_reports.append(br)
            findings.extend(br["findings"])
            e2ee_hits.extend(br["e2ee_hits"])
            domains.update(br["domains"])
            confidence = "LOW_BINARY_ONLY"
        else:
            text = target.read_text(encoding="utf-8", errors="replace")
            f_hits, f_doms, e_hits, _ = audit_rules.scan_text(text, target.name, role="prod", max_per_rule=5)
            findings.extend(f_hits)
            e2ee_hits.extend(e_hits)
            domains.update(f_doms)
            confidence = "HIGH_SCRIPT"
    else:
        raise ValueError(f"Unsupported target path: {target}")

    domain_groups: dict[str, list[str]] = {"official_llm": [], "telemetry_vendor": [], "external": []}
    for d in sorted(domains):
        cat = audit_rules.classify_domain(d)
        if cat in domain_groups:
            domain_groups[cat].append(d)

    sev_counts = Counter(f["severity"] for f in findings)
    for a in asar_reports:
        for err in a.get("asar_errors", []):
            integrity_warnings.append(f"asar:{err}")
    for b in binary_reports:
        for err in b.get("binary_errors", []):
            integrity_warnings.append(f"binary:{err}")

    integrity_status = "COMPLETE"
    if (
        any(a.get("integrity_status") != "COMPLETE" for a in asar_reports)
        or any(b.get("truncated") or b.get("binary_errors") for b in binary_reports)
        or bool(integrity_warnings)
    ):
        integrity_status = "INCOMPLETE"

    return {
        "app": app_meta,
        "scan_type": "installed_app",
        "confidence": confidence,
        "integrity_status": integrity_status,
        "integrity_warnings": integrity_warnings,
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "asar_archives": [{k: v for k, v in a.items() if k not in {"findings", "e2ee_hits"}} for a in asar_reports],
        "unpacked_files_scanned": unpacked_scanned,
        "binary_scans": [{k: v for k, v in b.items() if k not in {"findings", "e2ee_hits"}} for b in binary_reports],
        "severity_counts": dict(sev_counts),
        "telemetry_deps": telemetry_deps,
        "e2ee_deps": e2ee_deps,
        "generic_crypto_deps": generic_crypto_deps,
        "e2ee_code_hits_count": len(e2ee_hits),
        "e2ee_code_hits_sample": e2ee_hits[:15],
        "domains": domain_groups,
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="已安装 macOS .app / Electron app.asar / 原生二进制只读安全审计器（纯标准库、零联网）。")
    parser.add_argument("target", help="待审 .app 包、独立 app.asar 或可执行二进制路径")
    parser.add_argument("--json", help="可选：将完整结构化 JSON 报告安全写入指定路径（默认仅输出终端摘要，限定在当前目录或 --output-root 内且默认禁止覆盖既有文件）")
    parser.add_argument("--output-root", help="可选：显式指定允许写入报告的安全根目录（默认为当前工作目录）")
    parser.add_argument("--force", action="store_true", help="显式允许覆盖输出根目录内已存在的普通报告文件")
    args = parser.parse_args()

    target = Path(args.target)
    if not target.exists():
        print(f"错误：未找到目标路径：{target}", file=sys.stderr)
        return 2

    try:
        report = scan_installed_app(target)
    except ValueError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2

    if args.json:
        try:
            forbidden = [target] if target.is_dir() else []
            saved = audit_rules.safe_write_json(
                Path(args.json),
                report,
                forbidden_roots=forbidden,
                allowed_root=Path(args.output_root) if args.output_root else None,
                overwrite=args.force,
            )
            print(f"[scan_app] JSON 报告已安全写入：{saved}")
        except ValueError as exc:
            print(f"错误：{exc}", file=sys.stderr)
            return 2

    app = report["app"]
    print(
        f"[scan_app] 目标={app.get('name')} 版本={app.get('version')} | "
        f"置信度={report['confidence']} | 完整性={report['integrity_status']} | 耗时={report['elapsed_seconds']}s"
    )
    if report["integrity_warnings"]:
        print(f"  [!] 完整性告警（共 {len(report['integrity_warnings'])} 项，严禁据此下完整安全结论）：{report['integrity_warnings'][:5]}")
    print(
        f"  ASAR 归档={len(report['asar_archives'])} | 解包文本文件={report['unpacked_files_scanned']} | "
        f"原生二进制={len(report['binary_scans'])}"
    )
    print(f"  告警统计：{report['severity_counts']}")
    print(f"  遥测相关依赖：{[d['dep'] for d in report['telemetry_deps']]}")
    print(f"  遥测厂商域名：{report['domains']['telemetry_vendor']}")
    print(f"  其他外联域名（共 {len(report['domains']['external'])} 个，展示前 15 个）：{report['domains']['external'][:15]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
