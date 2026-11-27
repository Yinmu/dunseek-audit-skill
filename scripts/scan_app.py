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
MAX_ASAR_DEPTH = 64
MAX_ASAR_ENTRIES = 200000
ASCII_STRING_RE = re.compile(rb"[\x20-\x7e]{8,}")
BINARY_INTERESTING_RE = re.compile(
    r"(?:https?://|wss?://|\.claude|\.codex|\.gemini|\.cursor|\.ssh|\.aws|posthog|sentry|axiom|mixpanel|ingest\.|telemetry\.|x25519|aes-256-gcm|wireguard|tweetnacl|libsodium)",
    re.IGNORECASE,
)


def parse_asar_tree(asar_path: Path) -> tuple[int, int, list[tuple[str, int, int]], list[str]]:
    """Parse Electron ASAR binary header with strict bounds and iterative walk."""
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
            if len(entries) >= MAX_ASAR_ENTRIES:
                errors.append("max_entries_exceeded")
                return data_base, file_size, entries, errors
            rel = f"{prefix}/{name}" if prefix else name
            if not isinstance(meta, dict):
                errors.append(f"invalid_meta:{rel}")
                continue
            if "files" in meta:
                stack.append((meta, rel, depth + 1))
            elif "offset" in meta and "size" in meta and not meta.get("unpacked"):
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

    return data_base, file_size, entries, errors


def should_scan_asar_entry(rel_path: str, size: int) -> bool:
    """Filter ASAR entries to first-party code/config plus package.json dependency manifests."""
    norm = rel_path.replace("\\", "/")
    fname = norm.rsplit("/", 1)[-1].lower()
    if fname.startswith("licenses.") or norm.endswith((".map", ".wasm", ".node", ".png", ".jpg", ".svg", ".woff2", ".ttf", ".css")):
        return False
    if "node_modules/" in norm:
        return fname == "package.json" and norm.count("node_modules/") == 1 and size <= 256 * 1024
    ext = "." + fname.rsplit(".", 1)[-1] if "." in fname else ""
    if ext not in ASAR_TEXT_EXTS:
        return False
    return size <= 8 * 1024 * 1024


def scan_asar_file(asar_path: Path, label_prefix: str) -> dict:
    """Scan a single .asar archive directly by byte offset with strict short-read verification."""
    data_base, _file_size, entries, asar_errors = parse_asar_tree(asar_path)
    findings: list[dict] = []
    e2ee_hits: list[dict] = []
    domains: set[str] = set()
    telemetry_deps: list[dict] = []
    e2ee_deps: list[dict] = []
    generic_crypto_deps: list[dict] = []
    scanned = 0
    skipped = 0

    with open(asar_path, "rb") as f:
        for rel, offset, size in entries:
            if not should_scan_asar_entry(rel, size):
                skipped += 1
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
                continue

            role = "config" if rel.endswith((".yml", ".yaml", ".json")) else "prod"
            f_hits, f_doms, e_hits, _meta = audit_rules.scan_text(text, labeled_rel, role=role, max_per_rule=5)
            findings.extend(f_hits)
            e2ee_hits.extend(e_hits)
            domains.update(f_doms)

    return {
        "asar": str(asar_path),
        "integrity_status": "COMPLETE" if not asar_errors else "INCOMPLETE",
        "asar_errors": asar_errors,
        "total_entries": len(entries),
        "entries_scanned": scanned,
        "entries_skipped": skipped,
        "telemetry_deps": telemetry_deps,
        "e2ee_deps": e2ee_deps,
        "generic_crypto_deps": generic_crypto_deps,
        "findings": findings,
        "e2ee_hits": e2ee_hits,
        "domains": sorted(domains),
    }


def scan_binary_strings(bin_path: Path, label: str) -> dict:
    """Extract security-relevant ASCII strings from a native Mach-O / Go / Rust binary."""
    raw = bin_path.read_bytes()
    interesting_lines: list[str] = []
    seen: set[str] = set()
    for m in ASCII_STRING_RE.finditer(raw):
        s = m.group(0).decode("ascii", errors="ignore")
        # Slice ultra-long printable blobs into overlapping chunks instead of dropping them
        if len(s) <= 400:
            chunks = [s]
        else:
            chunks = [s[i : i + 400] for i in range(0, min(len(s), 64000), 320)]
        for ch in chunks:
            if BINARY_INTERESTING_RE.search(ch) and ch not in seen:
                seen.add(ch)
                interesting_lines.append(ch)
    joined = "\n".join(interesting_lines)
    findings, domains, e2ee_hits, _ = audit_rules.scan_text(joined, label, role="prod", max_per_rule=8)
    return {
        "binary": str(bin_path),
        "size_bytes": len(raw),
        "interesting_strings_count": len(interesting_lines),
        "findings": findings,
        "e2ee_hits": e2ee_hits,
        "domains": sorted(domains),
    }


def read_codesign_entitlements(app_or_bin: Path) -> str:
    """Read macOS codesign entitlements (read-only)."""
    res = subprocess.run(["codesign", "-d", "--entitlements", ":-", str(app_or_bin)], capture_output=True, text=True)
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout[:4000]
    return ""


def _read_magic_4(fpath: Path) -> bytes:
    with open(fpath, "rb") as f:
        return f.read(4)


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
        app_meta["has_entitlements"] = bool(read_codesign_entitlements(target))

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
                        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode) or lst.st_size > 4 * 1024 * 1024:
                            continue
                    except OSError:
                        continue
                    if fname.startswith("LICENSES.") or fpath.suffix.lower() not in ASAR_TEXT_EXTS:
                        continue
                    try:
                        text = fpath.read_text(encoding="utf-8", errors="replace")
                    except OSError:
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
        raw_head = _read_magic_4(target)
        if raw_head in {b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\x7fELF"}:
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
    integrity_status = "COMPLETE"
    if any(a.get("integrity_status") != "COMPLETE" for a in asar_reports):
        integrity_status = "INCOMPLETE"

    return {
        "app": app_meta,
        "scan_type": "installed_app",
        "confidence": confidence,
        "integrity_status": integrity_status,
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
    parser = argparse.ArgumentParser(description="Audit macOS .app bundles, Electron app.asar, and binaries.")
    parser.add_argument("target", help="Path to .app, app.asar, or executable binary")
    parser.add_argument("--json", help="Write full structured JSON report to path")
    args = parser.parse_args()

    target = Path(args.target)
    if not target.exists():
        print(f"Error: target not found: {target}", file=sys.stderr)
        return 2

    report = scan_installed_app(target)
    if args.json:
        out_path = Path(args.json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    app = report["app"]
    print(
        f"[scan_app] {app.get('name')} v={app.get('version')} | "
        f"confidence={report['confidence']} | integrity={report['integrity_status']} | time={report['elapsed_seconds']}s"
    )
    print(f"  asar={len(report['asar_archives'])}, unpacked={report['unpacked_files_scanned']}, bin={len(report['binary_scans'])}")
    print(f"  severity counts: {report['severity_counts']}")
    print(f"  telemetry deps: {[d['dep'] for d in report['telemetry_deps']]}")
    print(f"  telemetry domains: {report['domains']['telemetry_vendor']}")
    print(f"  external domains ({len(report['domains']['external'])}): {report['domains']['external'][:15]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
