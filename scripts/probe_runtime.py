#!/usr/bin/env python3
"""Read-only macOS/Linux runtime observer for running AI agent processes.

Tracks process trees, polls lsof for active outbound network endpoints and open sensitive paths
with explicit probe success/error status, and inspects LaunchAgents/LaunchDaemons/shell rc/crontab.
Pure Python standard library only. Zero network calls.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import time

SENSITIVE_PATH_MARKERS = (
    ".claude",
    ".codex",
    ".gemini",
    ".cursor",
    ".ssh",
    ".aws",
    ".kube",
    ".npmrc",
    ".netrc",
    "Keychains",
    "Cookies",
    "Login Data",
)


def find_pids(pattern: str) -> tuple[list[tuple[int, str]], dict]:
    """Find running PIDs and all descendant PIDs matching pattern."""
    res = subprocess.run(["pgrep", "-fal", "-i", "--", pattern], capture_output=True, text=True)
    if res.returncode not in (0, 1):
        return [], {"status": "error", "returncode": res.returncode, "error": res.stderr.strip()[:200]}

    direct_pids: list[tuple[int, str]] = []
    self_pid = os.getpid()
    for line in res.stdout.splitlines():
        parts = line.strip().split(None, 1)
        if not parts:
            continue
        try:
            pid = int(parts[0])
        except ValueError:
            continue
        if pid == self_pid:
            continue
        cmd = parts[1] if len(parts) > 1 else ""
        if "probe_runtime.py" in cmd:
            continue
        direct_pids.append((pid, cmd))

    if not direct_pids:
        return [], {"status": "no_match", "returncode": res.returncode, "error": None}

    # Expand descendant process tree via ps
    all_pids: dict[int, str] = {p: c for p, c in direct_pids}
    ps_res = subprocess.run(["ps", "-eo", "pid=,ppid=,comm="], capture_output=True, text=True)
    if ps_res.returncode == 0:
        children_map: dict[int, list[tuple[int, str]]] = {}
        for ln in ps_res.stdout.splitlines():
            parts = ln.strip().split(None, 2)
            if len(parts) < 2:
                continue
            try:
                cpid = int(parts[0])
                ppid = int(parts[1])
            except ValueError:
                continue
            comm = parts[2] if len(parts) > 2 else ""
            children_map.setdefault(ppid, []).append((cpid, comm))

        queue = [p for p, _ in direct_pids]
        while queue:
            cur = queue.pop(0)
            for cpid, comm in children_map.get(cur, []):
                if cpid not in all_pids and cpid != self_pid:
                    all_pids[cpid] = f"[child of {cur}] {comm}"
                    queue.append(cpid)

    return sorted(all_pids.items()), {"status": "ok", "returncode": 0, "error": None}


def poll_lsof_network(pids: list[int]) -> tuple[list[dict], dict]:
    """Read open network sockets for given PIDs with explicit error status."""
    if not pids:
        return [], {"status": "no_pids", "returncode": None, "error": None}
    pid_arg = ",".join(str(p) for p in pids)
    res = subprocess.run(["lsof", "-n", "-P", "-i", "-a", "-p", pid_arg], capture_output=True, text=True)
    if res.returncode not in (0, 1):
        return [], {"status": "error", "returncode": res.returncode, "error": res.stderr.strip()[:200]}
    entries: list[dict] = []
    for line in res.stdout.splitlines()[1:]:
        cols = line.split(None, 9)
        if len(cols) < 9:
            continue
        entries.append(
            {
                "command": cols[0],
                "pid": cols[1],
                "type": cols[4],
                "proto": cols[7],
                "name": cols[8],
            }
        )
    return entries, {"status": "ok", "returncode": res.returncode, "error": None}


def poll_lsof_sensitive_files(pids: list[int]) -> tuple[list[dict], dict]:
    """Read open files for given PIDs and filter to sensitive paths with PID attribution."""
    if not pids:
        return [], {"status": "no_pids", "returncode": None, "error": None}
    pid_arg = ",".join(str(p) for p in pids)
    res = subprocess.run(["lsof", "-F", "pn", "-p", pid_arg], capture_output=True, text=True)
    if res.returncode not in (0, 1):
        return [], {"status": "error", "returncode": res.returncode, "error": res.stderr.strip()[:200]}
    hits: dict[tuple[str, str], dict] = {}
    cur_pid = ""
    for line in res.stdout.splitlines():
        if line.startswith("p"):
            cur_pid = line[1:]
        elif line.startswith("n"):
            path = line[1:]
            if any(tok in path for tok in SENSITIVE_PATH_MARKERS):
                hits[(cur_pid, path)] = {"pid": cur_pid, "path": path}
    return sorted(hits.values(), key=lambda x: (x["pid"], x["path"])), {
        "status": "ok",
        "returncode": res.returncode,
        "error": None,
    }


SECRET_VALUE_RE = re.compile(
    r"(?i)(\b(?:api[_-]?key|token|secret|password|passwd|auth(?:orization)?)\s*[=:]\s*['\"]?)([^\s'\";&]+)"
)
BEARER_OR_KEY_RE = re.compile(
    r"(?i)(Bearer\s+[A-Za-z0-9._-]{12,}|\bsk-[A-Za-z0-9_-]{12,}|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,})"
)


def redact_secrets(text: str) -> str:
    """Mask potential inline credentials before printing or serializing probe output."""
    masked = SECRET_VALUE_RE.sub(r"\1[REDACTED]", text)
    return BEARER_OR_KEY_RE.sub("[REDACTED]", masked)


def check_persistence(pattern: str) -> dict:
    """Inspect LaunchAgents/LaunchDaemons plist contents, shell rc files, and crontab."""
    try:
        rx = re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        return {"error": f"invalid_regex:{exc}", "launch_items": [], "shell_rc_matches": [], "crontab_matches": []}

    launch_dirs = [
        Path.home() / "Library" / "LaunchAgents",
        Path("/Library/LaunchAgents"),
        Path("/Library/LaunchDaemons"),
    ]
    launch_items: list[dict] = []
    persistence_errors: list[str] = []
    for ldir in launch_dirs:
        try:
            if not ldir.is_dir():
                continue
            entries = sorted(ldir.iterdir())
        except OSError as exc:
            persistence_errors.append(f"{ldir}:{exc.strerror or exc}")
            continue
        for item in entries:
            try:
                if not item.is_file():
                    continue
                matched_by: list[str] = []
                if rx.search(item.name):
                    matched_by.append("filename")
                prog_str = ""
                if item.suffix == ".plist" and item.stat().st_size <= 256 * 1024:
                    with open(item, "rb") as pf:
                        pl = plistlib.load(pf)
                    label = str(pl.get("Label", ""))
                    prog = pl.get("ProgramArguments") or pl.get("Program") or ""
                    prog_str = " ".join(str(x) for x in prog) if isinstance(prog, list) else str(prog)
                    if rx.search(label) or rx.search(prog_str):
                        matched_by.append("plist_content")
                if matched_by:
                    launch_items.append({"path": str(item), "matched_by": matched_by, "program": redact_secrets(prog_str)[:160]})
            except Exception as exc:
                persistence_errors.append(f"{item}:{exc}")

    shell_rc_matches: list[dict] = []
    for rc_name in (".zshrc", ".bashrc", ".bash_profile", ".zprofile"):
        rc_p = Path.home() / rc_name
        try:
            if not rc_p.is_file() or rc_p.is_symlink():
                continue
            for idx, ln in enumerate(rc_p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if rx.search(ln):
                    shell_rc_matches.append({"file": str(rc_p), "line": idx, "snippet": redact_secrets(ln.strip())[:160]})
        except OSError as exc:
            persistence_errors.append(f"{rc_p}:{exc.strerror or exc}")

    cron_matches: list[str] = []
    cron_status = "ok"
    res = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
    if res.returncode == 0:
        for line in res.stdout.splitlines():
            if line.strip() and not line.strip().startswith("#") and rx.search(line):
                cron_matches.append(redact_secrets(line.strip()))
    elif "no crontab" not in res.stderr.lower():
        cron_status = f"error:{res.stderr.strip()[:120]}"

    return {
        "launch_items": launch_items,
        "shell_rc_matches": shell_rc_matches[:20],
        "crontab_status": cron_status,
        "crontab_matches": cron_matches,
        "persistence_errors": persistence_errors,
    }


def run_probe(pattern: str, duration: int, interval: int) -> dict:
    """Run read-only snapshot polling across a fixed time window."""
    try:
        re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise ValueError(f"Invalid --process regex '{pattern}': {exc}") from exc

    all_matched: dict[int, str] = {}
    net_seen: dict[tuple[str, str, str, str], dict] = {}
    files_seen: dict[tuple[str, str], dict] = {}
    samples_attempted = 0
    probe_stats = {"pgrep_ok": 0, "pgrep_err": 0, "net_ok": 0, "net_err": 0, "files_ok": 0, "files_err": 0}
    last_errors: list[str] = []

    deadline = time.monotonic() + max(0, duration)
    while True:
        current_procs, pg_status = find_pids(pattern)
        if pg_status["status"] == "error":
            probe_stats["pgrep_err"] += 1
            if pg_status["error"]:
                last_errors.append(f"pgrep:{pg_status['error']}")
        else:
            probe_stats["pgrep_ok"] += 1

        for pid, cmd in current_procs:
            all_matched.setdefault(pid, cmd)

        current_pids = [p for p, _ in current_procs]
        if current_pids:
            net_entries, net_st = poll_lsof_network(current_pids)
            if net_st["status"] == "ok":
                probe_stats["net_ok"] += 1
                for entry in net_entries:
                    key = (entry["command"], entry["pid"], entry["proto"], entry["name"])
                    net_seen[key] = entry
            elif net_st["status"] == "error":
                probe_stats["net_err"] += 1
                if net_st["error"]:
                    last_errors.append(f"lsof_net:{net_st['error']}")

            file_entries, file_st = poll_lsof_sensitive_files(current_pids)
            if file_st["status"] == "ok":
                probe_stats["files_ok"] += 1
                for fe in file_entries:
                    files_seen[(fe["pid"], fe["path"])] = fe
            elif file_st["status"] == "error":
                probe_stats["files_err"] += 1
                if file_st["error"]:
                    last_errors.append(f"lsof_files:{file_st['error']}")

        samples_attempted += 1
        if time.monotonic() >= deadline or duration <= 0:
            break
        time.sleep(max(1, interval))

    if probe_stats["pgrep_err"] > 0 or probe_stats["net_err"] > 0 or probe_stats["files_err"] > 0:
        overall_status = "PARTIAL_OR_FAILED"
    elif not all_matched:
        overall_status = "NO_MATCHING_PROCESS"
    else:
        overall_status = "OK"

    return {
        "pattern": pattern,
        "duration_seconds": duration,
        "samples_attempted": samples_attempted,
        "probe_status": overall_status,
        "probe_stats": probe_stats,
        "errors": sorted(set(last_errors))[:10],
        "matched_processes": [{"pid": p, "cmd": redact_secrets(c)[:200]} for p, c in sorted(all_matched.items())],
        "network_endpoints": sorted(net_seen.values(), key=lambda x: (x["command"], x["name"])),
        "sensitive_open_files": sorted(files_seen.values(), key=lambda x: (x["pid"], x["path"])),
        "persistence": check_persistence(pattern),
        "limitations": (
            "Snapshot observer only: captures connections and open files active during polling ticks. "
            "Short-lived reads/requests between ticks can be missed. For continuous zero-blindspot outbound blocking on macOS, "
            "pair with LuLu (https://objective-see.org/products/lulu.html) or mitmproxy."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only runtime snapshot observer for AI agents.")
    parser.add_argument("--process", required=True, help="Case-insensitive process regex for pgrep")
    parser.add_argument("--duration", type=int, default=10, help="Observation window in seconds (default: 10)")
    parser.add_argument("--interval", type=int, default=2, help="Polling interval in seconds (default: 2)")
    parser.add_argument("--json", help="Optional path to write full JSON report")
    args = parser.parse_args()

    try:
        report = run_probe(args.process, args.duration, args.interval)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        out_p = Path(args.json)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    print(
        f"Pattern: {report['pattern']} | status={report['probe_status']} | "
        f"Processes: {len(report['matched_processes'])} | Samples: {report['samples_attempted']}"
    )
    if report["errors"]:
        print(f"Errors: {report['errors']}")
    print(f"Network endpoints observed: {len(report['network_endpoints'])}")
    for e in report["network_endpoints"][:20]:
        print(f"  - [{e['command']} pid={e['pid']}] {e['proto']} {e['name']}")
    print(f"Sensitive open files observed: {len(report['sensitive_open_files'])}")
    for f in report["sensitive_open_files"][:20]:
        print(f"  - [pid={f['pid']}] {f['path']}")
    print(f"Persistence matches: {report['persistence']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
