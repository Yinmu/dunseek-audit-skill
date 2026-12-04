#!/usr/bin/env python3
"""Read-only macOS/Linux runtime observer for running AI agent processes.

Tracks process trees and polls lsof for active outbound network endpoints and open sensitive path strings
with explicit probe success/error status. Persistence inspection (LaunchAgents/shell rc/crontab) is
disabled by default and only runs read-only when --check-persistence is explicitly supplied.
Pure Python standard library only. Zero network calls.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import plistlib
import re
import stat
import subprocess
import sys
import time

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import audit_rules  # noqa: E402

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


LSOF_STDERR_ERROR_RE = re.compile(
    r"(?:permission\s+denied|operation\s+not\s+permitted|cannot\s+open|can't\s+stat|failed|error|illegal\s+option|not\s+found)",
    re.IGNORECASE,
)


def find_pids(pattern: str) -> tuple[list[tuple[int, str]], dict]:
    """Find running PIDs and all descendant PIDs matching pattern (fail-closed on pgrep/ps errors)."""
    res = subprocess.run(["pgrep", "-fal", "-i", "--", pattern], capture_output=True, text=True)
    pg_stderr = res.stderr.strip()
    if res.returncode not in (0, 1) or (res.returncode == 1 and pg_stderr):
        return [], {
            "status": "error",
            "returncode": res.returncode,
            "error": pg_stderr[:200] or f"pgrep returned {res.returncode}",
            "ps_status": "skipped",
            "ps_error": None,
        }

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
        if pg_stderr:
            return [], {
                "status": "error",
                "returncode": res.returncode,
                "error": pg_stderr[:200],
                "ps_status": "skipped",
                "ps_error": None,
            }
        return [], {"status": "no_match", "returncode": res.returncode, "error": None, "ps_status": "skipped", "ps_error": None}

    # Expand descendant process tree via ps (never silently degrade on ps failure!)
    all_pids: dict[int, str] = {p: c for p, c in direct_pids}
    ps_res = subprocess.run(["ps", "-eo", "pid=,ppid=,comm="], capture_output=True, text=True)
    ps_stderr = ps_res.stderr.strip()
    if ps_res.returncode != 0 or ps_stderr:
        err_msg = ps_stderr[:200] or f"ps returned {ps_res.returncode}"
        return sorted(all_pids.items()), {
            "status": "incomplete",
            "returncode": 0,
            "error": None,
            "ps_status": "error",
            "ps_error": err_msg,
        }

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

    return sorted(all_pids.items()), {
        "status": "incomplete" if pg_stderr else "ok",
        "returncode": 0,
        "error": pg_stderr[:200] if pg_stderr else None,
        "ps_status": "ok",
        "ps_error": None,
    }


def _classify_lsof_status(res: subprocess.CompletedProcess[str]) -> dict:
    """Strictly distinguish lsof empty match (rc=1 with empty stderr) from permission/runtime failure."""
    stderr_clean = res.stderr.strip()
    if res.returncode not in (0, 1):
        return {"status": "error", "returncode": res.returncode, "error": stderr_clean[:200] or f"lsof returned {res.returncode}"}
    if res.returncode == 1 and stderr_clean:
        return {"status": "error", "returncode": res.returncode, "error": stderr_clean[:200]}
    if res.returncode == 0 and stderr_clean and LSOF_STDERR_ERROR_RE.search(stderr_clean):
        return {"status": "incomplete", "returncode": res.returncode, "error": stderr_clean[:200]}
    return {"status": "ok", "returncode": res.returncode, "error": None}


def poll_lsof_network(pids: list[int]) -> tuple[list[dict], dict]:
    """Read open network sockets for given PIDs with strict stderr/returncode failure detection."""
    if not pids:
        return [], {"status": "no_pids", "returncode": None, "error": None}
    pid_arg = ",".join(str(p) for p in pids)
    res = subprocess.run(["lsof", "-n", "-P", "-i", "-a", "-p", pid_arg], capture_output=True, text=True)
    status = _classify_lsof_status(res)
    if status["status"] == "error":
        return [], status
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
    return entries, status


def poll_lsof_sensitive_files(pids: list[int]) -> tuple[list[dict], dict]:
    """Read open file descriptor path strings for given PIDs (never reads file contents)."""
    if not pids:
        return [], {"status": "no_pids", "returncode": None, "error": None}
    pid_arg = ",".join(str(p) for p in pids)
    res = subprocess.run(["lsof", "-F", "pn", "-p", pid_arg], capture_output=True, text=True)
    status = _classify_lsof_status(res)
    if status["status"] == "error":
        return [], status
    hits: dict[tuple[str, str], dict] = {}
    cur_pid = ""
    for line in res.stdout.splitlines():
        if line.startswith("p"):
            cur_pid = line[1:]
        elif line.startswith("n"):
            path = line[1:]
            if any(tok in path for tok in SENSITIVE_PATH_MARKERS):
                hits[(cur_pid, path)] = {"pid": cur_pid, "path": redact_secrets(path)}
    return sorted(hits.values(), key=lambda x: (x["pid"], x["path"])), status


def redact_secrets(text: str) -> str:
    """Mask potential inline credentials and local user paths before printing or serializing."""
    return audit_rules.redact_sensitive_text(text)


def _safe_read_small_bytes(fpath: Path, max_bytes: int = 256 * 1024) -> bytes | None:
    try:
        lst = os.lstat(fpath)
        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode) or lst.st_size > max_bytes:
            return None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(fpath, flags)
    except OSError:
        return None
    try:
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def check_persistence(pattern: str) -> dict:
    """Opt-in read-only inspection of LaunchAgents/LaunchDaemons, shell rc files, and crontab."""
    try:
        rx = re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        return {
            "enabled": True,
            "skipped_by_default": False,
            "error": f"invalid_regex:{exc}",
            "launch_items": [],
            "shell_rc_matches": [],
            "crontab_status": "error",
            "crontab_matches": [],
            "persistence_errors": [],
        }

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
            persistence_errors.append(f"{redact_secrets(str(ldir))}:{exc.strerror or exc}")
            continue
        for item in entries:
            try:
                if item.is_symlink() or not item.is_file():
                    continue
                matched_by: list[str] = []
                if rx.search(item.name):
                    matched_by.append("filename")
                prog_str = ""
                if item.suffix == ".plist":
                    raw = _safe_read_small_bytes(item, 256 * 1024)
                    if raw is not None:
                        pl = plistlib.loads(raw)
                        label = str(pl.get("Label", ""))
                        prog = pl.get("ProgramArguments") or pl.get("Program") or ""
                        prog_str = " ".join(str(x) for x in prog) if isinstance(prog, list) else str(prog)
                        if rx.search(label) or rx.search(prog_str):
                            matched_by.append("plist_content")
                if matched_by:
                    launch_items.append(
                        {
                            "path": redact_secrets(str(item)),
                            "matched_by": matched_by,
                            "program": redact_secrets(prog_str)[:160],
                        }
                    )
            except Exception as exc:
                persistence_errors.append(f"{redact_secrets(str(item))}:{exc}")

    shell_rc_matches: list[dict] = []
    for rc_name in (".zshrc", ".bashrc", ".bash_profile", ".zprofile"):
        rc_p = Path.home() / rc_name
        raw = _safe_read_small_bytes(rc_p, 512 * 1024)
        if raw is None:
            continue
        text = raw.decode("utf-8", errors="replace")
        for idx, ln in enumerate(text.splitlines(), 1):
            if rx.search(ln):
                shell_rc_matches.append(
                    {"file": f"~/{rc_name}", "line": idx, "snippet": redact_secrets(ln.strip())[:160]}
                )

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
        "enabled": True,
        "skipped_by_default": False,
        "launch_items": launch_items,
        "shell_rc_matches": shell_rc_matches[:20],
        "crontab_status": cron_status,
        "crontab_matches": cron_matches,
        "persistence_errors": persistence_errors,
    }


def run_probe(
    pattern: str,
    duration: int,
    interval: int,
    check_persistence_enabled: bool = False,
) -> dict:
    """Run read-only snapshot polling across a fixed time window."""
    try:
        re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise ValueError(f"--process 正则表达式无效 '{pattern}'：{exc}") from exc

    all_matched: dict[int, str] = {}
    net_seen: dict[tuple[str, str, str, str], dict] = {}
    files_seen: dict[tuple[str, str], dict] = {}
    samples_attempted = 0
    probe_stats = {"pgrep_ok": 0, "pgrep_err": 0, "ps_ok": 0, "ps_err": 0, "net_ok": 0, "net_err": 0, "files_ok": 0, "files_err": 0}
    last_errors: list[str] = []

    deadline = time.monotonic() + max(0, duration)
    while True:
        current_procs, pg_status = find_pids(pattern)
        if pg_status["status"] == "error":
            probe_stats["pgrep_err"] += 1
            if pg_status["error"]:
                last_errors.append(f"pgrep:{pg_status['error']}")
        elif pg_status["status"] == "incomplete":
            probe_stats["pgrep_ok"] += 1
            if pg_status.get("error"):
                probe_stats["pgrep_err"] += 1
                last_errors.append(f"pgrep:{pg_status['error']}")
            if pg_status.get("ps_status") == "error":
                probe_stats["ps_err"] += 1
                last_errors.append(f"ps:{pg_status.get('ps_error') or 'ps enumeration failed'}")
        else:
            probe_stats["pgrep_ok"] += 1
            if pg_status.get("ps_status") == "ok":
                probe_stats["ps_ok"] += 1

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
            elif net_st["status"] in {"error", "incomplete"}:
                probe_stats["net_err"] += 1
                if net_st["error"]:
                    last_errors.append(f"lsof_net:{net_st['error']}")
                for entry in net_entries:
                    key = (entry["command"], entry["pid"], entry["proto"], entry["name"])
                    net_seen[key] = entry

            file_entries, file_st = poll_lsof_sensitive_files(current_pids)
            if file_st["status"] == "ok":
                probe_stats["files_ok"] += 1
                for fe in file_entries:
                    files_seen[(fe["pid"], fe["path"])] = fe
            elif file_st["status"] in {"error", "incomplete"}:
                probe_stats["files_err"] += 1
                if file_st["error"]:
                    last_errors.append(f"lsof_files:{file_st['error']}")
                for fe in file_entries:
                    files_seen[(fe["pid"], fe["path"])] = fe

        samples_attempted += 1
        if time.monotonic() >= deadline or duration <= 0:
            break
        time.sleep(max(1, interval))

    if probe_stats["pgrep_err"] > 0 or probe_stats["ps_err"] > 0 or probe_stats["net_err"] > 0 or probe_stats["files_err"] > 0:
        overall_status = "PARTIAL_OR_FAILED"
    elif not all_matched:
        overall_status = "NO_MATCHING_PROCESS"
    else:
        overall_status = "OK"

    if check_persistence_enabled:
        persistence_info = check_persistence(pattern)
    else:
        persistence_info = {
            "enabled": False,
            "skipped_by_default": True,
            "note": "默认关闭持久化巡检（未读取 LaunchAgents、shell 启动文件或 crontab）。如需只读检查，请显式传入 --check-persistence。",
            "launch_items": [],
            "shell_rc_matches": [],
            "crontab_status": "skipped",
            "crontab_matches": [],
            "persistence_errors": [],
        }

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
        "persistence": persistence_info,
        "limitations": (
            "本脚本仅为轮询时间窗只读快照：只能捕获采样瞬间仍处于打开状态的网络连接与文件描述符，两次采样间隔内的瞬时短连接可能漏报。"
            "如需 macOS 连续零盲区出站拦截，请配合开源防火墙 LuLu（https://objective-see.org/products/lulu.html）或 mitmproxy。"
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="运行态只读快照观测器（纯标准库、零联网；持久化检查默认关闭）。")
    parser.add_argument("--process", required=True, help="用于 pgrep 匹配目标进程的正则表达式（忽略大小写）")
    parser.add_argument("--duration", type=int, default=10, help="观测时间窗口（秒，默认 10）")
    parser.add_argument("--interval", type=int, default=2, help="轮询采样间隔（秒，默认 2）")
    parser.add_argument(
        "--check-persistence",
        action="store_true",
        help="显式开启持久化配置只读巡检（检查 LaunchAgents/LaunchDaemons、shell rc 与 crontab -l；默认关闭）",
    )
    parser.add_argument("--json", help="可选：将完整结构化 JSON 报告安全写入指定路径（限定在当前目录或 --output-root 内，默认禁止覆盖既有文件）")
    parser.add_argument("--output-root", help="可选：显式指定允许写入报告的安全根目录（默认为当前工作目录）")
    parser.add_argument("--force", action="store_true", help="显式允许覆盖输出根目录内已存在的普通报告文件")
    args = parser.parse_args()

    try:
        report = run_probe(
            args.process,
            args.duration,
            args.interval,
            check_persistence_enabled=args.check_persistence,
        )
    except ValueError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2

    if args.json:
        try:
            saved = audit_rules.safe_write_json(
                Path(args.json),
                report,
                allowed_root=Path(args.output_root) if args.output_root else None,
                overwrite=args.force,
            )
            print(f"[probe_runtime] JSON 报告已安全写入：{saved}")
        except ValueError as exc:
            print(f"错误：{exc}", file=sys.stderr)
            return 2

    print(
        f"[probe_runtime] 匹配模式={report['pattern']} | 状态={report['probe_status']} | "
        f"匹配进程数={len(report['matched_processes'])} | 采样次数={report['samples_attempted']}"
    )
    if report["errors"]:
        print(f"  探测错误：{report['errors']}")
    print(f"  观察到的外联网络端点（{len(report['network_endpoints'])} 个）：")
    for e in report["network_endpoints"][:20]:
        print(f"    - [{e['command']} pid={e['pid']}] {e['proto']} {e['name']}")
    print(f"  观察到的敏感打开路径（{len(report['sensitive_open_files'])} 个）：")
    for f in report["sensitive_open_files"][:20]:
        print(f"    - [pid={f['pid']}] {f['path']}")
    pers = report["persistence"]
    if pers.get("enabled"):
        print(
            f"  持久化只读巡检（已显式开启）：LaunchItems={len(pers['launch_items'])} | "
            f"ShellRC={len(pers['shell_rc_matches'])} | Crontab={len(pers['crontab_matches'])}"
        )
    else:
        print("  持久化巡检：默认关闭（未读取本地 shell rc / LaunchAgents / crontab；如需检查请加 --check-persistence）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
