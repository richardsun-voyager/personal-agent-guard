"""Automatic DeepSeek Harness (DSH) Desktop trajectory watcher (observe / shadow audit).

Watches `~/.dsh/sessions/<workspace>/<session-id>/session.v4.jsonl.zstd` (and plain `.jsonl`)
using zero third-party Python dependencies. Decompresses `.zstd` via Python 3.14's stdlib
`compression.zstd`, system `zstd`, or DSH's own bundled Node runtime (`zlib.zstdDecompressSync`).

Honest boundary:
- Captures DSH Desktop tool calls, native outcomes (`job/settled`), and ephemeral `tool/result`
  prompt-injection/secret signals into Guardian's audit stream and Trajectory Analysis.
- Runs Guardian's full Policy Engine + Layer-1 Static/AST + Taint rules in **shadow audit** mode
  (clearly labeled as observed-only; does not create live pending approvals or live-block tools).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import threading
import time
from typing import Any

from .prompt_injection import scan_untrusted_text
from .protocol import legacy_request


DSH_CLIENT = "deepseek-harness"
DEFAULT_POLL_SECONDS = 4.0
DEFAULT_LOOKBACK_HOURS = 24.0
MAX_EVENTS_PER_FILE_PASS = 250

# Normalize DSH Desktop tool names into Guardian's standard action names.
DSH_TOOL_MAP = {
    "bash": "exec",
    "shell": "exec",
    "run_command": "exec",
    "exec_command": "exec",
    "terminal": "exec",
    "execute_command": "exec",
    "read": "read_file",
    "read_file": "read_file",
    "view_file": "read_file",
    "write": "write_file",
    "write_file": "write_file",
    "create_file": "write_file",
    "edit": "edit",
    "edit_file": "edit",
    "str_replace": "edit",
    "apply_patch": "apply_patch",
    "patch": "apply_patch",
    "grep": "grep",
    "ripgrep": "grep",
    "glob": "search",
    "search": "search",
    "find_files": "search",
    "list": "list",
    "list_dir": "list",
    "ls": "ls",
    "web_fetch": "web_fetch",
    "fetch": "web_fetch",
    "http_request": "http_request",
    "web_search": "web_search",
}

_NODE_ZSTD_SCRIPT = (
    "const fs=require('fs'),zlib=require('zlib');"
    "if(!zlib.zstdDecompressSync){process.exit(42);}"
    "process.stdout.write(zlib.zstdDecompressSync(fs.readFileSync(process.argv[1])));"
)


def default_dsh_home() -> Path:
    override = os.environ.get("GUARDIAN_DSH_HOME")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".dsh"


def default_dsh_sessions_dir() -> Path:
    override = os.environ.get("GUARDIAN_DSH_SESSIONS_DIR")
    if override:
        return Path(override).expanduser()
    return default_dsh_home() / "sessions"


def _find_zstd_cli() -> str | None:
    for candidate in (shutil.which("zstd"), shutil.which("unzstd"), "/opt/homebrew/bin/zstd", "/usr/local/bin/zstd"):
        if candidate and Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def _find_node_binaries(dsh_home: Path) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    candidates: list[str | None] = [
        shutil.which("node"),
        "/opt/homebrew/bin/node",
        "/usr/local/bin/node",
    ]
    runtimes_dir = dsh_home / "dsh-runtimes"
    if runtimes_dir.is_dir():
        try:
            for p in sorted(runtimes_dir.rglob("node")):
                if p.is_file() and os.access(p, os.X_OK):
                    candidates.append(str(p))
        except OSError:
            pass
    for item in candidates:
        if not item:
            continue
        resolved = str(Path(item))
        if resolved not in seen and Path(resolved).is_file() and os.access(resolved, os.X_OK):
            seen.add(resolved)
            found.append(resolved)
    return found


def decompress_session_file(path: Path, *, dsh_home: Path | None = None) -> str | None:
    """Read a DSH session `.jsonl` or `.jsonl.zstd` file using zero third-party deps."""
    if not path.is_file():
        return None
    if path.suffix != ".zstd":
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    # 1. Python 3.14+ stdlib compression.zstd
    try:
        from compression import zstd as py_zstd  # type: ignore[import-not-found]

        return py_zstd.decompress(path.read_bytes()).decode("utf-8", errors="replace")
    except Exception:
        pass

    # 2. System zstd / unzstd CLI
    zbin = _find_zstd_cli()
    if zbin:
        try:
            res = subprocess.run([zbin, "-dc", str(path)], capture_output=True, timeout=10)
            if res.returncode == 0:
                return res.stdout.decode("utf-8", errors="replace")
        except (OSError, subprocess.SubprocessError):
            pass

    # 3. Node.js zlib.zstdDecompressSync (including DSH's own bundled runtime)
    base_home = dsh_home or default_dsh_home()
    for node_bin in _find_node_binaries(base_home):
        try:
            res = subprocess.run([node_bin, "-e", _NODE_ZSTD_SCRIPT, str(path)], capture_output=True, timeout=10)
            if res.returncode == 0 and res.stdout:
                return res.stdout.decode("utf-8", errors="replace")
        except (OSError, subprocess.SubprocessError):
            continue

    # 4. Optional Python zstandard package if installed in user's environment
    try:
        import zstandard  # type: ignore[import-not-found]

        with path.open("rb") as fh:
            return zstandard.ZstdDecompressor().stream_reader(fh).read().decode("utf-8", errors="replace")
    except Exception:
        return None


def _coerce_arguments(raw_args: Any, session_cwd: str | None) -> dict[str, Any]:
    if isinstance(raw_args, dict):
        args = dict(raw_args)
    elif isinstance(raw_args, str):
        text = raw_args.strip()
        if text.startswith("{"):
            try:
                parsed = json.loads(text)
                args = dict(parsed) if isinstance(parsed, dict) else {"input": raw_args}
            except ValueError:
                args = {"input": raw_args}
        else:
            args = {"input": raw_args} if text else {}
    elif raw_args is None:
        args = {}
    else:
        args = {"input": raw_args}
    if session_cwd and "cwd" not in args:
        args["cwd"] = session_cwd
    return args


def _extract_result_text(data: dict[str, Any]) -> str:
    """Extract text from a DSH `tool/result` event for ephemeral in-memory scanning only."""
    chunks: list[str] = []

    def _collect(val: Any, depth: int = 0) -> None:
        if depth > 4 or val is None:
            return
        if isinstance(val, str):
            if val:
                chunks.append(val)
        elif isinstance(val, dict):
            for key in ("content", "text", "output", "stdout", "stderr", "message", "result"):
                if key in val:
                    _collect(val[key], depth + 1)
        elif isinstance(val, list):
            for item in val[:40]:
                _collect(item, depth + 1)

    _collect(data)
    return "\n".join(chunks)


def _normalize_dsh_action(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    raw_name = str(tool_name or "unknown").strip() or "unknown"
    mapped = DSH_TOOL_MAP.get(raw_name.lower(), raw_name)
    req = legacy_request({"tool_name": mapped, "native_tool_name": raw_name, "arguments": arguments})
    return req["action"]


def parse_session_records(raw_text: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for idx, line in enumerate(raw_text.splitlines()):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except ValueError:
            continue
        if isinstance(obj, dict):
            if "seq" not in obj:
                obj["_line_seq"] = idx
            records.append(obj)
    return records


def _record_seq(rec: dict[str, Any], fallback_idx: int) -> int:
    val = rec.get("seq")
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    return fallback_idx


class DshSessionWatcher:
    """Background watcher that ingests DeepSeek Harness Desktop trajectories into Guardian."""

    def __init__(
        self,
        guardian: Any,
        *,
        sessions_dir: Path | None = None,
        dsh_home: Path | None = None,
        poll_seconds: float = DEFAULT_POLL_SECONDS,
        lookback_hours: float = DEFAULT_LOOKBACK_HOURS,
        instance_id: str | None = None,
    ) -> None:
        self.guardian = guardian
        self.dsh_home = dsh_home or default_dsh_home()
        self.sessions_dir = sessions_dir or (
            Path(os.environ["GUARDIAN_DSH_SESSIONS_DIR"]).expanduser()
            if os.environ.get("GUARDIAN_DSH_SESSIONS_DIR")
            else (self.dsh_home / "sessions")
        )
        self.poll_seconds = max(0.5, float(poll_seconds))
        self.lookback_seconds = max(60.0, float(lookback_hours) * 3600.0)
        self.instance_id = instance_id or f"{socket.gethostname()}:deepseek-harness-desktop"
        self._file_sigs: dict[str, tuple[int, int]] = {}
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def _cursor_key(self, session_id: str) -> str:
        return f"dsh_watcher_cursor:{session_id}"

    def _get_cursor(self, session_id: str) -> int:
        raw = self.guardian.store.get_setting(self._cursor_key(session_id), "-1")
        try:
            return int(raw)
        except (TypeError, ValueError):
            return -1

    def _set_cursor(self, session_id: str, seq: int) -> None:
        self.guardian.store.set_setting(self._cursor_key(session_id), str(int(seq)))

    def _discover_session_files(self) -> list[Path]:
        if not self.sessions_dir.is_dir():
            return []
        cutoff = time.time() - self.lookback_seconds
        candidates: list[tuple[float, Path]] = []
        try:
            for pattern in ("session.v4.jsonl.zstd", "session.v4.jsonl", "*.jsonl.zstd", "*.jsonl"):
                for path in self.sessions_dir.rglob(pattern):
                    if not path.is_file() or path.name.endswith(".lock"):
                        continue
                    try:
                        st = path.stat()
                    except OSError:
                        continue
                    if st.st_size <= 0 or st.st_mtime < cutoff:
                        continue
                    candidates.append((st.st_mtime, path))
        except OSError:
            return []
        deduped: dict[Path, float] = {}
        for mtime, p in candidates:
            deduped[p] = mtime
        return [p for p, _ in sorted(deduped.items(), key=lambda kv: kv[1])]

    def ingest_file(self, path: Path) -> int:
        """Parse and ingest new events from one DSH session file. Returns count ingested."""
        try:
            st = path.stat()
        except OSError:
            return 0
        sig = (st.st_mtime_ns, st.st_size)
        key = str(path)
        if self._file_sigs.get(key) == sig:
            return 0

        raw = decompress_session_file(path, dsh_home=self.dsh_home)
        if raw is None:
            return 0

        records = parse_session_records(raw)
        if not records:
            self._file_sigs[key] = sig
            return 0

        session_id = path.parent.name if path.parent.name.startswith("session-") else path.stem
        session_cwd: str | None = None
        session_meta: dict[str, Any] = {}
        for rec in records[:10]:
            rtype = rec.get("type")
            if rtype == "session":
                if isinstance(rec.get("id"), str) and rec["id"].strip():
                    session_id = rec["id"].strip()
                if isinstance(rec.get("cwd"), str) and rec["cwd"].strip():
                    session_cwd = rec["cwd"].strip()
                if rec.get("agentPreset"):
                    session_meta["agent_preset"] = str(rec["agentPreset"])
            elif rtype == "permission/preset" and isinstance(rec.get("data"), dict):
                session_meta["permission_preset"] = rec["data"].get("preset")
            elif rtype == "sandbox/mode" and isinstance(rec.get("data"), dict):
                session_meta["sandbox_mode"] = rec["data"].get("mode")
            elif rtype == "approval/policy" and isinstance(rec.get("data"), dict):
                session_meta["approval_policy"] = rec["data"].get("policy")

        last_seq = self._get_cursor(session_id)
        ingested = 0
        max_seq = last_seq

        # On first sight of a session, emit a session.started observation with native DSH posture.
        if last_seq < 0:
            self.guardian.observe_shadow_event(
                DSH_CLIENT,
                instance_id=self.instance_id,
                session_id=session_id,
                event_type="session.started",
                fields={
                    "cwd": session_cwd,
                    "source": "deepseek-harness-desktop",
                    **session_meta,
                },
            )

        for idx, rec in enumerate(records):
            seq = _record_seq(rec, idx)
            if seq <= last_seq:
                continue
            if ingested >= MAX_EVENTS_PER_FILE_PASS:
                break
            rtype = str(rec.get("type") or "")
            data = rec.get("data") if isinstance(rec.get("data"), dict) else {}

            if rtype == "tool/call":
                tool_name = str(data.get("name") or data.get("tool_name") or "unknown")
                call_id = str(data.get("callId") or data.get("call_id") or f"dsh-seq-{seq}")
                arguments = _coerce_arguments(data.get("arguments"), session_cwd)
                action = _normalize_dsh_action(tool_name, arguments)
                self.guardian.observe_shadow_tool_call(
                    DSH_CLIENT,
                    instance_id=self.instance_id,
                    session_id=session_id,
                    tool_call_id=call_id,
                    action=action,
                    source_label="DSH Desktop",
                )
                ingested += 1
            elif rtype == "job/settled":
                status_val = str(data.get("status") or "").lower()
                failed = status_val in {"failed", "error", "rejected", "denied", "cancelled", "canceled", "aborted"}
                started_at = data.get("startedAt")
                finished_at = data.get("finishedAt")
                duration_ms = None
                if isinstance(started_at, (int, float)) and isinstance(finished_at, (int, float)) and finished_at >= started_at:
                    duration_ms = round(float(finished_at - started_at), 1)
                tc = data.get("toolCall") if isinstance(data.get("toolCall"), dict) else {}
                call_id = str(tc.get("callId") or data.get("jobId") or f"dsh-job-{seq}")
                native_tool = str(tc.get("name") or data.get("label") or data.get("kind") or "tool")
                self.guardian.observe_shadow_event(
                    DSH_CLIENT,
                    instance_id=self.instance_id,
                    session_id=session_id,
                    tool_call_id=call_id,
                    event_type="tool.failed" if failed else "tool.completed",
                    fields={
                        "native_tool_name": native_tool,
                        "duration_ms": duration_ms,
                        "native_status": status_val or "settled",
                        "native_cause": data.get("cause"),
                        "source": "deepseek-harness-desktop",
                    },
                )
                ingested += 1
            elif rtype == "tool/result":
                # Ephemeral in-memory scan only — raw tool output is NEVER persisted.
                raw_out = _extract_result_text(data)
                if raw_out:
                    scan = scan_untrusted_text(raw_out)
                    if scan.get("injection_signals") or scan.get("sensitive_labels"):
                        self.guardian.observe_shadow_taint(
                            DSH_CLIENT,
                            instance_id=self.instance_id,
                            session_id=session_id,
                            taint_signals={
                                "injection_signals": scan.get("injection_signals", []),
                                "sensitive_labels": scan.get("sensitive_labels", []),
                            },
                            source="dsh-desktop:tool/result",
                        )
                        ingested += 1
            elif rtype.startswith(("approval/", "permission/")) and rtype not in {"permission/preset", "approval/policy"}:
                self.guardian.observe_shadow_event(
                    DSH_CLIENT,
                    instance_id=self.instance_id,
                    session_id=session_id,
                    event_type="permission.resolved",
                    fields={
                        "native_event": rtype,
                        "decision": data.get("decision") or data.get("choice") or data.get("status"),
                        "source": "deepseek-harness-desktop",
                    },
                )
                ingested += 1

            if seq > max_seq:
                max_seq = seq

        if max_seq > last_seq:
            self._set_cursor(session_id, max_seq)
        # Only cache file signature if we drained all records.
        if ingested < MAX_EVENTS_PER_FILE_PASS:
            self._file_sigs[key] = sig
        return ingested

    def poll_once(self) -> int:
        total = 0
        for path in self._discover_session_files():
            try:
                total += self.ingest_file(path)
            except Exception as exc:
                print(f"[guardian:dsh-watcher] skipped {path.name}: {exc}", file=sys.stderr, flush=True)
        return total

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.poll_once()
            except Exception as exc:
                print(f"[guardian:dsh-watcher] poll error: {exc}", file=sys.stderr, flush=True)
            self._stop_event.wait(self.poll_seconds)

    def start(self) -> None:
        if os.environ.get("GUARDIAN_DISABLE_DSH_WATCHER", "").strip().lower() in {"1", "true", "yes"}:
            return
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="guardian-dsh-watcher", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
