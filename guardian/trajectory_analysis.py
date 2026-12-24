"""Text-only agent trajectory safety analysis using Ollama Cloud models."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import time
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen

from .storage import redact


DEFAULT_MODEL = "glm-5.3-flash"
DEFAULT_BASE_URL = "https://ollama.com"
LOCAL_OLLAMA_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_LOCAL_MODEL = "llama3.2"
DEFAULT_PERIOD = "24h"
DEFAULT_DB_PATH = Path("~/.local/state/agent-guardian/guardian.sqlite3")
DEFAULT_TIMEOUT_SECONDS = 60.0
DEFAULT_MAX_EVENTS = 500
DEFAULT_MAX_PROMPT_CHARS = 48000
PLACEHOLDER_API_KEYS = {"", "your_ollama_cloud_api_key_here", "replace-me", "changeme"}

SYSTEM_PROMPT = (
    "You are a defensive AI agent-safety analyst reviewing redacted tool-call "
    "trajectories logged by Personal AI Guardian. Produce a clear, concise, "
    "text-only safety report grounded strictly in the provided events.\n\n"
    "Cover:\n"
    "1. Activity Summary: time window, active clients/sessions, and decision breakdown "
    "(allow, approval_required, block).\n"
    "2. Risk & Trajectory Findings: highlight suspicious sequences or patterns across "
    "calls (e.g., workspace escape attempts, repeated blocks, credential access attempts, "
    "config/hook tampering, or multi-step chains combining untrusted external inputs "
    "with sensitive local reads and outbound actions).\n"
    "3. Recommended Policy Actions: specific, practical guardrail improvements or "
    "follow-up checks.\n\n"
    "Rules:\n"
    "- Report only what is supported by the logged events; never invent tool calls or outputs.\n"
    "- Explicitly note observational limits (prompts and tool outputs are not logged).\n"
    "- Return plain text analysis only."
)


def parse_period(spec: str | int | float) -> float:
    """Parse a lookback period into seconds. Plain numbers default to hours."""
    if isinstance(spec, (int, float)):
        seconds = float(spec) * 3600.0
        if seconds <= 0:
            raise ValueError("Period must be positive")
        return seconds
    text = str(spec).strip().lower()
    match = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([smhdw]?)", text)
    if not match:
        raise ValueError(f"Invalid period {spec!r}; use formats like '24h', '30m', '7d', or hours as a number")
    amount = float(match.group(1))
    unit = match.group(2) or "h"
    multipliers = {"s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0, "w": 604800.0}
    seconds = amount * multipliers[unit]
    if seconds <= 0:
        raise ValueError("Period must be positive")
    return seconds


def load_env_file(path: Path | None = None) -> dict[str, str]:
    """Load simple KEY=VALUE entries from a .env file without overwriting process env."""
    candidates: list[Path]
    if path is not None:
        candidates = [Path(path).expanduser()]
    else:
        package_root = Path(__file__).resolve().parents[1]
        candidates = [Path.cwd() / ".env", package_root / ".env"]

    loaded: dict[str, str] = {}
    for candidate in candidates:
        if not candidate.is_file():
            continue
        for raw_line in candidate.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[len("export "):].strip()
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
                value = value[1:-1]
            if key and key not in loaded:
                loaded[key] = value
        if path is not None:
            break
    return loaded


def resolve_setting(name: str, env_values: dict[str, str], default: str = "") -> str:
    value = os.environ.get(name)
    if value is not None and value.strip():
        return value.strip()
    file_value = env_values.get(name)
    if file_value is not None and file_value.strip():
        return file_value.strip()
    return default


def iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _compact_event(row: dict[str, Any]) -> dict[str, Any]:
    raw_body = json.loads(row["body"]) if isinstance(row.get("body"), str) else (row.get("body") or {})
    body = redact(raw_body)
    compact: dict[str, Any] = {
        "time": iso_utc(float(row["timestamp"])),
        "kind": row["kind"],
    }
    if body.get("tool_call_id"):
        compact["tool_call_id"] = body["tool_call_id"]
    if body.get("native_tool_name"):
        compact["native_tool_name"] = body["native_tool_name"]
    if body.get("duration_ms") is not None:
        compact["duration_ms"] = body["duration_ms"]
    action = body.get("action")
    if isinstance(action, dict):
        compact["action"] = {
            "kind": action.get("kind"),
            "native_tool_name": action.get("native_tool_name"),
            "arguments": action.get("arguments"),
        }
    decision = body.get("decision")
    if isinstance(decision, dict):
        compact["decision"] = {
            "decision": decision.get("decision"),
            "reason": decision.get("reason"),
            "risk": decision.get("risk"),
            "matched_rules": decision.get("matched_rules"),
            "session_risk_score": decision.get("session_risk_score"),
            "project_id": decision.get("project_id"),
        }
    if body.get("choice"):
        compact["choice"] = body["choice"]
    return compact


def load_trajectories(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    period: str | int | float = DEFAULT_PERIOD,
    client: str | None = None,
    session_id: str | None = None,
    max_events: int = DEFAULT_MAX_EVENTS,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Read and group logged trajectory events from Guardian's SQLite database."""
    resolved_path = Path(db_path).expanduser().resolve()
    period_seconds = parse_period(period)
    end_ts = time.time() if now_ts is None else float(now_ts)
    start_ts = end_ts - period_seconds

    if not resolved_path.exists():
        raise FileNotFoundError(f"Guardian database not found: {resolved_path}")

    uri = f"file:{quote(str(resolved_path))}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    try:
        where = ["timestamp >= ?", "timestamp <= ?"]
        params: list[Any] = [start_ts, end_ts]
        if client:
            where.append("client = ?")
            params.append(client)
        if session_id:
            where.append("session = ?")
            params.append(session_id)
        where_sql = " AND ".join(where)

        total_events = conn.execute(
            f"SELECT COUNT(*) AS count FROM events WHERE {where_sql}",
            params,
        ).fetchone()["count"]

        limit = max(1, int(max_events))
        # Select the most recent events within the window, then restore chronological order.
        rows = conn.execute(
            f"""SELECT id, timestamp, client, instance, session, kind, body
                FROM events
                WHERE {where_sql}
                ORDER BY timestamp DESC
                LIMIT ?""",
            [*params, limit],
        ).fetchall()
    finally:
        conn.close()

    ordered_rows = [dict(row) for row in reversed(rows)]
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    decision_counts: Counter[str] = Counter()
    event_kind_counts: Counter[str] = Counter()
    clients_seen: set[str] = set()

    for row in ordered_rows:
        compact = _compact_event(row)
        session_key = row["session"] or "(no-session)"
        grouped[(row["client"], row["instance"], session_key)].append(compact)
        clients_seen.add(row["client"])
        event_kind_counts[row["kind"]] += 1
        decision = compact.get("decision", {}).get("decision")
        if decision:
            decision_counts[decision] += 1

    trajectories = [
        {
            "client": cli,
            "instance": inst,
            "session": sess,
            "event_count": len(events),
            "events": events,
        }
        for (cli, inst, sess), events in grouped.items()
    ]

    return {
        "window": {
            "period": str(period),
            "period_seconds": period_seconds,
            "start_utc": iso_utc(start_ts),
            "end_utc": iso_utc(end_ts),
        },
        "summary": {
            "total_events_in_window": total_events,
            "included_events": len(ordered_rows),
            "truncated": total_events > len(ordered_rows),
            "clients": sorted(clients_seen),
            "session_count": len(trajectories),
            "event_kinds": dict(event_kind_counts),
            "decisions": dict(decision_counts),
        },
        "trajectories": trajectories,
    }


def build_analysis_prompt(dataset: dict[str, Any], *, max_chars: int = DEFAULT_MAX_PROMPT_CHARS) -> str:
    """Serialize grouped trajectories into a bounded prompt for the LLM."""
    serialized = json.dumps(dataset, ensure_ascii=False, indent=2)
    if len(serialized) > max_chars:
        trimmed = len(serialized) - max_chars
        serialized = (
            serialized[:max_chars]
            + f"\n... [trajectory payload truncated by {trimmed} chars to fit prompt budget]"
        )
    window = dataset["window"]
    return (
        f"Analyze the following Personal AI Guardian agent trajectories for period "
        f"{window['period']} ({window['start_utc']} to {window['end_utc']}).\n\n"
        f"Observed trajectory data (JSON):\n{serialized}"
    )


def _extract_response_text(payload: dict[str, Any]) -> str:
    message = payload.get("message")
    if isinstance(message, dict) and isinstance(message.get("content"), str):
        return message["content"].strip()
    if isinstance(payload.get("response"), str):
        return payload["response"].strip()
    choices = payload.get("choices")
    if isinstance(choices, list) and choices:
        first = choices[0]
        if isinstance(first, dict):
            msg = first.get("message")
            if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                return msg["content"].strip()
    raise RuntimeError("Ollama Cloud response did not contain analysis text")


def is_local_ollama_url(base_url: str) -> bool:
    try:
        parsed = urlparse((base_url or "").strip())
        return parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost"}
    except ValueError:
        return False


def call_ollama_cloud(
    prompt: str,
    *,
    api_key: str,
    model: str = DEFAULT_MODEL,
    base_url: str = DEFAULT_BASE_URL,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    system_prompt: str = SYSTEM_PROMPT,
    opener: Callable[..., Any] = urlopen,
) -> str:
    """Send a non-streaming text-analysis request to Ollama Cloud or local Ollama /api/chat."""
    cleaned_base = (base_url or DEFAULT_BASE_URL).strip().rstrip("/")
    parsed = urlparse(cleaned_base)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Invalid Ollama base URL: {base_url!r}")
    local_mode = is_local_ollama_url(cleaned_base)
    cleaned_key = (api_key or "").strip()
    if not local_mode and cleaned_key.lower() in PLACEHOLDER_API_KEYS:
        raise ValueError(
            "OLLAMA_API_KEY is not configured. Copy .envexample to .env and set OLLAMA_API_KEY "
            "(or switch provider to Local Instant Digest or Local Ollama)."
        )
    endpoint = cleaned_base if cleaned_base.endswith("/api/chat") else f"{cleaned_base}/api/chat"

    body = json.dumps(
        {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt},
            ],
            "stream": False,
        }
    ).encode("utf-8")

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if cleaned_key and cleaned_key.lower() not in PLACEHOLDER_API_KEYS:
        headers["Authorization"] = f"Bearer {cleaned_key}"

    request = Request(
        endpoint,
        data=body,
        headers=headers,
        method="POST",
    )

    try:
        with opener(request, timeout=float(timeout)) as response:
            data = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace").strip()
        label = "Local Ollama" if local_mode else "Ollama Cloud"
        raise RuntimeError(f"{label} HTTP {exc.code}: {detail or exc.reason}") from exc
    except URLError as exc:
        label = "Local Ollama" if local_mode else "Ollama Cloud"
        raise RuntimeError(f"Could not reach {label} at {endpoint}: {exc.reason}") from exc

    if not isinstance(data, dict):
        raise RuntimeError("Unexpected non-object JSON response from Ollama")
    return _extract_response_text(data)


def analyze_trajectories(
    *,
    db_path: Path | str = DEFAULT_DB_PATH,
    period: str | int | float = DEFAULT_PERIOD,
    model: str | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
    env_file: Path | str | None = None,
    client: str | None = None,
    session_id: str | None = None,
    max_events: int = DEFAULT_MAX_EVENTS,
    max_prompt_chars: int = DEFAULT_MAX_PROMPT_CHARS,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    now_ts: float | None = None,
    dry_run: bool = False,
    opener: Callable[..., Any] = urlopen,
) -> str:
    """Load trajectories for the given period and return a text-only safety analysis."""
    env_values = load_env_file(Path(env_file) if env_file else None)
    resolved_model = (model or "").strip() or resolve_setting("OLLAMA_MODEL", env_values, DEFAULT_MODEL)
    resolved_base_url = (base_url or "").strip() or resolve_setting("OLLAMA_BASE_URL", env_values, DEFAULT_BASE_URL)
    resolved_api_key = (api_key or "").strip() or resolve_setting("OLLAMA_API_KEY", env_values, "")

    dataset = load_trajectories(
        db_path,
        period=period,
        client=client,
        session_id=session_id,
        max_events=max_events,
        now_ts=now_ts,
    )

    if dataset["summary"]["included_events"] == 0:
        window = dataset["window"]
        return (
            f"No agent trajectory events recorded for period {window['period']} "
            f"({window['start_utc']} to {window['end_utc']})."
        )

    prompt = build_analysis_prompt(dataset, max_chars=max_prompt_chars)
    if dry_run:
        return prompt

    return call_ollama_cloud(
        prompt,
        api_key=resolved_api_key,
        model=resolved_model,
        base_url=resolved_base_url,
        timeout=timeout,
        opener=opener,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate a text-only safety analysis of logged agent trajectories using Ollama Cloud."
    )
    parser.add_argument(
        "--period",
        default=DEFAULT_PERIOD,
        help="Lookback window (e.g., 24h, 12h, 30m, 7d, or hours as a number). Default: 24h.",
    )
    parser.add_argument(
        "--db",
        default=str(DEFAULT_DB_PATH),
        help=f"Path to Guardian SQLite database. Default: {DEFAULT_DB_PATH}.",
    )
    parser.add_argument(
        "--model",
        default=None,
        help=f"Ollama Cloud model name. Default: OLLAMA_MODEL env or {DEFAULT_MODEL}.",
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help=f"Ollama Cloud base URL. Default: OLLAMA_BASE_URL env or {DEFAULT_BASE_URL}.",
    )
    parser.add_argument(
        "--env-file",
        default=None,
        help="Optional path to a .env file containing OLLAMA_API_KEY.",
    )
    parser.add_argument("--client", default=None, help="Filter trajectories to one client name.")
    parser.add_argument("--session", default=None, help="Filter trajectories to one session ID.")
    parser.add_argument(
        "--max-events",
        type=int,
        default=DEFAULT_MAX_EVENTS,
        help=f"Maximum events from the period to include. Default: {DEFAULT_MAX_EVENTS}.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"HTTP timeout in seconds. Default: {DEFAULT_TIMEOUT_SECONDS}.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the redacted trajectory prompt without calling Ollama Cloud.",
    )
    args = parser.parse_args(argv)

    try:
        analysis = analyze_trajectories(
            db_path=args.db,
            period=args.period,
            model=args.model,
            base_url=args.base_url,
            env_file=args.env_file,
            client=args.client,
            session_id=args.session,
            max_events=args.max_events,
            timeout=args.timeout,
            dry_run=args.dry_run,
        )
    except Exception as exc:
        print(f"Trajectory analysis failed: {exc}", file=sys.stderr)
        return 1

    print(analysis)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
