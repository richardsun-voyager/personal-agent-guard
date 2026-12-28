#!/usr/bin/env python3
"""Thin DeepSeek Harness (DSH) adapter for Personal AI Guardian.

Supports two integration modes with zero local policy rules:
1. Python API: import ``guard_tool_call`` in a DSH pre-tool callback.
2. CLI hook: pipe a JSON tool-call object to stdin and read the decision JSON on stdout.

Fails closed on any Guardian error, block, or unapproved approval_required verdict.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
from typing import Any, Callable

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from guardian.client import evaluate as guardian_evaluate, event as guardian_event
from guardian.prompt_injection import scan_untrusted_text


TOOL_NAMES = {
    "bash": "exec",
    "shell": "exec",
    "run_command": "exec",
    "exec_command": "exec",
    "terminal": "exec",
    "read": "read_file",
    "read_file": "read_file",
    "write": "write_file",
    "write_file": "write_file",
    "edit": "edit",
    "apply_patch": "apply_patch",
    "patch": "apply_patch",
    "grep": "grep",
    "glob": "search",
    "search": "search",
    "list": "list",
    "ls": "ls",
    "web_fetch": "web_fetch",
    "fetch": "web_fetch",
    "http_request": "http_request",
    "web_search": "web_search",
}


def normalize_call(
    tool_name: str,
    arguments: dict[str, Any] | None = None,
    *,
    cwd: str | None = None,
    session_id: str | None = None,
    tool_call_id: str | None = None,
    project_id: str | None = None,
) -> dict[str, Any]:
    raw_name = str(tool_name or "").strip()
    args = dict(arguments) if isinstance(arguments, dict) else {"input": arguments}
    if cwd and "cwd" not in args:
        args["cwd"] = cwd
    wait_enabled = float(os.environ.get("GUARDIAN_WAIT_APPROVAL_SECONDS", "0") or 0) > 0
    return {
        "tool_name": TOOL_NAMES.get(raw_name.lower(), raw_name),
        "native_tool_name": raw_name,
        "arguments": args,
        "session_id": session_id,
        "tool_call_id": tool_call_id,
        "project_id": project_id,
        "source": "deepseek-harness",
        "capabilities": {
            "can_block": True,
            "reports_tool_outcomes": True,
            "can_resume_paused_call": wait_enabled,
        },
    }


def guard_tool_call(
    tool_name: str,
    arguments: dict[str, Any] | None = None,
    *,
    cwd: str | None = None,
    session_id: str | None = None,
    tool_call_id: str | None = None,
    project_id: str | None = None,
    evaluator: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evaluate a DSH tool call against Guardian. Always returns a fail-closed verdict dict."""
    try:
        payload = normalize_call(
            tool_name,
            arguments,
            cwd=cwd,
            session_id=session_id,
            tool_call_id=tool_call_id,
            project_id=project_id,
        )
        evaluate_fn = evaluator or (lambda req: guardian_evaluate("deepseek-harness", req))
        result = evaluate_fn(payload)
        effect = result.get("decision")
        if effect == "allow":
            return {"allow": True, "decision": "allow", "reason": result.get("reason", "Allowed")}
        if effect == "approval_required":
            approval_id = result.get("approval_id", "none")
            reason = (
                f"Guardian approval required ({approval_id}): {result.get('reason', 'Review in dashboard')}. "
                "Approve this exact action in the Guardian dashboard, then retry in the same session."
            )
            return {
                "allow": False,
                "decision": "approval_required",
                "approval_id": approval_id,
                "reason": reason,
            }
        return {
            "allow": False,
            "decision": "block",
            "reason": str(result.get("reason") or "Blocked by Personal AI Guardian"),
        }
    except Exception as exc:
        return {
            "allow": False,
            "decision": "block",
            "reason": f"Guardian unavailable; failing closed: {exc}",
        }


def report_outcome(
    tool_name: str,
    *,
    failed: bool = False,
    session_id: str | None = None,
    tool_call_id: str | None = None,
    duration_ms: float | None = None,
    result: Any = None,
) -> None:
    """Report tool completion/failure metadata + ephemeral taint signals (never sends raw output)."""
    try:
        extra: dict[str, Any] = {}
        if result is not None:
            scan = scan_untrusted_text(result)
            if scan.get("injection_suspected") or scan.get("sensitive_detected"):
                extra["taint_signals"] = {
                    "injection_signals": scan.get("injection_signals", []),
                    "sensitive_labels": scan.get("sensitive_labels", []),
                }
        guardian_event(
            "deepseek-harness",
            "tool.failed" if failed else "tool.completed",
            session_id=session_id,
            tool_call_id=tool_call_id,
            native_tool_name=tool_name,
            duration_ms=duration_ms,
            **extra,
        )
    except Exception as exc:
        print(f"Guardian telemetry unavailable: {exc}", file=sys.stderr)


def main() -> int:
    try:
        raw = json.load(sys.stdin)
        if not isinstance(raw, dict):
            raise ValueError("Hook input must be a JSON object")
        event_type = raw.get("event_type") or raw.get("hook_event_name")
        if event_type in {"tool.completed", "tool.failed", "PostToolUse", "PostToolUseFailure"}:
            report_outcome(
                str(raw.get("tool_name") or raw.get("name") or "unknown"),
                failed=event_type in {"tool.failed", "PostToolUseFailure"} or bool(raw.get("failed")),
                session_id=raw.get("session_id"),
                tool_call_id=raw.get("tool_call_id") or raw.get("tool_use_id"),
                duration_ms=raw.get("duration_ms"),
                result=raw.get("tool_response") if "tool_response" in raw else raw.get("result"),
            )
            json.dump({"ok": True, "event_type": event_type}, sys.stdout)
            sys.stdout.write("\n")
            return 0
        if event_type in {"session.started", "session.ended", "SessionStart", "SessionEnd"}:
            mapped = "session.started" if event_type in {"session.started", "SessionStart"} else "session.ended"
            try:
                guardian_event("deepseek-harness", mapped, session_id=raw.get("session_id"))
            except Exception as exc:
                print(f"Guardian telemetry unavailable: {exc}", file=sys.stderr)
            json.dump({"ok": True, "event_type": mapped}, sys.stdout)
            sys.stdout.write("\n")
            return 0
        args = raw.get("arguments") if "arguments" in raw else raw.get("tool_input", {})
        verdict = guard_tool_call(
            str(raw.get("tool_name") or raw.get("name") or ""),
            args if isinstance(args, dict) else {"input": args},
            cwd=raw.get("cwd"),
            session_id=raw.get("session_id"),
            tool_call_id=raw.get("tool_call_id") or raw.get("tool_use_id"),
            project_id=raw.get("project_id"),
        )
    except Exception as exc:
        verdict = {"allow": False, "decision": "block", "reason": f"Guardian hook error: {exc}"}
    json.dump(verdict, sys.stdout)
    sys.stdout.write("\n")
    return 0 if verdict["allow"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
