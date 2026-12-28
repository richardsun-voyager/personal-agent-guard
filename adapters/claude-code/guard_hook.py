#!/usr/bin/env python3
"""Claude Code PreToolUse adapter for the Agent Guardrail sidecar."""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Callable


from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from guardian.client import evaluate as guardian_evaluate, event as guardian_event
from guardian.prompt_injection import scan_untrusted_text

TOOL_NAMES = {
    "Bash": "exec",
    "Read": "read_file",
    "Write": "write_file",
    "Edit": "edit",
    "MultiEdit": "edit",
    "NotebookEdit": "edit",
    "Glob": "search",
    "Grep": "grep",
    "LS": "ls",
    "WebFetch": "web_fetch",
    "WebSearch": "web_search",
}


def patch_paths(command: Any) -> list[str]:
    if not isinstance(command, str):
        return []
    prefixes = ("*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: ")
    return [
        line[len(prefix):].strip()
        for line in command.splitlines()
        for prefix in prefixes
        if line.startswith(prefix) and line[len(prefix):].strip()
    ]


def normalize_event(event: dict[str, Any]) -> dict[str, Any]:
    tool_name = str(event.get("tool_name") or "")
    raw_input = event.get("tool_input", {})
    arguments = dict(raw_input) if isinstance(raw_input, dict) else {"input": raw_input}
    if tool_name == "apply_patch" and "path" not in arguments:
        paths = patch_paths(arguments.get("command") or arguments.get("patchText"))
        if paths:
            arguments["path"] = paths
    if tool_name == "NotebookEdit" and "path" not in arguments and isinstance(arguments.get("notebook_path"), str):
        arguments["path"] = arguments["notebook_path"]
    if event.get("cwd") and "cwd" not in arguments:
        arguments["cwd"] = event["cwd"]
    wait_enabled = float(os.environ.get("GUARDIAN_WAIT_APPROVAL_SECONDS", "0") or 0) > 0
    return {
        "tool_name": TOOL_NAMES.get(tool_name, tool_name),
        "native_tool_name": tool_name,
        "arguments": arguments,
        "session_id": event.get("session_id"),
        "source": "claude-code",
        "tool_call_id": event.get("tool_use_id"),
        "capabilities": {
            "can_block": True,
            "reports_tool_outcomes": True,
            "can_resume_paused_call": wait_enabled,
        },
    }


def call_guard(payload: dict[str, Any]) -> dict[str, Any]:
    return guardian_evaluate("claude-code", payload)


def hook_output(decision: dict[str, Any], *, deny_on_approval: bool | None = None) -> dict[str, Any] | None:
    effect = decision.get("decision")
    if effect == "allow":
        # Staying silent keeps Claude Code's normal permission flow intact.
        return None
    if deny_on_approval is None:
        # When live wait-for-approval is enabled (e.g. GUARDIAN_WAIT_APPROVAL_SECONDS=90) and
        # still expires unapproved, fail closed with "deny" so native prompts cannot bypass Guardian.
        deny_on_approval = float(os.environ.get("GUARDIAN_WAIT_APPROVAL_SECONDS", "0") or 0) > 0
    permission = "deny" if (effect != "approval_required" or deny_on_approval) else "ask"
    reason = str(decision.get("reason") or "Blocked by Agent Guardrail")
    if effect == "approval_required" and decision.get("approval_id"):
        reason = f"{reason} (approval ID: {decision['approval_id']})"
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": permission,
            "permissionDecisionReason": reason,
        }
    }


def evaluate_event(
    event: dict[str, Any],
    evaluator: Callable[[dict[str, Any]], dict[str, Any]] = call_guard,
) -> dict[str, Any] | None:
    return hook_output(evaluator(normalize_event(event)))


def main() -> int:
    try:
        event = json.load(sys.stdin)
        if not isinstance(event, dict):
            raise ValueError("hook input must be a JSON object")
        hook = event.get("hook_event_name", "PreToolUse")
        if hook != "PreToolUse":
            event_types = {"SessionStart": "session.started", "SessionEnd": "session.ended", "PostToolUse": "tool.completed", "PostToolUseFailure": "tool.failed"}
            if hook in event_types:
                extra: dict[str, Any] = {}
                if hook in {"PostToolUse", "PostToolUseFailure"} and event.get("tool_response") is not None:
                    scan = scan_untrusted_text(event.get("tool_response"))
                    if scan["injection_suspected"] or scan["sensitive_detected"]:
                        extra["taint_signals"] = {
                            "injection_signals": scan["injection_signals"],
                            "sensitive_labels": scan["sensitive_labels"],
                        }
                try:
                    guardian_event(
                        "claude-code",
                        event_types[hook],
                        session_id=event.get("session_id"),
                        tool_call_id=event.get("tool_use_id"),
                        native_tool_name=event.get("tool_name"),
                        **extra,
                    )
                except Exception as exc:
                    print(f"Guardian telemetry unavailable: {exc}", file=sys.stderr)
            return 0
        output = evaluate_event(event)
    except Exception as exc:
        output = hook_output({"decision": "block", "reason": str(exc)})
    if output is not None:
        json.dump(output, sys.stdout)
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
