"""Agent-neutral action normalization for legacy clients."""

import uuid


def legacy_request(payload):
    tool = str(payload.get("tool_name", "unknown"))
    groups = {
        "shell": {"exec", "bash", "shell", "run_command", "terminal"},
        "file.read": {"read", "read_file"},
        "file.write": {"write", "write_file", "edit", "apply_patch", "patch", "delete_file", "move_file", "rename_file"},
        "network": {"web_fetch", "fetch", "http_request", "browser", "download", "web_search", "websearch"},
    }
    groups["file.search"] = {"search", "grep", "list", "ls", "glob"}
    kind = next((kind for kind, names in groups.items() if tool.lower() in names), "unknown")
    args = payload.get("arguments", {})
    if isinstance(args, dict) and tool.lower() in {"apply_patch", "patch"}:
        args = dict(args)
        patch = args.get("command") or args.get("patchText") or args.get("patch")
        prefixes = ("*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: ")
        if isinstance(patch, str) and not args.get("path"):
            paths = [line[len(prefix):].strip() for line in patch.splitlines() for prefix in prefixes if line.startswith(prefix)]
            if paths:
                args["path"] = paths
    return {
        "schema_version": 1, "request_id": payload.get("request_id") or uuid.uuid4().hex,
        "instance_id": payload.get("instance_id", "legacy"),
        "session_id": payload.get("session_id"), "tool_call_id": payload.get("tool_call_id"),
        "project_id": payload.get("project_id"), "approval_id": payload.get("approval_id"),
        "action": {"kind": kind, "native_tool_name": payload.get("native_tool_name", tool), "arguments": args},
    }
