"""Protection Health Check, agent auto-detection, hook repair, and clean unprotect helpers."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import shlex
import shutil
import sys
from typing import Any


ROOT = Path(__file__).resolve().parents[1]


def _load_script(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def detect_installed_agents() -> dict[str, dict[str, Any]]:
    """Detect supported local AI coding agents available on this machine."""
    home = Path.home()
    probes = {
        "claude-code": ("Claude Code", shutil.which("claude"), (home / ".claude").exists()),
        "codex": ("Codex CLI", shutil.which("codex"), (home / ".codex").exists()),
        "opencode": ("OpenCode", shutil.which("opencode"), (home / ".config/opencode").exists()),
        "hermes": ("Hermes", shutil.which("hermes"), (home / ".hermes").exists()),
        "openclaw": ("OpenClaw", shutil.which("openclaw"), (home / ".openclaw").exists()),
    }
    return {
        slug: {
            "label": label,
            "installed": bool(binary or has_dir),
            "binary": binary,
        }
        for slug, (label, binary, has_dir) in probes.items()
    }


def _extract_command_script_path(command: str) -> str | None:
    try:
        tokens = shlex.split(command)
    except ValueError:
        return None
    for tok in tokens:
        if tok.endswith("guard_hook.py"):
            return tok
    return None


def _inspect_hook_file(path: Path, expected_suffix: str) -> dict[str, Any]:
    if not path.exists():
        return {"present": False, "valid": False, "script_exists": False, "script_path": None, "status": "not_installed"}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {"present": True, "valid": False, "script_exists": False, "script_path": None, "status": "malformed"}

    hooks = data.get("hooks") if isinstance(data, dict) else None
    if not isinstance(hooks, dict):
        return {"present": True, "valid": False, "script_exists": False, "script_path": None, "status": "not_installed"}

    found_paths: list[str] = []
    has_pre = False
    for event_name, entries in hooks.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            for hook in entry.get("hooks", []):
                if isinstance(hook, dict) and isinstance(hook.get("command"), str):
                    cmd = hook["command"]
                    if expected_suffix in cmd:
                        script = _extract_command_script_path(cmd)
                        if script:
                            found_paths.append(script)
                        if event_name == "PreToolUse":
                            has_pre = True

    if not found_paths:
        return {"present": True, "valid": False, "script_exists": False, "script_path": None, "status": "not_installed"}

    missing = [p for p in found_paths if not Path(p).is_file()]
    if missing:
        return {
            "present": True,
            "valid": False,
            "script_exists": False,
            "script_path": missing[0],
            "status": "stale_path",
        }
    if not has_pre:
        return {
            "present": True,
            "valid": False,
            "script_exists": True,
            "script_path": found_paths[0],
            "status": "missing_pre_tool_hook",
        }
    return {
        "present": True,
        "valid": True,
        "script_exists": True,
        "script_path": found_paths[0],
        "status": "installed",
    }


def _inspect_opencode_file(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"present": False, "valid": False, "script_exists": False, "script_path": None, "status": "not_installed"}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {"present": True, "valid": False, "script_exists": False, "script_path": None, "status": "malformed"}
    plugins = data.get("plugins") if isinstance(data, dict) else None
    if not isinstance(plugins, list):
        return {"present": True, "valid": False, "script_exists": False, "script_path": None, "status": "not_installed"}
    matches = [str(p) for p in plugins if "adapters/opencode" in str(p)]
    if not matches:
        return {"present": True, "valid": False, "script_exists": False, "script_path": None, "status": "not_installed"}
    exists = Path(matches[0]).is_dir()
    return {
        "present": True,
        "valid": exists,
        "script_exists": exists,
        "script_path": matches[0],
        "status": "installed" if exists else "stale_path",
    }


def _inspect_dsh_file(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"present": False, "valid": False, "script_exists": False, "script_path": None, "status": "not_installed"}
    try:
        text = path.read_text(encoding="utf-8")
    except Exception:
        return {"present": True, "valid": False, "script_exists": False, "script_path": None, "status": "malformed"}
    hook_path = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("GUARDIAN_DSH_HOOK="):
            raw = line.split("=", 1)[1].strip()
            try:
                parts = shlex.split(raw)
                hook_path = parts[0] if parts else raw
            except ValueError:
                hook_path = raw.strip("'\"")
            break
    if not hook_path:
        return {"present": True, "valid": False, "script_exists": False, "script_path": None, "status": "malformed"}
    exists = Path(hook_path).is_file()
    return {
        "present": True,
        "valid": exists,
        "script_exists": exists,
        "script_path": hook_path,
        "status": "installed" if exists else "stale_path",
    }


def check_protection_health(config: Any, store: Any) -> dict[str, Any]:
    """Build a plain-English Protection Health Check report across all protected folders."""
    installed_agents = detect_installed_agents()
    eval_counts: dict[str, int] = {}
    lifecycle_counts: dict[str, int] = {}
    for row in store.db.execute("SELECT client, kind, COUNT(*) AS c FROM events GROUP BY client, kind"):
        if row["kind"] == "guard.decided":
            eval_counts[row["client"]] = eval_counts.get(row["client"], 0) + int(row["c"])
        elif row["kind"] in {"session.started", "session.ended"}:
            lifecycle_counts[row["client"]] = lifecycle_counts.get(row["client"], 0) + int(row["c"])

    projects_health: list[dict[str, Any]] = []
    overall_issues = 0

    for proj_id, info in config.projects.items():
        proj_root = Path(info["root"]).expanduser().resolve()
        folder_exists = proj_root.is_dir()
        hooks: dict[str, dict[str, Any]] = {}

        checks = {
            "codex": _inspect_hook_file(proj_root / ".codex/hooks.json", "adapters/codex/hooks/guard_hook.py"),
            "claude-code": _inspect_hook_file(proj_root / ".claude/settings.json", "adapters/claude-code/guard_hook.py"),
            "opencode": _inspect_opencode_file(proj_root / "opencode.json"),
            "deepseek-harness": _inspect_dsh_file(proj_root / ".dsh-guardian.env"),
        }

        for agent_slug, result in checks.items():
            granted = proj_id in (config.clients.get(agent_slug, {}).get("projects") or [])
            seen_evals = eval_counts.get(agent_slug, 0)
            seen_sessions = lifecycle_counts.get(agent_slug, 0)

            status = result["status"]
            hint = ""
            if not folder_exists:
                status = "folder_missing"
                hint = "Protected folder no longer exists on disk."
            elif status == "stale_path":
                hint = f"Hook points to a missing path ({result['script_path']}). Click Repair Hooks."
            elif status == "malformed":
                hint = "Hook config file is not valid JSON. Inspect or repair it."
            elif status == "missing_pre_tool_hook":
                hint = "PreToolUse hook is missing; tool calls are not being evaluated. Click Repair Hooks."
            elif status == "installed" and not granted:
                status = "missing_grant"
                hint = f"{agent_slug} is not granted access to '{proj_id}' in Guardian config."
            elif status == "installed":
                if seen_evals > 0:
                    status = "verified"
                    hint = f"Active and verified ({seen_evals} tool evaluations recorded)."
                elif seen_sessions > 0 and agent_slug == "codex":
                    status = "needs_trust"
                    hint = "Session events arrived, but no tool calls yet — open /hooks in Codex to trust Guardian's PreToolUse hook, then run `pwd`."
                elif seen_sessions > 0:
                    status = "awaiting_tool_call"
                    hint = "Session connected; ask the agent to run `pwd` or list files to verify tool interception."
                else:
                    status = "installed"
                    hint = (
                        "Hook installed. Restart Codex in this folder and trust hooks via /hooks."
                        if agent_slug == "codex"
                        else "Hook installed. Restart the agent in this folder and run a command to verify."
                    )
            else:
                hint = "Not hooked in this folder yet."

            if status in {"stale_path", "malformed", "missing_pre_tool_hook", "missing_grant", "folder_missing"}:
                overall_issues += 1

            hooks[agent_slug] = {
                "status": status,
                "hint": hint,
                "granted": granted,
                "script_path": result.get("script_path"),
                "evaluations_seen": seen_evals,
                "sessions_seen": seen_sessions,
                "agent_installed": installed_agents.get(agent_slug, {}).get("installed", False),
            }

        any_hooked = any(h["status"] in {"verified", "installed", "needs_trust", "awaiting_tool_call"} for h in hooks.values())
        projects_health.append(
            {
                "project_id": proj_id,
                "root": str(proj_root),
                "folder_exists": folder_exists,
                "any_hooked": any_hooked,
                "hooks": hooks,
            }
        )

    from .config_editor import get_codex_web_search_status

    return {
        "installed_agents": installed_agents,
        "projects": projects_health,
        "issues_count": overall_issues,
        "codex_web_search": get_codex_web_search_status(),
    }


def repair_project_hooks(
    project_dir: Path,
    agents: list[str],
    state_dir: Path,
    *,
    config_path: Path | None = None,
    project_id: str | None = None,
) -> dict[str, str]:
    """Install or refresh Guardian hook commands in `project_dir` with current valid paths."""
    resolved = Path(project_dir).expanduser().resolve()
    if not resolved.is_dir():
        raise ValueError(f"Project folder does not exist: {resolved}")
    py_bin = ROOT / ".venv/bin/python"
    py_exec = py_bin if py_bin.exists() else Path(sys.executable)
    inst = _load_script("guardian_inst_repair", "scripts/install.py")
    setup = _load_script("guardian_setup_repair", "scripts/setup_agent.py")
    results: dict[str, str] = {}

    for agent in agents:
        try:
            if agent == "codex":
                _strip_guardian_hooks_file(resolved / ".codex/hooks.json", "adapters/codex/hooks/guard_hook.py")
                inst.merge_codex(resolved, py_exec, state_dir)
                results[agent] = "installed (open /hooks in Codex to trust)"
            elif agent == "claude-code":
                _strip_guardian_hooks_file(resolved / ".claude/settings.json", "adapters/claude-code/guard_hook.py")
                inst.merge_claude(resolved, py_exec, state_dir)
                results[agent] = "installed"
            elif agent == "opencode":
                _strip_opencode_plugin(resolved / "opencode.json")
                setup.merge_opencode_config(resolved / "opencode.json", ROOT / "adapters/opencode")
                results[agent] = "installed"
            elif agent == "deepseek-harness":
                resolved_proj_id = project_id or "project_1"
                if config_path is not None and Path(config_path).exists():
                    _, _, proj_ids = setup.ensure_project_and_client(Path(config_path), [resolved], "deepseek-harness")
                    if proj_ids:
                        resolved_proj_id = proj_ids[0]
                setup.write_dsh_env(resolved, resolved_proj_id, py_exec, state_dir)
                results[agent] = "installed (.dsh-guardian.env)"
            else:
                results[agent] = "unsupported for automatic project hook repair"
        except Exception as exc:
            results[agent] = f"error: {exc}"
    return results


def _strip_guardian_hooks_file(path: Path, marker: str) -> bool:
    """Remove only Guardian's hook entries from a hooks JSON file while preserving user hooks."""
    if not path.exists() or path.is_symlink():
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return False
    hooks = data.get("hooks") if isinstance(data, dict) else None
    if not isinstance(hooks, dict):
        return False
    changed = False
    for event_name in list(hooks.keys()):
        entries = hooks.get(event_name)
        if not isinstance(entries, list):
            continue
        kept_entries = []
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("hooks"), list):
                kept_entries.append(entry)
                continue
            kept_hooks = [
                h for h in entry["hooks"]
                if not (isinstance(h, dict) and isinstance(h.get("command"), str) and marker in h["command"])
            ]
            if len(kept_hooks) != len(entry["hooks"]):
                changed = True
            if kept_hooks:
                kept_entries.append({**entry, "hooks": kept_hooks})
        if kept_entries:
            hooks[event_name] = kept_entries
        else:
            hooks.pop(event_name, None)
            changed = True
    if changed:
        inst = _load_script("guardian_inst_strip", "scripts/install.py")
        inst.write_private(path, json.dumps(data, indent=2) + "\n")
    return changed


def _strip_opencode_plugin(path: Path) -> bool:
    if not path.exists() or path.is_symlink():
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return False
    plugins = data.get("plugins") if isinstance(data, dict) else None
    if not isinstance(plugins, list):
        return False
    kept = [p for p in plugins if "adapters/opencode" not in str(p)]
    if len(kept) == len(plugins):
        return False
    data["plugins"] = kept
    inst = _load_script("guardian_inst_strip_oc", "scripts/install.py")
    inst.write_private(path, json.dumps(data, indent=2) + "\n")
    return True


def remove_project_hooks(project_dir: Path) -> dict[str, bool]:
    """Cleanly remove Guardian hook entries from a project folder without deleting user hooks."""
    resolved = Path(project_dir).expanduser().resolve()
    if not resolved.is_dir():
        return {"codex": False, "claude-code": False, "opencode": False, "deepseek-harness": False}
    dsh_env = resolved / ".dsh-guardian.env"
    dsh_removed = False
    if dsh_env.exists() and not dsh_env.is_symlink():
        try:
            dsh_env.unlink()
            dsh_removed = True
        except OSError:
            pass
    return {
        "codex": _strip_guardian_hooks_file(resolved / ".codex/hooks.json", "adapters/codex/hooks/guard_hook.py"),
        "claude-code": _strip_guardian_hooks_file(resolved / ".claude/settings.json", "adapters/claude-code/guard_hook.py"),
        "opencode": _strip_opencode_plugin(resolved / "opencode.json"),
        "deepseek-harness": dsh_removed,
    }
