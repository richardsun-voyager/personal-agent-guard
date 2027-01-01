"""Protection Health Check, agent auto-detection, hook repair, and clean unprotect helpers."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import shlex
import shutil
import sys
import time
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
_DETECT_CACHE_TTL_SECONDS = 30.0
_DETECT_CACHE: dict[str, Any] = {"key": None, "expires": 0.0, "value": None}


def _load_script(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def clear_detection_cache() -> None:
    """Clear the cached agent-detection result (primarily for tests)."""
    _DETECT_CACHE["key"] = None
    _DETECT_CACHE["expires"] = 0.0
    _DETECT_CACHE["value"] = None


def _extra_bin_dirs(home: Path) -> tuple[Path, ...]:
    return (
        Path("/opt/homebrew/bin"),
        Path("/usr/local/bin"),
        home / ".opencode/bin",
        home / ".local/bin",
        home / ".bun/bin",
    )


def _find_binary(names: tuple[str, ...], extra_dirs: tuple[Path, ...]) -> str | None:
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    for directory in extra_dirs:
        if not directory.is_dir():
            continue
        for name in names:
            candidate = directory / name
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    return None


def detect_installed_agents(*, use_cache: bool = True) -> dict[str, dict[str, Any]]:
    """Detect supported local AI coding agents available on this machine.

    Searches both the current PATH and common macOS/Linux user install locations
    (e.g., Homebrew, ~/.opencode/bin, ~/.local/bin, ~/.bun/bin, /Applications)
    so GUI/LaunchAgent processes with minimal PATH still detect installed tools.
    Results are cached briefly (30s) so dashboard polling incurs zero extra I/O.
    """
    home = Path.home()
    cache_key = (str(home), os.environ.get("PATH", ""))
    now = time.monotonic()
    if use_cache and _DETECT_CACHE["key"] == cache_key and now < _DETECT_CACHE["expires"] and _DETECT_CACHE["value"] is not None:
        return {slug: dict(info) for slug, info in _DETECT_CACHE["value"].items()}

    extra_dirs = _extra_bin_dirs(home)
    specs: dict[str, tuple[str, tuple[str, ...], tuple[Path, ...]]] = {
        "claude-code": ("Claude Code", ("claude",), (home / ".claude",)),
        "codex": ("Codex CLI", ("codex",), (home / ".codex",)),
        "opencode": (
            "OpenCode",
            ("opencode",),
            (
                home / ".config/opencode",
                home / ".opencode",
                home / ".local/share/opencode",
                home / "Library/Application Support/opencode",
                Path("/Applications/OpenCode.app"),
                home / "Applications/OpenCode.app",
            ),
        ),
        "deepseek-harness": (
            "DeepSeek Harness (DSH)",
            ("dsh", "deepseek-harness"),
            (
                home / ".dsh",
                home / ".config/deepseek-harness",
                home / ".deepseek-harness",
            ),
        ),
        "hermes": (
            "Hermes",
            ("hermes",),
            (
                home / ".hermes/hermes-agent",
                home / ".hermes/installs",
                home / ".hermes/config.yaml",
                home / ".hermes/venv",
            ),
        ),
        "openclaw": ("OpenClaw", ("openclaw",), (home / ".openclaw",)),
    }

    result: dict[str, dict[str, Any]] = {}
    for slug, (label, binaries, markers) in specs.items():
        binary = _find_binary(binaries, extra_dirs)
        has_marker = any(marker.exists() for marker in markers)
        result[slug] = {
            "label": label,
            "installed": bool(binary or has_marker),
            "binary": binary,
        }

    if use_cache:
        _DETECT_CACHE["key"] = cache_key
        _DETECT_CACHE["expires"] = now + _DETECT_CACHE_TTL_SECONDS
        _DETECT_CACHE["value"] = {slug: dict(info) for slug, info in result.items()}
    return result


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
    plugin_dir = Path(matches[0])
    if not plugin_dir.is_dir():
        return {
            "present": True,
            "valid": False,
            "script_exists": False,
            "script_path": matches[0],
            "status": "stale_path",
        }
    has_entrypoint = any((plugin_dir / name).is_file() for name in ("index.js", "server.js", "index.ts", "server.ts"))
    return {
        "present": True,
        "valid": has_entrypoint,
        "script_exists": has_entrypoint,
        "script_path": matches[0],
        "status": "installed" if has_entrypoint else "missing_entrypoint",
    }


def _inspect_hermes_plugin(plugin_dir: Path) -> dict[str, Any]:
    if not plugin_dir.exists() and not plugin_dir.is_symlink():
        return {"present": False, "valid": False, "script_exists": False, "script_path": None, "status": "not_installed"}
    if plugin_dir.is_symlink() and not plugin_dir.exists():
        return {"present": True, "valid": False, "script_exists": False, "script_path": str(plugin_dir), "status": "stale_path"}
    has_files = (plugin_dir / "plugin.yaml").is_file() and (plugin_dir / "__init__.py").is_file()
    return {
        "present": True,
        "valid": has_files,
        "script_exists": has_files,
        "script_path": str(plugin_dir),
        "status": "installed" if has_files else "malformed",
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
    project_roots: dict[str, Path] = {
        pid: Path(info["root"]).expanduser().resolve()
        for pid, info in config.projects.items()
    }
    eval_counts_by_project: dict[tuple[str, str], int] = {}
    lifecycle_counts_by_project: dict[tuple[str, str], int] = {}
    unscoped_lifecycle_counts: dict[str, int] = {}

    for row in store.db.execute(
        """SELECT client, kind,
                  COALESCE(NULLIF(json_extract(body, '$.decision.project_id'), ''),
                           NULLIF(json_extract(body, '$.project_id'), '')) AS proj_id,
                  json_extract(body, '$.cwd') AS cwd,
                  COUNT(*) AS c
           FROM events
           WHERE kind IN ('guard.decided', 'session.started', 'session.ended')
           GROUP BY client, kind, proj_id, cwd"""
    ):
        cli = row["client"]
        cnt = int(row["c"])
        proj_id = row["proj_id"]
        if not proj_id and isinstance(row["cwd"], str) and row["cwd"].strip():
            try:
                resolved_cwd = Path(row["cwd"]).expanduser().resolve()
                matches = [pid for pid, root in project_roots.items() if resolved_cwd.is_relative_to(root)]
                if matches:
                    proj_id = max(matches, key=lambda pid: len(project_roots[pid].parts))
            except OSError:
                proj_id = None
        if row["kind"] == "guard.decided":
            if proj_id:
                key = (cli, proj_id)
                eval_counts_by_project[key] = eval_counts_by_project.get(key, 0) + cnt
        else:
            if proj_id:
                key = (cli, proj_id)
                lifecycle_counts_by_project[key] = lifecycle_counts_by_project.get(key, 0) + cnt
            else:
                unscoped_lifecycle_counts[cli] = unscoped_lifecycle_counts.get(cli, 0) + cnt

    dsh_desktop_observing = False
    for row in store.db.execute("SELECT capabilities FROM instances WHERE client='deepseek-harness'"):
        try:
            caps = json.loads(row["capabilities"])
            if isinstance(caps, dict) and caps.get("mode") == "desktop-session-watcher":
                dsh_desktop_observing = True
                break
        except Exception:
            continue
    if not dsh_desktop_observing and (Path.home() / ".dsh/sessions").is_dir():
        dsh_desktop_observing = True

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
        if "hermes" in config.clients or installed_agents.get("hermes", {}).get("installed"):
            checks["hermes"] = _inspect_hermes_plugin(Path.home() / ".hermes/plugins/tool-guard")

        for agent_slug, result in checks.items():
            granted = proj_id in (config.clients.get(agent_slug, {}).get("projects") or [])
            seen_evals = eval_counts_by_project.get((agent_slug, proj_id), 0)
            seen_sessions = lifecycle_counts_by_project.get((agent_slug, proj_id), 0)
            if seen_sessions == 0 and granted:
                seen_sessions = unscoped_lifecycle_counts.get(agent_slug, 0)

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
            elif status == "missing_entrypoint":
                hint = f"OpenCode plugin directory ({result['script_path']}) is missing index.js/server.js. Update Guardian or click Repair Hooks."
            elif status == "installed" and not granted:
                status = "missing_grant"
                hint = f"{agent_slug} is not granted access to '{proj_id}' in Guardian config."
            elif status == "installed":
                if seen_evals > 0:
                    status = "verified"
                    hint = f"Active and verified ({seen_evals} tool evaluations recorded)."
                elif agent_slug == "deepseek-harness":
                    if dsh_desktop_observing:
                        status = "observing_desktop"
                        hint = (
                            "Helper env ready (.dsh-guardian.env) + watching DSH Desktop trajectories (~/.dsh/sessions) — "
                            "live blocking requires wiring your harness loop to guard_hook.py."
                        )
                    else:
                        status = "manual_setup"
                        hint = (
                            "Helper env written (.dsh-guardian.env), but DSH does not auto-load it; "
                            "wire your DSH harness to call adapters/deepseek-harness/guard_hook.py."
                        )
                elif seen_sessions > 0 and agent_slug == "codex":
                    status = "needs_trust"
                    hint = "Session events arrived, but no tool calls yet — open /hooks in Codex to trust Guardian's PreToolUse hook, then run `pwd`."
                elif seen_sessions > 0:
                    status = "awaiting_tool_call"
                    hint = "Session connected; ask the agent to run `pwd` or list files to verify tool interception."
                else:
                    status = "installed"
                    if agent_slug == "codex":
                        hint = "Hook installed. Restart Codex in this folder and trust hooks via /hooks."
                    elif agent_slug == "hermes":
                        hint = "Plugin installed. Run `hermes plugins enable tool-guard` and `hermes gateway restart`, then run a command."
                    else:
                        hint = "Hook installed. Restart the agent in this folder and run a command to verify."
            elif agent_slug == "deepseek-harness" and dsh_desktop_observing:
                status = "observing_desktop"
                if seen_evals > 0:
                    hint = (
                        f"Observing DeepSeek Harness Desktop trajectories (~/.dsh/sessions; {seen_evals} tool calls audited) — "
                        "shadow audit only (no live blocking)."
                    )
                else:
                    hint = (
                        "Watching DeepSeek Harness Desktop trajectories (~/.dsh/sessions) — "
                        "shadow audit only (no live blocking); run a tool in DSH Desktop to populate."
                    )
            else:
                hint = "Not hooked in this folder yet."

            if status in {"stale_path", "malformed", "missing_pre_tool_hook", "missing_entrypoint", "missing_grant", "folder_missing"}:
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

        any_hooked = any(
            h["status"] in {"verified", "installed", "needs_trust", "awaiting_tool_call", "observing_desktop"}
            for h in hooks.values()
        )
        any_verified = any(h["status"] == "verified" for h in hooks.values())
        projects_health.append(
            {
                "project_id": proj_id,
                "root": str(proj_root),
                "folder_exists": folder_exists,
                "any_hooked": any_hooked,
                "any_verified": any_verified,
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
            elif agent == "hermes":
                if config_path is not None and Path(config_path).exists():
                    setup.ensure_project_and_client(Path(config_path), [resolved], "hermes")
                enabled = setup.install_hermes_plugin(Path.home() / ".hermes/plugins", ROOT / "adapters/hermes", auto_enable=True)
                results[agent] = (
                    "installed & enabled (run `hermes gateway restart` to reload gateway)"
                    if enabled
                    else "installed (run `hermes plugins enable tool-guard` and `hermes gateway restart`)"
                )
            elif agent == "openclaw":
                if config_path is not None and Path(config_path).exists():
                    setup.ensure_project_and_client(Path(config_path), [resolved], "openclaw")
                results[agent] = "client granted (link plugin via `openclaw plugins install --link ./adapters/openclaw`)"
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
