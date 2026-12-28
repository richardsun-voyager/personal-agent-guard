#!/usr/bin/env python3
"""Per-agent beginner-friendly setup tool for Personal AI Guardian.

Supports:
  - claude-code (alias: claude)
  - codex
  - opencode
  - hermes
  - openclaw
  - deepseek-harness (aliases: dsh, deepseek)
"""

from __future__ import annotations

import argparse
import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import venv


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from guardian import toml_compat as tomllib

AGENT_ALIASES = {
    "claude": "claude-code",
    "claude-code": "claude-code",
    "codex": "codex",
    "opencode": "opencode",
    "hermes": "hermes",
    "openclaw": "openclaw",
    "dsh": "deepseek-harness",
    "deepseek": "deepseek-harness",
    "deepseek-harness": "deepseek-harness",
}

AGENT_LABELS = {
    "claude-code": "Claude Code",
    "codex": "Codex CLI",
    "opencode": "OpenCode",
    "hermes": "Hermes",
    "openclaw": "OpenClaw",
    "deepseek-harness": "DeepSeek Harness (DSH)",
}


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


installer = _load_module("guardian_installer_shared", ROOT / "scripts/install.py")
manager = _load_module("guardian_manager_shared", ROOT / "scripts/manage.py")


def clean_path_input(raw: str) -> str:
    """Clean drag-and-drop paths (strip surrounding quotes and trailing spaces)."""
    text = raw.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {"'", '"'}:
        text = text[1:-1].strip()
    return text


def confirm_default_yes(message: str) -> bool:
    ans = input(f"{message} [Y/n] ").strip().lower()
    return ans in {"", "y", "yes"}


def _next_project_id(existing_keys: set[str]) -> str:
    idx = 1
    while f"project_{idx}" in existing_keys:
        idx += 1
    return f"project_{idx}"


def _update_client_projects_in_toml(text: str, client: str, projects_list: list[str]) -> str:
    """Update `projects = [...]` inside `[clients.<client>]` while preserving comments/other tables."""
    lines = text.splitlines(keepends=True)
    header = f"[clients.{client}]"
    in_section = False
    replaced = False
    section_end = len(lines)

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if in_section:
                section_end = idx
                break
            in_section = stripped == header
            continue
        if in_section and re.match(r"^projects\s*=", stripped):
            lines[idx] = f"projects = {json.dumps(projects_list)}\n"
            replaced = True
            break

    if in_section and not replaced:
        lines.insert(section_end, f"projects = {json.dumps(projects_list)}\n")
        return "".join(lines)
    if not in_section:
        suffix = "" if (not text or text.endswith("\n")) else "\n"
        block = f'\n[clients.{client}]\nprofile = "default"\nprojects = {json.dumps(projects_list)}\n'
        return text + suffix + block
    return "".join(lines)


def ensure_project_and_client(config_file: Path, projects: list[Path], client: str) -> tuple[dict, bool, list[str]]:
    """Create or safely update guardian.local.toml with projects and client grant.

    Returns (parsed_config, changed, project_ids).
    """
    changed = False
    if not config_file.exists():
        text = installer.configuration(projects)
        if client not in installer.CLIENTS:
            names = [f"project_{i}" for i in range(1, len(projects) + 1)]
            text += f'\n[clients.{client}]\nprofile = "default"\nprojects = {json.dumps(names)}\n'
        installer.write_private(config_file, text)
        data = tomllib.loads(text)
        project_ids = [f"project_{i}" for i in range(1, len(projects) + 1)]
        return data, True, project_ids

    original = config_file.read_text(encoding="utf-8")
    data = tomllib.loads(original)
    updated = original

    root_to_id = {
        Path(info["root"]).expanduser().resolve(): key
        for key, info in data.get("projects", {}).items()
    }
    existing_keys = set(data.get("projects", {}).keys())
    project_ids: list[str] = []

    for proj in projects:
        resolved = proj.expanduser().resolve()
        if resolved in root_to_id:
            project_ids.append(root_to_id[resolved])
        else:
            new_id = _next_project_id(existing_keys)
            existing_keys.add(new_id)
            root_to_id[resolved] = new_id
            project_ids.append(new_id)
            suffix = "" if (not updated or updated.endswith("\n")) else "\n"
            updated += f"{suffix}\n[projects.{new_id}]\nroot = {json.dumps(str(resolved), ensure_ascii=False)}\n"
            changed = True

    data = tomllib.loads(updated)
    current_grants = list(data.get("clients", {}).get(client, {}).get("projects", []))
    merged_grants = list(dict.fromkeys(current_grants + project_ids))
    if client not in data.get("clients", {}) or merged_grants != current_grants:
        updated = _update_client_projects_in_toml(updated, client, merged_grants)
        changed = True

    # Validate TOML before replacing.
    final_data = tomllib.loads(updated)
    if changed:
        installer.backup(config_file)
        installer.write_private(config_file, updated)
    return final_data, changed, project_ids


def ensure_runtime(config_file: Path) -> tuple[Path, Path]:
    """Ensure .venv, run-guardian.sh, and Guardian tokens are initialized."""
    python = ROOT / ".venv/bin/python"
    if not python.exists():
        print("Creating Guardian's private Python environment (offline, no downloads)...")
        try:
            venv.EnvBuilder(symlinks=(os.name != "nt"), with_pip=False).create(ROOT / ".venv")
        except (OSError, subprocess.SubprocessError):
            print("Note: python3-venv is not installed; using your current Python directly (no pip packages needed).")
            python = Path(sys.executable)
    if not python.exists() or subprocess.run(
        [str(python), "-c", "import sys; assert sys.version_info >= (3, 9)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ).returncode != 0:
        python = Path(sys.executable)
        subprocess.run([str(python), "-c", "import sys; assert sys.version_info >= (3, 9)"], check=True)
    subprocess.run([str(python), "-m", "guardian", "--config", str(config_file), "--check"], cwd=ROOT, check=True)

    runner = ROOT / "run-guardian.sh"
    if not runner.exists():
        installer.write_private(
            runner,
            "#!/usr/bin/env bash\nset -euo pipefail\ncd -- "
            + shlex.quote(str(ROOT))
            + "\nexec "
            + shlex.join([str(python), "-m", "guardian", "--config", str(config_file)])
            + ' "$@"\n',
            executable=True,
        )
    data = tomllib.loads(config_file.read_text(encoding="utf-8"))
    state_dir = Path(data.get("state_dir", "~/.local/state/agent-guardian")).expanduser().resolve()
    return python, state_dir


def merge_opencode_config(config_path: Path, plugin_dir: Path) -> None:
    """Safely add adapters/opencode to `plugins` in opencode.json without losing existing keys."""
    if config_path.is_symlink() or config_path.parent.is_symlink():
        raise ValueError(f"Refusing to modify symlinked OpenCode config: {config_path}")
    current = json.loads(config_path.read_text(encoding="utf-8")) if config_path.exists() else {}
    if not isinstance(current, dict):
        raise ValueError(f"Expected a JSON object in OpenCode config: {config_path}")
    plugins = current.get("plugins", [])
    if not isinstance(plugins, list):
        raise ValueError(f"Expected 'plugins' to be a JSON array in: {config_path}")
    updated = copy.deepcopy(current)
    updated_plugins = list(updated.get("plugins", []))
    plugin_str = str(plugin_dir.resolve())
    if plugin_str not in updated_plugins:
        updated_plugins.append(plugin_str)
    updated["plugins"] = updated_plugins
    if updated != current:
        if config_path.exists():
            installer.backup(config_path)
        installer.write_private(config_path, json.dumps(updated, indent=2) + "\n")
    print(f"OpenCode plugin configuration written: {config_path}")


def _find_hermes_binary() -> str | None:
    found = shutil.which("hermes")
    if found:
        return found
    home = Path.home()
    for d in (
        Path("/opt/homebrew/bin"),
        Path("/usr/local/bin"),
        home / ".local/bin",
        home / ".hermes/bin",
        home / ".hermes/venv/bin",
        home / ".hermes/hermes-agent/venv/bin",
    ):
        cand = d / "hermes"
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def _is_macos_tcc_path(path: Path) -> bool:
    """Return True if `path` is inside a macOS TCC-protected folder (Documents/Desktop/Downloads)."""
    if sys.platform != "darwin":
        return False
    resolved = path.expanduser().resolve()
    home = Path.home().resolve()
    return any(resolved.is_relative_to(home / folder) for folder in ("Documents", "Desktop", "Downloads"))


def _install_hermes_self_contained(target: Path, resolved_adapter: Path) -> None:
    """Copy Hermes adapter + minimal stdlib guardian modules directly into ~/.hermes/plugins/tool-guard.

    Avoids symlinking into ~/Documents (which macOS TCC blocks with EPERM for background Hermes agents).
    """
    if target.is_symlink():
        target.unlink()
    elif target.exists() and not (target / "plugin.yaml").is_file():
        backup_path = target.parent / f"tool-guard.backup-{os.getpid()}"
        shutil.move(str(target), str(backup_path))
        print(f"Backup of previous Hermes plugin: {backup_path}")
    target.mkdir(parents=True, exist_ok=True)
    for fname in ("__init__.py", "plugin.yaml"):
        src = resolved_adapter / fname
        if src.is_file():
            shutil.copy2(src, target / fname)
    guardian_src = resolved_adapter.parents[1] / "guardian"
    guardian_dst = target / "guardian"
    guardian_dst.mkdir(parents=True, exist_ok=True)
    for mod in ("__init__.py", "client.py", "protocol.py", "prompt_injection.py", "policy.py"):
        src = guardian_src / mod
        if src.is_file():
            shutil.copy2(src, guardian_dst / mod)
    print(f"Hermes plugin installed (self-contained copy, macOS TCC-safe): {target}")


def install_hermes_plugin(
    plugins_dir: Path,
    adapter_dir: Path,
    *,
    auto_enable: bool = False,
    copy_self_contained: bool | None = None,
) -> bool:
    """Install adapters/hermes into ~/.hermes/plugins/tool-guard safely. Returns True if enabled."""
    plugins_dir.mkdir(parents=True, exist_ok=True)
    target = plugins_dir / "tool-guard"
    resolved_adapter = adapter_dir.resolve()
    use_copy = _is_macos_tcc_path(resolved_adapter) if copy_self_contained is None else bool(copy_self_contained)

    if use_copy:
        _install_hermes_self_contained(target, resolved_adapter)
    elif target.is_symlink():
        if target.resolve() == resolved_adapter:
            print(f"Hermes plugin link already configured: {target} -> {resolved_adapter}")
        else:
            target.unlink()
            target.symlink_to(resolved_adapter)
            print(f"Hermes plugin link updated: {target} -> {resolved_adapter}")
    elif target.exists():
        backup_path = plugins_dir / f"tool-guard.backup-{os.getpid()}"
        shutil.move(str(target), str(backup_path))
        print(f"Backup of previous Hermes plugin: {backup_path}")
        target.symlink_to(resolved_adapter)
        print(f"Hermes plugin linked: {target} -> {resolved_adapter}")
    else:
        target.symlink_to(resolved_adapter)
        print(f"Hermes plugin linked: {target} -> {resolved_adapter}")

    hermes_bin = _find_hermes_binary()
    if hermes_bin and auto_enable:
        try:
            res = subprocess.run([hermes_bin, "plugins", "enable", "tool-guard"], capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.SubprocessError):
            res = None
        if res is not None and res.returncode == 0:
            print("Enabled Hermes plugin: tool-guard (run `hermes gateway restart` to reload the running gateway)")
            return True
        print("Could not run `hermes plugins enable tool-guard` automatically; run it manually, then `hermes gateway restart`.")
        return False
    print("Next step in Hermes: run `hermes plugins enable tool-guard` and `hermes gateway restart`, then restart Hermes.")
    return False


def setup_openclaw_adapter(adapter_dir: Path, *, build: bool = False, auto_link: bool = False) -> None:
    dist_entry = adapter_dir / "dist/index.js"
    node_bin = shutil.which("node")
    npm_bin = shutil.which("npm")
    openclaw_bin = shutil.which("openclaw")

    if not node_bin:
        print("Note: Node.js was not found on PATH. Install Node.js before using OpenClaw.")
    if build and npm_bin:
        print("Building OpenClaw adapter (`npm run build`)...")
        subprocess.run([npm_bin, "run", "build"], cwd=adapter_dir, check=True)
    elif not dist_entry.exists():
        print(f"Note: OpenClaw plugin is not built yet. Run `npm run build` inside {adapter_dir}.")
    else:
        print(f"OpenClaw built plugin found: {dist_entry}")

    link_cmd = f"openclaw plugins install --link {shlex.quote(str(adapter_dir.resolve()))}"
    if openclaw_bin and auto_link:
        res = subprocess.run([openclaw_bin, "plugins", "install", "--link", str(adapter_dir.resolve())], capture_output=True, text=True)
        if res.returncode == 0:
            print("Linked OpenClaw plugin successfully.")
        else:
            print(f"Run this command manually to link OpenClaw:\n  {link_cmd}")
    else:
        print(f"Link OpenClaw plugin by running:\n  {link_cmd}")


def write_dsh_env(project: Path, project_id: str, python: Path, state_dir: Path) -> Path:
    """Write a non-secret .dsh-guardian.env helper file in the project."""
    env_path = project / ".dsh-guardian.env"
    if env_path.is_symlink():
        raise ValueError(f"Refusing to modify symlinked file: {env_path}")
    hook_path = ROOT / "adapters/deepseek-harness/guard_hook.py"
    token_path = state_dir / "tokens/deepseek-harness"
    lines = [
        "# Personal AI Guardian helper environment for DeepSeek Harness (DSH).",
        "# Contains paths only (no secret token values).",
        "GUARDIAN_URL=http://127.0.0.1:8765",
        "GUARDIAN_WAIT_APPROVAL_SECONDS=90",
        f"GUARDIAN_TOKEN_FILE={shlex.quote(str(token_path))}",
        f"GUARDIAN_PROJECT_ID={shlex.quote(project_id)}",
        f"GUARDIAN_DSH_PYTHON={shlex.quote(str(python))}",
        f"GUARDIAN_DSH_HOOK={shlex.quote(str(hook_path))}",
        "",
    ]
    installer.write_private(env_path, "\n".join(lines))
    print(f"DeepSeek Harness helper env written: {env_path}")
    return env_path


def prompt_for_projects(config_file: Path) -> list[Path]:
    existing: list[tuple[str, Path]] = []
    if config_file.exists():
        data = tomllib.loads(config_file.read_text(encoding="utf-8"))
        for key, info in data.get("projects", {}).items():
            p = Path(info["root"]).expanduser().resolve()
            if p.is_dir():
                existing.append((key, p))

    if existing:
        print("\nWhich project folder do you want to protect with this agent?")
        for idx, (key, path) in enumerate(existing, start=1):
            print(f"  {idx}) {path}  ({key})")
        print("  0) Enter a different folder")
        choice = input("Choose a number [1]: ").strip() or "1"
        if choice.isdigit() and 1 <= int(choice) <= len(existing):
            return [existing[int(choice) - 1][1]]

    print("\nEnter the folder path where your agent works (tip: you can drag and drop the folder here):")
    raw = clean_path_input(input("Project folder: "))
    if not raw:
        raise ValueError("A project folder is required.")
    return [installer.project_path(raw)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", choices=sorted(AGENT_ALIASES.keys()), help="Agent to set up")
    parser.add_argument("--project", action="append", help="Project folder to protect (repeatable)")
    parser.add_argument("--config", default=None, help="Custom Guardian TOML path (default: config/guardian.local.toml)")
    parser.add_argument("--global-config", action="store_true", help="OpenCode only: write to ~/.config/opencode/opencode.json instead of project opencode.json")
    parser.add_argument("--build", action="store_true", help="OpenClaw only: run `npm run build`")
    parser.add_argument("--start", action="store_true", help="Start or restart Guardian automatically after setup")
    parser.add_argument("--yes", action="store_true", help="Non-interactive mode (accept defaults)")
    args = parser.parse_args(argv)

    if sys.platform not in {"linux", "darwin"}:
        parser.error("Supported on Linux and macOS (on Windows, use WSL).")
    if os.geteuid() == 0:
        parser.error("Run as your normal user, without sudo.")

    client = AGENT_ALIASES[args.agent]
    label = AGENT_LABELS[client]
    config_file = Path(args.config).expanduser().resolve() if args.config else (ROOT / "config/guardian.local.toml")

    print(f"\n=== Personal AI Guardian — {label} Setup ===")

    if args.project:
        projects = list(dict.fromkeys(installer.project_path(clean_path_input(p)) for p in args.project))
    else:
        if args.yes:
            parser.error("--yes requires at least one --project folder")
        projects = prompt_for_projects(config_file)

    data, config_changed, project_ids = ensure_project_and_client(config_file, projects, client)
    python, state_dir = ensure_runtime(config_file)

    if client == "claude-code":
        for project in projects:
            installer.merge_claude(project, python, state_dir)
        print("\nNext steps for Claude Code:")
        print("  1. Restart Claude Code in your protected project folder.")
        print("  2. Ask Claude Code to list files and confirm the event appears in Guardian's dashboard.")
    elif client == "codex":
        for project in projects:
            installer.merge_codex(project, python, state_dir)
        print("\nNext steps for Codex:")
        print("  1. Restart Codex inside your protected project folder and trust the project.")
        print("  2. Type `/hooks` in Codex to review and trust Guardian's hooks.")
        print("  3. Ask Codex to run `pwd` and confirm the evaluation appears in Guardian's dashboard.")
    elif client == "opencode":
        plugin_dir = ROOT / "adapters/opencode"
        if not shutil.which("node"):
            print("Note: Node.js was not found on PATH. OpenCode requires Node.js.")
        if args.global_config:
            merge_opencode_config(Path.home() / ".config/opencode/opencode.json", plugin_dir)
        else:
            for project in projects:
                merge_opencode_config(project / "opencode.json", plugin_dir)
        print("\nNext steps for OpenCode:")
        print("  1. Make sure `@opencode/plugin` v2 is available in your OpenCode runtime.")
        print("  2. Restart OpenCode in your project and ask it to list files.")
        print("  3. Confirm the evaluation appears under `opencode` in Guardian's dashboard.")
    elif client == "hermes":
        auto_enable = args.yes or (shutil.which("hermes") is not None and confirm_default_yes("Enable the Hermes `tool-guard` plugin now?"))
        install_hermes_plugin(Path.home() / ".hermes/plugins", ROOT / "adapters/hermes", auto_enable=auto_enable)
        print("\nNext steps for Hermes:")
        print("  1. Restart Hermes in your protected project folder.")
        print("  2. Ask Hermes to run a harmless command and check Guardian's dashboard.")
    elif client == "openclaw":
        auto_link = args.yes or (shutil.which("openclaw") is not None and confirm_default_yes("Run `openclaw plugins install --link` now?"))
        setup_openclaw_adapter(ROOT / "adapters/openclaw", build=args.build, auto_link=auto_link)
        print("\nNext steps for OpenClaw:")
        print("  1. Enable the `before-tool-guard` plugin in OpenClaw and restart OpenClaw.")
        print("  2. Run a harmless tool call and verify it appears under `openclaw` in Guardian's dashboard.")
    elif client == "deepseek-harness":
        for project, proj_id in zip(projects, project_ids):
            write_dsh_env(project, proj_id, python, state_dir)
        hook_script = ROOT / "adapters/deepseek-harness/guard_hook.py"
        print("\nNext steps for DeepSeek Harness (DSH):")
        print("  1. Source `.dsh-guardian.env` in your DSH launcher, or call the adapter before each tool:")
        print(f"     {shlex.join([str(python), str(hook_script)])}")
        print("  2. Quick self-test once Guardian is running:")
        sample = json.dumps({"tool_name": "bash", "arguments": {"command": "pwd"}, "cwd": str(projects[0]), "session_id": "dsh-test"})
        print(f"     echo {shlex.quote(sample)} | {shlex.join([str(python), str(hook_script)])}")
        print("  3. See `adapters/deepseek-harness/README.md` for Python callback examples.")

    print(f"\nConfiguration file: {config_file}")
    print(f"Client token file:  {state_dir / 'tokens' / client}")

    should_start = args.start
    if not args.yes and not should_start:
        prompt = (
            "Restart Guardian now to apply the updated configuration?"
            if manager.is_healthy() and config_changed
            else "Start Guardian and open the dashboard now?"
            if not manager.is_healthy()
            else ""
        )
        if prompt:
            should_start = confirm_default_yes(prompt)

    if should_start:
        if manager.is_healthy() and config_changed:
            manager.stop_service(cfg=config_file)
        return manager.start_service(cfg=config_file, open_browser=not args.yes)

    if not manager.is_healthy():
        print("\nWhen ready, start Guardian and open the dashboard with:")
        print("  bash start.sh")
    elif config_changed:
        print("\nRestart Guardian to load the new project/agent grants:")
        print("  bash guardian.sh restart")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f"Setup stopped: {exc}", file=sys.stderr)
        raise SystemExit(1)
    except (EOFError, KeyboardInterrupt):
        print("\nSetup cancelled.", file=sys.stderr)
        raise SystemExit(1)
