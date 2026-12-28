#!/usr/bin/env python3
"""Guided, per-user installation using only the Python standard library."""

import argparse
import copy
import json
import os
from pathlib import Path
import plistlib
import shlex
import shutil
import subprocess
import sys
import tempfile
import venv

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from guardian import toml_compat as tomllib

CLIENTS = ("claude-code", "codex", "opencode", "deepseek-harness")


def write_private(path, text, executable=False):
    """Replace atomically; generated configuration is private to this user."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(text)
        os.chmod(temporary, 0o700 if executable else 0o600)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def backup(path):
    fd, name = tempfile.mkstemp(prefix=f"{path.name}.backup-", dir=path.parent)
    os.close(fd)
    shutil.copyfile(path, name)
    os.chmod(name, 0o600)
    print(f"Backup: {name}")


def confirm(message):
    return input(f"{message} [y/N] ").strip().lower() in {"y", "yes"}


def default_workspace_path(home=None):
    """Return and ensure the default ~/guardian-workspace directory."""
    base_home = Path(home).expanduser().resolve() if home else Path.home().resolve()
    workspace = base_home / "guardian-workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    return workspace.resolve()


def project_path(value):
    path = Path(value).expanduser().resolve(strict=True)
    if not path.is_dir():
        raise ValueError(f"Protected folder must be a directory: {path}")
    if path == Path(path.anchor) or path == Path.home().resolve():
        raise ValueError("Choose a project folder rather than your entire home or filesystem.")
    return path


def configuration(projects):
    lines = ['state_dir = "~/.local/state/agent-guardian"', "retention_days = 30", ""]
    names = [f"project_{index}" for index in range(1, len(projects) + 1)]
    for name, path in zip(names, projects):
        lines += [f"[projects.{name}]", f"root = {json.dumps(str(path), ensure_ascii=False)}", ""]
    lines += ["[profiles.default]", 'trusted_destinations = ["arxiv.org"]', "approval_threshold = 4", "block_threshold = 8", ""]
    for client in CLIENTS:
        lines += [f"[clients.{client}]", 'profile = "default"', f"projects = {json.dumps(names)}", ""]
    return "\n".join(lines)


def ensure_config(path, projects):
    if path.exists():
        data = tomllib.loads(path.read_text())
        existing = {Path(p["root"]).expanduser().resolve() for p in data.get("projects", {}).values()}
        if not set(projects) <= existing:
            raise ValueError(f"Existing configuration preserved: {path}. Add the requested folders and client grants there before rerunning.")
        print(f"Keeping existing configuration: {path}")
    else:
        write_private(path, configuration(projects))


def adapter_command(client, script, python, state_dir):
    command = shlex.join([str(python), str(ROOT / script)])
    token = state_dir / "tokens" / client
    return "env -u GUARDIAN_TOKEN -u GUARDIAN_PROJECT_ID -u GUARDIAN_APPROVAL_ID " + shlex.join([
        "GUARDIAN_URL=http://127.0.0.1:8765",
        f"GUARDIAN_TOKEN_FILE={token}",
        "GUARDIAN_WAIT_APPROVAL_SECONDS=90",
    ]) + " " + command


def merge_hooks(path, template_path, command, label, marker=None):
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError(f"Refusing to modify symlinked {label} settings: {path}")
    current = json.loads(path.read_text()) if path.exists() else {}
    if not isinstance(current, dict) or not isinstance(current.get("hooks", {}), dict):
        raise ValueError(f"Expected a JSON object with a hooks object: {path}")
    updated = copy.deepcopy(current)
    hooks = updated.setdefault("hooks", {})
    template = json.loads((ROOT / template_path).read_text())
    for event, entries in template["hooks"].items():
        target = hooks.setdefault(event, [])
        if not isinstance(target, list):
            raise ValueError(f"Expected hooks.{event} to be a list: {path}")
        if marker:
            # Replace any prior Guardian hook entries (e.g. older matcher regex or checkout path)
            # while preserving all unrelated user hooks.
            cleaned = []
            for existing in target:
                if not isinstance(existing, dict) or not isinstance(existing.get("hooks"), list):
                    cleaned.append(existing)
                    continue
                kept_hooks = [
                    h for h in existing["hooks"]
                    if not (isinstance(h, dict) and isinstance(h.get("command"), str) and marker in h["command"])
                ]
                if kept_hooks:
                    cleaned.append({**existing, "hooks": kept_hooks})
            target[:] = cleaned
        for entry in entries:
            for hook in entry["hooks"]:
                hook["command"] = command
            if entry not in target:
                target.append(entry)
    if updated != current:
        if path.exists():
            backup(path)
        write_private(path, json.dumps(updated, indent=2) + "\n")
    print(f"{label} hook configuration written: {path}")


def merge_claude(project, python, state_dir):
    merge_hooks(
        project / ".claude/settings.json",
        "adapters/claude-code/settings.example.json",
        adapter_command("claude-code", "adapters/claude-code/guard_hook.py", python, state_dir),
        "Claude Code",
        marker="adapters/claude-code/guard_hook.py",
    )


def merge_codex(project, python, state_dir):
    merge_hooks(
        project / ".codex/hooks.json",
        "adapters/codex/hooks/hooks.json",
        adapter_command("codex", "adapters/codex/hooks/guard_hook.py", python, state_dir),
        "Codex",
        marker="adapters/codex/hooks/guard_hook.py",
    )


def select_agents(args):
    detected = {name: shutil.which(command) for name, command in (("claude", "claude"), ("codex", "codex"))}
    for name, path in detected.items():
        print(f"{name}: {path or 'not found on PATH'}")
    selected = {"claude": args.claude, "codex": args.codex}
    if not args.yes:
        for name in selected:
            if not selected[name] and detected[name]:
                selected[name] = confirm(f"Install {name} hooks in these projects (existing settings are backed up)?")
    return selected, detected


def validate_agent_grants(data, projects, selected, config):
    for name, enabled in selected.items():
        if not enabled:
            continue
        client = "claude-code" if name == "claude" else name
        grants = data.get("clients", {}).get(client, {}).get("projects", [])
        roots = {Path(data["projects"][key]["root"]).expanduser().resolve() for key in grants}
        if not set(projects) <= roots:
            raise ValueError(f"Add grants for {client} to all selected project folders in {config} before installing its hooks.")


def integration_summary(selected, detected):
    print("\nAgent integration status:")
    if not any(selected.values()):
        print("  No agent hooks were installed. The service and dashboard alone do not guard agents.")
        print("  Rerun with --codex or --claude to install a supported integration.")
    for name, enabled in selected.items():
        if enabled:
            print(f"  {name}: hook files installed; runtime coverage remains unverified.")
            if not detected[name]:
                print(f"  {name}: executable not found on PATH; install the runtime before verification.")
    if selected["codex"]:
        print("  Codex: restart in each selected project, trust the project, then open /hooks to review and trust Guardian hooks.")
        print("  Keep native sandbox/approval settings enabled. Disabled or untrusted hooks do not run.")
        print("  Scope: Bash (including exec_command), apply_patch, and MCP calls; hosted tools and custom DSH harnesses are not covered.")
    if selected["claude"]:
        print("  Claude Code: restart in each selected project and review the installed hooks.")


def systemd_quote(value, command=False):
    # systemd expands % specifiers and parses its own quoted strings.
    value = str(value).replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    if command:
        value = value.replace("$", "$$")
    return '"' + value + '"'


def install_background(python, config):
    args = [str(python), "-m", "guardian", "--config", str(config)]
    if sys.platform == "linux":
        unit = Path.home() / ".config/systemd/user/agent-guardian.service"
        text = "\n".join([
            "[Unit]", "Description=Personal AI Guardian", "After=network.target", "", "[Service]",
            "Type=simple", f"WorkingDirectory={systemd_quote(ROOT)}",
            "ExecStart=" + " ".join(systemd_quote(a, command=True) for a in args),
            "Restart=on-failure", "RestartSec=2", "UMask=0077", "NoNewPrivileges=true",
            "", "[Install]", "WantedBy=default.target", "",
        ])
        if unit.exists():
            backup(unit)
        write_private(unit, text)
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "--user", "enable", "agent-guardian.service"], check=True)
        subprocess.run(["systemctl", "--user", "restart", "agent-guardian.service"], check=True)
    else:
        unit = Path.home() / "Library/LaunchAgents/local.agent-guardian.plist"
        logs = Path.home() / ".local/state/agent-guardian"
        logs.mkdir(parents=True, exist_ok=True)
        data = {"Label": "local.agent-guardian", "ProgramArguments": args,
                "WorkingDirectory": str(ROOT), "RunAtLoad": True, "KeepAlive": True,
                "StandardOutPath": str(logs / "service.log"),
                "StandardErrorPath": str(logs / "service-error.log")}
        domain = f"gui/{os.getuid()}"
        if unit.exists():
            backup(unit)
            subprocess.run(["launchctl", "bootout", f"{domain}/local.agent-guardian"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        write_private(unit, plistlib.dumps(data).decode())
        subprocess.run(["launchctl", "bootstrap", domain, str(unit)], check=True)
    print(f"Background service installed: {unit}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", action="append", help="Protected folder; repeat for multiple folders")
    parser.add_argument("--yes", action="store_true", help="Use defaults without prompts; optional actions still need their flags")
    parser.add_argument("--claude", action="store_true", help="Merge Claude Code hooks into each selected project's settings")
    parser.add_argument("--codex", action="store_true", help="Merge Codex hooks into each selected project's .codex/hooks.json; native trust review is still required")
    parser.add_argument("--background", action="store_true", help="Install and start a per-user systemd/launchd service")
    args = parser.parse_args()
    if sys.platform not in {"linux", "darwin"}:
        parser.error("This installer supports Linux and macOS. On Windows, use a Linux checkout inside WSL.")
    if sys.version_info < (3, 9):
        parser.error("Python 3.9 or newer is required")
    if os.geteuid() == 0:
        parser.error("Run as your normal user, without sudo")
    if any(c in str(ROOT) for c in "\n\r\0"):
        parser.error("The checkout path cannot contain line breaks")
    if not args.project:
        default_ws = default_workspace_path()
        if args.yes or not sys.stdin.isatty():
            args.project = [str(default_ws)]
            print(f"Using default workspace: {default_ws}")
        else:
            print(f"Choose a folder where your agents work, or press Enter to use the default ({default_ws}).")
            entered = input(f"Protected project folder [{default_ws}]: ").strip()
            args.project = [entered or str(default_ws)]
    projects = list(dict.fromkeys(project_path(p) for p in args.project))
    config = ROOT / "config/guardian.local.toml"
    ensure_config(config, projects)
    data = tomllib.loads(config.read_text())
    state_dir = Path(data.get("state_dir", "~/.local/state/agent-guardian")).expanduser().resolve()
    python = ROOT / ".venv/bin/python"
    if not python.exists():
        print("Creating a private Python environment (no package downloads)...")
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
    subprocess.run([str(python), "-m", "guardian", "--config", str(config), "--check"], cwd=ROOT, check=True)
    runner = ROOT / "run-guardian.sh"
    write_private(runner, "#!/usr/bin/env bash\nset -euo pipefail\ncd -- " + shlex.quote(str(ROOT)) +
                  "\nexec " + shlex.join([str(python), "-m", "guardian", "--config", str(config)]) + ' "$@"\n', executable=True)
    print(f"\nConfiguration: {config}\nProtected folders:")
    for project in projects:
        print(f"  {project}")
    print(f"All {len(CLIENTS)} configured clients ({', '.join(CLIENTS)}) receive access to these folders; edit the config to narrow grants.")
    selected, detected = select_agents(args)
    background = args.background
    if not args.yes:
        if not background:
            background = confirm("Start Guardian automatically as a user background service?")
    validate_agent_grants(data, projects, selected, config)
    # Start the service before adding hooks that fail closed when it is offline.
    if background:
        install_background(python, config)
    for name, merge in (("claude", merge_claude), ("codex", merge_codex)):
        if not selected[name]:
            continue
        for project in projects:
            merge(project, python, state_dir)
    print("\nSetup complete. Keep this checkout in its current location.")
    if not background:
        print("Next step — start Guardian and open the web console:\n  bash start.sh")
    print("Dashboard: http://127.0.0.1:8765")
    print("To display your dashboard login token locally:\n  " + shlex.join(["cat", str(state_dir / "tokens/dashboard")]))
    integration_summary(selected, detected)
    print("Other agents: follow the instructions in " + str(ROOT / "adapters/README.md"))
    if any(selected.values()):
        print("Start Guardian before using these hooks. A running adapter returns deny if the service is unavailable.")
    print("Verify integration: ask your agent to list files in a protected folder, then check the dashboard for that evaluation.")
    print("Configuration validation alone does not verify agent hook coverage.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f"Setup stopped: {exc}", file=sys.stderr)
        print("Fix the reported problem and run install.sh again. Existing configuration is preserved.", file=sys.stderr)
        sys.exit(1)
    except (EOFError, KeyboardInterrupt):
        print("\nSetup cancelled. Run install.sh again to continue.", file=sys.stderr)
        sys.exit(1)
