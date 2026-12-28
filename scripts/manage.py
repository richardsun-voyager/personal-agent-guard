#!/usr/bin/env python3
"""Beginner-friendly service manager and interactive menu for Personal AI Guardian."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
from urllib.error import URLError
from urllib.request import ProxyHandler, Request, build_opener
import webbrowser

_LOOPBACK_OPENER = build_opener(ProxyHandler({}))


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from guardian import toml_compat as tomllib

DEFAULT_PORT = 8765


def config_path(explicit: str | None = None) -> Path:
    if explicit:
        return Path(explicit).expanduser().resolve()
    return ROOT / "config/guardian.local.toml"


def _load_installer():
    spec = importlib.util.spec_from_file_location("guardian_manage_inst", ROOT / "scripts/install.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def ensure_default_config(cfg: Path, project: str | None = None) -> tuple[Path, bool]:
    """Create guardian.local.toml with a default ~/guardian-workspace if not configured yet."""
    if cfg.exists():
        return cfg, False
    inst = _load_installer()
    if project:
        ws = inst.project_path(project)
    else:
        ws = inst.default_workspace_path()
        print(f"No workspace specified — created default workspace: {ws}")
    inst.write_private(cfg, inst.configuration([ws]))
    print(f"Created Guardian configuration: {cfg}")
    return cfg, True


def load_config_data(cfg: Path) -> dict:
    return tomllib.loads(cfg.read_text(encoding="utf-8"))


def state_dir_for(cfg: Path) -> Path:
    if cfg.exists():
        data = load_config_data(cfg)
        raw = data.get("state_dir", "~/.local/state/agent-guardian")
    else:
        raw = "~/.local/state/agent-guardian"
    return Path(raw).expanduser().resolve()


def guardian_python() -> Path:
    venv_py = ROOT / ".venv/bin/python"
    if venv_py.exists():
        try:
            res = subprocess.run(
                [str(venv_py), "-c", "import sys; assert sys.version_info >= (3, 9)"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            if res.returncode == 0:
                return venv_py
        except (OSError, subprocess.SubprocessError):
            pass
    return Path(sys.executable)


def health_info(port: int = DEFAULT_PORT, timeout: float = 1.5) -> dict | None:
    try:
        with _LOOPBACK_OPENER.open(f"http://127.0.0.1:{port}/health", timeout=timeout) as resp:
            data = json.load(resp)
            if isinstance(data, dict) and data.get("ok"):
                return data
    except (URLError, OSError, ValueError):
        return None
    return None


def is_healthy(port: int = DEFAULT_PORT, timeout: float = 1.5) -> bool:
    return health_info(port, timeout=timeout) is not None


def wait_for_health(port: int = DEFAULT_PORT, seconds: float = 8.0) -> bool:
    deadline = time.time() + seconds
    while time.time() < deadline:
        if is_healthy(port, timeout=1.0):
            return True
        time.sleep(0.25)
    return False


def has_systemd_service() -> bool:
    unit = Path.home() / ".config/systemd/user/agent-guardian.service"
    if sys.platform != "linux" or shutil.which("systemctl") is None or not unit.exists():
        return False
    try:
        return str(ROOT) in unit.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False


def has_launchd_service() -> bool:
    plist = Path.home() / "Library/LaunchAgents/local.agent-guardian.plist"
    if sys.platform != "darwin" or shutil.which("launchctl") is None or not plist.exists():
        return False
    try:
        return str(ROOT) in plist.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False


def pid_file(state_dir: Path) -> Path:
    return state_dir / "guardian.pid"


def log_file(state_dir: Path) -> Path:
    return state_dir / "guardian.log"


def process_is_guardian(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    proc_cmd = Path(f"/proc/{pid}/cmdline")
    if proc_cmd.exists():
        try:
            text = proc_cmd.read_bytes().decode("utf-8", errors="ignore")
            return "guardian" in text
        except OSError:
            return False
    return True


def read_token(state_dir: Path) -> str | None:
    token_path = state_dir / "tokens/dashboard"
    if not token_path.exists():
        return None
    return token_path.read_text(encoding="utf-8").strip()


def copy_to_clipboard(text: str) -> bool:
    for cmd in (["pbcopy"], ["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]):
        if shutil.which(cmd[0]):
            try:
                subprocess.run(cmd, input=text.encode("utf-8"), check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return True
            except subprocess.SubprocessError:
                continue
    return False


def request_unlock_url(state_dir: Path, port: int = DEFAULT_PORT) -> str:
    """Request a single-use 60-second magic unlock URL so users don't have to paste tokens."""
    fallback = f"http://127.0.0.1:{port}"
    token = read_token(state_dir)
    if not token:
        return fallback
    try:
        req = Request(
            f"http://127.0.0.1:{port}/v1/auth/ticket",
            data=b"{}",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
            method="POST",
        )
        with _LOOPBACK_OPENER.open(req, timeout=3) as resp:
            data = json.load(resp)
            if isinstance(data, dict) and isinstance(data.get("url"), str):
                return data["url"]
    except (URLError, OSError, ValueError):
        pass
    return fallback


def open_dashboard(port: int = DEFAULT_PORT, state_dir: Path | None = None) -> bool:
    url = request_unlock_url(state_dir, port) if state_dir else f"http://127.0.0.1:{port}"
    if sys.platform == "linux" and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False
    try:
        return bool(webbrowser.open(url))
    except Exception:
        return False


def start_service(
    *,
    cfg: Path | None = None,
    port: int = DEFAULT_PORT,
    open_browser: bool = True,
    show_token: bool = False,
    foreground: bool = False,
    project: str | None = None,
) -> int:
    resolved_cfg = cfg or config_path()
    if not resolved_cfg.exists():
        ensure_default_config(resolved_cfg, project=project)

    state_dir = state_dir_for(resolved_cfg)
    py = guardian_python()

    # Validate config & ensure credentials exist before launching.
    check = subprocess.run(
        [str(py), "-m", "guardian", "--config", str(resolved_cfg), "--check"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if check.returncode != 0:
        print("Configuration check failed:", file=sys.stderr)
        print((check.stderr or check.stdout).strip(), file=sys.stderr)
        return 1

    if foreground:
        print(f"Starting Personal AI Guardian in foreground at http://127.0.0.1:{port} (Ctrl+C to stop)...")
        return subprocess.call(
            [str(py), "-m", "guardian", "--config", str(resolved_cfg), "--port", str(port)],
            cwd=ROOT,
        )

    existing_health = health_info(port)
    if existing_health:
        running_root = existing_health.get("root")
        if running_root and Path(running_root).resolve() != ROOT.resolve():
            print(f"Replacing older Guardian running from {running_root}...")
            stop_service(cfg=resolved_cfg, port=port)
            existing_health = health_info(port)

    if existing_health:
        print(f"Guardian is already running at http://127.0.0.1:{port}")
    else:
        started_via_service = False
        if port == DEFAULT_PORT and resolved_cfg == ROOT / "config/guardian.local.toml":
            if has_systemd_service():
                res = subprocess.run(["systemctl", "--user", "start", "agent-guardian.service"])
                started_via_service = res.returncode == 0
            elif has_launchd_service():
                domain = f"gui/{os.getuid()}"
                res = subprocess.run(
                    ["launchctl", "kickstart", "-k", f"{domain}/local.agent-guardian"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                started_via_service = res.returncode == 0

        if not started_via_service:
            state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            lf = log_file(state_dir)
            with lf.open("ab") as log_stream:
                proc = subprocess.Popen(
                    [str(py), "-m", "guardian", "--config", str(resolved_cfg), "--port", str(port)],
                    cwd=ROOT,
                    stdin=subprocess.DEVNULL,
                    stdout=log_stream,
                    stderr=log_stream,
                    start_new_session=True,
                )
            pid_file(state_dir).write_text(f"{proc.pid}\n", encoding="utf-8")

        if not wait_for_health(port, seconds=8.0):
            print("Guardian did not become healthy within 8 seconds.", file=sys.stderr)
            lf = log_file(state_dir)
            if lf.exists():
                tail = lf.read_text(encoding="utf-8", errors="replace").splitlines()[-15:]
                if tail:
                    print("Recent log output:", file=sys.stderr)
                    print("\n".join(tail), file=sys.stderr)
            return 1
        print(f"Guardian started and is healthy at http://127.0.0.1:{port}")

    token = read_token(state_dir)
    if token:
        copied = copy_to_clipboard(token)
        if copied:
            print("Dashboard login token copied to your clipboard — just paste it on the login screen.")
        if show_token:
            print(f"Dashboard login token: {token}")
        elif not copied:
            print("To show your dashboard login token, run:")
            print("  bash guardian.sh token")

    if open_browser:
        if open_dashboard(port, state_dir=state_dir):
            print(f"Opened unlocked dashboard at http://127.0.0.1:{port} in your browser.")
        else:
            print(f"Open this URL in your browser: http://127.0.0.1:{port}")
    return 0


def stop_service(*, cfg: Path | None = None, port: int = DEFAULT_PORT) -> int:
    resolved_cfg = cfg or config_path()
    state_dir = state_dir_for(resolved_cfg)
    stopped_any = False

    if port == DEFAULT_PORT:
        if has_systemd_service():
            res = subprocess.run(["systemctl", "--user", "stop", "agent-guardian.service"], capture_output=True)
            if res.returncode == 0:
                stopped_any = True
        elif has_launchd_service():
            domain = f"gui/{os.getuid()}"
            res = subprocess.run(
                ["launchctl", "bootout", f"{domain}/local.agent-guardian"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if res.returncode == 0:
                stopped_any = True

    pf = pid_file(state_dir)
    if pf.exists():
        try:
            pid = int(pf.read_text(encoding="utf-8").strip())
        except ValueError:
            pid = -1
        if process_is_guardian(pid):
            try:
                os.kill(pid, signal.SIGTERM)
                deadline = time.time() + 5.0
                while time.time() < deadline and process_is_guardian(pid):
                    time.sleep(0.15)
                stopped_any = True
            except OSError:
                pass
        pf.unlink(missing_ok=True)

    # Also stop a Guardian instance started from another folder/checkout if /health reports its PID.
    info = health_info(port)
    if info and isinstance(info.get("pid"), int) and process_is_guardian(info["pid"]):
        try:
            os.kill(info["pid"], signal.SIGTERM)
            deadline = time.time() + 5.0
            while time.time() < deadline and is_healthy(port, timeout=0.5):
                time.sleep(0.15)
            stopped_any = True
        except OSError:
            pass

    if is_healthy(port):
        print(
            f"Note: a Guardian process is still listening on port {port} (started outside guardian.sh).",
            file=sys.stderr,
        )
        return 1
    if stopped_any:
        print("Guardian stopped.")
    else:
        print("Guardian is not running.")
    return 0


def print_status(*, cfg: Path | None = None, port: int = DEFAULT_PORT) -> int:
    resolved_cfg = cfg or config_path()
    healthy = is_healthy(port)
    print("Personal AI Guardian Status")
    print("---------------------------")
    print(f"Service:    {'RUNNING' if healthy else 'STOPPED'} (http://127.0.0.1:{port})")
    print(f"Config:     {resolved_cfg} ({'found' if resolved_cfg.exists() else 'not created yet'})")
    if not resolved_cfg.exists():
        print("\nRun `bash install.sh` or one of the scripts in `setup/` to get started.")
        return 0
    data = load_config_data(resolved_cfg)
    state_dir = state_dir_for(resolved_cfg)
    print(f"State dir:  {state_dir}")
    print("\nProtected projects:")
    for name, info in data.get("projects", {}).items():
        print(f"  - {name}: {info.get('root')}")
    print("\nConfigured agents:")
    for name, info in data.get("clients", {}).items():
        tok = state_dir / "tokens" / name
        tok_state = "token ready" if tok.exists() else "token not generated yet"
        print(f"  - {name}: projects={info.get('projects', [])} ({tok_state})")
    print("\nHelpful commands:")
    print("  bash start.sh                    Start Guardian & open dashboard")
    print("  bash stop.sh                     Stop Guardian")
    print("  bash guardian.sh token           Show / copy dashboard login token")
    print("  bash guardian.sh logs            View recent service logs")
    return 0


def show_logs(*, cfg: Path | None = None, lines: int = 50) -> int:
    resolved_cfg = cfg or config_path()
    state_dir = state_dir_for(resolved_cfg)
    lf = log_file(state_dir)
    if lf.exists():
        text = lf.read_text(encoding="utf-8", errors="replace").splitlines()
        print("\n".join(text[-lines:]) if text else "(log file is empty)")
        return 0
    if has_systemd_service() and shutil.which("journalctl"):
        return subprocess.call(["journalctl", "--user", "-u", "agent-guardian", "-n", str(lines), "--no-pager"])
    mac_log = state_dir / "service-error.log"
    if mac_log.exists():
        text = mac_log.read_text(encoding="utf-8", errors="replace").splitlines()
        print("\n".join(text[-lines:]) if text else "(log file is empty)")
        return 0
    print("No log file found yet. Start Guardian with `bash start.sh`.")
    return 0


def interactive_menu(cfg: Path | None = None, port: int = DEFAULT_PORT) -> int:
    while True:
        running = "RUNNING" if is_healthy(port) else "STOPPED"
        print(f"\n=== Personal AI Guardian ({running} on http://127.0.0.1:{port}) ===")
        print("  1) Start Guardian & open dashboard")
        print("  2) Check status")
        print("  3) Stop Guardian")
        print("  4) Restart Guardian")
        print("  5) Show / copy dashboard login token")
        print("  6) Set up an agent (Claude Code, Codex, OpenCode, Hermes, OpenClaw, DeepSeek Harness)")
        print("  7) Run 24-hour trajectory safety analysis (Ollama Cloud)")
        print("  8) View recent logs")
        print("  0) Exit")
        try:
            choice = input("\nChoose an option [0-8]: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if choice == "0":
            return 0
        if choice == "1":
            start_service(cfg=cfg, port=port)
        elif choice == "2":
            print_status(cfg=cfg, port=port)
        elif choice == "3":
            stop_service(cfg=cfg, port=port)
        elif choice == "4":
            stop_service(cfg=cfg, port=port)
            start_service(cfg=cfg, port=port)
        elif choice == "5":
            state_dir = state_dir_for(cfg or config_path())
            tok = read_token(state_dir)
            if not tok:
                print("Dashboard token not found yet. Run `bash install.sh` or `bash start.sh` first.")
            else:
                copied = copy_to_clipboard(tok)
                print(f"Dashboard token: {tok}")
                if copied:
                    print("(Copied to clipboard.)")
        elif choice == "6":
            print("\nWhich agent would you like to connect?")
            agents = [
                ("1", "claude-code", "Claude Code"),
                ("2", "codex", "Codex CLI"),
                ("3", "opencode", "OpenCode"),
                ("4", "hermes", "Hermes"),
                ("5", "openclaw", "OpenClaw"),
                ("6", "deepseek-harness", "DeepSeek Harness (DSH)"),
            ]
            for num, _, label in agents:
                print(f"  {num}) {label}")
            pick = input("Agent number (or Enter to cancel): ").strip()
            selected = next((slug for num, slug, _ in agents if num == pick), None)
            if selected:
                subprocess.call([sys.executable, str(ROOT / "scripts/setup_agent.py"), selected])
        elif choice == "7":
            subprocess.call([str(guardian_python()), "-m", "guardian.trajectory_analysis", "--period", "24h"])
        elif choice == "8":
            show_logs(cfg=cfg)
        else:
            print("Please enter a number from 0 to 8.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=None, help="Path to Guardian TOML config")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Local port (default: {DEFAULT_PORT})")
    sub = parser.add_subparsers(dest="command")

    p_start = sub.add_parser("start", help="Start Guardian and open the dashboard")
    p_start.add_argument("--project", default=None, help="Optional workspace folder (defaults to ~/guardian-workspace if unconfigured)")
    p_start.add_argument("--no-browser", action="store_true", help="Do not launch a web browser")
    p_start.add_argument("--show-token", action="store_true", help="Print the dashboard login token")
    p_start.add_argument("--foreground", action="store_true", help="Run in the foreground terminal")

    sub.add_parser("stop", help="Stop Guardian")
    p_restart = sub.add_parser("restart", help="Restart Guardian")
    p_restart.add_argument("--no-browser", action="store_true", help="Do not launch a web browser")
    sub.add_parser("status", help="Show Guardian status, projects, and agents")
    sub.add_parser("token", help="Display and copy the dashboard login token")
    sub.add_parser("open", help="Open the Guardian dashboard in your browser")
    p_logs = sub.add_parser("logs", help="Show recent Guardian logs")
    p_logs.add_argument("--lines", type=int, default=50)
    sub.add_parser("menu", help="Open the interactive menu")

    args = parser.parse_args(argv)
    cfg = config_path(args.config) if args.config else None

    if args.command in {None, "menu"}:
        return interactive_menu(cfg=cfg, port=args.port)
    if args.command == "start":
        return start_service(
            cfg=cfg,
            port=args.port,
            open_browser=not args.no_browser,
            show_token=args.show_token,
            foreground=args.foreground,
            project=args.project,
        )
    if args.command == "stop":
        return stop_service(cfg=cfg, port=args.port)
    if args.command == "restart":
        stop_service(cfg=cfg, port=args.port)
        return start_service(cfg=cfg, port=args.port, open_browser=not args.no_browser)
    if args.command == "status":
        return print_status(cfg=cfg, port=args.port)
    if args.command == "token":
        tok = read_token(state_dir_for(cfg or config_path()))
        if not tok:
            print("Dashboard token not found yet. Run `bash start.sh` or `bash install.sh` first.", file=sys.stderr)
            return 1
        copied = copy_to_clipboard(tok)
        print(tok)
        if copied:
            print("(Copied to clipboard.)", file=sys.stderr)
        return 0
    if args.command == "open":
        state_dir = state_dir_for(cfg or config_path())
        if not open_dashboard(args.port, state_dir=state_dir):
            print(f"Open http://127.0.0.1:{args.port} in your browser.")
        return 0
    if args.command == "logs":
        return show_logs(cfg=cfg, lines=args.lines)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
