#!/usr/bin/env python3
"""Zero-dependency desktop companion app for Personal AI Guardian.

Features for everyday users:
- Automatically starts Guardian and runs first-time folder setup via a native folder picker.
- Shows live status, 24-hour KPIs, and an instant Normal / Read-Only / Pause All mode bar.
- Surfaces pending approvals inline with one-click Approve (resuming waiting hooks) or Reject.
- Opens the full web console with a single-use unlock ticket (no token copy-pasting).
- Lets users add new protected folders + install agent hooks with their mouse.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PORT = 8765
_LOOPBACK_OPENER = build_opener(ProxyHandler({}))


def _load_script(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def api_request(port: int, token: str, path: str, body: dict | None = None, timeout: float = 5.0) -> dict:
    headers = {"Authorization": f"Bearer {token}"}
    data = None
    method = "GET"
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
        method = "POST"
    req = Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
    try:
        with _LOOPBACK_OPENER.open(req, timeout=timeout) as resp:
            return json.load(resp)
    except HTTPError as exc:
        detail = ""
        try:
            payload = json.loads(exc.read().decode("utf-8", errors="replace"))
            if isinstance(payload, dict):
                detail = str(payload.get("error") or payload.get("reason") or "")
        except Exception:
            pass
        if detail:
            raise RuntimeError(f"HTTP {exc.code}: {detail}") from exc
        raise


def format_action_summary(approval: dict) -> tuple[str, str]:
    body = approval.get("body") or {}
    req = body.get("request") or {}
    action = req.get("action") or {}
    args = action.get("arguments") or {}
    tool = action.get("native_tool_name") or action.get("kind") or "tool"
    target = (
        args.get("command")
        or args.get("cmd")
        or (args.get("path") if isinstance(args.get("path"), str) else ", ".join(args.get("path") or []))
        or args.get("url")
        or ""
    )
    headline = f"{approval.get('client', 'agent')} · {tool}"
    if target:
        headline += f" — {str(target).splitlines()[0][:80]}"
    prefix_lines: list[str] = []
    review_ctx = body.get("review_context") or {}
    if isinstance(review_ctx, dict) and review_ctx.get("tags"):
        cat_label = str(review_ctx.get("category_label") or "Boundary Check").upper()
        tag_str = ", ".join(str(t.get("label") or "") for t in review_ctx.get("tags", []) if t.get("label"))
        summary = str(review_ctx.get("summary") or "")
        icon = "🚨" if review_ctx.get("category") == "suspicious" else "🛡"
        prefix_lines.append(f"{icon} {cat_label}: [{tag_str}]")
        if summary:
            prefix_lines.append(f"   {summary}")
    taint = body.get("taint") or {}
    if taint.get("warnings"):
        prefix_lines.append("⚠ PROMPT-INJECTION / TAINT: " + " | ".join(str(w) for w in taint["warnings"][:2]))
    static_info = body.get("static_analysis") or {}
    if static_info.get("badges"):
        prefix_lines.append("⚠ CAPABILITY SIGNALS: [" + ", ".join(str(b) for b in static_info["badges"][:4]) + "]")
    raw_preview = args.get("command") or args.get("content") or args.get("patch") or args.get("url") or body.get("reason", "")
    warnings_list = body.get("warnings") or []
    if warnings_list:
        prefix_lines.append("⚠ SAFETY NOTICE: " + " | ".join(str(w) for w in warnings_list[:2]))
    preview = ("\n".join(prefix_lines) + "\n\n" + str(raw_preview)) if prefix_lines else str(raw_preview)
    return headline, preview[:800]


def _autostart_entry_path() -> Path:
    if sys.platform == "darwin":
        return Path.home() / "Library/LaunchAgents/local.agent-guardian.plist"
    return Path.home() / ".config/autostart/personal-ai-guardian.desktop"


def toggle_start_at_login(enable: bool, *, cfg: Path | None = None) -> bool:
    """Enable or disable background Guardian start at user login (Linux & macOS)."""
    entry = _autostart_entry_path()
    if not enable:
        if sys.platform == "darwin" and entry.exists():
            import subprocess
            subprocess.run(
                ["launchctl", "bootout", f"gui/{os.getuid()}/local.agent-guardian"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        if entry.exists():
            entry.unlink()
        return False
    if sys.platform == "linux":
        inst = _load_script("guardian_desktop_inst_auto", "scripts/install_desktop_app.py")
        inst.install_linux_desktop_entries(ROOT, autostart=True)
        return True
    if sys.platform == "darwin":
        manage = _load_script("guardian_manage_auto", "scripts/manage.py")
        inst = _load_script("guardian_inst_auto", "scripts/install.py")
        target_cfg = cfg or (ROOT / "config/guardian.local.toml")
        if target_cfg.exists():
            inst.install_background(manage.guardian_python(), target_cfg)
        return entry.exists()
    return entry.exists()


def apply_setup_choices(
    *,
    cfg: Path,
    folder: str,
    hooks: list[str],
    preset: str = "everyday",
    trusted_domains: list[str] | None = None,
    start_at_login: bool = False,
    disable_codex_web_search: bool | None = None,
    codex_config: Path | None = None,
    port: int = DEFAULT_PORT,
) -> dict:
    """Apply Desktop Setup Wizard selections: folder, hooks, preset, trusted domains, and service."""
    from .config_editor import add_project, set_codex_web_search_disabled, update_trusted_destinations
    from .health_check import repair_project_hooks
    from .presets import PROTECTION_PRESETS

    manage = _load_script("guardian_manage_setup", "scripts/manage.py")
    setup_agent = _load_script("guardian_setup_wizard", "scripts/setup_agent.py")

    raw_folder = str(folder or "").strip()
    if raw_folder:
        target_dir = Path(raw_folder).expanduser()
        target_dir.mkdir(parents=True, exist_ok=True)
        resolved = setup_agent.installer.project_path(str(target_dir))
    else:
        resolved = setup_agent.installer.default_workspace_path()

    selected_preset = preset if preset in PROTECTION_PRESETS else "everyday"
    clean_hosts = [str(h).strip() for h in (trusted_domains or []) if str(h).strip()]
    clean_hooks = list(hooks or [])

    if cfg.exists() and manage.is_healthy(port):
        state_dir = manage.state_dir_for(cfg)
        token = manage.read_token(state_dir) or ""
        if token:
            res_proj = api_request(
                port,
                token,
                "/v1/config/projects",
                {"root": str(resolved), "install_hooks": clean_hooks},
            )
            project_id = res_proj["project_id"]
            hook_results = res_proj.get("hooks") or {}
            for host in clean_hosts:
                api_request(port, token, "/v1/config/trusted-destinations", {"profile": "default", "add": host})
            api_request(port, token, "/v1/preset", {"preset": selected_preset})
            codex_ws_status = None
            if disable_codex_web_search is not None:
                if codex_config is not None:
                    codex_ws_status = set_codex_web_search_disabled(disable_codex_web_search, config_path=codex_config)
                else:
                    codex_ws_status = api_request(
                        port, token, "/v1/config/codex-web-search", {"disabled": bool(disable_codex_web_search)}
                    )
            if start_at_login:
                try:
                    toggle_start_at_login(True, cfg=cfg)
                except Exception:
                    pass
            return {
                "project_id": project_id,
                "root": str(resolved),
                "hooks": hook_results,
                "preset": selected_preset,
                "state_dir": str(state_dir),
                "codex_web_search": codex_ws_status,
            }

    if not cfg.exists():
        setup_agent.ensure_project_and_client(cfg, [resolved], "claude-code")
        project_id = "project_1"
    else:
        project_id, resolved, _ = add_project(cfg, str(resolved))

    for host in clean_hosts:
        update_trusted_destinations(cfg, profile="default", add=host)

    _, state_dir = setup_agent.ensure_runtime(cfg)
    hook_results = (
        repair_project_hooks(resolved, clean_hooks, state_dir, config_path=cfg, project_id=project_id)
        if clean_hooks
        else {}
    )

    codex_ws_status = None
    if disable_codex_web_search is not None:
        codex_ws_status = set_codex_web_search_disabled(disable_codex_web_search, config_path=codex_config)

    if start_at_login:
        try:
            toggle_start_at_login(True, cfg=cfg)
        except Exception:
            pass

    if not manage.is_healthy(port):
        manage.start_service(cfg=cfg, port=port, open_browser=False)

    token = manage.read_token(state_dir) or ""
    if token and manage.is_healthy(port):
        try:
            api_request(port, token, "/v1/preset", {"preset": selected_preset})
        except Exception:
            pass

    return {
        "project_id": project_id,
        "root": str(resolved),
        "hooks": hook_results,
        "preset": selected_preset,
        "state_dir": str(state_dir),
        "codex_web_search": codex_ws_status,
    }


def run_desktop_app(port: int = DEFAULT_PORT, config_override: str | None = None) -> int:
    manage = _load_script("guardian_manage_app", "scripts/manage.py")
    setup_agent = _load_script("guardian_setup_app", "scripts/setup_agent.py")
    cfg = manage.config_path(config_override) if config_override else (ROOT / "config/guardian.local.toml")

    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox
    except Exception:
        print("Desktop GUI (tkinter) is not available in this environment; launching Guardian in browser mode.")
        return manage.start_service(cfg=cfg, port=port, open_browser=True)

    try:
        root = tk.Tk()
    except Exception:
        print("No graphical display detected; starting Guardian in background mode.")
        return manage.start_service(cfg=cfg, port=port, open_browser=False)

    BG = "#f8fafc"
    CARD = "#ffffff"
    INPUT = "#f1f5f9"
    BORDER = "#cbd5e1"
    TEXT = "#0f172a"
    MUTED = "#475569"
    CYAN = "#0369a1"
    TEAL = "#0f766e"
    AMBER = "#b45309"
    ROSE = "#be123c"
    BTN_BG = "#e2e8f0"
    BTN_HOVER = "#cbd5e1"
    BTN_ACTIVE = "#dbeafe"
    IS_MAC = sys.platform == "darwin"
    PRIMARY_FG = TEXT if IS_MAC else "#ffffff"

    root.title("Personal AI Guardian")
    root.configure(bg=BG)
    root.geometry("620x680")
    root.minsize(540, 560)

    def open_setup_wizard(*, first_run: bool = False) -> bool:
        """Guided setup dialog: choose folder, hooks, protection preset, trusted domains & options."""
        from .health_check import detect_installed_agents

        detected = detect_installed_agents(use_cache=False)
        default_ws = str(setup_agent.installer.default_workspace_path())
        completed = {"ok": False, "open_browser": False}

        win = tk.Toplevel(root)
        win.title("Personal AI Guardian — Setup Wizard" if first_run else "Protect Folder & Options")
        win.configure(bg=BG)
        win.geometry("640x680")
        win.minsize(540, 480)
        win.resizable(True, True)

        # Pin footer action bar FIRST at bottom so Save / Start button is never clipped on small screens.
        footer_sep = tk.Frame(win, bg=BORDER, height=1)
        btn_row = tk.Frame(win, bg=CARD, padx=18, pady=12)
        btn_row.pack(side="bottom", fill="x")
        footer_sep.pack(side="bottom", fill="x")

        # Scrollable body above the pinned footer.
        body_container = tk.Frame(win, bg=BG)
        body_container.pack(side="top", fill="both", expand=True)
        canvas = tk.Canvas(body_container, bg=BG, highlightthickness=0)
        scrollbar = tk.Scrollbar(body_container, orient="vertical", command=canvas.yview)
        content = tk.Frame(canvas, bg=BG)
        content_id = canvas.create_window((0, 0), window=content, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        def _sync_scroll(_event=None):
            canvas.configure(scrollregion=canvas.bbox("all"))

        def _sync_width(event):
            canvas.itemconfigure(content_id, width=event.width)

        def _on_mousewheel(event):
            delta = -1 * int(event.delta / 120) if abs(event.delta) >= 120 else (-1 if event.delta > 0 else 1)
            canvas.yview_scroll(delta, "units")

        content.bind("<Configure>", _sync_scroll)
        canvas.bind("<Configure>", _sync_width)
        canvas.bind("<MouseWheel>", _on_mousewheel)

        tk.Label(content, text="GUIDED WORKSPACE & GUARDRAIL SETUP", bg=BG, fg=CYAN, font=("Sans", 9, "bold")).pack(anchor="w", padx=18, pady=(14, 2))
        tk.Label(
            content,
            text="Configure your protected folder, agent hooks, and safety preset. Click Save below to apply.",
            bg=BG,
            fg=MUTED,
            font=("Sans", 10),
        ).pack(anchor="w", padx=18, pady=(0, 10))

        # 1. Workspace Folder
        f_box = tk.Frame(content, bg=CARD, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=10)
        f_box.pack(fill="x", padx=18, pady=(0, 10))
        tk.Label(f_box, text="1. Work Folder to Protect (default workspace ready)", bg=CARD, fg=TEXT, font=("Sans", 10, "bold")).pack(anchor="w")
        folder_var = tk.StringVar(value=default_ws)
        f_row = tk.Frame(f_box, bg=CARD)
        f_row.pack(fill="x", pady=(6, 0))
        tk.Entry(
            f_row,
            textvariable=folder_var,
            bg=INPUT,
            fg=TEXT,
            insertbackground=TEXT,
            highlightbackground=BORDER,
            highlightthickness=1,
            relief="flat",
            font=("Monospace", 10),
        ).pack(side="left", fill="x", expand=True, ipady=5, padx=(0, 8))

        def browse_folder():
            picked = filedialog.askdirectory(
                parent=win,
                title="Choose a project folder to protect",
                initialdir=folder_var.get() if Path(folder_var.get()).exists() else str(Path.home()),
                mustexist=True,
            )
            if picked:
                folder_var.set(str(picked))

        tk.Button(
            f_row,
            text="Browse…",
            command=browse_folder,
            bg=BTN_BG,
            fg=TEXT,
            activebackground=BTN_HOVER,
            activeforeground=TEXT,
            relief="flat",
            padx=12,
            pady=5,
            font=("Sans", 9, "bold"),
            cursor="hand2",
        ).pack(side="right")

        # 2. Agent Hooks
        h_box = tk.Frame(content, bg=CARD, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=10)
        h_box.pack(fill="x", padx=18, pady=(0, 10))
        tk.Label(h_box, text="2. Agent Hooks to Install in This Folder", bg=CARD, fg=TEXT, font=("Sans", 10, "bold")).pack(anchor="w", pady=(0, 4))
        hook_vars: dict[str, tk.BooleanVar] = {}
        any_detected = any(detected.get(s, {}).get("installed") for s in ("codex", "claude-code", "opencode", "deepseek-harness"))
        for slug, label, note in (
            ("codex", "Codex CLI", "writes .codex/hooks.json (run /hooks once in Codex)"),
            ("claude-code", "Claude Code", "writes .claude/settings.json"),
            ("opencode", "OpenCode", "adds plugin to opencode.json"),
            ("deepseek-harness", "DeepSeek Harness (DSH)", "writes .dsh-guardian.env + grants client"),
        ):
            is_found = bool(detected.get(slug, {}).get("installed"))
            default_checked = is_found if any_detected else (slug in {"codex", "claude-code"})
            v = tk.BooleanVar(value=default_checked)
            hook_vars[slug] = v
            tag = " [detected]" if is_found else ""
            tk.Checkbutton(
                h_box,
                text=f"{label}{tag} — {note}",
                variable=v,
                bg=CARD,
                fg=TEXT,
                selectcolor="#ffffff",
                activebackground=CARD,
                activeforeground=TEXT,
                font=("Sans", 9),
                wraplength=560,
                justify="left",
            ).pack(anchor="w", pady=2)

        if not first_run:
            opt_row = tk.Frame(h_box, bg=CARD)
            opt_row.pack(fill="x", pady=(6, 0))
            tk.Label(opt_row, text="Optional (install later if needed):", bg=CARD, fg=MUTED, font=("Sans", 8, "bold")).pack(side="left", padx=(0, 8))
            for slug, label in (("openclaw", "OpenClaw"), ("hermes", "Hermes")):
                ov = tk.BooleanVar(value=False)
                hook_vars[slug] = ov
                tk.Checkbutton(
                    opt_row,
                    text=label,
                    variable=ov,
                    bg=CARD,
                    fg=MUTED,
                    selectcolor="#ffffff",
                    activebackground=CARD,
                    activeforeground=TEXT,
                    font=("Sans", 8),
                ).pack(side="left", padx=(0, 8))

        # 3. Protection Preset
        p_box = tk.Frame(content, bg=CARD, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=10)
        p_box.pack(fill="x", padx=18, pady=(0, 10))
        tk.Label(p_box, text="3. Protection Preset", bg=CARD, fg=TEXT, font=("Sans", 10, "bold")).pack(anchor="w", pady=(0, 4))
        preset_var = tk.StringVar(value="everyday")
        for key, desc in (
            ("everyday", "Everyday Dev (Recommended — default) — auto-allows edits, safe tools & AST-clean Python; still stops on risk"),
            ("balanced", "Balanced — allows safe reads & doc tools; asks before edits & Python scripts"),
            ("strict", "Strict — maximum review for edits, scripts, mkdir & external downloads"),
        ):
            tk.Radiobutton(
                p_box,
                text=desc,
                variable=preset_var,
                value=key,
                bg=CARD,
                fg=TEXT,
                selectcolor="#ffffff",
                activebackground=CARD,
                activeforeground=TEXT,
                font=("Sans", 9),
                wraplength=560,
                justify="left",
            ).pack(anchor="w", pady=2)

        # 4. Extra Options
        o_box = tk.Frame(content, bg=CARD, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=10)
        o_box.pack(fill="x", padx=18, pady=(0, 14))
        tk.Label(o_box, text="4. Additional Options", bg=CARD, fg=TEXT, font=("Sans", 10, "bold")).pack(anchor="w")
        tk.Label(
            o_box,
            text="Trusted HTTPS domains for GET-only downloads (comma-separated, e.g. arxiv.org, docs.python.org):",
            bg=CARD,
            fg=MUTED,
            font=("Sans", 9),
            wraplength=560,
            justify="left",
        ).pack(anchor="w", pady=(4, 4))
        domains_var = tk.StringVar(value="arxiv.org" if first_run else "")
        tk.Entry(
            o_box,
            textvariable=domains_var,
            bg=INPUT,
            fg=TEXT,
            insertbackground=TEXT,
            highlightbackground=BORDER,
            highlightthickness=1,
            relief="flat",
            font=("Monospace", 10),
        ).pack(fill="x", ipady=5, pady=(0, 8))

        from .config_editor import get_codex_web_search_status

        disable_web_search_var = tk.BooleanVar(value=bool(get_codex_web_search_status().get("disabled")))
        tk.Checkbutton(
            o_box,
            text="Disable Codex hosted web_search (blocks unhooked web.run; use MCP search)",
            variable=disable_web_search_var,
            bg=CARD,
            fg=AMBER,
            selectcolor="#ffffff",
            activebackground=CARD,
            activeforeground=AMBER,
            font=("Sans", 9, "bold"),
            wraplength=560,
            justify="left",
        ).pack(anchor="w", pady=2)

        login_var = tk.BooleanVar(value=_autostart_entry_path().exists())
        tk.Checkbutton(
            o_box,
            text="Start Guardian automatically at login",
            variable=login_var,
            bg=CARD,
            fg=TEXT,
            selectcolor="#ffffff",
            activebackground=CARD,
            activeforeground=TEXT,
            font=("Sans", 9),
        ).pack(anchor="w", pady=2)
        open_web_var = tk.BooleanVar(value=first_run)
        tk.Checkbutton(
            o_box,
            text="Open full Web Console in browser after saving",
            variable=open_web_var,
            bg=CARD,
            fg=TEXT,
            selectcolor="#ffffff",
            activebackground=CARD,
            activeforeground=TEXT,
            font=("Sans", 9),
        ).pack(anchor="w", pady=2)

        def on_submit():
            selected_hooks = [slug for slug, var in hook_vars.items() if var.get()]
            domains = [d.strip() for d in domains_var.get().split(",") if d.strip()]
            try:
                res = apply_setup_choices(
                    cfg=cfg,
                    folder=folder_var.get(),
                    hooks=selected_hooks,
                    preset=preset_var.get(),
                    trusted_domains=domains,
                    start_at_login=login_var.get(),
                    disable_codex_web_search=disable_web_search_var.get(),
                    port=port,
                )
            except Exception as exc:
                messagebox.showerror("Setup Error", str(exc), parent=win)
                return
            completed["ok"] = True
            completed["open_browser"] = bool(open_web_var.get())
            hook_summary = "\n".join(f"• {k}: {v}" for k, v in (res.get("hooks") or {}).items()) or "• No hooks selected"
            messagebox.showinfo(
                "Guardian Ready",
                f"Protected folder: {res['root']}\nPreset: {res['preset']}\n\nHooks:\n{hook_summary}",
                parent=win,
            )
            win.destroy()

        def on_cancel():
            win.destroy()

        tk.Button(
            btn_row,
            text="Save & Start Protecting" if first_run else "Save & Protect Folder",
            command=on_submit,
            bg="#0284c7",
            fg=PRIMARY_FG,
            activebackground="#0369a1",
            activeforeground=PRIMARY_FG,
            relief="flat",
            padx=18,
            pady=8,
            font=("Sans", 10, "bold"),
            cursor="hand2",
        ).pack(side="left")

        tk.Button(
            btn_row,
            text="Cancel",
            command=on_cancel,
            bg=BTN_BG,
            fg=TEXT,
            activebackground=BTN_HOVER,
            activeforeground=TEXT,
            relief="flat",
            padx=14,
            pady=8,
            font=("Sans", 9),
            cursor="hand2",
        ).pack(side="right")

        win.protocol("WM_DELETE_WINDOW", on_cancel)
        win.grab_set()
        root.wait_window(win)
        if completed["ok"] and completed["open_browser"]:
            manage.open_dashboard(port, state_dir=manage.state_dir_for(cfg))
        return completed["ok"]

    # First-run guided setup dialog (pre-filled with ~/guardian-workspace, hooks, preset & options).
    if not cfg.exists():
        root.withdraw()
        ok = open_setup_wizard(first_run=True)
        if not ok or not cfg.exists():
            root.destroy()
            return 0
        root.deiconify()

    state_dir = manage.state_dir_for(cfg)
    if not manage.is_healthy(port):
        manage.start_service(cfg=cfg, port=port, open_browser=False)

    current_approval_id: list[str | None] = [None]
    current_scoped_opt: list[dict | None] = [None]
    last_notified_id: list[str | None] = [None]

    def get_token() -> str:
        return manage.read_token(state_dir) or ""

    # Header
    header = tk.Frame(root, bg=CARD, highlightbackground=BORDER, highlightthickness=1, padx=16, pady=12)
    header.pack(fill="x", padx=14, pady=(14, 10))
    title_col = tk.Frame(header, bg=CARD)
    title_col.pack(side="left", fill="x", expand=True)
    tk.Label(title_col, text="LOCAL AGENT SECURITY CONSOLE", bg=CARD, fg=CYAN, font=("Sans", 8, "bold")).pack(anchor="w")
    tk.Label(title_col, text="Personal AI Guardian", bg=CARD, fg=TEXT, font=("Sans", 15, "bold")).pack(anchor="w")
    status_var = tk.StringVar(value="Connecting…")
    status_lbl = tk.Label(header, textvariable=status_var, bg=INPUT, fg=TEAL, font=("Monospace", 9, "bold"), padx=10, pady=5)
    status_lbl.pack(side="right")

    # Mode switcher bar
    mode_frame = tk.Frame(root, bg=BG)
    mode_frame.pack(fill="x", padx=14, pady=(0, 6))
    tk.Label(mode_frame, text="Mode:", bg=BG, fg=MUTED, font=("Sans", 9, "bold")).pack(side="left", padx=(0, 6))
    mode_buttons: dict[str, tk.Button] = {}

    def set_mode(new_mode: str, duration: int | None = None):
        try:
            body: dict = {"mode": new_mode}
            if duration:
                body["duration_seconds"] = duration
            api_request(port, get_token(), "/v1/mode", body)
            refresh_once()
        except Exception as exc:
            messagebox.showerror("Guardian", f"Could not change mode: {exc}")

    for mode_key, label, active_fg, dur in (
        ("normal", "Normal", TEAL, None),
        ("read_only", "Read-Only", AMBER, None),
        ("paused_10m", "Pause 10m", AMBER, 600),
        ("paused", "Pause All", ROSE, None),
    ):
        real_mode = "paused" if mode_key == "paused_10m" else mode_key
        btn = tk.Button(
            mode_frame,
            text=label,
            command=lambda m=real_mode, d=dur: set_mode(m, d),
            bg=CARD,
            fg=active_fg,
            activebackground=BTN_ACTIVE,
            activeforeground=TEXT,
            relief="flat",
            padx=10,
            pady=4,
            font=("Sans", 9, "bold"),
            cursor="hand2",
        )
        btn.pack(side="left", padx=3)
        mode_buttons[mode_key] = btn

    # Protection Preset switcher bar
    preset_frame = tk.Frame(root, bg=BG)
    preset_frame.pack(fill="x", padx=14, pady=(0, 8))
    tk.Label(preset_frame, text="Preset:", bg=BG, fg=MUTED, font=("Sans", 9, "bold")).pack(side="left", padx=(0, 6))
    preset_buttons: dict[str, tk.Button] = {}

    def set_preset(new_preset: str):
        try:
            res = api_request(port, get_token(), "/v1/preset", {"preset": new_preset})
            if new_preset == "everyday":
                warn = (res.get("meta") or {}).get("warning") or ""
                if warn:
                    messagebox.showinfo("Everyday Dev Preset Active", warn)
            refresh_once()
        except Exception as exc:
            messagebox.showerror("Guardian", f"Could not change preset: {exc}")

    for preset_key, label, fg_color in (
        ("everyday", "Everyday Dev", AMBER),
        ("balanced", "Balanced", CYAN),
        ("strict", "Strict", TEXT),
    ):
        btn = tk.Button(
            preset_frame,
            text=label,
            command=lambda p=preset_key: set_preset(p),
            bg=CARD,
            fg=fg_color,
            activebackground=BTN_ACTIVE,
            activeforeground=TEXT,
            relief="flat",
            padx=10,
            pady=4,
            font=("Sans", 9, "bold"),
            cursor="hand2",
        )
        btn.pack(side="left", padx=3)
        preset_buttons[preset_key] = btn

    grants_var = tk.StringVar(value="")
    grants_bar = tk.Frame(root, bg="#fef3c7", highlightbackground="#f59e0b", highlightthickness=1, padx=10, pady=6)
    tk.Label(grants_bar, textvariable=grants_var, bg="#fef3c7", fg="#92400e", font=("Sans", 9, "bold")).pack(side="left", fill="x", expand=True)
    tk.Button(
        grants_bar,
        text="Revoke All",
        command=lambda: (api_request(port, get_token(), "/v1/grants/revoke-all", {}), refresh_once()),
        bg="#dc2626",
        fg=PRIMARY_FG,
        relief="flat",
        padx=8,
        pady=2,
        font=("Sans", 8, "bold"),
        cursor="hand2",
    ).pack(side="right")

    # KPI strip
    kpi_frame = tk.Frame(root, bg=BG)
    kpi_frame.pack(fill="x", padx=14, pady=(0, 10))
    kpi_vars: dict[str, tk.StringVar] = {}
    for idx, (key, title, color) in enumerate(
        (
            ("events", "EVENTS (24H)", CYAN),
            ("pending", "PENDING", AMBER),
            ("blocked", "BLOCKED (24H)", ROSE),
            ("allowed", "ALLOWED (24H)", TEAL),
        )
    ):
        kpi_frame.columnconfigure(idx, weight=1)
        box = tk.Frame(kpi_frame, bg=CARD, highlightbackground=BORDER, highlightthickness=1, padx=10, pady=8)
        box.grid(row=0, column=idx, sticky="nsew", padx=(0 if idx == 0 else 4, 0))
        tk.Label(box, text=title, bg=CARD, fg=MUTED, font=("Sans", 8, "bold")).pack(anchor="w")
        var = tk.StringVar(value="0")
        kpi_vars[key] = var
        tk.Label(box, textvariable=var, bg=CARD, fg=color, font=("Monospace", 16, "bold")).pack(anchor="w")

    # Live Pending Approval Panel
    approval_box = tk.Frame(root, bg=CARD, highlightbackground=AMBER, highlightthickness=1, padx=14, pady=12)
    approval_box.pack(fill="both", expand=True, padx=14, pady=(0, 10))
    approval_head_var = tk.StringVar(value="All Clear — No Pending Approvals")
    approval_head = tk.Label(approval_box, textvariable=approval_head_var, bg=CARD, fg=TEAL, font=("Sans", 11, "bold"), anchor="w")
    approval_head.pack(fill="x")
    approval_sub_var = tk.StringVar(value="When an agent requests a sensitive action, it will appear here for one-click approval.")
    tk.Label(approval_box, textvariable=approval_sub_var, bg=CARD, fg=MUTED, font=("Sans", 9), wraplength=500, justify="left", anchor="w").pack(fill="x", pady=(4, 8))

    preview_text = tk.Text(
        approval_box,
        height=9,
        bg=INPUT,
        fg=TEXT,
        insertbackground=TEXT,
        relief="flat",
        font=("Monospace", 9),
        wrap="word",
        state="disabled",
    )
    preview_text.pack(fill="both", expand=True, pady=(0, 10))

    action_row = tk.Frame(approval_box, bg=CARD)
    action_row.pack(fill="x")

    def resolve_current(choice: str, scope: str = "once"):
        ap_id = current_approval_id[0]
        if not ap_id:
            return
        try:
            api_request(port, get_token(), f"/v1/approvals/{ap_id}/resolve", {"choice": choice, "scope": scope})
            refresh_once()
        except Exception as exc:
            messagebox.showerror("Approval Error", str(exc))

    approve_btn = tk.Button(
        action_row,
        text="Approve Once",
        command=lambda: resolve_current("approved", "once"),
        bg="#0f766e",
        fg=PRIMARY_FG,
        activebackground="#115e59",
        activeforeground=PRIMARY_FG,
        relief="flat",
        padx=12,
        pady=7,
        font=("Sans", 9, "bold"),
        state="disabled",
        cursor="hand2",
    )
    approve_btn.pack(side="left", padx=(0, 6))

    scoped_btn_var = tk.StringVar(value="Allow Scoped")

    def resolve_scoped():
        opt = current_scoped_opt[0]
        if not opt:
            return
        resolve_current("approved", opt["scope"])

    scoped_btn = tk.Button(
        action_row,
        textvariable=scoped_btn_var,
        command=resolve_scoped,
        bg="#0284c7",
        fg=PRIMARY_FG,
        activebackground="#0369a1",
        activeforeground=PRIMARY_FG,
        relief="flat",
        padx=10,
        pady=7,
        font=("Sans", 9, "bold"),
        state="disabled",
        cursor="hand2",
    )
    scoped_btn.pack(side="left", padx=(0, 6))

    reject_btn = tk.Button(
        action_row,
        text="Reject",
        command=lambda: resolve_current("rejected"),
        bg="#be123c",
        fg=PRIMARY_FG,
        activebackground="#9f1239",
        activeforeground=PRIMARY_FG,
        relief="flat",
        padx=12,
        pady=7,
        font=("Sans", 9, "bold"),
        state="disabled",
        cursor="hand2",
    )
    reject_btn.pack(side="left")

    # Quick Actions Bar
    controls = tk.Frame(root, bg=CARD, highlightbackground=BORDER, highlightthickness=1, padx=14, pady=12)
    controls.pack(fill="x", padx=14, pady=(0, 14))

    def open_unlocked_console():
        if not manage.is_healthy(port):
            rc = manage.start_service(cfg=cfg, port=port, open_browser=False)
            if rc != 0 or not manage.is_healthy(port):
                lf = manage.log_file(state_dir)
                tail = ""
                if lf.exists():
                    tail = "\n".join(lf.read_text(encoding="utf-8", errors="replace").splitlines()[-8:])
                messagebox.showerror(
                    "Guardian Service Not Running",
                    f"Could not start Guardian on http://127.0.0.1:{port}.\n\n"
                    + (f"Recent log:\n{tail}" if tail else "Run `bash guardian.sh logs` to inspect startup errors."),
                )
                return
        manage.open_dashboard(port, state_dir=state_dir)

    def add_folder_dialog():
        if open_setup_wizard(first_run=False):
            refresh_once()

    def toggle_service():
        if manage.is_healthy(port):
            manage.stop_service(cfg=cfg, port=port)
        else:
            manage.start_service(cfg=cfg, port=port, open_browser=False)
        refresh_once()

    tk.Button(
        controls,
        text="Open Web Console (Unlocked)",
        command=open_unlocked_console,
        bg="#0284c7",
        fg=PRIMARY_FG,
        activebackground="#0369a1",
        activeforeground=PRIMARY_FG,
        relief="flat",
        padx=12,
        pady=7,
        font=("Sans", 9, "bold"),
        cursor="hand2",
    ).pack(side="left", padx=(0, 8))

    def open_trusted_domains_dialog():
        from .presets import SUGGESTED_TRUSTED_DOMAINS

        win = tk.Toplevel(root)
        win.title("Trusted HTTPS Domains")
        win.geometry("500x410")
        win.configure(bg=BG)
        win.transient(root)

        tk.Label(win, text="Trusted HTTPS Domains (GET-only downloads)", bg=BG, fg=TEXT, font=("Sans", 11, "bold")).pack(
            anchor="w", padx=16, pady=(14, 4)
        )
        tk.Label(
            win,
            text="GET-only curl/wget/fetch downloads from these domains (and subdomains) run automatically in Balanced and Everyday Dev presets. Unknown domains and uploads still require review.",
            bg=BG,
            fg=MUTED,
            font=("Sans", 8),
            wraplength=468,
            justify="left",
        ).pack(anchor="w", padx=16, pady=(0, 10))

        add_row = tk.Frame(win, bg=BG)
        add_row.pack(fill="x", padx=16, pady=(0, 8))
        new_domain_var = tk.StringVar(value="")
        entry = tk.Entry(
            add_row,
            textvariable=new_domain_var,
            bg=INPUT,
            fg=TEXT,
            insertbackground=TEXT,
            relief="flat",
            font=("Monospace", 9),
        )
        entry.pack(side="left", fill="x", expand=True, ipady=5, padx=(0, 8))

        listbox = tk.Listbox(
            win,
            bg=INPUT,
            fg=TEXT,
            selectbackground="#0284c7",
            selectforeground="#ffffff",
            relief="flat",
            font=("Monospace", 10),
            height=7,
        )

        def reload_domains():
            listbox.delete(0, "end")
            try:
                snap = api_request(port, get_token(), "/v1/status", timeout=2.0)
                domains = ((snap.get("policies") or {}).get("default") or {}).get("trusted_destinations") or []
            except Exception as exc:
                messagebox.showerror("Trusted Domains", str(exc), parent=win)
                return
            for host in domains:
                listbox.insert("end", host)

        def add_domains_text(raw_text: str):
            hosts = [part.strip() for part in raw_text.split(",") if part.strip()]
            if not hosts:
                return
            try:
                for host in hosts:
                    api_request(port, get_token(), "/v1/config/trusted-destinations", {"profile": "default", "add": host})
                new_domain_var.set("")
                reload_domains()
                refresh_once()
            except Exception as exc:
                messagebox.showerror("Invalid Domain", str(exc), parent=win)

        def remove_selected():
            sel = listbox.curselection()
            if not sel:
                return
            host = listbox.get(sel[0])
            try:
                api_request(port, get_token(), "/v1/config/trusted-destinations", {"profile": "default", "remove": host})
                reload_domains()
                refresh_once()
            except Exception as exc:
                messagebox.showerror("Trusted Domains", str(exc), parent=win)

        entry.bind("<Return>", lambda _e: add_domains_text(new_domain_var.get()))
        tk.Button(
            add_row,
            text="+ Add Domain",
            command=lambda: add_domains_text(new_domain_var.get()),
            bg="#0284c7",
            fg=PRIMARY_FG,
            activebackground="#0369a1",
            activeforeground=PRIMARY_FG,
            relief="flat",
            padx=10,
            pady=5,
            font=("Sans", 9, "bold"),
            cursor="hand2",
        ).pack(side="right")

        sug_row = tk.Frame(win, bg=BG)
        sug_row.pack(fill="x", padx=16, pady=(0, 8))
        tk.Label(sug_row, text="Quick add:", bg=BG, fg=MUTED, font=("Sans", 8)).pack(side="left", padx=(0, 6))
        for dom in SUGGESTED_TRUSTED_DOMAINS:
            tk.Button(
                sug_row,
                text=f"+ {dom}",
                command=lambda d=dom: add_domains_text(d),
                bg=BTN_BG,
                fg=CYAN,
                activebackground=BTN_ACTIVE,
                activeforeground=TEXT,
                relief="flat",
                padx=6,
                pady=2,
                font=("Monospace", 8),
                cursor="hand2",
            ).pack(side="left", padx=2)

        listbox.pack(fill="both", expand=True, padx=16, pady=(0, 10))

        footer = tk.Frame(win, bg=BG)
        footer.pack(fill="x", padx=16, pady=(0, 14))
        tk.Button(
            footer,
            text="Remove Selected",
            command=remove_selected,
            bg="#be123c",
            fg=PRIMARY_FG,
            activebackground="#9f1239",
            activeforeground=PRIMARY_FG,
            relief="flat",
            padx=10,
            pady=5,
            font=("Sans", 9, "bold"),
            cursor="hand2",
        ).pack(side="left")
        tk.Button(
            footer,
            text="Done",
            command=win.destroy,
            bg=BTN_BG,
            fg=TEXT,
            activebackground=BTN_HOVER,
            activeforeground=TEXT,
            relief="flat",
            padx=14,
            pady=5,
            font=("Sans", 9),
            cursor="hand2",
        ).pack(side="right")

        reload_domains()
        win.grab_set()

    tk.Button(
        controls,
        text="+ Protect Folder",
        command=add_folder_dialog,
        bg=BTN_BG,
        fg=TEXT,
        activebackground=BTN_HOVER,
        activeforeground=TEXT,
        relief="flat",
        padx=12,
        pady=7,
        font=("Sans", 9, "bold"),
        cursor="hand2",
    ).pack(side="left", padx=(0, 8))

    tk.Button(
        controls,
        text="Trusted Domains",
        command=open_trusted_domains_dialog,
        bg=BTN_BG,
        fg=CYAN,
        activebackground=BTN_HOVER,
        activeforeground=TEXT,
        relief="flat",
        padx=12,
        pady=7,
        font=("Sans", 9, "bold"),
        cursor="hand2",
    ).pack(side="left", padx=(0, 8))

    from .config_editor import get_codex_web_search_status

    options_bar = tk.Frame(root, bg=BG)
    options_bar.pack(fill="x", padx=14, pady=(0, 8))

    codex_ws_var = tk.BooleanVar(value=bool(get_codex_web_search_status().get("disabled")))

    def on_codex_web_search_toggle():
        desired = bool(codex_ws_var.get())
        try:
            res = api_request(port, get_token(), "/v1/config/codex-web-search", {"disabled": desired})
            codex_ws_var.set(bool(res.get("disabled")))
            state_lbl = 'disabled (web_search = "disabled")' if res.get("disabled") else "enabled (Codex default)"
            messagebox.showinfo(
                "Codex Web Search Updated",
                f"Codex hosted web_search is now {state_lbl} in:\n{res.get('path')}\n\nRestart Codex for this change to take effect.",
            )
            refresh_once()
        except Exception as exc:
            codex_ws_var.set(not desired)
            messagebox.showerror("Codex Config Error", str(exc))

    tk.Checkbutton(
        options_bar,
        text="Disable Codex hosted web_search (block unhooked web.run)",
        variable=codex_ws_var,
        command=on_codex_web_search_toggle,
        bg=BG,
        fg=AMBER,
        selectcolor="#ffffff",
        activebackground=BG,
        activeforeground=AMBER,
        font=("Sans", 9, "bold"),
    ).pack(side="left")

    autostart_var = tk.BooleanVar(value=_autostart_entry_path().exists())

    def on_autostart_toggle():
        try:
            enabled = toggle_start_at_login(autostart_var.get(), cfg=cfg)
            autostart_var.set(enabled)
        except Exception as exc:
            messagebox.showerror("Autostart", str(exc))

    tk.Checkbutton(
        options_bar,
        text="Start at login",
        variable=autostart_var,
        command=on_autostart_toggle,
        bg=BG,
        fg=MUTED,
        selectcolor="#ffffff",
        activebackground=BG,
        activeforeground=TEXT,
        font=("Sans", 9),
    ).pack(side="right")

    service_btn_var = tk.StringVar(value="Stop Service")
    tk.Button(
        controls,
        textvariable=service_btn_var,
        command=toggle_service,
        bg=BTN_BG,
        fg=MUTED,
        activebackground=BTN_HOVER,
        activeforeground=TEXT,
        relief="flat",
        padx=12,
        pady=7,
        font=("Sans", 9),
        cursor="hand2",
    ).pack(side="right")

    def set_preview(text: str):
        preview_text.configure(state="normal")
        preview_text.delete("1.0", "end")
        preview_text.insert("1.0", text)
        preview_text.configure(state="disabled")

    def refresh_once():
        token = get_token()
        try:
            snap = api_request(port, token, "/v1/status", timeout=2.0)
        except (URLError, HTTPError, OSError, ValueError):
            status_var.set("● Offline")
            status_lbl.configure(fg=ROSE)
            service_btn_var.set("Start Service")
            approve_btn.configure(state="disabled")
            reject_btn.configure(state="disabled")
            current_approval_id[0] = None
            return

        service_btn_var.set("Stop Service")
        mode = snap.get("mode", "normal")
        mode_until = snap.get("mode_until")
        preset = snap.get("preset", "everyday")
        mode_labels = {"normal": ("● Online · Normal", TEAL), "read_only": ("● Read-Only", AMBER), "paused": ("● PAUSED", ROSE)}
        lbl, color = mode_labels.get(mode, ("● Online", TEAL))
        if mode == "paused" and mode_until:
            rem_p = max(0, int(mode_until - time.time()))
            lbl = f"● PAUSED ({rem_p // 60}m {rem_p % 60:02d}s)"
        status_var.set(lbl)
        status_lbl.configure(fg=color)
        for key, btn in mode_buttons.items():
            is_active = (key == "paused_10m" and mode == "paused" and bool(mode_until)) or (
                key == "paused" and mode == "paused" and not mode_until
            ) or (key == mode and mode != "paused")
            btn.configure(bg=BTN_ACTIVE if is_active else CARD)
        for key, btn in preset_buttons.items():
            btn.configure(bg=BTN_ACTIVE if key == preset else CARD)
        ws_info = ((snap.get("health") or {}).get("codex_web_search") or {})
        if "disabled" in ws_info:
            codex_ws_var.set(bool(ws_info["disabled"]))

        active_grants = snap.get("scoped_grants") or []
        if active_grants:
            summary_g = ", ".join(f"{g['label']} ({max(0, int(g['expires'] - time.time())) // 60}m)" for g in active_grants[:2])
            grants_var.set(f"Active grant: {summary_g}")
            if not grants_bar.winfo_ismapped():
                grants_bar.pack(fill="x", padx=14, pady=(0, 8), before=kpi_frame)
        elif grants_bar.winfo_ismapped():
            grants_bar.pack_forget()

        stats = snap.get("stats") or {}
        d24 = stats.get("decisions_24h") or {}
        pending = [a for a in (snap.get("approvals") or []) if a.get("status") == "pending"]
        kpi_vars["events"].set(str(stats.get("events_24h", 0)))
        kpi_vars["pending"].set(str(len(pending)))
        kpi_vars["blocked"].set(str(d24.get("block", 0)))
        kpi_vars["allowed"].set(str(d24.get("allow", 0)))

        if pending:
            first = pending[0]
            current_approval_id[0] = first["id"]
            rem = max(0, int(first["expires"] - time.time()))
            headline, preview = format_action_summary(first)
            opts = [o for o in ((first.get("body") or {}).get("eligible_scopes") or []) if o.get("scope") != "once"]
            current_scoped_opt[0] = opts[0] if opts else None
            if opts:
                scoped_btn_var.set(opts[0]["label"])
                scoped_btn.configure(state="normal")
            else:
                scoped_btn_var.set("Single-Use Only")
                scoped_btn.configure(state="disabled")
            root.title(f"Personal AI Guardian — [{len(pending)} APPROVAL WAITING]")
            approval_box.configure(highlightbackground=AMBER)
            approval_head.configure(fg=AMBER)
            approval_head_var.set(f"Approval Needed ({len(pending)} pending · {rem}s left)")
            approval_sub_var.set(headline)
            set_preview(preview)
            approve_btn.configure(state="normal")
            reject_btn.configure(state="normal")
            if last_notified_id[0] != first["id"]:
                last_notified_id[0] = first["id"]
                try:
                    root.bell()
                    root.deiconify()
                    root.lift()
                except Exception:
                    pass
        else:
            current_approval_id[0] = None
            current_scoped_opt[0] = None
            scoped_btn_var.set("Allow Scoped")
            scoped_btn.configure(state="disabled")
            root.title("Personal AI Guardian — [PAUSED]" if mode == "paused" else "Personal AI Guardian")
            approval_box.configure(highlightbackground=BORDER)
            approval_head.configure(fg=TEAL)
            approval_head_var.set("All Clear — No Pending Approvals")
            approval_sub_var.set("When an agent requests a sensitive action, it will appear here for one-click approval.")
            set_preview("Guardian is monitoring connected agents in the background.")
            approve_btn.configure(state="disabled")
            reject_btn.configure(state="disabled")

    def poll():
        refresh_once()
        root.after(2000, poll)

    poll()
    root.mainloop()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--config", default=None)
    args = parser.parse_args(argv)
    return run_desktop_app(port=args.port, config_override=args.config)


if __name__ == "__main__":
    raise SystemExit(main())
