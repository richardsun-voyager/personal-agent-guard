#!/usr/bin/env python3
"""Zero-dependency dark desktop companion app for Personal AI Guardian.

Features for everyday users:
- Automatically starts Guardian and runs first-time folder setup via a native folder picker.
- Shows live status, 24-hour KPIs, and an instant Normal / Read-Only / Pause All mode bar.
- Surfaces pending approvals inline with one-click Approve (resuming waiting hooks) or Reject.
- Opens the full dark web console with a single-use unlock ticket (no token copy-pasting).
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
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PORT = 8765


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
    with urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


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
    taint = body.get("taint") or {}
    if taint.get("warnings"):
        prefix_lines.append("⚠ PROMPT-INJECTION / TAINT: " + " | ".join(str(w) for w in taint["warnings"][:2]))
    static_info = body.get("static_analysis") or {}
    if static_info.get("badges"):
        prefix_lines.append("⚠ CAPABILITY SIGNALS: [" + ", ".join(str(b) for b in static_info["badges"][:4]) + "]")
    raw_preview = args.get("command") or args.get("content") or args.get("patch") or args.get("url") or body.get("reason", "")
    preview = ("\n".join(prefix_lines) + "\n\n" + str(raw_preview)) if prefix_lines else str(raw_preview)
    return headline, preview[:800]


def run_desktop_app(port: int = DEFAULT_PORT, config_override: str | None = None) -> int:
    manage = _load_script("guardian_manage_app", "scripts/manage.py")
    setup_agent = _load_script("guardian_setup_app", "scripts/setup_agent.py")
    cfg = manage.config_path(config_override) if config_override else (ROOT / "config/guardian.local.toml")

    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox
    except Exception:
        print("Desktop GUI (tkinter) is not available in this environment; launching Guardian in browser mode.")
        if cfg.exists():
            return manage.start_service(cfg=cfg, port=port, open_browser=True)
        print("Run `bash setup/setup-claude.sh` (or another script in setup/) to choose your first project folder.")
        return 1

    try:
        root = tk.Tk()
    except Exception:
        print("No graphical display detected; starting Guardian in background mode.")
        if cfg.exists():
            return manage.start_service(cfg=cfg, port=port, open_browser=False)
        return 1

    BG = "#070b14"
    CARD = "#111a2e"
    INPUT = "#0a101e"
    BORDER = "#24324a"
    TEXT = "#e2e8f0"
    MUTED = "#94a3b8"
    CYAN = "#38bdf8"
    TEAL = "#2dd4bf"
    AMBER = "#fbbf24"
    ROSE = "#fb7185"

    root.title("Personal AI Guardian")
    root.configure(bg=BG)
    root.geometry("560x640")
    root.minsize(500, 540)

    # First-run setup via native folder picker if guardian.local.toml does not exist yet.
    if not cfg.exists():
        root.withdraw()
        picked = filedialog.askdirectory(
            title="Personal AI Guardian — Choose your first project folder to protect",
            mustexist=True,
        )
        if not picked:
            messagebox.showinfo(
                "Setup Cancelled",
                "No folder was selected. Launch Personal AI Guardian again whenever you're ready to protect a folder.",
            )
            root.destroy()
            return 0
        try:
            proj = setup_agent.installer.project_path(picked)
            setup_agent.ensure_project_and_client(cfg, [proj], "claude-code")
            setup_agent.ensure_runtime(cfg)
        except Exception as exc:
            messagebox.showerror("Setup Error", str(exc))
            root.destroy()
            return 1
        root.deiconify()

    state_dir = manage.state_dir_for(cfg)
    if not manage.is_healthy(port):
        manage.start_service(cfg=cfg, port=port, open_browser=False)

    current_approval_id: list[str | None] = [None]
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
    mode_frame.pack(fill="x", padx=14, pady=(0, 10))
    tk.Label(mode_frame, text="Protection Mode:", bg=BG, fg=MUTED, font=("Sans", 9, "bold")).pack(side="left", padx=(0, 8))
    mode_buttons: dict[str, tk.Button] = {}

    def set_mode(new_mode: str):
        try:
            api_request(port, get_token(), "/v1/mode", {"mode": new_mode})
            refresh_once()
        except Exception as exc:
            messagebox.showerror("Guardian", f"Could not change mode: {exc}")

    for mode_key, label, active_fg in (
        ("normal", "Normal", TEAL),
        ("read_only", "Read-Only", AMBER),
        ("paused", "Pause All", ROSE),
    ):
        btn = tk.Button(
            mode_frame,
            text=label,
            command=lambda m=mode_key: set_mode(m),
            bg=CARD,
            fg=active_fg,
            activebackground="#1a2742",
            activeforeground=TEXT,
            relief="flat",
            padx=12,
            pady=5,
            font=("Sans", 9, "bold"),
            cursor="hand2",
        )
        btn.pack(side="left", padx=4)
        mode_buttons[mode_key] = btn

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

    def resolve_current(choice: str):
        ap_id = current_approval_id[0]
        if not ap_id:
            return
        try:
            api_request(port, get_token(), f"/v1/approvals/{ap_id}/resolve", {"choice": choice})
            refresh_once()
        except Exception as exc:
            messagebox.showerror("Approval Error", str(exc))

    approve_btn = tk.Button(
        action_row,
        text="Approve & Resume",
        command=lambda: resolve_current("approved"),
        bg="#0f766e",
        fg=TEXT,
        activebackground="#115e59",
        activeforeground=TEXT,
        relief="flat",
        padx=14,
        pady=7,
        font=("Sans", 10, "bold"),
        state="disabled",
        cursor="hand2",
    )
    approve_btn.pack(side="left", padx=(0, 8))

    reject_btn = tk.Button(
        action_row,
        text="Reject",
        command=lambda: resolve_current("rejected"),
        bg="#9f1239",
        fg=TEXT,
        activebackground="#881337",
        activeforeground=TEXT,
        relief="flat",
        padx=14,
        pady=7,
        font=("Sans", 10, "bold"),
        state="disabled",
        cursor="hand2",
    )
    reject_btn.pack(side="left")

    # Quick Actions Bar
    controls = tk.Frame(root, bg=CARD, highlightbackground=BORDER, highlightthickness=1, padx=14, pady=12)
    controls.pack(fill="x", padx=14, pady=(0, 14))

    def open_unlocked_console():
        if not manage.is_healthy(port):
            manage.start_service(cfg=cfg, port=port, open_browser=False)
        manage.open_dashboard(port, state_dir=state_dir)

    def add_folder_dialog():
        folder = filedialog.askdirectory(title="Select a project folder to protect", mustexist=True)
        if not folder:
            return
        win = tk.Toplevel(root)
        win.title("Connect Agents to Folder")
        win.configure(bg=BG)
        win.geometry("420x230")
        tk.Label(win, text="Folder to protect:", bg=BG, fg=MUTED, font=("Sans", 9, "bold")).pack(anchor="w", padx=16, pady=(14, 2))
        tk.Label(win, text=folder, bg=BG, fg=CYAN, font=("Monospace", 9), wraplength=380, justify="left").pack(anchor="w", padx=16)
        tk.Label(win, text="Auto-install hooks into this folder:", bg=BG, fg=TEXT, font=("Sans", 9, "bold")).pack(anchor="w", padx=16, pady=(12, 4))
        vars_map = {}
        for slug, label in (("claude-code", "Claude Code"), ("codex", "Codex CLI"), ("opencode", "OpenCode")):
            v = tk.BooleanVar(value=True)
            vars_map[slug] = v
            tk.Checkbutton(
                win,
                text=label,
                variable=v,
                bg=BG,
                fg=TEXT,
                selectcolor=INPUT,
                activebackground=BG,
                activeforeground=TEXT,
            ).pack(anchor="w", padx=20)

        def submit():
            hooks = [slug for slug, v in vars_map.items() if v.get()]
            try:
                res = api_request(port, get_token(), "/v1/config/projects", {"root": folder, "install_hooks": hooks})
                win.destroy()
                hook_info = ", ".join(f"{k}: {v}" for k, v in (res.get("hooks") or {}).items()) or "none"
                messagebox.showinfo("Folder Protected", f"Added '{res['project_id']}'.\nHooks: {hook_info}")
                refresh_once()
            except Exception as exc:
                messagebox.showerror("Error", str(exc))

        tk.Button(
            win,
            text="Protect Folder",
            command=submit,
            bg="#0284c7",
            fg=TEXT,
            relief="flat",
            padx=14,
            pady=6,
            font=("Sans", 10, "bold"),
        ).pack(pady=12)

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
        fg=TEXT,
        activebackground="#0369a1",
        activeforeground=TEXT,
        relief="flat",
        padx=12,
        pady=7,
        font=("Sans", 9, "bold"),
        cursor="hand2",
    ).pack(side="left", padx=(0, 8))

    tk.Button(
        controls,
        text="+ Protect Folder",
        command=add_folder_dialog,
        bg="#1e293b",
        fg=TEXT,
        activebackground="#334155",
        activeforeground=TEXT,
        relief="flat",
        padx=12,
        pady=7,
        font=("Sans", 9, "bold"),
        cursor="hand2",
    ).pack(side="left", padx=(0, 8))

    service_btn_var = tk.StringVar(value="Stop Service")
    tk.Button(
        controls,
        textvariable=service_btn_var,
        command=toggle_service,
        bg=INPUT,
        fg=MUTED,
        activebackground="#1e293b",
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
        mode_labels = {"normal": ("● Online · Normal", TEAL), "read_only": ("● Read-Only", AMBER), "paused": ("● PAUSED", ROSE)}
        lbl, color = mode_labels.get(mode, ("● Online", TEAL))
        status_var.set(lbl)
        status_lbl.configure(fg=color)
        for key, btn in mode_buttons.items():
            btn.configure(bg="#1d2f4d" if key == mode else CARD)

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
                except Exception:
                    pass
        else:
            current_approval_id[0] = None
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
