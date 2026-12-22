# Personal AI Guardian App

A local, zero-dependency desktop security console and policy guardrail for AI coding agents (Claude Code, Codex CLI, OpenCode, Hermes, OpenClaw, and DeepSeek Harness).

## Key Features

- **Live Wait-for-Approval + Desktop Notifications**: Installed hooks pause up to 90 seconds while Guardian sends a native OS alert and shows the action preview in the desktop app and web console. Click **Approve & Resume** to continue seamlessly—no manual retry needed.
- **One-Click Console Unlock**: Launching the web console via the desktop app or `bash start.sh` uses a 60-second single-use unlock ticket (`HttpOnly; SameSite=Strict` session cookie) instead of pasting a token.
- **Fixed-Location Desktop App**: `bash install-app.sh` installs Guardian into `~/.local/share/agent-guardian-app` (Linux app menu) or `~/Applications/Personal AI Guardian.app` (macOS) so moving or deleting your Downloads folder never breaks agent hooks.
- **Live UI Controls (No TOML Editing)**: Switch between **Normal**, **Read-Only**, and **Pause All** modes, **+ Protect Folder** (with automatic Claude Code / Codex / OpenCode hook installation), and manage **Trusted HTTPS Domains** directly in the console with instant hot-reload.
- **Trajectory Safety Analysis**: Analyze redacted 24-hour agent trajectories with Ollama Cloud (`glm-5.3-flash` default) from the **Trajectory Analysis** tab or CLI (`python3 -m guardian.trajectory_analysis`).

## Quick Start (Linux & macOS, Python 3.9+ — works with system Python)

### Option A — Install as a Desktop App (Recommended)

```bash
cd agent_guardrail_personal_app
bash install-app.sh --launch
```

- On first launch, pick your first project folder using the native folder picker.
- Use **+ Protect Folder** in the desktop app or web console (`http://127.0.0.1:8765`) to add folders and install hooks with your mouse.

### Option B — Per-Agent Guided Setup Scripts

| Agent | Command |
|---|---|
| **Claude Code** | `bash setup/setup-claude.sh` |
| **Codex CLI** | `bash setup/setup-codex.sh` |
| **OpenCode** | `bash setup/setup-opencode.sh` |
| **Hermes** | `bash setup/setup-hermes.sh` |
| **OpenClaw** | `bash setup/setup-openclaw.sh` |
| **DeepSeek Harness (DSH)** | `bash setup/setup-deepseek-harness.sh` |

## Everyday Controls

| Action | Command |
|---|---|
| Launch desktop companion window | `bash launch-app.sh` |
| Start Guardian & open unlocked web console | `bash start.sh` |
| Stop Guardian | `bash stop.sh` |
| Open interactive menu | `bash guardian.sh` |
| Check service status, folders, and agents | `bash guardian.sh status` |
| Show / copy dashboard login token | `bash guardian.sh token` |
| View recent logs | `bash guardian.sh logs` |

## Optional: Ollama Cloud Trajectory Analysis

1. Copy `.envexample` to `.env` and set `OLLAMA_API_KEY`:
   ```bash
   cp .envexample .env
   ```
2. Open the **Trajectory Analysis** tab in the console (`http://127.0.0.1:8765`) or run:
   ```bash
   .venv/bin/python -m guardian.trajectory_analysis --period 24h
   ```

## Folder Layout

| Path | Purpose |
|---|---|
| `guardian/` | Policy engine, local HTTP API, SQLite store, dark web console, desktop app, notifications, trajectory analysis |
| `adapters/` | Thin fail-closed adapters for Claude Code, Codex, OpenCode, Hermes, OpenClaw, and DeepSeek Harness ([details](adapters/README.md)) |
| `clients/` | Shared JavaScript Guardian client |
| `setup/` | Per-agent guided setup scripts |
| `scripts/` | App installer, service manager, and per-agent setup helpers |
| `config/guardian.toml` | Example default configuration (`guardian.local.toml` is generated locally and ignored by Git) |
| `POLICY.md` / `guardian/API.md` | Default policy table and HTTP API contract |

## Verification

```bash
python3 -m unittest discover -s tests -v
python3 -m unittest adapters/codex/test_guard_hook.py adapters/claude-code/test_guard_hook.py -v
node adapters/opencode/test/guard-client.test.js
node clients/guardian-client.test.js
```
