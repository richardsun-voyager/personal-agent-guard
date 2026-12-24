# Personal AI Guardian App

A local, zero-dependency desktop security console and policy guardrail for AI coding agents (Claude Code, Codex CLI, OpenCode, Hermes, OpenClaw, and DeepSeek Harness).

## Key Features

- **Warning-Backed Smart Scoped Approvals & Protection Presets**: Choose **Everyday Dev**, **Balanced**, or **Strict** in the UI, or grant temporary scoped approvals (*Allow project edits (15 min)* / *Allow command (30 min)*) with upfront warnings and one-click revoke. Sensitive and suspicious actions (credentials, network writes, high/critical AST code signals, or prompt-injection/Lethal Trifecta taint) always break out of auto-allow and demand explicit review.
- **Protection Health Check & One-Click Recovery**: Auto-detects installed agents on first launch, verifies hook files/paths and observed `PreToolUse` coverage per folder with one-click **Install / Repair Hooks**, **Test Protection**, and **Unprotect & Clean Hooks**, and logs out-of-folder blocks with a **+ Protect Folder** recovery button.
- **Deterministic Prompt-Injection & Session Taint Defense (Zero LLM)**: Tracks session taint (`untrusted_input`, `sensitive_data`, `injection_suspected`) in SQLite to stop "Lethal Trifecta" exfiltration chains, blocks high-entropy/oversized outbound URL exfiltration, scans tool outputs ephemerally in memory during `PostToolUse` without storing raw outputs, and auto-pauses runaway/hijacked sessions via a rapid-block circuit breaker (resettable in the console).
- **Layer-1 Static & AST Capability Analysis (Zero LLM)**: Uses Python's stdlib `ast` plus JS/TS, shell, and supply-chain analyzers to inspect code edits (`write_file`, `edit`, `apply_patch`) and workspace scripts (`python3`, `node`, `bash`) before execution, surfacing plain-English capability badges and colorized diffs directly on approval cards.
- **Live Wait-for-Approval + Desktop Notifications**: Installed hooks pause up to 90 seconds while Guardian sends a native OS alert and raises the desktop companion app. Click **Approve Once** or an eligible scoped grant to resume seamlessly.
- **One-Click Console Unlock & Timed Pause**: Launching the web console via the desktop app or `bash start.sh` uses a 60-second single-use unlock ticket (`HttpOnly; SameSite=Strict` session cookie). Includes **Normal**, **Read-Only**, **Pause 10m** (auto-resume), and **Pause All** modes, plus a **Start at login** toggle.
- **Fixed-Location Desktop App**: `bash install-app.sh` installs Guardian into `~/.local/share/agent-guardian-app` (Linux app menu) or `~/Applications/Personal AI Guardian.app` (macOS) so moving or deleting your Downloads folder never breaks agent hooks.
- **Offline Local Safety Digest, Local Ollama & Ollama Cloud**: Run an instant zero-API-key **Local Instant Digest** right out of the box, connect to private on-device **Local Ollama** (`127.0.0.1:11434`), or run **Ollama Cloud** (`glm-5.3-flash`) trajectory analysis from the console or CLI.

## Quick Start (2 Steps — Linux & macOS, Python 3.9+, Offline)

No `pip install` or external packages required—Guardian runs on the Python standard library.

### Step 1 — Install the environment

```bash
cd personal-agent-guard   # or agent_guardrail_personal_app
bash install.sh --yes
```

- Sets up Guardian's local Python environment and private credentials (`~/.local/state/agent-guardian/tokens/`).
- Automatically creates a default protected workspace at **`~/guardian-workspace`** if you don't specify a folder.
- Want to point to a specific project right away? Pass `--project`:
  ```bash
  bash install.sh --yes --project "/path/to/your/project"
  ```

### Step 2 — Start the service (choose Desktop GUI or Web Console)

**Option A — Guided Desktop Interface (pick folder, hooks, preset & options visually):**
```bash
bash launch-app.sh
```
- Opens the **Setup Wizard** (pre-filled with `~/guardian-workspace` or **Browse…** for any repo), lets you pick which hooks to install (**Codex CLI**, **Claude Code**, **OpenCode**), choose your **Protection Preset** (**Everyday Dev**, **Balanced**, **Strict**), add **Trusted HTTPS Domains**, and toggle **Start at login**—then starts Guardian and opens the live approval window.

**Option B — Terminal / Web Console only:**
```bash
bash start.sh
```
- Starts Guardian locally at **`http://127.0.0.1:8765`** (automatically creating `~/guardian-workspace` if unconfigured) and opens the unlocked web console in your browser.

### Step 3 — Connect your AI agent to a project folder

1. Open the **Agents & Policies** tab in the web console (`http://127.0.0.1:8765`).
2. Under **Protected Folders**, enter your project path (e.g. `~/projects/my-app`), check the agents you use (**Codex**, **Claude Code**, **OpenCode**), and click **+ Protect Folder**.
3. Restart your agent inside that project folder:
   - **Codex CLI:** run `/hooks` once inside Codex to trust Guardian's hooks, then ask Codex to run `pwd`.
   - **Claude Code / OpenCode:** restart in the folder and ask it to list files.
4. Confirm the tool call appears in the **Overview & Feed** tab (and check the **Protection Health Check** panel).

<details>
<summary>Alternative: Per-agent CLI setup scripts & Optional Desktop Window</summary>

#### Per-Agent CLI Setup Scripts

| Agent | Command |
|---|---|
| **Claude Code** | `bash setup/setup-claude.sh` |
| **Codex CLI** | `bash setup/setup-codex.sh` |
| **OpenCode** | `bash setup/setup-opencode.sh` |
| **Hermes** | `bash setup/setup-hermes.sh` |
| **OpenClaw** | `bash setup/setup-openclaw.sh` |
| **DeepSeek Harness (DSH)** | `bash setup/setup-deepseek-harness.sh` |

#### Optional: Native Desktop Window / OS App Launcher

If you also want a compact desktop companion window (or a macOS `~/Applications` / Linux app-menu shortcut):

```bash
bash launch-app.sh          # open the companion window from this folder
bash install-app.sh         # copy Guardian into ~/Applications (macOS) or ~/.local/share (Linux)
```

</details>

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

## Safety Dimension Coverage

| Safety Dimension | Coverage Today | Summary |
| --- | --- | --- |
| **Filesystem / Workspace Confinement** | **Strong** | Hard-blocks `cwd`, file arguments, shell operands, redirections, and symlinks escaping the granted project folder. |
| **Destructive & Privileged Commands** | **Strong** | Hard-blocks `rm`, `sudo`, `chmod`, `chown`, `dd`, `mkfs`, `docker`, `ssh`, `scp`, `rsync`, `git clean`, and `find -delete`, including across pipes, wrappers, and absolute paths. |
| **Human-in-the-Loop Governance** | **Strong** | Live wait-for-approval with exact single-use argument binding, non-redacted action previews, capability badges, taint warnings, desktop notifications, and instant Normal / Read-Only / Pause All modes. |
| **Secret / Credential Protection** | **Good** | Flags `.env`, `.ssh`, key/cert files, and 32 KiB credential-pattern matches for approval on local reads, hard-blocks them on outbound network calls, flags hardcoded secrets in newly written code, and detects leaked secrets ephemerally on `PostToolUse`. |
| **Outbound Network & SSRF (Tool-Level)** | **Good** | Enforces HTTPS domain allowlists, blocks known webhook/exfil sinks and loopback/private/obfuscated IPs, blocks covert high-entropy URL exfiltration in tainted sessions, and requires approval for writes (`POST`/`PUT`/`DELETE`) or untrusted hosts *(does not stop DNS rebinding, 30x redirects, or sockets inside approved scripts)*. |
| **Prompt Injection & Multi-Step Chains** | **Good (Deterministic)** | Real-time session taint tracking ("Lethal Trifecta"), ephemeral `PostToolUse` detection of invisible Unicode / instruction overrides / hidden HTML comments / encoded commands, capability-pivot warnings, and an active rapid-block circuit breaker *(no ML/LLM classifier on subtle natural-language injections yet)*. |
| **Semantic Code & Content Safety** | **Partial (Layer-1 Static & AST)** | Deterministic Python AST, JS/TS, shell, and supply-chain hook analysis surfaces capability badges (exfiltration combos, obfuscated `eval`/`exec`, subprocesses, reverse shells, `package.json` install hooks, TLS bypasses) before approval *(does not detect subtle business-logic bugs or evaluate model reasoning/text outputs)*. |
| **Audit & Post-Hoc Trajectory Review** | **Good** | Retains 30 days of redacted tool-call/decision telemetry in local SQLite with optional LLM-based trajectory safety analysis. |
| **Self-Tamper Resistance** | **Partial** | Hard-blocks native writes to `.codex/`, `.claude/`, `.opencode/`, `.cursor/`, `.git/hooks`, `.git/config`, `AGENTS.md`, `CLAUDE.md`, `.mcp.json`, and `.envrc`, and flags Guardian state/token references; same-user approved scripts still rely on OS sandboxing for token isolation. |
| **Runtime Containment of Approved Scripts** | **Relies on Agent OS Sandbox** | Pre-execution policy and static analysis gate—does not confine runtime behavior inside approved `python3`/`node` scripts; keep native OS sandboxes (e.g. Codex `bubblewrap`/Landlock) enabled. |

For detailed methodology and architecture notes on the deterministic prompt-injection and Layer-1 static analysis modules, see [deterministic_prompt_injection_and_static_analysis.md](../analysis/deterministic_prompt_injection_and_static_analysis.md).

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
