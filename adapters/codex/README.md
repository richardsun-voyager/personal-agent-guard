# Codex Guardian adapter

This adapter connects local Codex CLI hooks to the independent Guardian service.
Policies remain in Guardian. It covers the configured Bash (including
`exec_command`), `apply_patch`, and MCP tool matchers, with session and completion
metadata. It does not collect tool outputs or private reasoning.

## Install

From `agent_guardrail_personal`, with Python 3.11+ available:

```bash
bash install.sh --yes --project "/absolute/path/to/your/project" --codex
```

Use an existing project folder. Repeat `--project` for multiple folders. Add
`--background` to install/start a user background service, or start Guardian with
`./run-guardian.sh` if it is not already running. An existing local Guardian config
is preserved; it must already grant the requested projects to the Codex client.

The installer merges `.codex/hooks.json` into each selected project, preserving
other hook definitions and backing up existing files. Rerunning the same setup
does not duplicate Guardian entries. Commands use absolute paths to this
checkout's `.venv` interpreter and adapter, plus the Codex credential file. No
plugin installation, global Codex config change, or trust bypass is needed.
Keep the checkout at its installed path.

## Activate and verify

1. Start/restart Codex in the protected project. Use a version with local hooks.
2. Trust the project through Codex's normal flow. Open `/hooks`, review Guardian's
   hook commands, and trust the current definitions. In the desktop app, review
   hooks through its native hooks UI if the app uses this same local runtime.
3. Keep the native hooks feature enabled and existing sandbox/approval settings.
4. Ask Codex to run `pwd` in that project. Check the Guardian dashboard for a
   corresponding **Codex evaluation**, rather than relying only on a session event.

Hook files being written is an installation result; activation and observed
runtime coverage remain unverified until this check succeeds. New/changed hooks
can require renewed review. If `/hooks` is unavailable, use a compatible Codex
version; this installer cannot add hooks to a runtime that does not support them.

See the [official Codex hooks documentation](https://learn.chatgpt.com/docs/hooks)
for discovery, trust, event schemas, tool coverage, and limitations.

## Decisions and coverage

An allow response defers to native permission and sandbox rules. Block and
approval-required responses deny the current invocation. For approval-required,
approve the exact action in Guardian's dashboard, then ask Codex to retry in the
same session. Guardian does not execute or automatically resume the command.

When the adapter runs, service failures and invalid responses return a native
denial. Missing/untrusted/disabled hooks do not run at all, and native hook
execution failures or timeouts can let calls continue. This integration does not
establish a complete enforcement boundary.

The template registers `PreToolUse` and `PostToolUse` for Bash, apply_patch, and
MCP tools, plus `SessionStart` and `SessionEnd`. Other local tool matchers, hosted
tools, and special tool paths outside Codex's hook dispatch are not covered.
`write_stdin` does not receive a fresh pre-tool evaluation for an already running
command. Native deployment restrictions can also prevent project hooks loading.

Custom DSH harnesses are separate runtimes. This repository has no DSH adapter;
installing local Codex hooks does not intercept tools dispatched by such a
harness. It must invoke a compatible adapter before execution and honor denials
before its coverage can be claimed.

## Existing manual/plugin setups

The checked-in `hooks/hooks.json` can still be bundled with a supported plugin.
Its `${PLUGIN_ROOT}` paths are for plugin loading; the installer replaces them
with absolute commands for project loading. Review old Guardian registrations
before combining them with this setup: Codex combines hooks across sources.

Default credential: `~/.local/state/agent-guardian/tokens/codex`. Installer-created
commands explicitly select the configured state directory's Codex token. Shared
`GUARDIAN_*` settings are documented in the [root README](../../README.md).

```bash
python3 -m unittest discover -s adapters/codex -p test_guard_hook.py -v
python3 -m unittest discover -s tests -p test_installer.py -v
```
