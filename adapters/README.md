# Agent adapters

All native integrations live here. Each adapter captures its host's events,
normalizes input for the shared Guardian API, and translates Guardian decisions
back into native permission or blocking behavior. Policies remain in `guardian/`
and `config/`; adapters do not run independent rule engines.

| Folder | Runtime | Integration | Guided setup script |
|---|---|---|---|
| [claude-code](claude-code/README.md) | Claude Code | PreToolUse and configured lifecycle/outcome observers | `bash setup/setup-claude.sh` |
| [codex](codex/README.md) | Codex | Supported PreToolUse hooks | `bash setup/setup-codex.sh` |
| [openclaw](openclaw/README.md) | OpenClaw | before_tool_call plugin | `bash setup/setup-openclaw.sh` |
| [hermes](hermes/README.md) | Hermes | Pre-tool, post-tool, and native permission observers | `bash setup/setup-hermes.sh` |
| [opencode](opencode/README.md) | OpenCode | Permission evaluation and execution hooks | `bash setup/setup-opencode.sh` |
| [deepseek-harness](deepseek-harness/README.md) | DeepSeek Harness (DSH) | Fail-closed Python callback and CLI hook | `bash setup/setup-deepseek-harness.sh` |

Start the independent service using the [root README](../README.md), then follow
the relevant adapter instructions. Shared clients remain in `guardian/client.py`
and `clients/guardian-client.js`.

## Updating an existing installation

The former root-level folders moved as follows:

| Previous path | Current path |
|---|---|
| `claude-code/` | `adapters/claude-code/` |
| `codex/` | `adapters/codex/` |
| `before-tool-guard/` | `adapters/openclaw/` |
| `hermes-tool-guard/` | `adapters/hermes/` |
| `opencode/` | `adapters/opencode/` |

Update absolute hook commands, plugin paths, and existing symlinks to the current
directories, then restart the affected runtime. Merge the updated Claude settings
example into existing settings rather than replacing unrelated settings. Plugin
identifiers and Guardian client names are unchanged; existing credentials and
policy profiles continue to use the same names.

The JavaScript adapters must stay linked to this checkout to find the shared
client. Copied Python installations need the Guardian package available in their
interpreter's environment. Archived files in `backup/` retain their historical
layout and are not active adapter installations.
