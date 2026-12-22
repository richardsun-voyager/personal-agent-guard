# Claude Code Guardian adapter

Start the independent Guardian using the [root README](../../README.md). This hook
normalizes tool input and calls its authenticated `/v1/evaluate` endpoint through
`guardian.client`. It contains no policy rules.

Merge `settings.example.json` into the project's `.claude/settings.json`. The
example assumes this repository is the Claude project. For another project replace
the hook command with the absolute path to `adapters/claude-code/guard_hook.py`, and grant
that project's root in Guardian configuration. Existing settings must be preserved.

The default credential is `~/.local/state/agent-guardian/tokens/claude-code`.
Shared `GUARDIAN_*` variables are documented in the root README. Run the hook with
Python 3.11+; the checkout path is added automatically. For copied installations,
install this repository package in that interpreter's environment.

| Guardian decision | Hook behavior |
|---|---|
| allow | Silent; native permissions remain in control |
| approval_required | Native ask, with Guardian approval ID |
| block / unavailable / malformed | Native deny |

The supplied settings also register session start/end and tool completion/failure
observers. These report metadata, not tool output, and print telemetry errors to
stderr without blocking an already completed tool. Native observer availability
must be checked against the installed version. A native approval does not currently
resolve Guardian's separate pending approval record; it expires automatically.

```bash
python3 -m unittest adapters/claude-code/test_guard_hook.py -v
```
