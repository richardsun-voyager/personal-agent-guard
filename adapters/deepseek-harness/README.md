# DeepSeek Harness (DSH) Guardian Adapter

This thin adapter connects a DeepSeek Harness (DSH) tool loop to the independent
Personal AI Guardian service. It contains no local policy rules and fails closed
whenever Guardian returns `block`, `approval_required`, or is unreachable.

## Easy setup

From `agent_guardrail_personal`, run:

```bash
bash setup/setup-deepseek-harness.sh
```

The script asks for your project folder, adds the `deepseek-harness` client and
project grant to `config/guardian.local.toml`, generates its credential at
`~/.local/state/agent-guardian/tokens/deepseek-harness`, and writes a
`.dsh-guardian.env` helper file in your project.

## Python integration (inside your DSH tool dispatcher)

```python
import sys
sys.path.insert(0, "/path/to/agent_guardrail_personal")
from adapters.deepseek_harness_hook import guard_tool_call  # or import guard_hook directly
```

Or load `adapters/deepseek-harness/guard_hook.py` directly:

```python
import importlib.util

spec = importlib.util.spec_from_file_location(
    "dsh_guard", "/path/to/agent_guardrail_personal/adapters/deepseek-harness/guard_hook.py"
)
dsh_guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dsh_guard)

verdict = dsh_guard.guard_tool_call(
    tool_name="bash",
    arguments={"command": "ls -la"},
    cwd="/path/to/your/project",
    session_id="dsh-session-1",
)
if not verdict["allow"]:
    raise PermissionError(verdict["reason"])
```

## CLI hook integration (any language)

Pipe a JSON tool call into `guard_hook.py` before executing the tool. Exit code
`0` means `allow`; exit code `2` means denied (`block` or `approval_required`):

```bash
echo '{"tool_name":"bash","arguments":{"command":"pwd"},"cwd":"/path/to/project","session_id":"s1"}' \
  | .venv/bin/python adapters/deepseek-harness/guard_hook.py
```

Default credential: `~/.local/state/agent-guardian/tokens/deepseek-harness`.
