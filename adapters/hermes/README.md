# Hermes Guardian adapter

Hermes now calls the same independent Guardian as the other agents. The plugin
contains normalization, enforcement translation, and observer hooks only. Its former
local rule engine, pending JSON files, and approval-bypass environment flags have
been removed. Existing local logs are not imported automatically.

1. Configure and start Guardian using the [root README](../../README.md).
2. Ensure the `guardian` package is importable in Hermes's Python environment. From
   this checkout it is available directly; for a copied installation run
   `python3 -m pip install -e /path/to/personal-agent-guard` in Hermes's environment.
3. Install `adapters/hermes` using `bash setup/setup-hermes.sh` or by checking **Hermes**
   under **Optional agents** in Guardian's Protected Folders UI. *(On macOS, if Guardian
   lives inside `~/Documents`, `~/Desktop`, or `~/Downloads`, Guardian installs a
   self-contained copy directly into `~/.hermes/plugins/tool-guard` to avoid macOS TCC
   `Operation not permitted` symlink errors.)*
4. Enable the plugin if not already enabled (`hermes plugins enable tool-guard`), then
   **restart the Hermes background gateway** so the running gateway reloads the plugin
   (restarting only the Hermes CLI is not enough if the gateway is already running):
   ```bash
   hermes gateway restart
   ```
   *(If `hermes` is not on your PATH, run `~/.local/bin/hermes gateway restart`.)*
5. Restart your Hermes CLI session inside the protected folder and verify a harmless
   tool call is observed by Guardian.

The default credential is `~/.local/state/agent-guardian/tokens/hermes`. Shared
`GUARDIAN_*` variables are documented in the root README. Grant the real Hermes
workspace as a trusted Guardian project; no workspace is inferred from the plugin.

| Hook | Adapter responsibility |
|---|---|
| pre_tool_call | Normalize input; consult Guardian; allow or block |
| post_tool_call | Report completion/failure metadata without result content |
| pre_approval_request | Report native approval observation |
| post_approval_response | Report native permission outcome |

Only an allow response continues execution. Approval-required returns a block with
an approval ID; approve it in Guardian and submit an exact retry. Service failures
always block pre-tool execution. Observer failures print a diagnostic without
raising. Native permission observations do not grant Guardian approvals.

`HERMES_TOOL_GUARD_ALLOW_APPROVAL`, `HERMES_TOOL_GUARD_FAIL_CLOSED`, and local sensitive
path flags no longer change security behavior. Configure shared profiles instead.
