# OpenClaw Guardian adapter

This plugin translates `before_tool_call` into the independent Guardian API. It
contains no policy rules. Guardian runs separately and serves all agent adapters.

1. Configure and start Guardian using the [root README](../../README.md).
2. Install the matching OpenClaw SDK/peer dependency and the plugin's build dependencies.
3. From this directory run `npm run build`.
4. Link the plugin from this checkout using `openclaw plugins install --link ./adapters/openclaw`
   from the repository root, enable it through your installed runtime's configuration,
   and restart OpenClaw.
5. Verify a harmless tool call appears in Guardian before relying on protection.

The plugin targets the API compatibility range declared in `package.json`; verify
that range against the installed runtime. Keep the plugin linked to this repository:
`src/index.ts` and `dist/index.js` use `../../../clients/guardian-client.js`.

The adapter reads the `openclaw` token by default. Set `GUARDIAN_TOKEN_FILE` for
custom state paths and `GUARDIAN_INSTANCE_ID` for each independently launched instance.
Other shared variables are documented in the root README. Configure native workspace
roots as Guardian projects, not through the former `TOOL_GUARD_WORKSPACE` variable.

Only `allow` passes to native permissions. `block`, `approval_required`, timeout,
and invalid/unavailable service responses block the invocation. Approval messages
include an ID for review and exact retry; no unverified native approval return
contract is assumed. Fetch requests have a bounded timeout.

Current telemetry covers evaluations. No post-tool hook or heartbeat process is
installed by this adapter. Dashboard connectivity does not prove complete hook coverage.
