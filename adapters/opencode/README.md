# OpenCode Guardian adapter

This v2 plugin translates OpenCode permission/tool events to the independent Guardian
API using the shared JavaScript client. It contains no policy rules.

Start Guardian and configure project grants using the [root README](../../README.md).
Add this checkout's absolute `adapters/opencode` directory to `plugins` in `opencode.json(c)`.
Keep it linked to this checkout because the adapter imports
`../../../clients/guardian-client.js`. The host needs the matching `@opencode/plugin`
v2 dependency declared by this package. Verify actual host compatibility before use.

The default credential is `~/.local/state/agent-guardian/tokens/opencode`. Shared
`GUARDIAN_*` variables are documented in the root README.

- `permission.evaluate`: allow defers to native permissions; approval-required asks;
  block or service failure denies.
- `tool.execute.before`: the full structured input must receive allow. Both block
  and approval-required veto execution. An earlier native permission prompt does
  not automatically grant Guardian's separate exact-action approval.

Approve the full action in Guardian and ask the agent for an exact retry in the same session.
Permission-stage and execution-stage input can differ; each full input is evaluated.
Exact repeated call/input avoids counting trajectory risk twice. Current telemetry
covers evaluations; outcome/session hooks are future integration work.

```bash
node adapters/opencode/test/guard-client.test.js
node clients/guardian-client.test.js
```
