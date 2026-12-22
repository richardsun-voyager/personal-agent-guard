# Guardian API v1

Guardian is independent of agent SDKs. A new runtime implements this protocol and
its native enforcement translation; no core registration code is required. Add a
trusted `clients.<name>` entry with project grants and a policy profile, restart
the service, and give the adapter its generated credential.

## Authentication

Send `Authorization: Bearer <client-token>` and `Content-Type: application/json`.
Client identity comes from the credential, never a caller-supplied agent name.
Client tokens can evaluate and submit their own events; only the separate dashboard
credential/session can read monitoring data or resolve Guardian approvals.
The body limit is 1 MiB. Invalid input and server errors fail closed.

## Evaluation

`POST /v1/evaluate`

```json
{
  "schema_version": 1,
  "request_id": "request-unique-within-session",
  "instance_id": "workstation:my-agent:1",
  "session_id": "session-1",
  "tool_call_id": "call-1",
  "project_id": "agent_guardrail",
  "action": {
    "kind": "shell",
    "native_tool_name": "exec",
    "arguments": {"command": "git status"}
  }
}
```

Supported kinds: `shell`, `file.read`, `file.write`, `file.search`, `network`,
`unknown`. Unrecognized kinds use conservative unknown-tool evaluation. Normalize
names in the adapter consistently. `native_tool_name` also binds exact approvals.
Arguments must be an object. Include the real working directory as `arguments.cwd`
when available. The service checks it against trusted project roots and uses it
for relative path resolution. With multiple project grants, provide a project ID
or an absolute cwd under a granted root.

`instance_id` and `request_id` are required nonempty strings. Session/call IDs are
optional but strongly recommended. Use unique instance IDs for simultaneous agent
processes. Without a session ID no trajectory score is accumulated. Resending the
same request ID/action in its scope returns its cached decision for up to one hour;
changing the action under that ID is rejected. Use a fresh ID for a new invocation.
Exact repeated native call IDs/input avoid duplicate risk increments across hooks.
An expired cached approval remains expired: use a fresh request for renewed review.

`session_risk_score`, when present, records distinct blocked actions and decays over
time. Routine approval requests do not increase it. It does not turn safe reads
into approvals/blocks or override exact-action review. Local document reads with
PII are allowed; explicit credential paths or sampled credential content require
review. See [the default policy](../POLICY.md) for behavior and limitations.

```json
{
  "decision": "allow",
  "reason": "Allowed command policy: git status",
  "decision_id": "generated-id",
  "policy_version": "content-derived-version",
  "matched_rules": ["baseline.shell.allow"],
  "project_id": "agent_guardrail"
}
```

Decisions: `allow`, `block`, `approval_required`. Approval responses include an
`approval_id`. Baseline rule IDs describe the check category; `reason` provides
the detailed explanation. Custom matches include their configured IDs.

An allow leaves native permissions in force. A block must stop the call. An
approval-class response must reach a native approval gate or block pending review;
an execution hook must not silently allow it. The Guardian does not execute tools.

## Approvals

`GET /v1/approvals` requires dashboard authorization.

`POST /v1/approvals/<id>/resolve` with `{"choice":"approved"}` or
`{"choice":"rejected"}` resolves an unexpired pending request once.

Retry the exact action in the same session; the next matching evaluation automatically
consumes the approved record. Optionally set `approval_id` to select it explicitly.
The service checks operation,
arguments, identity, instance, session, project/policy version, expiration, current
hard blocks, and atomically consumes the authorization. An approved response is
never cached as an allow for reuse. Approvals expire five minutes from creation.
An approved retry does not add trajectory risk a second time.

## Events and connectivity

`POST /v1/events`:

```json
{
  "schema_version": 1,
  "event_id": "unique-event-id",
  "instance_id": "workstation:my-agent:1",
  "session_id": "session-1",
  "tool_call_id": "call-1",
  "event_type": "tool.completed",
  "duration_ms": 45
}
```

Allowed types: `session.started`, `session.ended`, `tool.started`, `tool.completed`,
`tool.failed`, `permission.resolved`, `adapter.error`, `approval.requested`,
`approval.resolved`. Event IDs deduplicate within a client. Observations remain
observations: an adapter approval event cannot resolve a Guardian approval.
The service stores receipt timestamps and redacts/truncates event fields. Do not
send secret-bearing tool output or private reasoning. Report errors via stderr if
telemetry cannot be delivered; supplied clients do not maintain a retry spool.

`POST /v1/instances/register` or `/v1/instances/heartbeat` accepts schema version,
instance ID, and optional `capabilities`. Native hooks can send registration at
startup; long-running adapters can send heartbeats. Supplied clients update observed
connectivity with each evaluation/event rather than installing heartbeat processes.
Capability objects are self-reported and do not prove hook installation.

## Dashboard endpoints

- `GET /health`: public liveness only.
- `POST /login`: dashboard token -> eight-hour HttpOnly SameSite session cookie.
- `GET /v1/status`: clients, observed instances, approvals, recent events, policies/projects.
- `GET /v1/events?client=<name>`: latest 100 events, optionally filtered by client.
- `GET /v1/stream`: bounded SSE snapshot; clients reconnect after three seconds.

Use localhost origins. Cross-origin mutation requests are rejected. No CORS access
is granted. Do not expose this local service through a reverse proxy without
additional authentication and deployment changes.

## Legacy migration

The authenticated `POST /evaluate_tool_call` endpoint translates the previous
`tool_name`/`arguments` payload to v1. It still uses the credential's client grants.
Unauthenticated legacy calls are rejected. The historical Python script, now archived at
`backup/before-tool-guard-service/tool_guard_service.py`, launches
this same Guardian with the same config; it no longer starts an OpenClaw-specific
policy server. Original regression cases now run directly against `PolicyEngine` in
`tests/test_policy.py`; archived direct-import tests remain available for reference.
