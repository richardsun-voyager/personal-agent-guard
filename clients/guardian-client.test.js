import assert from "node:assert/strict"
import { test } from "node:test"
import { actionFor, evaluateGuard } from "./guardian-client.js"

test("normalizes generic actions and embedded patch paths", () => {
  assert.equal(actionFor({ tool_name: "terminal" }).kind, "shell")
  assert.equal(actionFor({ tool_name: "brand_new_tool" }).kind, "unknown")
  const action = actionFor({ tool_name: "apply_patch", arguments: { patchText: "*** Delete File: /etc/passwd" } })
  assert.deepEqual(action.arguments.path, ["/etc/passwd"])
})

test("uses authenticated versioned API and stable native-call request IDs", async (context) => {
  const calls = []
  context.mock.method(globalThis, "fetch", async (url, options) => {
    calls.push({ url: String(url), ...options, payload: JSON.parse(options.body) })
    return new Response(JSON.stringify({ decision: "allow" }))
  })
  const payload = { tool_name: "exec", arguments: { command: "pwd" }, session_id: "s1", tool_call_id: "c1" }
  await evaluateGuard("future-agent", payload, { token: "test-credential" })
  await evaluateGuard("future-agent", payload, { token: "test-credential" })
  assert.equal(calls[0].url, "http://127.0.0.1:8765/v1/evaluate")
  assert.equal(calls[0].headers.authorization, "Bearer test-credential")
  assert.equal(calls[0].payload.schema_version, 1)
  assert.equal(calls[0].payload.action.kind, "shell")
  assert.equal(calls[0].payload.request_id, calls[1].payload.request_id)
})

test("rejects nonlocal URLs and malformed service decisions", async (context) => {
  await assert.rejects(evaluateGuard("future-agent", {}, { token: "test", url: "https://example.com" }), /local HTTP/)
  context.mock.method(globalThis, "fetch", async () => new Response(JSON.stringify({ decision: "unexpected" })))
  await assert.rejects(evaluateGuard("future-agent", {}, { token: "test" }), /Invalid Guardian/)
})

test("propagates service failures to native adapter enforcement", async (context) => {
  context.mock.method(globalThis, "fetch", async () => new Response("unavailable", { status: 503 }))
  await assert.rejects(evaluateGuard("future-agent", {}, { token: "test" }), /503/)
})
