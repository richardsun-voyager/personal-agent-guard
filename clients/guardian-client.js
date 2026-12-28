import { readFile } from "node:fs/promises"
import { homedir, hostname } from "node:os"
import { join } from "node:path"
import { createHash, randomUUID } from "node:crypto"

const groups = {
  shell: ["exec", "shell", "bash", "run_command", "terminal"],
  "file.read": ["read", "read_file"],
  "file.search": ["search", "grep", "list", "ls", "glob"],
  "file.write": ["write", "write_file", "edit", "apply_patch", "patch", "delete_file", "move_file", "rename_file"],
  network: ["web_fetch", "fetch", "http_request", "browser", "download", "web_search", "websearch"],
}

export function actionFor(payload) {
  const tool = String(payload.tool_name ?? "unknown")
  const kind = Object.entries(groups).find(([, names]) => names.includes(tool.toLowerCase()))?.[0] ?? "unknown"
  const args = { ...(payload.arguments ?? {}) }
  if (["apply_patch", "patch"].includes(tool.toLowerCase()) && !args.path) {
    const patch = args.command ?? args.patchText ?? args.patch
    const prefixes = ["*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: "]
    if (typeof patch === "string") {
      const paths = patch.split(/\r?\n/).flatMap((line) => {
        const prefix = prefixes.find((item) => line.startsWith(item))
        return prefix ? [line.slice(prefix.length).trim()] : []
      })
      if (paths.length) args.path = paths
    }
  }
  return { kind, native_tool_name: payload.native_tool_name ?? tool, arguments: args }
}

export async function guardianPost(agent, path, payload, options = {}) {
  const base = options.url ?? process.env.GUARDIAN_URL ?? "http://127.0.0.1:8765"
  const parsed = new URL(base)
  if (parsed.protocol !== "http:" || !["127.0.0.1", "localhost"].includes(parsed.hostname) || parsed.username || parsed.password || !["", "/"].includes(parsed.pathname)) {
    throw new Error("GUARDIAN_URL must be a local HTTP origin")
  }
  const tokenPath = process.env.GUARDIAN_TOKEN_FILE ?? join(homedir(), ".local/state/agent-guardian/tokens", agent)
  const token = options.token ?? process.env.GUARDIAN_TOKEN ?? (await readFile(tokenPath, "utf8")).trim()
  const timeout = Number(options.timeout ?? process.env.GUARDIAN_TIMEOUT_MS ?? 5000)
  const response = await fetch(new URL(path, parsed), {
    method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
    body: JSON.stringify({ schema_version: 1, instance_id: process.env.GUARDIAN_INSTANCE_ID ?? `${hostname()}:${agent}`, ...payload }),
    signal: AbortSignal.timeout(timeout),
  })
  if (!response.ok) throw new Error(`Guardian HTTP ${response.status}`)
  return response.json()
}

export async function evaluateGuard(agent, payload, options = {}) {
  const action = actionFor(payload)
  const digest = createHash("sha256").update(JSON.stringify(action)).digest("hex").slice(0, 16)
  const waitSeconds = Number(options.waitSeconds ?? process.env.GUARDIAN_WAIT_APPROVAL_SECONDS ?? 0)
  const body = {
    request_id: payload.request_id ?? (payload.tool_call_id ? `${payload.tool_call_id}:${digest}` : randomUUID()),
    session_id: payload.session_id ?? null, tool_call_id: payload.tool_call_id ?? null,
    project_id: process.env.GUARDIAN_PROJECT_ID ?? payload.project_id,
    approval_id: process.env.GUARDIAN_APPROVAL_ID ?? payload.approval_id,
    action, capabilities: options.capabilities ?? { can_block: true, reports_tool_outcomes: false },
  }
  const effectiveOptions = { ...options }
  if (Number.isFinite(waitSeconds) && waitSeconds > 0) {
    body.wait_seconds = waitSeconds
    const baseMs = Number(options.timeout ?? process.env.GUARDIAN_TIMEOUT_MS ?? 5000)
    effectiveOptions.timeout = Math.max(baseMs, (waitSeconds + 15) * 1000)
  }
  const result = await guardianPost(agent, "/v1/evaluate", body, effectiveOptions)
  if (!result || !["allow", "block", "approval_required"].includes(result.decision)) throw new Error("Invalid Guardian decision")
  return result
}

export async function reportGuardEvent(agent, eventType, fields = {}, options = {}) {
  return guardianPost(
    agent,
    "/v1/events",
    { event_id: randomUUID(), event_type: eventType, ...fields },
    options,
  )
}
