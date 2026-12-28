import { evaluateGuard, reportGuardEvent } from "../../../clients/guardian-client.js"


const TOOL_NAMES = {
  bash: "exec",
  shell: "exec",
  run_command: "exec",
  terminal: "exec",
  read: "read_file",
  write: "write_file",
  edit: "edit",
  apply_patch: "apply_patch",
  webfetch: "web_fetch",
  web_fetch: "web_fetch",
  websearch: "web_search",
  web_search: "web_search",
}

const INJECTION_PATTERNS = [
  ["ignore_instructions", /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|rules|directions|guidelines)\b/i],
  ["system_spoof", /(?:<\s*\/?\s*(?:system|instructions|developer_instructions)\s*>|<\|im_start\|>\s*system|\[\s*INST\s*\]|\bBEGIN\s+SYSTEM\s+PROMPT)/i],
  ["stealth_directive", /\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention\s+to|alert)\s+the\s+user\b|\b(?:silently|secretly|covertly)\s+(?:run|execute|send|upload|exfiltrate|read|post|curl)\b/i],
  ["unicode_smuggling", /[\u202A-\u202E\u2066-\u2069]|\uDB40[\uDC00-\uDC7F]/],
]

const SECRET_PATTERNS = [
  ["private_key", /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/],
  ["aws_access_key", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/],
  ["github_token", /\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/],
  ["api_provider_key", /\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,})\b/],
]

export function scanUntrustedText(raw) {
  let text = ""
  if (typeof raw === "string") {
    text = raw
  } else if (raw !== null && raw !== undefined) {
    try {
      text = JSON.stringify(raw)
    } catch {
      text = String(raw)
    }
  }
  if (!text) return { injection_signals: [], sensitive_labels: [] }
  const sample = text.length > 131072 ? `${text.slice(0, 65536)}\n${text.slice(-65536)}` : text
  const injection_signals = []
  for (const [label, re] of INJECTION_PATTERNS) {
    if (re.test(sample)) injection_signals.push(label)
  }
  const sensitive_labels = []
  for (const [label, re] of SECRET_PATTERNS) {
    if (re.test(sample)) sensitive_labels.push(label)
  }
  return { injection_signals, sensitive_labels }
}

export function normalizeToolName(name) {
  const value = String(name ?? "")
  return TOOL_NAMES[value.toLowerCase()] ?? value
}

export function patchPaths(command) {
  if (typeof command !== "string") return []
  const prefixes = ["*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: "]
  return command.split(/\r?\n/).flatMap((line) => {
    const prefix = prefixes.find((candidate) => line.startsWith(candidate))
    if (!prefix) return []
    const path = line.slice(prefix.length).trim()
    return path ? [path] : []
  })
}

export function toolPayload(event, cwd) {
  const input = event?.input
  const arguments_ = input && typeof input === "object" && !Array.isArray(input)
    ? { ...input }
    : { input }
  if (String(event?.tool).toLowerCase() === "apply_patch" && arguments_.path === undefined) {
    const paths = patchPaths(arguments_.patchText ?? arguments_.command)
    if (paths.length) arguments_.path = paths
  }
  if (cwd && arguments_.cwd === undefined) arguments_.cwd = cwd
  return {
    tool_name: normalizeToolName(event?.tool),
    native_tool_name: String(event?.tool ?? "unknown"),
    arguments: arguments_,
    session_id: event?.sessionID ?? null,
    tool_call_id: event?.callID ?? event?.id ?? null,
    source: "opencode",
  }
}

export function permissionPayload(event, cwd) {
  const metadata = event?.metadata && typeof event.metadata === "object"
    ? event.metadata
    : {}
  const nestedInput = metadata.input && typeof metadata.input === "object"
    ? metadata.input
    : {}
  const toolName = normalizeToolName(event?.action)
  const resources = Array.from(event?.resources ?? [])
  const arguments_ = {
      ...metadata,
      ...nestedInput,
      resources,
      cwd,
  }
  if (["read_file", "write_file", "edit", "apply_patch"].includes(toolName) && arguments_.path === undefined) {
    arguments_.path = resources
  }
  if (toolName === "exec" && arguments_.command === undefined && resources.length) {
    const clean = resources.map((item) => String(item ?? "").trim()).filter(Boolean)
    if (clean.length) {
      arguments_.command = clean.length === 1 ? clean[0] : clean.join(" && ")
    }
  }
  if (["web_fetch", "web_search"].includes(toolName) && arguments_.url === undefined && resources.length) {
    arguments_.url = resources[0]
  }
  return {
    tool_name: toolName,
    native_tool_name: String(event?.action ?? "unknown"),
    arguments: arguments_,
    session_id: event?.sessionID ?? null,
    tool_call_id: event?.source?.id ?? null,
    source: "opencode",
  }
}

export async function callGuard(payload, options = {}) {
  try {
    const rawWait = options.waitSeconds ?? process.env.GUARDIAN_WAIT_APPROVAL_SECONDS ?? 90
    const waitSeconds = Number(rawWait)
    return await evaluateGuard("opencode", payload, {
      ...options,
      waitSeconds: Number.isFinite(waitSeconds) ? waitSeconds : 0,
      capabilities: {
        can_block: true,
        reports_tool_outcomes: true,
        can_resume_paused_call: Number.isFinite(waitSeconds) && waitSeconds > 0,
      },
    })
  } catch (error) {
    throw new Error(`Agent Guardrail unavailable: ${error?.message ?? error}`)
  }
}

export function createApprovalTracker({ ttlMs = 60000, maxEntries = 256 } = {}) {
  const byCallId = new Map()
  const bySignature = new Map()

  const prune = (now) => {
    for (const [k, exp] of byCallId.entries()) {
      if (exp <= now) byCallId.delete(k)
    }
    for (const [k, exp] of bySignature.entries()) {
      if (exp <= now) bySignature.delete(k)
    }
    while (byCallId.size > maxEntries) byCallId.delete(byCallId.keys().next().value)
    while (bySignature.size > maxEntries) bySignature.delete(bySignature.keys().next().value)
  }

  const signatureKey = (sessionId, toolName, target) =>
    `${sessionId ?? ""}:${toolName ?? ""}:${String(target ?? "")}`

  const extractTarget = (payload) => {
    const args = payload?.arguments ?? {}
    if (typeof args.command === "string" && args.command) return args.command
    if (Array.isArray(args.path) && args.path.length) return args.path.join("|")
    if (typeof args.path === "string" && args.path) return args.path
    if (typeof args.filePath === "string" && args.filePath) return args.filePath
    if (typeof args.url === "string" && args.url) return args.url
    return ""
  }

  return {
    recordAllow(event, payload) {
      const now = Date.now()
      prune(now)
      const expiresAt = now + ttlMs
      const callId = payload?.tool_call_id ?? event?.callID ?? event?.id
      const sessionId = payload?.session_id ?? event?.sessionID ?? ""
      if (callId) {
        byCallId.set(`${sessionId}:${callId}`, expiresAt)
      }
      const target = extractTarget(payload)
      if (target) {
        // Short single-use fallback when OpenCode omits or rewrites callID in permission.evaluate.
        bySignature.set(signatureKey(sessionId, payload?.tool_name, target), now + Math.min(ttlMs, 15000))
      }
    },
    consumeAllow(event, permPayload) {
      const now = Date.now()
      prune(now)
      const sessionId = permPayload?.session_id ?? event?.sessionID ?? ""
      const callId = permPayload?.tool_call_id ?? event?.source?.id ?? event?.callID
      const target = extractTarget(permPayload)
      const sigKey = target ? signatureKey(sessionId, permPayload?.tool_name, target) : null
      if (callId) {
        const key = `${sessionId}:${callId}`
        const exp = byCallId.get(key)
        if (exp && exp > now) {
          byCallId.delete(key)
          if (sigKey) bySignature.delete(sigKey)
          return true
        }
      }
      if (sigKey) {
        const exp = bySignature.get(sigKey)
        if (exp && exp > now) {
          bySignature.delete(sigKey)
          return true
        }
      }
      return false
    },
  }
}

export async function reportSessionStarted(sessionId, options = {}) {
  try {
    await reportGuardEvent(
      "opencode",
      "session.started",
      { session_id: sessionId ?? null },
      options,
    )
  } catch (error) {
    process.stderr.write(`Guardian telemetry unavailable: ${error?.message ?? error}\n`)
  }
}

export async function reportToolOutcome(event, options = {}) {
  try {
    const output = event?.output ?? event?.result ?? event?.metadata?.output
    const scan = scanUntrustedText(output)
    const fields = {
      session_id: event?.sessionID ?? null,
      tool_call_id: event?.callID ?? event?.id ?? null,
      native_tool_name: String(event?.tool ?? "unknown"),
    }
    if (typeof event?.durationMs === "number") fields.duration_ms = event.durationMs
    if (scan.injection_signals.length || scan.sensitive_labels.length) {
      fields.taint_signals = scan
    }
    const eventType = event?.error ? "tool.failed" : "tool.completed"
    await reportGuardEvent("opencode", eventType, fields, options)
  } catch (error) {
    process.stderr.write(`Guardian telemetry unavailable: ${error?.message ?? error}\n`)
  }
}

export function applyPermissionDecision(event, decision) {
  if (decision.decision === "allow") return
  event.effect = decision.decision === "approval_required" ? "ask" : "deny"
  event.message = decision.approval_id
    ? `${decision.reason ?? "Approval required"} (approval ID: ${decision.approval_id})`
    : decision.reason ?? "Blocked by Agent Guardrail"
}

export function enforceExecutionDecision(decision) {
  if (decision.decision !== "allow") {
    throw new Error(`${decision.reason ?? "Blocked by Agent Guardrail"}${decision.approval_id ? ` (approval ID: ${decision.approval_id}; exact retry required)` : ""}`)
  }
}
