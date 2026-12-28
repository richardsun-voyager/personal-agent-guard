import { Plugin } from "@opencode/plugin"
import {
  applyPermissionDecision,
  callGuard,
  createApprovalTracker,
  permissionPayload,
  reportSessionStarted,
  reportToolOutcome,
  toolPayload,
  enforceExecutionDecision,
} from "./guard-client.js"

export default Plugin.define({
  id: "agent-guardrail",
  async setup(ctx) {
    const cwd = ctx.location.directory
    const approvalTracker = createApprovalTracker()
    const seenSessions = new Set()

    const ensureSessionStarted = (sessionId) => {
      const key = sessionId ?? "__default__"
      if (seenSessions.has(key)) return
      seenSessions.add(key)
      void reportSessionStarted(sessionId ?? null)
    }

    // OpenCode v2.1.2 fires tool.execute.before FIRST, then permission.evaluate inside
    // tool execution. Track approved calls so permission.evaluate does not create a
    // duplicate pending approval or double-prompt after a live approval already succeeded.
    await ctx.tool.hook("execute.before", async (event) => {
      ensureSessionStarted(event?.sessionID)
      const payload = toolPayload(event, cwd)
      let decision
      try {
        decision = await callGuard(payload)
      } catch (error) {
        throw new Error(String(error?.message ?? error))
      }
      enforceExecutionDecision(decision)
      approvalTracker.recordAllow(event, payload)
    })

    // Three-state permission check (handles runtimes where permission.evaluate fires
    // without a prior execute.before allow, while skipping already-approved calls).
    await ctx.permission.hook("evaluate", async (event) => {
      ensureSessionStarted(event?.sessionID)
      const payload = permissionPayload(event, cwd)
      if (approvalTracker.consumeAllow(event, payload)) {
        return
      }
      try {
        const decision = await callGuard(payload, { waitSeconds: 0 })
        applyPermissionDecision(event, decision)
      } catch (error) {
        event.effect = "deny"
        event.message = String(error?.message ?? error)
      }
    })

    // Ephemeral PostToolUse telemetry and prompt-injection/secret taint scanning.
    try {
      await ctx.tool.hook("execute.after", async (event) => {
        await reportToolOutcome(event)
      })
    } catch {
      // Older OpenCode runtimes without execute.after still enforce execute.before.
    }
  },
})
