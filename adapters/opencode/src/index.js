import { Plugin } from "@opencode/plugin"
import {
  applyPermissionDecision,
  callGuard,
  permissionPayload,
  reportToolOutcome,
  toolPayload,
  enforceExecutionDecision,
} from "./guard-client.js"

export default Plugin.define({
  id: "agent-guardrail",
  async setup(ctx) {
    const cwd = ctx.location.directory

    // Three-state pre-permission check (non-blocking so single-use approvals are
    // consumed at the execution boundary below, not burned prematurely here).
    await ctx.permission.hook("evaluate", async (event) => {
      try {
        const decision = await callGuard(permissionPayload(event, cwd), { waitSeconds: 0 })
        applyPermissionDecision(event, decision)
      } catch (error) {
        event.effect = "deny"
        event.message = String(error?.message ?? error)
      }
    })

    // Re-check the complete structured tool input at the execution boundary,
    // pausing up to GUARDIAN_WAIT_APPROVAL_SECONDS (default 90s) for live approval.
    await ctx.tool.hook("execute.before", async (event) => {
      let decision
      try {
        decision = await callGuard(toolPayload(event, cwd))
      } catch (error) {
        throw new Error(String(error?.message ?? error))
      }
      enforceExecutionDecision(decision)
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
