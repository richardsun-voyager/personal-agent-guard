/**
 * Before Tool Guard — OpenClaw Plugin
 *
 * Bridges tool-call decisions to a local Python guard service at
 * http://127.0.0.1:8765/v1/evaluate.
 *
 * Uses the OpenClaw plugin SDK with the existing
 * before_tool_call hook event shape and return contract.
 */
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";
import { evaluateGuard } from "../../../clients/guardian-client.js";
async function callGuardian(toolName, params, sessionId, userId, channel, toolCallId) {
    return evaluateGuard("openclaw", {
        tool_name: toolName, arguments: params, session_id: sessionId ?? null,
        tool_call_id: toolCallId ?? null, source: channel ?? null,
    });
}
export default definePluginEntry({
    id: "before-tool-guard",
    name: "Before Tool Guard",
    description: "Blocks or escalates risky tool calls by consulting a local Python guard service.",
    register(api) {
        api.on("before_tool_call", async (event) => {
            const toolName = event.toolName;
            const params = event.params ?? {};
            // Extract context fields for the guard payload
            const ctx = event.context ?? event.ctx ?? {};
            const sessionId = ctx.sessionId ?? ctx.session_id ?? null;
            const userId = ctx.userId ?? ctx.user_id ?? null;
            const channel = ctx.channel ?? ctx.source ?? null;
            let decision;
            try {
                decision = await callGuardian(toolName, params, sessionId ?? undefined, userId ?? undefined, channel ?? undefined, event.toolCallId ?? event.id);
            }
            catch (err) {
                // Fail closed: if the guard is unreachable, block the tool call.
                return {
                    block: true,
                    blockReason: `Blocked by tool guard: Python guard unreachable: ${err?.message || err}`,
                };
            }
            if (decision.decision === "allow") {
                return {}; // pass — no block
            }
            if (decision.decision === "approval_required") {
                return {
                    block: true,
                    blockReason: `Guardian approval required (${decision.approval_id || "none"}): ${decision.reason || "Review in dashboard"}. Approve and submit an exact retry.`,
                };
            }
            // Default: block
            return {
                block: true,
                blockReason: decision.reason || "Blocked by Python tool guard",
            };
        }, { priority: 100 });
    },
});
