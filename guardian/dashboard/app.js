const SVG_NS = "http://www.w3.org/2000/svg"
const el = (id) => document.getElementById(id)

let snapshot = null
let pollTimer = null
let pollInFlight = false
let activeTab = "overview"
let activeDecision = ""
let searchQuery = ""
let groupBySession = false
let analysisModelTouched = false
let analysisProviderTouched = false
let lastAnalysisText = ""
let toastTimer = null
let agentFilteredEvents = { client: "", items: null }
let agentEventsSeq = 0
const expandedEvents = new Set()

const node = (tag, text, className) => {
  const value = document.createElement(tag)
  if (text !== undefined && text !== null) value.textContent = String(text)
  if (className) value.className = className
  return value
}

const svgNode = (tag, attrs = {}, className) => {
  const value = document.createElementNS(SVG_NS, tag)
  for (const [k, v] of Object.entries(attrs)) value.setAttribute(k, String(v))
  if (className) value.setAttribute("class", className)
  return value
}

function showToast(message, isError = false) {
  const toast = el("toast")
  toast.textContent = message
  toast.className = isError ? "toast toast-error" : "toast"
  toast.hidden = false
  clearTimeout(toastTimer)
  toastTimer = setTimeout(() => { toast.hidden = true }, 3200)
}

async function api(path, body) {
  const response = await fetch(
    path,
    body === undefined
      ? {}
      : {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        },
  )
  const result = await response.json()
  if (!response.ok) {
    const err = new Error(result.error || result.reason || `HTTP ${response.status}`)
    err.status = response.status
    throw err
  }
  return result
}

function setConnection(state, label) {
  const pill = el("connection")
  pill.className = `status-pill ${state}`
  el("connection-label").textContent = label
}

function formatRemaining(expiresSec) {
  const delta = Math.max(0, Math.floor(expiresSec - Date.now() / 1000))
  if (delta <= 0) return "Expired"
  const mins = Math.floor(delta / 60)
  const secs = delta % 60
  return mins > 0 ? `${mins}m ${String(secs).padStart(2, "0")}s left` : `${secs}s left`
}

function formatTime(ts) {
  return new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })
}

function formatDateTime(ts) {
  return new Date(ts * 1000).toLocaleString()
}

function summarizeAction(action) {
  if (!action || typeof action !== "object") return ""
  const tool = action.native_tool_name || action.kind || "tool"
  const args = action.arguments || {}
  const target =
    args.command ||
    args.cmd ||
    (Array.isArray(args.path) ? args.path.join(", ") : args.path) ||
    args.file_path ||
    args.url ||
    args.query ||
    ""
  const compact = String(target).replace(/\s+/g, " ").trim()
  if (!compact) return tool
  const clipped = compact.length > 110 ? `${compact.slice(0, 110)}…` : compact
  return `${tool} · ${clipped}`
}

function extractPreview(action) {
  if (!action || typeof action !== "object") return null
  const args = action.arguments || {}
  if (typeof args.patch === "string" && args.patch.length) {
    return { label: "Patch diff preview", text: args.patch, isDiff: true }
  }
  if (typeof args.patchText === "string" && args.patchText.length) {
    return { label: "Patch diff preview", text: args.patchText, isDiff: true }
  }
  if (typeof args.command === "string" && args.command.trim()) {
    const isPatch = args.command.includes("*** Begin Patch") || args.command.includes("*** Update File:") || args.command.includes("+++ ")
    return { label: isPatch ? "Patch diff preview" : "Shell command", text: args.command, isDiff: isPatch }
  }
  if (typeof args.content === "string" && args.content.length) {
    return { label: "File content preview", text: args.content, isDiff: false }
  }
  if (typeof args.new_string === "string" && args.new_string.length) {
    const oldStr = typeof args.old_string === "string" ? args.old_string : ""
    const lines = [
      ...oldStr.split("\n").filter((l, i, arr) => !(arr.length === 1 && l === "")).map((l) => `-${l}`),
      ...args.new_string.split("\n").map((l) => `+${l}`),
    ]
    return { label: "Edit diff preview", text: lines.join("\n"), isDiff: true }
  }
  if (typeof args.url === "string" && args.url.length) {
    return { label: "Target URL", text: `${args.method || "GET"} ${args.url}`, isDiff: false }
  }
  return null
}

function buildDiffBlock(text) {
  const pre = node("pre", undefined, "code-block diff-block")
  for (const line of String(text).split("\n")) {
    let cls = "diff-line"
    if (line.startsWith("*** ") || line.startsWith("@@") || line.startsWith("diff ")) {
      cls = "diff-line diff-meta"
    } else if (line.startsWith("+") && !line.startsWith("+++")) {
      cls = "diff-line diff-add"
    } else if (line.startsWith("-") && !line.startsWith("---")) {
      cls = "diff-line diff-del"
    }
    pre.append(node("span", line, cls))
  }
  return pre
}

function switchTab(name) {
  activeTab = name
  for (const button of document.querySelectorAll(".tab")) {
    const selected = button.dataset.tab === name
    button.classList.toggle("is-active", selected)
    button.setAttribute("aria-selected", String(selected))
  }
  for (const panel of document.querySelectorAll(".tab-panel")) {
    panel.hidden = panel.dataset.panel !== name
  }
}

function renderKpis(data) {
  const stats = data.stats || {}
  const d24 = stats.decisions_24h || { allow: 0, approval_required: 0, block: 0 }
  const dTot = stats.decisions_total || { allow: 0, approval_required: 0, block: 0 }
  const ap = stats.approvals || { pending: 0, approved: 0, rejected: 0 }
  const decided24 = d24.allow + d24.approval_required + d24.block
  const allowPct = decided24 ? `${Math.round((d24.allow / decided24) * 100)}% of 24h` : "No decisions yet"
  const blockPct = decided24 ? `${Math.round((d24.block / decided24) * 100)}% of 24h` : "0% of 24h"
  const onlineClients = new Set(
    data.instances.filter((item) => item.connectivity === "recent activity").map((item) => item.client),
  ).size
  const observedClients = new Set(data.instances.map((item) => item.client)).size

  const cards = [
    {
      label: "Incoming Events (24h)",
      value: stats.events_24h ?? data.events.length,
      sub: `${stats.total_events ?? data.events.length} total retained`,
      tone: "kpi-cyan",
    },
    {
      label: "Pending Approvals",
      value: ap.pending ?? data.approvals.filter((a) => a.status === "pending").length,
      sub: `${ap.approved ?? 0} approved · ${ap.rejected ?? 0} rejected`,
      tone: "kpi-amber",
      alert: (ap.pending ?? 0) > 0,
      onClick: () => switchTab("approvals"),
    },
    {
      label: "Blocked (24h)",
      value: d24.block,
      sub: `${blockPct} · ${dTot.block} total`,
      tone: "kpi-rose",
    },
    {
      label: "Needs Review (24h)",
      value: d24.approval_required,
      sub: `${dTot.approval_required} total escalated`,
      tone: "kpi-amber",
    },
    {
      label: "Allowed (24h)",
      value: d24.allow,
      sub: `${allowPct} · ${dTot.allow} total`,
      tone: "kpi-teal",
    },
    {
      label: "Observed Agents",
      value: `${observedClients}/${data.clients.length}`,
      sub: `${onlineClients} active recently`,
      tone: "kpi-cyan",
      onClick: () => switchTab("policies"),
    },
  ]

  el("kpis").replaceChildren(
    ...cards.map((item) => {
      const classes = ["kpi-card", item.tone]
      if (item.alert) classes.push("kpi-alert")
      if (item.onClick) classes.push("kpi-clickable")
      const card = node("article", undefined, classes.join(" "))
      card.append(
        node("span", item.label, "kpi-label"),
        node("span", item.value, "kpi-value"),
        node("span", item.sub, "kpi-sub"),
      )
      if (item.onClick) card.addEventListener("click", item.onClick)
      return card
    }),
  )
}

function renderPauseAndPresetBanners(data) {
  const pauseBanner = el("pause-banner")
  if (pauseBanner) {
    if (data.mode !== "paused") {
      pauseBanner.hidden = true
      pauseBanner.replaceChildren()
    } else {
      pauseBanner.hidden = false
      const textCol = node("div", undefined, "alert-banner-text")
      const row = node("div", undefined, "approval-badges")
      row.append(node("span", "GUARDIAN PAUSED — BLOCKING ALL TOOL CALLS", "decision-badge badge-block"))
      if (data.mode_until) {
        const cd = node("span", formatRemaining(data.mode_until), "approval-countdown")
        cd.dataset.expires = String(data.mode_until)
        row.append(cd)
      }
      textCol.append(
        row,
        node("span", "Every agent tool call is currently denied. Click Resume Normal when ready.", "alert-banner-detail"),
      )
      const resumeBtn = node("button", "Resume Normal Protection", "btn btn-approve btn-sm")
      resumeBtn.type = "button"
      resumeBtn.addEventListener("click", async () => {
        try {
          await api("/v1/mode", { mode: "normal" })
          showToast("Protection mode resumed to Normal")
          render(await api("/v1/status"))
        } catch (error) {
          showToast(error.message, true)
        }
      })
      pauseBanner.replaceChildren(textCol, resumeBtn)
    }
  }

  const presetBanner = el("preset-banner")
  if (presetBanner) {
    const preset = data.preset || "everyday"
    const meta = (data.presets || {})[preset]
    if (preset === "everyday" || !meta) {
      presetBanner.hidden = true
      presetBanner.replaceChildren()
    } else {
      presetBanner.hidden = false
      const textCol = node("div", undefined, "alert-banner-text")
      const row = node("div", undefined, "approval-badges")
      row.append(
        node("span", `PRESET: ${meta.label.toUpperCase()}`, `decision-badge ${preset === "strict" ? "badge-review" : "badge-neutral"}`),
      )
      textCol.append(row, node("span", meta.warning, "alert-banner-detail"))
      const resetBtn = node("button", "Switch to Everyday Dev", "btn btn-ghost btn-sm")
      resetBtn.type = "button"
      resetBtn.addEventListener("click", async () => {
        try {
          await api("/v1/preset", { preset: "everyday" })
          showToast("Switched preset to Everyday Dev")
          render(await api("/v1/status"))
        } catch (error) {
          showToast(error.message, true)
        }
      })
      presetBanner.replaceChildren(textCol, resetBtn)
    }
  }

  const grantsBanner = el("grants-banner")
  if (grantsBanner) {
    const grants = data.scoped_grants || []
    if (!grants.length) {
      grantsBanner.hidden = true
      grantsBanner.replaceChildren()
    } else {
      grantsBanner.hidden = false
      const head = node("div", undefined, "grants-banner-head")
      head.append(
        node("span", `${grants.length} Active Temporary Scoped Grant${grants.length > 1 ? "s" : ""} (sensitive & suspicious actions still stop for review)`, "urgent-banner-title"),
      )
      const revokeAll = node("button", "Revoke All", "btn btn-reject btn-sm")
      revokeAll.type = "button"
      revokeAll.addEventListener("click", async () => {
        try {
          await api("/v1/grants/revoke-all", {})
          showToast("Revoked all temporary scoped grants")
          render(await api("/v1/status"))
        } catch (error) {
          showToast(error.message, true)
        }
      })
      head.append(revokeAll)

      const list = node("div", undefined, "grants-list")
      for (const grant of grants) {
        const item = node("div", undefined, "grant-pill")
        const cd = node("span", formatRemaining(grant.expires), "approval-countdown")
        cd.dataset.expires = String(grant.expires)
        item.append(
          node("span", grant.client, "chip"),
          node("span", grant.label, "grant-label"),
          cd,
        )
        const rm = node("button", "Revoke", "btn btn-ghost btn-sm")
        rm.type = "button"
        rm.addEventListener("click", async () => {
          try {
            await api(`/v1/grants/${grant.id}/revoke`, {})
            showToast(`Revoked grant: ${grant.label}`)
            render(await api("/v1/status"))
          } catch (error) {
            showToast(error.message, true)
          }
        })
        item.append(rm)
        list.append(item)
      }
      grantsBanner.replaceChildren(head, list)
    }
  }
}

function renderUrgentBanner(data) {
  const pending = data.approvals.filter((item) => item.status === "pending")
  const badge = el("tab-approvals-badge")
  badge.textContent = String(pending.length)
  badge.hidden = pending.length === 0

  const banner = el("urgent-approvals")
  if (!pending.length) {
    banner.hidden = true
    banner.replaceChildren()
    return
  }
  banner.hidden = false
  const textWrap = node("div", undefined, "urgent-banner-text")
  textWrap.append(
    node("span", `${pending.length} pending approval request${pending.length > 1 ? "s" : ""} awaiting review`, "urgent-banner-title"),
    node("span", `Next expiry: ${formatRemaining(pending[0].expires)} · ${pending[0].client}`, "muted"),
  )
  const btn = node("button", "Review Approval Queue", "btn btn-approve btn-sm")
  btn.type = "button"
  btn.addEventListener("click", () => switchTab("approvals"))
  banner.replaceChildren(textWrap, btn)
}

function renderSecurityAlerts(data) {
  const wrap = el("security-alerts")
  if (!wrap) return
  const sessions = (data.tainted_sessions || []).filter((item) => {
    const st = item.state || {}
    return st.circuit_breaker_tripped || st.injection_suspected || (st.untrusted_input && st.sensitive_data)
  })
  if (!sessions.length) {
    wrap.hidden = true
    wrap.replaceChildren()
    return
  }
  wrap.hidden = false
  wrap.replaceChildren(
    ...sessions.map((item) => {
      const st = item.state || {}
      const isBreaker = Boolean(st.circuit_breaker_tripped)
      const isInjection = Boolean(st.injection_suspected)
      const isTrifecta = Boolean(st.untrusted_input && st.sensitive_data)
      const card = node("div", undefined, isBreaker || isInjection ? "alert-banner alert-banner-critical" : "alert-banner alert-banner-warn")
      const textCol = node("div", undefined, "alert-banner-text")
      const badges = node("div", undefined, "approval-badges")
      if (isBreaker) badges.append(node("span", "CIRCUIT BREAKER", "decision-badge badge-block"))
      if (isInjection) badges.append(node("span", "PROMPT INJECTION SIGNAL", "decision-badge badge-block"))
      if (isTrifecta) badges.append(node("span", "LETHAL TRIFECTA", "decision-badge badge-review"))
      badges.append(node("span", `${item.client} · session:${item.session.slice(0, 18)}`, "chip"))
      textCol.append(badges)
      const detailText = st.circuit_breaker_reason
        || (st.injection_signals && st.injection_signals[0])
        || "Session ingested external content and accessed sensitive local data; outbound and mutating actions are escalated."
      textCol.append(node("span", detailText, "alert-banner-detail"))

      const resetBtn = node("button", isBreaker ? "Reset Circuit Breaker" : "Clear Session Taint", "btn btn-ghost btn-sm")
      resetBtn.type = "button"
      resetBtn.addEventListener("click", async () => {
        resetBtn.disabled = true
        try {
          await api("/v1/sessions/reset", {
            client: item.client,
            instance: item.instance,
            session: item.session,
          })
          showToast(`Cleared session safety state for ${item.session.slice(0, 18)}`)
          render(await api("/v1/status"))
        } catch (error) {
          showToast(error.message, true)
          resetBtn.disabled = false
        }
      })
      card.append(textCol, resetBtn)
      return card
    }),
  )
}

function renderTelemetryChart(data) {
  const wrap = el("telemetry-chart")
  const buckets = data.stats?.hourly_24h || []
  if (!buckets.length) {
    wrap.replaceChildren(node("div", "No hourly telemetry available yet.", "empty-state"))
    return
  }

  const width = 760
  const height = 180
  const pad = { top: 14, right: 12, bottom: 26, left: 32 }
  const plotW = width - pad.left - pad.right
  const plotH = height - pad.top - pad.bottom
  const totals = buckets.map((b) => b.allow + b.approval_required + b.block + b.other)
  const maxVal = Math.max(4, ...totals)

  const svg = svgNode("svg", { viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": "24-hour event counts" }, "telemetry-svg")

  for (const frac of [0, 0.5, 1]) {
    const y = pad.top + plotH - frac * plotH
    svg.append(svgNode("line", { x1: pad.left, y1: y, x2: width - pad.right, y2: y }, "chart-gridline"))
    const label = svgNode("text", { x: pad.left - 6, y: y + 3, "text-anchor": "end" }, "chart-axis-label")
    label.textContent = String(Math.round(maxVal * frac))
    svg.append(label)
  }

  const step = plotW / buckets.length
  const barW = Math.max(8, step * 0.62)

  buckets.forEach((bucket, index) => {
    const x = pad.left + index * step + (step - barW) / 2
    const total = totals[index]
    const group = svgNode("g")
    const title = svgNode("title")
    title.textContent = `${bucket.hour_utc} UTC — Total: ${total} (Allow: ${bucket.allow}, Review: ${bucket.approval_required}, Block: ${bucket.block}, Lifecycle: ${bucket.other})`
    group.append(title)

    if (total === 0) {
      group.append(svgNode("rect", { x, y: pad.top + plotH - 3, width: barW, height: 3, rx: 1.5 }, "bar-empty"))
    } else {
      let yCursor = pad.top + plotH
      const segments = [
        ["other", "bar-other"],
        ["allow", "bar-allow"],
        ["approval_required", "bar-review"],
        ["block", "bar-block"],
      ]
      for (const [key, cls] of segments) {
        const count = bucket[key]
        if (!count) continue
        const segH = Math.max(2, (count / maxVal) * plotH)
        yCursor -= segH
        group.append(svgNode("rect", { x, y: yCursor, width: barW, height: segH, rx: 1.5 }, cls))
      }
    }

    if (index % 4 === 0 || index === buckets.length - 1) {
      const axis = svgNode("text", { x: x + barW / 2, y: height - 8, "text-anchor": "middle" }, "chart-axis-label")
      axis.textContent = bucket.hour_utc
      group.append(axis)
    }
    svg.append(group)
  })

  wrap.replaceChildren(svg)
}

function renderClientBreakdown(data) {
  const byClient = data.stats?.by_client_24h || {}
  const rows = data.clients.map((client) => {
    const instances = data.instances.filter((item) => item.client === client)
    const recent = instances.some((item) => item.connectivity === "recent activity")
    const dotClass = recent ? "dot-online" : instances.length ? "dot-stale" : "dot-offline"
    const metrics = byClient[client] || { total: 0, allow: 0, approval_required: 0, block: 0 }

    const row = node("div", undefined, "client-row client-row-clickable")
    row.title = `Click to filter Live Activity Stream to ${client}`
    row.addEventListener("click", () => {
      const filterEl = el("filter")
      if (!filterEl) return
      filterEl.value = filterEl.value === client ? "" : client
      loadAgentEvents(filterEl.value)
      el("events")?.scrollIntoView({ behavior: "smooth", block: "nearest" })
    })
    const left = node("div", undefined, "client-name-wrap")
    left.append(node("span", undefined, `status-dot ${dotClass}`), node("span", client, "client-name"))

    const right = node("div", undefined, "mini-metrics")
    right.append(
      node("span", `A:${metrics.allow}`, "mini-pill mini-allow"),
      node("span", `R:${metrics.approval_required}`, "mini-pill mini-review"),
      node("span", `B:${metrics.block}`, "mini-pill mini-block"),
    )
    row.append(left, right)
    return row
  })
  el("client-breakdown").replaceChildren(...rows)
}

function buildEventRow(event) {
  const decision = event.body?.decision
  const effect = decision?.decision || ""
  const isShadow = Boolean(decision?.shadow_audit || decision?.observed_only || event.body?.observed_only)
  const rowTone =
    effect === "allow"
      ? "event-row-allow"
      : effect === "approval_required"
        ? "event-row-review"
        : effect === "block"
          ? "event-row-block"
          : "event-row-lifecycle"

  const badgeClass =
    effect === "allow"
      ? "badge-allow"
      : effect === "approval_required"
        ? "badge-review"
        : effect === "block"
          ? "badge-block"
          : "badge-neutral"

  const badgeLabel = isShadow && effect
    ? (effect === "approval_required"
      ? "AUDIT · WOULD REVIEW"
      : effect === "block"
        ? "AUDIT · WOULD BLOCK"
        : "OBSERVED · OK")
    : effect === "approval_required"
      ? "REVIEW"
      : effect
        ? effect.toUpperCase()
        : event.kind

  const row = node("article", undefined, `event-row ${rowTone}`)
  const top = node("div", undefined, "event-top")
  const left = node("div", undefined, "event-left")
  left.append(
    node("span", badgeLabel, `decision-badge ${badgeClass}`),
    node("span", event.client, "chip"),
  )
  if (isShadow) {
    left.append(node("span", "observe-only", "chip"))
  }
  if (event.session) {
    left.append(node("span", `session:${event.session.slice(0, 18)}`, "chip"))
  }
  if (decision?.session_risk_score > 0) {
    left.append(node("span", `denial-score:${decision.session_risk_score}`, "chip chip-risk"))
  }
  const taintFlags = decision?.taint?.flags || []
  if (taintFlags.includes("circuit_breaker_tripped")) {
    left.append(node("span", "CIRCUIT BREAKER", "chip chip-risk"))
  }
  if (taintFlags.includes("injection_suspected") || event.kind === "security.prompt_injection_detected") {
    left.append(node("span", "PROMPT INJECTION", "chip chip-risk"))
  } else if (taintFlags.includes("lethal_trifecta")) {
    left.append(node("span", "LETHAL TRIFECTA", "chip chip-warn"))
  }
  const staticBadges = decision?.static_analysis?.badges || []
  for (const badge of staticBadges.slice(0, 2)) {
    const sev = decision?.static_analysis?.max_severity
    left.append(node("span", badge, sev === "critical" ? "chip chip-risk" : "chip chip-warn"))
  }
  if (decision?.auto_allow_source) {
    const label = decision.auto_allow_source.startsWith("scoped_grant:") ? "SCOPED GRANT" : "EVERYDAY PRESET"
    left.append(node("span", label, "chip chip-warn"))
  }
  const eventReviewCtx = decision?.review_context
  if (eventReviewCtx && Array.isArray(eventReviewCtx.tags) && eventReviewCtx.tags.length) {
    for (const tag of eventReviewCtx.tags.slice(0, 2)) {
      const tagTone = tag.tone === "suspicious" ? "chip-risk" : tag.tone === "sensitive" ? "chip-warn" : "chip-boundary"
      left.append(node("span", tag.label, `chip ${tagTone}`))
    }
  }

  const headline = summarizeAction(event.body?.action) || event.body?.native_tool_name || event.kind
  left.append(node("span", headline, "action-headline"))

  const right = node("div", undefined, "event-right")
  right.append(node("span", formatTime(event.timestamp)))
  top.append(left, right)
  row.append(top)

  if (decision?.reason) {
    row.append(node("div", decision.reason, "event-reason"))
  }

  if (isShadow && (effect === "approval_required" || effect === "block")) {
    row.append(
      node(
        "div",
        "ℹ Observed from desktop session log (already executed — audit finding only, no approval action needed).",
        "muted",
      ),
    )
  }

  if (Array.isArray(decision?.warnings) && decision.warnings.length) {
    for (const w of decision.warnings) {
      row.append(node("div", `⚠ ${w}`, "event-warning"))
    }
  }

  if (decision?.unprotected_cwd) {
    const recoverRow = node("div", undefined, "event-recover")
    const protectBtn = node("button", `+ Protect Folder (${decision.unprotected_cwd})`, "btn btn-primary btn-sm")
    protectBtn.type = "button"
    protectBtn.addEventListener("click", async () => {
      protectBtn.disabled = true
      try {
        const installed = snapshot?.health?.installed_agents || {}
        const hooks = ["codex", "claude-code", "opencode", "deepseek-harness"].filter((slug) => installed[slug]?.installed)
        const res = await api("/v1/config/projects", {
          root: decision.unprotected_cwd,
          install_hooks: hooks.length ? hooks : [event.client],
        })
        showToast(`Protected folder ${res.project_id}! Restart ${event.client} in that folder if needed.`)
        render(await api("/v1/status"))
      } catch (error) {
        showToast(error.message, true)
        protectBtn.disabled = false
      }
    })
    recoverRow.append(protectBtn)
    row.append(recoverRow)
  }

  const details = node("details")
  if (expandedEvents.has(event.id)) details.open = true
  details.addEventListener("toggle", () => {
    if (details.open) expandedEvents.add(event.id)
    else expandedEvents.delete(event.id)
  })
  details.append(
    node("summary", "Inspect event payload"),
    node("pre", JSON.stringify(event.body, null, 2), "code-block"),
  )
  row.append(details)
  return row
}

async function loadAgentEvents(client) {
  const seq = ++agentEventsSeq
  if (!client) {
    agentFilteredEvents = { client: "", items: null }
    renderEvents()
    return
  }
  renderEvents()
  try {
    const items = await api(`/v1/events?client=${encodeURIComponent(client)}&limit=200`)
    if (seq !== agentEventsSeq) return
    if (Array.isArray(items)) {
      agentFilteredEvents = { client, items }
      renderEvents()
    }
  } catch (error) {
    if (seq === agentEventsSeq) showToast(error.message, true)
  }
}

function renderEvents() {
  if (!snapshot) return
  const agentFilter = el("filter").value
  const q = searchQuery.trim().toLowerCase()
  const sourceEvents =
    agentFilter && agentFilteredEvents.client === agentFilter && Array.isArray(agentFilteredEvents.items)
      ? agentFilteredEvents.items
      : snapshot.events

  const filtered = sourceEvents.filter((event) => {
    if (agentFilter && event.client !== agentFilter) return false
    const effect = event.body?.decision?.decision || ""
    if (activeDecision && effect !== activeDecision) return false
    if (q) {
      const hay = JSON.stringify({
        client: event.client,
        session: event.session,
        kind: event.kind,
        body: event.body,
      }).toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })

  const container = el("events")
  if (!filtered.length) {
    container.replaceChildren(node("div", "No matching events recorded.", "empty-state"))
    return
  }

  if (!groupBySession) {
    container.replaceChildren(...filtered.map(buildEventRow))
    return
  }

  const groups = new Map()
  for (const event of filtered) {
    const key = `${event.client}::${event.session || "(no-session)"}`
    if (!groups.has(key)) {
      groups.set(key, { client: event.client, session: event.session || "(no-session)", events: [] })
    }
    groups.get(key).events.push(event)
  }

  container.replaceChildren(
    ...Array.from(groups.values()).map((group) => {
      const box = node("div", undefined, "session-group")
      const header = node("div", undefined, "session-group-header")
      header.append(
        node("span", `${group.client} · session ${group.session}`, "session-group-title"),
        node("span", `${group.events.length} event${group.events.length > 1 ? "s" : ""}`),
      )
      box.append(header, ...group.events.map(buildEventRow))
      return box
    }),
  )
}

function renderApprovals(data) {
  const container = el("approvals")
  if (!data.approvals.length) {
    container.replaceChildren(node("div", "All clear — no pending or active approvals.", "empty-state"))
    return
  }

  container.replaceChildren(
    ...data.approvals.map((approval) => {
      const req = approval.body?.request || {}
      const action = req.action || {}
      const reason = approval.body?.reason || "Requires explicit human review"
      const preview = extractPreview(action)
      const isApproved = approval.status === "approved"

      const card = node("article", undefined, isApproved ? "approval-card approval-card-approved" : "approval-card")

      const top = node("div", undefined, "approval-top")
      const badges = node("div", undefined, "approval-badges")
      badges.append(
        node("span", approval.status.toUpperCase(), `decision-badge ${isApproved ? "badge-allow" : "badge-review"}`),
        node("span", approval.client, "chip"),
      )
      if (approval.session) badges.append(node("span", `session:${approval.session.slice(0, 20)}`, "chip"))
      if (action.kind) badges.append(node("span", action.kind, "chip"))

      const countdown = node("span", formatRemaining(approval.expires), "approval-countdown")
      countdown.dataset.expires = String(approval.expires)
      top.append(badges, countdown)
      card.append(top)

      const reviewCtx = approval.body?.review_context
      if (reviewCtx && Array.isArray(reviewCtx.tags) && reviewCtx.tags.length) {
        const isSuspicious = reviewCtx.category === "suspicious"
        const hasSensitive = reviewCtx.tags.some((t) => t.tone === "sensitive")
        const boxTone = isSuspicious
          ? "review-context-suspicious"
          : hasSensitive
            ? "review-context-sensitive"
            : "review-context-boundary"
        const ctxBox = node("div", undefined, `review-context-box ${boxTone}`)
        const tagRow = node("div", undefined, "approval-badges")
        const catClass = isSuspicious ? "badge-block" : hasSensitive ? "badge-review" : "badge-boundary"
        tagRow.append(
          node("span", (reviewCtx.category_label || "Boundary Check").toUpperCase(), `decision-badge ${catClass}`),
        )
        for (const tag of reviewCtx.tags) {
          const pillTone = tag.tone === "suspicious"
            ? "review-tag-suspicious"
            : tag.tone === "sensitive"
              ? "review-tag-sensitive"
              : "review-tag-boundary"
          tagRow.append(node("span", tag.label, `review-tag ${pillTone}`))
        }
        ctxBox.append(tagRow)
        if (reviewCtx.summary) {
          ctxBox.append(node("div", reviewCtx.summary, "review-context-summary"))
        }
        card.append(ctxBox)
      }

      card.append(
        node("div", summarizeAction(action) || "Tool invocation", "action-headline"),
        node("div", reason, "event-reason"),
      )

      const pathVal = action.arguments?.path || action.arguments?.file_path
      const cwdVal = action.arguments?.cwd
      if (pathVal || cwdVal) {
        const metaRow = node("div", undefined, "approval-badges")
        if (pathVal) metaRow.append(node("span", `path: ${Array.isArray(pathVal) ? pathVal.join(", ") : pathVal}`, "chip"))
        if (cwdVal) metaRow.append(node("span", `cwd: ${cwdVal}`, "chip"))
        card.append(metaRow)
      }

      const taintInfo = approval.body?.taint
      if (taintInfo && ((taintInfo.warnings && taintInfo.warnings.length) || (taintInfo.flags && taintInfo.flags.length))) {
        const taintBox = node("div", undefined, "signal-box signal-box-critical")
        taintBox.append(node("div", "Prompt-Injection & Session Taint Warning", "signal-box-title"))
        const flagRow = node("div", undefined, "approval-badges")
        for (const flag of taintInfo.flags || []) {
          flagRow.append(node("span", flag.replace(/_/g, " ").toUpperCase(), "decision-badge badge-block"))
        }
        if (flagRow.childElementCount) taintBox.append(flagRow)
        for (const warn of taintInfo.warnings || []) {
          taintBox.append(node("div", warn, "signal-detail"))
        }
        for (const sig of (taintInfo.injection_signals || []).slice(0, 3)) {
          taintBox.append(node("div", `Signal: ${sig}`, "signal-detail"))
        }
        card.append(taintBox)
      }

      const staticInfo = approval.body?.static_analysis
      if (staticInfo && Array.isArray(staticInfo.findings) && staticInfo.findings.length) {
        const sev = staticInfo.max_severity || "medium"
        const capBox = node("div", undefined, sev === "critical" ? "signal-box signal-box-critical" : "signal-box signal-box-warn")
        capBox.append(node("div", `Static & AST Capability Signals (${staticInfo.summary || staticInfo.findings.length})`, "signal-box-title"))
        const badgeRow = node("div", undefined, "approval-badges")
        for (const finding of staticInfo.findings) {
          const cls = finding.severity === "critical" ? "badge-block" : finding.severity === "high" ? "badge-review" : "badge-neutral"
          badgeRow.append(node("span", finding.badge, `decision-badge ${cls}`))
        }
        capBox.append(badgeRow)
        for (const finding of staticInfo.findings.slice(0, 4)) {
          capBox.append(node("div", `• ${finding.detail}`, "signal-detail"))
        }
        card.append(capBox)
      }

      const warningsList = approval.body?.warnings || []
      if (warningsList.length) {
        const warnBox = node("div", undefined, "signal-box signal-box-warn")
        warnBox.append(node("div", "Safety Override Notice", "signal-box-title"))
        for (const w of warningsList) {
          warnBox.append(node("div", `⚠ ${w}`, "signal-detail"))
        }
        card.append(warnBox)
      }

      if (preview) {
        const previewWrap = node("div")
        previewWrap.append(
          node("div", preview.label, "approval-preview-label"),
          preview.isDiff ? buildDiffBlock(preview.text) : node("pre", preview.text, "code-block"),
        )
        card.append(previewWrap)
      }

      const scopeOptions = Array.isArray(approval.body?.eligible_scopes) && approval.body.eligible_scopes.length
        ? approval.body.eligible_scopes
        : [{ scope: "once", label: "Approve once", warning: "Allows only this exact action once." }]
      const scopedExtra = scopeOptions.filter((opt) => opt.scope !== "once")
      if (scopedExtra.length && approval.status === "pending") {
        const note = node("div", `ℹ Scoped grant notice: ${scopedExtra[0].warning}`, "scope-warning-note")
        card.append(note)
      }

      const details = node("details")
      details.append(
        node("summary", "Inspect full redacted approval JSON"),
        node("pre", JSON.stringify(approval.body, null, 2), "code-block"),
      )
      card.append(details)

      const footer = node("div", undefined, "approval-footer")
      const idRow = node("div", undefined, "approval-id-row")
      idRow.append(node("span", `ID: ${approval.id}`))
      const copyBtn = node("button", "Copy ID", "btn btn-ghost btn-sm")
      copyBtn.type = "button"
      copyBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(approval.id)
          showToast("Approval ID copied to clipboard")
        } catch {
          showToast("Could not access clipboard", true)
        }
      })
      idRow.append(copyBtn)

      const actions = node("div", undefined, "approval-actions")
      for (const opt of scopeOptions) {
        const button = node("button", opt.label, opt.scope === "once" ? "btn btn-approve btn-sm" : "btn btn-scoped btn-sm")
        button.type = "button"
        button.title = opt.warning || ""
        button.disabled = approval.status !== "pending"
        button.addEventListener("click", async () => {
          button.disabled = true
          try {
            await api(`/v1/approvals/${approval.id}/resolve`, { choice: "approved", scope: opt.scope })
            showToast(opt.scope === "once" ? "Approved exact action" : `Approved & activated: ${opt.label}`)
            render(await api("/v1/status"))
          } catch (error) {
            showToast(error.message, true)
            button.disabled = false
          }
        })
        actions.append(button)
      }
      const rejectBtn = node("button", "Reject", "btn btn-reject btn-sm")
      rejectBtn.type = "button"
      rejectBtn.disabled = approval.status !== "pending"
      rejectBtn.addEventListener("click", async () => {
        rejectBtn.disabled = true
        try {
          await api(`/v1/approvals/${approval.id}/resolve`, { choice: "rejected" })
          showToast("Approval request rejected")
          render(await api("/v1/status"))
        } catch (error) {
          showToast(error.message, true)
          rejectBtn.disabled = false
        }
      })
      actions.append(rejectBtn)

      footer.append(idRow, actions)
      card.append(footer)
      return card
    }),
  )
}

function renderHealthCheck(data) {
  const wrap = el("health-check-view")
  const pill = el("health-summary-pill")
  if (!wrap || !pill) return
  const health = data.health || { projects: [], issues_count: 0 }
  const projects = health.projects || []

  if (health.issues_count > 0) {
    pill.className = "status-pill status-warn"
    pill.textContent = `${health.issues_count} hook issue${health.issues_count > 1 ? "s" : ""} found`
  } else if (projects.some((p) => p.any_verified)) {
    pill.className = "status-pill status-online"
    pill.textContent = "Protection verified"
  } else if (projects.some((p) => p.any_hooked)) {
    pill.className = "status-pill status-warn"
    pill.textContent = "Hooks installed (run a tool to verify)"
  } else {
    pill.className = "status-pill status-warn"
    pill.textContent = "No agent hooks installed yet"
  }

  if (!projects.length) {
    wrap.replaceChildren(node("div", "No protected folders configured yet.", "empty-state"))
    return
  }

  const statusMeta = {
    verified: ["VERIFIED", "badge-allow"],
    installed: ["INSTALLED", "badge-neutral"],
    manual_setup: ["HELPER READY", "badge-review"],
    observing_desktop: ["OBSERVING (DESKTOP)", "badge-neutral"],
    awaiting_tool_call: ["AWAITING TEST", "badge-review"],
    needs_trust: ["NEEDS /hooks TRUST", "badge-review"],
    stale_path: ["STALE PATH", "badge-block"],
    missing_pre_tool_hook: ["BROKEN HOOK", "badge-block"],
    missing_entrypoint: ["MISSING ENTRYPOINT", "badge-block"],
    malformed: ["MALFORMED", "badge-block"],
    missing_grant: ["NO GRANT", "badge-block"],
    folder_missing: ["MISSING FOLDER", "badge-block"],
    not_installed: ["NOT HOOKED", "badge-neutral"],
  }

  wrap.replaceChildren(
    ...projects.map((proj) => {
      const card = node("article", undefined, "health-card")
      const head = node("div", undefined, "kv-head")
      head.append(node("h3", proj.project_id))
      const btnRow = node("div", undefined, "approval-actions")

      const testBtn = node("button", "Test Protection", "btn btn-ghost btn-sm")
      testBtn.type = "button"
      testBtn.addEventListener("click", async () => {
        testBtn.disabled = true
        try {
          const res = await api("/v1/health/test", { project_id: proj.project_id })
          showToast(`Self-test for ${proj.project_id}: ${res.result?.decision?.toUpperCase() || "OK"}`)
          render(await api("/v1/status"))
        } catch (error) {
          showToast(error.message, true)
        } finally {
          testBtn.disabled = false
        }
      })

      const repairBtn = node("button", "Install / Repair Hooks", "btn btn-primary btn-sm")
      repairBtn.type = "button"
      repairBtn.addEventListener("click", async () => {
        repairBtn.disabled = true
        try {
          const installed = health.installed_agents || {}
          const configuredClients = new Set(data.clients || [])
          const hookable = ["codex", "claude-code", "opencode", "deepseek-harness"]
          const targets = hookable.filter(
            (slug) => installed[slug]?.installed || (proj.hooks?.[slug] && proj.hooks[slug].status !== "not_installed"),
          )
          const fallback = hookable.filter((slug) => configuredClients.has(slug))
          const res = await api("/v1/health/repair", {
            project_id: proj.project_id,
            agents: targets.length ? targets : (fallback.length ? fallback : ["codex", "claude-code", "opencode", "deepseek-harness"]),
          })
          const summary = Object.entries(res.hooks || {}).map(([k, v]) => `${k}: ${v}`).join(", ")
          showToast(`Hooks updated for ${proj.project_id} (${summary})`)
          render(await api("/v1/status"))
        } catch (error) {
          showToast(error.message, true)
        } finally {
          repairBtn.disabled = false
        }
      })

      btnRow.append(testBtn, repairBtn)
      head.append(btnRow)
      card.append(head, node("div", proj.root, "kv-path"))

      const configuredClients = new Set(data.clients || [])
      for (const [slug, info] of Object.entries(proj.hooks || {})) {
        if (info.status === "not_installed" && !info.agent_installed && !configuredClients.has(slug)) continue
        const [label, cls] = statusMeta[info.status] || [info.status.toUpperCase(), "badge-neutral"]
        const row = node("div", undefined, "health-agent-row")
        const top = node("div", undefined, "approval-badges")
        top.append(node("span", slug, "chip"), node("span", label, `decision-badge ${cls}`))
        row.append(top, node("div", info.hint, "muted"))
        card.append(row)
      }
      return card
    }),
  )
}

function renderAgentsAndPolicies(data) {
  renderHealthCheck(data)
  el("agents").replaceChildren(
    ...data.clients.map((client) => {
      const instances = data.instances.filter((item) => item.client === client)
      const recent = instances.some((item) => item.connectivity === "recent activity")
      const statusText = recent ? "Active" : instances.length ? "Stale" : "Unobserved"
      const badgeCls = recent ? "badge-allow" : instances.length ? "badge-review" : "badge-neutral"

      const card = node("article", undefined, "agent-card")
      const head = node("div", undefined, "agent-card-head")
      head.append(node("h3", client), node("span", statusText, `decision-badge ${badgeCls}`))
      card.append(head)

      if (!instances.length) {
        card.append(node("p", "No adapter telemetry received yet.", "muted"))
      } else {
        for (const item of instances) {
          card.append(
            node("div", `${item.id}`, "action-headline"),
            node("p", `Last seen: ${formatDateTime(item.seen)}`, "muted"),
          )
          const caps = node("div", undefined, "cap-list")
          for (const [k, v] of Object.entries(item.capabilities || {})) {
            caps.append(node("span", `${k}: ${v}`, "chip"))
          }
          if (caps.childElementCount) card.append(caps)
        }
      }
      return card
    }),
  )

  const projectEntries = Object.entries(data.projects || {})
  el("projects-view").replaceChildren(
    ...projectEntries.map(([name, info]) => {
      const item = node("div", undefined, "kv-item")
      const head = node("div", undefined, "kv-head")
      head.append(node("h3", name))
      if (projectEntries.length > 1) {
        const removeBtn = node("button", "Unprotect & Clean Hooks", "btn btn-reject btn-sm")
        removeBtn.type = "button"
        removeBtn.addEventListener("click", async () => {
          removeBtn.disabled = true
          try {
            await api("/v1/config/projects/remove", { project_id: name, remove_hooks: true })
            showToast(`Removed protected folder ${name} and cleaned Guardian hooks`)
            render(await api("/v1/status"))
          } catch (error) {
            showToast(error.message, true)
            removeBtn.disabled = false
          }
        })
        head.append(removeBtn)
      }
      item.append(head, node("div", info.root || "", "kv-path"))
      if (info.profile) {
        item.append(node("span", `profile: ${info.profile}`, "chip"))
      }
      return item
    }),
  )

  const defaultTrusted = data.policies?.default?.trusted_destinations || []
  const domainsWrap = el("trusted-domains-view")
  if (!defaultTrusted.length) {
    domainsWrap.replaceChildren(node("span", "No trusted domains allowlisted yet (all external HTTPS downloads require approval).", "muted"))
  } else {
    domainsWrap.replaceChildren(
      ...defaultTrusted.map((domain) => {
        const pill = node("span", undefined, "domain-chip")
        pill.append(node("span", domain))
        const rm = node("button", "×", "chip-remove")
        rm.type = "button"
        rm.title = `Remove ${domain}`
        rm.addEventListener("click", async () => {
          try {
            await api("/v1/config/trusted-destinations", { profile: "default", remove: domain })
            showToast(`Removed ${domain} from trusted destinations`)
            render(await api("/v1/status"))
          } catch (error) {
            showToast(error.message, true)
          }
        })
        pill.append(rm)
        return pill
      }),
    )
  }

  const suggestedWrap = el("suggested-domains-view")
  if (suggestedWrap) {
    const suggestions = ["arxiv.org", "docs.python.org", "github.com", "openreview.net", "wikipedia.org"]
      .filter((d) => !defaultTrusted.includes(d))
    if (!suggestions.length) {
      suggestedWrap.replaceChildren()
    } else {
      const chips = [node("span", "Quick add:", "muted")]
      for (const domain of suggestions) {
        const btn = node("button", `+ ${domain}`, "btn btn-ghost btn-sm")
        btn.type = "button"
        btn.addEventListener("click", async () => {
          try {
            await api("/v1/config/trusted-destinations", { profile: "default", add: domain })
            showToast(`Added ${domain} to trusted domains`)
            render(await api("/v1/status"))
          } catch (error) {
            showToast(error.message, true)
          }
        })
        chips.push(btn)
      }
      suggestedWrap.replaceChildren(...chips)
    }
  }

  const profileEntries = Object.entries(data.policies || {})
  el("profiles-view").replaceChildren(
    ...profileEntries.map(([name, prof]) => {
      const card = node("div", undefined, "profile-card")
      card.append(node("h3", name))
      const chips = node("div", undefined, "cap-list")
      chips.append(
        node("span", `block_threshold: ${prof.block_threshold ?? 8}`, "chip"),
        node("span", `trusted_destinations: ${(prof.trusted_destinations || []).length}`, "chip"),
        node("span", `custom_rules: ${(prof.rules || []).length}`, "chip"),
      )
      card.append(chips)
      for (const rule of prof.rules || []) {
        const row = node("div", undefined, "rule-row")
        row.append(
          node("span", `${rule.id} (${rule.kind || "any"})`),
          node("span", rule.pattern),
          node("span", rule.effect, `decision-badge ${rule.effect === "block" ? "badge-block" : "badge-review"}`),
        )
        card.append(row)
      }
      return card
    }),
  )

  el("policies").textContent = JSON.stringify({ profiles: data.policies, projects: data.projects }, null, 2)
}

function syncSelectClients(selectEl, clients) {
  const current = selectEl.value
  const existingValues = Array.from(selectEl.options).map((o) => o.value)
  const expectedValues = ["", ...clients]
  if (existingValues.join("|") === expectedValues.join("|")) return
  selectEl.replaceChildren(
    node("option", "All agents"),
    ...clients.map((client) => {
      const option = node("option", client)
      option.value = client
      return option
    }),
  )
  selectEl.firstChild.value = ""
  selectEl.value = expectedValues.includes(current) ? current : ""
}

function renderAnalysisStatus(data) {
  const info = data.analysis || {}
  const keyConfigured = Boolean(info.api_key_configured)
  const providerEl = el("analysis-provider")
  if (!analysisProviderTouched && providerEl) {
    providerEl.value = keyConfigured ? "ollama_cloud" : "local_digest"
  }
  const provider = providerEl ? providerEl.value : "ollama_cloud"
  const pill = el("analysis-key-status")
  if (provider === "local_digest") {
    pill.className = "status-pill status-online"
    el("analysis-key-label").textContent = "Offline Local Digest Ready"
    el("analysis-setup-hint").hidden = true
  } else if (provider === "local_ollama") {
    pill.className = "status-pill status-online"
    el("analysis-key-label").textContent = "Local Ollama (No Key Needed)"
    el("analysis-setup-hint").hidden = true
  } else {
    pill.className = keyConfigured ? "status-pill status-online" : "status-pill status-warn"
    el("analysis-key-label").textContent = keyConfigured ? "OLLAMA_API_KEY ready" : "OLLAMA_API_KEY missing"
    el("analysis-setup-hint").hidden = keyConfigured
  }
  if (!analysisModelTouched) {
    el("analysis-model").value = provider === "local_ollama" ? "llama3.2" : (info.default_model || "glm-5.3-flash")
  }
}

function renderMode(mode, modeUntil = null) {
  const active = mode || "normal"
  const switcher = el("mode-switcher")
  switcher.hidden = false
  for (const btn of switcher.querySelectorAll(".mode-btn")) {
    const isTimed = Boolean(btn.dataset.duration)
    const matched = active === "paused"
      ? (btn.dataset.mode === "paused" && (modeUntil ? isTimed : !isTimed))
      : btn.dataset.mode === active
    btn.classList.toggle("is-active", matched)
  }
}

function renderPreset(preset) {
  const active = preset || "everyday"
  const switcher = el("preset-switcher")
  if (!switcher) return
  switcher.hidden = false
  for (const btn of switcher.querySelectorAll(".preset-btn")) {
    btn.classList.toggle("is-active", btn.dataset.preset === active)
  }
}

function render(data) {
  snapshot = data
  el("last-sync").textContent = `Synced ${formatTime(Date.now() / 1000)}`
  el("last-sync").hidden = false
  el("refresh-btn").hidden = false
  renderMode(data.mode, data.mode_until)
  renderPreset(data.preset)

  syncSelectClients(el("filter"), data.clients)
  syncSelectClients(el("analysis-client"), data.clients)

  renderKpis(data)
  renderPauseAndPresetBanners(data)
  renderUrgentBanner(data)
  renderSecurityAlerts(data)
  renderTelemetryChart(data)
  renderClientBreakdown(data)
  renderEvents()
  const selectedAgent = el("filter")?.value || ""
  if (selectedAgent) {
    loadAgentEvents(selectedAgent)
  }
  renderApprovals(data)
  renderAgentsAndPolicies(data)
  renderAnalysisStatus(data)
}

async function runTrajectoryAnalysis(dryRun) {
  const periodSelect = el("analysis-period").value
  const period = periodSelect === "custom" ? el("analysis-custom-period").value.trim() : periodSelect
  const client = el("analysis-client").value || null
  const provider = el("analysis-provider")?.value || "ollama_cloud"
  const model = el("analysis-model").value.trim() || (provider === "local_ollama" ? "llama3.2" : "glm-5.3-flash")

  if (!period) {
    el("analysis-error").textContent = "Enter a custom lookback period (e.g. 24h, 7d, 90m)."
    return
  }

  const runBtn = el("analysis-run-btn")
  const dryBtn = el("analysis-dryrun-btn")
  const copyBtn = el("analysis-copy-btn")
  runBtn.disabled = true
  dryBtn.disabled = true
  el("analysis-error").textContent = ""
  el("analysis-output").textContent = dryRun
    ? "Building redacted trajectory preview…"
    : provider === "local_digest"
      ? `Building instant local safety digest (${period})…`
      : `Analyzing trajectories (${period}) with ${provider === "local_ollama" ? "Local Ollama" : "Ollama Cloud"} model ${model}…`

  try {
    const result = await api("/v1/analysis/trajectories", {
      provider: dryRun && provider === "local_digest" ? "ollama_cloud" : provider,
      period,
      client,
      model,
      dry_run: dryRun,
    })
    lastAnalysisText = result.analysis || ""
    el("analysis-output").textContent = lastAnalysisText
    copyBtn.disabled = !lastAnalysisText

    const meta = el("analysis-status")
    meta.hidden = false
    const badgeText = result.dry_run
      ? "DRY RUN PREVIEW"
      : result.provider === "local_digest"
        ? "LOCAL INSTANT DIGEST"
        : result.provider === "local_ollama"
          ? "LOCAL OLLAMA REPORT"
          : "OLLAMA CLOUD REPORT"
    meta.replaceChildren(
      node("span", badgeText, `decision-badge ${result.dry_run ? "badge-neutral" : "badge-allow"}`),
      node("span", `model: ${result.model}`, "chip"),
      node("span", `period: ${result.period}`, "chip"),
      node("span", `scope: ${result.client || "all agents"}`, "chip"),
      node("span", `generated: ${formatTime(result.generated_at)}`, "chip"),
    )
    showToast(result.dry_run ? "Generated redacted trajectory preview" : "Safety analysis complete")
  } catch (error) {
    el("analysis-error").textContent = error.message
    el("analysis-output").textContent = "Analysis could not be completed. See error above."
    showToast(error.message, true)
  } finally {
    runBtn.disabled = false
    dryBtn.disabled = false
  }
}

function stopPolling() {
  if (pollTimer) {
    clearInterval(pollTimer)
    pollTimer = null
  }
}

function showLockedGate() {
  stopPolling()
  el("console").hidden = true
  el("login-gate").hidden = false
  el("last-sync").hidden = true
  el("refresh-btn").hidden = true
  el("mode-switcher").hidden = true
  if (el("preset-switcher")) el("preset-switcher").hidden = true
  setConnection("status-warn", "Locked")
}

async function pollStatus() {
  if (pollInFlight) return
  pollInFlight = true
  try {
    render(await api("/v1/status"))
    setConnection("status-online", "Guardian online")
  } catch (error) {
    if (error && (error.status === 401 || error.status === 403)) {
      showLockedGate()
    } else {
      setConnection("status-warn", "Reconnecting")
    }
  } finally {
    pollInFlight = false
  }
}

async function connect() {
  try {
    render(await api("/v1/status"))
    el("login-gate").hidden = true
    el("console").hidden = false
    el("login-notice").textContent = ""
    el("notice").textContent = ""
    setConnection("status-online", "Guardian online")
    stopPolling()
    pollTimer = setInterval(pollStatus, 2500)
  } catch {
    showLockedGate()
  }
}

// Event Listeners
el("login").addEventListener("submit", async (event) => {
  event.preventDefault()
  el("login-notice").textContent = ""
  try {
    await api("/login", { token: el("token").value })
    el("token").value = ""
    await connect()
  } catch (error) {
    el("login-notice").textContent = error.message
  }
})

el("refresh-btn").addEventListener("click", async () => {
  try {
    render(await api("/v1/status"))
    showToast("Telemetry refreshed")
  } catch (error) {
    showToast(error.message, true)
  }
})

for (const modeBtn of document.querySelectorAll("#mode-switcher .mode-btn")) {
  modeBtn.addEventListener("click", async () => {
    try {
      const payload = { mode: modeBtn.dataset.mode }
      if (modeBtn.dataset.duration) payload.duration_seconds = Number(modeBtn.dataset.duration)
      const res = await api("/v1/mode", payload)
      renderMode(res.mode, res.mode_until)
      showToast(res.mode_until ? "Guardian paused for 10 minutes (auto-resumes)" : `Protection mode set to ${res.mode.replace("_", "-")}`)
      render(await api("/v1/status"))
    } catch (error) {
      showToast(error.message, true)
    }
  })
}

for (const presetBtn of document.querySelectorAll("#preset-switcher .preset-btn")) {
  presetBtn.addEventListener("click", async () => {
    try {
      const res = await api("/v1/preset", { preset: presetBtn.dataset.preset })
      renderPreset(res.preset)
      showToast(`Preset set to ${res.meta?.label || res.preset}`)
      render(await api("/v1/status"))
    } catch (error) {
      showToast(error.message, true)
    }
  })
}

if (el("analysis-provider")) {
  el("analysis-provider").addEventListener("change", () => {
    analysisProviderTouched = true
    analysisModelTouched = false
    if (snapshot) renderAnalysisStatus(snapshot)
  })
}

el("add-project-form").addEventListener("submit", async (event) => {
  event.preventDefault()
  const rootInput = el("new-project-root")
  const root = rootInput.value.trim()
  if (!root) return
  const hooks = Array.from(document.querySelectorAll('#add-project-form input[name="install_hook"]:checked')).map((c) => c.value)
  try {
    const res = await api("/v1/config/projects", { root, install_hooks: hooks })
    rootInput.value = ""
    const hookSummary = Object.keys(res.hooks || {}).length
      ? ` (hooks: ${Object.entries(res.hooks).map(([k, v]) => `${k}=${v}`).join(", ")})`
      : ""
    showToast(`Protected folder added: ${res.project_id}${hookSummary}`)
    render(await api("/v1/status"))
  } catch (error) {
    showToast(error.message, true)
  }
})

el("add-domain-form").addEventListener("submit", async (event) => {
  event.preventDefault()
  const input = el("new-trusted-domain")
  const domain = input.value.trim()
  if (!domain) return
  try {
    await api("/v1/config/trusted-destinations", { profile: "default", add: domain })
    input.value = ""
    showToast(`Added trusted HTTPS domain: ${domain}`)
    render(await api("/v1/status"))
  } catch (error) {
    showToast(error.message, true)
  }
})

for (const tabBtn of document.querySelectorAll(".tab")) {
  tabBtn.addEventListener("click", () => switchTab(tabBtn.dataset.tab))
}

for (const pillBtn of document.querySelectorAll("#decision-filters .pill-btn")) {
  pillBtn.addEventListener("click", () => {
    activeDecision = pillBtn.dataset.decision
    for (const item of document.querySelectorAll("#decision-filters .pill-btn")) {
      item.classList.toggle("is-active", item === pillBtn)
    }
    renderEvents()
  })
}

el("filter").addEventListener("change", () => loadAgentEvents(el("filter").value))
el("search").addEventListener("input", (event) => {
  searchQuery = event.target.value
  renderEvents()
})
el("group-sessions").addEventListener("change", (event) => {
  groupBySession = event.target.checked
  renderEvents()
})

el("analysis-period").addEventListener("change", (event) => {
  el("analysis-custom-wrap").hidden = event.target.value !== "custom"
})
el("analysis-model").addEventListener("input", () => {
  analysisModelTouched = true
})
el("analysis-form").addEventListener("submit", (event) => {
  event.preventDefault()
  runTrajectoryAnalysis(false)
})
el("analysis-dryrun-btn").addEventListener("click", () => runTrajectoryAnalysis(true))
el("analysis-copy-btn").addEventListener("click", async () => {
  if (!lastAnalysisText) return
  try {
    await navigator.clipboard.writeText(lastAnalysisText)
    showToast("Analysis report copied to clipboard")
  } catch {
    showToast("Could not access clipboard", true)
  }
})

setInterval(() => {
  for (const countdown of document.querySelectorAll(".approval-countdown[data-expires]")) {
    countdown.textContent = formatRemaining(Number(countdown.dataset.expires))
  }
}, 1000)

connect()
