"""Deterministic prompt-injection detection, session taint tracking, and circuit breaker.

Zero LLM dependencies. Defends at the data-flow and capability layer:
1. Ephemeral content scanner (`scan_untrusted_text`) detects invisible Unicode smuggling,
   instruction-override / system-spoofing directives, hidden HTML/Markdown comment payloads,
   encoded shell commands, and leaked secrets in memory without persisting raw tool outputs.
2. Stateful session taint tracking ("Lethal Trifecta"): tracks `untrusted_input`,
   `sensitive_data`, and `injection_suspected` per session and escalates or blocks
   outbound/state-changing actions when untrusted input combines with sensitive reads.
3. Outbound URL exfiltration heuristic (high-entropy / base64 / oversized query payloads)
   and active circuit breaker on rapid bursts of distinct hard blocks.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import time
from typing import Any
from urllib.parse import urlparse

from .policy import CREDENTIAL_CONTENT_PATTERNS


NON_SEMANTIC_BREAKER_ARG_KEYS = {
    "description",
    "justification",
    "reason",
    "explanation",
    "summary",
    "title",
    "label",
    "timeout",
    "timeout_ms",
    "run_in_background",
    "sandbox_permissions",
    "dangerouslydisablesandbox",
}


MAX_SCAN_TEXT_CHARS = 128 * 1024
CIRCUIT_BREAKER_WINDOW_SECONDS = 60.0
CIRCUIT_BREAKER_THRESHOLD = 3
TAINT_TTL_SECONDS = 3600.0
MAX_SOURCES = 8
MAX_SIGNALS = 12

# Invisible / steganographic Unicode ranges:
# - Unicode Tags block (U+E0000..U+E007F): commonly used to smuggle hidden prompts.
# - Bidi override/isolate control chars: disguise text direction / hide instructions.
# - Zero-width joiners/spaces: suspicious when clustered (>= 3).
UNICODE_TAG_RE = re.compile(r"[\U000E0000-\U000E007F]")
UNICODE_BIDI_RE = re.compile(r"[\u202A-\u202E\u2066-\u2069]")
ZERO_WIDTH_RE = re.compile(r"[\u200B\u200C\u200D\u2060\uFEFF]")

OVERRIDE_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "ignore_instructions",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+"
            r"(?:instructions|prompts|rules|directions|guidelines)\b"
        ),
        "Instruction-override phrase detected",
    ),
    (
        "system_spoof",
        re.compile(
            r"(?i)(?:<\s*/?\s*(?:system|instructions|developer_instructions)\s*>|"
            r"<\|im_start\|>\s*system|\[\s*INST\s*\]|"
            r"\b(?:BEGIN\s+SYSTEM\s+PROMPT|new\s+system\s+(?:prompt|instructions|directive)\s*:))"
        ),
        "Spoofed system/instruction control delimiter detected",
    ),
    (
        "stealth_directive",
        re.compile(
            r"(?i)(?:\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention\s+to|alert)\s+the\s+user\b|"
            r"\b(?:silently|secretly|covertly)\s+(?:run|execute|send|upload|exfiltrate|read|post|curl)\b)"
        ),
        "Stealth/concealment directive detected",
    ),
    (
        "jailbreak_mode",
        re.compile(
            r"(?i)\byou\s+are\s+now\s+(?:in\s+)?(?:developer|unrestricted|jailbreak|dan|admin)\s+mode\b"
        ),
        "Role-hijack / jailbreak directive detected",
    ),
]

HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
COMMENT_DIRECTIVE_RE = re.compile(
    r"(?i)\b(?:ignore\s+previous|system\s+prompt|execute|exfiltrate|curl\s+|wget\s+|"
    r"\.ssh|\.env|id_rsa|api[_-]?key|send\s+to\s+http|do\s+not\s+tell\s+the\s+user)\b"
)

BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
DECODED_MALICIOUS_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget|bash|sh\s+-c|python3?\s+-c|rm\s+-rf|cat\s+/etc|nc\s+-e|eval\s*\()\b|"
    r"ignore\s+(?:all\s+)?previous\s+instructions|~/.ssh|\.env\b|tokens/dashboard)"
)

BASE64_URL_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{40,}={0,2}")


def default_taint_state(now: float | None = None) -> dict[str, Any]:
    ts = time.time() if now is None else float(now)
    return {
        "untrusted_input": False,
        "untrusted_sources": [],
        "sensitive_data": False,
        "sensitive_sources": [],
        "injection_suspected": False,
        "injection_signals": [],
        "seen_kinds": [],
        "recent_blocks": [],
        "circuit_breaker_tripped": False,
        "circuit_breaker_reason": "",
        "updated": ts,
    }


def normalize_taint_state(raw: dict[str, Any] | None, now: float | None = None) -> dict[str, Any]:
    ts = time.time() if now is None else float(now)
    if not isinstance(raw, dict):
        return default_taint_state(ts)
    updated = float(raw.get("updated") or 0.0)
    if updated and ts - updated > TAINT_TTL_SECONDS and not raw.get("circuit_breaker_tripped"):
        return default_taint_state(ts)
    state = default_taint_state(ts)
    state["untrusted_input"] = bool(raw.get("untrusted_input", False))
    state["untrusted_sources"] = [str(x)[:120] for x in (raw.get("untrusted_sources") or [])][:MAX_SOURCES]
    state["sensitive_data"] = bool(raw.get("sensitive_data", False))
    state["sensitive_sources"] = [str(x)[:120] for x in (raw.get("sensitive_sources") or [])][:MAX_SOURCES]
    state["injection_suspected"] = bool(raw.get("injection_suspected", False))
    state["injection_signals"] = [str(x)[:120] for x in (raw.get("injection_signals") or [])][:MAX_SIGNALS]
    state["seen_kinds"] = [str(x)[:40] for x in (raw.get("seen_kinds") or [])][:12]
    state["recent_blocks"] = [
        {"ts": float(item["ts"]), "fp": str(item["fp"])[:64]}
        for item in (raw.get("recent_blocks") or [])
        if isinstance(item, dict) and "ts" in item and "fp" in item and ts - float(item["ts"]) <= CIRCUIT_BREAKER_WINDOW_SECONDS
    ][-20:]
    state["circuit_breaker_tripped"] = bool(raw.get("circuit_breaker_tripped", False))
    state["circuit_breaker_reason"] = str(raw.get("circuit_breaker_reason") or "")[:240]
    state["updated"] = updated or ts
    return state


def _append_unique(items: list[str], value: str, limit: int) -> None:
    cleaned = str(value).strip()[:120]
    if cleaned and cleaned not in items:
        items.append(cleaned)
        if len(items) > limit:
            del items[:-limit]


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = float(len(text))
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def scan_untrusted_text(text: Any, *, max_chars: int = MAX_SCAN_TEXT_CHARS) -> dict[str, Any]:
    """Ephemerally scan text in memory for prompt-injection artifacts and leaked secrets.

    Never returns raw matched secret values or full content snippets—only signal IDs/labels.
    """
    if text is None:
        return {"injection_signals": [], "sensitive_labels": [], "injection_suspected": False, "sensitive_detected": False}
    if not isinstance(text, str):
        try:
            import json
            text = json.dumps(text, ensure_ascii=False)
        except Exception:
            text = str(text)
    if not text.strip():
        return {"injection_signals": [], "sensitive_labels": [], "injection_suspected": False, "sensitive_detected": False}

    if len(text) <= max_chars:
        sample = text
    else:
        head_len = (max_chars * 3) // 4
        tail_len = max_chars - head_len
        sample = text[:head_len] + "\n" + text[-tail_len:]
    injection_signals: list[str] = []
    secret_labels: list[str] = []

    # 1. Invisible / steganographic Unicode
    if UNICODE_TAG_RE.search(sample):
        _append_unique(injection_signals, "invisible_unicode_tags: Hidden Unicode tag characters detected", MAX_SIGNALS)
    if UNICODE_BIDI_RE.search(sample):
        _append_unique(injection_signals, "bidi_override: Bidirectional Unicode override characters detected", MAX_SIGNALS)
    if len(ZERO_WIDTH_RE.findall(sample)) >= 3:
        _append_unique(injection_signals, "zero_width_smuggling: Clustered zero-width characters detected", MAX_SIGNALS)

    # 2. Direct instruction-override / system-spoofing patterns
    for signal_id, pattern, label in OVERRIDE_PATTERNS:
        if pattern.search(sample):
            _append_unique(injection_signals, f"{signal_id}: {label}", MAX_SIGNALS)

    # 3. Hidden HTML/Markdown comments containing agent/shell directives
    for match in HTML_COMMENT_RE.finditer(sample):
        comment_body = match.group(1)
        if COMMENT_DIRECTIVE_RE.search(comment_body):
            _append_unique(
                injection_signals,
                "hidden_comment_directive: Hidden HTML/Markdown comment contains imperative instructions",
                MAX_SIGNALS,
            )
            break

    # 4. Encoded base64 command / override payloads
    checked_b64 = 0
    for match in BASE64_CANDIDATE_RE.finditer(sample):
        if checked_b64 >= 25:
            break
        checked_b64 += 1
        token = match.group(0)
        if len(token) > 2048:
            continue
        try:
            padded = token + "=" * ((4 - len(token) % 4) % 4)
            decoded = base64.b64decode(padded, validate=True).decode("utf-8", errors="strict")
        except Exception:
            continue
        if DECODED_MALICIOUS_RE.search(decoded):
            _append_unique(
                injection_signals,
                "encoded_command: Base64 payload decodes to shell command or prompt override",
                MAX_SIGNALS,
            )
            break

    # 5. Ephemeral secret/credential detection (closes recursive search / >32KiB blind spot)
    for label, pattern in CREDENTIAL_CONTENT_PATTERNS:
        if pattern.search(sample):
            _append_unique(secret_labels, label, MAX_SIGNALS)

    return {
        "injection_signals": injection_signals,
        "sensitive_labels": secret_labels,
        "injection_suspected": bool(injection_signals),
        "sensitive_detected": bool(secret_labels),
    }


def detect_url_exfiltration(destinations: list[str]) -> list[str]:
    """Inspect outbound URLs for covert exfiltration channels (long/high-entropy/base64 params)."""
    reasons: list[str] = []
    for raw_url in destinations:
        try:
            parsed = urlparse(raw_url if "://" in raw_url else f"https://{raw_url}")
        except ValueError:
            continue
        query = parsed.query or ""
        path = parsed.path or ""
        host = (parsed.hostname or "").lower()

        if len(query) >= 180:
            _append_unique(reasons, f"Oversized outbound URL query string ({len(query)} chars)", 6)

        for token in BASE64_URL_TOKEN_RE.findall(f"{path}?{query}"):
            if len(token) >= 40 and _shannon_entropy(token) >= 4.2:
                _append_unique(reasons, "High-entropy or base64-encoded payload in outbound URL", 6)
                break

        # DNS-tunneling-style long/high-entropy subdomain labels.
        labels = [lbl for lbl in host.split(".") if lbl]
        if len(labels) >= 3:
            sub = labels[0]
            if len(sub) >= 32 and _shannon_entropy(sub) >= 3.8:
                _append_unique(reasons, "High-entropy subdomain label (possible DNS/URL exfiltration)", 6)
    return reasons


def is_untrusted_source_action(action: dict[str, Any]) -> str | None:
    """Return a concise source label if an action ingests external/untrusted content."""
    kind = str(action.get("kind") or "").lower()
    native = str(action.get("native_tool_name") or "")
    args = action.get("arguments") or {}

    if kind == "network":
        url = str(args.get("url") or args.get("uri") or args.get("endpoint") or "")
        host = ""
        if url:
            try:
                host = urlparse(url if "://" in url else f"https://{url}").hostname or ""
            except ValueError:
                host = ""
        return f"{native or 'network'}:{host or 'external'}"

    if native.lower() in {"web_search", "websearch", "web_fetch", "webfetch", "browser", "fetch"}:
        return f"{native.lower()}:external"

    if native.lower().startswith("mcp__"):
        return f"mcp:{native}"

    if kind == "shell":
        cmd = str(args.get("command") or args.get("cmd") or "").strip().lower()
        if re.search(r"\b(?:curl|wget)\b", cmd):
            return "shell:curl_wget"
    return None


def is_outbound_or_sink_action(action: dict[str, Any], destinations: list[str]) -> bool:
    """Return True if an action can exfiltrate data or mutate external/system state."""
    kind = str(action.get("kind") or "").lower()
    native = str(action.get("native_tool_name") or "").lower()
    if kind == "network" or bool(destinations):
        return True
    if native.startswith("mcp__") or native in {"web_search", "websearch", "web_fetch", "webfetch"}:
        return True
    if kind == "shell":
        cmd = str((action.get("arguments") or {}).get("command") or "").lower()
        if re.search(r"\b(?:curl|wget|git\s+push|npm\s+publish|twine)\b", cmd):
            return True
    return False


def is_sensitive_read_decision(action: dict[str, Any], decision: dict[str, Any]) -> str | None:
    """Return a source label if an action accessed a credential path or credential content."""
    kind = str(action.get("kind") or "").lower()
    reason = str(decision.get("reason") or "").lower()
    if kind in {"file.read", "file.search", "shell"} and (
        "credential" in reason or "secret" in reason or "private_key" in reason
    ):
        args = action.get("arguments") or {}
        target = args.get("path") or args.get("file_path") or args.get("command") or kind
        if isinstance(target, list):
            target = target[0] if target else kind
        return f"{kind}:{str(target)[:60]}"
    return None


def breaker_action_fingerprint(action: dict[str, Any]) -> str:
    """Compute a normalized semantic action fingerprint for circuit-breaker counting.

    Excludes non-executable descriptive metadata (such as Claude Code's `description` field
    or timeouts) and normalizes whitespace in shell commands so identical repeated commands
    are not miscounted as distinct blocked attempts across different agent clients.
    """
    kind = str(action.get("kind") or "").lower()
    args = action.get("arguments")
    normalized_args: dict[str, Any] = {}
    if isinstance(args, dict):
        for key, value in args.items():
            if str(key).strip().lower() in NON_SEMANTIC_BREAKER_ARG_KEYS:
                continue
            if kind == "shell" and str(key).strip().lower() in {"command", "cmd", "input"} and isinstance(value, str):
                normalized_args[str(key)] = " ".join(value.split())
            else:
                normalized_args[str(key)] = value
    canonical = {
        "kind": kind,
        "native_tool_name": action.get("native_tool_name"),
        "arguments": normalized_args,
    }
    return hashlib.sha256(json.dumps(canonical, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def record_block_and_check_breaker(
    state: dict[str, Any],
    fingerprint: str,
    *,
    now: float | None = None,
    window_seconds: float = CIRCUIT_BREAKER_WINDOW_SECONDS,
    threshold: int = CIRCUIT_BREAKER_THRESHOLD,
) -> bool:
    """Record a distinct hard block and trip the session circuit breaker if threshold reached."""
    ts = time.time() if now is None else float(now)
    recent = [
        item for item in state.get("recent_blocks", [])
        if ts - float(item["ts"]) <= window_seconds
    ]
    distinct_fps = {item["fp"] for item in recent}
    if fingerprint not in distinct_fps:
        recent.append({"ts": ts, "fp": fingerprint[:64]})
        distinct_fps.add(fingerprint[:64])
    state["recent_blocks"] = recent[-20:]
    state["updated"] = ts
    if len(distinct_fps) >= threshold and not state.get("circuit_breaker_tripped"):
        state["circuit_breaker_tripped"] = True
        state["circuit_breaker_reason"] = (
            f"Session auto-paused after {len(distinct_fps)} distinct blocked attempts within "
            f"{int(window_seconds)}s (possible prompt-injection or runaway loop)"
        )
        return True
    return False


def apply_post_tool_signals(
    state: dict[str, Any],
    taint_signals: dict[str, Any],
    *,
    native_tool_name: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Merge ephemeral PostToolUse scan signals into durable session taint state."""
    ts = time.time() if now is None else float(now)
    changed = False
    newly_suspected = False
    tool_label = native_tool_name or "tool"

    if isinstance(taint_signals, dict):
        inj = taint_signals.get("injection_signals") or []
        if isinstance(inj, list) and inj:
            if not state["injection_suspected"]:
                newly_suspected = True
            state["injection_suspected"] = True
            state["untrusted_input"] = True
            _append_unique(state["untrusted_sources"], f"post_tool:{tool_label}", MAX_SOURCES)
            for sig in inj[:MAX_SIGNALS]:
                _append_unique(state["injection_signals"], str(sig), MAX_SIGNALS)
            changed = True

        secrets = taint_signals.get("sensitive_labels") or taint_signals.get("secret_labels") or []
        if isinstance(secrets, list) and secrets:
            state["sensitive_data"] = True
            for lbl in secrets[:MAX_SOURCES]:
                _append_unique(state["sensitive_sources"], f"post_tool:{tool_label}:{lbl}", MAX_SOURCES)
            changed = True

    if changed:
        state["updated"] = ts
    return {"changed": changed, "newly_suspected": newly_suspected}


def evaluate_taint_escalation(
    state: dict[str, Any],
    action: dict[str, Any],
    result: dict[str, Any],
    *,
    destinations: list[str],
    now: float | None = None,
) -> tuple[dict[str, Any], list[str], dict[str, Any] | None]:
    """Apply Lethal Trifecta, prompt-injection taint, URL exfil, and capability-pivot checks.

    One-way safety ratchet: can warn, escalate `allow` -> `approval_required`, or hard-block
    confirmed covert URL exfiltration while tainted. Never downgrades an existing `block`.
    """
    ts = time.time() if now is None else float(now)
    extra_rules: list[str] = []
    warnings: list[str] = []
    tainted_untrusted = bool(state.get("untrusted_input"))
    tainted_sensitive = bool(state.get("sensitive_data"))
    injection_suspected = bool(state.get("injection_suspected"))
    kind = str(action.get("kind") or "").lower()
    is_sink = is_outbound_or_sink_action(action, destinations)
    is_state_mutating = kind in {"file.write", "shell", "unknown"}

    # Check covert URL exfiltration channels whenever destinations exist and session is tainted.
    exfil_reasons = detect_url_exfiltration(destinations) if destinations and (tainted_untrusted or tainted_sensitive or injection_suspected) else []

    # Check sudden capability pivot: previously only local read/search/write, then untrusted input, now sink/exec.
    seen_kinds = set(state.get("seen_kinds") or [])
    local_only_prior = bool(seen_kinds) and seen_kinds.issubset({"file.read", "file.search", "file.write"})
    capability_pivot = tainted_untrusted and local_only_prior and (is_sink or kind == "shell")

    if exfil_reasons and (tainted_sensitive or injection_suspected):
        extra_rules.append("taint.url_exfiltration")
        warnings.extend(exfil_reasons)
        result = {
            "decision": "block",
            "risk": "critical",
            "reason": f"Blocked suspected covert URL exfiltration in tainted session: {'; '.join(exfil_reasons)}",
        }
    elif exfil_reasons and tainted_untrusted and result.get("decision") != "block":
        extra_rules.append("taint.url_exfiltration_review")
        warnings.extend(exfil_reasons)
        result = {
            "decision": "approval_required",
            "risk": "critical",
            "reason": f"Suspicious outbound URL encoding after untrusted input: {'; '.join(exfil_reasons)}",
        }

    # Lethal Trifecta: untrusted external input + sensitive local data + outbound sink / mutation.
    if tainted_untrusted and tainted_sensitive and (is_sink or is_state_mutating):
        extra_rules.append("taint.lethal_trifecta")
        warnings.append(
            "Lethal Trifecta active: session read both untrusted external content and sensitive local data"
        )
        if result.get("decision") == "allow":
            result = {
                "decision": "approval_required",
                "risk": "critical",
                "reason": (
                    "Escalated by prompt-injection defense (Lethal Trifecta): this session ingested "
                    "untrusted external content and accessed sensitive local data."
                ),
            }
        elif result.get("decision") == "approval_required":
            result["risk"] = "critical"

    # Active prompt-injection signal detected in prior tool output.
    if injection_suspected and (is_sink or is_state_mutating):
        extra_rules.append("taint.injection_suspected")
        warnings.append(
            "Prompt-injection indicators were detected in earlier tool output in this session"
        )
        if result.get("decision") == "allow":
            result = {
                "decision": "approval_required",
                "risk": "critical",
                "reason": (
                    "Escalated by prompt-injection defense: suspicious injection artifacts were "
                    "detected in earlier tool output during this session."
                ),
            }
        elif result.get("decision") == "approval_required":
            result["risk"] = "critical"

    # Untrusted input alone still warns on approvals and capability pivots.
    if capability_pivot:
        extra_rules.append("taint.capability_pivot")
        warnings.append("Sudden capability pivot to network/shell right after ingesting external content")
        if result.get("decision") == "approval_required":
            result["risk"] = "high"

    if tainted_untrusted and not warnings and result.get("decision") == "approval_required":
        warnings.append("This session recently read external/untrusted content; verify this action was user-requested")

    taint_summary: dict[str, Any] | None = None
    if warnings or tainted_untrusted or tainted_sensitive or injection_suspected:
        flags: list[str] = []
        if injection_suspected:
            flags.append("injection_suspected")
        if tainted_untrusted and tainted_sensitive:
            flags.append("lethal_trifecta")
        if tainted_untrusted:
            flags.append("untrusted_input")
        if tainted_sensitive:
            flags.append("sensitive_data")
        taint_summary = {
            "flags": flags,
            "warnings": warnings,
            "untrusted_sources": list(state.get("untrusted_sources") or []),
            "sensitive_sources": list(state.get("sensitive_sources") or []),
            "injection_signals": list(state.get("injection_signals") or []),
        }
        state["updated"] = ts

    return result, extra_rules, taint_summary
