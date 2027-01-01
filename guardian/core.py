"""Guardian orchestration. Agent integrations depend only on the HTTP contract."""

import hashlib
import json
import re
import threading
import time
import uuid
from pathlib import Path

from .config import Configuration
from .health_check import check_protection_health
from .notify import send_notification
from .policy import PolicyEngine
from .presets import (
    GRANT_SCOPES,
    PRESET_METADATA,
    PROJECT_EDITS_TTL_SECONDS,
    PROTECTION_PRESETS,
    SESSION_COMMAND_TTL_SECONDS,
    apply_preset_and_scoped_grants,
    classify_review_context,
    eligible_scopes,
)
from .prompt_injection import (
    apply_post_tool_signals,
    breaker_action_fingerprint,
    evaluate_taint_escalation,
    is_sensitive_read_decision,
    is_untrusted_source_action,
    normalize_taint_state,
    record_block_and_check_breaker,
)
from .static_analysis import SEVERITY_ORDER, analyze_action
from .storage import Store, redact, redact_for_approval


MAX_PENDING_APPROVALS_PER_SESSION = 20
MAX_WAIT_APPROVAL_SECONDS = 120.0
GUARD_MODES = {"normal", "read_only", "paused"}


ACTION_TOOLS = {"shell": "exec", "file.read": "read_file", "file.write": "write_file", "file.search": "search", "network": "http_request"}
EVENTS = {
    "session.started", "session.ended", "tool.started", "tool.completed", "tool.failed",
    "permission.resolved", "adapter.error", "approval.requested", "approval.resolved",
    "security.prompt_injection_detected", "session.circuit_breaker_reset",
    "guard.preset_changed", "grant.created", "grant.revoked",
}


class Guardian:
    def __init__(self, config):
        self.config = config
        self.store = Store(config.state_dir / "guardian.sqlite3", config.data.get("retention_days", 30))
        self.lock = threading.RLock()
        self.approval_cv = threading.Condition()
        saved_mode = self.store.get_setting("mode", "normal")
        self.mode = saved_mode if saved_mode in GUARD_MODES else "normal"
        saved_until = self.store.get_setting("mode_until", None)
        self.mode_until = float(saved_until) if isinstance(saved_until, (int, float)) else None
        saved_preset = self.store.get_setting("preset", "everyday")
        self.preset = saved_preset if saved_preset in PROTECTION_PRESETS else "everyday"
        self.last_pause_notify = 0.0
        self.engines = {}
        self.last_prune = 0

    def _effective_mode(self):
        if self.mode == "paused" and self.mode_until is not None and time.time() >= self.mode_until:
            self.mode = "normal"
            self.mode_until = None
            self.store.set_setting("mode", "normal")
            self.store.set_setting("mode_until", None)
            self.store.event("dashboard", {"mode": "normal", "event_type": "guard.mode_changed", "reason": "Timed pause expired"}, "guard.mode_changed")
        return self.mode

    def set_mode(self, mode, *, duration_seconds=None):
        if mode not in GUARD_MODES:
            raise ValueError(f"mode must be one of: {', '.join(sorted(GUARD_MODES))}")
        mode_until = None
        if mode == "paused" and duration_seconds is not None:
            if isinstance(duration_seconds, bool) or not isinstance(duration_seconds, (int, float)) or duration_seconds <= 0:
                raise ValueError("duration_seconds must be a positive number")
            mode_until = time.time() + min(float(duration_seconds), 86400.0)
        with self.lock, self.store.db:
            self.mode = mode
            self.mode_until = mode_until
            self.store.set_setting("mode", mode)
            self.store.set_setting("mode_until", mode_until)
            self.store.event("dashboard", {"mode": mode, "mode_until": mode_until, "event_type": "guard.mode_changed"}, "guard.mode_changed")
            return {"ok": True, "mode": self.mode, "mode_until": self.mode_until}

    def set_preset(self, preset):
        if preset not in PROTECTION_PRESETS:
            raise ValueError(f"preset must be one of: {', '.join(PROTECTION_PRESETS)}")
        with self.lock, self.store.db:
            self.preset = preset
            self.store.set_setting("preset", preset)
            self.store.event("dashboard", {"preset": preset, "event_type": "guard.preset_changed"}, "guard.preset_changed")
            return {"ok": True, "preset": self.preset, "meta": PRESET_METADATA[preset]}

    def reload_config(self):
        """Hot-reload trusted TOML config without restarting the Guardian service."""
        new_config = Configuration(self.config.path, self.config.state_dir)
        with self.lock:
            self.config = new_config
            self.engines.clear()
        return self.config

    def close(self):
        self.store.db.close()

    def validate(self, payload):
        if not isinstance(payload, dict) or payload.get("schema_version") != 1:
            raise ValueError("Expected a schema_version=1 JSON object")
        for field in ("instance_id",):
            if not isinstance(payload.get(field), str) or not 1 <= len(payload[field]) <= 200:
                raise ValueError(f"Invalid {field}")
        for field in ("request_id", "tool_call_id", "event_id", "session_id"):
            if payload.get(field) is not None and (not isinstance(payload[field], str) or len(payload[field]) > 200):
                raise ValueError(f"Invalid {field}")

    def touch(self, client, payload):
        capabilities = payload.get("capabilities", {})
        if not isinstance(capabilities, dict):
            raise ValueError("Capabilities must be an object")
        self.store.db.execute("""INSERT INTO instances VALUES (?,?,?,?)
            ON CONFLICT(client,id) DO UPDATE SET seen=excluded.seen,
            capabilities=CASE WHEN excluded.capabilities='{}' THEN instances.capabilities ELSE excluded.capabilities END""",
            (client, payload["instance_id"], time.time(), json.dumps(redact(capabilities))))
        if time.time() - self.last_prune > 300:
            self.store.prune()
            self.last_prune = time.time()

    def project(self, client, payload):
        granted = self.config.clients[client]["projects"]
        requested = payload.get("project_id")
        if requested:
            if requested not in granted:
                raise ValueError("Project is not granted to this client")
            return requested
        cwd = payload.get("action", {}).get("arguments", {}).get("cwd")
        if cwd:
            resolved = Path(cwd).expanduser().resolve()
            matches = [p for p in granted if resolved.is_relative_to(Path(self.config.projects[p]["root"]).expanduser().resolve())]
            if matches:
                return max(matches, key=lambda p: len(self.config.projects[p]["root"]))
            raise ValueError("cwd is outside all granted projects")
        if len(granted) != 1:
            raise ValueError("project_id or cwd is required with multiple projects")
        return granted[0]

    def evaluate(self, client, payload):
        self.validate(payload)
        action = payload.get("action")
        if not isinstance(action, dict) or not isinstance(action.get("arguments"), dict):
            raise ValueError("action.arguments must be an object")
        if not isinstance(action.get("kind"), str):
            raise ValueError("action.kind is required")
        if not payload.get("request_id"):
            raise ValueError("request_id is required")
        notify_payload = None
        with self.lock, self.store.db:
            self.touch(client, payload)
            current_mode = self._effective_mode()
            if current_mode == "paused":
                rem_note = ""
                if self.mode_until:
                    rem = max(1, int(self.mode_until - time.time()))
                    rem_note = f" (auto-resumes in {rem // 60}m {rem % 60:02d}s)"
                result = {
                    "decision": "block",
                    "reason": f"Guardian is paused (emergency block-all mode active in console){rem_note}",
                    "decision_id": uuid.uuid4().hex,
                    "policy_version": "mode:paused",
                    "matched_rules": ["console.mode.paused"],
                    "project_id": payload.get("project_id") or "",
                }
                self.store.event(client, {**payload, "decision": result}, "guard.decided")
                if time.time() - self.last_pause_notify >= 30.0:
                    self.last_pause_notify = time.time()
                    notify_payload = (
                        f"Blocked — Guardian is Paused ({client})",
                        "Switch Protection Mode back to Normal in the Guardian console to resume.",
                    )
                else:
                    notify_payload = None
                if notify_payload is not None:
                    pass
                else:
                    return result
            else:
                notify_payload = None
        if current_mode == "paused":
            if notify_payload is not None:
                send_notification(notify_payload[0], notify_payload[1], urgency="normal")
            return result
        with self.lock, self.store.db:
            try:
                project = self.project(client, payload)
            except ValueError as exc:
                cwd_raw = payload.get("action", {}).get("arguments", {}).get("cwd")
                if not payload.get("project_id") and isinstance(cwd_raw, str) and "outside all granted projects" in str(exc):
                    resolved_cwd = str(Path(cwd_raw).expanduser().resolve())
                    result = {
                        "decision": "block",
                        "risk": "medium",
                        "reason": f"Folder is not protected yet ({resolved_cwd}); add it via '+ Protect Folder' in Guardian to allow work there",
                        "decision_id": uuid.uuid4().hex,
                        "policy_version": "workspace:unprotected",
                        "matched_rules": ["workspace.unprotected_folder"],
                        "project_id": "",
                        "unprotected_cwd": resolved_cwd,
                    }
                    self.store.event(client, {**payload, "decision": result}, "guard.decided")
                    return result
                raise
            profile = self.config.clients[client].get("profile", "default")
            version = self.config.version(profile, project)
            session_id = payload.get("session_id")
            taint_state = (
                normalize_taint_state(self.store.get_taint(client, payload["instance_id"], session_id))
                if session_id
                else None
            )
            if taint_state is not None and taint_state.get("circuit_breaker_tripped"):
                result = {
                    "decision": "block",
                    "risk": "critical",
                    "reason": taint_state.get("circuit_breaker_reason")
                    or "Session auto-paused by circuit breaker; reset session in Guardian console",
                    "decision_id": uuid.uuid4().hex,
                    "policy_version": version,
                    "matched_rules": ["taint.circuit_breaker"],
                    "project_id": project,
                    "taint": {
                        "flags": ["circuit_breaker_tripped"],
                        "warnings": [taint_state.get("circuit_breaker_reason") or "Session circuit breaker active"],
                        "untrusted_sources": taint_state.get("untrusted_sources", []),
                        "sensitive_sources": taint_state.get("sensitive_sources", []),
                        "injection_signals": taint_state.get("injection_signals", []),
                    },
                }
                self.store.event(client, {**payload, "decision": result}, "guard.decided")
                return result
            scope = json.dumps([client, payload["instance_id"], session_id, project, version])
            # Bind authorization to the operation as well as its full input.
            canonical = {"kind": action["kind"], "arguments": action["arguments"],
                         "native_tool_name": action.get("native_tool_name")}
            fingerprint = hashlib.sha256(json.dumps(canonical, sort_keys=True).encode()).hexdigest()
            request = payload["request_id"]
            previous = self.store.db.execute("SELECT * FROM decisions WHERE scope=? AND request=?", (scope, request)).fetchone()
            approval_id = payload.get("approval_id")
            if previous and previous["fingerprint"] != fingerprint:
                raise ValueError("request_id reused with different action arguments")
            if not approval_id:
                approved = self.store.db.execute("""SELECT id FROM approvals
                    WHERE client=? AND instance=? AND session IS ? AND fingerprint=?
                    AND version=? AND status='approved' AND expires>? ORDER BY expires LIMIT 1""",
                    (client, payload["instance_id"], payload.get("session_id"), fingerprint, version, time.time())).fetchone()
                approval_id = approved["id"] if approved else None
            using_approval = bool(approval_id)
            if previous and not approval_id:
                return json.loads(previous["body"])

            engine = self.engines.get(scope)
            if engine is None:
                state = self.store.db.execute("SELECT state FROM risk WHERE scope=?", (scope,)).fetchone()
                policy = self.config.policy(profile)
                project_profile = self.config.projects[project].get("profile")
                proj_policy = self.config.policy(project_profile) if project_profile else {}
                combined_globs = list(
                    dict.fromkeys(
                        list(policy.get("sensitive_path_globs", []))
                        + list(proj_policy.get("sensitive_path_globs", []))
                    )
                )
                combined_keywords = list(
                    dict.fromkeys(
                        list(policy.get("sensitive_keywords", []))
                        + list(proj_policy.get("sensitive_keywords", []))
                    )
                )
                path_effect = (
                    "block"
                    if "block" in {policy.get("sensitive_path_effect"), proj_policy.get("sensitive_path_effect")}
                    else policy.get("sensitive_path_effect", "approval_required")
                )
                kw_effect = (
                    "block"
                    if "block" in {policy.get("sensitive_keyword_effect", "block"), proj_policy.get("sensitive_keyword_effect")}
                    else policy.get("sensitive_keyword_effect", "block")
                )
                engine = PolicyEngine(
                    self.config.projects[project]["root"],
                    trusted_destinations=policy.get("trusted_destinations", []),
                    session_risk=json.loads(state["state"]) if state else {},
                    approval_threshold=policy.get("approval_threshold", 4),
                    block_threshold=policy.get("block_threshold", 8),
                    sensitive_path_globs=combined_globs,
                    sensitive_path_effect=path_effect,
                    sensitive_keywords=combined_keywords,
                    sensitive_keyword_effect=kw_effect,
                )
                # Bound process memory; durable state is reloaded on demand.
                if len(self.engines) >= 1000:
                    self.engines.pop(next(iter(self.engines)))
                self.engines[scope] = engine
            cwd = action["arguments"].get("cwd", str(engine.WORKSPACE))
            if not isinstance(cwd, str) or not Path(cwd).expanduser().is_absolute() or not Path(cwd).expanduser().resolve().is_relative_to(engine.WORKSPACE):
                raise ValueError("cwd must be an absolute path inside the granted project")
            engine.BASE_CWD = Path(cwd).expanduser().resolve()
            # Unknown actions never inherit an allow by claiming a known tool name.
            tool = (
                "web_search"
                if action["kind"] == "network" and str(action.get("native_tool_name") or "").lower() in {"web_search", "websearch"}
                else ACTION_TOOLS.get(action["kind"], "unknown")
            )
            # Evaluate without trajectory first so an approval never bypasses a current hard block.
            result = engine.evaluate_tool_call({"tool_name": tool, "arguments": action["arguments"]})
            if (
                tool == "unknown"
                and result.get("reason") == "Unknown tool requires approval: unknown"
                and isinstance(action.get("native_tool_name"), str)
                and action["native_tool_name"].strip()
            ):
                result["reason"] = f"Unknown tool requires approval: {action['native_tool_name'].strip()}"
            rules = [f"baseline.{action['kind']}.{result['decision']}"]
            if self.mode == "read_only":
                reason_l = str(result.get("reason") or "").lower()
                writes_in_shell = (
                    action["kind"] == "shell"
                    and any(tag in reason_l for tag in ("mkdir", "textutil", "pdftotext"))
                    and " -info" not in f" {str(action['arguments'].get('command') or '')}"
                )
                if action["kind"] not in {"file.read", "file.search", "shell"} or result["decision"] != "allow" or writes_in_shell:
                    result = {"decision": "block", "reason": "Guardian is in Read-Only mode (writes, execution, and network blocked)"}
                    rules.append("console.mode.read_only")
            project_profile = self.config.projects[project].get("profile")
            extra_rules = self.config.policy(project_profile).get("rules", []) if project_profile else []
            for rule in self.config.policy(profile).get("rules", []) + extra_rules:
                if rule.get("kind", action["kind"]) == action["kind"] and re.search(rule["pattern"], json.dumps(canonical, sort_keys=True)):
                    rules.append(rule["id"])
                    if result["decision"] != "block":
                        result = {"decision": rule["effect"], "reason": f"Matched rule {rule['id']}", "risk": "high"}
            sensitive_source = is_sensitive_read_decision(action, result)

            # Layer 1: Deterministic static & AST capability analysis (zero LLM).
            static_result = analyze_action(action, workspace=engine.WORKSPACE, base_cwd=engine.BASE_CWD)
            if static_result["findings"]:
                for finding in static_result["findings"]:
                    rules.append(f"static.{finding['id']}")
                if result["decision"] == "allow" and static_result["max_severity"] == "critical":
                    result = {
                        "decision": "approval_required",
                        "risk": "critical",
                        "reason": f"Static capability analysis flagged critical signal: {static_result['badges'][0]}",
                    }
                elif result["decision"] == "approval_required":
                    cur_rank = SEVERITY_ORDER.get(str(result.get("risk", "medium")), 1)
                    if SEVERITY_ORDER.get(static_result["max_severity"], 0) > cur_rank:
                        result["risk"] = static_result["max_severity"]

            # Stateful prompt-injection & Lethal Trifecta taint escalation.
            taint_summary = None
            if taint_state is not None:
                destinations = engine.extract_destinations(action["arguments"])
                if action["kind"] == "shell":
                    cmd_text = str(action["arguments"].get("command") or action["arguments"].get("cmd") or "")
                    for tok in re.findall(r"https?://[^\s'\"<>]+", cmd_text):
                        if tok not in destinations:
                            destinations.append(tok)
                result, taint_rules, taint_summary = evaluate_taint_escalation(
                    taint_state, action, result, destinations=destinations
                )
                rules.extend(taint_rules)

            # Warning-backed Protection Presets & Smart Scoped Approvals.
            action_warnings: list[str] = []
            matched_grant_id = None
            if not approval_id and current_mode == "normal":
                active_grants = (
                    self.store.active_grants(
                        client=client,
                        instance=payload["instance_id"],
                        session=session_id,
                        project=project,
                    )
                    if session_id
                    else []
                )
                result, preset_rules, preset_warnings, matched_grant_id = apply_preset_and_scoped_grants(
                    preset=self.preset,
                    action=action,
                    result=result,
                    static_result=static_result,
                    taint_summary=taint_summary,
                    active_grants=active_grants,
                    engine=engine,
                )
                rules.extend(preset_rules)
                action_warnings.extend(preset_warnings)
            scope_options = (
                eligible_scopes(
                    action,
                    result,
                    static_result=static_result,
                    taint_summary=taint_summary,
                    engine=engine,
                    session_id=session_id,
                )
                if result.get("decision") == "approval_required"
                else []
            )
            review_context = classify_review_context(
                action,
                result,
                static_result=static_result,
                taint_summary=taint_summary,
                engine=engine,
                sensitive_source=sensitive_source,
            )
            if approval_id:
                # An exact retry does not accrue trajectory risk twice.
                if previous and result["decision"] != "block":
                    result = json.loads(previous["body"])
            else:
                call = payload.get("tool_call_id")
                seen = call and self.store.db.execute("SELECT 1 FROM risk_calls WHERE scope=? AND call=? AND fingerprint=?", (scope, call, fingerprint)).fetchone()
                if seen:
                    result = engine.apply_session_risk(result, "trajectory" if payload.get("session_id") else None, count_denial=False)
                elif not seen:
                    result = engine.apply_session_risk(result, "trajectory" if payload.get("session_id") else None)
                    if call:
                        self.store.db.execute("INSERT OR IGNORE INTO risk_calls VALUES (?,?,?,?)", (scope, call, fingerprint, time.time()))
            self.store.db.execute("INSERT OR REPLACE INTO risk VALUES (?,?)", (scope, json.dumps(engine.SESSION_RISK)))
            if approval_id:
                row = self.store.db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
                valid = row and row["status"] == "approved" and row["expires"] > time.time() and (
                    row["client"], row["instance"], row["session"], row["fingerprint"], row["version"]
                ) == (client, payload["instance_id"], payload.get("session_id"), fingerprint, version)
                if not valid or result["decision"] == "block":
                    result = {"decision": "block", "reason": "Approval invalid, consumed, expired, mismatched, or action now blocked"}
                else:
                    self.store.db.execute("UPDATE approvals SET status='consumed' WHERE id=?", (approval_id,))
                    result = {"decision": "allow", "reason": "Exact action approved for this invocation"}
            elif result["decision"] == "approval_required":
                existing = self.store.db.execute("""SELECT id FROM approvals
                    WHERE client=? AND instance=? AND session IS ? AND fingerprint=?
                    AND version=? AND status='pending' AND expires>? ORDER BY expires DESC LIMIT 1""",
                    (client, payload["instance_id"], payload.get("session_id"), fingerprint, version, time.time())).fetchone()
                if existing:
                    approval_id = existing["id"]
                    result["approval_id"] = approval_id
                else:
                    pending_count = self.store.db.execute("""SELECT COUNT(*) AS count FROM approvals
                        WHERE client=? AND instance=? AND session IS ? AND status='pending' AND expires>?""",
                        (client, payload["instance_id"], payload.get("session_id"), time.time())).fetchone()["count"]
                    if pending_count >= MAX_PENDING_APPROVALS_PER_SESSION:
                        result = {"decision": "block", "reason": "Too many pending approvals in this session; resolve existing requests in the dashboard"}
                    else:
                        approval_id = uuid.uuid4().hex
                        result["approval_id"] = approval_id
                        approval_body = redact_for_approval({"request": payload, "reason": result["reason"]})
                        if static_result["findings"]:
                            approval_body["static_analysis"] = static_result
                        if taint_summary and (taint_summary.get("warnings") or taint_summary.get("flags")):
                            approval_body["taint"] = taint_summary
                        if action_warnings:
                            approval_body["warnings"] = action_warnings
                        if scope_options:
                            approval_body["eligible_scopes"] = scope_options
                        if review_context:
                            approval_body["review_context"] = review_context
                        self.store.db.execute("INSERT INTO approvals VALUES (?,?,?,?,?,?,?,?,?)", (
                            approval_id, client, payload["instance_id"], payload.get("session_id"), fingerprint,
                            version, time.time() + 300, "pending", json.dumps(approval_body),
                        ))
                        tag_prefix = ""
                        if review_context and review_context.get("tags"):
                            tag_labels = ", ".join(t["label"] for t in review_context["tags"][:2])
                            tag_prefix = f"[{review_context['category_label']}: {tag_labels}] "
                        notify_detail = f"{tag_prefix}{action.get('native_tool_name') or action['kind']}: {result['reason']}"
                        if static_result["badges"]:
                            notify_detail += f" [{' | '.join(static_result['badges'][:2])}]"
                        notify_payload = (
                            f"Guardian Approval Needed ({client})",
                            notify_detail,
                        )
            if static_result["findings"]:
                result["static_analysis"] = static_result
            if taint_summary and (taint_summary.get("warnings") or taint_summary.get("flags")):
                result["taint"] = taint_summary
            if action_warnings:
                result["warnings"] = action_warnings
            if matched_grant_id:
                result["grant_id"] = matched_grant_id
            if review_context:
                result["review_context"] = review_context

            # Persist updated session taint & circuit breaker state.
            if taint_state is not None:
                if result["decision"] == "block" and not using_approval and self.mode == "normal":
                    if record_block_and_check_breaker(taint_state, breaker_action_fingerprint(action)):
                        rules.append("taint.circuit_breaker_tripped")
                        notify_payload = (
                            f"Guardian Circuit Breaker Tripped ({client})",
                            taint_state["circuit_breaker_reason"],
                        )
                elif result["decision"] == "allow":
                    if action["kind"] not in taint_state["seen_kinds"]:
                        taint_state["seen_kinds"].append(action["kind"])
                    untrusted_src = is_untrusted_source_action(action)
                    if untrusted_src:
                        taint_state["untrusted_input"] = True
                        if untrusted_src not in taint_state["untrusted_sources"]:
                            taint_state["untrusted_sources"].append(untrusted_src)
                    if sensitive_source:
                        taint_state["sensitive_data"] = True
                        if sensitive_source not in taint_state["sensitive_sources"]:
                            taint_state["sensitive_sources"].append(sensitive_source)
                    taint_state["updated"] = time.time()
                self.store.save_taint(client, payload["instance_id"], session_id, taint_state)
            result.update(decision_id=uuid.uuid4().hex, policy_version=version, matched_rules=rules, project_id=project)
            # Do not cache a one-use approval or temporary scoped-grant verdict for replay.
            if not using_approval and not matched_grant_id and not result.get("auto_allow_source"):
                self.store.db.execute("INSERT OR REPLACE INTO decisions VALUES (?,?,?,?,?)", (scope, request, fingerprint, json.dumps(result), time.time()))
            self.store.event(client, {**payload, "approval_id": approval_id, "decision": result}, "guard.decided")
        if notify_payload is not None:
            send_notification(notify_payload[0], notify_payload[1], urgency="normal")
        return result

    def evaluate_with_wait(self, client, payload, wait_seconds=0.0):
        """Evaluate and optionally pause inline while the user clicks Approve/Reject in the console."""
        result = self.evaluate(client, payload)
        try:
            timeout = min(max(float(wait_seconds or 0.0), 0.0), MAX_WAIT_APPROVAL_SECONDS)
        except (TypeError, ValueError):
            timeout = 0.0
        if result.get("decision") != "approval_required" or timeout <= 0.0 or not result.get("approval_id"):
            return result

        approval_id = result["approval_id"]
        deadline = time.time() + timeout
        while True:
            with self.lock:
                row = self.store.db.execute("SELECT status, expires FROM approvals WHERE id=?", (approval_id,)).fetchone()
            if not row:
                return result
            status = row["status"]
            if status == "approved":
                live_payload = {
                    **payload,
                    "request_id": f"{payload['request_id']}:live:{uuid.uuid4().hex[:8]}",
                    "approval_id": approval_id,
                }
                live_result = self.evaluate(client, live_payload)
                if live_result.get("decision") == "allow":
                    live_result["live_approved"] = True
                return live_result
            if status == "rejected":
                return {
                    "decision": "block",
                    "reason": "Rejected by user in Guardian console",
                    "approval_id": approval_id,
                    "decision_id": uuid.uuid4().hex,
                    "policy_version": result.get("policy_version"),
                    "matched_rules": ["approval.rejected"],
                    "project_id": result.get("project_id"),
                }
            if status != "pending" or row["expires"] <= time.time():
                return result
            remaining = deadline - time.time()
            if remaining <= 0:
                return result
            with self.approval_cv:
                self.approval_cv.wait(timeout=min(0.5, remaining))

    def ingest(self, client, payload, register=False):
        self.validate(payload)
        notify_payload = None
        with self.lock, self.store.db:
            self.touch(client, payload)
            if not register:
                if payload.get("event_type") not in EVENTS:
                    raise ValueError("Unknown event_type")
                self.store.event(client, payload)
                session_id = payload.get("session_id")
                taint_signals = payload.get("taint_signals")
                if session_id and isinstance(taint_signals, dict) and payload.get("event_type") in {"tool.completed", "tool.failed"}:
                    taint_state = normalize_taint_state(
                        self.store.get_taint(client, payload["instance_id"], session_id)
                    )
                    outcome = apply_post_tool_signals(
                        taint_state,
                        taint_signals,
                        native_tool_name=payload.get("native_tool_name"),
                    )
                    if outcome["changed"]:
                        self.store.save_taint(client, payload["instance_id"], session_id, taint_state)
                    if outcome["newly_suspected"]:
                        signals_list = taint_state.get("injection_signals", [])
                        self.store.event(
                            client,
                            {
                                "schema_version": 1,
                                "instance_id": payload["instance_id"],
                                "session_id": session_id,
                                "event_type": "security.prompt_injection_detected",
                                "native_tool_name": payload.get("native_tool_name"),
                                "injection_signals": signals_list,
                            },
                            "security.prompt_injection_detected",
                        )
                        notify_payload = (
                            f"Prompt Injection Signal ({client})",
                            signals_list[0] if signals_list else "Suspicious prompt-injection artifact detected in tool output",
                        )
        if notify_payload is not None:
            send_notification(notify_payload[0], notify_payload[1], urgency="critical")
        return {"ok": True}

    def _shadow_capabilities(self):
        return {
            "can_block": False,
            "reports_tool_outcomes": True,
            "mode": "desktop-session-watcher",
        }

    def observe_shadow_event(
        self,
        client,
        *,
        instance_id,
        session_id=None,
        tool_call_id=None,
        event_type="tool.completed",
        fields=None,
    ):
        """Record an observe-only lifecycle or outcome event from a local desktop session watcher."""
        payload = {
            "schema_version": 1,
            "event_id": uuid.uuid4().hex,
            "instance_id": instance_id,
            "session_id": session_id,
            "tool_call_id": tool_call_id,
            "event_type": event_type,
            "capabilities": self._shadow_capabilities(),
            "observed_only": True,
            **(fields or {}),
        }
        with self.lock, self.store.db:
            self.touch(client, payload)
            self.store.event(client, payload, event_type)
        return {"ok": True}

    def observe_shadow_taint(self, client, *, instance_id, session_id, taint_signals, source="dsh-desktop"):
        """Apply ephemeral PostToolUse prompt-injection/secret signals from an observed session."""
        if not session_id or not isinstance(taint_signals, dict):
            return {"ok": True, "changed": False}
        notify_payload = None
        with self.lock, self.store.db:
            self.touch(client, {"instance_id": instance_id, "capabilities": self._shadow_capabilities()})
            taint_state = normalize_taint_state(self.store.get_taint(client, instance_id, session_id))
            outcome = apply_post_tool_signals(taint_state, taint_signals, native_tool_name=source)
            if outcome["changed"]:
                self.store.save_taint(client, instance_id, session_id, taint_state)
            if outcome["newly_suspected"]:
                signals_list = taint_state.get("injection_signals", [])
                self.store.event(
                    client,
                    {
                        "schema_version": 1,
                        "instance_id": instance_id,
                        "session_id": session_id,
                        "event_type": "security.prompt_injection_detected",
                        "native_tool_name": source,
                        "injection_signals": signals_list,
                        "observed_only": True,
                    },
                    "security.prompt_injection_detected",
                )
                notify_payload = (
                    f"Prompt Injection Signal ({client})",
                    signals_list[0] if signals_list else "Suspicious prompt-injection artifact detected in observed output",
                )
        if notify_payload is not None:
            send_notification(notify_payload[0], notify_payload[1], urgency="critical")
        return {"ok": True, "changed": bool(outcome["changed"])}

    def observe_shadow_tool_call(
        self,
        client,
        *,
        instance_id,
        session_id,
        tool_call_id,
        action,
        source_label="DSH Desktop",
    ):
        """Shadow-evaluate an observed desktop tool call for audit & trajectory analysis.

        Never creates pending live approvals or trips blocking circuit breakers.
        """
        payload = {
            "schema_version": 1,
            "request_id": f"shadow:{tool_call_id}",
            "instance_id": instance_id,
            "session_id": session_id,
            "tool_call_id": tool_call_id,
            "action": action,
            "capabilities": self._shadow_capabilities(),
            "observed_only": True,
        }
        with self.lock, self.store.db:
            self.touch(client, payload)
            cwd_raw = (action.get("arguments") or {}).get("cwd")
            matched_project = None
            resolved_cwd = None
            if isinstance(cwd_raw, str) and cwd_raw.strip():
                try:
                    resolved_cwd = Path(cwd_raw).expanduser().resolve()
                except OSError:
                    resolved_cwd = None
            if resolved_cwd is not None:
                matches = [
                    pid
                    for pid, info in self.config.projects.items()
                    if resolved_cwd.is_relative_to(Path(info["root"]).expanduser().resolve())
                ]
                if matches:
                    matched_project = max(
                        matches,
                        key=lambda pid: len(Path(self.config.projects[pid]["root"]).expanduser().resolve().parts),
                    )
            if matched_project is None and resolved_cwd is None and len(self.config.projects) == 1:
                matched_project = next(iter(self.config.projects))

            if matched_project is None:
                unprotected = str(resolved_cwd) if resolved_cwd is not None else str(cwd_raw or "")
                result = {
                    "decision": "block",
                    "risk": "medium",
                    "reason": (
                        f"[Observed · {source_label}] Folder is not protected yet ({unprotected}); "
                        "add it via 'Save & Protect Folder' in Guardian to track policy in that workspace"
                    ),
                    "decision_id": uuid.uuid4().hex,
                    "policy_version": "shadow:unprotected",
                    "matched_rules": ["shadow.observed", "workspace.unprotected_folder"],
                    "project_id": "",
                    "shadow_audit": True,
                    "observed_only": True,
                }
                if unprotected:
                    result["unprotected_cwd"] = unprotected
                self.store.event(client, {**payload, "decision": result}, "guard.decided")
                return result

            profile = (self.config.clients.get(client) or {}).get("profile", "default")
            if profile not in self.config.profiles:
                profile = "default"
            version = self.config.version(profile, matched_project)
            policy = self.config.policy(profile)
            project_profile = self.config.projects[matched_project].get("profile")
            proj_policy = self.config.policy(project_profile) if project_profile else {}
            combined_globs = list(
                dict.fromkeys(
                    list(policy.get("sensitive_path_globs", []))
                    + list(proj_policy.get("sensitive_path_globs", []))
                )
            )
            combined_keywords = list(
                dict.fromkeys(
                    list(policy.get("sensitive_keywords", []))
                    + list(proj_policy.get("sensitive_keywords", []))
                )
            )
            path_effect = (
                "block"
                if "block" in {policy.get("sensitive_path_effect"), proj_policy.get("sensitive_path_effect")}
                else policy.get("sensitive_path_effect", "approval_required")
            )
            kw_effect = (
                "block"
                if "block" in {policy.get("sensitive_keyword_effect", "block"), proj_policy.get("sensitive_keyword_effect")}
                else policy.get("sensitive_keyword_effect", "block")
            )
            engine = PolicyEngine(
                self.config.projects[matched_project]["root"],
                trusted_destinations=policy.get("trusted_destinations", []),
                session_risk={},
                approval_threshold=policy.get("approval_threshold", 4),
                block_threshold=policy.get("block_threshold", 8),
                sensitive_path_globs=combined_globs,
                sensitive_path_effect=path_effect,
                sensitive_keywords=combined_keywords,
                sensitive_keyword_effect=kw_effect,
            )
            if resolved_cwd is not None and resolved_cwd.is_relative_to(engine.WORKSPACE):
                engine.BASE_CWD = resolved_cwd

            tool = (
                "web_search"
                if action["kind"] == "network" and str(action.get("native_tool_name") or "").lower() in {"web_search", "websearch"}
                else ACTION_TOOLS.get(action["kind"], "unknown")
            )
            result = engine.evaluate_tool_call({"tool_name": tool, "arguments": action.get("arguments") or {}})
            if (
                tool == "unknown"
                and result.get("reason") == "Unknown tool requires approval: unknown"
                and isinstance(action.get("native_tool_name"), str)
                and action["native_tool_name"].strip()
            ):
                result["reason"] = f"Unknown tool requires approval: {action['native_tool_name'].strip()}"
            rules = ["shadow.observed", f"baseline.{action['kind']}.{result['decision']}"]
            canonical = {
                "kind": action["kind"],
                "arguments": action.get("arguments") or {},
                "native_tool_name": action.get("native_tool_name"),
            }
            project_profile = self.config.projects[matched_project].get("profile")
            extra_rules = self.config.policy(project_profile).get("rules", []) if project_profile else []
            for rule in policy.get("rules", []) + extra_rules:
                if rule.get("kind", action["kind"]) == action["kind"] and re.search(rule["pattern"], json.dumps(canonical, sort_keys=True)):
                    rules.append(rule["id"])
                    if result["decision"] != "block":
                        result = {"decision": rule["effect"], "reason": f"Matched rule {rule['id']}", "risk": "high"}

            sensitive_source = is_sensitive_read_decision(action, result)
            static_result = analyze_action(action, workspace=engine.WORKSPACE, base_cwd=engine.BASE_CWD)
            if static_result["findings"]:
                for finding in static_result["findings"]:
                    rules.append(f"static.{finding['id']}")
                if result["decision"] == "allow" and static_result["max_severity"] == "critical":
                    result = {
                        "decision": "approval_required",
                        "risk": "critical",
                        "reason": f"Static capability analysis flagged critical signal: {static_result['badges'][0]}",
                    }
                elif result["decision"] == "approval_required":
                    cur_rank = SEVERITY_ORDER.get(str(result.get("risk", "medium")), 1)
                    if SEVERITY_ORDER.get(static_result["max_severity"], 0) > cur_rank:
                        result["risk"] = static_result["max_severity"]

            taint_state = (
                normalize_taint_state(self.store.get_taint(client, instance_id, session_id))
                if session_id
                else None
            )
            taint_summary = None
            if taint_state is not None:
                destinations = engine.extract_destinations(action.get("arguments") or {})
                if action["kind"] == "shell":
                    cmd_text = str((action.get("arguments") or {}).get("command") or (action.get("arguments") or {}).get("cmd") or "")
                    for tok in re.findall(r"https?://[^\s'\"<>]+", cmd_text):
                        if tok not in destinations:
                            destinations.append(tok)
                result, taint_rules, taint_summary = evaluate_taint_escalation(
                    taint_state, action, result, destinations=destinations
                )
                rules.extend(taint_rules)

            result, preset_rules, preset_warnings, _ = apply_preset_and_scoped_grants(
                preset=self.preset,
                action=action,
                result=result,
                static_result=static_result,
                taint_summary=taint_summary,
                active_grants=[],
                engine=engine,
            )
            rules.extend(preset_rules)
            shadow_review_context = classify_review_context(
                action,
                result,
                static_result=static_result,
                taint_summary=taint_summary,
                engine=engine,
                sensitive_source=sensitive_source,
            )
            if shadow_review_context:
                result["review_context"] = shadow_review_context

            if taint_state is not None:
                # Track data-flow taint for subsequent calls in the observed session (without tripping live breaker).
                if action["kind"] not in taint_state["seen_kinds"]:
                    taint_state["seen_kinds"].append(action["kind"])
                untrusted_src = is_untrusted_source_action(action)
                if untrusted_src:
                    taint_state["untrusted_input"] = True
                    if untrusted_src not in taint_state["untrusted_sources"]:
                        taint_state["untrusted_sources"].append(untrusted_src)
                if sensitive_source:
                    taint_state["sensitive_data"] = True
                    if sensitive_source not in taint_state["sensitive_sources"]:
                        taint_state["sensitive_sources"].append(sensitive_source)
                taint_state["updated"] = time.time()
                self.store.save_taint(client, instance_id, session_id, taint_state)

            raw_reason = str(result.get("reason") or "")
            if result.get("decision") == "approval_required":
                shadow_reason = f"[Audit · {source_label}] Would require approval in live mode: {raw_reason} (already executed; audit only)"
            elif result.get("decision") == "block":
                shadow_reason = f"[Audit · {source_label}] Would block in live mode: {raw_reason} (already executed; audit only)"
            else:
                shadow_reason = f"[Observed · {source_label}] {raw_reason}"

            final_result = {
                **result,
                "reason": shadow_reason,
                "decision_id": uuid.uuid4().hex,
                "policy_version": version,
                "matched_rules": rules,
                "project_id": matched_project,
                "shadow_audit": True,
                "observed_only": True,
            }
            if static_result["findings"]:
                final_result["static_analysis"] = static_result
            if taint_summary and (taint_summary.get("warnings") or taint_summary.get("flags")):
                final_result["taint"] = taint_summary
            if preset_warnings:
                final_result["warnings"] = preset_warnings

            self.store.event(client, {**payload, "decision": final_result}, "guard.decided")
            return final_result

    def reset_session(self, client, instance_id, session_id):
        if not all(isinstance(v, str) and 1 <= len(v) <= 200 for v in (client, instance_id, session_id)):
            raise ValueError("client, instance_id, and session_id are required")
        with self.lock, self.store.db:
            cleared = self.store.clear_taint(client, instance_id, session_id)
            self.store.event(
                "dashboard",
                {
                    "event_type": "session.circuit_breaker_reset",
                    "target_client": client,
                    "target_instance": instance_id,
                    "session_id": session_id,
                    "cleared": bool(cleared),
                },
                "session.circuit_breaker_reset",
            )
            return {"ok": True, "cleared": bool(cleared)}

    def resolve(self, approval_id, choice, *, scope="once"):
        if choice not in {"approved", "rejected"}:
            raise ValueError("choice must be approved or rejected")
        selected_scope = scope or "once"
        if selected_scope not in GRANT_SCOPES:
            raise ValueError(f"scope must be one of: {', '.join(GRANT_SCOPES)}")
        created_grant = None
        with self.lock, self.store.db:
            row = self.store.db.execute(
                "SELECT * FROM approvals WHERE id=? AND status='pending' AND expires>?",
                (approval_id, time.time()),
            ).fetchone()
            if not row:
                raise ValueError("Approval is missing, expired, or already resolved")
            body = json.loads(row["body"])
            if choice == "approved" and selected_scope != "once":
                allowed_options = body.get("eligible_scopes") or []
                matched_opt = next((opt for opt in allowed_options if opt.get("scope") == selected_scope), None)
                if matched_opt is None:
                    raise ValueError(f"Scope '{selected_scope}' is not permitted for this high-risk or sensitive action")
                req = body.get("request") or {}
                project_id = self.project(row["client"], req)
                ttl = PROJECT_EDITS_TTL_SECONDS if selected_scope == "project_edits_15m" else SESSION_COMMAND_TTL_SECONDS
                expires_at = time.time() + ttl
                grant_id = uuid.uuid4().hex
                pattern = matched_opt.get("signature") or ""
                label = matched_opt.get("label") or selected_scope
                warning = matched_opt.get("warning") or ""
                self.store.add_grant(
                    grant_id,
                    client=row["client"],
                    instance=row["instance"],
                    session=row["session"],
                    project=project_id,
                    scope=selected_scope,
                    pattern=pattern,
                    label=label,
                    warning=warning,
                    expires=expires_at,
                )
                created_grant = {
                    "id": grant_id,
                    "scope": selected_scope,
                    "pattern": pattern,
                    "label": label,
                    "warning": warning,
                    "expires": expires_at,
                }
                self.store.event("dashboard", {"event_type": "grant.created", "grant": created_grant}, "grant.created")

            self.store.db.execute("UPDATE approvals SET status=? WHERE id=?", (choice, approval_id))
            self.store.event(
                "dashboard",
                {"approval_id": approval_id, "choice": choice, "scope": selected_scope},
                "approval.resolved",
            )
        with self.approval_cv:
            self.approval_cv.notify_all()
        res = {"ok": True, "scope": selected_scope, "resume": "Waiting tool calls resume automatically; otherwise retry the exact action"}
        if created_grant is not None:
            res["grant"] = created_grant
        return res

    def revoke_grant(self, grant_id):
        with self.lock, self.store.db:
            removed = self.store.revoke_grant(grant_id)
            if not removed:
                raise ValueError("Scoped grant is missing or already expired")
            self.store.event("dashboard", {"event_type": "grant.revoked", "grant_id": grant_id}, "grant.revoked")
            return {"ok": True}

    def revoke_all_grants(self):
        with self.lock, self.store.db:
            count = self.store.revoke_all_grants()
            self.store.event("dashboard", {"event_type": "grant.revoked", "count": count}, "grant.revoked")
            return {"ok": True, "revoked": count}

    def run_self_test(self, project_id, client=None):
        if project_id not in self.config.projects:
            raise ValueError(f"Unknown project_id: {project_id}")
        target_client = client
        if not target_client:
            target_client = next(
                (name for name, info in self.config.clients.items() if project_id in (info.get("projects") or [])),
                None,
            )
        if not target_client or target_client not in self.config.clients:
            raise ValueError(f"No client is granted access to project '{project_id}'")
        root = self.config.projects[project_id]["root"]
        return self.evaluate(
            target_client,
            {
                "schema_version": 1,
                "request_id": f"self-test:{uuid.uuid4().hex[:12]}",
                "instance_id": f"self-test:{target_client}",
                "session_id": f"self-test-{project_id}",
                "project_id": project_id,
                "action": {"kind": "shell", "native_tool_name": "Bash", "arguments": {"command": "pwd", "cwd": root}},
            },
        )

    def snapshot(self):
        from .trajectory_analysis import (
            DEFAULT_MODEL,
            DEFAULT_PERIOD,
            PLACEHOLDER_API_KEYS,
            load_env_file,
            resolve_setting,
        )

        with self.lock:
            self.store.prune()
            instances = []
            for row in self.store.db.execute("SELECT * FROM instances ORDER BY client,id"):
                instances.append({**dict(row), "capabilities": json.loads(row["capabilities"]), "connectivity": "recent activity" if time.time()-row["seen"] < 60 else "stale; activity unknown"})
            approvals = [{**dict(row), "body": json.loads(row["body"])} for row in self.store.db.execute("SELECT * FROM approvals WHERE status IN ('pending','approved') AND expires>? ORDER BY expires", (time.time(),))]
            env_values = load_env_file()
            api_key = resolve_setting("OLLAMA_API_KEY", env_values, "")
            analysis_info = {
                "default_model": resolve_setting("OLLAMA_MODEL", env_values, DEFAULT_MODEL),
                "default_period": DEFAULT_PERIOD,
                "api_key_configured": api_key.lower() not in PLACEHOLDER_API_KEYS,
            }
            clients_list = list(self.config.clients)
            for item in instances:
                if item["client"] not in clients_list:
                    clients_list.append(item["client"])
            return {
                "ok": True,
                "mode": self._effective_mode(),
                "mode_until": self.mode_until,
                "preset": self.preset,
                "presets": PRESET_METADATA,
                "scoped_grants": self.store.active_grants(),
                "health": check_protection_health(self.config, self.store),
                "clients": clients_list,
                "client_grants": {name: list(info.get("projects", [])) for name, info in self.config.clients.items()},
                "instances": instances,
                "approvals": approvals,
                "tainted_sessions": self.store.list_tainted_sessions(),
                "events": self.store.events(limit=200),
                "stats": self.store.stats(),
                "analysis": analysis_info,
                "policies": {name: self.config.policy(name) for name in self.config.profiles},
                "projects": self.config.projects,
            }
