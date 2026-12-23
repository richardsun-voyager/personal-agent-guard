"""Guardian orchestration. Agent integrations depend only on the HTTP contract."""

import hashlib
import json
import re
import threading
import time
import uuid
from pathlib import Path

from .config import Configuration
from .notify import send_notification
from .policy import PolicyEngine
from .prompt_injection import (
    apply_post_tool_signals,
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
}


class Guardian:
    def __init__(self, config):
        self.config = config
        self.store = Store(config.state_dir / "guardian.sqlite3", config.data.get("retention_days", 30))
        self.lock = threading.RLock()
        self.approval_cv = threading.Condition()
        self.mode = "normal"
        self.engines = {}
        self.last_prune = 0

    def set_mode(self, mode):
        if mode not in GUARD_MODES:
            raise ValueError(f"mode must be one of: {', '.join(sorted(GUARD_MODES))}")
        with self.lock, self.store.db:
            self.mode = mode
            self.store.event("dashboard", {"mode": mode, "event_type": "guard.mode_changed"}, "guard.mode_changed")
            return {"ok": True, "mode": self.mode}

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
            if self.mode == "paused":
                result = {
                    "decision": "block",
                    "reason": "Guardian is paused (emergency block-all mode active in console)",
                    "decision_id": uuid.uuid4().hex,
                    "policy_version": "mode:paused",
                    "matched_rules": ["console.mode.paused"],
                    "project_id": payload.get("project_id") or "",
                }
                self.store.event(client, {**payload, "decision": result}, "guard.decided")
                return result
            project = self.project(client, payload)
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
                engine = PolicyEngine(
                    self.config.projects[project]["root"],
                    trusted_destinations=policy.get("trusted_destinations", []),
                    session_risk=json.loads(state["state"]) if state else {},
                    approval_threshold=policy.get("approval_threshold", 4), block_threshold=policy.get("block_threshold", 8),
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
            tool = ACTION_TOOLS.get(action["kind"], "unknown")
            # Evaluate without trajectory first so an approval never bypasses a current hard block.
            result = engine.evaluate_tool_call({"tool_name": tool, "arguments": action["arguments"]})
            rules = [f"baseline.{action['kind']}.{result['decision']}"]
            if self.mode == "read_only":
                if action["kind"] not in {"file.read", "file.search", "shell"} or result["decision"] != "allow":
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
                        self.store.db.execute("INSERT INTO approvals VALUES (?,?,?,?,?,?,?,?,?)", (
                            approval_id, client, payload["instance_id"], payload.get("session_id"), fingerprint,
                            version, time.time() + 300, "pending", json.dumps(approval_body),
                        ))
                        notify_detail = f"{action.get('native_tool_name') or action['kind']}: {result['reason']}"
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

            # Persist updated session taint & circuit breaker state.
            if taint_state is not None:
                if result["decision"] == "block" and not using_approval and self.mode == "normal":
                    if record_block_and_check_breaker(taint_state, fingerprint):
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
            # Do not cache a one-use approval's allow verdict for replay.
            if not using_approval:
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

    def resolve(self, approval_id, choice):
        if choice not in {"approved", "rejected"}:
            raise ValueError("choice must be approved or rejected")
        with self.lock, self.store.db:
            changed = self.store.db.execute("UPDATE approvals SET status=? WHERE id=? AND status='pending' AND expires>?", (choice, approval_id, time.time())).rowcount
            if not changed:
                raise ValueError("Approval is missing, expired, or already resolved")
            self.store.event("dashboard", {"approval_id": approval_id, "choice": choice}, "approval.resolved")
        with self.approval_cv:
            self.approval_cv.notify_all()
        return {"ok": True, "resume": "Waiting tool calls resume automatically; otherwise retry the exact action"}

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
            return {
                "ok": True,
                "mode": self.mode,
                "clients": list(self.config.clients),
                "client_grants": {name: list(info.get("projects", [])) for name, info in self.config.clients.items()},
                "instances": instances,
                "approvals": approvals,
                "tainted_sessions": self.store.list_tainted_sessions(),
                "events": self.store.events(),
                "stats": self.store.stats(),
                "analysis": analysis_info,
                "policies": {name: self.config.policy(name) for name in self.config.profiles},
                "projects": self.config.projects,
            }
