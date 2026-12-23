"""Local authenticated HTTP API and dashboard; no third-party dependencies."""

import argparse
import hmac
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import threading
import time
from urllib.parse import urlparse, parse_qs

from .config import Configuration
from .config_editor import add_project, remove_project, update_trusted_destinations
from .core import Guardian


MAX_BODY = 1024 * 1024


def handler_for(guardian):
    sessions = {}
    tickets = {}
    auth_lock = threading.Lock()

    def issue_session_cookie():
        with auth_lock:
            now = time.time()
            for key in list(sessions):
                if sessions[key] < now:
                    sessions.pop(key, None)
            if len(sessions) >= 100:
                sessions.pop(next(iter(sessions)))
            sid = secrets.token_urlsafe(32)
            sessions[sid] = now + 28800
        return f"guardian_session={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800"

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            super().setup()
            self.connection.settimeout(10)

        def log_message(self, *args):
            return

        def send(self, status, body, content_type="application/json", extra=None):
            raw = json.dumps(body).encode() if content_type == "application/json" else body.encode()
            self.send_response(status)
            for name, value in {
                "Content-Type": content_type, "Content-Length": str(len(raw)),
                "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'",
                **(extra or {}),
            }.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(raw)

        def identity(self):
            token = self.headers.get("Authorization", "").removeprefix("Bearer ")
            if not token.isascii():
                return None
            if hmac.compare_digest(token, guardian.config.admin_token):
                return "@admin"
            for credential, client in guardian.config.tokens.items():
                if hmac.compare_digest(token, credential):
                    return client
            jar = cookies.SimpleCookie()
            try:
                jar.load(self.headers.get("Cookie", ""))
            except cookies.CookieError:
                return None
            session = jar.get("guardian_session")
            if session and sessions.get(session.value, 0) > time.time():
                return "@admin"
            return None

        def valid_host(self):
            return self.headers.get("Host") in {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"}

        def same_origin(self):
            origin = self.headers.get("Origin")
            return origin is None or origin in {f"http://127.0.0.1:{self.server.server_port}", f"http://localhost:{self.server.server_port}"}

        def do_GET(self):
            if not self.valid_host():
                return self.send(403, {"error": "Invalid Host"})
            parsed = urlparse(self.path)
            if parsed.path == "/health":
                return self.send(200, {"ok": True, "service": "agent-guardian", "schema_version": 1, "mode": guardian.mode})
            if parsed.path == "/unlock":
                query = parse_qs(parsed.query)
                raw_ticket = (query.get("ticket") or [""])[0]
                valid = False
                if raw_ticket:
                    with auth_lock:
                        now = time.time()
                        for key in list(tickets):
                            if tickets[key] < now:
                                tickets.pop(key, None)
                        exp = tickets.pop(raw_ticket, None)
                        valid = exp is not None and exp > now
                headers = {"Location": "/"}
                if valid:
                    headers["Set-Cookie"] = issue_session_cookie()
                return self.send(302, "", "text/plain", extra=headers)
            assets = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"), "/style.css": ("style.css", "text/css")}
            if parsed.path in assets:
                name, mime = assets[parsed.path]
                return self.send(200, (Path(__file__).parent / "dashboard" / name).read_text(), mime)
            identity = self.identity()
            if identity != "@admin":
                return self.send(403, {"error": "Dashboard authorization required"})
            if parsed.path == "/v1/status":
                return self.send(200, guardian.snapshot())
            if parsed.path == "/v1/approvals":
                return self.send(200, guardian.snapshot()["approvals"])
            if parsed.path == "/v1/events":
                query = parse_qs(parsed.query)
                with guardian.lock:
                    return self.send(200, guardian.store.events(query.get("client", [None])[0]))
            if parsed.path == "/v1/stream":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                # Short bounded streams reconnect automatically, avoiding unlimited idle threads.
                self.wfile.write(("data: " + json.dumps(guardian.snapshot()) + "\n\nretry: 3000\n\n").encode())
                self.wfile.flush()
                self.close_connection = True
                return
            self.send(404, {"error": "not_found"})

        def do_POST(self):
            self.close_connection = True
            if not self.valid_host() or not self.same_origin():
                return self.send(403, {"error": "Invalid host or cross-origin request"})
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                return self.send(415, {"error": "Expected application/json"})
            try:
                if self.headers.get("Transfer-Encoding"):
                    raise ValueError("Transfer-Encoding is not supported")
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= MAX_BODY:
                    return self.send(413, {"error": "Request body exceeds limit or is empty", "decision": "block"})
                payload = json.loads(self.rfile.read(length))
                if not isinstance(payload, dict):
                    raise ValueError("Expected a JSON object")
                if self.path == "/login":
                    if not isinstance(payload.get("token"), str) or not hmac.compare_digest(payload["token"], guardian.config.admin_token):
                        return self.send(403, {"error": "Invalid dashboard token"})
                    return self.send(200, {"ok": True}, extra={"Set-Cookie": issue_session_cookie()})
                identity = self.identity()
                if not identity:
                    return self.send(401, {"error": "Bearer credential required", "decision": "block"})
                if self.path == "/v1/auth/ticket":
                    if identity != "@admin":
                        return self.send(403, {"error": "Dashboard authorization required"})
                    with auth_lock:
                        now = time.time()
                        for key in list(tickets):
                            if tickets[key] < now:
                                tickets.pop(key, None)
                        if len(tickets) >= 50:
                            tickets.pop(next(iter(tickets)))
                        ticket = secrets.token_urlsafe(32)
                        tickets[ticket] = now + 60.0
                    return self.send(
                        200,
                        {
                            "ok": True,
                            "ticket": ticket,
                            "expires_in": 60,
                            "url": f"http://127.0.0.1:{self.server.server_port}/unlock?ticket={ticket}",
                        },
                    )
                if self.path == "/v1/mode":
                    if identity != "@admin":
                        return self.send(403, {"error": "Dashboard authorization required"})
                    return self.send(200, guardian.set_mode(payload.get("mode")))
                if self.path == "/v1/sessions/reset":
                    if identity != "@admin":
                        return self.send(403, {"error": "Dashboard authorization required"})
                    return self.send(
                        200,
                        guardian.reset_session(
                            payload.get("client"),
                            payload.get("instance") or payload.get("instance_id"),
                            payload.get("session") or payload.get("session_id"),
                        ),
                    )
                if self.path == "/v1/config/projects":
                    if identity != "@admin":
                        return self.send(403, {"error": "Dashboard authorization required"})
                    project_id, resolved_dir, _ = add_project(
                        guardian.config.path,
                        payload.get("root", ""),
                        name=payload.get("name") or None,
                        clients=payload.get("clients"),
                    )
                    guardian.reload_config()
                    hook_results = {}
                    requested_hooks = payload.get("install_hooks") or []
                    if requested_hooks:
                        import importlib.util
                        import sys as _sys
                        root_dir = Path(__file__).resolve().parents[1]
                        py_bin = root_dir / ".venv/bin/python"
                        py_exec = py_bin if py_bin.exists() else Path(_sys.executable)
                        spec_i = importlib.util.spec_from_file_location("guardian_inst_ui", root_dir / "scripts/install.py")
                        mod_i = importlib.util.module_from_spec(spec_i)
                        spec_i.loader.exec_module(mod_i)
                        spec_s = importlib.util.spec_from_file_location("guardian_setup_ui", root_dir / "scripts/setup_agent.py")
                        mod_s = importlib.util.module_from_spec(spec_s)
                        spec_s.loader.exec_module(mod_s)
                        for hook_agent in requested_hooks:
                            try:
                                if hook_agent == "claude-code":
                                    mod_i.merge_claude(resolved_dir, py_exec, guardian.config.state_dir)
                                    hook_results[hook_agent] = "installed"
                                elif hook_agent == "codex":
                                    mod_i.merge_codex(resolved_dir, py_exec, guardian.config.state_dir)
                                    hook_results[hook_agent] = "installed (trust via /hooks in Codex)"
                                elif hook_agent == "opencode":
                                    mod_s.merge_opencode_config(resolved_dir / "opencode.json", root_dir / "adapters/opencode")
                                    hook_results[hook_agent] = "installed"
                            except Exception as exc:
                                hook_results[hook_agent] = f"error: {exc}"
                    return self.send(
                        200,
                        {"ok": True, "project_id": project_id, "root": str(resolved_dir), "hooks": hook_results},
                    )
                if self.path == "/v1/config/projects/remove":
                    if identity != "@admin":
                        return self.send(403, {"error": "Dashboard authorization required"})
                    remove_project(guardian.config.path, str(payload.get("project_id") or ""))
                    guardian.reload_config()
                    return self.send(200, {"ok": True})
                if self.path == "/v1/config/trusted-destinations":
                    if identity != "@admin":
                        return self.send(403, {"error": "Dashboard authorization required"})
                    hosts = update_trusted_destinations(
                        guardian.config.path,
                        profile=str(payload.get("profile") or "default"),
                        add=payload.get("add"),
                        remove=payload.get("remove"),
                    )
                    guardian.reload_config()
                    return self.send(200, {"ok": True, "trusted_destinations": hosts})
                if self.path.startswith("/v1/approvals/") and self.path.endswith("/resolve"):
                    if identity != "@admin":
                        return self.send(403, {"error": "Dashboard authorization required"})
                    return self.send(200, guardian.resolve(self.path.split("/")[3], payload.get("choice")))
                if self.path == "/v1/analysis/trajectories":
                    if identity != "@admin":
                        return self.send(403, {"error": "Dashboard authorization required"})
                    from .trajectory_analysis import (
                        DEFAULT_MODEL,
                        DEFAULT_PERIOD,
                        analyze_trajectories,
                        load_env_file,
                        resolve_setting,
                    )

                    period = payload.get("period", DEFAULT_PERIOD)
                    if not isinstance(period, (str, int, float)) or isinstance(period, bool):
                        raise ValueError("Invalid period")
                    client_filter = payload.get("client") or None
                    if client_filter is not None and (
                        not isinstance(client_filter, str) or client_filter not in guardian.config.clients
                    ):
                        raise ValueError("Unknown client filter")
                    model = payload.get("model") or None
                    if model is not None and (not isinstance(model, str) or not 1 <= len(model.strip()) <= 120):
                        raise ValueError("Invalid model name")
                    dry_run = bool(payload.get("dry_run", False))
                    self.connection.settimeout(90)
                    env_values = load_env_file()
                    resolved_model = (model.strip() if model else "") or resolve_setting("OLLAMA_MODEL", env_values, DEFAULT_MODEL)
                    try:
                        text = analyze_trajectories(
                            db_path=guardian.config.state_dir / "guardian.sqlite3",
                            period=period,
                            model=resolved_model,
                            client=client_filter,
                            dry_run=dry_run,
                        )
                    except RuntimeError as exc:
                        return self.send(502, {"error": str(exc)})
                    return self.send(
                        200,
                        {
                            "ok": True,
                            "period": str(period),
                            "client": client_filter,
                            "model": resolved_model,
                            "dry_run": dry_run,
                            "generated_at": time.time(),
                            "analysis": text,
                        },
                    )
                if identity == "@admin":
                    return self.send(403, {"error": "Use a client credential for adapter requests"})
                if self.path in {"/v1/evaluate", "/evaluate_tool_call"}:
                    if self.path == "/evaluate_tool_call":
                        # Authenticated migration endpoint. Policy identity comes from the token.
                        from .protocol import legacy_request
                        payload = legacy_request(payload)
                    wait_seconds = payload.get("wait_seconds", 0)
                    if isinstance(wait_seconds, (int, float)) and not isinstance(wait_seconds, bool) and wait_seconds > 0:
                        self.connection.settimeout(min(float(wait_seconds), 120.0) + 15.0)
                        return self.send(200, guardian.evaluate_with_wait(identity, payload, wait_seconds=wait_seconds))
                    return self.send(200, guardian.evaluate(identity, payload))
                if self.path == "/v1/events":
                    return self.send(200, guardian.ingest(identity, payload))
                if self.path in {"/v1/instances/register", "/v1/instances/heartbeat"}:
                    return self.send(200, guardian.ingest(identity, payload, register=True))
                self.send(404, {"error": "not_found"})
            except (ValueError, KeyError, TypeError) as exc:
                self.send(400, {"decision": "block", "reason": str(exc)})
            except Exception:
                self.send(500, {"decision": "block", "reason": "Guardian internal error; failing closed"})

    return Handler


def main():
    parser = argparse.ArgumentParser(description="Independent local agent Guardian")
    parser.add_argument("--config", default="config/guardian.toml")
    parser.add_argument("--state-dir")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--check", action="store_true", help="Validate config and initialize credentials without listening")
    args = parser.parse_args()
    config = Configuration(args.config, args.state_dir)
    if args.check:
        print(f"Configuration valid. Credentials: {config.state_dir / 'tokens'}")
        return
    guardian = Guardian(config)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), handler_for(guardian))
    print(f"Guardian dashboard: http://127.0.0.1:{server.server_port}", flush=True)
    print(f"Dashboard login token file: {config.state_dir / 'tokens' / 'dashboard'}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        guardian.close()
