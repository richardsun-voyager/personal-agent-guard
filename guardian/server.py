"""Local authenticated HTTP API and dashboard; no third-party dependencies."""

import argparse
import hmac
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import sys
import threading
import time
import traceback
from urllib.parse import urlparse, parse_qs

from .config import Configuration
from .config_editor import (
    add_project,
    remove_project,
    set_codex_web_search_disabled,
    update_trusted_destinations,
)
from .core import Guardian


MAX_BODY = 1024 * 1024


def handler_for(guardian):
    sessions = {}
    tickets = {}
    auth_lock = threading.Lock()
    app_root = str(Path(__file__).resolve().parents[1])
    dashboard_dir = Path(__file__).parent / "dashboard"
    cached_assets = {}
    for asset_name in ("index.html", "app.js", "style.css"):
        asset_path = dashboard_dir / asset_name
        if asset_path.is_file():
            cached_assets[asset_name] = asset_path.read_text(encoding="utf-8")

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
            self.close_connection = True
            raw = json.dumps(body).encode("utf-8") if content_type.startswith("application/json") else body.encode("utf-8")
            self.send_response(status)
            for name, value in {
                "Content-Type": content_type, "Content-Length": str(len(raw)),
                "Connection": "close",
                "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'",
                **(extra or {}),
            }.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(raw)
            self.wfile.flush()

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
            self.close_connection = True
            try:
                if not self.valid_host():
                    return self.send(403, {"error": "Invalid Host"})
                parsed = urlparse(self.path)
                if parsed.path == "/health":
                    return self.send(
                        200,
                        {
                            "ok": True,
                            "service": "agent-guardian",
                            "schema_version": 1,
                            "mode": guardian.mode,
                            "pid": os.getpid(),
                            "root": app_root,
                        },
                    )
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
                    return self.send(302, "", "text/plain; charset=utf-8", extra=headers)
                assets = {
                    "/": ("index.html", "text/html; charset=utf-8"),
                    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
                    "/style.css": ("style.css", "text/css; charset=utf-8"),
                }
                if parsed.path in assets:
                    name, mime = assets[parsed.path]
                    asset_path = dashboard_dir / name
                    try:
                        text = asset_path.read_text(encoding="utf-8")
                    except OSError:
                        text = cached_assets.get(name, "")
                        if not text:
                            return self.send(500, {"error": f"Dashboard asset missing: {name}"})
                    return self.send(200, text, mime)
                identity = self.identity()
                if identity != "@admin":
                    return self.send(403, {"error": "Dashboard authorization required"})
                if parsed.path == "/v1/status":
                    return self.send(200, guardian.snapshot())
                if parsed.path == "/v1/approvals":
                    return self.send(200, guardian.snapshot()["approvals"])
                if parsed.path == "/v1/events":
                    query = parse_qs(parsed.query)
                    client_q = query.get("client", [None])[0]
                    raw_limit = query.get("limit", ["200"])[0]
                    try:
                        limit_q = int(raw_limit)
                    except (TypeError, ValueError):
                        limit_q = 200
                    with guardian.lock:
                        return self.send(200, guardian.store.events(client_q, limit=limit_q))
                if parsed.path == "/v1/stream":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    # Short bounded streams reconnect automatically, avoiding unlimited idle threads.
                    self.wfile.write(("data: " + json.dumps(guardian.snapshot()) + "\n\nretry: 3000\n\n").encode("utf-8"))
                    self.wfile.flush()
                    self.close_connection = True
                    return
                self.send(404, {"error": "not_found"})
            except Exception as exc:
                traceback.print_exc(file=sys.stderr)
                sys.stderr.flush()
                try:
                    self.send(500, {"error": f"Guardian GET error: {type(exc).__name__}: {exc}"})
                except OSError:
                    pass

        def do_POST(self):
            self.close_connection = True
            identity = None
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
                    return self.send(
                        200,
                        guardian.set_mode(payload.get("mode"), duration_seconds=payload.get("duration_seconds")),
                    )
                if self.path == "/v1/preset":
                    if identity != "@admin":
                        return self.send(403, {"error": "Dashboard authorization required"})
                    return self.send(200, guardian.set_preset(payload.get("preset")))
                if self.path == "/v1/grants/revoke-all":
                    if identity != "@admin":
                        return self.send(403, {"error": "Dashboard authorization required"})
                    return self.send(200, guardian.revoke_all_grants())
                if self.path.startswith("/v1/grants/") and self.path.endswith("/revoke"):
                    if identity != "@admin":
                        return self.send(403, {"error": "Dashboard authorization required"})
                    return self.send(200, guardian.revoke_grant(self.path.split("/")[3]))
                if self.path == "/v1/health/repair":
                    if identity != "@admin":
                        return self.send(403, {"error": "Dashboard authorization required"})
                    from .health_check import repair_project_hooks

                    project_id = str(payload.get("project_id") or "")
                    if project_id not in guardian.config.projects:
                        raise ValueError(f"Unknown project_id: {project_id}")
                    agents = payload.get("agents") or ["codex", "claude-code", "opencode", "deepseek-harness"]
                    if not isinstance(agents, list) or not all(isinstance(a, str) for a in agents):
                        raise ValueError("agents must be a list of strings")
                    repaired = repair_project_hooks(
                        Path(guardian.config.projects[project_id]["root"]),
                        agents,
                        guardian.config.state_dir,
                        config_path=guardian.config.path,
                        project_id=project_id,
                    )
                    if any(a in {"deepseek-harness", "openclaw", "hermes"} for a in agents):
                        guardian.reload_config()
                    return self.send(200, {"ok": True, "project_id": project_id, "hooks": repaired})
                if self.path == "/v1/health/test":
                    if identity != "@admin":
                        return self.send(403, {"error": "Dashboard authorization required"})
                    res = guardian.run_self_test(str(payload.get("project_id") or ""), payload.get("client") or None)
                    return self.send(200, {"ok": True, "result": res})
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
                        try:
                            from .health_check import repair_project_hooks
                            hook_list = [str(a) for a in requested_hooks]
                            hook_results = repair_project_hooks(
                                resolved_dir,
                                hook_list,
                                guardian.config.state_dir,
                                config_path=guardian.config.path,
                                project_id=project_id,
                            )
                            if any(a in {"deepseek-harness", "openclaw", "hermes"} for a in hook_list):
                                guardian.reload_config()
                        except Exception as exc:
                            hook_results = {"error": str(exc)}
                    return self.send(
                        200,
                        {"ok": True, "project_id": project_id, "root": str(resolved_dir), "hooks": hook_results},
                    )
                if self.path == "/v1/config/projects/remove":
                    if identity != "@admin":
                        return self.send(403, {"error": "Dashboard authorization required"})
                    project_id = str(payload.get("project_id") or "")
                    removed_hooks = {}
                    if payload.get("remove_hooks") and project_id in guardian.config.projects:
                        from .health_check import remove_project_hooks
                        removed_hooks = remove_project_hooks(Path(guardian.config.projects[project_id]["root"]))
                    remove_project(guardian.config.path, project_id)
                    guardian.reload_config()
                    return self.send(200, {"ok": True, "removed_hooks": removed_hooks})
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
                if self.path == "/v1/config/codex-web-search":
                    if identity != "@admin":
                        return self.send(403, {"error": "Dashboard authorization required"})
                    if not isinstance(payload.get("disabled"), bool):
                        raise ValueError("disabled must be a boolean")
                    status = set_codex_web_search_disabled(payload["disabled"])
                    return self.send(200, {"ok": True, **status})
                if self.path.startswith("/v1/approvals/") and self.path.endswith("/resolve"):
                    if identity != "@admin":
                        return self.send(403, {"error": "Dashboard authorization required"})
                    return self.send(
                        200,
                        guardian.resolve(
                            self.path.split("/")[3],
                            payload.get("choice"),
                            scope=payload.get("scope") or "once",
                        ),
                    )
                if self.path == "/v1/analysis/trajectories":
                    if identity != "@admin":
                        return self.send(403, {"error": "Dashboard authorization required"})
                    from .local_digest import build_local_digest
                    from .trajectory_analysis import (
                        DEFAULT_LOCAL_MODEL,
                        DEFAULT_MODEL,
                        DEFAULT_PERIOD,
                        LOCAL_OLLAMA_BASE_URL,
                        analyze_trajectories,
                        load_env_file,
                        resolve_setting,
                    )

                    period = payload.get("period", DEFAULT_PERIOD)
                    if not isinstance(period, (str, int, float)) or isinstance(period, bool):
                        raise ValueError("Invalid period")
                    client_filter = payload.get("client") or None
                    observed_clients = {
                        row["client"]
                        for row in guardian.store.db.execute("SELECT DISTINCT client FROM instances")
                    }
                    known_clients = set(guardian.config.clients) | observed_clients
                    if client_filter is not None and (
                        not isinstance(client_filter, str) or client_filter not in known_clients
                    ):
                        raise ValueError("Unknown client filter")
                    provider = str(payload.get("provider") or "ollama_cloud").strip().lower()
                    if provider not in {"local_digest", "local_ollama", "ollama_cloud"}:
                        raise ValueError("Invalid analysis provider")
                    if provider == "local_digest":
                        digest = build_local_digest(
                            guardian.config.state_dir / "guardian.sqlite3",
                            period=period,
                            client=client_filter,
                        )
                        return self.send(
                            200,
                            {
                                "ok": True,
                                "provider": "local_digest",
                                "period": str(period),
                                "client": client_filter,
                                "model": "deterministic-local",
                                "dry_run": False,
                                "generated_at": time.time(),
                                "analysis": digest["text"],
                                "suggestions": digest["suggestions"],
                            },
                        )

                    model = payload.get("model") or None
                    if model is not None and (not isinstance(model, str) or not 1 <= len(model.strip()) <= 120):
                        raise ValueError("Invalid model name")
                    dry_run = bool(payload.get("dry_run", False))
                    self.connection.settimeout(90)
                    env_values = load_env_file()
                    if provider == "local_ollama":
                        resolved_model = (model.strip() if model else "") or DEFAULT_LOCAL_MODEL
                        base_url = LOCAL_OLLAMA_BASE_URL
                    else:
                        resolved_model = (model.strip() if model else "") or resolve_setting("OLLAMA_MODEL", env_values, DEFAULT_MODEL)
                        base_url = None
                    try:
                        text = analyze_trajectories(
                            db_path=guardian.config.state_dir / "guardian.sqlite3",
                            period=period,
                            model=resolved_model,
                            base_url=base_url,
                            client=client_filter,
                            dry_run=dry_run,
                        )
                    except RuntimeError as exc:
                        return self.send(502, {"error": str(exc)})
                    return self.send(
                        200,
                        {
                            "ok": True,
                            "provider": provider,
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
                self.send(400, {"error": str(exc), "decision": "block", "reason": str(exc)})
            except OSError as exc:
                print(f"[guardian] OS error on {self.path}: {exc}", file=sys.stderr, flush=True)
                msg = str(exc) if identity == "@admin" else "Guardian filesystem error; failing closed"
                self.send(400 if identity == "@admin" else 500, {"error": msg, "decision": "block", "reason": msg})
            except Exception as exc:
                traceback.print_exc(file=sys.stderr)
                sys.stderr.flush()
                if identity == "@admin":
                    detail = f"{type(exc).__name__}: {exc}"
                    self.send(500, {"error": detail, "decision": "block", "reason": detail})
                else:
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
    from .dsh_watcher import DshSessionWatcher

    dsh_watcher = DshSessionWatcher(guardian)
    dsh_watcher.start()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), handler_for(guardian))
    print(f"Guardian dashboard: http://127.0.0.1:{server.server_port}", flush=True)
    print(f"Dashboard login token file: {config.state_dir / 'tokens' / 'dashboard'}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        dsh_watcher.stop()
        server.server_close()
        guardian.close()
