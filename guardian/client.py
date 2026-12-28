"""Small standard-library client used by Python adapters, independent of engine code."""

import json
import os
from pathlib import Path
import socket
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import ProxyHandler, Request, build_opener
import uuid

from .protocol import legacy_request

# Never route local loopback requests through system HTTP_PROXY / http_proxy.
_LOOPBACK_OPENER = build_opener(ProxyHandler({}))


def settings(agent):
    base = os.environ.get("GUARDIAN_URL", "http://127.0.0.1:8765").rstrip("/")
    parsed = urlparse(base)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"} or parsed.username or parsed.password or parsed.path:
        raise RuntimeError("GUARDIAN_URL must be a local HTTP origin")
    token_file = Path(os.environ.get("GUARDIAN_TOKEN_FILE", f"~/.local/state/agent-guardian/tokens/{agent}")).expanduser()
    token = os.environ.get("GUARDIAN_TOKEN") or token_file.read_text().strip()
    instance = os.environ.get("GUARDIAN_INSTANCE_ID", f"{socket.gethostname()}:{agent}")
    return base, token, instance


def post(agent, path, payload, *, timeout_seconds=None):
    base, token, instance = settings(agent)
    request = Request(base + path, data=json.dumps({"schema_version": 1, "instance_id": instance, **payload}).encode(),
                      headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"}, method="POST")
    timeout = float(timeout_seconds) if timeout_seconds is not None else float(os.environ.get("GUARDIAN_TIMEOUT_SECONDS", "5"))
    try:
        with _LOOPBACK_OPENER.open(request, timeout=timeout) as response:
            return json.load(response)
    except HTTPError:
        raise
    except (URLError, ConnectionRefusedError) as exc:
        raise RuntimeError(
            "Personal AI Guardian is not running — launch it from your Applications menu or run 'bash start.sh'"
        ) from exc


def evaluate(agent, payload):
    request = legacy_request(payload)
    # Repeated delivery of the same native call and input evaluates once. Permission
    # and execution stages may differ, so the service also deduplicates risk by call.
    import hashlib
    if payload.get("tool_call_id"):
        digest = hashlib.sha256(json.dumps(request["action"], sort_keys=True).encode()).hexdigest()[:16]
        request["request_id"] = f"{payload['tool_call_id']}:{digest}"
    request.pop("instance_id", None)
    request["project_id"] = os.environ.get("GUARDIAN_PROJECT_ID") or request.get("project_id")
    request["approval_id"] = os.environ.get("GUARDIAN_APPROVAL_ID") or request.get("approval_id")
    request["capabilities"] = payload.get("capabilities", {"can_block": True, "reports_tool_outcomes": False})
    env_wait = os.environ.get("GUARDIAN_WAIT_APPROVAL_SECONDS")
    raw_wait = env_wait if env_wait not in (None, "") else payload.get("wait_seconds", 0)
    wait_seconds = float(raw_wait or 0)
    if wait_seconds > 0:
        request["wait_seconds"] = wait_seconds
    base_timeout = float(os.environ.get("GUARDIAN_TIMEOUT_SECONDS", "5"))
    effective_timeout = max(base_timeout, wait_seconds + 15.0) if wait_seconds > 0 else base_timeout
    result = post(agent, "/v1/evaluate", request, timeout_seconds=effective_timeout)
    if not isinstance(result, dict) or result.get("decision") not in {"allow", "block", "approval_required"}:
        raise RuntimeError("Guardian returned an invalid decision")
    return result


def event(agent, event_type, **fields):
    return post(agent, "/v1/events", {"event_id": uuid.uuid4().hex, "event_type": event_type, **fields})
