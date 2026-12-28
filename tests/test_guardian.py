import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
import os
import subprocess
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

urlopen = build_opener(ProxyHandler({})).open

from guardian.config import Configuration
from guardian.core import Guardian
from guardian.server import handler_for


class GuardianTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.project = self.root / "project"
        self.project.mkdir()
        config_path = self.root / "guardian.toml"
        config_path.write_text(f'''
[projects.demo]
root = {json.dumps(str(self.project))}
[profiles.default]
approval_threshold = 4
block_threshold = 8
[clients.first]
profile = "default"
projects = ["demo"]
[clients.future-agent]
profile = "default"
projects = ["demo"]
''')
        self.config = Configuration(config_path, self.root / "state")
        self.guard = Guardian(self.config)

    def tearDown(self):
        self.guard.close()
        self.temp.cleanup()

    def request(self, command="git status", **fields):
        return {"schema_version": 1, "instance_id": "local", "session_id": "s1",
                "request_id": "r1", "project_id": "demo",
                "action": {"kind": "shell", "native_tool_name": "Bash", "arguments": {"command": command}}, **fields}

    def test_future_agent_uses_same_engine_and_contract(self):
        self.assertEqual(self.guard.evaluate("future-agent", self.request())["decision"], "allow")
        self.assertEqual(self.guard.snapshot()["instances"][0]["client"], "future-agent")

    def test_invalid_protocol_and_project_grants(self):
        for fields in ({"schema_version": 2}, {"instance_id": []}, {"project_id": "unauthorized"}, {"action": {"kind": "shell", "arguments": []}}):
            with self.assertRaises(ValueError):
                self.guard.evaluate("first", self.request(**fields))

    def test_risk_is_scoped_and_persists_across_restart(self):
        one = self.guard.evaluate("first", self.request("rm forbidden"))
        duplicate = self.guard.evaluate("first", self.request("rm forbidden"))
        self.assertEqual(one, duplicate)
        self.assertEqual(one["session_risk_score"], 4)
        self.guard.close()
        self.guard = Guardian(self.config)
        two = self.guard.evaluate("first", self.request("rm forbidden", request_id="r2"))
        other = self.guard.evaluate("future-agent", self.request("git status"))
        instance = self.guard.evaluate("first", self.request("git status", instance_id="another"))
        self.assertEqual(two["session_risk_score"], 8)
        self.assertEqual(other["decision"], "allow")
        self.assertEqual(instance["decision"], "allow")

    def test_request_id_reuse_with_different_input_fails(self):
        self.guard.evaluate("first", self.request())
        with self.assertRaises(ValueError):
            self.guard.evaluate("first", self.request("git push"))

    def test_repeated_native_call_does_not_double_risk(self):
        self.guard.evaluate("first", self.request("rm forbidden", tool_call_id="call1"))
        duplicate = self.guard.evaluate("first", self.request("rm forbidden", tool_call_id="call1", request_id="execution"))
        self.assertEqual(duplicate["session_risk_score"], 4)
        result = self.guard.evaluate("first", self.request("rm forbidden", tool_call_id="call2", request_id="next"))
        self.assertEqual(result["session_risk_score"], 8)

    def test_approval_exact_single_use_and_no_auto_execution(self):
        request = self.request("git push")
        decision = self.guard.evaluate("first", request)
        approval = decision["approval_id"]
        self.guard.resolve(approval, "approved")
        self.assertEqual(self.guard.evaluate("future-agent", {**request, "approval_id": approval})["decision"], "block")
        retry = {**request, "approval_id": approval}
        self.assertEqual(self.guard.evaluate("first", retry)["decision"], "allow")
        self.assertEqual(self.guard.evaluate("first", retry)["decision"], "block")

    def test_approval_reject_expiration_and_argument_binding(self):
        request = self.request("git push")
        approval = self.guard.evaluate("first", request)["approval_id"]
        self.guard.resolve(approval, "approved")
        changed = self.request("git push other", request_id="changed", approval_id=approval)
        self.assertEqual(self.guard.evaluate("first", changed)["decision"], "block")
        self.guard.store.db.execute("UPDATE approvals SET expires=0 WHERE id=?", (approval,))
        self.guard.store.db.commit()
        self.assertEqual(self.guard.evaluate("first", {**request, "approval_id": approval})["decision"], "block")

    def test_approval_never_overrides_hard_block(self):
        request = self.request("git push")
        approval = self.guard.evaluate("first", request)["approval_id"]
        self.guard.resolve(approval, "approved")
        dangerous = self.request("rm -rf /", request_id="danger", approval_id=approval)
        self.assertEqual(self.guard.evaluate("first", dangerous)["decision"], "block")

    def test_concurrent_approval_consumption_allows_only_once(self):
        request = self.request("git push")
        approval = self.guard.evaluate("first", request)["approval_id"]
        self.guard.resolve(approval, "approved")
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: self.guard.evaluate("first", {**request, "approval_id": approval})["decision"], range(2)))
        self.assertEqual(sorted(results), ["allow", "block"])

    def test_dashboard_approval_authorizes_next_exact_retry_without_environment_change(self):
        request = self.request("git push")
        approval = self.guard.evaluate("first", request)["approval_id"]
        self.guard.resolve(approval, "approved")
        retry = {**request, "request_id": "native-retry", "tool_call_id": "new-call"}
        self.assertEqual(self.guard.evaluate("first", retry)["decision"], "allow")
        self.assertNotEqual(self.guard.evaluate("first", retry)["decision"], "allow")

    def test_approval_binds_operation_not_just_arguments(self):
        self.guard.set_preset("balanced")
        request = self.request(action={"kind": "file.write", "native_tool_name": "write_file", "arguments": {"path": "data.txt"}})
        approval = self.guard.evaluate("first", request)["approval_id"]
        self.guard.resolve(approval, "approved")
        changed = copy.deepcopy(request)
        changed.update(request_id="delete", approval_id=approval)
        changed["action"]["native_tool_name"] = "delete_file"
        self.assertEqual(self.guard.evaluate("first", changed)["decision"], "block")

    def test_unknown_kind_cannot_claim_readonly_native_tool(self):
        request = self.request(action={"kind": "future-kind", "native_tool_name": "search", "arguments": {}})
        self.assertEqual(self.guard.evaluate("first", request)["decision"], "approval_required")

    def test_relative_paths_resolve_from_verified_cwd(self):
        sub = self.project / "sub"
        sub.mkdir()
        (sub / "data.txt").write_text("api_key=abc123")
        request = self.request(action={"kind": "file.read", "arguments": {"path": "data.txt", "cwd": str(sub)}})
        decision = self.guard.evaluate("first", request)
        self.assertEqual(decision["decision"], "approval_required")
        self.assertIn("credential", decision["reason"].lower())

    def test_unknown_tool_cannot_escape_workspace(self):
        request = self.request(action={"kind": "unknown", "native_tool_name": "new_tool", "arguments": {"path": "/etc/passwd"}})
        self.assertEqual(self.guard.evaluate("first", request)["decision"], "block")

    def test_event_redaction_and_client_identity(self):
        self.guard.ingest("first", {"schema_version": 1, "instance_id": "local", "event_type": "tool.completed", "agent": "spoofed", "token": "private", "detail": "api_key=private", "result": "private"})
        event = self.guard.snapshot()["events"][0]
        self.assertEqual(event["client"], "first")
        self.assertNotIn("private", json.dumps(event))

    def test_profile_rules_are_independent_and_restrictive(self):
        self.config.profiles["restricted"] = {"rules": [{"id": "review-status", "kind": "shell", "pattern": "git status", "effect": "approval_required"}]}
        self.config.clients["first"]["profile"] = "restricted"
        result = self.guard.evaluate("first", self.request())
        self.assertEqual(result["decision"], "approval_required")
        self.assertIn("review-status", result["matched_rules"])
        self.assertEqual(self.guard.evaluate("future-agent", self.request())["decision"], "allow")


class HttpTests(unittest.TestCase):
    setUp = GuardianTests.setUp
    tearDown = GuardianTests.tearDown
    request = GuardianTests.request
    def test_http_authentication_origins_and_contract(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_for(self.guard))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        token = next(token for token, name in self.config.tokens.items() if name == "first")

        def post(path, payload, credential=token, origin=None):
            headers = {"Content-Type": "application/json", "Authorization": f"Bearer {credential}"}
            if origin:
                headers["Origin"] = origin
            req = Request(base + path, json.dumps(payload).encode(), headers, method="POST")
            with urlopen(req, timeout=5) as response:
                return json.load(response)
        try:
            self.assertEqual(post("/v1/evaluate", self.request())["decision"], "allow")
            # Exercise both maintained language clients against the real API.
            environment = {"GUARDIAN_URL": base, "GUARDIAN_TOKEN": token,
                           "GUARDIAN_PROJECT_ID": "demo", "GUARDIAN_INSTANCE_ID": "http-client"}
            from guardian.client import evaluate
            with patch.dict(os.environ, environment):
                self.assertEqual(evaluate("first", {"tool_name": "exec", "arguments": {"command": "pwd"}})["decision"], "allow")
            client_module = (Path(__file__).resolve().parents[1] / "clients/guardian-client.js").as_uri()
            script = f'import {{ evaluateGuard }} from {json.dumps(client_module)}; const result = await evaluateGuard("first", {{tool_name:"exec",arguments:{{command:"pwd"}}}}); console.log(result.decision)'
            javascript = subprocess.run(["node", "--input-type=module", "-e", script], env={**os.environ, **environment}, text=True, capture_output=True, timeout=10)
            self.assertEqual(javascript.returncode, 0, javascript.stderr)
            self.assertEqual(javascript.stdout.strip(), "allow")
            for credential, origin, status in [("invalid", None, 401), (token, "https://evil.example", 403)]:
                with self.assertRaises(HTTPError) as caught:
                    post("/v1/evaluate", self.request(), credential, origin)
                self.assertEqual(caught.exception.code, status)
                caught.exception.close()
            with self.assertRaises(HTTPError) as caught:
                post("/v1/approvals/anything/resolve", {"choice": "approved"})
            self.assertEqual(caught.exception.code, 403)
            caught.exception.close()
            login = Request(base + "/login", json.dumps({"token": self.config.admin_token}).encode(), {"Content-Type": "application/json"}, method="POST")
            with urlopen(login) as response:
                cookie = response.headers["Set-Cookie"].split(";")[0]
            with urlopen(Request(base + "/v1/status", headers={"Cookie": cookie})) as response:
                self.assertTrue(json.load(response)["ok"])
            with urlopen(base + "/") as response:
                self.assertIn("Personal AI Guardian", response.read().decode())
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    unittest.main()
