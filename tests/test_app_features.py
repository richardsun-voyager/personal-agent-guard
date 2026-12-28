"""Tests for Personal AI Guardian App everyday-user features."""

import importlib.util
import json
import os
from pathlib import Path
import plistlib
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

urlopen = build_opener(ProxyHandler({})).open


ROOT = Path(__file__).resolve().parents[1]


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class AppFeaturesTests(unittest.TestCase):
    def setUp(self):
        os.environ["GUARDIAN_DISABLE_NOTIFICATIONS"] = "1"
        from guardian.config import Configuration
        from guardian.core import Guardian
        from guardian.server import handler_for

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.project1 = self.root / "proj1"
        self.project1.mkdir()
        (self.project1 / "notes.md").write_text("hello\n")
        self.project2 = self.root / "proj2"
        self.project2.mkdir()
        (self.project2 / "readme.md").write_text("second\n")

        self.config_path = self.root / "guardian.local.toml"
        self.config_path.write_text(
            f'[projects.proj1]\nroot = {json.dumps(str(self.project1))}\n'
            '[profiles.default]\ntrusted_destinations = []\n'
            '[clients.codex]\nprofile = "default"\nprojects = ["proj1"]\n'
            '[clients.claude-code]\nprofile = "default"\nprojects = ["proj1"]\n'
        )
        self.config = Configuration(self.config_path, self.root / "state")
        self.guard = Guardian(self.config)
        self.addCleanup(self.guard.close)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler_for(self.guard))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop_server)
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.client_token = next(tok for tok, name in self.config.tokens.items() if name == "codex")

    def _stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def _post(self, path, payload, *, token=None, cookie=None):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if cookie:
            headers["Cookie"] = cookie
        req = Request(self.base + path, json.dumps(payload).encode("utf-8"), headers, method="POST")
        with urlopen(req, timeout=10) as resp:
            return json.load(resp)

    def test_wait_for_approval_resumes_live_on_approve_and_blocks_on_reject(self):
        self.guard.set_preset("balanced")
        eval_req = {
            "schema_version": 1,
            "request_id": "wait-approve-1",
            "instance_id": "local",
            "session_id": "s-live",
            "project_id": "proj1",
            "wait_seconds": 5,
            "action": {"kind": "file.write", "native_tool_name": "Write", "arguments": {"path": "out.txt", "content": "hi"}},
        }
        result_box = {}

        def run_eval():
            result_box["res"] = self._post("/v1/evaluate", eval_req, token=self.client_token)

        worker = threading.Thread(target=run_eval)
        worker.start()

        approval_id = None
        deadline = time.time() + 3.0
        while time.time() < deadline and not approval_id:
            pending = [a for a in self.guard.snapshot()["approvals"] if a["status"] == "pending"]
            if pending:
                approval_id = pending[0]["id"]
            else:
                time.sleep(0.05)
        self.assertIsNotNone(approval_id)

        self._post(f"/v1/approvals/{approval_id}/resolve", {"choice": "approved"}, token=self.config.admin_token)
        worker.join(timeout=5)
        self.assertEqual(result_box["res"]["decision"], "allow")
        self.assertTrue(result_box["res"].get("live_approved"))

        # Now test rejection wakes immediately with block.
        reject_req = {
            **eval_req,
            "request_id": "wait-reject-1",
            "action": {"kind": "file.write", "native_tool_name": "Write", "arguments": {"path": "bad.txt", "content": "no"}},
        }
        reject_box = {}

        def run_reject():
            reject_box["res"] = self._post("/v1/evaluate", reject_req, token=self.client_token)

        w2 = threading.Thread(target=run_reject)
        w2.start()
        ap2 = None
        deadline = time.time() + 3.0
        while time.time() < deadline and not ap2:
            pending = [a for a in self.guard.snapshot()["approvals"] if a["status"] == "pending"]
            if pending:
                ap2 = pending[0]["id"]
            else:
                time.sleep(0.05)
        self.assertIsNotNone(ap2)
        self._post(f"/v1/approvals/{ap2}/resolve", {"choice": "rejected"}, token=self.config.admin_token)
        w2.join(timeout=5)
        self.assertEqual(reject_box["res"]["decision"], "block")

    def test_one_click_unlock_ticket_is_single_use_and_sets_cookie(self):
        # Client token cannot mint unlock tickets.
        with self.assertRaises(HTTPError) as caught:
            self._post("/v1/auth/ticket", {}, token=self.client_token)
        self.assertEqual(caught.exception.code, 403)
        caught.exception.close()

        ticket_res = self._post("/v1/auth/ticket", {}, token=self.config.admin_token)
        self.assertTrue(ticket_res["ok"])
        unlock_url = ticket_res["url"]

        opener = build_opener(ProxyHandler({}), NoRedirect())
        with self.assertRaises(HTTPError) as redir:
            opener.open(unlock_url, timeout=5)
        self.assertEqual(redir.exception.code, 302)
        self.assertEqual(redir.exception.headers["Location"], "/")
        set_cookie = redir.exception.headers["Set-Cookie"]
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("SameSite=Strict", set_cookie)
        cookie = set_cookie.split(";")[0]
        redir.exception.close()

        # Cookie works on /v1/status.
        with urlopen(Request(self.base + "/v1/status", headers={"Cookie": cookie}), timeout=5) as resp:
            self.assertTrue(json.load(resp)["ok"])

        # Replaying the same ticket does not issue a new session cookie.
        with self.assertRaises(HTTPError) as replay:
            opener.open(unlock_url, timeout=5)
        self.assertEqual(replay.exception.code, 302)
        self.assertIsNone(replay.exception.headers.get("Set-Cookie"))
        replay.exception.close()

    def test_mode_switcher_and_live_ui_config_hot_reload(self):
        # Switch to paused -> blocks even safe reads.
        self._post("/v1/mode", {"mode": "paused"}, token=self.config.admin_token)
        paused = self._post(
            "/v1/evaluate",
            {
                "schema_version": 1,
                "request_id": "m1",
                "instance_id": "local",
                "session_id": "s1",
                "project_id": "proj1",
                "action": {"kind": "file.read", "native_tool_name": "Read", "arguments": {"path": "notes.md"}},
            },
            token=self.client_token,
        )
        self.assertEqual(paused["decision"], "block")

        # Switch to read_only -> allows file.read, blocks write.
        self._post("/v1/mode", {"mode": "read_only"}, token=self.config.admin_token)
        ro_read = self._post(
            "/v1/evaluate",
            {
                "schema_version": 1,
                "request_id": "m2",
                "instance_id": "local",
                "session_id": "s1",
                "project_id": "proj1",
                "action": {"kind": "file.read", "native_tool_name": "Read", "arguments": {"path": "notes.md"}},
            },
            token=self.client_token,
        )
        ro_write = self._post(
            "/v1/evaluate",
            {
                "schema_version": 1,
                "request_id": "m3",
                "instance_id": "local",
                "session_id": "s1",
                "project_id": "proj1",
                "action": {"kind": "file.write", "native_tool_name": "Write", "arguments": {"path": "notes.md", "content": "x"}},
            },
            token=self.client_token,
        )
        self.assertEqual(ro_read["decision"], "allow")
        self.assertEqual(ro_write["decision"], "block")
        self._post("/v1/mode", {"mode": "normal"}, token=self.config.admin_token)

        # Add second folder via UI API + install opencode hook + hot-reload immediately.
        added = self._post(
            "/v1/config/projects",
            {"root": str(self.project2), "install_hooks": ["opencode"]},
            token=self.config.admin_token,
        )
        self.assertTrue(added["ok"])
        self.assertEqual(added["hooks"]["opencode"], "installed")
        self.assertTrue((self.project2 / "opencode.json").is_file())

        # Immediate evaluation in project2 works without restarting Guardian.
        eval_p2 = self._post(
            "/v1/evaluate",
            {
                "schema_version": 1,
                "request_id": "p2-read",
                "instance_id": "local",
                "session_id": "s1",
                "project_id": added["project_id"],
                "action": {"kind": "file.read", "native_tool_name": "Read", "arguments": {"path": "readme.md"}},
            },
            token=self.client_token,
        )
        self.assertEqual(eval_p2["decision"], "allow")

        # Add trusted HTTPS domain via UI API -> web_fetch switches to allow immediately.
        before = self._post(
            "/v1/evaluate",
            {
                "schema_version": 1,
                "request_id": "net-before",
                "instance_id": "local",
                "session_id": "s1",
                "project_id": "proj1",
                "action": {"kind": "network", "native_tool_name": "WebFetch", "arguments": {"url": "https://docs.example.com/guide"}},
            },
            token=self.client_token,
        )
        self.assertEqual(before["decision"], "approval_required")

        self._post(
            "/v1/config/trusted-destinations",
            {"profile": "default", "add": "docs.example.com"},
            token=self.config.admin_token,
        )
        after = self._post(
            "/v1/evaluate",
            {
                "schema_version": 1,
                "request_id": "net-after",
                "instance_id": "local",
                "session_id": "s1",
                "project_id": "proj1",
                "action": {"kind": "network", "native_tool_name": "WebFetch", "arguments": {"url": "https://docs.example.com/guide"}},
            },
            token=self.client_token,
        )
        self.assertEqual(after["decision"], "allow")

        # Remove project2 cleanly.
        rm = self._post("/v1/config/projects/remove", {"project_id": added["project_id"]}, token=self.config.admin_token)
        self.assertTrue(rm["ok"])

    def test_desktop_app_installer_creates_linux_and_macos_launchers(self):
        spec = importlib.util.spec_from_file_location("install_desktop_app", ROOT / "scripts/install_desktop_app.py")
        inst = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(inst)

        fake_home = self.root / "fake_home"
        fake_home.mkdir()
        linux_root = inst.default_install_root("linux", home=fake_home)
        linux_entries = inst.install_linux_desktop_entries(linux_root, home=fake_home, autostart=True)
        self.assertTrue(linux_entries["desktop_entry"].is_file())
        self.assertTrue(linux_entries["icon"].is_file())
        self.assertTrue(linux_entries["autostart"].is_file())
        self.assertIn("Name=Personal AI Guardian", linux_entries["desktop_entry"].read_text())

        mac_root = inst.default_install_root("darwin", home=fake_home)
        mac_entries = inst.install_macos_app_bundle(mac_root, home=fake_home)
        self.assertTrue(mac_entries["executable"].is_file())
        plist = plistlib.loads(mac_entries["plist"].read_bytes())
        self.assertEqual(plist["CFBundleName"], "Personal AI Guardian")

    def test_toml_fallback_parser_matches_guardian_configs(self):
        from guardian.toml_compat import TOMLDecodeError, loads, parse_toml_fallback

        sample = '''
# Comment line
state_dir = "~/.local/state/agent-guardian"
retention_days = 30

[projects.my_app]
root = "/tmp/project with \\"quotes\\" and spaces"

[profiles.default]
trusted_destinations = [
    "docs.example.com",
    "api.example.org", # trailing comment
]
approval_threshold = 4
block_threshold = 8

[[profiles.default.rules]]
id = "review-push"
kind = "shell"
pattern = "git push"
effect = "approval_required"

[[profiles.default.rules]]
id = "block-reset"
kind = "shell"
pattern = 'git reset --hard'
effect = "block"

[clients.claude-code]
profile = "default"
projects = ["my_app"]
'''
        parsed = parse_toml_fallback(sample)
        self.assertEqual(parsed, loads(sample))
        self.assertEqual(parsed["projects"]["my_app"]["root"], '/tmp/project with "quotes" and spaces')
        self.assertEqual(parsed["profiles"]["default"]["trusted_destinations"], ["docs.example.com", "api.example.org"])
        self.assertEqual(len(parsed["profiles"]["default"]["rules"]), 2)
        self.assertEqual(parsed["profiles"]["default"]["rules"][1]["pattern"], "git reset --hard")
        with self.assertRaises(TOMLDecodeError):
            parse_toml_fallback("not a valid assignment")


if __name__ == "__main__":
    unittest.main()
