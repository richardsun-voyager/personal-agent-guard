"""Tests for per-agent setup scripts, DeepSeek Harness adapter, and service manager."""

import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dsh = _load("dsh_guard_hook", "adapters/deepseek-harness/guard_hook.py")


class DeepSeekHarnessAdapterTests(unittest.TestCase):
    def test_allow_approval_block_and_fail_closed(self):
        allow = dsh.guard_tool_call(
            "bash",
            {"command": "pwd"},
            cwd="/tmp/proj",
            session_id="s1",
            evaluator=lambda req: {"decision": "allow", "reason": "ok"},
        )
        self.assertTrue(allow["allow"])
        self.assertEqual(allow["decision"], "allow")

        review = dsh.guard_tool_call(
            "write_file",
            {"path": "a.py", "content": "x=1"},
            evaluator=lambda req: {"decision": "approval_required", "approval_id": "ap123", "reason": "Write requires approval"},
        )
        self.assertFalse(review["allow"])
        self.assertEqual(review["decision"], "approval_required")
        self.assertEqual(review["approval_id"], "ap123")
        self.assertIn("ap123", review["reason"])

        blocked = dsh.guard_tool_call(
            "bash",
            {"command": "rm -rf /"},
            evaluator=lambda req: {"decision": "block", "reason": "Dangerous"},
        )
        self.assertFalse(blocked["allow"])
        self.assertEqual(blocked["decision"], "block")

        def explode(_):
            raise RuntimeError("connection refused")

        failed = dsh.guard_tool_call("bash", {"command": "pwd"}, evaluator=explode)
        self.assertFalse(failed["allow"])
        self.assertEqual(failed["decision"], "block")
        self.assertIn("failing closed", failed["reason"])

    def test_cli_hook_fails_closed_on_invalid_input(self):
        stdout = io.StringIO()
        with patch("sys.stdin", io.StringIO("[]")), patch("sys.stdout", stdout):
            code = dsh.main()
        self.assertEqual(code, 2)
        verdict = json.loads(stdout.getvalue())
        self.assertFalse(verdict["allow"])
        self.assertEqual(verdict["decision"], "block")


class EasySetupAndManagerTests(unittest.TestCase):
    def setUp(self):
        self.setup_agent = _load("guardian_setup_agent", "scripts/setup_agent.py")
        self.manage = _load("guardian_manage", "scripts/manage.py")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.project = self.base / "my project"
        self.project.mkdir()
        self.project2 = self.base / "second project"
        self.project2.mkdir()
        self.state = self.base / "state"
        self.config = self.base / "guardian.local.toml"

    def test_ensure_project_and_client_creates_and_updates_safely(self):
        from guardian import toml_compat as tomllib

        data, changed, ids = self.setup_agent.ensure_project_and_client(self.config, [self.project], "opencode")
        self.assertTrue(changed)
        self.assertEqual(ids, ["project_1"])
        self.assertEqual(data["projects"]["project_1"]["root"], str(self.project))
        self.assertIn("project_1", data["clients"]["opencode"]["projects"])

        # Rerun with same project is a no-op.
        _, changed2, ids2 = self.setup_agent.ensure_project_and_client(self.config, [self.project], "opencode")
        self.assertFalse(changed2)
        self.assertEqual(ids2, ["project_1"])

        # Add a second project to a default client (deepseek-harness) and add an optional client (hermes)
        # without losing custom edits.
        custom = self.config.read_text().replace("block_threshold = 8", "block_threshold = 12")
        self.config.write_text(custom)
        data3, changed3, ids3 = self.setup_agent.ensure_project_and_client(
            self.config, [self.project2], "deepseek-harness"
        )
        self.assertTrue(changed3)
        self.assertEqual(ids3, ["project_2"])
        self.assertEqual(data3["profiles"]["default"]["block_threshold"], 12)
        self.assertEqual(data3["clients"]["deepseek-harness"]["projects"], ["project_1", "project_2"])
        self.assertEqual(tomllib.loads(self.config.read_text())["projects"]["project_2"]["root"], str(self.project2))

        data4, changed4, ids4 = self.setup_agent.ensure_project_and_client(
            self.config, [self.project2], "hermes"
        )
        self.assertTrue(changed4)
        self.assertEqual(ids4, ["project_2"])
        self.assertEqual(data4["clients"]["hermes"]["projects"], ["project_2"])

    def test_merge_opencode_config_preserves_keys_and_is_idempotent(self):
        oc = self.project / "opencode.json"
        oc.write_text(json.dumps({"model": "gpt-5", "plugins": ["other-plugin"]}))
        plugin_dir = ROOT / "adapters/opencode"
        self.setup_agent.merge_opencode_config(oc, plugin_dir)
        merged = json.loads(oc.read_text())
        self.assertEqual(merged["model"], "gpt-5")
        self.assertEqual(merged["plugins"], ["other-plugin", str(plugin_dir.resolve())])

        # Idempotent on rerun (no duplicate entry or extra backup).
        self.setup_agent.merge_opencode_config(oc, plugin_dir)
        self.assertEqual(json.loads(oc.read_text()), merged)
        self.assertEqual(len(list(self.project.glob("opencode.json.backup-*"))), 1)

        # Refuses malformed JSON.
        oc.write_text("{bad json")
        with self.assertRaises(ValueError):
            self.setup_agent.merge_opencode_config(oc, plugin_dir)

    def test_install_hermes_plugin_links_and_backs_up_existing(self):
        plugins_dir = self.base / "hermes_plugins"
        existing = plugins_dir / "tool-guard"
        existing.mkdir(parents=True)
        (existing / "old.py").write_text("# old")
        adapter = ROOT / "adapters/hermes"
        self.setup_agent.install_hermes_plugin(plugins_dir, adapter, auto_enable=False)
        self.assertTrue(existing.is_symlink())
        self.assertEqual(existing.resolve(), adapter.resolve())
        self.assertEqual(len(list(plugins_dir.glob("tool-guard.backup-*"))), 1)

    def test_install_hermes_plugin_self_contained_copy_avoids_tcc_symlink(self):
        plugins_dir = self.base / "hermes_plugins_copy"
        adapter = ROOT / "adapters/hermes"
        self.setup_agent.install_hermes_plugin(
            plugins_dir, adapter, auto_enable=False, copy_self_contained=True
        )
        target = plugins_dir / "tool-guard"
        self.assertTrue(target.is_dir())
        self.assertFalse(target.is_symlink())
        self.assertTrue((target / "plugin.yaml").is_file())
        self.assertTrue((target / "__init__.py").is_file())
        self.assertTrue((target / "guardian/client.py").is_file())
        self.assertTrue((target / "guardian/prompt_injection.py").is_file())
        # Verify the self-contained plugin imports cleanly without referencing ROOT.
        res = subprocess.run(
            [
                sys.executable,
                "-c",
                f"import importlib.util; spec=importlib.util.spec_from_file_location('tg', {json.dumps(str(target / '__init__.py'))}); "
                "m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); assert callable(m.before_tool_call)",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_write_dsh_env_creates_private_non_secret_helper(self):
        env_path = self.setup_agent.write_dsh_env(self.project, "project_1", Path("/usr/bin/python3"), self.state)
        text = env_path.read_text()
        self.assertIn("GUARDIAN_URL=http://127.0.0.1:8765", text)
        self.assertIn("GUARDIAN_WAIT_APPROVAL_SECONDS=90", text)
        self.assertIn("GUARDIAN_PROJECT_ID=project_1", text)
        self.assertIn("tokens/deepseek-harness", text)
        self.assertEqual(env_path.stat().st_mode & 0o777, 0o600)

    def test_clean_path_input_handles_drag_and_drop_quotes(self):
        self.assertEqual(self.setup_agent.clean_path_input(" '/tmp/my folder' "), "/tmp/my folder")
        self.assertEqual(self.setup_agent.clean_path_input('"/tmp/my folder"'), "/tmp/my folder")

    def test_all_setup_and_launcher_scripts_exist_and_pass_bash_syntax(self):
        scripts = [
            "guardian.sh",
            "start.sh",
            "stop.sh",
            "install.sh",
            "scripts/_find_python.sh",
            "setup/setup-claude.sh",
            "setup/setup-codex.sh",
            "setup/setup-opencode.sh",
            "setup/setup-hermes.sh",
            "setup/setup-openclaw.sh",
            "setup/setup-deepseek-harness.sh",
        ]
        for rel in scripts:
            path = ROOT / rel
            with self.subTest(script=rel):
                self.assertTrue(path.is_file(), f"Missing {rel}")
                res = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)

    def test_manage_start_status_stop_lifecycle(self):
        # Pick an ephemeral free localhost port.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]

        self.config.write_text(
            f'state_dir = {json.dumps(str(self.state))}\n'
            f'[projects.demo]\nroot = {json.dumps(str(self.project))}\n'
            '[profiles.default]\n'
            '[clients.opencode]\nprofile = "default"\nprojects = ["demo"]\n'
        )
        with patch.object(self.manage, "guardian_python", return_value=Path(sys.executable)), \
                patch.object(self.manage, "has_systemd_service", return_value=False), \
                patch.object(self.manage, "has_launchd_service", return_value=False), \
                patch.object(self.manage, "copy_to_clipboard", return_value=False):
            try:
                rc = self.manage.start_service(cfg=self.config, port=port, open_browser=False)
                self.assertEqual(rc, 0)
                self.assertTrue(self.manage.is_healthy(port))
                self.assertTrue((self.state / "tokens/dashboard").is_file())
                self.assertEqual(self.manage.print_status(cfg=self.config, port=port), 0)
            finally:
                stop_rc = self.manage.stop_service(cfg=self.config, port=port)
                self.assertEqual(stop_rc, 0)
                self.assertFalse(self.manage.is_healthy(port))

    def test_start_service_auto_creates_default_workspace_when_unconfigured(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]

        fake_home = self.base / "home_auto"
        fake_home.mkdir()
        auto_cfg = self.base / "auto.local.toml"
        self.assertFalse(auto_cfg.exists())

        with patch.object(Path, "home", return_value=fake_home), \
                patch.dict(os.environ, {"HOME": str(fake_home)}), \
                patch.object(self.manage, "guardian_python", return_value=Path(sys.executable)), \
                patch.object(self.manage, "has_systemd_service", return_value=False), \
                patch.object(self.manage, "has_launchd_service", return_value=False), \
                patch.object(self.manage, "copy_to_clipboard", return_value=False):
            try:
                rc = self.manage.start_service(cfg=auto_cfg, port=port, open_browser=False)
                self.assertEqual(rc, 0)
                self.assertTrue((fake_home / "guardian-workspace").is_dir())
                self.assertTrue(auto_cfg.is_file())
                self.assertTrue(self.manage.is_healthy(port))
            finally:
                self.manage.stop_service(cfg=auto_cfg, port=port)

    def test_detect_installed_agents_macos_dirs_and_missing_safe(self):
        from guardian import health_check

        fake_home = self.base / "home_detect"
        fake_home.mkdir()
        health_check.clear_detection_cache()

        # When nothing is installed on a clean machine, returns False cleanly without errors.
        with patch.object(Path, "home", return_value=fake_home), \
                patch.object(health_check, "_extra_bin_dirs", return_value=(fake_home / ".opencode/bin", fake_home / ".local/bin")), \
                patch.object(health_check.shutil, "which", return_value=None):
            empty = health_check.detect_installed_agents(use_cache=False)
            for slug in ("claude-code", "codex", "opencode", "deepseek-harness", "hermes", "openclaw"):
                self.assertIn(slug, empty)
                self.assertFalse(empty[slug]["installed"])

        # Detects OpenCode via ~/.opencode/bin/opencode and DSH via ~/.dsh even with minimal PATH.
        oc_bin = fake_home / ".opencode/bin/opencode"
        oc_bin.parent.mkdir(parents=True)
        oc_bin.write_text("#!/bin/sh\nexit 0\n")
        oc_bin.chmod(0o755)
        (fake_home / ".dsh").mkdir()

        # Creating ~/.hermes/plugins/tool-guard alone must NOT falsely mark Hermes as installed.
        (fake_home / ".hermes/plugins").mkdir(parents=True)
        with patch.object(Path, "home", return_value=fake_home), \
                patch.object(health_check, "_extra_bin_dirs", return_value=(fake_home / ".opencode/bin", fake_home / ".local/bin")), \
                patch.object(health_check.shutil, "which", return_value=None):
            found = health_check.detect_installed_agents(use_cache=False)
            self.assertTrue(found["opencode"]["installed"])
            self.assertEqual(found["opencode"]["binary"], str(oc_bin))
            self.assertTrue(found["deepseek-harness"]["installed"])
            self.assertFalse(found["openclaw"]["installed"])
            self.assertFalse(found["hermes"]["installed"])


if __name__ == "__main__":
    unittest.main()
