import importlib.util
import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import plistlib
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from guardian import toml_compat as tomllib


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("guardian_installer", ROOT / "scripts/install.py")
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.project = self.base / 'project with "quotes" and spaces'
        self.project.mkdir()
        self.state = self.base / "state"

    def test_generated_config_roundtrips_paths_and_client_grants(self):
        data = tomllib.loads(installer.configuration([self.project]))
        self.assertEqual(data["projects"]["project_1"]["root"], str(self.project))
        self.assertEqual(installer.CLIENTS, ("claude-code", "codex", "opencode", "deepseek-harness"))
        for name in installer.CLIENTS:
            self.assertEqual(data["clients"][name]["projects"], ["project_1"])
        self.assertNotIn("openclaw", data["clients"])
        self.assertNotIn("hermes", data["clients"])

    def test_rerun_preserves_custom_policies_and_rejects_unconfigured_folder(self):
        config = self.base / "guardian.toml"
        installer.ensure_config(config, [self.project])
        custom = config.read_text().replace("block_threshold = 8", "block_threshold = 12")
        config.write_text(custom)
        installer.ensure_config(config, [self.project])
        self.assertEqual(config.read_text(), custom)
        with self.assertRaisesRegex(ValueError, "Existing configuration preserved"):
            installer.ensure_config(config, [self.base])
        self.assertEqual(config.read_text(), custom)

    def test_claude_merge_preserves_settings_backs_up_and_is_idempotent(self):
        settings = self.project / ".claude/settings.json"
        settings.parent.mkdir()
        original = {"permissions": {"allow": ["Read"]}, "hooks": {
            "PreToolUse": [{"matcher": "Read", "hooks": [{"type": "command", "command": "other-hook"}]}]}}
        settings.write_text(json.dumps(original))
        python = self.base / "python path/bin/python"
        installer.merge_claude(self.project, python, self.state)
        merged = json.loads(settings.read_text())
        self.assertEqual(merged["permissions"], original["permissions"])
        self.assertEqual(merged["hooks"]["PreToolUse"][0], original["hooks"]["PreToolUse"][0])
        command = merged["hooks"]["PreToolUse"][1]["hooks"][0]["command"]
        self.assertIn(str(python), shlex.split(command))
        self.assertIn(f"GUARDIAN_TOKEN_FILE={self.state}/tokens/claude-code", shlex.split(command))
        saved = list(settings.parent.glob("settings.json.backup-*"))
        self.assertEqual(len(saved), 1)
        self.assertEqual(json.loads(saved[0].read_text()), original)
        installer.merge_claude(self.project, python, self.state)
        self.assertEqual(json.loads(settings.read_text()), merged)
        self.assertEqual(len(list(settings.parent.glob("settings.json.backup-*"))), 1)

    def test_merge_hooks_replaces_stale_guardian_matcher_without_duplicating(self):
        settings = self.project / ".claude/settings.json"
        settings.parent.mkdir()
        stale = {
            "hooks": {
                "PreToolUse": [
                    {"matcher": "Read", "hooks": [{"type": "command", "command": "other-user-hook"}]},
                    {
                        "matcher": "^(Bash|Read)$",
                        "hooks": [{"type": "command", "command": "python3 /old/path/adapters/claude-code/guard_hook.py"}],
                    },
                ]
            }
        }
        settings.write_text(json.dumps(stale))
        python = self.base / "python"
        installer.merge_claude(self.project, python, self.state)
        merged = json.loads(settings.read_text())
        pre_entries = merged["hooks"]["PreToolUse"]
        self.assertEqual(len(pre_entries), 2)
        self.assertEqual(pre_entries[0]["hooks"][0]["command"], "other-user-hook")
        self.assertIn("NotebookEdit", pre_entries[1]["matcher"])
        self.assertNotIn("/old/path/", pre_entries[1]["hooks"][0]["command"])

    def test_malformed_claude_settings_are_never_replaced(self):
        settings = self.project / ".claude/settings.json"
        settings.parent.mkdir()
        for text in ['{bad json', '{"hooks":{"PreToolUse":{}}}']:
            settings.write_text(text)
            with self.assertRaises(ValueError):
                installer.merge_claude(self.project, self.base / "python", self.state)
            self.assertEqual(settings.read_text(), text)

    def test_codex_merge_preserves_other_hooks_and_is_idempotent(self):
        settings = self.project / ".codex/hooks.json"
        settings.parent.mkdir()
        config = settings.parent / "config.toml"
        config.write_text('model = "existing-model"\n')
        original = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
            {"type": "command", "command": "existing-policy"}]}]}}
        settings.write_text(json.dumps(original))
        python = self.base / 'python "path"/bin/python'
        installer.merge_codex(self.project, python, self.state)
        merged = json.loads(settings.read_text())
        self.assertEqual(merged["hooks"]["PreToolUse"][0], original["hooks"]["PreToolUse"][0])
        self.assertEqual(set(merged["hooks"]), {"PreToolUse", "PostToolUse", "PostToolUseFailure", "SessionStart", "SessionEnd"})
        command = merged["hooks"]["PreToolUse"][1]["hooks"][0]["command"]
        self.assertIn(str(python), shlex.split(command))
        self.assertIn(f"GUARDIAN_TOKEN_FILE={self.state}/tokens/codex", shlex.split(command))
        self.assertNotIn("PLUGIN_ROOT", command)
        installer.merge_codex(self.project, python, self.state)
        self.assertEqual(json.loads(settings.read_text()), merged)
        saved = list(settings.parent.glob("hooks.json.backup-*"))
        self.assertEqual(len(saved), 1)
        self.assertEqual(json.loads(saved[0].read_text()), original)
        self.assertEqual(config.read_text(), 'model = "existing-model"\n')

    def test_invalid_and_symlinked_codex_settings_are_preserved(self):
        settings = self.project / ".codex/hooks.json"
        settings.parent.mkdir()
        for text in ['[]', '{bad json', '{"hooks":{"PreToolUse":{}}}']:
            settings.write_text(text)
            with self.assertRaises(ValueError):
                installer.merge_codex(self.project, self.base / "python", self.state)
            self.assertEqual(settings.read_text(), text)
        settings.unlink()
        target = self.base / "original.json"
        target.write_text('{"hooks":{}}')
        settings.symlink_to(target)
        with self.assertRaisesRegex(ValueError, "symlinked"):
            installer.merge_codex(self.project, self.base / "python", self.state)
        self.assertEqual(target.read_text(), '{"hooks":{}}')

    def test_detection_only_prompts_for_available_agents(self):
        args = argparse.Namespace(claude=False, codex=False, yes=False)
        with patch.object(installer.shutil, "which", side_effect=[None, "/bin/codex"]), \
                patch.object(installer, "confirm", return_value=True) as confirm:
            selected, detected = installer.select_agents(args)
        self.assertEqual(selected, {"claude": False, "codex": True})
        self.assertEqual(detected["codex"], "/bin/codex")
        self.assertEqual(confirm.call_count, 1)
        self.assertIn("codex", confirm.call_args.args[0])

    def test_summary_distinguishes_no_hooks_from_pending_codex_trust(self):
        for selected, expected in [({"claude": False, "codex": False}, "No agent hooks were installed"),
                                   ({"claude": False, "codex": True}, "open /hooks")]:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                installer.integration_summary(selected, {"claude": None, "codex": "/bin/codex"})
            self.assertIn(expected, output.getvalue())
            if selected["codex"]:
                self.assertIn("unverified", output.getvalue())
                self.assertIn("DSH", output.getvalue())

    def test_codex_install_requires_client_project_grants(self):
        data = tomllib.loads(installer.configuration([self.project]))
        selected = {"claude": False, "codex": True}
        installer.validate_agent_grants(data, [self.project], selected, self.base / "config.toml")
        data["clients"]["codex"]["projects"] = []
        with self.assertRaisesRegex(ValueError, "Add grants for codex"):
            installer.validate_agent_grants(data, [self.project], selected, self.base / "config.toml")

    def test_background_files_quote_checkout_paths(self):
        checkout = self.base / 'checkout $value 100% "quoted"'
        with patch.object(installer, "ROOT", checkout), patch.object(Path, "home", return_value=self.base), \
                patch.object(installer.subprocess, "run") as run:
            with patch.object(installer.sys, "platform", "linux"):
                installer.install_background(checkout / ".venv/bin/python", checkout / "config.toml")
                unit = (self.base / ".config/systemd/user/agent-guardian.service").read_text()
                self.assertIn('WorkingDirectory="' + str(checkout).replace('%', '%%').replace('"', '\\"') + '"', unit)
                self.assertIn("$$value", unit)
                self.assertIn("100%%", unit)
                self.assertIn("restart", run.call_args.args[0])
            with patch.object(installer.sys, "platform", "darwin"):
                installer.install_background(checkout / ".venv/bin/python", checkout / "config.toml")
                data = plistlib.loads((self.base / "Library/LaunchAgents/local.agent-guardian.plist").read_bytes())
                self.assertEqual(data["WorkingDirectory"], str(checkout))
                self.assertEqual(data["ProgramArguments"][0], str(checkout / ".venv/bin/python"))

    @unittest.skipIf(sys.platform not in {"linux", "darwin"} or os.geteuid() == 0,
                     "Installer requires a normal Linux/macOS user")
    def test_offline_install_and_rerun_in_isolated_home(self):
        checkout = self.base / "copied checkout"
        shutil.copytree(ROOT, checkout, ignore=shutil.ignore_patterns(
            ".git", ".venv", "node_modules", "__pycache__", "backup", "guardian.local.toml", "run-guardian.sh"))
        home = self.base / "isolated home"
        home.mkdir()
        env = dict(os.environ, HOME=str(home))
        command = ["bash", str(checkout / "install.sh"), "--yes", "--project", str(self.project), "--claude", "--codex"]
        for _ in range(2):
            result = subprocess.run(command, cwd=self.base, env=env, capture_output=True, text=True, timeout=45)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("Setup complete", result.stdout)
        result = subprocess.run([str(checkout / "run-guardian.sh"), "--check"], cwd=self.base,
                                env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Configuration valid", result.stdout)
        token = home / ".local/state/agent-guardian/tokens/dashboard"
        self.assertGreaterEqual(len(token.read_text().strip()), 32)
        self.assertEqual(token.stat().st_mode & 0o777, 0o600)
        settings = json.loads((self.project / ".claude/settings.json").read_text())
        self.assertEqual(len(settings["hooks"]["PreToolUse"]), 1)
        codex = json.loads((self.project / ".codex/hooks.json").read_text())
        self.assertEqual(len(codex["hooks"]["PreToolUse"]), 1)
        hook_command = codex["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        # Run exactly the installed command from a different directory, without
        # plugin variables. Invalid input must emit a native denial.
        result = subprocess.run(hook_command, shell=True, input="[]", cwd=self.project,
                                env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertFalse((home / ".codex").exists())
        self.assertFalse((home / ".config/systemd").exists())


if __name__ == "__main__":
    unittest.main()
