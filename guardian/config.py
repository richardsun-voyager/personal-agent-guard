"""Trusted configuration and per-client credentials (Python 3.9+)."""

import hashlib
import json
import os
from pathlib import Path
import secrets

from . import toml_compat as tomllib


def private_directory(path):
    path = Path(path).expanduser().resolve()
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.chmod(0o700)
    return path


def credential(path):
    path = Path(path)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "w") as stream:
            stream.write(secrets.token_urlsafe(32))
    path.chmod(0o600)
    value = path.read_text().strip()
    if len(value) < 32:
        raise ValueError(f"Credential is too short: {path}")
    return value


class Configuration:
    def __init__(self, path, state_dir=None):
        self.path = Path(path).resolve()
        with self.path.open("rb") as stream:
            self.data = tomllib.load(stream)
        self.state_dir = private_directory(
            state_dir or self.data.get("state_dir", "~/.local/state/agent-guardian")
        )
        tokens = private_directory(self.state_dir / "tokens")
        self.admin_token = credential(tokens / "dashboard")
        self.clients = self.data.get("clients", {})
        self.projects = self.data.get("projects", {})
        self.profiles = self.data.get("profiles", {})
        retention = self.data.get("retention_days", 30)
        if not isinstance(retention, int) or not 1 <= retention <= 3650:
            raise ValueError("retention_days must be between 1 and 3650")
        if not self.clients or not self.projects:
            raise ValueError("Configure at least one client and project")
        if "default" not in self.profiles:
            raise ValueError("A default policy profile is required")
        for project in self.projects.values():
            root = Path(project["root"]).expanduser()
            if not root.is_absolute() or not root.is_dir():
                raise ValueError(f"Project root must be an existing absolute directory: {root}")
            if project.get("profile", "default") not in self.profiles:
                raise ValueError("Unknown project profile")
        self.tokens = {}
        for name, client in self.clients.items():
            if name == "dashboard" or not name.replace("-", "").replace("_", "").isalnum():
                raise ValueError("Client names must be simple identifiers")
            if client.get("profile", "default") not in self.profiles:
                raise ValueError(f"Unknown profile for {name}")
            if not client.get("projects") or any(p not in self.projects for p in client["projects"]):
                raise ValueError(f"Invalid project grants for {name}")
            value = credential(tokens / name)
            if value == self.admin_token or value in self.tokens:
                raise ValueError("Client credentials must be distinct")
            self.tokens[value] = name
        for name in self.profiles:
            self.policy(name)

    def policy(self, name):
        profile = {**self.profiles["default"], **self.profiles[name]}
        if name != "default":
            profile["rules"] = self.profiles["default"].get("rules", []) + self.profiles[name].get("rules", [])
            profile["sensitive_path_globs"] = list(
                dict.fromkeys(
                    list(self.profiles["default"].get("sensitive_path_globs", []))
                    + list(self.profiles[name].get("sensitive_path_globs", []))
                )
            )
            profile["sensitive_keywords"] = list(
                dict.fromkeys(
                    list(self.profiles["default"].get("sensitive_keywords", []))
                    + list(self.profiles[name].get("sensitive_keywords", []))
                )
            )
        approval = profile.get("approval_threshold", 4)
        block = profile.get("block_threshold", 8)
        if not isinstance(approval, int) or not isinstance(block, int) or not 1 <= approval < block:
            raise ValueError("Risk thresholds must satisfy 1 <= approval < block")
        import re
        hosts = profile.get("trusted_destinations", [])
        if not isinstance(hosts, list) or any(not isinstance(host, str) or not host for host in hosts):
            raise ValueError("trusted_destinations must be a list of hostnames or host/path-prefix entries")
        globs = profile.get("sensitive_path_globs", [])
        if not isinstance(globs, list) or any(not isinstance(item, str) or not item.strip() for item in globs):
            raise ValueError("sensitive_path_globs must be a list of non-empty glob strings")
        path_effect = profile.get("sensitive_path_effect", "approval_required")
        if path_effect not in {"approval_required", "block"}:
            raise ValueError("sensitive_path_effect must be 'approval_required' or 'block'")
        keywords = profile.get("sensitive_keywords", [])
        if not isinstance(keywords, list) or any(not isinstance(item, str) or not item.strip() for item in keywords):
            raise ValueError("sensitive_keywords must be a list of non-empty keyword strings")
        kw_effect = profile.get("sensitive_keyword_effect", "block")
        if kw_effect not in {"approval_required", "block"}:
            raise ValueError("sensitive_keyword_effect must be 'approval_required' or 'block'")
        for rule in profile.get("rules", []):
            if rule.get("effect") not in {"block", "approval_required"} or not rule.get("id"):
                raise ValueError("Rules need an id and a restrictive effect")
            re.compile(rule["pattern"])
        return profile

    def version(self, profile, project):
        value = {"profile": self.policy(profile), "project_id": project, "project": self.projects[project],
                 "project_policy": self.policy(self.projects[project].get("profile", "default")),
                 "engine": hashlib.sha256(Path(__file__).with_name("policy.py").read_bytes()).hexdigest()}
        return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()[:16]
