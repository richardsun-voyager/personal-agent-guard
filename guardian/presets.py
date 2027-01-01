"""Warning-backed Protection Presets and Smart Scoped Approvals (Ordinary User Edition).

Design invariant: "Quiet on routine work, loud on real risk, never override hard blocks."
- Presets:
  * everyday (default): Auto-allows routine code edits, recognized dev/test/lint/doc
    commands, AST-verified local Python scripts, and trusted-domain GET downloads inside
    the granted project, while still stopping for secrets, unknown network calls,
    high/critical static AST findings, and prompt-injection/Lethal Trifecta taint.
  * balanced: Extra review — approves writes and scripts; allows safe local reads,
    read-only git/search/doc commands, and trusted-domain GET downloads.
  * strict: Maximum review — escalates medium static findings, mkdir, and untrusted reads.
- Scoped Grants:
  * once: Single-use exact-argument approval (default).
  * session_command: Allows a specific clean base command signature in this session (30 min).
  * project_edits_15m: Allows routine code edits in this project/session for 15 min.
- High/critical static findings, credential reads, outbound network writes, and tainted
  sessions are NEVER eligible for scoped grants and always break out of auto-allow.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
import shlex
import time
from typing import Any
from urllib.parse import urlparse

from .prompt_injection import detect_url_exfiltration
from .static_analysis import (
    MAX_ANALYSIS_BYTES,
    PERSISTENCE_PATH_RE,
    PYTHON_NETWORK_MODULES,
    PYTHON_OBFUSCATION_MODULES,
    PYTHON_PROCESS_MODULES,
    SENSITIVE_CODE_REF_RE,
)


PROTECTION_PRESETS = ("everyday", "balanced", "strict")
DEFAULT_TRUSTED_DOMAINS = ("arxiv.org",)
SUGGESTED_TRUSTED_DOMAINS = ("arxiv.org", "docs.python.org", "github.com", "openreview.net", "wikipedia.org")
GRANT_SCOPES = ("once", "session_command", "project_edits_15m")
SESSION_COMMAND_TTL_SECONDS = 1800.0
PROJECT_EDITS_TTL_SECONDS = 900.0

PRESET_METADATA: dict[str, dict[str, str]] = {
    "everyday": {
        "label": "Everyday Dev",
        "tagline": "Default: auto-allows routine edits, safe tests, AST-verified local Python scripts, and trusted-domain GET downloads; still stops for secrets, unknown sites, risky code, and taint.",
        "warning": (
            "Routine workspace edits, safe test/lint/doc commands, AST-verified local Python scripts (zero network/subprocess/eval/secrets), "
            "and GET-only HTTPS downloads from Trusted Domains run automatically. Guardian still blocks outside folders, .codex/.git configs, "
            "and destructive commands—and still stops you for credentials, unknown sites, risky AST patterns, or prompt injection."
        ),
    },
    "balanced": {
        "label": "Balanced",
        "tagline": "Extra review: auto-allows safe reads/doc tools and GET downloads from trusted domains; asks before file edits, Python scripts, and unknown sites.",
        "warning": (
            "Reads, read-only git/search/doc tools, and GET-only HTTPS downloads from your Trusted Domains run automatically. "
            "All file edits, scripts, and downloads from unknown domains pause for your review."
        ),
    },
    "strict": {
        "label": "Strict",
        "tagline": "Maximum review: asks before every write, script, mkdir, network call, and any static code signal.",
        "warning": (
            "Strict mode escalates mkdir, external/untrusted reads, and even medium-severity static code signals "
            "for explicit human approval."
        ),
    },
}

# Single-word safe dev/test/lint/build commands allowed under Everyday Dev (when clean & inside workspace).
EVERYDAY_SAFE_COMMANDS = {
    "pytest",
    "ruff",
    "flake8",
    "mypy",
    "black",
    "isort",
    "eslint",
    "prettier",
    "tsc",
    "vitest",
    "jest",
    "gofmt",
}

EVERYDAY_SAFE_SUBCOMMANDS: dict[str, set[str]] = {
    "git": {"add", "commit", "branch", "checkout", "switch", "stash", "fetch", "restore", "tag"},
    "npm": {"test", "t", "lint", "typecheck", "check"},
    "pnpm": {"test", "lint", "typecheck", "check"},
    "yarn": {"test", "lint", "typecheck", "check"},
    "cargo": {"test", "check", "clippy", "fmt", "build"},
    "go": {"test", "vet", "fmt", "build"},
    "uv": {"run"},
}

EVERYDAY_NPM_SAFE_SCRIPTS = {"test", "lint", "typecheck", "check", "build", "format", "fmt"}
EVERYDAY_PYTHON_SAFE_MODULES = {"unittest", "pytest", "ruff", "mypy", "flake8", "black", "py_compile"}

SHELL_META_RE = re.compile(r"[|&;<>`\n]|\$\(")
DISALLOWED_SCOPED_SHELL_HEADS = {
    "curl", "wget", "rm", "sudo", "su", "chmod", "chown", "ssh", "scp", "rsync",
    "docker", "sh", "bash", "zsh", "eval", "exec", "env", "nohup", "timeout", "xargs",
}

CURL_SAFE_BOOL_SHORT = set("sSLfiIOvG")
CURL_SAFE_VALUE_SHORT = set("oXAm")
CURL_SAFE_BOOL_LONG = {
    "--silent", "--show-error", "--location", "--fail", "--fail-with-body",
    "--include", "--head", "--remote-name", "--verbose", "--get", "--compressed",
    "--no-progress-meter", "--create-dirs", "--ipv4", "--ipv6", "--http1.1", "--http2",
}
CURL_SAFE_OUTPUT_FILE_FLAGS = {"-o", "--output"}
CURL_SAFE_OUTPUT_DIR_FLAGS = {"--output-dir"}
CURL_SAFE_METHOD_FLAGS = {"-X", "--request"}
CURL_SAFE_META_VALUE_FLAGS = {
    "-A", "--user-agent", "-m", "--max-time", "--connect-timeout",
    "--retry", "--retry-delay", "--max-redirs", "--limit-rate",
}

WGET_SAFE_BOOL_SHORT = set("qvcN46")
WGET_SAFE_VALUE_SHORT = set("OPUTt")
WGET_SAFE_BOOL_LONG = {
    "--quiet", "--no-verbose", "--verbose", "--continue", "--timestamping",
    "--no-clobber", "--content-disposition", "--trust-server-names",
    "--inet4-only", "--inet6-only",
}
WGET_SAFE_OUTPUT_FILE_FLAGS = {"-O", "--output-document"}
WGET_SAFE_OUTPUT_DIR_FLAGS = {"-P", "--directory-prefix"}
WGET_SAFE_META_VALUE_FLAGS = {
    "-U", "--user-agent", "-T", "--timeout", "--read-timeout",
    "--connect-timeout", "-t", "--tries", "--max-redirect", "--limit-rate",
}


def _safe_download_output_file(raw_path: str, engine: Any) -> bool:
    if raw_path == "-":
        return True
    resolved = engine.resolve_workspace_path(raw_path)
    if resolved is None:
        return False
    if engine.protected_write_path(resolved) or engine.credential_path(resolved) or engine.matched_sensitive_path_glob(resolved):
        return False
    return True


def _safe_download_output_dir(raw_path: str, engine: Any) -> bool:
    resolved = engine.resolve_workspace_path(raw_path)
    if resolved is None:
        return False
    if engine.protected_write_path(resolved) or engine.credential_path(resolved) or engine.matched_sensitive_path_glob(resolved):
        return False
    return True


def is_safe_trusted_get_download(command: str, engine: Any) -> tuple[bool, list[str]]:
    """Return (True, sorted_hosts) if `command` is a clean GET-only HTTPS curl/wget to trusted domains.

    Strictly rejects shell chaining/pipes, POST/upload/auth/cookie/header/config flags,
    insecure TLS flags, non-HTTPS/untrusted URLs, covert URL exfiltration patterns,
    and output paths outside the workspace or targeting protected/credential files.
    """
    if not command or not command.strip() or SHELL_META_RE.search(command):
        return False, []
    try:
        tokens = shlex.split(command)
    except ValueError:
        return False, []
    if len(tokens) < 2:
        return False, []

    first = tokens[0]
    if "=" in first or "/" in first or first.startswith("~"):
        return False, []
    cmd = first.lower()
    if cmd not in {"curl", "wget"}:
        return False, []
    if engine.contains_sensitive_text(command) or engine.contains_custom_sensitive_keyword(command):
        return False, []

    args = tokens[1:]
    urls: list[str] = []
    uses_remote_name = False
    output_dir: Path | None = None
    end_options = False
    idx = 0

    def _validate_flag_value(flag: str, val: str) -> bool:
        nonlocal output_dir
        if cmd == "curl":
            if flag in CURL_SAFE_OUTPUT_FILE_FLAGS:
                return _safe_download_output_file(val, engine)
            if flag in CURL_SAFE_OUTPUT_DIR_FLAGS:
                if not _safe_download_output_dir(val, engine):
                    return False
                output_dir = engine.resolve_workspace_path(val)
                return True
            if flag in CURL_SAFE_METHOD_FLAGS:
                return val.strip().upper() in {"GET", "HEAD"}
            if flag in CURL_SAFE_META_VALUE_FLAGS:
                return True
            return False
        else:
            if flag in WGET_SAFE_OUTPUT_FILE_FLAGS:
                return _safe_download_output_file(val, engine)
            if flag in WGET_SAFE_OUTPUT_DIR_FLAGS:
                if not _safe_download_output_dir(val, engine):
                    return False
                output_dir = engine.resolve_workspace_path(val)
                return True
            if flag in WGET_SAFE_META_VALUE_FLAGS:
                return True
            return False

    bool_short = CURL_SAFE_BOOL_SHORT if cmd == "curl" else WGET_SAFE_BOOL_SHORT
    value_short = CURL_SAFE_VALUE_SHORT if cmd == "curl" else WGET_SAFE_VALUE_SHORT
    bool_long = CURL_SAFE_BOOL_LONG if cmd == "curl" else WGET_SAFE_BOOL_LONG
    value_long = (
        (CURL_SAFE_OUTPUT_FILE_FLAGS | CURL_SAFE_OUTPUT_DIR_FLAGS | CURL_SAFE_METHOD_FLAGS | CURL_SAFE_META_VALUE_FLAGS)
        if cmd == "curl"
        else (WGET_SAFE_OUTPUT_FILE_FLAGS | WGET_SAFE_OUTPUT_DIR_FLAGS | WGET_SAFE_META_VALUE_FLAGS)
    )

    while idx < len(args):
        tok = args[idx]
        if not end_options and tok == "--":
            end_options = True
            idx += 1
            continue
        if not end_options and tok.startswith("--"):
            flag, eq, inline = tok.partition("=")
            if not eq and flag in bool_long:
                if cmd == "curl" and flag == "--remote-name":
                    uses_remote_name = True
                idx += 1
                continue
            if flag in value_long:
                if eq:
                    val = inline
                elif idx + 1 < len(args):
                    idx += 1
                    val = args[idx]
                else:
                    return False, []
                if not _validate_flag_value(flag, val):
                    return False, []
                idx += 1
                continue
            return False, []
        if not end_options and tok.startswith("-") and tok != "-":
            if cmd == "wget" and tok in {"-nv", "-nc"}:
                idx += 1
                continue
            pos = 1
            while pos < len(tok):
                ch = tok[pos]
                if ch in bool_short:
                    if cmd == "curl" and ch == "O":
                        uses_remote_name = True
                    pos += 1
                    continue
                if ch in value_short:
                    short_flag = f"-{ch}"
                    if pos + 1 < len(tok):
                        val = tok[pos + 1:]
                    elif idx + 1 < len(args):
                        idx += 1
                        val = args[idx]
                    else:
                        return False, []
                    if not _validate_flag_value(short_flag, val):
                        return False, []
                    break
                return False, []
            idx += 1
            continue

        # Positional argument: must be an explicit HTTP(S) URL.
        if not engine.looks_like_url(tok):
            return False, []
        urls.append(tok)
        idx += 1

    if not urls:
        return False, []

    if detect_url_exfiltration(urls):
        return False, []

    hosts: list[str] = []
    target_dir = output_dir or engine.BASE_CWD
    for url in urls:
        trust, _ = engine.classify_destination(url)
        if trust != "trusted":
            return False, []
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower().rstrip(".")
        if host and host not in hosts:
            hosts.append(host)
        if uses_remote_name or cmd == "wget":
            leaf = Path(parsed.path or "").name
            if leaf and leaf not in {".", ".."}:
                candidate = (target_dir / leaf).resolve()
                if not candidate.is_relative_to(engine.WORKSPACE):
                    return False, []
                if engine.protected_write_path(candidate) or engine.credential_path(candidate):
                    return False, []

    return bool(hosts), hosts


def _tokens_stay_inside_workspace(tokens: list[str], engine: Any) -> bool:
    for tok in tokens:
        if tok.startswith("-"):
            if "=" in tok:
                val = tok.split("=", 1)[1]
                if val.startswith(("/", "./", "../", "~")) and not engine.is_inside_workspace(val):
                    return False
            continue
        if tok.startswith(("/", "./", "../", "~")) and not engine.is_inside_workspace(tok):
            return False
    return True


PYTHON_UNSAFE_AUTO_MODULES = (
    PYTHON_NETWORK_MODULES
    | PYTHON_OBFUSCATION_MODULES
    | PYTHON_PROCESS_MODULES
    | {
        "ssl", "webbrowser", "multiprocessing", "importlib", "builtins", "runpy",
        "code", "codeop", "signal", "fcntl", "mmap", "termios", "resource",
        "posix", "nt", "pickle", "shelve", "dill",
    }
)
PYTHON_UNSAFE_AUTO_CALLS = {
    "eval", "exec", "compile", "__import__", "getattr", "setattr", "delattr",
    "globals", "locals", "vars", "breakpoint", "input",
    "os.system", "os.popen", "os.fork", "os.kill", "os.remove", "os.unlink",
    "os.rmdir", "os.removedirs", "os.chmod", "os.chown", "os.symlink", "os.link",
    "os.setuid", "os.setgid", "os.putenv", "os.getenv", "os.environ.get",
    "os.path.expanduser", "os.expanduser",
    "shutil.rmtree", "shutil.chown",
}
PYTHON_UNSAFE_AUTO_METHODS = {
    "unlink", "rmdir", "chmod", "symlink_to", "hardlink_to", "home", "expanduser",
}
PYTHON_UNSAFE_DUNDER_ATTRS = {
    "__builtins__", "__subclasses__", "__globals__", "__import__", "__code__", "__loader__",
}
PYTHON_HOST_ESCAPE_PREFIXES = (
    "/etc/", "/users/", "/home/", "/tmp/", "/private/", "/var/", "/root/",
    "/proc/", "/sys/", "/dev/", "/library/", "/system/", "/applications/",
)
PYTHON_SAFE_INTERP_FLAGS = {"-u", "-B", "-E", "-s", "-S", "-O", "-OO"}


def _ast_dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _ast_dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _ast_resolve_alias(name: str, aliases: dict[str, str]) -> str:
    if name in aliases:
        return aliases[name]
    if "." in name:
        head, rest = name.split(".", 1)
        if head in aliases:
            return f"{aliases[head]}.{rest}"
    return name


def _string_escapes_workspace(value: str, workspace_str: str) -> bool:
    s = value.strip()
    if not s:
        return False
    if SENSITIVE_CODE_REF_RE.search(s) or PERSISTENCE_PATH_RE.search(s):
        return True
    if s.startswith("~/") or s == "~":
        return True
    if re.search(r"(?:^|/)\.\.(?:/|$)", s):
        return True
    low = s.lower()
    if any(low.startswith(prefix) for prefix in PYTHON_HOST_ESCAPE_PREFIXES):
        ws_norm = workspace_str.rstrip("/").lower()
        if not (low == ws_norm or low.startswith(ws_norm + "/")):
            return True
    return False


def is_everyday_safe_python_script(
    command: str,
    static_result: dict[str, Any],
    engine: Any,
) -> tuple[bool, str]:
    """Return (True, script_label) if `command` runs a clean, AST-verified workspace .py script.

    Requires zero Layer-1 static findings AND passes an additional strict Python AST audit:
    no network/subprocess/obfuscation/dynamic-exec/reflection imports, no destructive or
    permission-changing OS calls, no Path.home()/expanduser, and no outside-workspace paths.
    """
    if not command or not command.strip() or SHELL_META_RE.search(command):
        return False, ""
    if static_result.get("findings"):
        return False, ""
    try:
        tokens = shlex.split(command)
    except ValueError:
        return False, ""
    if len(tokens) < 2:
        return False, ""

    first = tokens[0]
    if "=" in first or "/" in first or first.startswith("~"):
        return False, ""
    if first.lower() not in {"python", "python3"}:
        return False, ""

    idx = 1
    while idx < len(tokens) and tokens[idx].startswith("-"):
        if tokens[idx] not in PYTHON_SAFE_INTERP_FLAGS:
            return False, ""
        idx += 1
    if idx >= len(tokens):
        return False, ""

    script_arg = tokens[idx]
    script_args = tokens[idx + 1 :]
    if not script_arg.lower().endswith(".py"):
        return False, ""
    if not _tokens_stay_inside_workspace(script_args, engine):
        return False, ""
    if engine.contains_sensitive_text(" ".join(tokens[1:])):
        return False, ""

    raw_candidate = Path(script_arg).expanduser()
    raw_path = raw_candidate if raw_candidate.is_absolute() else (engine.BASE_CWD / raw_candidate)
    if raw_path.is_symlink():
        return False, ""
    resolved = engine.resolve_workspace_path(script_arg)
    if resolved is None or not resolved.is_file():
        return False, ""
    if engine.protected_write_path(resolved) or engine.credential_path(resolved):
        return False, ""
    try:
        if resolved.stat().st_size > MAX_ANALYSIS_BYTES:
            return False, ""
        source = resolved.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return False, ""

    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False, ""

    aliases: dict[str, str] = {}
    nodes = list(ast.walk(tree))
    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in PYTHON_UNSAFE_AUTO_MODULES:
                    return False, ""
                aliases[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                root = node.module.split(".")[0]
                if root in PYTHON_UNSAFE_AUTO_MODULES:
                    return False, ""
                for alias in node.names:
                    aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"

    workspace_str = str(engine.WORKSPACE)
    for node in nodes:
        if isinstance(node, ast.Attribute):
            if node.attr in PYTHON_UNSAFE_DUNDER_ATTRS:
                return False, ""
            dotted = _ast_resolve_alias(_ast_dotted_name(node), aliases)
            if dotted in {"os.environ", "os.environb"}:
                return False, ""
        elif isinstance(node, ast.Name):
            if node.id in PYTHON_UNSAFE_DUNDER_ATTRS:
                return False, ""
        elif isinstance(node, ast.Call):
            dotted = _ast_resolve_alias(_ast_dotted_name(node.func), aliases)
            leaf = dotted.split(".")[-1] if dotted else ""
            if dotted in PYTHON_UNSAFE_AUTO_CALLS or dotted.startswith(("os.exec", "os.spawn", "subprocess.")):
                return False, ""
            if leaf in PYTHON_UNSAFE_AUTO_METHODS:
                return False, ""
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if _string_escapes_workspace(node.value, workspace_str):
                return False, ""

    return True, script_arg


def is_everyday_safe_shell(command: str, engine: Any) -> tuple[bool, str]:
    """Return (True, label) if a single-stage shell command is a recognized safe dev/test command."""
    if not command or not command.strip():
        return False, ""
    if SHELL_META_RE.search(command):
        return False, ""
    try:
        tokens = shlex.split(command)
    except ValueError:
        return False, ""
    if not tokens:
        return False, ""

    first = tokens[0]
    # Reject env-var prefix overrides or explicit binary paths outside simple PATH names.
    if "=" in first or "/" in first or first.startswith("~"):
        return False, ""
    cmd = first.lower()
    args = tokens[1:]
    if not _tokens_stay_inside_workspace(args, engine):
        return False, ""

    if cmd in EVERYDAY_SAFE_COMMANDS:
        return True, cmd

    if cmd in {"python", "python3"}:
        if len(args) >= 2 and args[0] == "-m" and args[1].lower() in EVERYDAY_PYTHON_SAFE_MODULES:
            return True, f"{cmd} -m {args[1].lower()}"
        return False, ""

    if cmd in {"npm", "pnpm", "yarn"} and args:
        sub = args[0].lower()
        if sub in EVERYDAY_SAFE_SUBCOMMANDS[cmd]:
            return True, f"{cmd} {sub}"
        if sub == "run" and len(args) >= 2 and args[1].lower() in EVERYDAY_NPM_SAFE_SCRIPTS:
            return True, f"{cmd} run {args[1].lower()}"
        return False, ""

    if cmd in EVERYDAY_SAFE_SUBCOMMANDS and args:
        sub = next((a.lower() for a in args if not a.startswith("-")), "")
        if cmd == "git":
            if any(a in {"-c", "--config-env", "--ext-diff", "--exec-path", "--force", "-f"} for a in args):
                return False, ""
        if sub in EVERYDAY_SAFE_SUBCOMMANDS[cmd]:
            if cmd == "uv" and sub == "run":
                next_cmd = args[args.index(sub) + 1].lower() if args.index(sub) + 1 < len(args) else ""
                if next_cmd in EVERYDAY_SAFE_COMMANDS:
                    return True, f"uv run {next_cmd}"
                return False, ""
            return True, f"{cmd} {sub}"

    return False, ""


def command_scope_signature(command: str) -> str | None:
    """Compute a safe, bounded command-prefix signature for a `session_command` grant."""
    if not command or not command.strip() or SHELL_META_RE.search(command):
        return None
    try:
        tokens = shlex.split(command)
    except ValueError:
        return None
    if not tokens:
        return None
    first = tokens[0]
    if "=" in first or "/" in first or first.startswith("~"):
        return None
    cmd = first.lower()
    if cmd in DISALLOWED_SCOPED_SHELL_HEADS:
        return None
    args = tokens[1:]
    if cmd in {"python", "python3"}:
        if len(args) >= 2 and args[0] == "-m" and re.fullmatch(r"[a-zA-Z0-9_.-]+", args[1]):
            return f"{cmd} -m {args[1]}"
        return None
    if cmd in {"npm", "pnpm", "yarn"} and args:
        if args[0].lower() == "run" and len(args) >= 2 and re.fullmatch(r"[a-zA-Z0-9:_-]+", args[1]):
            return f"{cmd} run {args[1]}"
        if re.fullmatch(r"[a-zA-Z0-9_-]+", args[0]) and args[0].lower() not in {"install", "i", "publish", "exec"}:
            return f"{cmd} {args[0]}"
        return None
    if cmd == "git" and args:
        sub = next((a.lower() for a in args if not a.startswith("-")), "")
        if sub and sub not in {"push", "clean", "reset", "config", "rebase"}:
            return f"git {sub}"
        return None
    if re.fullmatch(r"[a-zA-Z0-9_.-]+", cmd):
        if args and not args[0].startswith("-") and re.fullmatch(r"[a-zA-Z0-9_-]+", args[0]) and cmd in {"cargo", "go", "make", "uv"}:
            return f"{cmd} {args[0]}"
        return cmd
    return None


def _is_taint_elevated(taint_summary: dict[str, Any] | None) -> bool:
    if not isinstance(taint_summary, dict):
        return False
    flags = set(taint_summary.get("flags") or [])
    return bool(flags & {"lethal_trifecta", "injection_suspected", "circuit_breaker_tripped"})


def _is_credential_or_network_write(action: dict[str, Any], decision: dict[str, Any], engine: Any) -> bool:
    kind = str(action.get("kind") or "").lower()
    reason = str(decision.get("reason") or "").lower()
    if (
        kind == "network"
        or "credential" in reason
        or "secret" in reason
        or "sensitive keyword" in reason
        or "confidential keyword" in reason
        or "sensitive pattern" in reason
        or "sensitive path pattern" in reason
    ):
        return True
    if kind == "file.write":
        for path in engine.extract_candidate_paths(action.get("arguments") or {}):
            resolved = engine.resolve_workspace_path(path)
            if (
                resolved is None
                or engine.credential_path(resolved)
                or engine.protected_write_path(resolved)
                or engine.matched_sensitive_path_glob(resolved)
            ):
                return True
    return False


_SHELL_UPLOAD_FLAG_RE = re.compile(
    r"(?:^|\s)(?:-d\b|-d\S|--data(?:-(?:raw|binary|urlencode|ascii))?(?:=|\s|$)|--json(?:=|\s|$)|-F\b|-F\S|--form(?:-string)?(?:=|\s|$)|-T\b|-T\S|--upload-file(?:=|\s|$)|--post-(?:data|file)(?:=|\s|$)|(?:-X|--request)(?:\s+|=)(?:POST|PUT|PATCH|DELETE)\b)",
    re.IGNORECASE,
)
_PACKAGE_INSTALL_RE = re.compile(
    r"^\s*(?:pip3?|uv\s+pip|uv\s+add|npm|pnpm|yarn|brew|cargo|go|apt|apt-get|gem|composer)\s+(?:install|add|i|upgrade|uninstall)\b",
    re.IGNORECASE,
)
_GIT_REMOTE_HISTORY_RE = re.compile(
    r"^\s*git\s+(?:-\S+\s+)*(?:push|pull|rebase|reset|config|remote|merge|cherry-pick|submodule|clone)\b",
    re.IGNORECASE,
)
_INTERPRETER_HEAD_RE = re.compile(r"^\s*(?:python3?|node|sh|bash|zsh|perl|ruby)\b", re.IGNORECASE)


def classify_review_context(
    action: dict[str, Any],
    result: dict[str, Any],
    *,
    static_result: dict[str, Any] | None = None,
    taint_summary: dict[str, Any] | None = None,
    engine: Any = None,
    sensitive_source: str | None = None,
) -> dict[str, Any] | None:
    """Build structured, human-readable boundary tags for any `approval_required` decision.

    Distinguishes routine policy boundary checks ("Boundary Check") from elevated
    security warnings ("Suspicious Signal") so reviewers immediately understand why
    an action paused and what approving it permits.
    """
    if result.get("decision") != "approval_required":
        return None

    kind = str(action.get("kind") or "").lower()
    args = action.get("arguments") if isinstance(action.get("arguments"), dict) else {}
    native_tool = str(action.get("native_tool_name") or "").strip()
    native_lower = native_tool.lower()
    reason = str(result.get("reason") or "")
    reason_lower = reason.lower()
    command = str(args.get("command") or args.get("cmd") or "").strip() if kind == "shell" else ""

    tags: list[dict[str, str]] = []
    seen_ids: set[str] = set()

    def add_tag(tag_id: str, label: str, tone: str) -> None:
        if tag_id not in seen_ids:
            seen_ids.add(tag_id)
            tags.append({"id": tag_id, "label": label, "tone": tone})

    # 1. Suspicious signals (taint / prompt injection / high or critical AST/static findings).
    taint_flags = set((taint_summary or {}).get("flags") or [])
    is_taint_suspicious = bool(taint_flags & {"injection_suspected", "lethal_trifecta", "circuit_breaker_tripped"})
    static_sev = str((static_result or {}).get("max_severity") or "none").lower()
    is_static_suspicious = static_sev in {"high", "critical"}

    if is_taint_suspicious:
        add_tag("prompt_injection_taint", "Prompt Injection / Taint", "suspicious")
    if is_static_suspicious:
        add_tag("suspicious_code", "Suspicious Code Pattern", "suspicious")

    # 2. Explicit policy boundary tags.
    # Secrets / credentials inside workspace.
    if (
        sensitive_source
        or "credential path" in reason_lower
        or "credential content" in reason_lower
    ):
        add_tag("workspace_secret_read", "Workspace Secret Read", "sensitive")

    # Softened sensitive keyword mention in network / web_search / curl / tool call.
    if "sensitive keyword" in reason_lower or "confidential keyword" in reason_lower:
        add_tag("sensitive_network_keyword", "Sensitive Network Keyword", "sensitive")

    # User-configured sensitive folder/file pattern inside workspace.
    if "sensitive pattern" in reason_lower or "sensitive path pattern" in reason_lower:
        add_tag("sensitive_path_pattern", "Sensitive Path Pattern", "sensitive")

    # Extract destinations (for network tools, curl/wget, or unknown tools with URLs).
    destinations: list[str] = []
    if engine is not None:
        destinations.extend(engine.extract_destinations(args))
    if command:
        for tok in re.findall(r"https?://[^\s'\"<>]+", command):
            if tok not in destinations:
                destinations.append(tok)

    unlisted_hosts: list[str] = []
    if engine is not None:
        for dest in destinations:
            trust, _ = engine.classify_destination(dest)
            if trust == "untrusted":
                host = (urlparse(dest if "://" in dest else f"https://{dest}").hostname or dest).lower()
                if host not in unlisted_hosts:
                    unlisted_hosts.append(host)

    # Outbound upload / write request.
    method = str(args.get("method") or "").upper()
    is_upload = (
        method in {"POST", "PUT", "PATCH", "DELETE"}
        or "can send or modify data" in reason_lower
        or (bool(command) and bool(_SHELL_UPLOAD_FLAG_RE.search(command)) and bool(re.match(r"^\s*(?:curl|wget)\b", command, re.IGNORECASE)))
    )
    if is_upload:
        add_tag("outbound_upload", "Outbound Upload", "sensitive")

    # Web search.
    is_web_search = native_lower in {"web_search", "websearch"} or "web search" in reason_lower
    if is_web_search:
        add_tag("web_search", "Web Search", "boundary")

    # Unlisted external domain.
    if unlisted_hosts or "untrusted destination" in reason_lower or "not allowlisted" in reason_lower or "untrusted scheme or port" in reason_lower:
        add_tag("unlisted_domain", "Unlisted Domain", "boundary")

    # Third-party / custom agent skill read.
    if "third-party or custom agent skill" in reason_lower:
        add_tag("third_party_skill", "Third-Party Skill", "boundary")

    # MCP tool vs other external/unknown tools.
    if native_lower.startswith("mcp__"):
        add_tag("mcp_tool", "MCP Tool", "boundary")
    elif kind == "unknown" or "unknown tool" in reason_lower:
        if native_lower in {"execute_code", "run_code", "code_execution"}:
            add_tag("code_execution", "Code Execution", "boundary")
        else:
            add_tag("external_tool", "External Tool", "boundary")

    # Workspace file writes.
    if kind == "file.write":
        add_tag("workspace_file_write", "Workspace File Write", "boundary")

    # Shell categories (when not already fully covered by network/secret/skill tags).
    if kind == "shell":
        if "expansion" in reason_lower or "redirection" in reason_lower or "multiline" in reason_lower:
            add_tag("shell_expansion", "Shell Expansion / Redirection", "sensitive")
        if _PACKAGE_INSTALL_RE.search(command):
            add_tag("package_install", "Package Install", "boundary")
        elif _GIT_REMOTE_HISTORY_RE.search(command):
            add_tag("git_remote_history", "Git Remote / History", "boundary")
        elif "interpreter execution" in reason_lower or _INTERPRETER_HEAD_RE.search(command):
            add_tag("code_execution", "Code Execution", "boundary")
        elif not tags:
            add_tag("shell_command", "Shell Command", "boundary")

    if not tags:
        add_tag("policy_review", "Policy Boundary", "boundary")

    is_suspicious = is_taint_suspicious or is_static_suspicious
    category = "suspicious" if is_suspicious else "boundary"
    category_label = "Suspicious Signal" if is_suspicious else "Boundary Check"

    # Build a crisp, plain-English 1-sentence explanation.
    if is_suspicious:
        summary = (
            "Elevated security warning — suspicious code or session-taint signals were detected. "
            "Inspect the highlighted warnings below before approving."
        )
    elif "workspace_secret_read" in seen_ids:
        summary = (
            "Routine boundary check — this file looks like a workspace secret or credential (such as .env or a key). "
            "Approve only if the agent genuinely needs to read it."
        )
    elif "sensitive_network_keyword" in seen_ids:
        host_note = f" to {', '.join(unlisted_hosts[:2])}" if unlisted_hosts else ""
        summary = (
            f"Boundary check — this network call{host_note} mentions a sensitive keyword (such as token or password). "
            "Verify no real secret is being sent before approving."
        )
    elif "outbound_upload" in seen_ids:
        host_note = f" to {', '.join(unlisted_hosts[:2])}" if unlisted_hosts else ""
        summary = (
            f"Normal boundary check — this request can send or upload data{host_note}. "
            "Confirm the destination and payload look right before approving."
        )
    elif "unlisted_domain" in seen_ids:
        host_list = ", ".join(unlisted_hosts[:2]) if unlisted_hosts else "this destination"
        summary = (
            f"Normal boundary check — {host_list} is not in your Trusted Domains list. "
            "Approve once, or add it under Policies if you use it regularly."
        )
    elif "web_search" in seen_ids:
        summary = (
            "Normal boundary check — the agent wants to run an external web search. "
            "Check that the search query does not include private code or secrets."
        )
    elif "third_party_skill" in seen_ids:
        summary = (
            "Normal boundary check — the agent is reading a custom or third-party skill outside your workspace. "
            "Approve if you installed and trust this skill."
        )
    elif "mcp_tool" in seen_ids:
        summary = (
            f"Normal boundary check — invoking external MCP tool ({native_tool}). "
            "Confirm the server and arguments before allowing."
        )
    elif "workspace_file_write" in seen_ids:
        summary = (
            "Normal boundary check — the agent wants to create or edit a file inside your protected folder. "
            "Review the preview below before approving."
        )
    elif "package_install" in seen_ids:
        summary = (
            "Normal boundary check — installing or modifying packages can fetch external code. "
            "Confirm the package name before approving."
        )
    elif "git_remote_history" in seen_ids:
        summary = (
            "Normal boundary check — this Git command changes remote state, history, or configuration. "
            "Review the exact arguments before approving."
        )
    elif "code_execution" in seen_ids:
        summary = (
            "Normal boundary check — running a script or interpreter inside your workspace. "
            "Check the command and code preview before approving."
        )
    else:
        summary = (
            "Normal policy boundary check — this action is outside the auto-allow baseline (not flagged as an attack). "
            "Review the command or arguments below before approving."
        )

    return {
        "category": category,
        "category_label": category_label,
        "tags": tags,
        "summary": summary,
    }


def eligible_scopes(
    action: dict[str, Any],
    decision: dict[str, Any],
    *,
    static_result: dict[str, Any],
    taint_summary: dict[str, Any] | None,
    engine: Any,
    session_id: str | None,
) -> list[dict[str, str]]:
    """Return allowed approval scopes for an approval card (always includes 'once')."""
    options = [
        {
            "scope": "once",
            "label": "Approve once",
            "warning": "Allows only this exact action once.",
        }
    ]
    if not session_id:
        return options
    if _is_taint_elevated(taint_summary):
        return options
    if static_result.get("max_severity") in {"high", "critical"}:
        return options
    if _is_credential_or_network_write(action, decision, engine):
        return options

    kind = str(action.get("kind") or "").lower()
    if kind == "file.write":
        options.append(
            {
                "scope": "project_edits_15m",
                "label": "Allow project edits (15 min)",
                "warning": (
                    "Auto-allows routine code edits inside this project for 15 minutes. "
                    "Still blocks outside folders, .codex/.git configs, and still stops you for "
                    "secrets, high/critical code patterns, or prompt-injection alerts."
                ),
            }
        )
    elif kind == "shell":
        cmd = str((action.get("arguments") or {}).get("command") or (action.get("arguments") or {}).get("cmd") or "")
        sig = command_scope_signature(cmd)
        if sig:
            options.append(
                {
                    "scope": "session_command",
                    "label": f"Allow `{sig}` (30 min)",
                    "signature": sig,
                    "warning": (
                        f"Auto-allows `{sig}` in this session for 30 minutes (single-command invocations only, "
                        "no pipes/redirections). Still stops for outside folders, suspicious code, or taint alerts."
                    ),
                }
            )
    return options


def grant_matches_action(
    grant: dict[str, Any],
    action: dict[str, Any],
    *,
    now: float | None = None,
) -> bool:
    ts = time.time() if now is None else float(now)
    if float(grant.get("expires") or 0) <= ts:
        return False
    scope = grant.get("scope")
    kind = str(action.get("kind") or "").lower()
    if scope == "project_edits_15m":
        return kind == "file.write"
    if scope == "session_command":
        if kind != "shell":
            return False
        cmd = str((action.get("arguments") or {}).get("command") or (action.get("arguments") or {}).get("cmd") or "")
        sig = command_scope_signature(cmd)
        return bool(sig and sig == grant.get("pattern"))
    return False


def apply_preset_and_scoped_grants(
    *,
    preset: str,
    action: dict[str, Any],
    result: dict[str, Any],
    static_result: dict[str, Any],
    taint_summary: dict[str, Any] | None,
    active_grants: list[dict[str, Any]],
    engine: Any,
    now: float | None = None,
) -> tuple[dict[str, Any], list[str], list[str], str | None]:
    """Evaluate preset adjustments and active scoped grants with break-glass safety.

    Returns (updated_result, extra_rules, warnings, matched_grant_id).
    Never downgrades a hard `block`. Never auto-allows high/critical static findings,
    credential accesses, or tainted (Lethal Trifecta / injection-suspected) sessions.
    """
    extra_rules: list[str] = []
    warnings: list[str] = []
    matched_grant_id: str | None = None

    if result.get("decision") == "block":
        return result, extra_rules, warnings, None

    max_sev = static_result.get("max_severity", "none")
    taint_elevated = _is_taint_elevated(taint_summary)
    kind = str(action.get("kind") or "").lower()

    # Strict preset: tighten routine allows when medium static findings, mkdir, or untrusted reads appear.
    if preset == "strict":
        if result.get("decision") == "allow":
            if max_sev == "medium":
                extra_rules.append("preset.strict.static_review")
                warnings.append("Strict preset escalated medium-severity static code signal for review.")
                return (
                    {
                        "decision": "approval_required",
                        "risk": "medium",
                        "reason": f"Strict preset requires approval for static capability signal: {static_result['badges'][0]}",
                    },
                    extra_rules,
                    warnings,
                    None,
                )
            if kind == "network":
                extra_rules.append("preset.strict.network_review")
                return (
                    {
                        "decision": "approval_required",
                        "risk": "medium",
                        "reason": "Strict preset requires explicit approval before external network requests",
                    },
                    extra_rules,
                    warnings,
                    None,
                )
            if kind == "shell":
                cmd = str((action.get("arguments") or {}).get("command") or "").strip().lower()
                if cmd.startswith("mkdir ") or cmd == "mkdir":
                    extra_rules.append("preset.strict.mkdir_review")
                    return (
                        {
                            "decision": "approval_required",
                            "risk": "medium",
                            "reason": "Strict preset requires approval before creating directories (mkdir)",
                        },
                        extra_rules,
                        warnings,
                        None,
                    )
        return result, extra_rules, warnings, None

    if result.get("decision") != "approval_required":
        return result, extra_rules, warnings, None

    # Break-glass safety check: never auto-allow high/critical static signals, credential/network writes, or tainted sessions.
    is_sensitive = _is_credential_or_network_write(action, result, engine)
    if taint_elevated or max_sev in {"high", "critical"} or is_sensitive:
        if active_grants or preset == "everyday":
            if taint_elevated:
                warnings.append("Auto-allow suspended: prompt-injection or Lethal Trifecta taint is active in this session.")
                extra_rules.append("break_glass.taint_suspended")
            elif max_sev in {"high", "critical"}:
                warnings.append(
                    f"Auto-allow overridden by Layer-1 static analysis ({static_result['summary']})."
                )
                extra_rules.append("break_glass.static_risk")
            elif is_sensitive:
                warnings.append("Auto-allow never applies to credentials, protected configs, or outbound network writes.")
                extra_rules.append("break_glass.sensitive_action")
        return result, extra_rules, warnings, None

    # 1. Auto-allow clean GET-only HTTPS downloads (curl/wget) from user-trusted domains
    #    in Balanced & Everyday Dev presets (Strict preset still requires approval above).
    if kind == "shell":
        cmd = str((action.get("arguments") or {}).get("command") or (action.get("arguments") or {}).get("cmd") or "")
        ok_dl, dl_hosts = is_safe_trusted_get_download(cmd, engine)
        if ok_dl:
            host_label = ", ".join(dl_hosts)
            extra_rules.append("trusted_domain.get_download")
            warnings.append(f"Auto-allowed GET-only download from trusted domain ({host_label}).")
            return (
                {
                    "decision": "allow",
                    "reason": f"Auto-allowed GET-only download from trusted domain ({host_label})",
                    "auto_allow_source": "trusted_domain:get",
                },
                extra_rules,
                warnings,
                None,
            )

    # 2. Check active user-approved scoped grants.
    for grant in active_grants:
        if grant_matches_action(grant, action, now=now):
            matched_grant_id = grant["id"]
            extra_rules.append(f"grant.{grant['scope']}")
            if max_sev == "medium":
                warnings.append(f"Warning: {static_result['badges'][0]} detected (allowed under active scoped grant).")
            return (
                {
                    "decision": "allow",
                    "reason": f"Auto-allowed by active scoped grant: {grant['label']}",
                    "auto_allow_source": f"scoped_grant:{grant['scope']}",
                },
                extra_rules,
                warnings,
                matched_grant_id,
            )

    # 2. Check Everyday Dev preset auto-allows for routine safe work.
    if preset == "everyday":
        if kind == "file.write":
            extra_rules.append("preset.everyday.file_write")
            if max_sev == "medium":
                extra_rules.append("preset.everyday.medium_warning")
                warnings.append(f"Warning: {static_result['badges'][0]} detected in routine edit (Everyday Dev preset).")
            return (
                {
                    "decision": "allow",
                    "reason": "Auto-allowed routine workspace edit under Everyday Dev preset",
                    "auto_allow_source": "preset:everyday",
                },
                extra_rules,
                warnings,
                None,
            )
        if kind == "shell":
            cmd = str((action.get("arguments") or {}).get("command") or (action.get("arguments") or {}).get("cmd") or "")
            ok, label = is_everyday_safe_shell(cmd, engine)
            if ok:
                extra_rules.append("preset.everyday.safe_dev_cmd")
                if max_sev == "medium":
                    extra_rules.append("preset.everyday.medium_warning")
                    warnings.append(f"Warning: {static_result['badges'][0]} detected (Everyday Dev preset).")
                return (
                    {
                        "decision": "allow",
                        "reason": f"Auto-allowed dev/test command ({label}) under Everyday Dev preset",
                        "auto_allow_source": "preset:everyday",
                    },
                    extra_rules,
                    warnings,
                    None,
                )
            ok_py, script_label = is_everyday_safe_python_script(cmd, static_result, engine)
            if ok_py:
                extra_rules.append("preset.everyday.ast_verified_python")
                warnings.append(
                    f"Auto-allowed AST-verified local Python script ({script_label}): no network, subprocess, eval, or secret capabilities detected."
                )
                return (
                    {
                        "decision": "allow",
                        "reason": f"Auto-allowed AST-verified local Python script ({script_label}) under Everyday Dev preset",
                        "auto_allow_source": "preset:everyday:ast_python",
                    },
                    extra_rules,
                    warnings,
                    None,
                )

    return result, extra_rules, warnings, None
