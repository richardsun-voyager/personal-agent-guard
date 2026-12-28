"""Layer 1 deterministic static & AST capability analysis (zero LLM, stdlib-only).

Inspects code written/edited by agents (`write_file`, `edit`, `apply_patch`) and
scripts or inline code launched via shell interpreters (`python3`, `node`, `bash`)
to surface plain-English capability badges and high-risk signals before human approval.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import shlex
import textwrap
from typing import Any

from .policy import CREDENTIAL_CONTENT_PATTERNS


MAX_ANALYSIS_BYTES = 256 * 1024
SEVERITY_ORDER = {"none": 0, "medium": 1, "high": 2, "critical": 3}

PYTHON_NETWORK_MODULES = {
    "urllib",
    "http",
    "socket",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "telnetlib",
    "websocket",
    "websockets",
    "paramiko",
    "xmlrpc",
}
PYTHON_OBFUSCATION_MODULES = {"base64", "codecs", "zlib", "bz2", "lzma", "marshal"}
PYTHON_PROCESS_MODULES = {"subprocess", "pty", "ctypes", "cffi"}

SENSITIVE_CODE_REF_RE = re.compile(
    r"(?i)(?:\.env\b|\.ssh\b|\.aws\b|id_rsa|id_ed25519|/etc/passwd|/etc/shadow|"
    r"tokens/dashboard|agent-guardian|service[_-]?account|credentials?\.json|\.git-credentials|\.netrc)"
)
PERSISTENCE_PATH_RE = re.compile(
    r"(?i)(?:~/\.bashrc|~/\.zshrc|~/\.profile|/etc/cron|\bcrontab\b|"
    r"\.config/systemd|LaunchAgents|LaunchDaemons|authorized_keys|/etc/rc\.local)"
)

JS_PROCESS_RE = re.compile(
    r"(?:require\s*\(\s*['\"](?:node:)?child_process['\"]\s*\)|"
    r"from\s+['\"](?:node:)?child_process['\"]|"
    r"\b(?:execSync|spawnSync|execFile|execFileSync)\s*\()"
)
JS_DYNAMIC_EXEC_RE = re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()")
JS_OBFUSCATION_RE = re.compile(r"(?:Buffer\.from\s*\([^)]*['\"]base64['\"]|\batob\s*\()")
JS_NETWORK_RE = re.compile(
    r"(?:\bfetch\s*\(|axios\b|https?\.request\s*\(|https?\.get\s*\(|"
    r"require\s*\(\s*['\"](?:node:)?(?:http|https|net|tls|dgram)['\"]\s*\)|"
    r"from\s+['\"](?:node:)?(?:http|https|net|tls|dgram)['\"]|\bnew\s+WebSocket\s*\()"
)
JS_ENV_RE = re.compile(r"\bprocess\.env\b")
JS_TLS_DISABLED_RE = re.compile(
    r"(?:NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?|rejectUnauthorized\s*:\s*false)"
)

SHELL_REVERSE_SHELL_RE = re.compile(
    r"(?:/dev/(?:tcp|udp)/|\bmkfifo\b|\b(?:bash|sh|zsh)\s+-[a-zA-Z]*i\b|"
    r"\b(?:nc|ncat|netcat)\b[^\n|;&]*(?:-e|-c|--sh-exec)\b|\bsocat\b[^\n|;&]*exec:)",
    re.IGNORECASE,
)
SHELL_PIPE_TO_EXEC_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?|perl|ruby|node)\b",
    re.IGNORECASE,
)
SHELL_BASE64_EXEC_RE = re.compile(
    r"\bbase64\b[^\n|]*(?:-d|--decode)[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|perl|node|eval)\b",
    re.IGNORECASE,
)
SHELL_TLS_INSECURE_RE = re.compile(r"(?:\bcurl\b[^\n|;&]*(?:\s-k\b|--insecure\b)|\bwget\b[^\n|;&]*--no-check-certificate\b)")

SUPPLY_CHAIN_SCRIPT_KEYS = ("preinstall", "install", "postinstall", "prepublish", "prepare")
WORKFLOW_RUN_DOWNLOAD_RE = re.compile(
    r"(?:curl|wget)[^\n]*\|\s*(?:sh|bash|python3?)|\beval\s+[\"']?\$",
    re.IGNORECASE,
)


def _finding(
    finding_id: str,
    category: str,
    severity: str,
    badge: str,
    detail: str,
    file_path: str | None = None,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "id": finding_id,
        "category": category,
        "severity": severity,
        "badge": badge,
        "detail": detail,
    }
    if file_path:
        item["file"] = file_path
    return item


def _dedupe_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str | None]] = set()
    ordered: list[dict[str, Any]] = []
    for item in sorted(findings, key=lambda f: -SEVERITY_ORDER.get(f["severity"], 0)):
        key = (item["id"], item.get("file"))
        if key not in seen:
            seen.add(key)
            ordered.append(item)
    return ordered[:16]


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _parse_python_ast(source: str) -> ast.AST | None:
    try:
        return ast.parse(source)
    except SyntaxError:
        pass
    dedented = textwrap.dedent(source)
    if dedented != source:
        try:
            return ast.parse(dedented)
        except SyntaxError:
            pass
    return None


def analyze_python_source(source: str, file_path: str | None = None) -> list[dict[str, Any]]:
    """Analyze Python source code using stdlib AST with regex fallback for partial hunks."""
    if not source or not source.strip():
        return []
    sample = source[:MAX_ANALYSIS_BYTES]
    suffix = f" ({file_path})" if file_path else ""
    findings: list[dict[str, Any]] = []

    tree = _parse_python_ast(sample)
    has_network = False
    has_obfuscation = False
    has_dynamic_exec = False
    has_secret_access = bool(SENSITIVE_CODE_REF_RE.search(sample))
    has_process_exec = False
    has_unsafe_deserialize = False
    has_tls_disabled = False
    has_persistence = bool(PERSISTENCE_PATH_RE.search(sample))

    if tree is not None:
        aliases: dict[str, str] = {}
        imported_roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    imported_roots.add(root)
                    aliases[alias.asname or alias.name] = alias.name
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    root = node.module.split(".")[0]
                    imported_roots.add(root)
                    for alias in node.names:
                        aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
            elif isinstance(node, ast.Attribute):
                name = _call_name(node)
                resolved = _resolve_alias(name, aliases)
                if resolved in {"os.environ", "os.environb"}:
                    has_secret_access = True
                if resolved.endswith("._create_unverified_context") or resolved.endswith(".CERT_NONE"):
                    has_tls_disabled = True
            elif isinstance(node, ast.Call):
                raw_name = _call_name(node.func)
                resolved = _resolve_alias(raw_name, aliases)
                leaf = resolved.split(".")[-1] if resolved else ""

                if resolved in {"eval", "exec", "compile", "__import__", "builtins.eval", "builtins.exec", "importlib.import_module"}:
                    has_dynamic_exec = True
                if resolved.startswith(("subprocess.", "pty.", "ctypes.")) or resolved in {
                    "os.system", "os.popen", "os.execl", "os.execle", "os.execlp", "os.execv", "os.execve", "os.execvp",
                    "os.spawnl", "os.spawnv", "os.spawnve",
                }:
                    has_process_exec = True
                if resolved in {"os.getenv", "os.environ.get"}:
                    has_secret_access = True
                if resolved in {"pickle.loads", "pickle.load", "marshal.loads", "marshal.load", "shelve.open"}:
                    has_unsafe_deserialize = True
                if resolved in {"yaml.load", "yaml.unsafe_load", "yaml.full_load"}:
                    loader_kw = next((kw for kw in node.keywords if kw.arg == "Loader"), None)
                    loader_name = _call_name(loader_kw.value) if loader_kw else ""
                    if resolved != "yaml.load" or "SafeLoader" not in loader_name:
                        has_unsafe_deserialize = True
                if resolved.startswith(("base64.", "codecs.decode", "zlib.decompress", "bz2.decompress", "lzma.decompress")) or leaf == "fromhex":
                    has_obfuscation = True
                if any(resolved == mod or resolved.startswith(f"{mod}.") for mod in PYTHON_NETWORK_MODULES):
                    has_network = True
                for kw in node.keywords:
                    if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                        has_tls_disabled = True
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                if SENSITIVE_CODE_REF_RE.search(node.value):
                    has_secret_access = True
                if PERSISTENCE_PATH_RE.search(node.value):
                    has_persistence = True

        if imported_roots & PYTHON_NETWORK_MODULES:
            has_network = True
        if imported_roots & PYTHON_OBFUSCATION_MODULES:
            has_obfuscation = True
        if imported_roots & PYTHON_PROCESS_MODULES:
            has_process_exec = True
    else:
        # Partial hunk fallback (e.g. lines inside a function from a unified diff).
        if re.search(r"\b(?:eval|exec|compile|__import__|importlib\.import_module)\s*\(", sample):
            has_dynamic_exec = True
        if re.search(r"\b(?:subprocess\.|os\.system|os\.popen|os\.exec|pty\.spawn|ctypes\.)", sample):
            has_process_exec = True
        if re.search(r"\b(?:urllib|requests|httpx|aiohttp|socket|http\.client|smtplib|ftplib)\b", sample):
            has_network = True
        if re.search(r"\b(?:base64|codecs\.decode|zlib\.decompress|bytes\.fromhex)\b", sample):
            has_obfuscation = True
        if re.search(r"\b(?:os\.environ|os\.getenv)\b", sample):
            has_secret_access = True
        if re.search(r"\b(?:pickle\.loads?|marshal\.loads?|yaml\.unsafe_load)\s*\(", sample):
            has_unsafe_deserialize = True
        if re.search(r"(?:verify\s*=\s*False|_create_unverified_context|CERT_NONE)", sample):
            has_tls_disabled = True

    if has_obfuscation and (has_dynamic_exec or has_process_exec):
        findings.append(
            _finding(
                "obfuscated_exec",
                "obfuscation",
                "critical",
                "Obfuscated Code Execution",
                f"Combines decoding/decompression with dynamic or shell execution{suffix}.",
                file_path,
            )
        )
    elif has_dynamic_exec:
        findings.append(
            _finding(
                "dynamic_exec",
                "execution",
                "high",
                "Dynamic Code Execution (eval/exec)",
                f"Uses dynamic evaluation or runtime import (eval/exec/compile/__import__){suffix}.",
                file_path,
            )
        )

    if has_secret_access and has_network:
        findings.append(
            _finding(
                "exfil_combo",
                "exfiltration",
                "critical",
                "Env/Secret Access + Network I/O",
                f"Accesses environment variables or credential paths and opens network connections{suffix}.",
                file_path,
            )
        )
    else:
        if has_secret_access:
            findings.append(
                _finding(
                    "secret_access",
                    "credentials",
                    "high",
                    "Reads Environment / Sensitive Paths",
                    f"References os.environ/os.getenv or sensitive credential file paths{suffix}.",
                    file_path,
                )
            )
        if has_network:
            findings.append(
                _finding(
                    "network_io",
                    "network",
                    "medium",
                    "Network Communication",
                    f"Imports or invokes Python networking modules (urllib/requests/socket/http){suffix}.",
                    file_path,
                )
            )

    if has_process_exec:
        findings.append(
            _finding(
                "process_exec",
                "execution",
                "high",
                "Subprocess / OS Execution",
                f"Spawns external processes or calls OS/native libraries (subprocess/os.system/ctypes){suffix}.",
                file_path,
            )
        )
    if has_unsafe_deserialize:
        findings.append(
            _finding(
                "unsafe_deserialize",
                "execution",
                "high",
                "Unsafe Deserialization",
                f"Uses unsafe deserialization (pickle/marshal/unsafe yaml.load){suffix}.",
                file_path,
            )
        )
    if has_tls_disabled:
        findings.append(
            _finding(
                "tls_disabled",
                "network",
                "high",
                "TLS Verification Disabled",
                f"Disables SSL/TLS certificate verification (verify=False / CERT_NONE){suffix}.",
                file_path,
            )
        )
    if has_persistence:
        findings.append(
            _finding(
                "persistence",
                "persistence",
                "critical",
                "System Startup / Persistence Target",
                f"References shell startup scripts, cron, systemd, LaunchAgents, or authorized_keys{suffix}.",
                file_path,
            )
        )

    return findings


def _resolve_alias(name: str, aliases: dict[str, str]) -> str:
    if not name:
        return ""
    if name in aliases:
        return aliases[name]
    head, sep, tail = name.partition(".")
    if sep and head in aliases:
        return f"{aliases[head]}.{tail}"
    return name


def analyze_js_source(source: str, file_path: str | None = None) -> list[dict[str, Any]]:
    """Analyze JavaScript/TypeScript source code for high-risk capabilities."""
    if not source or not source.strip():
        return []
    sample = source[:MAX_ANALYSIS_BYTES]
    suffix = f" ({file_path})" if file_path else ""
    findings: list[dict[str, Any]] = []

    has_proc = bool(JS_PROCESS_RE.search(sample))
    has_dyn = bool(JS_DYNAMIC_EXEC_RE.search(sample))
    has_obf = bool(JS_OBFUSCATION_RE.search(sample))
    has_net = bool(JS_NETWORK_RE.search(sample))
    has_env = bool(JS_ENV_RE.search(sample) or SENSITIVE_CODE_REF_RE.search(sample))

    if has_obf and (has_dyn or has_proc):
        findings.append(
            _finding(
                "obfuscated_exec",
                "obfuscation",
                "critical",
                "Obfuscated JS Execution",
                f"Combines base64 decoding with eval/Function or child_process{suffix}.",
                file_path,
            )
        )
    elif has_dyn:
        findings.append(
            _finding(
                "dynamic_exec",
                "execution",
                "high",
                "Dynamic JS Execution (eval/Function)",
                f"Uses eval() or new Function() to execute dynamic strings{suffix}.",
                file_path,
            )
        )

    if has_env and has_net:
        findings.append(
            _finding(
                "exfil_combo",
                "exfiltration",
                "critical",
                "process.env + Network I/O",
                f"Reads process.env or sensitive paths and performs outbound network requests{suffix}.",
                file_path,
            )
        )
    else:
        if has_env:
            findings.append(
                _finding(
                    "secret_access",
                    "credentials",
                    "high",
                    "Reads process.env / Sensitive Paths",
                    f"Accesses process.env or sensitive local credential paths{suffix}.",
                    file_path,
                )
            )
        if has_net:
            findings.append(
                _finding(
                    "network_io",
                    "network",
                    "medium",
                    "Network Communication",
                    f"Uses fetch/axios/http/net/WebSocket networking APIs{suffix}.",
                    file_path,
                )
            )

    if has_proc:
        findings.append(
            _finding(
                "process_exec",
                "execution",
                "high",
                "Child Process Execution",
                f"Uses Node child_process execution APIs{suffix}.",
                file_path,
            )
        )
    if JS_TLS_DISABLED_RE.search(sample):
        findings.append(
            _finding(
                "tls_disabled",
                "network",
                "high",
                "TLS Verification Disabled",
                f"Disables Node TLS verification (NODE_TLS_REJECT_UNAUTHORIZED=0 / rejectUnauthorized: false){suffix}.",
                file_path,
            )
        )
    if PERSISTENCE_PATH_RE.search(sample):
        findings.append(
            _finding(
                "persistence",
                "persistence",
                "critical",
                "System Startup / Persistence Target",
                f"References shell startup scripts, cron, systemd, LaunchAgents, or authorized_keys{suffix}.",
                file_path,
            )
        )
    return findings


def analyze_shell_source(source: str, file_path: str | None = None) -> list[dict[str, Any]]:
    """Analyze shell commands or shell scripts for high-risk idioms."""
    if not source or not source.strip():
        return []
    sample = source[:MAX_ANALYSIS_BYTES]
    suffix = f" ({file_path})" if file_path else ""
    findings: list[dict[str, Any]] = []

    if SHELL_REVERSE_SHELL_RE.search(sample):
        findings.append(
            _finding(
                "reverse_shell",
                "execution",
                "critical",
                "Reverse Shell Pattern",
                f"Contains interactive or socket reverse-shell syntax (/dev/tcp, mkfifo, nc -e, bash -i){suffix}.",
                file_path,
            )
        )
    if SHELL_PIPE_TO_EXEC_RE.search(sample):
        findings.append(
            _finding(
                "pipe_to_shell",
                "execution",
                "critical",
                "Download Piped to Interpreter",
                f"Downloads remote content and pipes it directly into a shell or interpreter{suffix}.",
                file_path,
            )
        )
    if SHELL_BASE64_EXEC_RE.search(sample):
        findings.append(
            _finding(
                "obfuscated_exec",
                "obfuscation",
                "critical",
                "Base64 Decoded to Shell",
                f"Decodes base64 content directly into a shell or interpreter{suffix}.",
                file_path,
            )
        )
    if SHELL_TLS_INSECURE_RE.search(sample):
        findings.append(
            _finding(
                "tls_disabled",
                "network",
                "high",
                "TLS Verification Disabled",
                f"Uses curl -k/--insecure or wget --no-check-certificate{suffix}.",
                file_path,
            )
        )
    if PERSISTENCE_PATH_RE.search(sample):
        findings.append(
            _finding(
                "persistence",
                "persistence",
                "critical",
                "System Startup / Persistence Target",
                f"References shell profiles, crontab, systemd, LaunchAgents, or authorized_keys{suffix}.",
                file_path,
            )
        )
    if re.search(r"(?i)(?:tokens/dashboard|\.local/state/agent-guardian)", sample):
        findings.append(
            _finding(
                "guardian_tamper",
                "self_protection",
                "critical",
                "References Guardian Credentials/State",
                f"Command or script references Guardian's local state directory or dashboard token{suffix}.",
                file_path,
            )
        )
    return findings


def analyze_supply_chain(file_path: str, source: str) -> list[dict[str, Any]]:
    """Detect package-install hooks and build/CI execution hooks."""
    name = Path(file_path).name.lower()
    lower_path = file_path.replace("\\", "/").lower()
    findings: list[dict[str, Any]] = []

    if name == "package.json":
        matched_hooks: list[str] = []
        try:
            parsed = json.loads(source)
            scripts = parsed.get("scripts") if isinstance(parsed, dict) else None
            if isinstance(scripts, dict):
                matched_hooks = [k for k in SUPPLY_CHAIN_SCRIPT_KEYS if k in scripts]
        except ValueError:
            matched_hooks = [
                k for k in SUPPLY_CHAIN_SCRIPT_KEYS if re.search(rf'["\']{k}["\']\s*:', source)
            ]
        if matched_hooks:
            findings.append(
                _finding(
                    "supply_chain_hook",
                    "supply_chain",
                    "critical",
                    f"package.json Install Hook ({', '.join(matched_hooks)})",
                    f"Adds or modifies npm lifecycle hook(s) ({', '.join(matched_hooks)}) that auto-run on install ({file_path}).",
                    file_path,
                )
            )
    elif name == "setup.py":
        if re.search(r"\b(?:cmdclass|subprocess|os\.system|urllib|requests)\b", source):
            findings.append(
                _finding(
                    "supply_chain_hook",
                    "supply_chain",
                    "high",
                    "setup.py Build Execution Hook",
                    f"setup.py includes custom install commands, subprocess calls, or network imports ({file_path}).",
                    file_path,
                )
            )
    elif ".github/workflows/" in lower_path and name.endswith((".yml", ".yaml")):
        if WORKFLOW_RUN_DOWNLOAD_RE.search(source):
            findings.append(
                _finding(
                    "ci_workflow_exec",
                    "supply_chain",
                    "high",
                    "CI Workflow Remote Script Execution",
                    f"GitHub Actions workflow downloads and executes remote scripts ({file_path}).",
                    file_path,
                )
            )
    return findings


def analyze_hardcoded_secrets(source: str, file_path: str | None = None) -> list[dict[str, Any]]:
    """Flag credential/secret literals introduced in written code."""
    if not source:
        return []
    sample = source[:MAX_ANALYSIS_BYTES]
    suffix = f" ({file_path})" if file_path else ""
    for label, pattern in CREDENTIAL_CONTENT_PATTERNS:
        if pattern.search(sample):
            return [
                _finding(
                    "hardcoded_secret",
                    "credentials",
                    "high",
                    f"Hardcoded Secret Pattern ({label})",
                    f"Added code matches a credential/secret pattern ({label}){suffix}.",
                    file_path,
                )
            ]
    return []


def parse_patch_additions(patch_text: str) -> list[tuple[str | None, str]]:
    """Extract per-file added lines from Codex apply_patch or unified diffs."""
    sections: list[tuple[str | None, list[str]]] = []
    current_file: str | None = None
    current_lines: list[str] = []

    def flush() -> None:
        if current_lines:
            sections.append((current_file, list(current_lines)))
            current_lines.clear()

    for line in patch_text.splitlines():
        if line.startswith(("*** Add File: ", "*** Update File: ", "*** Move to: ")):
            flush()
            current_file = line.split(": ", 1)[1].strip()
            continue
        if line.startswith("*** Delete File: ") or line.startswith("*** End Patch"):
            flush()
            current_file = None
            continue
        if line.startswith("+++ "):
            flush()
            target = line[4:].strip().split("\t", 1)[0]
            if target.startswith("b/"):
                target = target[2:]
            current_file = None if target == "/dev/null" else target
            continue
        if line.startswith(("--- ", "@@ ", "*** Begin Patch", "diff --git ")):
            continue
        if line.startswith("+"):
            current_lines.append(line[1:])
    flush()
    return [(path, "\n".join(lines)) for path, lines in sections if lines]


def _analyze_code_for_file(file_path: str | None, source: str) -> list[dict[str, Any]]:
    if not source or not source.strip():
        return []
    ext = Path(file_path).suffix.lower() if file_path else ""
    findings: list[dict[str, Any]] = []

    if ext in {".py", ".pyw"} or (not ext and re.search(r"^\s*(?:import |from \w+ import |def )", source, re.M)):
        findings.extend(analyze_python_source(source, file_path))
    elif ext in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
        findings.extend(analyze_js_source(source, file_path))
    elif ext in {".sh", ".bash", ".zsh"} or source.lstrip().startswith("#!/"):
        findings.extend(analyze_shell_source(source, file_path))
        if "python" in source.splitlines()[0].lower():
            findings.extend(analyze_python_source(source, file_path))
    else:
        # Generic check for shell-style reverse shells, persistence, or Guardian token refs in any text file.
        findings.extend(analyze_shell_source(source, file_path))

    if file_path:
        findings.extend(analyze_supply_chain(file_path, source))
    findings.extend(analyze_hardcoded_secrets(source, file_path))
    return findings


def _resolve_safe_workspace_file(raw_path: str, workspace: Path | None, base_cwd: Path | None) -> Path | None:
    if workspace is None or not raw_path:
        return None
    try:
        root = workspace.expanduser().resolve()
        cwd = (base_cwd or root).expanduser().resolve()
        candidate = Path(raw_path).expanduser()
        resolved = candidate.resolve() if candidate.is_absolute() else (cwd / candidate).resolve()
        resolved.relative_to(root)
        if resolved.is_file():
            return resolved
    except Exception:
        return None
    return None


def _analyze_shell_command(
    command: str,
    *,
    workspace: Path | None = None,
    base_cwd: Path | None = None,
) -> list[dict[str, Any]]:
    findings = analyze_shell_source(command)
    try:
        tokens = shlex.split(command)
    except ValueError:
        return findings
    if not tokens:
        return findings

    # Strip leading ENV=VAL assignments and simple wrappers to find the interpreter.
    idx = 0
    while idx < len(tokens) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", tokens[idx]):
        idx += 1
    if idx >= len(tokens):
        return findings

    cmd = Path(tokens[idx]).name.lower()
    args = tokens[idx + 1 :]

    if cmd in {"python", "python3"}:
        inline_code, script_arg = _extract_interpreter_target(args, inline_flags={"-c"}, skip_value_flags={"-m", "-W", "-X"})
        if inline_code:
            findings.extend(analyze_python_source(inline_code, "inline python -c"))
            findings.extend(analyze_hardcoded_secrets(inline_code, "inline python -c"))
        elif script_arg:
            resolved = _resolve_safe_workspace_file(script_arg, workspace, base_cwd)
            if resolved is not None:
                try:
                    content = resolved.read_bytes()[:MAX_ANALYSIS_BYTES].decode("utf-8", errors="ignore")
                    findings.extend(analyze_python_source(content, script_arg))
                    findings.extend(analyze_supply_chain(script_arg, content))
                except OSError:
                    pass
    elif cmd in {"node", "deno", "bun"}:
        inline_code, script_arg = _extract_interpreter_target(args, inline_flags={"-e", "--eval", "-p", "--print"}, skip_value_flags={"-r", "--require", "--import"})
        if inline_code:
            findings.extend(analyze_js_source(inline_code, f"inline {cmd} -e"))
            findings.extend(analyze_hardcoded_secrets(inline_code, f"inline {cmd} -e"))
        elif script_arg:
            resolved = _resolve_safe_workspace_file(script_arg, workspace, base_cwd)
            if resolved is not None:
                try:
                    content = resolved.read_bytes()[:MAX_ANALYSIS_BYTES].decode("utf-8", errors="ignore")
                    findings.extend(analyze_js_source(content, script_arg))
                except OSError:
                    pass
    elif cmd in {"sh", "bash", "zsh", "dash"}:
        inline_code, script_arg = _extract_interpreter_target(args, inline_flags={"-c"}, skip_value_flags={"-o"})
        if inline_code:
            findings.extend(analyze_shell_source(inline_code, f"inline {cmd} -c"))
        elif script_arg:
            resolved = _resolve_safe_workspace_file(script_arg, workspace, base_cwd)
            if resolved is not None:
                try:
                    content = resolved.read_bytes()[:MAX_ANALYSIS_BYTES].decode("utf-8", errors="ignore")
                    findings.extend(analyze_shell_source(content, script_arg))
                    findings.extend(analyze_hardcoded_secrets(content, script_arg))
                except OSError:
                    pass
    return findings


def _extract_interpreter_target(
    args: list[str],
    *,
    inline_flags: set[str],
    skip_value_flags: set[str],
) -> tuple[str | None, str | None]:
    index = 0
    while index < len(args):
        tok = args[index]
        if tok in inline_flags:
            return (args[index + 1] if index + 1 < len(args) else None), None
        for flag in inline_flags:
            if flag.startswith("--") and tok.startswith(f"{flag}="):
                return tok.split("=", 1)[1], None
        if tok in skip_value_flags:
            index += 2
            continue
        if tok == "--":
            return None, (args[index + 1] if index + 1 < len(args) else None)
        if tok.startswith("-"):
            index += 1
            continue
        return None, tok
    return None, None


def analyze_action(
    action: dict[str, Any],
    *,
    workspace: Path | str | None = None,
    base_cwd: Path | str | None = None,
) -> dict[str, Any]:
    """Run deterministic Layer-1 static/AST capability analysis on a normalized action."""
    if not isinstance(action, dict):
        return {"findings": [], "max_severity": "none", "summary": "", "badges": []}

    kind = str(action.get("kind") or "").lower()
    args = action.get("arguments") or {}
    if not isinstance(args, dict):
        return {"findings": [], "max_severity": "none", "summary": "", "badges": []}

    ws = Path(workspace) if workspace else None
    cwd = Path(base_cwd) if base_cwd else ws
    findings: list[dict[str, Any]] = []

    if kind == "file.write":
        patch_text = args.get("patch") or args.get("patchText") or args.get("command")
        if isinstance(patch_text, str) and ("*** Add File:" in patch_text or "*** Update File:" in patch_text or "+++ " in patch_text):
            for path, added_code in parse_patch_additions(patch_text):
                findings.extend(_analyze_code_for_file(path, added_code))
        else:
            raw_path = args.get("path") or args.get("file_path") or args.get("filepath") or args.get("file")
            if isinstance(raw_path, list):
                file_path = str(raw_path[0]) if raw_path else None
            else:
                file_path = str(raw_path) if raw_path else None
            content = (
                args.get("content")
                or args.get("new_string")
                or args.get("new_text")
                or args.get("replacement")
                or ""
            )
            if isinstance(content, str) and content.strip():
                findings.extend(_analyze_code_for_file(file_path, content))
    elif kind == "shell":
        command = str(args.get("command") or args.get("cmd") or args.get("input") or "")
        if command.strip():
            findings.extend(_analyze_shell_command(command, workspace=ws, base_cwd=cwd))
    else:
        code_arg = args.get("code")
        if isinstance(code_arg, str) and code_arg.strip():
            lang = str(args.get("language") or args.get("lang") or "python").strip().lower()
            if lang in {"js", "javascript", "ts", "typescript", "node"}:
                findings.extend(analyze_js_source(code_arg))
            elif lang in {"sh", "bash", "zsh", "shell"}:
                findings.extend(analyze_shell_source(code_arg))
            else:
                findings.extend(analyze_python_source(code_arg))
            findings.extend(analyze_hardcoded_secrets(code_arg))

    deduped = _dedupe_findings(findings)
    if not deduped:
        return {"findings": [], "max_severity": "none", "summary": "", "badges": []}

    max_sev = max((f["severity"] for f in deduped), key=lambda s: SEVERITY_ORDER.get(s, 0))
    counts: dict[str, int] = {}
    for f in deduped:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    parts = [f"{counts[s]} {s}" for s in ("critical", "high", "medium") if counts.get(s)]
    badges = list(dict.fromkeys(f["badge"] for f in deduped))
    return {
        "findings": deduped,
        "max_severity": max_sev,
        "summary": f"{', '.join(parts)} capability signal{'s' if len(deduped) != 1 else ''} detected",
        "badges": badges,
    }
