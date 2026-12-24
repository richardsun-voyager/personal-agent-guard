"""Warning-backed Protection Presets and Smart Scoped Approvals (Ordinary User Edition).

Design invariant: "Quiet on routine work, loud on real risk, never override hard blocks."
- Presets:
  * everyday: Auto-allows routine code edits and recognized dev/test/lint commands inside
    the granted project, while still stopping for secrets, network calls, high/critical
    static AST findings, and prompt-injection/Lethal Trifecta taint.
  * balanced (default): Standard Guardian posture — approves writes and scripts; allows
    safe local reads and read-only git/search commands.
  * strict: Maximum review — escalates medium static findings, mkdir, and untrusted reads.
- Scoped Grants:
  * once: Single-use exact-argument approval (default).
  * session_command: Allows a specific clean base command signature in this session (30 min).
  * project_edits_15m: Allows routine code edits in this project/session for 15 min.
- High/critical static findings, credential reads, outbound network writes, and tainted
  sessions are NEVER eligible for scoped grants and always break out of auto-allow.
"""

from __future__ import annotations

from pathlib import Path
import re
import shlex
import time
from typing import Any


PROTECTION_PRESETS = ("everyday", "balanced", "strict")
GRANT_SCOPES = ("once", "session_command", "project_edits_15m")
SESSION_COMMAND_TTL_SECONDS = 1800.0
PROJECT_EDITS_TTL_SECONDS = 900.0

PRESET_METADATA: dict[str, dict[str, str]] = {
    "everyday": {
        "label": "Everyday Dev",
        "tagline": "Fewer popups for normal code edits and test runs; still stops for secrets, network, and risky code.",
        "warning": (
            "Routine code edits and safe test/lint commands inside your protected folders run automatically. "
            "Guardian still blocks outside folders, .codex/.git configs, and destructive commands—and still stops "
            "you with warnings for credentials, network calls, suspicious AST code patterns, or prompt injection."
        ),
    },
    "balanced": {
        "label": "Balanced",
        "tagline": "Default safety: auto-allows safe reads/searches; asks before file edits, scripts, and external network.",
        "warning": (
            "Reads and read-only git/search commands inside protected folders run automatically. "
            "All file edits, scripts, and external network calls pause for your review."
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
    if kind == "network" or "credential" in reason or "secret" in reason:
        return True
    if kind == "file.write":
        for path in engine.extract_candidate_paths(action.get("arguments") or {}):
            resolved = engine.resolve_workspace_path(path)
            if resolved is None or engine.credential_path(resolved) or engine.protected_write_path(resolved):
                return True
    return False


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

    # 1. Check active user-approved scoped grants first.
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

    return result, extra_rules, warnings, None
