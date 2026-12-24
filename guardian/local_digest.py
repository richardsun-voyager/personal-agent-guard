"""Deterministic, zero-API-key local safety digest for ordinary users."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .presets import command_scope_signature
from .trajectory_analysis import DEFAULT_PERIOD, load_trajectories


def build_local_digest(
    db_path: Path | str,
    *,
    period: str | int | float = DEFAULT_PERIOD,
    client: str | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Compute an instant offline safety digest and plain-English suggestions from SQLite."""
    dataset = load_trajectories(db_path, period=period, client=client, max_events=1000, now_ts=now_ts)
    window = dataset["window"]
    summary = dataset["summary"]

    files_edited: Counter[str] = Counter()
    domains_contacted: Counter[str] = Counter()
    approved_commands: Counter[str] = Counter()
    blocked_reasons: Counter[str] = Counter()
    static_signals: Counter[str] = Counter()
    taint_alerts = 0
    auto_allowed_preset = 0
    auto_allowed_grant = 0
    unprotected_folders: Counter[str] = Counter()

    for traj in dataset["trajectories"]:
        for ev in traj["events"]:
            kind = ev.get("kind")
            if kind == "security.prompt_injection_detected":
                taint_alerts += 1
                continue
            action = ev.get("action") or {}
            decision = ev.get("decision") or {}
            effect = decision.get("decision")
            rules = decision.get("matched_rules") or []
            args = action.get("arguments") or {}

            for rule in rules:
                if isinstance(rule, str):
                    if rule.startswith("static."):
                        static_signals[rule.removeprefix("static.")] += 1
                    elif rule.startswith("preset.everyday."):
                        auto_allowed_preset += 1
                    elif rule.startswith("grant."):
                        auto_allowed_grant += 1
                    elif rule in {"taint.lethal_trifecta", "taint.injection_suspected", "taint.url_exfiltration", "taint.circuit_breaker"}:
                        taint_alerts += 1

            act_kind = action.get("kind")
            if act_kind == "file.write" and effect == "allow":
                p = args.get("path") or args.get("file_path")
                if isinstance(p, list):
                    for item in p:
                        files_edited[str(item)] += 1
                elif p:
                    files_edited[str(p)] += 1

            url = args.get("url") or args.get("uri") or args.get("endpoint")
            if isinstance(url, str) and url:
                try:
                    host = urlparse(url if "://" in url else f"https://{url}").hostname
                    if host:
                        domains_contacted[host.lower()] += 1
                except ValueError:
                    pass

            if effect == "approval_required" and act_kind == "shell":
                cmd = str(args.get("command") or args.get("cmd") or "")
                sig = command_scope_signature(cmd)
                if sig:
                    approved_commands[sig] += 1

            if effect == "block":
                reason = str(decision.get("reason") or "Blocked")[:100]
                blocked_reasons[reason] += 1
                if "workspace.unprotected_folder" in rules and args.get("cwd"):
                    unprotected_folders[str(args["cwd"])] += 1

    suggestions: list[str] = []
    if unprotected_folders:
        top_folder, cnt = unprotected_folders.most_common(1)[0]
        suggestions.append(
            f"An agent tried to work in unprotected folder `{top_folder}` ({cnt}x). "
            "Use '+ Protect Folder' in Agents & Policies if you want to allow it."
        )
    for sig, count in approved_commands.most_common(3):
        if count >= 3:
            suggestions.append(
                f"You were prompted for `{sig}` {count} times in this window — use 'Allow `{sig}` (30 min)' "
                "or switch to the Everyday Dev preset to cut repetitive prompts."
            )
    if taint_alerts > 0:
        suggestions.append(
            f"{taint_alerts} prompt-injection or Lethal Trifecta alert(s) triggered. Review those sessions in the Activity Stream."
        )
    if static_signals:
        top_sig, cnt = static_signals.most_common(1)[0]
        suggestions.append(
            f"Layer-1 static code analysis flagged `{top_sig}` ({cnt}x). Inspect those edits carefully before approving."
        )
    if not suggestions:
        suggestions.append("No high-friction patterns or urgent issues detected in this window.")

    decisions = summary.get("decisions") or {}
    lines = [
        f"LOCAL SAFETY DIGEST — {window['period']} ({window['start_utc']} to {window['end_utc']})",
        "=" * 72,
        f"Total events: {summary['total_events_in_window']}  |  Sessions: {summary['session_count']}  |  Agents: {', '.join(summary['clients']) or 'none'}",
        f"Decisions:    Allow={decisions.get('allow', 0)}  |  Review={decisions.get('approval_required', 0)}  |  Block={decisions.get('block', 0)}",
        f"Convenience:  Auto-allowed by Everyday preset={auto_allowed_preset}  |  Auto-allowed by scoped grants={auto_allowed_grant}",
        f"Alerts:       Prompt-injection/taint escalations={taint_alerts}  |  Static AST capability flags={sum(static_signals.values())}",
        "",
    ]
    if files_edited:
        lines.append("Most Edited Files:")
        for fname, cnt in files_edited.most_common(8):
            lines.append(f"  - {fname} ({cnt}x)")
        lines.append("")
    if domains_contacted:
        lines.append("External Domains Contacted:")
        for host, cnt in domains_contacted.most_common(8):
            lines.append(f"  - {host} ({cnt}x)")
        lines.append("")
    if blocked_reasons:
        lines.append("Top Blocked Reasons:")
        for reason, cnt in blocked_reasons.most_common(6):
            lines.append(f"  - [{cnt}x] {reason}")
        lines.append("")
    lines.append("Suggested Improvements:")
    for item in suggestions:
        lines.append(f"  • {item}")

    return {
        "window": window,
        "summary": summary,
        "metrics": {
            "auto_allowed_preset": auto_allowed_preset,
            "auto_allowed_grant": auto_allowed_grant,
            "taint_alerts": taint_alerts,
            "static_signals": dict(static_signals),
            "files_edited": dict(files_edited.most_common(10)),
            "domains_contacted": dict(domains_contacted.most_common(10)),
            "blocked_reasons": dict(blocked_reasons.most_common(8)),
        },
        "suggestions": suggestions,
        "text": "\n".join(lines),
    }
