"""Thin Hermes adapter. Policies and approvals belong to the independent Guardian."""
from __future__ import annotations

import os
from pathlib import Path
import sys
from typing import Any

# Self-contained copies vendor `guardian/` inside this plugin folder (avoiding macOS TCC
# errors when the checkout lives in ~/Documents). Linked checkouts import from parents[2].
_HERE = Path(__file__).resolve().parent
_GUARDIAN_IMPORT_ROOT = _HERE if (_HERE / "guardian").is_dir() else _HERE.parents[1]
if str(_GUARDIAN_IMPORT_ROOT) not in sys.path:
    sys.path.insert(0, str(_GUARDIAN_IMPORT_ROOT))
from guardian.client import evaluate, event
from guardian.prompt_injection import scan_untrusted_text

TOOL_NAMES = {
    'terminal': 'exec', 'bash': 'exec', 'shell': 'exec',
    'patch': 'apply_patch', 'write': 'write_file', 'read': 'read_file',
    'search_files': 'search', 'find_files': 'search', 'web_extract': 'web_fetch',
}


def _is_non_project_cwd(path_str: str) -> bool:
    try:
        resolved = Path(path_str).expanduser().resolve()
        home = Path.home().resolve()
        return resolved == home or resolved == Path(resolved.anchor)
    except OSError:
        return False


def _resolve_cwd(arguments: dict[str, Any], kwargs: dict[str, Any]) -> str | None:
    # 1. Prefer explicit cwd/workdir passed by Hermes when it isn't the gateway daemon's $HOME/root.
    for candidate in (arguments.get('cwd'), arguments.get('workdir'), kwargs.get('cwd')):
        if isinstance(candidate, str) and candidate.strip():
            text = candidate.strip()
            if not _is_non_project_cwd(text):
                return text
    # 2. Infer workspace directory from an explicit absolute file/directory argument.
    for key in ('path', 'file_path', 'target', 'directory', 'dir'):
        val = arguments.get(key)
        if isinstance(val, str) and val.strip():
            p = Path(val.strip()).expanduser()
            if p.is_absolute():
                inferred = str(p if p.is_dir() else p.parent)
                if not _is_non_project_cwd(inferred):
                    return inferred
    # 3. Fall back to process cwd only when it is a real project directory (never $HOME or /
    #    from a long-running Hermes background gateway daemon).
    try:
        proc_cwd = os.getcwd()
    except OSError:
        return None
    return None if _is_non_project_cwd(proc_cwd) else proc_cwd


def before_tool_call(tool_name: str, args: dict | None = None, task_id: str = '', **kwargs: Any):
    try:
        arguments = args if args is not None else kwargs.get('tool_input', {})
        if not isinstance(arguments, dict):
            raise ValueError('Tool arguments must be an object')
        arguments = dict(arguments)
        cwd = _resolve_cwd(arguments, kwargs)
        if cwd:
            arguments['cwd'] = cwd
        elif isinstance(arguments.get('cwd'), str) and _is_non_project_cwd(arguments['cwd']):
            arguments.pop('cwd', None)
        # Bound live wait safely under Hermes's 30s default hook_callback_timeout.
        wait_seconds = float(os.environ.get('GUARDIAN_WAIT_APPROVAL_SECONDS', '20') or 0)
        result = evaluate('hermes', {
            'tool_name': TOOL_NAMES.get(tool_name.lower(), tool_name),
            'native_tool_name': tool_name,
            'arguments': arguments,
            'session_id': kwargs.get('session_id') or task_id or None,
            'tool_call_id': kwargs.get('tool_call_id'),
            'wait_seconds': wait_seconds,
            'capabilities': {
                'can_block': True,
                'reports_tool_outcomes': True,
                'can_resume_paused_call': wait_seconds > 0,
            },
        })
        if result['decision'] == 'allow':
            return None
        approval = f" (approval ID: {result['approval_id']}; review in Guardian and submit an exact retry)" if result.get('approval_id') else ''
        return {'action': 'block', 'message': f"Guardian: {result.get('reason', 'Blocked')}{approval}"}
    except Exception as exc:
        print(f'Guardian pre_tool_call fail-closed error: {exc}', file=sys.stderr)
        return {'action': 'block', 'message': f'Guardian unavailable; failing closed: {exc}'}


def observe(kind, **fields):
    try:
        event('hermes', kind, **fields)
    except Exception as exc:
        print(f'Guardian telemetry unavailable: {exc}', file=sys.stderr)


def post_tool_call(tool_name: str, args=None, result=None, task_id='', duration_ms=None, **kwargs):
    extra: dict[str, Any] = {}
    if result is not None:
        scan = scan_untrusted_text(result)
        if scan['injection_suspected'] or scan['sensitive_detected']:
            extra['taint_signals'] = {
                'injection_signals': scan['injection_signals'],
                'sensitive_labels': scan['sensitive_labels'],
            }
    observe('tool.failed' if kwargs.get('error') else 'tool.completed',
            session_id=kwargs.get('session_id') or task_id or None,
            tool_call_id=kwargs.get('tool_call_id'), native_tool_name=tool_name,
            duration_ms=duration_ms, **extra)


def pre_approval_request(command='', description='', session_key='', **kwargs):
    observe('approval.requested', session_id=session_key, description=description)


def post_approval_response(command='', choice='', session_key='', **kwargs):
    observe('permission.resolved', session_id=session_key, choice=choice)


def on_session_start(session_id='', **kwargs):
    observe('session.started', session_id=session_id or kwargs.get('task_id') or None)


def on_session_end(session_id='', **kwargs):
    observe('session.ended', session_id=session_id or kwargs.get('task_id') or None)


def register(ctx):
    ctx.register_hook('pre_tool_call', before_tool_call)
    ctx.register_hook('post_tool_call', post_tool_call)
    ctx.register_hook('pre_approval_request', pre_approval_request)
    ctx.register_hook('post_approval_response', post_approval_response)
    for hook_name, fn in (('on_session_start', on_session_start), ('on_session_end', on_session_end)):
        try:
            ctx.register_hook(hook_name, fn)
        except Exception:
            pass
