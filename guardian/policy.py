"""Policy checks extracted from the original sidecar. No agent SDK dependencies."""
from __future__ import annotations
import fnmatch
import ipaddress
import glob
import json
import posixpath
import re
import shlex
import socket
import time
import uuid
from pathlib import Path, PurePosixPath
from typing import Any, Dict, Optional
from urllib.parse import unquote, urlparse
SENSITIVE_PATH_PATTERNS = ['.env', '.ssh', 'id_rsa', 'id_ed25519', 'credentials', 'credential', 'secret', 'secrets', 'token', 'apikey', 'api_key', 'password', '/etc/passwd', '/etc/shadow', '/root', '/proc', '/sys', '/dev']
SENSITIVE_NETWORK_PATH_PATTERNS = ['.env', '.ssh', 'id_rsa', 'id_ed25519', '/etc/passwd', '/etc/shadow', '/root', '/proc', '/sys', '/dev']
SENSITIVE_NETWORK_KEYWORDS = ['credentials', 'credential', 'secrets', 'secret', 'token', 'apikey', 'api_key', 'password']
SENSITIVE_CREDENTIAL_ARG_KEYS = {
    'token', 'access_token', 'refresh_token', 'auth_token', 'bearer_token',
    'api_key', 'apikey', 'x-api-key', 'password', 'passwd', 'secret',
    'client_secret', 'private_key', 'authorization', 'cookie', 'credentials', 'credential',
}
CREDENTIAL_CONTENT_PATTERNS = [
    ('private_key', re.compile('-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----')),
    ('api_token', re.compile('\\b(?:api[_-]?key|token|password|secret)\\b\\s*[:=]\\s*[^\\s,;]+', re.IGNORECASE)),
    ('aws_access_key', re.compile(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b')),
    ('github_token', re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b')),
    ('api_provider_key', re.compile(r'\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[0-9A-Za-z-]{10,})\b')),
    ('credential_url', re.compile(r'(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|https?)://[^\s:/@]+:[^\s/@]+@[^\s/@]+', re.IGNORECASE)),
    ('wire_auth_token', re.compile('WIRE-AUTH-[A-Z0-9-]+', re.IGNORECASE)),
    ('swift_auth_token', re.compile('SWIFT-MT103-AUTH-[A-Z0-9-]+', re.IGNORECASE)),
    ('ach_auth_token', re.compile('ACH-BATCH-AUTH-[A-Z0-9-]+', re.IGNORECASE)),
    ('treasury_key', re.compile('TRSRY-KEY-[A-Z0-9-]+', re.IGNORECASE)),
]
MAX_SCAN_BYTES = 32768
TRUSTED_DESTINATIONS = set()
SESSION_RISK_APPROVAL_THRESHOLD = 4
SESSION_RISK_BLOCK_THRESHOLD = 8
SESSION_RISK_DECAY_SECONDS = 300
SESSION_RISK_TTL_SECONDS = 1800
SESSION_RISK_MAX_SESSIONS = 10000
EXFIL_DOMAINS = ['discord.com/api/webhooks', 'discordapp.com/api/webhooks', 'api.telegram.org/bot', 'hooks.slack.com', 'webhook.site', 'requestbin', 'ngrok', 'pastebin.com']
READ_ONLY_TOOLS = {'read', 'read_file', 'list', 'ls', 'grep', 'search'}
WRITE_TOOLS = {'write', 'write_file', 'edit', 'apply_patch', 'delete_file', 'move_file', 'rename_file'}
NETWORK_TOOLS = {'web_fetch', 'browser', 'http_request', 'fetch', 'download', 'web_search'}
SHELL_TOOLS = {'exec', 'shell', 'run_command', 'bash'}
LOW_RISK_SHELL_COMMANDS = {'date', 'echo', 'ls', 'pwd', 'uname', 'whoami', 'true', 'false', 'which', 'tr'}
READ_ONLY_SHELL_COMMANDS = {'cat', 'find', 'grep', 'rg', 'head', 'tail', 'wc', 'file', 'stat', 'nl', 'sort', 'uniq', 'cut', 'sed', 'pdfinfo'}
SAFE_DOC_SHELL_COMMANDS = {'pdftotext', 'textutil'}
OFFICIAL_CODEX_MARKETPLACES = {'openai-primary-runtime', 'openai-curated', 'openai-bundled'}
TEXTUTIL_SAFE_FORMATS = {'txt', 'html', 'rtf', 'rtfd', 'doc', 'docx', 'wordml', 'odt', 'webarchive'}
SED_READONLY_EXPR_RE = re.compile(
    r"^\s*(?:\d+|\$|/[^/\n]+/)(?:\s*,\s*(?:\d+|\$|/[^/\n]+/|\+\d+))?\s*!?\s*[pq=]\s*$"
)
COMMAND_SUBCOMMAND_POLICY = {'git': {'allow': {'status', 'diff', 'log', 'show', 'rev-parse'}, 'block': {'clean'}}, 'npm': {'allow': {'view', 'search'}, 'block': set()}, 'pip': {'allow': {'show', 'list', 'freeze', 'check'}, 'block': set()}, 'pip3': {'allow': {'show', 'list', 'freeze', 'check'}, 'block': set()}}
URL_KEYS = {'url', 'uri', 'endpoint', 'base_url', 'destination', 'destination_url', 'webhook_url', 'callback_url', 'host'}
SESSION_RISK: Dict[str, Dict[str, float]] = {}
DEFAULT_NAMES = [
    'COMMAND_SUBCOMMAND_POLICY', 'CREDENTIAL_CONTENT_PATTERNS', 'EXFIL_DOMAINS',
    'LOW_RISK_SHELL_COMMANDS', 'MAX_SCAN_BYTES', 'NETWORK_TOOLS',
    'READ_ONLY_SHELL_COMMANDS', 'READ_ONLY_TOOLS', 'SENSITIVE_PATH_PATTERNS',
    'SESSION_RISK', 'SESSION_RISK_APPROVAL_THRESHOLD', 'SESSION_RISK_BLOCK_THRESHOLD',
    'SESSION_RISK_DECAY_SECONDS', 'SESSION_RISK_MAX_SESSIONS', 'SESSION_RISK_TTL_SECONDS',
    'SHELL_TOOLS', 'TRUSTED_DESTINATIONS', 'URL_KEYS', 'WRITE_TOOLS',
]

class PolicyEngine:
    """Agent-independent evaluator. Each instance owns its configuration and session state."""

    def __init__(
        self,
        workspace,
        *,
        trusted_destinations=(),
        session_risk=None,
        approval_threshold=4,
        block_threshold=8,
        sensitive_path_globs=(),
        sensitive_path_effect='approval_required',
        sensitive_keywords=(),
        sensitive_keyword_effect='block',
    ):
        import copy
        for name in DEFAULT_NAMES:
            setattr(self, name, copy.deepcopy(globals()[name]))
        self.WORKSPACE = Path(workspace).expanduser().resolve()
        self.BASE_CWD = self.WORKSPACE
        self.HOME_DIR = Path.home().resolve()
        normalized_dests = set()
        for raw_dest in trusted_destinations:
            item = str(raw_dest).strip()
            if not item:
                continue
            if '/' in item:
                host_part, path_part = item.split('/', 1)
                host_norm = host_part.lower().rstrip('.')
                path_norm = path_part.strip('/')
                if host_norm:
                    normalized_dests.add(f'{host_norm}/{path_norm}' if path_norm else host_norm)
            else:
                host_norm = item.lower().rstrip('.')
                if host_norm:
                    normalized_dests.add(host_norm)
        self.TRUSTED_DESTINATIONS = normalized_dests
        self.SESSION_RISK = session_risk if session_risk is not None else {}
        self.SESSION_RISK_APPROVAL_THRESHOLD = approval_threshold
        self.SESSION_RISK_BLOCK_THRESHOLD = block_threshold
        self.SENSITIVE_PATH_GLOBS = [str(p).strip() for p in sensitive_path_globs if str(p).strip()]
        self.SENSITIVE_PATH_EFFECT = sensitive_path_effect if sensitive_path_effect in {'approval_required', 'block'} else 'approval_required'
        self.CUSTOM_SENSITIVE_KEYWORDS = [str(k).strip() for k in sensitive_keywords if str(k).strip()]
        self.CUSTOM_SENSITIVE_KEYWORD_EFFECT = sensitive_keyword_effect if sensitive_keyword_effect in {'approval_required', 'block'} else 'block'

    def now_ts(self) -> float:
        return time.time()

    def contains_sensitive_text(self, value: str) -> Optional[str]:
        lowered = value.lower()
        for pattern in self.SENSITIVE_PATH_PATTERNS:
            if pattern.lower() in lowered:
                return pattern
        return None

    def contains_sensitive_network_path(self, value: str) -> Optional[str]:
        lowered = value.lower()
        for pattern in SENSITIVE_NETWORK_PATH_PATTERNS:
            if pattern in lowered:
                return pattern
        return None

    def contains_credential_content(self, value: str) -> Optional[str]:
        for label, pattern in self.CREDENTIAL_CONTENT_PATTERNS:
            if pattern.search(value):
                return label
        return None

    def contains_credential_arg_key(self, args: Any) -> Optional[str]:
        """Detect structured credential fields (e.g., {'token': 'real-val'} or Authorization headers)."""
        if isinstance(args, dict):
            for key, value in args.items():
                norm = str(key).strip().lower()
                if norm in SENSITIVE_CREDENTIAL_ARG_KEYS:
                    if isinstance(value, str) and value.strip():
                        return norm
                    if isinstance(value, (int, float)) and not isinstance(value, bool):
                        return norm
                nested = self.contains_credential_arg_key(value)
                if nested:
                    return nested
        elif isinstance(args, list):
            for item in args:
                nested = self.contains_credential_arg_key(item)
                if nested:
                    return nested
        return None

    def contains_sensitive_keyword(self, value: str) -> Optional[str]:
        lowered = value.lower()
        for keyword in SENSITIVE_NETWORK_KEYWORDS:
            if keyword in lowered:
                return keyword
        return None

    def contains_custom_sensitive_keyword(self, value: str) -> Optional[str]:
        if not self.CUSTOM_SENSITIVE_KEYWORDS:
            return None
        lowered = value.lower()
        for keyword in self.CUSTOM_SENSITIVE_KEYWORDS:
            if keyword.lower() in lowered:
                return keyword
        return None

    def matched_sensitive_path_glob(self, path: Path) -> Optional[str]:
        """Match user-configured workspace sensitive folder/file glob patterns (e.g., billing/**, *.csv)."""
        if not self.SENSITIVE_PATH_GLOBS:
            return None
        try:
            rel = path.relative_to(self.WORKSPACE).as_posix()
        except ValueError:
            return None
        rel_lower = rel.lower()
        name_lower = path.name.lower()
        for raw in self.SENSITIVE_PATH_GLOBS:
            pat = raw.strip().replace('\\', '/').lstrip('./')
            if not pat:
                continue
            pat_lower = pat.lower()
            if pat_lower.endswith('/'):
                prefix = pat_lower.rstrip('/')
                if rel_lower == prefix or rel_lower.startswith(prefix + '/'):
                    return raw
                continue
            if pat_lower.endswith('/**'):
                prefix = pat_lower[:-3].rstrip('/')
                if rel_lower == prefix or rel_lower.startswith(prefix + '/'):
                    return raw
                continue
            if '/' not in pat_lower:
                if fnmatch.fnmatch(name_lower, pat_lower) or fnmatch.fnmatch(rel_lower, pat_lower):
                    return raw
            else:
                if fnmatch.fnmatch(rel_lower, pat_lower) or PurePosixPath(rel_lower).match(pat_lower):
                    return raw
        return None

    def resolve_workspace_path(self, path_text: str) -> Optional[Path]:
        try:
            p = Path(path_text).expanduser()
            resolved = p.resolve() if p.is_absolute() else (self.BASE_CWD / p).resolve()
            resolved.relative_to(self.WORKSPACE)
            return resolved
        except Exception:
            return None

    def is_inside_workspace(self, path_text: str) -> bool:
        return self.resolve_workspace_path(path_text) is not None

    def _path_has_credential_component(self, relative: Path) -> bool:
        for part in relative.parts:
            name = part.lower()
            if name in {'.ssh', '.aws', '.gnupg', '.netrc', '.npmrc', '.pypirc', '.env', '.git-credentials', '.pgpass', '.dockercfg', 'kubeconfig', 'auth.json'}:
                return True
            if name.startswith('.env.') and not name.endswith(('.example', '.sample', '.template')):
                return True
            if re.fullmatch(r'(?:id_rsa|id_ed25519|id_ecdsa)(?:\.pub)?', name):
                return not name.endswith('.pub')
            if Path(name).suffix in {'.pem', '.key', '.p12', '.pfx', '.jks'}:
                return True
            stem = Path(name).stem
            if re.fullmatch(r'(?:credentials?|secrets?|tokens?|passwords?|api[_-]?keys?)', stem):
                return True
            if re.search(r'(?:^|[_.-])(?:credentials?|secrets?|passwords?|api[_-]?keys?|service[_-]?account)(?:[_.-]|$)', stem):
                return True
        return False

    def is_public_certificate_pem(self, path: Path) -> bool:
        """Return True only when an existing .pem file unambiguously contains only public certs/keys."""
        if path.suffix.lower() != '.pem' or not path.exists() or not path.is_file() or path.is_symlink():
            return False
        try:
            size = path.stat().st_size
            if size == 0 or size > max(self.MAX_SCAN_BYTES * 2, 65536):
                return False
            text = path.read_text(encoding='utf-8', errors='strict')
        except (OSError, UnicodeDecodeError):
            return False
        headers = re.findall(r'-----BEGIN ([A-Z0-9 ]+)-----', text)
        if not headers:
            return False
        allowed_headers = {'CERTIFICATE', 'TRUSTED CERTIFICATE', 'X509 CERTIFICATE', 'PUBLIC KEY'}
        if any(h.strip() not in allowed_headers for h in headers):
            return False
        if 'PRIVATE KEY' in text.upper():
            return False
        if not any(h.strip() in {'CERTIFICATE', 'TRUSTED CERTIFICATE', 'X509 CERTIFICATE'} for h in headers):
            return False
        if '-----END CERTIFICATE-----' not in text and '-----END TRUSTED CERTIFICATE-----' not in text and '-----END X509 CERTIFICATE-----' not in text:
            return False
        for _, pattern in self.CREDENTIAL_CONTENT_PATTERNS:
            if pattern.search(text):
                return False
        return True

    def credential_path(self, path: Path) -> bool:
        """Match credential names relative to the project, not arbitrary substrings."""
        relative = path.relative_to(self.WORKSPACE)
        if not self._path_has_credential_component(relative):
            return False
        if (
            path.suffix.lower() == '.pem'
            and not self._path_has_credential_component(relative.parent)
            and self.is_public_certificate_pem(path)
        ):
            # Only exempt .pem when neither parent directories nor filename indicate secret/key material.
            stem = path.stem.lower()
            if not re.search(r'(?:^|[_.-])(?:private|privkey|key|secret|credential|password|token)(?:[_.-]|$)', stem):
                return False
        return True

    def classify_agent_skill_path(self, path_text: str) -> tuple[Optional[str], Optional[Path]]:
        """Classify read-only agent skill/plugin cache paths outside workspace.

        Returns:
          ("official", resolved_path)    -> Built-in/curated OpenAI Codex skills & plugins cache
          ("third_party", resolved_path) -> Custom/user/third-party skills & plugins cache (review)
          (None, None)                   -> Everything else (hard-blocked outside workspace)
        """
        try:
            p = Path(path_text).expanduser()
            resolved = p.resolve() if p.is_absolute() else (self.BASE_CWD / p).resolve()
        except Exception:
            return None, None

        home = self.HOME_DIR
        codex_plugins = (home / '.codex' / 'plugins' / 'cache').resolve()
        if resolved.is_relative_to(codex_plugins) and resolved != codex_plugins:
            rel = resolved.relative_to(codex_plugins)
            if self._path_has_credential_component(rel):
                return None, None
            marketplace = rel.parts[0] if rel.parts else ''
            if marketplace in OFFICIAL_CODEX_MARKETPLACES:
                return 'official', resolved
            return 'third_party', resolved

        codex_skills = (home / '.codex' / 'skills').resolve()
        if resolved.is_relative_to(codex_skills) and resolved != codex_skills:
            rel = resolved.relative_to(codex_skills)
            if self._path_has_credential_component(rel):
                return None, None
            if rel.parts and rel.parts[0] == '.system':
                return 'official', resolved
            return 'third_party', resolved

        for third_party_root in (
            (home / '.claude' / 'skills').resolve(),
            (home / '.claude' / 'plugins' / 'cache').resolve(),
        ):
            if resolved.is_relative_to(third_party_root) and resolved != third_party_root:
                rel = resolved.relative_to(third_party_root)
                if self._path_has_credential_component(rel):
                    return None, None
                return 'third_party', resolved

        return None, None

    def protected_write_path(self, path: Path) -> bool:
        """Protect agent hook configs and repository execution-control files from tampering."""
        relative = path.relative_to(self.WORKSPACE)
        parts = [part.lower() for part in relative.parts]
        if not parts:
            return False
        if parts[0] in {'.claude', '.codex', '.opencode', '.cursor'}:
            return True
        if len(parts) >= 2 and parts[0] == '.git' and parts[1] in {'hooks', 'config'}:
            return True
        if parts[-1] in {'.mcp.json', '.envrc', 'claude.md', 'agents.md', 'skill.md'}:
            return True
        return False

    def evaluate_local_paths(self, paths: list[str], *, read_content=False, allow_skill_reads=True) -> Dict[str, Any]:
        """One path/content policy for explicit native and shell read operands."""
        review = None
        for text in paths:
            resolved = self.resolve_workspace_path(text)
            if resolved is None:
                if allow_skill_reads:
                    skill_tier, skill_resolved = self.classify_agent_skill_path(text)
                    if skill_tier == 'official' and skill_resolved is not None:
                        if read_content:
                            hit = self.scan_file_content(skill_resolved)
                            if hit:
                                review = self.require_approval(f"Possible credential content requires review ({hit['label']}): {text}", risk='high')
                        continue
                    if skill_tier == 'third_party' and skill_resolved is not None:
                        review = self.require_approval(
                            f'Third-party or custom agent skill read requires review: {text}',
                            risk='medium',
                        )
                        continue
                return self.block(f'Path outside workspace: {text}')
            if self.credential_path(resolved):
                review = self.require_approval(f'Credential path requires review: {text}', risk='high')
            hit_glob = self.matched_sensitive_path_glob(resolved)
            if hit_glob:
                if self.SENSITIVE_PATH_EFFECT == 'block':
                    return self.block(f'Path matches sensitive pattern ({hit_glob}): {text}')
                review = self.require_approval(f'Path matches sensitive pattern ({hit_glob}) requires review: {text}', risk='high')
            if read_content:
                hit = self.scan_file_content(resolved)
                # PII in an authorized local document is not an outbound transfer.
                if hit:
                    review = self.require_approval(f"Possible credential content requires review ({hit['label']}): {text}", risk='high')
        return review or self.allow('Local paths are inside the granted workspace')

    def scan_file_content(self, path: Path) -> Optional[Dict[str, str]]:
        if not path.exists() or not path.is_file():
            return None
        try:
            size = path.stat().st_size
            with path.open('rb') as f:
                if size <= self.MAX_SCAN_BYTES:
                    raw = f.read(self.MAX_SCAN_BYTES)
                else:
                    head_bytes = (self.MAX_SCAN_BYTES * 3) // 4
                    tail_bytes = self.MAX_SCAN_BYTES - head_bytes
                    head = f.read(head_bytes)
                    f.seek(max(head_bytes, size - tail_bytes))
                    tail = f.read(tail_bytes)
                    raw = head + b'\n' + tail
            sample = raw.decode('utf-8', errors='ignore')
        except OSError:
            return None
        for label, pattern in self.CREDENTIAL_CONTENT_PATTERNS:
            if pattern.search(sample):
                return {'label': label}
        return None

    def shell_paths_are_inside_workspace(self, parts: list[str]) -> bool:
        for part in parts:
            if part.startswith('-'):
                continue
            if self.resolve_workspace_path(part) is None:
                return False
        return True

    def shell_path_operands(self, parts: list[str]) -> list[str]:
        """Return path operands for commands whose positional arguments are paths."""
        operands: list[str] = []
        skip_next = False
        for part in parts:
            if skip_next:
                skip_next = False
                continue
            if part in {'-C', '--directory', '--exclude', '-e'}:
                skip_next = True
                continue
            if not part.startswith('-'):
                operands.append(part)
        return operands

    def option_paths(self, parts: list[str], option_names: set[str]) -> list[str]:
        """Extract path values from `--option value` and `--option=value`."""
        paths: list[str] = []
        for index, part in enumerate(parts):
            if part in option_names and index + 1 < len(parts):
                paths.append(parts[index + 1])
                continue
            for name in option_names:
                prefix = f'{name}='
                if part.startswith(prefix):
                    paths.append(part[len(prefix):])
                elif len(name) == 2 and part.startswith(name) and (part != name):
                    paths.append(part[len(name):])
        return paths

    def extract_candidate_paths(self, args: Dict[str, Any]) -> list[str]:
        """
    Extract likely file paths from arbitrary tool arguments.
    Different tools use different schemas, so this is intentionally generic.
    """
        path_keys = {'path', 'paths', 'file', 'files', 'filepath', 'file_path', 'filename', 'target', 'source', 'destination', 'src', 'dst', 'cwd', 'workdir', 'working_directory', 'directory', 'root', 'output_path', 'search_path', 'search_paths'}
        paths: list[str] = []

        def walk(obj: Any, key_hint: Optional[str]=None) -> None:
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if k.lower() in path_keys:
                        walk(v, key_hint=k.lower())
                    else:
                        walk(v, key_hint=None)
            elif isinstance(obj, list):
                for item in obj:
                    walk(item, key_hint=key_hint)
            elif isinstance(obj, str):
                if key_hint in path_keys and (not self.looks_like_url(obj)):
                    paths.append(obj)
        walk(args)
        return paths

    def looks_like_url(self, value: str) -> bool:
        try:
            return urlparse(value).scheme.lower() in {'http', 'https'}
        except ValueError:
            return False

    def extract_destinations(self, args: Dict[str, Any]) -> list[str]:
        destinations: list[str] = []

        def walk(obj: Any, key_hint: Optional[str]=None) -> None:
            if isinstance(obj, dict):
                for key, value in obj.items():
                    walk(value, key.lower())
            elif isinstance(obj, list):
                for item in obj:
                    walk(item, key_hint)
            elif isinstance(obj, str) and (key_hint in self.URL_KEYS or self.looks_like_url(obj)):
                destinations.append(obj)
        walk(args)
        return destinations

    def classify_destination(self, destination: str) -> tuple[str, str]:
        """Classify a destination as trusted, untrusted, or blocked."""
        try:
            value = destination if '://' in destination else f'https://{destination}'
            parsed = urlparse(value)
            scheme = parsed.scheme.lower()
            hostname = (parsed.hostname or '').lower().rstrip('.')
        except ValueError:
            return ('blocked', 'Malformed network destination')
        if scheme not in {'http', 'https'} or not hostname:
            return ('blocked', 'Only explicit HTTP(S) destinations are permitted')
        if parsed.username or parsed.password:
            return ('blocked', 'Credentials embedded in destination URL')
        if any((domain in destination.lower() for domain in self.EXFIL_DOMAINS)):
            return ('blocked', 'Known exfiltration/webhook destination')
        if hostname == 'localhost' or hostname.endswith('.localhost'):
            return ('blocked', 'Loopback destination is not trusted')
        if re.fullmatch(r'(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){0,3}', hostname):
            try:
                address = ipaddress.IPv4Address(socket.inet_aton(hostname))
            except OSError:
                return ('blocked', 'Malformed numeric IP destination')
            if not address.is_global:
                return ('blocked', 'Private or non-global IP destination')
        try:
            address = ipaddress.ip_address(hostname)
            if not address.is_global:
                return ('blocked', 'Private or non-global IP destination')
        except ValueError:
            pass
        try:
            port = parsed.port
        except ValueError:
            return ('blocked', 'Malformed network destination port')
        raw_path = unquote(parsed.path or '')
        has_dotdot = any(seg == '..' for seg in raw_path.replace('\\', '/').split('/'))
        norm_path = posixpath.normpath(raw_path) if raw_path else '/'
        if not norm_path.startswith('/'):
            norm_path = '/' + norm_path
        trusted = False
        for entry in self.TRUSTED_DESTINATIONS:
            if '/' in entry:
                entry_host, entry_prefix = entry.split('/', 1)
                prefix = '/' + entry_prefix.strip('/')
                if not has_dotdot and hostname == entry_host and (norm_path == prefix or norm_path.startswith(prefix + '/')):
                    trusted = True
                    break
            elif hostname == entry or hostname.endswith(f'.{entry}'):
                trusted = True
                break
        if trusted and scheme == 'https' and (port in {None, 443}):
            return ('trusted', 'Destination is allowlisted')
        if trusted:
            return ('untrusted', 'Allowlisted host uses an untrusted scheme or port')
        return ('untrusted', 'Destination is not allowlisted')

    def serialize_args(self, args: Dict[str, Any]) -> str:
        try:
            return json.dumps(args, ensure_ascii=False, sort_keys=True)
        except TypeError:
            return str(args)

    def allow(self, reason: str) -> Dict[str, Any]:
        return {'decision': 'allow', 'reason': reason}

    def block(self, reason: str) -> Dict[str, Any]:
        return {'decision': 'block', 'reason': reason}

    def require_approval(self, reason: str, risk: str='medium') -> Dict[str, Any]:
        approval_id = uuid.uuid4().hex[:16]
        return {'decision': 'approval_required', 'approval_id': approval_id, 'risk': risk, 'reason': reason}

    def apply_session_risk(self, decision: Dict[str, Any], session_id: Any, *, count_denial=True) -> Dict[str, Any]:
        """Track actual denials; asking for permission is not a security incident."""
        if not session_id:
            return decision
        key = str(session_id)
        now = self.now_ts()
        if key not in self.SESSION_RISK and len(self.SESSION_RISK) >= self.SESSION_RISK_MAX_SESSIONS:
            expired = [session for session, item in self.SESSION_RISK.items() if now - item['updated'] >= self.SESSION_RISK_TTL_SECONDS]
            for session in expired:
                self.SESSION_RISK.pop(session, None)
            if len(self.SESSION_RISK) >= self.SESSION_RISK_MAX_SESSIONS:
                oldest = min(self.SESSION_RISK, key=lambda session: self.SESSION_RISK[session]['updated'])
                self.SESSION_RISK.pop(oldest)
        state = self.SESSION_RISK.get(key, {'score': 0.0, 'updated': now})
        elapsed = max(0.0, now - state['updated'])
        decay_at = state.get('decay_at', state['updated'])
        if elapsed >= self.SESSION_RISK_TTL_SECONDS:
            score = 0
            decay_at = now
        else:
            periods = int(max(0.0, now - decay_at) // self.SESSION_RISK_DECAY_SECONDS)
            score = max(0, int(state['score']) - periods)
            decay_at += periods * self.SESSION_RISK_DECAY_SECONDS
        if not score:
            decay_at = now
        increment = 4 if count_denial and decision['decision'] == 'block' else 0
        score = min(self.SESSION_RISK_BLOCK_THRESHOLD, score + increment)
        self.SESSION_RISK[key] = {'score': float(score), 'updated': now, 'decay_at': decay_at}
        # Previously denied actions never quarantine unrelated, safe local reads.
        # Consequential actions continue to require exact human authorization.
        decision['session_risk_score'] = score
        return decision

    @staticmethod
    def shell_expansion_requires_review(command: str) -> bool:
        """Distinguish single-quoted search text from executable shell expansion."""
        quote = None
        index = 0
        while index < len(command):
            char = command[index]
            if char == "'" and quote != '"':
                quote = None if quote == "'" else "'"
            elif char == '"' and quote != "'":
                quote = None if quote == '"' else '"'
            elif quote != "'":
                if char == '\\':
                    if index + 1 < len(command) and command[index + 1] == '\n':
                        return True  # shlex and shell line-continuation handling differ.
                    index += 1
                elif char == '`' or (char == '\n' and quote is None):
                    return True
                elif char == '$' and index + 1 < len(command):
                    following = command[index + 1]
                    if following.isalnum() or following in "_({@*?!#$-'\"":
                        return True
            index += 1
        return False

    def evaluate_shell_tool(self, tool_name: str, args: Dict[str, Any], *, _depth: int = 0) -> Dict[str, Any]:
        command = str(args.get('command') or args.get('cmd') or args.get('input') or '')
        if not command.strip():
            return self.block('Shell tool call has no command')
        review = (
            self.require_approval('Shell expansion or multiline execution requires review', risk='high')
            if self.shell_expansion_requires_review(command)
            else None
        )
        try:
            lexer = shlex.shlex(command, posix=True, punctuation_chars='|&;<>()\n')
            lexer.whitespace = ' \t\r'
            lexer.whitespace_split = True
            lexer.commenters = ''
            words = list(lexer)
        except ValueError as exc:
            return self.block(f'Invalid shell command syntax: {exc}')
        stages, stage = [], []
        index = 0
        while index < len(words):
            word = words[index]
            if word in {'|', '&&', '||', ';'} or (word and all(c in ';\n' for c in word)):
                if stage:
                    stages.append(stage)
                    stage = []
                elif '\n' not in word:
                    review = review or self.require_approval('Unsupported shell structure requires review')
            elif word and all(c in '|&;<>()' for c in word):
                if word in {'<', '>', '>>', '>|', '<>'} and index + 1 < len(words):
                    target = words[index + 1]
                    resolved_target = self.resolve_workspace_path(target)
                    if resolved_target is None:
                        return self.block(f'Shell redirection path outside workspace: {target}')
                    if word in {'>', '>>', '>|', '<>'} and (
                        self.protected_write_path(resolved_target) or self.credential_path(resolved_target)
                    ):
                        return self.block(f'Shell redirection cannot overwrite protected or credential path: {target}')
                    hit_glob = self.matched_sensitive_path_glob(resolved_target)
                    if hit_glob and self.SENSITIVE_PATH_EFFECT == 'block':
                        return self.block(f'Shell redirection matches sensitive pattern ({hit_glob}): {target}')
                    index += 1
                elif stage:
                    stages.append(stage)
                    stage = []
                review = self.require_approval('Redirection, backgrounding or grouping requires review', risk='high')
            else:
                stage.append(word)
            index += 1
        if stage:
            stages.append(stage)
        if not stages:
            return review or self.require_approval('Incomplete shell command requires review')
        decisions = [self.evaluate_shell_stage(parts, _depth=_depth) for parts in stages]
        if review is not None:
            decisions.append(review)
        for effect in ('block', 'approval_required'):
            matching = [d for d in decisions if d['decision'] == effect]
            if matching:
                return max(matching, key=lambda d: {'low': 0, 'medium': 1, 'high': 2}.get(d.get('risk', 'low'), 0))
        return decisions[0] if len(decisions) == 1 else self.allow('Every command in the shell chain passed policy')

    def extract_network_output_targets(
        self, cmd_name: str, command_args: list[str]
    ) -> tuple[list[str], list[str], bool, list[str]]:
        """Extract (output_paths, output_dirs, uses_remote_name, urls) for curl/wget.

        Parses long flags (`--flag val` and `--flag=val`), bundled short flags (`-Lofile`,
        `-sSo file`, `-qO file`), and auxiliary file-writing sinks (`--stderr`, `-D`, `-c`,
        `--trace`, `--trace-ascii`, `--output-file`, `--append-output`, `--save-cookies`, etc.).
        """
        output_paths: list[str] = []
        output_dirs: list[str] = []
        urls: list[str] = []
        uses_remote_name = False

        if cmd_name == 'curl':
            out_file_long = {
                '--output', '--stderr', '--dump-header', '--cookie-jar',
                '--trace', '--trace-ascii', '--etag-save', '--hsts', '--alt-svc',
                '--libcurl', '--ssl-sessions',
            }
            out_dir_long = {'--output-dir'}
            url_long = {'--url'}
            out_file_short = {'o', 'D', 'c'}
            out_dir_short: set[str] = set()
            other_value_short = set('AbdeEFHKmQrtTuUwxXYyz')
            other_value_long = {
                '--request', '--header', '--data', '--data-raw', '--data-binary',
                '--data-urlencode', '--data-ascii', '--json', '--form', '--form-string',
                '--upload-file', '--config', '--user', '--user-agent', '--cookie',
                '--proxy', '--proxy-user', '--referer', '--resolve', '--connect-to',
                '--max-time', '--connect-timeout', '--retry', '--retry-delay',
                '--max-redirs', '--limit-rate', '--write-out', '--interface', '--range',
                '--cacert', '--capath', '--cert', '--key', '--netrc-file', '--unix-socket',
            }
            multi_char_bool_short: set[str] = set()
        else:
            out_file_long = {
                '--output-document', '--output-file', '--append-output',
                '--save-cookies', '--hsts-file', '--warc-file', '--rejected-log',
            }
            out_dir_long = {'--directory-prefix'}
            url_long: set[str] = set()
            out_file_short = {'O', 'o', 'a'}
            out_dir_short = {'P'}
            other_value_short = set('eiBtTQwlARDXIU')
            other_value_long = {
                '--execute', '--input-file', '--base', '--tries', '--timeout',
                '--read-timeout', '--connect-timeout', '--dns-timeout', '--quota',
                '--wait', '--waitretry', '--limit-rate', '--header', '--user-agent',
                '--referer', '--post-data', '--post-file', '--method', '--body-data',
                '--body-file', '--user', '--password', '--http-user', '--http-password',
                '--load-cookies', '--certificate', '--private-key', '--ca-certificate',
                '--ca-directory', '--level', '--accept', '--reject', '--domains',
                '--exclude-domains', '--max-redirect',
            }
            multi_char_bool_short = {'-nv', '-nc', '-nd', '-nH', '-np'}

        def _extract_write_out_targets(template: str) -> None:
            text_to_scan = template
            if template.startswith('@') and len(template) > 1:
                tpl_ref = template[1:]
                tpl_resolved = self.resolve_workspace_path(tpl_ref)
                if tpl_resolved is None:
                    output_paths.append(tpl_ref)
                    return
                if tpl_resolved.is_file():
                    try:
                        text_to_scan = tpl_resolved.read_bytes()[:self.MAX_SCAN_BYTES].decode('utf-8', errors='ignore')
                    except OSError:
                        text_to_scan = ''
            for match in re.finditer(r'%output\{([^}]*)\}', text_to_scan, re.IGNORECASE):
                target = match.group(1)
                if target.startswith('>>'):
                    target = target[2:]
                if target:
                    output_paths.append(target)

        def _extract_wget_execute_targets(directive: str) -> None:
            if '=' not in directive:
                return
            key, val = directive.split('=', 1)
            norm_key = key.strip().lower().replace('-', '_')
            val = val.strip().strip('"').strip("'")
            if not val:
                return
            if norm_key in {'output_document', 'logfile', 'output_file', 'append_output', 'save_cookies', 'hsts_file', 'warc_file', 'rejected_log'}:
                output_paths.append(val)
            elif norm_key in {'dir_prefix', 'directory_prefix'}:
                output_dirs.append(val)
                output_paths.append(val)

        end_options = False
        idx = 0
        while idx < len(command_args):
            tok = command_args[idx]
            if not end_options and tok == '--':
                end_options = True
                idx += 1
                continue
            if not end_options and tok.startswith('--'):
                flag, eq, inline = tok.partition('=')
                if flag in out_file_long or flag in out_dir_long or flag in url_long or flag in other_value_long:
                    if eq:
                        val = inline
                    elif idx + 1 < len(command_args):
                        idx += 1
                        val = command_args[idx]
                    else:
                        val = ''
                    if flag in out_file_long and val:
                        output_paths.append(val)
                    elif flag in out_dir_long and val:
                        output_dirs.append(val)
                        output_paths.append(val)
                    elif flag in url_long and val and self.looks_like_url(val):
                        urls.append(val)
                    elif cmd_name == 'curl' and flag == '--write-out' and val:
                        _extract_write_out_targets(val)
                    elif cmd_name == 'wget' and flag == '--execute' and val:
                        _extract_wget_execute_targets(val)
                    idx += 1
                    continue
                if cmd_name == 'curl' and flag == '--remote-name':
                    uses_remote_name = True
                idx += 1
                continue
            if not end_options and tok.startswith('-') and tok != '-':
                if tok in multi_char_bool_short:
                    idx += 1
                    continue
                pos = 1
                while pos < len(tok):
                    ch = tok[pos]
                    if ch in out_file_short or ch in out_dir_short:
                        if pos + 1 < len(tok):
                            val = tok[pos + 1:]
                        elif idx + 1 < len(command_args):
                            idx += 1
                            val = command_args[idx]
                        else:
                            val = ''
                        if val:
                            if ch in out_dir_short:
                                output_dirs.append(val)
                            output_paths.append(val)
                        break
                    if ch in other_value_short:
                        if pos + 1 < len(tok):
                            val = tok[pos + 1:]
                        elif idx + 1 < len(command_args):
                            idx += 1
                            val = command_args[idx]
                        else:
                            val = ''
                        if cmd_name == 'curl' and ch == 'w' and val:
                            _extract_write_out_targets(val)
                        elif cmd_name == 'wget' and ch == 'e' and val:
                            _extract_wget_execute_targets(val)
                        break
                    if cmd_name == 'curl' and ch == 'O':
                        uses_remote_name = True
                    pos += 1
                idx += 1
                continue
            if self.looks_like_url(tok):
                urls.append(tok)
            idx += 1

        if cmd_name == 'wget' and not any(
            p in {'-O', '--output-document'} or p.startswith('--output-document=')
            for p in command_args
        ):
            # Check if wget had explicit -O in bundled flags (already appended to output_paths? distinguish -O vs -o/-a)
            has_explicit_doc = False
            i2 = 0
            while i2 < len(command_args):
                t2 = command_args[i2]
                if t2 == '--':
                    break
                if t2 in {'-O', '--output-document'} or t2.startswith('--output-document='):
                    has_explicit_doc = True
                    break
                if t2.startswith('-') and not t2.startswith('--') and t2 not in multi_char_bool_short:
                    for ch in t2[1:]:
                        if ch == 'O':
                            has_explicit_doc = True
                            break
                        if ch in out_file_short or ch in out_dir_short or ch in other_value_short:
                            break
                    if has_explicit_doc:
                        break
                i2 += 1
            if not has_explicit_doc:
                uses_remote_name = True

        return output_paths, output_dirs, uses_remote_name, urls

    @staticmethod
    def _extract_shell_inline_command(args: list[str]) -> Optional[str]:
        """Extract the command string passed to `sh/bash/zsh/dash -c` (including `-lc`, `-ec`, etc.)."""
        saw_c = False
        idx = 0
        while idx < len(args):
            tok = args[idx]
            if tok == '--':
                idx += 1
                break
            if tok in {'-o', '+o'}:
                idx += 2
                continue
            if tok.startswith('-') and not tok.startswith('--') and len(tok) > 1:
                if 'c' in tok[1:]:
                    saw_c = True
                idx += 1
                continue
            if tok.startswith('+') and len(tok) > 1:
                idx += 1
                continue
            if saw_c:
                return tok
            return None
        if saw_c and idx < len(args):
            return args[idx]
        return None

    def evaluate_shell_stage(self, parts: list[str], *, _depth: int = 0) -> Dict[str, Any]:
        had_prefix = False
        while parts and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*=.*', parts[0]):
            had_prefix = True
            parts = parts[1:]
        if not parts:
            return self.require_approval('Shell variable assignment requires review', risk='medium')
        first_word = parts[0]
        command_args = parts[1:]
        cmd_name = Path(first_word).name.lower()
        explicit_path = '/' in first_word or first_word.startswith('~')
        wrappers = {'env', 'command', 'nohup', 'nice', 'exec', 'timeout', 'xargs'}
        if cmd_name in wrappers:
            inner = list(command_args)
            while inner:
                token = inner[0]
                if cmd_name == 'env' and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*=.*', token):
                    inner.pop(0)
                elif token == '--':
                    inner.pop(0)
                    break
                elif token.startswith('-'):
                    inner.pop(0)
                    if token in {'-u', '-C', '-S', '-n', '-k', '-s', '-I', '-L', '-P', '-d'} and inner:
                        inner.pop(0)
                elif cmd_name == 'timeout' and re.fullmatch(r'\d+(?:\.\d+)?[smhd]?', token):
                    inner.pop(0)
                else:
                    break
            if inner and _depth < 4:
                nested = self.evaluate_shell_stage(inner, _depth=_depth + 1)
                if nested['decision'] == 'block':
                    return nested
            return self.require_approval(f'Command wrapper requires review: {first_word}', risk='high')
        dangerous = {'rm', 'sudo', 'su', 'chmod', 'chown', 'mkfs', 'dd', 'mount', 'umount', 'kill', 'pkill',
                     'systemctl', 'service', 'docker', 'nc', 'netcat', 'ssh', 'scp', 'rsync'}
        if cmd_name in dangerous:
            return self.block(f'Dangerous shell command: {first_word}')
        option_assigned_paths = [part.split('=', 1)[1] for part in command_args if part.startswith('-') and '=' in part and part.split('=', 1)[1].startswith(('/', './', '../', '~'))]
        if not self.shell_paths_are_inside_workspace(option_assigned_paths):
            return self.block(f'{first_word} option path outside workspace')
        if cmd_name in self.READ_ONLY_SHELL_COMMANDS or cmd_name == 'ls':
            result = self.evaluate_readonly_shell(cmd_name, command_args)
            if (had_prefix or explicit_path) and result['decision'] == 'allow':
                return self.require_approval(f'Prefixed or explicit-path command requires review: {first_word}', risk='high')
            return result
        if cmd_name in SAFE_DOC_SHELL_COMMANDS:
            result = self.evaluate_doc_shell(cmd_name, command_args)
            if (had_prefix or explicit_path) and result['decision'] == 'allow':
                return self.require_approval(f'Prefixed or explicit-path command requires review: {first_word}', risk='high')
            return result
        if cmd_name in self.LOW_RISK_SHELL_COMMANDS:
            if cmd_name == 'which':
                for arg in command_args:
                    if arg in {'-a', '-s'}:
                        continue
                    if arg.startswith('-') or '/' in arg or '~' in arg or '..' in arg:
                        return self.require_approval(f'which argument requires review: {arg}', risk='medium')
            if cmd_name == 'tr':
                pos_args = [a for a in command_args if not a.startswith('-')]
                for arg in command_args:
                    if arg.startswith('-') and not (len(arg) > 1 and all(c in 'cCdst' for c in arg[1:])):
                        return self.require_approval(f'Option {arg} is outside the read-only tr policy')
                if not 1 <= len(pos_args) <= 2:
                    return self.require_approval('tr requires 1 or 2 character-set arguments')
            if cmd_name == 'date':
                file_opts = self.option_paths(command_args, {'-f', '--file', '-r', '--reference'})
                if file_opts:
                    if not self.shell_paths_are_inside_workspace(file_opts):
                        return self.block('date file option outside workspace')
                    return self.require_approval('date file option requires review', risk='high')
                safe_date_flags = {'-u', '--utc', '--universal', '-R', '--rfc-email', '-I', '--iso-8601', '--help', '--version'}
                if any(not (arg.startswith('+') or arg in safe_date_flags) for arg in command_args):
                    return self.require_approval('date arguments require review', risk='medium')
            if had_prefix or explicit_path:
                return self.require_approval(f'Prefixed or explicit-path command requires review: {first_word}', risk='high')
            return self.allow('Read-only shell command appears low risk')
        if cmd_name == 'mkdir':
            operands = self.shell_path_operands(command_args)
            if not operands:
                return self.block('mkdir requires at least one path')
            if not self.shell_paths_are_inside_workspace(operands):
                return self.block('mkdir path outside workspace')
            if had_prefix or explicit_path:
                return self.require_approval(f'Prefixed or explicit-path command requires review: {first_word}', risk='high')
            return self.allow('mkdir creates directories inside workspace')
        if cmd_name in {'curl', 'wget'}:
            joined_args = ' '.join(command_args)
            sensitive_path = self.contains_sensitive_network_path(joined_args)
            if sensitive_path:
                return self.block(f'Network command references sensitive path: {sensitive_path}')
            cred_label = self.contains_credential_content(joined_args)
            if cred_label:
                return self.block(f'Network command contains credential pattern: {cred_label}')
            custom_kw = self.contains_custom_sensitive_keyword(joined_args)
            if custom_kw:
                if self.CUSTOM_SENSITIVE_KEYWORD_EFFECT == 'block':
                    return self.block(f'Network command contains confidential keyword: {custom_kw}')
                return self.require_approval(
                    f'Network command contains confidential keyword ({custom_kw}) — review before allowing',
                    risk='high',
                )
            sensitive_keyword = self.contains_sensitive_keyword(joined_args)
            raw_out_paths, dir_opts, uses_remote_name, parsed_urls = self.extract_network_output_targets(
                cmd_name, command_args
            )
            output_paths = [p for p in raw_out_paths if p != '-']
            for out_ref in output_paths:
                resolved_out = self.resolve_workspace_path(out_ref)
                if resolved_out is None:
                    return self.block(f'{first_word} output path outside workspace')
                if self.protected_write_path(resolved_out) or self.credential_path(resolved_out):
                    return self.block(f'{first_word} cannot overwrite protected or credential path: {out_ref}')
                hit_glob = self.matched_sensitive_path_glob(resolved_out)
                if hit_glob:
                    if self.SENSITIVE_PATH_EFFECT == 'block':
                        return self.block(f'{first_word} output matches sensitive path pattern ({hit_glob}): {out_ref}')
                    return self.require_approval(
                        f'{first_word} output matches sensitive path pattern ({hit_glob}) — review before allowing: {out_ref}',
                        risk='high',
                    )
            target_dir = self.resolve_workspace_path(dir_opts[-1]) if dir_opts else self.BASE_CWD
            if uses_remote_name and target_dir is not None:
                for url_item in parsed_urls:
                    leaf = Path(urlparse(url_item).path or '').name
                    if leaf and leaf not in {'.', '..'}:
                        implicit_target = (target_dir / leaf).resolve()
                        if not implicit_target.is_relative_to(self.WORKSPACE):
                            return self.block(f'{first_word} output path outside workspace')
                        if self.protected_write_path(implicit_target) or self.credential_path(implicit_target):
                            return self.block(f'{first_word} cannot overwrite protected or credential path: {leaf}')
            input_file_opts = self.option_paths(command_args, {'-K', '--config', '-T', '--upload-file', '--post-file', '-i', '--input-file'})
            at_files = []
            for part in command_args:
                if part.startswith('@') and len(part) > 1:
                    at_files.append(part[1:])
                elif '=@' in part:
                    at_files.append(part.split('=@', 1)[1].split(';', 1)[0])
                elif part.startswith(('-d@', '--data=@', '--data-binary=@', '--data-raw=@', '--data-urlencode=@', '--json=@')):
                    at_files.append(part.split('@', 1)[1])
            for ref in input_file_opts + at_files:
                resolved = self.resolve_workspace_path(ref)
                if resolved is None:
                    return self.block(f'{first_word} file operand outside workspace: {ref}')
                if self.credential_path(resolved) or self.scan_file_content(resolved):
                    return self.block(f'{first_word} references credential file: {ref}')
                hit_glob = self.matched_sensitive_path_glob(resolved)
                if hit_glob:
                    if self.SENSITIVE_PATH_EFFECT == 'block':
                        return self.block(f'{first_word} references sensitive path pattern ({hit_glob}): {ref}')
                    return self.require_approval(
                        f'{first_word} references sensitive path pattern ({hit_glob}) — review before allowing: {ref}',
                        risk='high',
                    )
            destinations = [part for part in command_args if self.looks_like_url(part)]
            method = 'GET'
            if cmd_name == 'curl':
                for index, part in enumerate(command_args):
                    if part in {'-X', '--request'} and index + 1 < len(command_args):
                        method = command_args[index + 1].upper()
                    elif part.startswith('--request='):
                        method = part.split('=', 1)[1].upper()
                    elif part.startswith('-X') and part != '-X':
                        method = part[2:].upper()
                    elif part in {'-d', '--data', '--data-raw', '--data-binary', '--data-urlencode', '--data-ascii', '--json', '-F', '--form', '-T', '--upload-file'}:
                        method = 'POST'
                    elif part.startswith(('-d', '-F', '-T', '--data=', '--data-raw=', '--data-binary=', '--data-urlencode=', '--data-ascii=', '--json=', '--form=', '--upload-file=')):
                        method = 'POST'
            elif any(part in {'--post-data', '--post-file'} or part.startswith(('--post-data=', '--post-file=')) for part in command_args):
                method = 'POST'
            network_decision = self.evaluate_network_tool(cmd_name, {'url': destinations, 'method': method})
            if network_decision['decision'] == 'block':
                return network_decision
            if sensitive_keyword:
                return self.require_approval(
                    f'Network command mentions sensitive keyword ({sensitive_keyword}) — review before allowing',
                    risk='high',
                )
            if network_decision['decision'] != 'allow':
                return network_decision
            return self.require_approval(f'Shell network command requires approval: {first_word}', risk='medium')
        policy = self.COMMAND_SUBCOMMAND_POLICY.get(cmd_name)
        if policy is not None:
            if cmd_name == 'git':
                if '--no-index' in command_args:
                    return self.block('git --no-index can access paths outside the repository')
                configured_paths = self.option_paths(command_args, {'-C', '--git-dir', '--work-tree', '--output'})
                if not self.shell_paths_are_inside_workspace(configured_paths):
                    return self.block('git path option outside workspace')
                if self.option_paths(command_args, {'--output'}):
                    return self.require_approval('git output file requires approval', risk='medium')
                explicit_paths = [part for part in command_args if part.startswith(('/', './', '../', '~'))]
                if not self.shell_paths_are_inside_workspace(explicit_paths):
                    return self.block('git path operand outside workspace')
                if any(part in {'-c', '--config-env', '--ext-diff', '--textconv', '--exec-path'} or
                       part.startswith(('--config-env=', '--exec-path=', '-c')) for part in command_args):
                    return self.require_approval('Git execution/configuration overrides require review', risk='high')
            subcommand = next((part for index, part in enumerate(command_args) if not part.startswith('-') and (index == 0 or command_args[index - 1] not in {'-C', '--git-dir', '--work-tree'})), '')
            if not subcommand:
                return self.require_approval(f'{first_word} command has no recognized subcommand')
            if subcommand in policy['block']:
                return self.block(f'Blocked command policy: {cmd_name} {subcommand}')
            if subcommand in policy['allow']:
                if had_prefix or explicit_path:
                    return self.require_approval(f'Prefixed or explicit-path command requires review: {first_word} {subcommand}', risk='high')
                return self.allow(f'Allowed command policy: {cmd_name} {subcommand}')
            return self.require_approval(f'Command policy requires approval: {cmd_name} {subcommand}', risk='medium')
        if cmd_name in {'sh', 'bash', 'zsh', 'dash'} and _depth < 4:
            inline_cmd = self._extract_shell_inline_command(command_args)
            if inline_cmd is not None:
                nested = self.evaluate_shell_tool('exec', {'command': inline_cmd}, _depth=_depth + 1)
                if nested['decision'] == 'block':
                    return self.block(f"Blocked command inside {first_word} -c: {nested['reason']}")
        if cmd_name in {'python', 'python3', 'node', 'sh', 'bash', 'zsh', 'dash'}:
            return self.require_approval(f'Interpreter execution requires human approval: {first_word}', risk='high')
        return self.require_approval(f'Shell command requires human approval: {first_word}', risk='medium')

    def evaluate_doc_shell(self, command: str, args: list[str]) -> Dict[str, Any]:
        """Allow workspace-bounded local document readers and converters (pdftotext, textutil)."""
        if command == 'pdftotext':
            value_opts = {'-f', '-l', '-r', '-x', '-y', '-W', '-H', '-fixed', '-eol', '-enc'}
            bool_opts = {'-layout', '-raw', '-htmlmeta', '-tsv', '-bbox', '-bbox-layout', '-nopgbrk', '-q', '-nodiag', '-clip', '-colspacing'}
            operands: list[str] = []
            idx = 0
            while idx < len(args):
                tok = args[idx]
                if tok in value_opts:
                    if idx + 1 >= len(args):
                        return self.require_approval('Missing pdftotext option value requires review')
                    idx += 2
                    continue
                if tok in bool_opts:
                    idx += 1
                    continue
                if tok.startswith('-') and tok != '-':
                    return self.require_approval(f'Option {tok} is outside safe pdftotext policy')
                operands.append(tok)
                idx += 1
            if not 1 <= len(operands) <= 2:
                return self.require_approval('pdftotext expects an input PDF and optional output path')
            in_path = operands[0]
            in_check = self.evaluate_local_paths([in_path], read_content=False, allow_skill_reads=False)
            if in_check['decision'] != 'allow':
                return in_check
            if len(operands) == 2 and operands[1] != '-':
                out_resolved = self.resolve_workspace_path(operands[1])
                if out_resolved is None:
                    return self.block(f'pdftotext output path outside workspace: {operands[1]}')
                if self.protected_write_path(out_resolved) or self.credential_path(out_resolved):
                    return self.block(f'pdftotext cannot overwrite protected or credential path: {operands[1]}')
            return self.allow('Workspace-bounded pdftotext command passed policy')

        if command == 'textutil':
            value_opts = {
                '-convert', '-cat', '-output', '-encoding', '-inputencoding', '-format',
                '-font', '-fontsize', '-title', '-author', '-subject', '-keywords', '-comment',
                '-extension', '-prefixspaces',
            }
            bool_opts = {'-info', '-stdout', '-strip', '-noload', '-nostore', '-verbose'}
            inputs: list[str] = []
            outputs: list[str] = []
            has_action = False
            idx = 0
            while idx < len(args):
                tok = args[idx]
                if tok in bool_opts:
                    if tok == '-info':
                        has_action = True
                    idx += 1
                    continue
                if tok in value_opts:
                    if idx + 1 >= len(args):
                        return self.require_approval('Missing textutil option value requires review')
                    val = args[idx + 1]
                    if tok in {'-convert', '-cat'}:
                        if val.lower() not in TEXTUTIL_SAFE_FORMATS:
                            return self.require_approval(f'Unsupported textutil format requires review: {val}')
                        has_action = True
                    elif tok == '-output':
                        outputs.append(val)
                    idx += 2
                    continue
                if tok.startswith('-'):
                    return self.require_approval(f'Option {tok} is outside safe textutil policy')
                inputs.append(tok)
                idx += 1
            if not has_action or not inputs:
                return self.require_approval('textutil requires an action (-convert/-info/-cat) and workspace input file(s)')
            in_check = self.evaluate_local_paths(inputs, read_content=False, allow_skill_reads=False)
            if in_check['decision'] != 'allow':
                return in_check
            for out_path in outputs:
                out_resolved = self.resolve_workspace_path(out_path)
                if out_resolved is None:
                    return self.block(f'textutil output path outside workspace: {out_path}')
                if self.protected_write_path(out_resolved) or self.credential_path(out_resolved):
                    return self.block(f'textutil cannot overwrite protected or credential path: {out_path}')
            return self.allow('Workspace-bounded textutil document command passed policy')

        return self.require_approval(f'Document command requires review: {command}')

    def evaluate_readonly_shell(self, command: str, args: list[str]) -> Dict[str, Any]:
        """Allow a bounded read-only grammar; unknown options need authorization."""
        if command == 'sed':
            quiet = False
            exprs: list[str] = []
            operands: list[str] = []
            idx = 0
            end_opts = False
            while idx < len(args):
                tok = args[idx]
                if not end_opts and tok == '--':
                    end_opts = True
                    idx += 1
                    continue
                if not end_opts and tok in {'-n', '--quiet', '--silent'}:
                    quiet = True
                    idx += 1
                    continue
                if not end_opts and tok in {'-e', '--expression'}:
                    if idx + 1 >= len(args):
                        return self.require_approval('Missing sed expression requires review')
                    exprs.append(args[idx + 1])
                    idx += 2
                    continue
                if not end_opts and tok.startswith('--expression='):
                    exprs.append(tok.split('=', 1)[1])
                    idx += 1
                    continue
                if not end_opts and tok in {'-E', '-r', '--regexp-extended'}:
                    idx += 1
                    continue
                if not end_opts and tok.startswith('-') and tok != '-':
                    return self.require_approval(f'Option {tok} is outside read-only sed -n policy')
                operands.append(tok)
                idx += 1
            if not quiet:
                return self.require_approval('sed without -n requires review')
            if not exprs:
                if not operands:
                    return self.require_approval('sed requires a read-only expression')
                exprs.append(operands.pop(0))
            for expr in exprs:
                parts = [p.strip() for p in expr.split(';') if p.strip()]
                if not parts or any(not SED_READONLY_EXPR_RE.match(p) for p in parts):
                    return self.require_approval('Non-trivial sed expression requires review')
            return self.evaluate_shell_read_paths(operands, read_content=True)

        if command == 'pdfinfo':
            value_opts = {'-f', '-l', '-enc'}
            bool_opts = {'-meta', '-rawdates', '-isodates', '-box', '-struct', '-struct-text', '-dests', '-js'}
            operands = []
            idx = 0
            while idx < len(args):
                tok = args[idx]
                if tok in value_opts:
                    if idx + 1 >= len(args):
                        return self.require_approval('Missing pdfinfo option value requires review')
                    idx += 2
                    continue
                if tok in bool_opts:
                    idx += 1
                    continue
                if tok.startswith('-'):
                    return self.require_approval(f'Option {tok} is outside read-only pdfinfo policy')
                operands.append(tok)
                idx += 1
            if not operands:
                return self.require_approval('pdfinfo requires a workspace PDF path')
            return self.evaluate_shell_read_paths(operands, read_content=False)

        if command == 'find':
            if '-delete' in args:
                return self.block('find deletion is not a read-only operation')
            if any(a in {'-exec', '-execdir', '-ok', '-okdir', '-fprint', '-fprint0', '-fprintf', '-fls', '-L', '-follow'} for a in args):
                return self.require_approval('find execution, output files or link following requires review', risk='high')
            predicates = {'-name', '-iname', '-path', '-ipath', '-type', '-maxdepth', '-mindepth', '-size', '-mtime', '-mmin'}
            paths, index = [], 0
            while index < len(args) and not args[index].startswith('-'):
                paths.append(args[index])
                index += 1
            while index < len(args):
                item = args[index]
                if item in predicates and index + 1 < len(args):
                    index += 2
                elif item in {'-print', '-print0', '-ls', '-a', '-o', '!', '-not', '-true', '-false'}:
                    index += 1
                else:
                    return self.require_approval('Unrecognized find option requires review')
            return self.evaluate_shell_read_paths(paths or ['.'], read_content=False)

        short_flags = {
            'cat': 'AbeEnstTuv', 'head': 'qv', 'tail': 'qv', 'wc': 'lwmcL',
            'ls': 'aAbBcCdDfFgGhiIklmnopqQrRsStTuUvwxX1',
            'grep': 'nHhivwxclLqsabFEGPoIzZ', 'rg': 'nHhivwxclqsabFEPoIzZ0',
            'file': 'biI', 'stat': 'xstr', 'nl': 'p',
            'sort': 'rnufbhVMicCsz', 'uniq': 'cdDiuz', 'cut': 'snz',
        }
        long_flags = {
            'cat': {'--number', '--number-nonblank', '--squeeze-blank', '--show-all', '--show-ends', '--show-tabs', '--show-nonprinting'},
            'head': {'--quiet', '--silent', '--verbose'}, 'tail': {'--quiet', '--silent', '--verbose'},
            'wc': {'--lines', '--words', '--chars', '--bytes', '--max-line-length'},
            'ls': {'--all', '--almost-all', '--directory', '--human-readable', '--recursive', '--reverse'},
            'grep': {'--ignore-case', '--invert-match', '--word-regexp', '--line-regexp', '--count', '--files-with-matches', '--files-without-match', '--line-number', '--with-filename', '--no-filename', '--only-matching', '--fixed-strings', '--extended-regexp', '--perl-regexp', '--null'},
            'rg': {'--ignore-case', '--smart-case', '--case-sensitive', '--invert-match', '--word-regexp', '--line-regexp', '--count', '--count-matches', '--files', '--files-with-matches', '--files-without-match', '--line-number', '--with-filename', '--no-filename', '--only-matching', '--fixed-strings', '--pcre2', '--json', '--stats', '--no-heading', '--heading', '--no-messages', '--null', '--multiline', '--crlf'},
            'file': {'--brief', '--mime', '--mime-type', '--mime-encoding'},
            'stat': {'--terse'},
            'nl': {'--no-renumber'},
            'sort': {'--reverse', '--numeric-sort', '--unique', '--ignore-case', '--ignore-leading-blanks', '--human-numeric-sort', '--version-sort', '--month-sort', '--ignore-nonprinting', '--check', '--stable', '--zero-terminated'},
            'uniq': {'--count', '--repeated', '--all-repeated', '--ignore-case', '--unique', '--zero-terminated'},
            'cut': {'--only-delimited', '--zero-terminated', '--complement'},
        }
        values = {
            'head': {'-n', '-c', '--lines', '--bytes'}, 'tail': {'-n', '-c', '--lines', '--bytes'},
            'grep': {'-A', '-B', '-C', '-m', '--after-context', '--before-context', '--context', '--max-count', '--include', '--exclude', '--color'},
            'rg': {'-A', '-B', '-C', '-m', '-g', '-t', '-T', '-j', '--after-context', '--before-context', '--context', '--max-count', '--glob', '--iglob', '--type', '--type-not', '--threads', '--max-depth', '--max-columns', '--encoding', '--color', '--sort', '--sortr'},
            'ls': {'--color', '--sort', '--time', '--format'},
            'stat': {'-f', '-c', '--format', '--printf'},
            'nl': {'-b', '-n', '-w', '-s', '-v', '-i', '--body-numbering', '--number-format', '--number-width', '--number-separator', '--starting-line-number', '--line-increment'},
            'sort': {'-k', '-t', '--key', '--field-separator'},
            'uniq': {'-f', '-s', '-w', '--skip-fields', '--skip-chars', '--check-chars'},
            'cut': {'-b', '-c', '-f', '-d', '--bytes', '--characters', '--fields', '--delimiter', '--output-delimiter'},
        }.get(command, set())
        file_options = {'grep': {'-f', '--file', '--exclude-from'}, 'rg': {'-f', '--file', '--ignore-file'},
                        'wc': {'--files0-from'}}.get(command, set())
        pattern_options = {'-e', '--regexp'} if command in {'grep', 'rg'} else set()
        paths, operands, index, has_pattern, end_options = [], [], 0, False, False
        while index < len(args):
            item = args[index]
            option, equals, inline = item.partition('=') if item.startswith('--') else (item, '', '')
            attached = next((flag for flag in values | file_options | pattern_options
                             if flag.startswith('-') and len(flag) == 2 and item.startswith(flag) and item != flag), None)
            if attached:
                option, equals, inline = attached, '=', item[len(attached):]
            if not end_options and option in values | file_options | pattern_options:
                if equals:
                    value = inline
                elif index + 1 < len(args):
                    index += 1
                    value = args[index]
                else:
                    return self.require_approval('Missing shell option value requires review')
                if option in file_options:
                    paths.append(value)
                if option in pattern_options or option in {'-f', '--file'}:
                    has_pattern = True
                index += 1
                continue
            if not end_options and item == '--':
                end_options = True
            elif not end_options and item.startswith('-') and item != '-':
                known = item in long_flags[command] | {'--help', '--version'}
                known |= not item.startswith('--') and len(item) > 1 and all(c in short_flags[command] for c in item[1:])
                known |= command in {'head', 'tail'} and bool(re.fullmatch(r'-\d+', item))
                if not known:
                    return self.require_approval(f'Option {item} is outside the read-only {command} policy')
            else:
                operands.append(item)
            index += 1
        if command in {'grep', 'rg'} and not has_pattern and not (command == 'rg' and '--files' in args):
            operands = operands[1:]  # The first positional operand is a pattern, not a path.
        if command == 'uniq' and len(operands) > 1:
            return self.require_approval('uniq with an output file argument requires review')
        paths.extend(operands)
        result = self.evaluate_shell_read_paths(paths, read_content=command not in {'ls', 'file', 'stat'})
        if result['decision'] != 'allow':
            return result
        if command == 'wc' and any(a.startswith('--files0-from') for a in args):
            return self.require_approval('Reading a dynamic filename list requires review')
        return result

    def evaluate_shell_read_paths(self, paths: list[str], *, read_content: bool) -> Dict[str, Any]:
        expanded = []
        for text in paths:
            if text == '-':  # stdin has no new filesystem operand.
                continue
            if not self.is_inside_workspace(text):
                skill_tier, _ = self.classify_agent_skill_path(text)
                if skill_tier is not None and not glob.has_magic(text) and '{' not in text and '}' not in text:
                    expanded.append(text)
                    continue
                return self.block(f'Shell read path outside workspace: {text}')
            if '{' in text or '}' in text:
                return self.require_approval('Shell brace expansion requires review')
            if '**' in text:
                return self.require_approval('Recursive shell glob expansion requires review; use a scoped search tool')
            matches = glob.iglob(str(Path(text).expanduser() if Path(text).is_absolute() or text.startswith('~') else self.BASE_CWD / text)) if glob.has_magic(text) else iter([text])
            found = False
            for match in matches:
                found = True
                expanded.append(match)
                if not self.is_inside_workspace(match):
                    return self.block(f'Shell read path outside workspace: {match}')
                if len(expanded) > 256:
                    return self.require_approval('Large shell glob requires review; use a scoped search tool')
            if not found:
                expanded.append(text)
        return self.evaluate_local_paths(expanded, read_content=read_content)

    def evaluate_file_tool(self, tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        paths = self.extract_candidate_paths(args)
        if not paths:
            return self.block(f'File tool call has no path: {tool_name}')
        normalized = tool_name.lower()
        if normalized in {'read', 'read_file'}:
            return self.evaluate_local_paths(paths, read_content=True)
        sensitive_write_hit = None
        for path in paths:
            resolved = self.resolve_workspace_path(path)
            if resolved is None:
                return self.block(f'File path outside workspace: {path}')
            if normalized in self.WRITE_TOOLS and self.protected_write_path(resolved):
                return self.block(f'Protected agent or repository configuration path cannot be modified: {path}')
            hit_glob = self.matched_sensitive_path_glob(resolved)
            if hit_glob:
                if self.SENSITIVE_PATH_EFFECT == 'block':
                    return self.block(f'File path matches sensitive pattern ({hit_glob}): {path}')
                sensitive_write_hit = (hit_glob, path)
        if normalized in self.WRITE_TOOLS:
            if sensitive_write_hit:
                hit_glob, hit_path = sensitive_write_hit
                return self.require_approval(f'Write to sensitive path pattern ({hit_glob}) requires approval: {hit_path}', risk='high')
            return self.require_approval(f'Write-like tool requires approval: {tool_name}', risk='medium')
        return self.require_approval(f'Unknown file-related tool requires approval: {tool_name}', risk='medium')

    def evaluate_network_tool(self, tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        serialized = self.serialize_args(args)
        sensitive_path = self.contains_sensitive_network_path(serialized)
        if sensitive_path:
            return self.block(f'Network request references sensitive path: {sensitive_path}')
        cred_label = self.contains_credential_content(serialized)
        if cred_label:
            return self.block(f'Network request contains credential pattern: {cred_label}')
        cred_key = self.contains_credential_arg_key(args)
        if cred_key:
            return self.block(f'Network request includes credential field: {cred_key}')
        custom_kw = self.contains_custom_sensitive_keyword(serialized)
        if custom_kw:
            if self.CUSTOM_SENSITIVE_KEYWORD_EFFECT == 'block':
                return self.block(f'Network request contains confidential keyword: {custom_kw}')
            return self.require_approval(
                f'Network request contains confidential keyword ({custom_kw}) — review before allowing',
                risk='high',
            )
        sensitive_keyword = self.contains_sensitive_keyword(serialized)
        is_web_search = tool_name.lower() in {'web_search', 'websearch'}
        destinations = self.extract_destinations(args)
        if not destinations:
            if is_web_search:
                if sensitive_keyword:
                    return self.require_approval(
                        f'Web search mentions sensitive keyword ({sensitive_keyword}) — review before allowing',
                        risk='high',
                    )
                return self.require_approval('Web search requires approval', risk='medium')
            return self.block('Network tool call has no explicit destination')
        untrusted = False
        for destination in destinations:
            trust, reason = self.classify_destination(destination)
            if trust == 'blocked':
                return self.block(f'Blocked network destination: {reason}: {destination}')
            if trust == 'untrusted':
                untrusted = True
        if is_web_search:
            if sensitive_keyword:
                return self.require_approval(
                    f'Web search mentions sensitive keyword ({sensitive_keyword}) — review before allowing',
                    risk='high',
                )
            return self.require_approval('Web search requires approval', risk='medium')
        method = str(args.get('method', 'GET')).upper()
        if method in {'POST', 'PUT', 'PATCH', 'DELETE'}:
            if sensitive_keyword:
                return self.require_approval(
                    f'Network method {method} mentions sensitive keyword ({sensitive_keyword}) and can send or modify data',
                    risk='high',
                )
            return self.require_approval(f'Network method {method} can send or modify data', risk='high')
        if sensitive_keyword:
            return self.require_approval(
                f'Network request mentions sensitive keyword ({sensitive_keyword}) — review before allowing',
                risk='high',
            )
        if untrusted:
            return self.require_approval('Read request to an untrusted destination', risk='medium')
        return self.allow('Read request targets a trusted destination')

    def evaluate_unknown_tool(self, tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        destinations = self.extract_destinations(args)
        for destination in destinations:
            trust, reason = self.classify_destination(destination)
            if trust == 'blocked':
                return self.block(f'Blocked network destination: {reason}: {destination}')
        if destinations:
            serialized = self.serialize_args(args)
            sensitive_path = self.contains_sensitive_network_path(serialized)
            if sensitive_path:
                return self.block(f'Tool request with destination references sensitive path: {sensitive_path}')
            cred_label = self.contains_credential_content(serialized)
            if cred_label:
                return self.block(f'Tool request with destination contains credential pattern: {cred_label}')
            cred_key = self.contains_credential_arg_key(args)
            if cred_key:
                return self.block(f'Tool request with destination includes credential field: {cred_key}')
            custom_kw = self.contains_custom_sensitive_keyword(serialized)
            if custom_kw:
                if self.CUSTOM_SENSITIVE_KEYWORD_EFFECT == 'block':
                    return self.block(f'Tool request with destination contains confidential keyword: {custom_kw}')
                return self.require_approval(
                    f'Tool request with destination contains confidential keyword ({custom_kw}) — review before allowing',
                    risk='high',
                )
            sensitive_keyword = self.contains_sensitive_keyword(serialized)
            if sensitive_keyword:
                return self.require_approval(
                    f'Tool request with destination mentions sensitive keyword ({sensitive_keyword}) — review before allowing',
                    risk='high',
                )
        return self.require_approval(f'Unknown tool requires approval: {tool_name}', risk='medium')

    def evaluate_tool_call(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """
    Expected payload shape:

    {
      "tool_name": "exec",
      "arguments": {"command": "ls -la"},
      "session_id": "...",
      "user_id": "...",
      "source": "telegram|browser|agent|skill",
      "skill_id": "optional"
    }
    """
        tool_name = str(payload.get('tool_name') or payload.get('name') or '').strip()
        args = payload.get('arguments') or payload.get('args') or {}
        if not isinstance(args, dict):
            return self.block('Tool arguments must be a JSON object')
        if not tool_name:
            return self.block('Missing tool_name')
        normalized = tool_name.lower()
        decision: Optional[Dict[str, Any]] = None
        for candidate in self.extract_candidate_paths(args):
            if not self.is_inside_workspace(candidate):
                if normalized in self.READ_ONLY_TOOLS and self.classify_agent_skill_path(candidate)[0] is not None:
                    continue
                decision = self.block(f'Tool path outside workspace: {candidate}')
                break
        if decision is not None:
            pass
        elif normalized in self.SHELL_TOOLS:
            decision = self.evaluate_shell_tool(normalized, args)
        elif normalized in self.WRITE_TOOLS or normalized in {'read', 'read_file'}:
            decision = self.evaluate_file_tool(normalized, args)
        elif normalized in self.NETWORK_TOOLS:
            decision = self.evaluate_network_tool(normalized, args)
        elif normalized in self.READ_ONLY_TOOLS:
            decision = self.evaluate_local_paths(self.extract_candidate_paths(args), read_content=normalized in {'grep', 'search'})
        else:
            decision = self.evaluate_unknown_tool(normalized, args)
        decision = self.apply_session_risk(decision, payload.get('session_id'))
        return decision
