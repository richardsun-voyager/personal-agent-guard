"""Safe, atomic, validated TOML configuration updates for UI/app settings."""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import tempfile

from . import toml_compat as tomllib


def _atomic_write_private(path: Path, text: str) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    except OSError as exc:
        raise ValueError(f"Cannot write configuration file {path}: {exc}") from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except OSError as exc:
        raise ValueError(f"Cannot save configuration file {path}: {exc}") from exc
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _backup(path: Path) -> Path:
    try:
        fd, name = tempfile.mkstemp(prefix=f"{path.name}.backup-", dir=path.parent)
        os.close(fd)
        shutil.copyfile(path, name)
        os.chmod(name, 0o600)
        return Path(name)
    except OSError as exc:
        raise ValueError(f"Cannot create backup of {path}: {exc}") from exc


def validate_project_directory(raw_path: str) -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("Project folder path is required")
    try:
        path = Path(raw_path.strip()).expanduser().resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"Folder does not exist or cannot be accessed: {raw_path} ({exc})") from exc
    if not path.is_dir():
        raise ValueError(f"Folder does not exist or is not a directory: {path}")
    if path == Path(path.anchor) or path == Path.home().resolve():
        raise ValueError("Choose a specific project folder rather than your entire home or root filesystem")
    return path


def _slugify_project_id(raw_name: str, existing: set[str]) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_]+", "_", raw_name.strip().lower()).strip("_")
    base = cleaned or "project"
    if base[0].isdigit():
        base = f"p_{base}"
    candidate = base[:40]
    suffix = 2
    while candidate in existing:
        candidate = f"{base[:34]}_{suffix}"
        suffix += 1
    return candidate


def _replace_or_insert_key_in_section(text: str, section_header: str, key: str, value_literal: str) -> str:
    lines = text.splitlines(keepends=True)
    in_section = False
    section_end = len(lines)
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if in_section:
                section_end = idx
                break
            in_section = stripped == section_header
            continue
        if in_section and re.match(rf"^{re.escape(key)}\s*=", stripped):
            end_idx = idx + 1
            rhs = stripped.split("=", 1)[1].strip()
            if rhs.startswith("[") and "]" not in rhs:
                while end_idx < len(lines) and "]" not in lines[end_idx]:
                    end_idx += 1
                if end_idx < len(lines):
                    end_idx += 1
            lines[idx:end_idx] = [f"{key} = {value_literal}\n"]
            return "".join(lines)
    if in_section:
        lines.insert(section_end, f"{key} = {value_literal}\n")
        return "".join(lines)
    suffix = "" if (not text or text.endswith("\n")) else "\n"
    return f"{text}{suffix}\n{section_header}\n{key} = {value_literal}\n"


def _remove_section(text: str, section_header: str) -> str:
    lines = text.splitlines(keepends=True)
    result: list[str] = []
    skipping = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            skipping = stripped == section_header
        if not skipping:
            result.append(line)
    return "".join(result)


def add_project(
    config_path: Path,
    root: str,
    *,
    name: str | None = None,
    clients: list[str] | None = None,
) -> tuple[str, Path, bool]:
    """Add a protected project folder and grant it to selected (or all) configured clients."""
    resolved_dir = validate_project_directory(root)
    if not config_path.exists():
        raise ValueError(f"Guardian configuration file not found: {config_path}. Restart Guardian from its current folder.")
    try:
        original = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Cannot read Guardian configuration file {config_path}: {exc}") from exc
    data = tomllib.loads(original)
    updated = original
    changed = False

    existing_projects = data.get("projects", {})
    root_map = {
        Path(info["root"]).expanduser().resolve(): proj_id
        for proj_id, info in existing_projects.items()
    }
    if resolved_dir in root_map:
        project_id = root_map[resolved_dir]
    else:
        if name:
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", name.strip()):
                raise ValueError("Project name must contain only letters, numbers, '-' or '_'")
            project_id = name.strip()
            if project_id in existing_projects:
                raise ValueError(f"Project ID already exists: {project_id}")
        else:
            project_id = _slugify_project_id(resolved_dir.name, set(existing_projects))
        suffix = "" if (not updated or updated.endswith("\n")) else "\n"
        updated += f"{suffix}\n[projects.{project_id}]\nroot = {json.dumps(str(resolved_dir), ensure_ascii=False)}\n"
        changed = True

    all_clients = list(data.get("clients", {}).keys())
    target_clients = list(all_clients) if clients is None else list(clients)
    if not target_clients:
        raise ValueError("Select at least one agent client for the protected folder")
    for cli in target_clients:
        if cli not in data.get("clients", {}):
            raise ValueError(f"Unknown client: {cli}")

    parsed_now = tomllib.loads(updated)
    for cli in target_clients:
        current = list(parsed_now["clients"][cli].get("projects", []))
        if project_id not in current:
            current.append(project_id)
            updated = _replace_or_insert_key_in_section(
                updated, f"[clients.{cli}]", "projects", json.dumps(current)
            )
            changed = True

    tomllib.loads(updated)
    if changed:
        _backup(config_path)
        _atomic_write_private(config_path, updated)
    return project_id, resolved_dir, changed


def remove_project(config_path: Path, project_id: str) -> bool:
    """Remove a protected project folder if at least one project remains for every client."""
    original = config_path.read_text(encoding="utf-8")
    data = tomllib.loads(original)
    projects = data.get("projects", {})
    if project_id not in projects:
        raise ValueError(f"Unknown project_id: {project_id}")
    if len(projects) <= 1:
        raise ValueError("Cannot remove the last protected project; add another folder first")

    updated = _remove_section(original, f"[projects.{project_id}]")
    for cli, info in data.get("clients", {}).items():
        current = [p for p in info.get("projects", []) if p != project_id]
        if not current:
            raise ValueError(f"Cannot remove '{project_id}' because client '{cli}' has no other granted project")
        if current != info.get("projects", []):
            updated = _replace_or_insert_key_in_section(
                updated, f"[clients.{cli}]", "projects", json.dumps(current)
            )

    tomllib.loads(updated)
    _backup(config_path)
    _atomic_write_private(config_path, updated)
    return True


def validate_hostname(host: str) -> str:
    raw = str(host or "").strip()
    if not raw or "://" in raw or "@" in raw or ":" in raw or "?" in raw or "#" in raw or "\\" in raw:
        raise ValueError("Enter a plain hostname (e.g. docs.example.com) or host/path-prefix (e.g. github.com/my-org)")
    host_part, sep, path_part = raw.partition("/")
    cleaned = host_part.lower().rstrip(".")
    if not cleaned:
        raise ValueError("Enter a plain hostname (e.g. docs.example.com) or host/path-prefix (e.g. github.com/my-org)")
    if cleaned == "localhost" or cleaned.endswith(".localhost"):
        raise ValueError("Loopback hostnames cannot be added as trusted destinations")
    try:
        ipaddress.ip_address(cleaned)
        raise ValueError("IP addresses cannot be added as trusted destinations; use a domain name")
    except ValueError as exc:
        if "cannot be added" in str(exc):
            raise
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", cleaned):
        raise ValueError(f"Invalid hostname: {host}")
    if not sep:
        return cleaned
    trimmed_path = path_part.strip("/")
    if not trimmed_path:
        return cleaned
    segments = trimmed_path.split("/")
    if any(not seg or seg in {".", ".."} or not re.fullmatch(r"[A-Za-z0-9._~-]+", seg) for seg in segments):
        raise ValueError(f"Invalid trusted destination path prefix: {host}")
    return f"{cleaned}/{'/'.join(segments)}"


def update_trusted_destinations(
    config_path: Path,
    *,
    profile: str = "default",
    add: str | None = None,
    remove: str | None = None,
) -> list[str]:
    """Add or remove a trusted HTTPS hostname or host/path-prefix in a policy profile."""
    original = config_path.read_text(encoding="utf-8")
    data = tomllib.loads(original)
    if profile not in data.get("profiles", {}):
        raise ValueError(f"Unknown profile: {profile}")
    hosts = []
    for raw_h in data["profiles"][profile].get("trusted_destinations", []):
        item = str(raw_h).strip()
        if "/" in item:
            hp, pp = item.split("/", 1)
            norm = f"{hp.lower().rstrip('.')}/{pp.strip('/')}" if pp.strip("/") else hp.lower().rstrip(".")
        else:
            norm = item.lower().rstrip(".")
        if norm:
            hosts.append(norm)

    if add is not None:
        host = validate_hostname(add)
        if host not in hosts:
            hosts.append(host)
    if remove is not None:
        raw_rem = str(remove).strip()
        if "/" in raw_rem:
            hp, pp = raw_rem.split("/", 1)
            target = f"{hp.lower().rstrip('.')}/{pp.strip('/')}" if pp.strip("/") else hp.lower().rstrip(".")
        else:
            target = raw_rem.lower().rstrip(".")
        hosts = [h for h in hosts if h != target]

    updated = _replace_or_insert_key_in_section(
        original, f"[profiles.{profile}]", "trusted_destinations", json.dumps(hosts)
    )
    tomllib.loads(updated)
    if updated != original:
        _backup(config_path)
        _atomic_write_private(config_path, updated)
    return hosts


def codex_config_path(home: Path | None = None) -> Path:
    base = Path(home).expanduser().resolve() if home is not None else Path.home().resolve()
    return base / ".codex" / "config.toml"


def get_codex_web_search_status(config_path: Path | None = None) -> dict[str, object]:
    """Read top-level `web_search` setting from ~/.codex/config.toml."""
    path = config_path or codex_config_path()
    if not path.exists():
        return {"disabled": False, "mode": None, "path": str(path), "exists": False}
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        mode = data.get("web_search") if isinstance(data, dict) else None
    except Exception:
        mode = None
    return {
        "disabled": str(mode).lower() == "disabled" if mode is not None else False,
        "mode": mode if isinstance(mode, str) else None,
        "path": str(path),
        "exists": True,
    }


def set_codex_web_search_disabled(disabled: bool, *, config_path: Path | None = None) -> dict[str, object]:
    """Safely set or clear top-level `web_search = "disabled"` in ~/.codex/config.toml.

    Preserves all existing tables, profiles, and MCP server entries, and backs up existing files.
    """
    path = config_path or codex_config_path()
    if path.is_symlink() or (path.parent.exists() and path.parent.is_symlink()):
        raise ValueError(f"Refusing to modify symlinked Codex config: {path}")

    original = ""
    if path.exists():
        try:
            original = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ValueError(f"Cannot read Codex config {path}: {exc}") from exc
        tomllib.loads(original)

    lines = original.splitlines(keepends=True)
    first_table_idx = len(lines)
    existing_key_idx = None
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            first_table_idx = idx
            break
        if re.match(r"^web_search\s*=", stripped):
            existing_key_idx = idx

    if disabled:
        entry = 'web_search = "disabled"\n'
        if existing_key_idx is not None:
            lines[existing_key_idx] = entry
        else:
            # Insert before the first [section] header (after any leading comments).
            insert_at = 0
            while insert_at < first_table_idx and (
                not lines[insert_at].strip() or lines[insert_at].lstrip().startswith("#")
            ):
                insert_at += 1
            lines.insert(insert_at, entry)
    else:
        if existing_key_idx is not None:
            del lines[existing_key_idx]

    updated = "".join(lines)
    if updated and not updated.endswith("\n"):
        updated += "\n"
    if updated.strip():
        tomllib.loads(updated)

    if updated != original or (disabled and not path.exists()):
        if path.exists():
            _backup(path)
        _atomic_write_private(path, updated)

    return get_codex_web_search_status(path)
