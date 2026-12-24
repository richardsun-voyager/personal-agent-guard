#!/usr/bin/env python3
"""Install Personal AI Guardian App into a fixed home-directory location with OS launcher.

Solves the fragile Downloads/checkout path problem:
- Linux: installs to ~/.local/share/agent-guardian-app + creates .desktop menu launcher & icon
  (plus optional login autostart).
- macOS: installs a real ~/Applications/Personal AI Guardian.app bundle launchable from Spotlight.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import plistlib
import shlex
import shutil
import subprocess
import sys
import venv


SOURCE_ROOT = Path(__file__).resolve().parents[1]

SHIELD_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect width="64" height="64" rx="14" fill="#0d1424"/>
  <path d="M32 10l18 7.5v13c0 13.5-8 22.8-18 25.5-10-2.7-18-12-18-25.5v-13L32 10z"
        fill="#11223a" stroke="#38bdf8" stroke-width="3" stroke-linejoin="round"/>
  <path d="M24 32.5l5.5 5.5L41 26.5" fill="none" stroke="#2dd4bf" stroke-width="4"
        stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""


def default_install_root(platform: str | None = None, home: Path | None = None) -> Path:
    plat = platform or sys.platform
    user_home = home or Path.home()
    if plat == "darwin":
        return user_home / "Applications/Personal AI Guardian.app/Contents/Resources/app"
    return user_home / ".local/share/agent-guardian-app"


def sync_app_files(src: Path, dst: Path) -> None:
    """Copy app code into fixed install root while preserving local config and .venv."""
    dst.mkdir(parents=True, exist_ok=True)
    preserved_config = None
    existing_cfg = dst / "config/guardian.local.toml"
    if existing_cfg.exists():
        preserved_config = existing_cfg.read_text(encoding="utf-8")

    shutil.copytree(
        src,
        dst,
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns(
            ".git", ".venv", "__pycache__", "node_modules", "backup",
            "guardian.local.toml", "run-guardian.sh", ".env", "*.pyc",
        ),
    )
    if preserved_config is not None:
        existing_cfg.parent.mkdir(parents=True, exist_ok=True)
        existing_cfg.write_text(preserved_config, encoding="utf-8")
        os.chmod(existing_cfg, 0o600)


def ensure_venv(install_root: Path) -> Path:
    py = install_root / ".venv/bin/python"
    if not py.exists():
        try:
            venv.EnvBuilder(symlinks=(os.name != "nt"), with_pip=False).create(install_root / ".venv")
        except (OSError, subprocess.SubprocessError):
            py = Path(sys.executable)
    if not py.exists() or subprocess.run(
        [str(py), "-c", "import sys; assert sys.version_info >= (3, 9)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ).returncode != 0:
        py = Path(sys.executable)
        subprocess.run([str(py), "-c", "import sys; assert sys.version_info >= (3, 9)"], check=True)
    return py


def install_linux_desktop_entries(install_root: Path, *, home: Path | None = None, autostart: bool = False) -> dict[str, Path]:
    user_home = home or Path.home()
    icon_path = user_home / ".local/share/icons/hicolor/scalable/apps/personal-ai-guardian.svg"
    icon_path.parent.mkdir(parents=True, exist_ok=True)
    icon_path.write_text(SHIELD_SVG, encoding="utf-8")

    launcher_cmd = shlex.join(["bash", str(install_root / "launch-app.sh")])
    desktop_content = "\n".join(
        [
            "[Desktop Entry]",
            "Type=Application",
            "Version=1.0",
            "Name=Personal AI Guardian",
            "Comment=Local safety console and approval manager for AI coding agents",
            f"Exec={launcher_cmd}",
            f"Path={install_root}",
            f"Icon={icon_path}",
            "Terminal=false",
            "Categories=Utility;Security;Development;",
            "StartupNotify=true",
            "",
        ]
    )
    app_entry = user_home / ".local/share/applications/personal-ai-guardian.desktop"
    app_entry.parent.mkdir(parents=True, exist_ok=True)
    app_entry.write_text(desktop_content, encoding="utf-8")
    os.chmod(app_entry, 0o755)

    created = {"icon": icon_path, "desktop_entry": app_entry}
    if autostart:
        auto_entry = user_home / ".config/autostart/personal-ai-guardian.desktop"
        auto_entry.parent.mkdir(parents=True, exist_ok=True)
        auto_cmd = shlex.join(["bash", str(install_root / "start.sh"), "--no-browser"])
        auto_content = desktop_content.replace(f"Exec={launcher_cmd}", f"Exec={auto_cmd}")
        auto_entry.write_text(auto_content, encoding="utf-8")
        os.chmod(auto_entry, 0o755)
        created["autostart"] = auto_entry
    return created


def install_macos_app_bundle(install_root: Path, *, home: Path | None = None) -> dict[str, Path]:
    user_home = home or Path.home()
    bundle = user_home / "Applications/Personal AI Guardian.app"
    contents = bundle / "Contents"
    macos_dir = contents / "MacOS"
    macos_dir.mkdir(parents=True, exist_ok=True)

    plist_data = {
        "CFBundleName": "Personal AI Guardian",
        "CFBundleDisplayName": "Personal AI Guardian",
        "CFBundleIdentifier": "local.agent-guardian.app",
        "CFBundleVersion": "0.3.0",
        "CFBundleShortVersionString": "0.3.0",
        "CFBundleExecutable": "PersonalAIGuardian",
        "CFBundlePackageType": "APPL",
        "LSMinimumSystemVersion": "12.0",
        "NSHighResolutionCapable": True,
    }
    plist_path = contents / "Info.plist"
    plist_path.write_bytes(plistlib.dumps(plist_data))

    exec_path = macos_dir / "PersonalAIGuardian"
    exec_script = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"cd -- {shlex.quote(str(install_root))}\n"
        f"exec bash {shlex.quote(str(install_root / 'launch-app.sh'))}\n"
    )
    exec_path.write_text(exec_script, encoding="utf-8")
    os.chmod(exec_path, 0o755)
    return {"bundle": bundle, "plist": plist_path, "executable": exec_path}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--autostart", action="store_true", help="Linux: auto-start Guardian in background at login")
    parser.add_argument("--launch", action="store_true", help="Launch the desktop app immediately after installation")
    args = parser.parse_args(argv)

    if sys.platform not in {"linux", "darwin"}:
        parser.error("Supported on Linux and macOS (on Windows, run inside WSL).")
    if os.geteuid() == 0:
        parser.error("Run as your normal user, without sudo.")

    install_root = default_install_root()
    print(f"Installing Personal AI Guardian App to fixed location:\n  {install_root}")
    sync_app_files(SOURCE_ROOT, install_root)
    ensure_venv(install_root)

    if sys.platform == "darwin":
        created = install_macos_app_bundle(install_root)
        print(f"Created macOS App Bundle: {created['bundle']}")
        print("You can now move or delete the downloaded folder—Personal AI Guardian lives in ~/Applications.")
    else:
        created = install_linux_desktop_entries(install_root, autostart=args.autostart)
        print(f"Created desktop launcher: {created['desktop_entry']}")
        if "autostart" in created:
            print(f"Enabled login autostart: {created['autostart']}")
        print("You can now search for 'Personal AI Guardian' in your app menu and safely move or delete the downloaded folder.")

    if args.launch:
        subprocess.Popen(
            ["bash", str(install_root / "launch-app.sh")],
            cwd=str(install_root),
            start_new_session=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
