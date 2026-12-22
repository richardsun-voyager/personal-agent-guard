"""Best-effort native OS desktop notifications (no third-party dependencies)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys


def notifications_enabled() -> bool:
    if os.environ.get("GUARDIAN_DISABLE_NOTIFICATIONS", "").strip().lower() in {"1", "true", "yes"}:
        return False
    if sys.platform == "linux":
        return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    return sys.platform == "darwin"


def send_notification(title: str, body: str, *, urgency: str = "normal") -> bool:
    """Fire a non-blocking OS desktop notification; never raises on failure."""
    if not notifications_enabled():
        return False
    safe_title = str(title)[:120]
    safe_body = str(body)[:240]
    try:
        if sys.platform == "linux" and shutil.which("notify-send"):
            level = urgency if urgency in {"low", "normal", "critical"} else "normal"
            subprocess.Popen(
                [
                    "notify-send",
                    "--app-name=Personal AI Guardian",
                    f"--urgency={level}",
                    "--",
                    safe_title,
                    safe_body,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            return True
        if sys.platform == "darwin" and shutil.which("osascript"):
            subprocess.Popen(
                [
                    "osascript",
                    "-e",
                    "on run argv",
                    "-e",
                    "display notification (item 2 of argv) with title (item 1 of argv)",
                    "-e",
                    "end run",
                    "--",
                    safe_title,
                    safe_body,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            return True
    except OSError:
        return False
    return False
