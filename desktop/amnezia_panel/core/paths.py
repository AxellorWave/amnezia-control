"""Where the panel keeps its own files (never secrets)."""
import os
import sys
from pathlib import Path

APP_DIR_NAME = "AmneziaControl"


def data_dir():
    """%APPDATA%\\AmneziaControl on Windows, ~/.config/AmneziaControl elsewhere.

    AMNEZIA_PANEL_HOME overrides the location (tests, portable use).
    """
    override = os.environ.get("AMNEZIA_PANEL_HOME")
    if override:
        base = Path(override)
    elif sys.platform == "win32" and os.environ.get("APPDATA"):
        base = Path(os.environ["APPDATA"]) / APP_DIR_NAME
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / APP_DIR_NAME
    base.mkdir(parents=True, exist_ok=True)
    return base


def write_atomic(path, text):
    """Replace a small text file without leaving it half-written."""
    path = Path(path)
    temporary = path.with_name(path.name + ".tmp")
    with open(temporary, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
