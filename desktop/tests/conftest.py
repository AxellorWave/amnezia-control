import os
import sys

import pytest

DESKTOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, DESKTOP)
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


@pytest.fixture(autouse=True)
def panel_home(tmp_path, monkeypatch):
    """Every test gets its own data folder; nothing touches the real profile."""
    home = tmp_path / "panel-home"
    home.mkdir()
    monkeypatch.setenv("AMNEZIA_PANEL_HOME", str(home))
    return home
