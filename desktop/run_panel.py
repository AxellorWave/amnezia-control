"""PyInstaller entry point: python desktop/run_panel.py runs the panel from source too."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from amnezia_panel.ui.app import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
