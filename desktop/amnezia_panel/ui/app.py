"""Entry point of the Windows panel."""
import logging
import os
import sys

ICON = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets", "icon.png")


def main(argv=None):
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication

    from .main_window import MainWindow
    # paramiko logs at DEBUG can include protocol details; keep it quiet.
    logging.getLogger("paramiko").setLevel(logging.WARNING)
    app = QApplication(sys.argv if argv is None else argv)
    app.setApplicationName("Amnezia Control")
    app.setOrganizationName("AmneziaControl")
    if sys.platform == "win32":
        # Own taskbar group, so Windows shows this icon instead of the Python one.
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("AmneziaControl.Panel")
    if os.path.isfile(ICON):
        app.setWindowIcon(QIcon(ICON))
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
