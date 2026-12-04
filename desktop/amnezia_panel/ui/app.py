"""Entry point of the Windows panel."""
import logging
import sys


def main(argv=None):
    from PySide6.QtWidgets import QApplication

    from .main_window import MainWindow
    # paramiko logs at DEBUG can include protocol details; keep it quiet.
    logging.getLogger("paramiko").setLevel(logging.WARNING)
    app = QApplication(sys.argv if argv is None else argv)
    app.setApplicationName("Amnezia Control")
    app.setOrganizationName("AmneziaControl")
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
