# PyInstaller: one windowed AmneziaControl.exe. Build from the repository root:
#   pyinstaller --noconfirm --clean desktop/amnezia_panel.spec
import os

from PyInstaller.utils.hooks import copy_metadata

HERE = os.path.dirname(os.path.abspath(SPEC))  # noqa: F821 (defined by PyInstaller)

analysis = Analysis(  # noqa: F821
    [os.path.join(HERE, "run_panel.py")],
    pathex=[HERE],
    datas=copy_metadata("keyring"),
    hiddenimports=["keyring.backends.Windows", "win32ctypes.core"],
    excludes=["tkinter", "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.Qt3DCore",
              "PySide6.QtMultimedia", "PySide6.QtQuick", "PySide6.QtQml", "PySide6.QtPdf"],
    noarchive=False,
)
pyz = PYZ(analysis.pure)  # noqa: F821
exe = EXE(  # noqa: F821
    pyz,
    analysis.scripts,
    analysis.binaries,
    analysis.datas,
    [],
    name="AmneziaControl",
    console=False,
    upx=False,
    disable_windowed_traceback=True,
)
